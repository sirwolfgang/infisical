// Bounded exhaustive check of the Windows Certificate Store sync's record (pki_syncs.destinationState).
// It runs the real syncCertificates and removeCertificates against a simulated Windows server, through every order of
// the ACTIONS below up to DEPTH steps, and checks the INVARIANTS after each step. How to read a failure, what the
// simulation leaves out, and when to update it: .agents/skills/verify-windows-certificate-store-sync/SKILL.md
// Every action and the simulated server change the world they are handed; each step runs on its own copy.
/* eslint-disable no-param-reassign */
import nodeCrypto from "node:crypto";

import * as x509 from "@peculiar/x509";
import { beforeAll, describe, expect, test, vi } from "vitest";

import { executeWinRMGatewayOperation } from "@app/services/app-connection/winrm";

import { PkiSyncError } from "../pki-sync-errors";
import { TCertificateMap, TPkiSyncWithCredentials } from "../pki-sync-types";
import { windowsCertificateStorePkiSyncFactory } from "./windows-certificate-store-pki-sync-fns";
import { STORE_SYNC_RESULT_MARKER } from "./windows-certificate-store-pki-sync-script";

vi.mock("@app/lib/logger", () => ({ logger: { info: vi.fn(), error: vi.fn(), warn: vi.fn(), debug: vi.fn() } }));
vi.mock("@app/services/app-connection/winrm", () => ({ executeWinRMGatewayOperation: vi.fn() }));
vi.mock("../pki-sync-winrm-target-fns", () => ({
  buildWinRMTarget: vi.fn(async () => ({ credentials: { host: "web-01" }, gatewayId: "gateway" }))
}));
vi.mock("@app/services/certificate/certificate-fns", async (importOriginal) => ({
  ...(await importOriginal<typeof import("@app/services/certificate/certificate-fns")>()),
  generatePkcs12FromCertificate: vi.fn(async () => Buffer.from("pfx"))
}));

const DEPTH = Number(process.env.STORE_SYNC_VERIFY_DEPTH ?? 6);

type TBinding = { siteName: string; ipAddress: string; port: number; hostname: string; sni: boolean };
const BINDING_SETS: TBinding[][] = [
  [],
  [{ siteName: "shop", ipAddress: "*", port: 443, hostname: "", sni: false }],
  [{ siteName: "shop", ipAddress: "*", port: 443, hostname: "shop.example.com", sni: true }],
  // Shop and Blog's own binding together on Blog's *:443 entry.
  [
    { siteName: "shop", ipAddress: "*", port: 443, hostname: "", sni: false },
    { siteName: "blog", ipAddress: "*", port: 443, hostname: "", sni: false }
  ]
];
const ACCOUNT_SETS: string[][] = [[], ["IIS_IUSRS"]];

// a is linked from the start, b is the certificate that renews a, c is a second certificate that can be added, and e
// is a certificate with an ECDSA key, which the sync can never install.
type TCertId = "a" | "b" | "c" | "e";

// Blog's own IIS binding on *:443 without SNI, serving a certificate IIS set and this sync never installed. Shop's
// binding in BINDING_SETS option 1 shares its HTTP.sys entry.
const FOREIGN = "F".repeat(40);
const SHARED_KEY = "ipport=0.0.0.0:443";
type TFault = "none" | "installAfterImport" | "swapRefused" | "installLost" | "removeLost" | "undeletable";

// A script that stopped with an error after writing its result: the install script's REPORT runs in a finally block,
// so the run exits non-zero and still says what it imported and which accounts it gave key access.
class ScriptExit extends Error {
  constructor(
    message: string,
    public report: Record<string, unknown>
  ) {
    super(message);
  }
}

type TWorld = {
  record: unknown;
  removeStatus: string | null;
  rows: { id: string; certificateId: TCertId; externalIdentifier: string | null }[];
  certs: Record<TCertId, { exists: boolean; active: boolean; renewedBy: TCertId | null }>;
  bindingSet: number;
  accountSet: number;
  canRemove: boolean;
  server: {
    // Certificates the sync put in the LocalMachine store, by thumbprint, each with the accounts granted Read on its key.
    store: Record<string, string[]>;
    // HTTP.sys entries (netsh http show sslcert), by the key Get-SslKey builds.
    ssl: Record<string, string>;
    // HTTPS bindings that exist in IIS, by site, binding information and SNI flag.
    web: string[];
  };
  // HTTP.sys entries on which a run that reported back replaced a certificate this sync didn't install, and has not
  // put it back.
  displaced: string[];
  // HTTP.sys entries that held no certificate before a run that reported back put the sync's certificate on them.
  wasEmpty: string[];
};

const initialWorld = (): TWorld => ({
  record: null,
  removeStatus: null,
  rows: [{ id: "row-a", certificateId: "a", externalIdentifier: null }],
  certs: {
    a: { exists: true, active: true, renewedBy: null },
    b: { exists: false, active: false, renewedBy: null },
    c: { exists: true, active: true, renewedBy: null },
    e: { exists: true, active: true, renewedBy: null }
  },
  bindingSet: 0,
  accountSet: 0,
  canRemove: false,
  server: { store: {}, ssl: { [SHARED_KEY]: FOREIGN }, web: ["blog|*:443:|0"] },
  displaced: [],
  wasEmpty: []
});

const sslKey = (b: TBinding) =>
  b.sni ? `hostnameport=${b.hostname}:${b.port}` : `ipport=${b.ipAddress === "*" ? "0.0.0.0" : b.ipAddress}:${b.port}`;
const webKey = (b: TBinding) => `${b.siteName}|${b.ipAddress}:${b.port}:${b.hostname}|${b.sni ? 1 : 0}`;
const bindingOfWebKey = (key: string): TBinding => {
  const [siteName, info, sni] = key.split("|");
  const [ipAddress, port, hostname] = info.split(":");
  return { siteName, ipAddress, port: Number(port), hostname, sni: sni === "1" };
};

type TInstallInput = {
  pfx: string;
  thumbprint: string;
  accounts: string[];
  revoke: string[];
  bindings: TBinding[];
  managed: string[];
  replaces: string[];
};
type TRemoveInput = {
  retire: { thumbprint: string }[];
  release: (TBinding & {
    created: boolean;
    previous?: { thumbprint: string; store: string } | null;
    emptyBefore?: boolean;
  })[];
  managed: string[];
};

const reached = { bindingInstalls: 0, bindingReleases: 0, removalsWithBindings: 0 };

// A Gateway that dropped the command, which a real run sees as a thrown error.
const GATEWAY_LOST = "The Gateway stopped the command after 90 seconds.";

// INSTALL_STEPS in windows-certificate-store-pki-sync-script.ts, reduced to what the record depends on. Every
// certificate on the server that the sync didn't install was set by IIS, so the preflight never refuses one; a
// certificate another program set is refused before anything changes and is checked only on a real server.

const simulateInstall = (world: TWorld, input: TInstallInput, fault: TFault) => {
  const { server } = world;
  const thumb = input.thumbprint;
  const imported = !server.store[thumb];
  if (!server.store[thumb]) server.store[thumb] = [];
  const failed = (message: string, grantedKeyAccess: string[]) =>
    new ScriptExit(message, {
      thumbprint: thumb,
      imported,
      grantedKeyAccess,
      createdBindings: [],
      unboundBindings: [],
      emptyBindings: [],
      replacedForeign: [],
      deleted: [],
      stillBound: [],
      undeletable: [],
      released: []
    });
  // Step 3 names every account before it writes the key's ACL, so an unknown account stops the run with no grant.
  if (fault === "installAfterImport") throw failed("Account 'X' was not found.", []);
  const kept = server.store[thumb].filter((a) => !input.revoke.includes(a));
  const grantedKeyAccess = input.accounts.filter((a) => !kept.includes(a));
  server.store[thumb] = [...kept, ...grantedKeyAccess];
  // Steps 4 and 5 failing: every binding is put back, and the key access granted in step 3 stays.
  if (fault === "swapRefused") throw failed("HTTP.sys did not accept the certificate.", grantedKeyAccess);

  const createdBindings: number[] = [];
  const unboundBindings: number[] = [];
  const emptyBindings: number[] = [];
  const replacedForeign: { index: number; thumbprint: string; store: string }[] = [];
  const displaced: string[] = [];
  const emptied: string[] = [];
  const before = Object.fromEntries(input.bindings.map((b) => [sslKey(b), server.ssl[sslKey(b)]]));
  input.bindings.forEach((b, i) => {
    const created = !server.web.includes(webKey(b));
    if (created) {
      server.web.push(webKey(b));
      createdBindings.push(i);
    }
    const was = before[sslKey(b)];
    if (!was) {
      emptyBindings.push(i);
      emptied.push(sslKey(b));
      if (!created) unboundBindings.push(i);
    } else if (was !== thumb && !input.managed.includes(was)) {
      replacedForeign.push({ index: i, thumbprint: was, store: "My" });
      displaced.push(sslKey(b));
    }
    server.ssl[sslKey(b)] = thumb;
  });
  const configured = new Set(input.bindings.map(sslKey));
  Object.keys(server.ssl).forEach((key) => {
    if (!configured.has(key) && input.replaces.includes(server.ssl[key])) server.ssl[key] = thumb;
  });
  if (fault === "installLost") throw new Error(GATEWAY_LOST);
  world.displaced = [...new Set([...world.displaced, ...displaced])];
  world.wasEmpty = [...new Set([...world.wasEmpty, ...emptied])];
  return {
    thumbprint: thumb,
    imported: true,
    grantedKeyAccess,
    createdBindings,
    unboundBindings,
    emptyBindings,
    replacedForeign,
    deleted: [],
    stillBound: [],
    undeletable: [],
    released: []
  };
};

// REMOVE_STEPS in windows-certificate-store-pki-sync-script.ts.
const simulateRemove = (world: TWorld, input: TRemoveInput, fault: TFault) => {
  const { server } = world;
  const released: number[] = [];
  const releasing = new Set(input.release.map(webKey));
  const usedElsewhere = new Set(
    server.web.filter((key) => !releasing.has(key)).map((key) => sslKey(bindingOfWebKey(key)))
  );
  const heldManaged = Object.fromEntries(
    input.release.map((b) => [
      sslKey(b),
      Boolean(server.ssl[sslKey(b)] && input.managed.includes(server.ssl[sslKey(b)]))
    ])
  );
  const previousOf = new Map<string, { thumbprint: string }>();
  const emptyOf = new Set<string>();
  input.release.forEach((b) => {
    if (b.previous && !previousOf.has(sslKey(b))) previousOf.set(sslKey(b), b.previous);
    if (b.emptyBefore) emptyOf.add(sslKey(b));
  });
  const releasedKeys = new Set<string>();
  input.release.forEach((b, i) => {
    const key = sslKey(b);
    if (heldManaged[key]) {
      if (!releasedKeys.has(key)) {
        releasedKeys.add(key);
        // The certificate the sync replaced is in the store it came from, which the sync never deletes from.
        const previous = previousOf.get(key);
        if (previous) {
          server.ssl[key] = previous.thumbprint;
          world.displaced = world.displaced.filter((entry) => entry !== key);
        } else if (server.ssl[key] && !usedElsewhere.has(key) && emptyOf.has(key)) {
          delete server.ssl[key];
          world.wasEmpty = world.wasEmpty.filter((entry) => entry !== key);
        }
      }
      if (b.created) server.web = server.web.filter((entry) => entry !== webKey(b));
    }
    released.push(i);
  });
  const deleted: number[] = [];
  const stillBound: number[] = [];
  const undeletable: { index: number; reason: string }[] = [];
  input.retire.forEach((entry, i) => {
    if (Object.values(server.ssl).includes(entry.thumbprint)) stillBound.push(i);
    else if (server.store[entry.thumbprint] && fault === "undeletable")
      undeletable.push({ index: i, reason: "Access is denied." });
    else {
      delete server.store[entry.thumbprint];
      deleted.push(i);
    }
  });
  if (fault === "removeLost") throw new Error(GATEWAY_LOST);
  return {
    thumbprint: "",
    imported: false,
    createdBindings: [],
    unboundBindings: [],
    deleted,
    stillBound,
    undeletable,
    released
  };
};

type TAction = { name: string; enabled: (w: TWorld) => boolean; run: (w: TWorld) => Promise<void> };

describe("Windows Certificate Store sync record, every order of events", () => {
  const issued = {} as Record<TCertId, { cert: string; privateKey: string; thumbprint: string }>;
  const ctx = { world: initialWorld(), fault: "none" as TFault };

  const issue = async () => {
    const algorithm = { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" };
    const keys = await globalThis.crypto.subtle.generateKey(
      { ...algorithm, modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]) },
      true,
      ["sign", "verify"]
    );
    const certificate = await x509.X509CertificateGenerator.createSelfSigned({
      serialNumber: nodeCrypto.randomBytes(8).toString("hex"),
      name: "CN=shop.example.com",
      notBefore: new Date(),
      notAfter: new Date(Date.now() + 24 * 60 * 60 * 1000),
      signingAlgorithm: algorithm,
      keys
    });
    const privateKey = nodeCrypto
      .createPrivateKey({
        key: Buffer.from(await globalThis.crypto.subtle.exportKey("pkcs8", keys.privateKey)),
        format: "der",
        type: "pkcs8"
      })
      .export({ format: "pem", type: "pkcs8" })
      .toString();
    return {
      cert: certificate.toString("pem"),
      privateKey,
      thumbprint: nodeCrypto.createHash("sha1").update(Buffer.from(certificate.rawData)).digest("hex").toUpperCase()
    };
  };

  const isActive = (w: TWorld, id: TCertId) => w.certs[id].exists && w.certs[id].active && !w.certs[id].renewedBy;

  const primary = { primary: true };
  const factory = windowsCertificateStorePkiSyncFactory({
    certificateSyncDAL: {
      primaryNode: () => primary,
      findByPkiSyncId: async () => ctx.world.rows.map((row) => ({ ...row })),
      findByPkiSyncAndCertificate: async (_syncId: string, certificateId: string) =>
        ctx.world.rows.find((row) => row.certificateId === certificateId),
      updateById: async (id: string, patch: { externalIdentifier?: string }) => {
        const row = ctx.world.rows.find((entry) => entry.id === id);
        if (row && patch.externalIdentifier) row.externalIdentifier = patch.externalIdentifier;
      },
      addCertificates: async (_syncId: string, add: { certificateId: TCertId; externalIdentifier?: string }[]) =>
        add.map(({ certificateId, externalIdentifier }) => {
          const row = { id: `row-${certificateId}`, certificateId, externalIdentifier: externalIdentifier ?? null };
          ctx.world.rows.push(row);
          return row;
        }),
      removeCertificates: async (_syncId: string, ids: string[]) => {
        ctx.world.rows = ctx.world.rows.filter((row) => !ids.includes(row.certificateId));
      }
    },
    certificateDAL: {
      primaryNode: () => primary,
      findActiveCertificatesByIds: async (ids: TCertId[]) =>
        ids.filter((id) => isActive(ctx.world, id)).map((id) => ({ id, projectId: "project" })),
      find: async (filter: { $in: { id: TCertId[] } }) =>
        filter.$in.id.map((id) => ({ id, renewedByCertificateId: ctx.world.certs[id].renewedBy }))
    },
    pkiSyncDAL: {
      primaryNode: () => primary,
      // No other sync lists a binding on this server.
      findByDestinationAndOrgId: async () => [],
      findById: async () => ({ id: "sync", destinationState: ctx.world.record, removeStatus: ctx.world.removeStatus }),
      updateById: async (_id: string, patch: { destinationState?: string; removeStatus?: string }) => {
        if (typeof patch.destinationState === "string") ctx.world.record = JSON.parse(patch.destinationState);
        if (patch.removeStatus) ctx.world.removeStatus = patch.removeStatus;
      }
    },
    gatewayV2Service: { getGatewayById: async () => ({ name: "gateway" }) },
    keyStore: {},
    // Every certificate has its RSA key in Infisical, kept as plain text by a pass-through KMS.
    certificateSecretDAL: {
      findOne: async ({ certId }: { certId: TCertId }) => ({
        encryptedPrivateKey: Buffer.from(issued[certId].privateKey)
      })
    },
    kmsDataKeyService: { getProjectCertificateKmsKeyId: async () => "kms" },
    kmsKeyService: {
      decryptWithKmsKey:
        async () =>
        async ({ cipherTextBlob }: { cipherTextBlob: Buffer }) =>
          cipherTextBlob
    }
  } as unknown as Parameters<typeof windowsCertificateStorePkiSyncFactory>[0]);

  // The queue records any thrown error as a failed run. Here only a failure the sync reports on purpose, or a dropped
  // Gateway command, counts as one: anything else means the harness stopped reaching the code it checks.
  const rethrowHarnessError = (error: unknown) => {
    if (!(error instanceof PkiSyncError) && !(error instanceof Error && error.message === GATEWAY_LOST)) throw error;
  };

  const pkiSyncOf = (w: TWorld) =>
    ({
      id: "sync",
      connectionId: "connection",
      connection: { app: "winrm", orgId: "org", gatewayId: "gateway", credentials: { host: "web-01" } },
      destinationConfig: { store: "My" },
      syncOptions: {
        iisBindings: BINDING_SETS[w.bindingSet],
        canRemoveCertificates: w.canRemove,
        privateKeyAccess: ACCOUNT_SETS[w.accountSet].map((identity) => ({ identity }))
      }
    }) as unknown as TPkiSyncWithCredentials;

  // buildCertificateMap in pki-sync-certificate-map-fns.ts: the linked certificates that are active and not renewed.
  const mapOf = (w: TWorld): TCertificateMap =>
    Object.fromEntries(
      w.rows
        .filter((row) => isActive(w, row.certificateId))
        .map((row) => [
          `cert-${row.certificateId}`,
          {
            cert: issued[row.certificateId].cert,
            privateKey: issued[row.certificateId].privateKey,
            certificateId: row.certificateId
          }
        ])
    ) as unknown as TCertificateMap;

  const sync = (fault: TFault): TAction => ({
    name: fault === "none" ? "sync" : `sync (${fault})`,
    enabled: () => true,
    run: async (w) => {
      ctx.fault = fault;
      // The job in pki-sync-queue.ts records a thrown sync as failed and carries on.
      await factory.syncCertificates(pkiSyncOf(w), mapOf(w)).catch(rethrowHarnessError);
    }
  });
  // $handleRemoveCertificatesJob in pki-sync-queue.ts with certificateIdsToRemove.
  const remove = (id: TCertId, fault: TFault): TAction => ({
    name: fault === "none" ? `remove ${id} from the sync` : `remove ${id} from the sync (${fault})`,
    enabled: (w) => w.rows.some((row) => row.certificateId === id),
    run: async (w) => {
      ctx.fault = fault;
      await factory
        .removeCertificates(pkiSyncOf(w), ["certificate-0"], {
          certificateMap: {
            "certificate-0": { cert: "", privateKey: "", certificateId: id }
          } as unknown as TCertificateMap
        })
        .then(() => {
          if (BINDING_SETS[w.bindingSet].length) reached.removalsWithBindings += 1;
          w.removeStatus = "succeeded";
        })
        .catch((error: unknown) => {
          rethrowHarnessError(error);
          w.removeStatus = "failed";
        });
    }
  });
  const edit = (name: string, enabled: (w: TWorld) => boolean, apply: (w: TWorld) => void): TAction => ({
    name,
    enabled,
    run: async (w) => apply(w)
  });

  const ACTIONS: TAction[] = [
    sync("none"),
    sync("installAfterImport"),
    sync("swapRefused"),
    sync("installLost"),
    sync("removeLost"),
    sync("undeletable"),
    remove("a", "none"),
    remove("a", "removeLost"),
    remove("a", "undeletable"),
    remove("b", "none"),
    remove("c", "none"),
    remove("e", "none"),
    // addRenewedCertificateToSyncs in pki-sync-utils.ts: the new certificate's row takes the old row's identifier.
    edit(
      "renew a as b",
      (w) => isActive(w, "a") && !w.certs.b.exists && w.rows.some((row) => row.certificateId === "a"),
      (w) => {
        w.certs.a.renewedBy = "b";
        w.certs.b = { exists: true, active: true, renewedBy: null };
        const old = w.rows.find((row) => row.certificateId === "a");
        w.rows.push({ id: "row-b", certificateId: "b", externalIdentifier: old?.externalIdentifier ?? null });
      }
    ),
    edit(
      "revoke a",
      (w) => isActive(w, "a"),
      (w) => {
        w.certs.a.active = false;
      }
    ),
    edit(
      "add c to the sync",
      (w) => !w.rows.some((row) => row.certificateId === "c"),
      (w) => {
        w.rows.push({ id: "row-c", certificateId: "c", externalIdentifier: null });
      }
    ),
    edit(
      "add e (an ECDSA certificate) to the sync",
      (w) => !w.rows.some((row) => row.certificateId === "e"),
      (w) => {
        w.rows.push({ id: "row-e", certificateId: "e", externalIdentifier: null });
      }
    ),
    ...BINDING_SETS.map((_, index) =>
      edit(
        `set IIS bindings to option ${index}`,
        (w) => w.bindingSet !== index,
        (w) => {
          w.bindingSet = index;
        }
      )
    ),
    ...ACCOUNT_SETS.map((_, index) =>
      edit(
        `set key access accounts to option ${index}`,
        (w) => w.accountSet !== index,
        (w) => {
          w.accountSet = index;
        }
      )
    ),
    edit(
      "turn on Remove certificates",
      (w) => !w.canRemove,
      (w) => {
        w.canRemove = true;
      }
    )
  ];

  const recordOf = (w: TWorld) =>
    ({ installed: [], keyAccess: [], bindings: [], ...(w.record as object) }) as {
      installed: { thumbprint: string }[];
      keyAccess: string[];
      bindings: (TBinding & { previous?: { thumbprint: string } | null })[];
    };
  const nameOf = (thumbprint: string) =>
    (Object.keys(issued) as TCertId[]).find((id) => issued[id].thumbprint === thumbprint) ?? thumbprint;

  const INVARIANTS: { name: string; broken: (w: TWorld) => string | undefined }[] = [
    {
      name: "every certificate the sync left in the store is in its record",
      broken: (w) => {
        const recorded = new Set(recordOf(w).installed.map((entry) => entry.thumbprint.toUpperCase()));
        const lost = Object.keys(w.server.store).filter((thumbprint) => !recorded.has(thumbprint));
        return lost.length
          ? `certificate ${lost.map(nameOf).join(", ")} is in the store but not in the record`
          : undefined;
      }
    },
    {
      name: "every account the sync gave key access on a certificate still in the store is in its record",
      broken: (w) => {
        const recorded = new Set(recordOf(w).keyAccess.map((account) => account.toLowerCase()));
        const lost = Object.entries(w.server.store).flatMap(([thumbprint, accounts]) =>
          accounts
            .filter((account) => !recorded.has(account.toLowerCase()))
            .map((account) => `${account} on ${nameOf(thumbprint)}`)
        );
        return lost.length ? `key access is on the server but not in the record: ${lost.join(", ")}` : undefined;
      }
    },
    {
      name: "a certificate IIS set that the sync replaced is back on its binding, or in the record to put back",
      broken: (w) => {
        const remembered = new Set(
          recordOf(w)
            .bindings.filter((b) => b.previous?.thumbprint === FOREIGN)
            .map((b) => sslKey(b))
        );
        const forgotten = w.displaced.filter((key) => w.server.ssl[key] !== FOREIGN && !remembered.has(key));
        return forgotten.length ? `the certificate Blog's site had on ${forgotten.join(", ")} is forgotten` : undefined;
      }
    },
    {
      name: "a site the sync never managed keeps HTTPS",
      broken: (w) => (w.server.ssl[SHARED_KEY] ? undefined : `Blog's binding on ${SHARED_KEY} serves nothing`)
    },
    {
      name: "a binding taken out of the sync stops serving its certificate, when the sync knows its entry was empty",
      broken: (w) => {
        const kept = new Set(recordOf(w).bindings.map((b) => sslKey(b)));
        const stuck = w.wasEmpty.filter((key) => !kept.has(key) && w.server.ssl[key] && w.server.ssl[key] !== FOREIGN);
        return stuck.length
          ? `${stuck.join(", ")} still serves ${stuck.map((key) => nameOf(w.server.ssl[key])).join(", ")}`
          : undefined;
      }
    }
  ];

  beforeAll(async () => {
    [issued.a, issued.b, issued.c, issued.e] = await Promise.all([issue(), issue(), issue(), issue()]);
    // isRsaKey reads only the private key, so e is a's certificate with an ECDSA key.
    issued.e = {
      ...issued.a,
      thumbprint: "E".repeat(40),
      privateKey: nodeCrypto
        .generateKeyPairSync("ec", { namedCurve: "prime256v1" })
        .privateKey.export({ format: "pem", type: "pkcs8" })
        .toString()
    };
    vi.mocked(executeWinRMGatewayOperation).mockImplementation(async (operation) => {
      const { command } = (operation as unknown as { params: { command: string } }).params;
      const literal = /ConvertFrom-Json '((?:[^']|'')*)'/.exec(command);
      const input = JSON.parse((literal?.[1] ?? "{}").split("''").join("'")) as Record<string, unknown>;
      let result: unknown = {};
      try {
        if (input.pfx) {
          if ((input as unknown as TInstallInput).bindings.length) reached.bindingInstalls += 1;
          result = simulateInstall(ctx.world, input as unknown as TInstallInput, ctx.fault);
        } else if (!("secret" in input)) {
          if ((input as unknown as TRemoveInput).release.length) reached.bindingReleases += 1;
          result = simulateRemove(ctx.world, input as unknown as TRemoveInput, ctx.fault);
        }
      } catch (err) {
        if (!(err instanceof ScriptExit)) throw err;
        return {
          exitCode: 1,
          stderr: err.message,
          stdout: `${STORE_SYNC_RESULT_MARKER}${JSON.stringify(err.report)}`
        } as never;
      }
      return { exitCode: 0, stderr: "", stdout: `${STORE_SYNC_RESULT_MARKER}${JSON.stringify(result)}` } as never;
    });
  });

  test(`the record never loses track of what the sync left on the server (every order of events, ${DEPTH} steps deep)`, async () => {
    const canonical = (w: TWorld) => {
      const thumbprints = new Map((Object.keys(issued) as TCertId[]).map((id) => [issued[id].thumbprint, id]));
      return JSON.stringify(w, (_key, value: unknown) => {
        if (typeof value === "string") return thumbprints.get(value) ?? value;
        if (value && typeof value === "object" && !Array.isArray(value)) {
          return Object.fromEntries(
            Object.entries(value as Record<string, unknown>)
              .map(([key, entry]) => [thumbprints.get(key) ?? key, entry] as const)
              .sort(([left], [right]) => left.localeCompare(right))
          );
        }
        return value;
      });
    };

    const seen = new Set<string>([canonical(initialWorld())]);
    let frontier: { world: TWorld; path: string[] }[] = [{ world: initialWorld(), path: [] }];
    const violations: string[] = [];

    for (let depth = 0; depth < DEPTH && frontier.length > 0; depth += 1) {
      const next: typeof frontier = [];
      for (const { world, path } of frontier) {
        for (const action of ACTIONS.filter((candidate) => candidate.enabled(world))) {
          ctx.world = structuredClone(world);
          // eslint-disable-next-line no-await-in-loop
          await action.run(ctx.world);
          const steps = [...path, action.name];
          INVARIANTS.forEach((invariant) => {
            const problem = invariant.broken(ctx.world);
            if (problem && !violations.some((entry) => entry.startsWith(`[${invariant.name}]`))) {
              violations.push(
                `[${invariant.name}] ${problem}\n  after: ${steps.map((step, i) => `${i + 1}. ${step}`).join("; ")}`
              );
            }
          });
          const key = canonical(ctx.world);
          if (!seen.has(key)) {
            seen.add(key);
            next.push({ world: ctx.world, path: steps });
          }
        }
      }
      frontier = next;
    }

    // eslint-disable-next-line no-console
    console.log(`Windows Certificate Store sync record: ${seen.size} states explored to depth ${DEPTH}.`);
    expect(violations).toEqual([]);
    // A check that never reaches a binding install or release proves nothing about bindings.
    expect(reached.bindingInstalls).toBeGreaterThan(0);
    expect(reached.bindingReleases).toBeGreaterThan(0);
    expect(reached.removalsWithBindings).toBeGreaterThan(0);
  }, 600_000);
});
