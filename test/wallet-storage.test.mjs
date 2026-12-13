import assert from "node:assert/strict";
import test from "node:test";
import { spawn } from "node:child_process";
import { randomUUID } from "node:crypto";
import { constants } from "node:fs";
import fs, { chmod, link, mkdtemp, readFile, readdir, realpath, rm, symlink, unlink, utimes, writeFile } from "node:fs/promises";
import { syncBuiltinESMExports } from "node:module";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { MAINNET, configurationId } from "../src/config.ts";
import { assertWalletNetwork, NetworkError } from "../src/network.ts";
import { credentialNames, WalletStore } from "../src/wallet/store.ts";
import { WalletError } from "../src/wallet/keystore.ts";
import { exists, privateDirectory, replacePrivate, verifyTree, writeNew } from "../src/wallet/files.ts";
import { creationLock } from "../src/wallet/lock.ts";
import { boundedCredentials } from "../src/wallet/credentials.ts";

async function fixture(t, file = false) {
  const parent = await mkdtemp(join(await realpath(tmpdir()), "incentiv-wallet-test-"));
  const root = join(parent, "state");
  const values = new Map();
  const reads = [];
  const credentials = {
    read: async (name) => { reads.push(name); return values.has(name) ? Buffer.from(values.get(name)) : undefined; },
    create: async (name, value) => { assert.equal(values.has(name), false, "must never replace credentials"); values.set(name, Buffer.from(value)); },
    remove: async (name) => { values.get(name)?.fill(0); values.delete(name); },
  };
  const deps = {
    root, allowFileKey: file, credentials: async () => credentials, lockTimeoutMs: 10_000,
    verify: async (cfg, wallet) => { if (wallet) assertWalletNetwork(cfg, wallet); },
  };
  t.after(async () => { for (const value of values.values()) value.fill(0); await rm(parent, { recursive: true, force: true }); });
  return { root, parent, values, reads, deps, store: (overrides = {}, cfg = MAINNET) => new WalletStore(cfg, { ...deps, ...overrides }) };
}
const json = async (path) => JSON.parse(await readFile(path, "utf8"));

test("OS-backed creation is idempotent, promotes credentials and rebuilds the untrusted public cache", async (t) => {
  const f = await fixture(t);
  const first = await f.store({ checkpoint: async (point) => {
    if (point === "binding_written") {
      const binding = await json(join(f.root, "wallet.binding.json"));
      const lock = await json(join(f.root, "wallet.create.lock"));
      assert.equal(binding.creationToken, lock.token);
    }
  } }).createOrLoad();
  const keystore = join(f.root, "wallet", "wallet.json");
  const original = await readFile(keystore, "utf8");
  const binding = await json(join(f.root, "wallet.binding.json"));
  const names = credentialNames(binding);
  assert.equal(first.status, "locked");
  assert.equal(first.reason, "policy_not_configured");
  assert.deepEqual(first.policy, { schemaVersion: 1, enabled: false, configured: false });
  assert.deepEqual([...f.values.keys()].sort(), ["wallet-binding-v1", names.committed].sort());
  assert.equal(await exists(join(f.root, "wallet", "master.key")), false);
  await writeFile(join(f.root, "wallet", "public.json"), '{"account":"attacker","status":"ready"}');
  assert.deepEqual(await f.store().createOrLoad(), first);
  assert.deepEqual(await json(join(f.root, "wallet", "public.json")), first);
  assert.equal(await readFile(keystore, "utf8"), original);
  for (const secret of f.values.values()) {
    if (secret.length === 32) assert.equal(original.includes(secret.toString("base64")), false);
  }
  assert.equal(await exists(join(f.root, "wallet.create.lock")), false);
  await verifyTree(f.root);
});

test("explicit file fallback is required on every load and never replaces a missing key", async (t) => {
  const f = await fixture(t, true);
  const unavailable = async () => { throw new WalletError("wallet_locked", "Credential service unavailable"); };
  const first = await f.store({ credentials: unavailable }).createOrLoad();
  assert.match(first.warning, /copying the wallet directory/);
  const path = join(f.root, "wallet", "master.key");
  const original = await readFile(path);
  assert.equal(original.length, 32);
  assert.deepEqual(await f.store().createOrLoad(), first);
  assert.deepEqual(await readFile(path), original);
  original.fill(0);
  await assert.rejects(f.store({ allowFileKey: false }).createOrLoad(), { code: "file_key_not_allowed" });
  await unlink(path);
  await assert.rejects(f.store().createOrLoad(), { code: "wrapping_key_missing" });
  assert.equal(await exists(path), false);
});

test("network/manifest rejection happens before unlocking an existing wallet", async (t) => {
  const f = await fixture(t);
  await f.store().createOrLoad();
  f.reads.length = 0;
  const otherNetwork = structuredClone(MAINNET);
  otherNetwork.identity.genesisHash = `0x${"12".repeat(32)}`;
  otherNetwork.identity.networkId = configurationId(otherNetwork.identity, "networkId");
  otherNetwork.manifest.networkId = otherNetwork.identity.networkId;
  otherNetwork.manifest.manifestId = configurationId(otherNetwork.manifest, "manifestId");
  await assert.rejects(f.store({}, otherNetwork).createOrLoad(), { code: "wallet_network_mismatch" });
  const otherManifest = structuredClone(MAINNET);
  otherManifest.manifest.contracts.swapRouter.codeHash = `0x${"12".repeat(32)}`;
  otherManifest.manifest.manifestId = configurationId(otherManifest.manifest, "manifestId");
  await assert.rejects(f.store({}, otherManifest).createOrLoad(), { code: "capability_manifest_unapproved" });
  await assert.rejects(f.store({ verify: async () => { throw new NetworkError("network_verification_failed", "Rejected"); } }).createOrLoad(), { code: "network_verification_failed" });
  assert.deepEqual(f.reads, []);
});

test("failed initial verification leaves no wallet or creation binding", async (t) => {
  const f = await fixture(t);
  await assert.rejects(f.store({ verify: async () => { throw new NetworkError("network_verification_failed", "Rejected"); } }).createOrLoad(), { code: "network_verification_failed" });
  assert.deepEqual(await readdir(f.root), []);
  assert.equal(f.values.size, 0);
});

test("incomplete, corrupt and unsupported keystores are preserved with distinct errors", async (t) => {
  const f = await fixture(t);
  await f.store().createOrLoad();
  const path = join(f.root, "wallet", "wallet.json");
  const original = await readFile(path, "utf8");
  for (const [contents, code] of [
    ["{broken", "wallet_recovery_required"],
    [JSON.stringify({ ...JSON.parse(original), schemaVersion: 2 }), "unsupported_wallet_version"],
    [JSON.stringify({ ...JSON.parse(original), owner: "0x0000000000000000000000000000000000000001" }), "keystore_authentication_failed"],
  ]) {
    await writeFile(path, contents);
    await assert.rejects(f.store().createOrLoad(), { code });
    assert.equal(await readFile(path, "utf8"), contents);
  }
  await unlink(path);
  await assert.rejects(f.store().createOrLoad(), { code: "keystore_missing" });
  assert.equal(await exists(path), false);
});

test("missing/disagreeing credentials and lost filesystem state never select a replacement wallet", async (t) => {
  const f = await fixture(t);
  await f.store().createOrLoad();
  const binding = await json(join(f.root, "wallet.binding.json"));
  const names = credentialNames(binding);
  const original = f.values.get(names.committed);
  f.values.set(names.pending, Buffer.alloc(32));
  await assert.rejects(f.store().createOrLoad(), { code: "wallet_recovery_required" });
  f.values.delete(names.pending);
  f.values.delete(names.committed);
  await assert.rejects(f.store().createOrLoad(), { code: "wrapping_key_missing" });
  f.values.set(names.committed, original);
  await rm(f.root, { recursive: true });
  for (const allowFileKey of [false, true]) {
    await assert.rejects(f.store({ allowFileKey }).createOrLoad(), { code: "wallet_recovery_required" });
    assert.equal(await exists(join(f.root, "wallet.binding.json")), false);
    assert.equal(f.values.get(names.committed), original);
  }
});

test("failures at each creation boundary preserve evidence or resume the same wallet", async (t) => {
  const points = ["binding_written", "credential_anchor_written", "pending_credential_written", "staging_created", "file_key_written", "keystore_written", "operations_created", "wallet_authenticated", "wallet_committed", "credential_promoted", "committed_wallet_verified", "pending_credential_removed", "public_cache_written"];
  for (const point of points) await t.test(point, async (t) => {
    const f = await fixture(t, point === "file_key_written");
    let hit = false;
    await assert.rejects(f.store({ checkpoint: async (p) => {
      if (p === point) { hit = true; throw new Error("SECRET_CANARY: must never escape storage errors"); }
    } }).createOrLoad(), (e) => e.code === "wallet_recovery_required" && !e.message.includes("SECRET_CANARY"));
    assert.equal(hit, true);
    const binding = await json(join(f.root, "wallet.binding.json"));
    const directory = await exists(join(f.root, "wallet")) ? join(f.root, "wallet") : join(f.root, `wallet.tmp-${binding.walletId}`);
    const path = join(directory, "wallet.json");
    if (await exists(path)) {
      const before = await readFile(path, "utf8");
      const result = await f.store().createOrLoad();
      assert.equal(result.wallet_id, binding.walletId);
      assert.equal(result.account, JSON.parse(before).account);
      assert.equal(await readFile(join(f.root, "wallet", "wallet.json"), "utf8"), before);
    } else {
      const names = [...f.values.keys()].sort();
      await assert.rejects(f.store().createOrLoad(), { code: "keystore_missing" });
      assert.deepEqual([...f.values.keys()].sort(), names);
    }
    assert.deepEqual(await json(join(f.root, "wallet.binding.json")), binding);
  });
});

test("symlinks/junctions, hard links and permissive POSIX files are rejected", async (t) => {
  const f = await fixture(t, true);
  const destination = join(f.parent, "elsewhere");
  await privateDirectory(destination);
  await symlink(destination, f.root, process.platform === "win32" ? "junction" : "dir");
  await assert.rejects(f.store().createOrLoad(), { code: "wallet_path_unsafe" });
  assert.deepEqual(await readdir(destination), []);
  await unlink(f.root);
  await f.store().createOrLoad();
  const path = join(f.root, "wallet", "wallet.json");
  const alias = join(f.parent, "alias.json");
  await link(path, alias);
  await assert.rejects(f.store().createOrLoad(), { code: "wallet_path_unsafe" });
  await unlink(alias);
  if (process.platform !== "win32") {
    await chmod(path, 0o644);
    await assert.rejects(f.store().createOrLoad(), { code: "wallet_permissions_invalid" });
  }
});

test("a replacement whose temporary copy cannot be written keeps the file and leaves no copy", async t => {
  const f = await fixture(t), path = join(f.root, "journal.json");
  await privateDirectory(f.root);
  await writeNew(path, "saved");
  // Content Node cannot write fails the copy after its file exists, as a full disk does.
  await assert.rejects(replacePrivate(path, 42), { code: "ERR_INVALID_ARG_TYPE" });
  assert.equal(await readFile(path, "utf8"), "saved");
  assert.deepEqual(await readdir(f.root), ["journal.json"]);
});

test("a stale timestamp does not authorize stealing a live process's creation lock", async (t) => {
  const f = await fixture(t);
  await privateDirectory(f.root);
  const lock = await creationLock(f.root);
  try {
    // A lock its owner keeps fresh means another operation is running.
    await assert.rejects(creationLock(f.root, 1), e => e.code === "wallet_locked" && /in progress/.test(e.message));
    const old = new Date(Date.now() - 120_000);
    await utimes(join(f.root, "wallet.create.lock"), old, old);
    // A stale lock whose recorded process still runs (hung, or its PID reused) points to recovery, not to a retry.
    await assert.rejects(creationLock(f.root, 1), e => e.code === "wallet_locked" && /inspect recovery evidence/.test(e.message) && !/retry shortly/.test(e.message));
    await lock.assertOwned();
  } finally { await lock.release(); }
  const path = join(f.root, "wallet.create.lock");
  await writeNew(path, JSON.stringify({ token: randomUUID(), pid: 1, host: "another-host", startedAt: 1 }));
  const old = new Date(Date.now() - 120_000);
  await utimes(path, old, old);
  await assert.rejects(creationLock(f.root, 1), { code: "wallet_recovery_required" });
  assert.equal(await exists(path), true);
});

test("creation lock retries Windows sharing errors during acquisition only on Windows", async t => {
  const f = await fixture(t);
  await privateDirectory(f.root);
  const path = join(f.root, "wallet.create.lock");
  const { open, lstat } = fs;
  let opens = 0, stats = 0;
  const sharingError = (code, syscall) => Object.assign(new Error("Sharing violation"), { code, syscall });
  const openMock = t.mock.method(fs, "open", async (file, flags, ...args) => {
    if (file === path && typeof flags === "number" && (flags & constants.O_EXCL) && ++opens <= 2) {
      throw sharingError(opens === 1 ? "EPERM" : "EBUSY", "open");
    }
    return open(file, flags, ...args);
  });
  const statMock = t.mock.method(fs, "lstat", async (file, ...args) => {
    if (file === path && ++stats === 1) throw sharingError("EPERM", "lstat");
    return lstat(file, ...args);
  });
  syncBuiltinESMExports();
  try {
    if (process.platform === "win32") {
      const lock = await creationLock(f.root);
      await lock.release();
      assert.equal(opens, 3);
      assert.ok(stats >= 2);
    } else {
      await assert.rejects(creationLock(f.root), { code: "EPERM", syscall: "open" });
      assert.equal(opens, 1);
      assert.equal(stats, 0);
    }
  } finally {
    openMock.mock.restore();
    statMock.mock.restore();
    syncBuiltinESMExports();
  }
});

// Each run needs a fresh module, since the host identity is cached per process.
function hostIdentityRun(platform, setup) {
  const url = new URL("../src/wallet/files.ts", import.meta.url).href;
  const script = `
    import cp from "node:child_process"; import fs from "node:fs/promises"; import { promisify } from "node:util"; import { syncBuiltinESMExports } from "node:module";
    Object.defineProperty(process, "platform", { value: ${JSON.stringify(platform)} });
    ${setup}
    syncBuiltinESMExports();
    const { hostIdentity } = await import(${JSON.stringify(url)});
    const results = [];
    for (let i = 0; i < 3; i++) results.push(await hostIdentity().then(id => id, e => e.code + ": " + e.message));
    console.log(JSON.stringify(results));`;
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, ["--import", "tsx", "--input-type=module", "-e", script], { windowsHide: true, stdio: ["ignore", "pipe", "pipe"] });
    let stdout = "", stderr = "";
    child.stdout.on("data", b => { stdout += b; }); child.stderr.on("data", b => { stderr += b; });
    child.on("error", reject);
    child.on("close", code => code === 0 ? resolve(JSON.parse(stdout)) : reject(new Error(stderr)));
  });
}

test("a failed host identity lookup is reported accurately and retried by the next session", async () => {
  const [failed, ...later] = await hostIdentityRun("darwin", `
    let calls = 0;
    const fake = () => { throw new Error("unexpected callback use"); };
    fake[promisify.custom] = async () => { if (++calls === 1) throw new Error("ioreg timed out"); return { stdout: '"IOPlatformUUID" = "PUBLIC-TEST-UUID"' }; };
    cp.execFile = fake;`);
  assert.match(failed, /^host_identity_unavailable: /);
  assert.doesNotMatch(failed, /recovery|evidence/i);
  // The format and value are unchanged, since lock and flight records compare them across releases.
  assert.deepEqual(later, ["darwin:PUBLIC-TEST-UUID", "darwin:PUBLIC-TEST-UUID"]);
});

test("Linux reads /etc/machine-id first and falls back to the D-Bus machine ID", async () => {
  const files = (etc, dbus) => `
    const files = { "/etc/machine-id": ${JSON.stringify(etc)}, "/var/lib/dbus/machine-id": ${JSON.stringify(dbus)} };
    fs.readFile = async path => { if (files[path] === null) throw Object.assign(new Error("missing"), { code: "ENOENT" }); return files[path]; };`;
  assert.deepEqual(await hostIdentityRun("linux", files("etc-id\n", "dbus-id\n")), Array(3).fill("linux:etc-id"));
  assert.deepEqual(await hostIdentityRun("linux", files(null, "dbus-id\n")), Array(3).fill("linux:dbus-id"));
  const [missing] = await hostIdentityRun("linux", files(null, null));
  assert.match(missing, /^host_identity_unavailable: .*machine-id/);
});

test("OS credential calls time out without holding the wallet, and a late write keeps its value", async () => {
  const settle = [];
  const stored = new Map();
  let hangRead = true, hangWrite = true;
  const entry = name => ({
    getSecret: () => hangRead ? new Promise(resolve => settle.push(() => resolve(undefined))) : Promise.resolve(stored.has(name) ? new Uint8Array(stored.get(name)) : undefined),
    // Like a native call, the bytes are read when it finally runs, after the caller has zeroed its buffer.
    setSecret: secret => hangWrite ? new Promise(resolve => settle.push(() => { stored.set(name, Buffer.from(secret)); resolve(); })) : (stored.set(name, Buffer.from(secret)), Promise.resolve()),
    deleteCredential: () => Promise.resolve(stored.delete(name)),
  });
  const store = boundedCredentials(entry, 50);
  const started = Date.now();
  await assert.rejects(store.read("a"), { code: "wallet_locked", message: /did not answer/ });
  assert.ok(Date.now() - started < 5_000);
  // While the earlier native call is outstanding, later calls fail at once instead of interleaving with it.
  await assert.rejects(store.read("a"), { code: "wallet_locked", message: /earlier request/ });
  assert.equal(settle.length, 1);
  settle.shift()(); await new Promise(resolve => setImmediate(resolve));

  // Only the native write hangs, after the existence check has passed.
  hangRead = false;
  const value = Buffer.from("PUBLIC_TEST_CREDENTIAL_VALUE");
  await assert.rejects(store.create("b", value), { code: "wallet_locked", message: /did not answer/ });
  value.fill(0);
  hangWrite = false; settle.shift()(); await new Promise(resolve => setImmediate(resolve));
  assert.equal(stored.get("b").toString(), "PUBLIC_TEST_CREDENTIAL_VALUE");
  await store.remove("b");
  assert.equal(await store.read("b"), undefined);
});

test("OS credential calls started together keep later calls refused until every one settles", async () => {
  const settle = [];
  const store = boundedCredentials(() => ({
    getSecret: () => new Promise(resolve => settle.push(() => resolve(undefined))),
    setSecret: async () => {}, deleteCredential: async () => false,
  }), 50);
  await Promise.all([store.read("a"), store.read("b")].map(call => assert.rejects(call, { code: "wallet_locked", message: /did not answer within/ })));
  settle.pop()(); await new Promise(resolve => setImmediate(resolve));
  await assert.rejects(store.read("a"), { code: "wallet_locked", message: /earlier request/ });
  settle.pop()(); await new Promise(resolve => setImmediate(resolve));
  await assert.rejects(store.read("a"), { code: "wallet_locked", message: /did not answer within/ });
  settle.pop()(); await new Promise(resolve => setImmediate(resolve));
});

/** A store over a fake native entry that answers only after the 50 ms limit, like a prompt answered late. */
async function slowCredentialFixture(t, { getSecret, setSecret }, allowFileKey = false) {
  const parent = await mkdtemp(join(await realpath(tmpdir()), "incentiv-wallet-test-"));
  t.after(() => rm(parent, { recursive: true, force: true }));
  const root = join(parent, "state");
  const credentials = boundedCredentials(name => ({ getSecret: () => getSecret(name), setSecret: (secret) => setSecret(name, secret), deleteCredential: async () => false }), 50);
  return { root, store: () => new WalletStore(MAINNET, { root, allowFileKey, credentials: async () => credentials, lockTimeoutMs: 10_000, verify: async (cfg, wallet) => { if (wallet) assertWalletNetwork(cfg, wallet); } }) };
}
const late = (fn) => new Promise(resolve => setTimeout(() => resolve(fn()), 200));

test("a credential prompt answered late during first creation does not leave a binding without its keystore", async t => {
  const stored = new Map();
  const f = await slowCredentialFixture(t, {
    getSecret: async name => stored.has(name) ? new Uint8Array(stored.get(name)) : undefined,
    setSecret: (name, secret) => { const copy = Buffer.from(secret); return late(() => { stored.set(name, copy); }); },
  });
  const first = await f.store().createOrLoad().catch(error => error);
  // Only the promotion after the commit is bounded; it is safe to repeat, and the next session completes it.
  if (!first.account) assert.equal(first.code, "wallet_locked");
  await new Promise(resolve => setTimeout(resolve, 300));
  const second = await f.store().createOrLoad();
  assert.match(second.account, /^0x[0-9a-fA-F]{40}$/);
  if (first.account) assert.equal(second.account, first.account);
});

test("file-key creation does not treat an unanswered OS prompt as an unavailable service", async t => {
  const f = await slowCredentialFixture(t, {
    getSecret: name => late(() => name === "wallet-binding-v1" ? new Uint8Array(Buffer.from("{}")) : undefined),
    setSecret: async () => {},
  }, true);
  await assert.rejects(f.store().createOrLoad(), { code: "wallet_locked", message: /did not answer/ });
  await new Promise(resolve => setTimeout(resolve, 300));
  assert.deepEqual(await readdir(f.root).catch(() => []), []);
});

test("wallet commits retry Windows rename sharing errors with a bounded backoff", async t => {
  const f = await fixture(t);
  const wallet = join(f.root, "wallet");
  const { rename } = fs;
  const windows = process.platform === "win32";
  const sharingErrors = ["EPERM", "EACCES", "EBUSY"];
  const attempts = new Map();
  let persistentError;
  const renameMock = t.mock.method(fs, "rename", async (source, destination) => {
    const count = (attempts.get(destination) ?? 0) + 1;
    attempts.set(destination, count);
    const code = persistentError ?? sharingErrors[count - 1];
    if (code) throw Object.assign(new Error("Injected rename error"), { code });
    return rename(source, destination);
  });
  syncBuiltinESMExports();
  try {
    if (windows) {
      await f.store().createOrLoad();
      assert.equal(attempts.get(wallet), 4);
      assert.equal(attempts.get(join(wallet, "public.json")), 4);
    } else {
      await assert.rejects(f.store().createOrLoad(), { code: "wallet_recovery_required" });
      assert.equal(attempts.get(wallet), 1);
      assert.equal(await exists(wallet), false);
    }

    const path = join(f.root, "journal.json");
    await writeNew(path, "original");
    for (const code of ["ENOENT", "EBUSY"]) {
      persistentError = code;
      attempts.delete(path);
      await assert.rejects(replacePrivate(path, "replacement"), { code });
      assert.equal(attempts.get(path), windows && code === "EBUSY" ? 6 : 1);
      assert.equal(await readFile(path, "utf8"), "original");
    }

    persistentError = "EPERM";
    attempts.delete(path);
    const ownershipLost = new WalletError("wallet_recovery_required", "Creation lock ownership was lost");
    let checks = 0;
    await assert.rejects(replacePrivate(path, "replacement", {
      beforeRetry: async () => { checks++; throw ownershipLost; },
    }), windows ? ownershipLost : { code: "EPERM" });
    assert.equal(checks, windows ? 1 : 0);
    assert.equal(attempts.get(path), 1);
    assert.equal(await readFile(path, "utf8"), "original");

    // A sharing error from the last ownership check does not hide the rename's own failure.
    attempts.delete(path);
    checks = 0;
    await assert.rejects(replacePrivate(path, "replacement", {
      beforeRetry: async () => {
        if (++checks === 5) throw Object.assign(new Error("Sharing error checking the lock"), { code: "EBUSY" });
      },
    }), { code: "EPERM", message: "Injected rename error" });
    assert.equal(checks, windows ? 5 : 0);
    assert.equal(attempts.get(path), windows ? 5 : 1);
    assert.equal(await readFile(path, "utf8"), "original");

    persistentError = undefined;
    attempts.delete(path);
    checks = 0;
    const replace = () => replacePrivate(path, "replacement", {
      beforeRetry: async () => {
        if (++checks === 1) {
          assert.equal(attempts.get(path), 1);
          throw Object.assign(new Error("Sharing error checking the lock"), { code: "EACCES" });
        }
        if (checks === 2) assert.equal(attempts.get(path), 1);
      },
    });
    if (windows) {
      await replace();
      assert.equal(attempts.get(path), 4);
      assert.equal(checks, 4);
    } else {
      await assert.rejects(replace(), { code: "EPERM" });
      assert.equal(attempts.get(path), 1);
      assert.equal(checks, 0);
    }
    assert.equal(await readFile(path, "utf8"), windows ? "replacement" : "original");
  } finally {
    renameMock.mock.restore();
    syncBuiltinESMExports();
  }
});

function worker(root, crashAt = "") {
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, ["--import", "tsx", fileURLToPath(new URL("../scripts/wallet-test-worker.mjs", import.meta.url)), root, crashAt], { windowsHide: true, stdio: ["ignore", "pipe", "pipe"] });
    let stdout = "", stderr = "";
    child.stdout.on("data", (b) => { stdout += b; }); child.stderr.on("data", (b) => { stderr += b; });
    const timeout = setTimeout(() => child.kill(), 90_000);
    child.on("error", (e) => { clearTimeout(timeout); reject(e); });
    child.on("close", (code) => { clearTimeout(timeout); resolve({ code, stdout, stderr }); });
  });
}

test("concurrent processes converge on one wallet; a crashed creator resumes the same encrypted file", async (t) => {
  const f = await fixture(t, true);
  const results = await Promise.all([worker(f.root), worker(f.root)]);
  for (const r of results) assert.equal(r.code, 0, r.stderr);
  assert.deepEqual(JSON.parse(results[0].stdout), JSON.parse(results[1].stdout));
  const crash = await fixture(t, true);
  const result = await worker(crash.root, "keystore_written");
  assert.equal(result.code, 73, result.stderr);
  const binding = await json(join(crash.root, "wallet.binding.json"));
  const original = await readFile(join(crash.root, `wallet.tmp-${binding.walletId}`, "wallet.json"), "utf8");
  const old = new Date(Date.now() - 120_000);
  await utimes(join(crash.root, "wallet.create.lock"), old, old);
  const recovered = await crash.store().createOrLoad();
  assert.equal(recovered.account, JSON.parse(original).account);
  assert.equal(await readFile(join(crash.root, "wallet", "wallet.json"), "utf8"), original);
});

test("emergency disable survives a concurrent journal rename", async t => {
  const f = await fixture(t);
  const store = f.store();
  await store.createOrLoad();
  const operations = join(f.root, "wallet", "operations");
  const temporary = join(operations, `.commit-${randomUUID()}.tmp`);
  await writeNew(temporary, "in flight");
  const journal = join(operations, "journal.json");
  const marker = join(f.root, "wallet", "disabled");
  const { readdir, rename } = fs;
  // Commit during enumeration on the old path, or just before publication on the new one.
  const commit = async () => { if (await exists(temporary)) await rename(temporary, journal); };
  const listing = t.mock.method(fs, "readdir", async (path, ...options) => {
    const entries = await readdir(path, ...options);
    if (path === operations) await commit();
    return entries;
  });
  const publishing = t.mock.method(fs, "rename", async (from, to) => {
    if (to === marker) await commit();
    return rename(from, to);
  });
  syncBuiltinESMExports();
  try {
    await store.disable();
    assert.equal(await exists(marker), true);
    assert.equal(await readFile(journal, "utf8"), "in flight");
  } finally {
    listing.mock.restore();
    publishing.mock.restore();
    syncBuiltinESMExports();
  }
});

test("emergency disable still rejects unsafe directories and linked marker destinations", async t => {
  const f = await fixture(t);
  await f.store().createOrLoad();
  const directory = join(f.root, "wallet");
  const external = join(f.parent, "other");
  await writeNew(external, "unchanged");
  for (const name of ["disabled", "disabled.pending"]) {
    const marker = join(directory, name);
    await link(external, marker);
    await assert.rejects(f.store().disable(), { code: "wallet_path_unsafe" });
    assert.equal(await readFile(external, "utf8"), "unchanged");
    const other = join(directory, name === "disabled" ? "disabled.pending" : "disabled");
    assert.equal(await exists(other), true);
    await unlink(other);
    await unlink(marker);
  }
  if (process.platform !== "win32") {
    await chmod(directory, 0o755);
    await assert.rejects(f.store().disable(), { code: "wallet_permissions_invalid" });
  }
});

test("a wallet session tolerates an emergency disable publishing its marker during the tree check", async t => {
  const f = await fixture(t);
  const store = f.store();
  await store.createOrLoad();
  const directory = join(f.root, "wallet");
  const { readdir } = fs;
  let published = false;
  // Capture the listing before publication without polling for a short-lived file.
  const temporary = join(directory, `.commit-${randomUUID()}.tmp`);
  await writeNew(temporary, randomUUID());
  const listing = t.mock.method(fs, "readdir", async (path, ...options) => {
    if (path === directory && !published) {
      const entries = await readdir(path, ...options);
      await fs.rename(temporary, join(directory, "disabled"));
      published = true;
      return entries;
    }
    return readdir(path, ...options);
  });
  syncBuiltinESMExports();
  try {
    assert.equal(await store.session(s => s.disabled()), true);
    assert.ok(published);
  } finally {
    listing.mock.restore();
    syncBuiltinESMExports();
  }
});

test("tree verification still fails if a non-temporary wallet file disappears", async t => {
  const f = await fixture(t);
  await f.store().createOrLoad();
  const directory = join(f.root, "wallet");
  const { readdir } = fs;
  const listing = t.mock.method(fs, "readdir", async (path, ...options) => {
    const entries = await readdir(path, ...options);
    if (path === directory) await unlink(join(directory, "wallet.json"));
    return entries;
  });
  syncBuiltinESMExports();
  try {
    await assert.rejects(verifyTree(directory), { code: "ENOENT" });
  } finally {
    listing.mock.restore();
    syncBuiltinESMExports();
  }
});

test("credential reads copy and wipe both keyring byte formats and accept both missing values", async () => {
  for (const value of [new Uint8Array([7, 255]), [7, 255], undefined, null]) {
    const store = boundedCredentials(() => ({ getSecret: async () => value }));
    const bytes = await store.read("test");
    if (value == null) assert.equal(bytes, undefined);
    else {
      assert.deepEqual(bytes, Buffer.from([7, 255]));
      assert.deepEqual([...value], [0, 0]);
      bytes.fill(0);
    }
  }
});
