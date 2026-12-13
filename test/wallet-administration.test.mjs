import { readdir, rename, writeFile } from "node:fs/promises";
import assert from "node:assert/strict";
import test from "node:test";
import { randomUUID } from "node:crypto";
import fs, { readFile, rm } from "node:fs/promises";
import { syncBuiltinESMExports } from "node:module";
import { join } from "node:path";
import { MAINNET, canonicalJson, configurationId, withoutAgentRegistry } from "../src/config.ts";
import { WalletStore, credentialNames } from "../src/wallet/store.ts";
import { approveCapabilities, reviewCapabilities } from "../src/wallet/capabilities.ts";
import { digest, Journal } from "../src/wallet/journal.ts";
import { backupWallet, restoreWallet } from "../src/wallet/backup.ts";
import { exists, MAX_WALLET_JSON_BYTES, privateDirectory, writeNew } from "../src/wallet/files.ts";
import { fixture, args, password, limits } from "../scripts/wallet-pipeline-fixture.mjs";

function proposed() {
  const config = structuredClone(MAINNET);
  config.manifest.contracts.swapRouter.codeHash = `0x${"12".repeat(32)}`;
  config.manifest.manifestId = configurationId(config.manifest, "manifestId");
  return config;
}

test("capability approval preserves identity, ledger and request IDs, cancels unsigned approvals and requires policy review", async t => {
  const f = await fixture(t), id = randomUUID();
  await f.service.send("transfer", args(id));
  f.setReceipt({ success: true, actualGasCost: 200n, transactionHash: `0x${"33".repeat(32)}` });
  await f.service.operation(id);
  const pending = randomUUID();
  await f.service.send("transfer", { ...args(pending), amount: "0.00000000000002" });
  const scopes = [];
  const before = await f.store.createOrLoad(), config = proposed(), store = new WalletStore(config, { ...f.deps, verify: async (...input) => { scopes.push(input[2] ?? "local"); await f.deps.verify(...input); } });
  await assert.rejects(store.createOrLoad(), { code: "capability_manifest_unapproved" });
  const review = await reviewCapabilities(store, MAINNET, config);
  await assert.rejects(approveCapabilities(store, MAINNET, config, Buffer.from("wrong password"), digest(review)), { code: "policy_denied" });
  await assert.rejects(approveCapabilities(store, MAINNET, config, password, digest({ stale: true })), { code: "policy_denied" });
  const result = await approveCapabilities(store, MAINNET, config, password, digest(review));
  assert.equal(result.account, before.account); assert.equal(result.owner, before.owner);
  assert.equal(result.wallet_id, before.wallet_id); assert.equal(result.manifest_id, config.manifest.manifestId);
  assert.equal(result.policy.enabled, false);
  assert.deepEqual(scopes, ["local", "capability", "capability", "capability", "capability"]);
  await store.session(async s => {
    const journal = await Journal.open(s);
    assert.deepEqual(journal.used(), { native: "1200" });
    assert.equal(journal.data.records[0].requestId, id);
    assert.equal(journal.data.records[0].manifestId, MAINNET.manifest.manifestId);
    assert.equal(journal.data.records[1].status, "cancelled");
    const record = await journal.create(randomUUID(), journal.data.records[0].intent);
    assert.equal(record.manifestId, config.manifest.manifestId);
    await journal.transition(record, "failed");
  });
  await assert.rejects(f.store.createOrLoad(), { code: "capability_manifest_unapproved" });
  const freshReview = await reviewCapabilities(store, MAINNET, config);
  assert.equal((await approveCapabilities(store, MAINNET, config, password, digest(freshReview))).approval, "already_current");
  const out = join(f.parent, "capability-backup.json");
  await backupWallet(config, store, out, password, password);
  const restored = new WalletStore(config, { ...f.deps, root: join(f.parent, "restored") });
  assert.equal((await restoreWallet(config, restored, out, password)).account, before.account);
  await restored.session(async s => assert.deepEqual((await Journal.open(s)).used(), { native: "1200" }));
});

test("capability changes reject pending signatures, mismatched reviewed configuration and network changes", async t => {
  const f = await fixture(t), config = proposed();
  await f.service.send("transfer", args(randomUUID()));
  const store = new WalletStore(config, f.deps), review = await reviewCapabilities(store, MAINNET, config);
  await assert.rejects(approveCapabilities(store, MAINNET, config, password, digest(review)), { code: "operation_pending" });
  await assert.rejects(reviewCapabilities(store, MAINNET, MAINNET), { code: "policy_denied" });
  const other = structuredClone(config);
  other.identity.genesisHash = `0x${"34".repeat(32)}`;
  other.identity.networkId = configurationId(other.identity, "networkId");
  other.manifest.networkId = other.identity.networkId;
  other.manifest.manifestId = configurationId(other.manifest, "manifestId");
  await assert.rejects(reviewCapabilities(new WalletStore(other, f.deps), MAINNET, other), { code: "wallet_network_mismatch" });
});

test("a wallet approved under a remote chain named incentiv settles its operations and approves the renamed configuration", async t => {
  // Earlier releases accepted the name. Only the public tools refuse it, so the wallet CLI still loads such a configuration.
  const legacy = structuredClone(MAINNET), { bridge } = legacy.manifest;
  bridge.remoteChains.incentiv = bridge.remoteChains.base; delete bridge.remoteChains.base;
  legacy.endpoints.remoteChains.incentiv = legacy.endpoints.remoteChains.base; delete legacy.endpoints.remoteChains.base;
  for (const route of bridge.routes) if (route.remoteChain === "base") route.remoteChain = "incentiv";
  legacy.manifest.manifestId = configurationId(legacy.manifest, "manifestId");
  const f = await fixture(t, { config: legacy }), before = await f.store.createOrLoad(), store = new WalletStore(MAINNET, f.deps), id = randomUUID();
  await f.service.send("transfer", args(id));
  await assert.rejects(store.createOrLoad(), { code: "capability_manifest_unapproved" });
  await assert.rejects(approveCapabilities(store, legacy, MAINNET, password, digest(await reviewCapabilities(store, legacy, MAINNET))), { code: "operation_pending" });
  f.setReceipt({ success: true, actualGasCost: 200n, transactionHash: `0x${"33".repeat(32)}` });
  assert.equal((await f.service.operation(id)).status, "confirmed");
  const result = await approveCapabilities(store, legacy, MAINNET, password, digest(await reviewCapabilities(store, legacy, MAINNET)));
  assert.equal(result.account, before.account); assert.equal(result.manifest_id, MAINNET.manifest.manifestId);
});

test("capability approval recovers at each durable boundary without replacing the wallet", async t => {
  for (const point of ["capability_journal_committed", "capability_envelope_committed"]) await t.test(point, async t => {
    const f = await fixture(t), before = await f.store.createOrLoad(), config = proposed();
    const crashed = new WalletStore(config, { ...f.deps, checkpoint: async name => { if (name === point) throw new Error("injected interruption"); } });
    const review = await reviewCapabilities(crashed, MAINNET, config);
    await assert.rejects(approveCapabilities(crashed, MAINNET, config, password, digest(review)));
    const store = new WalletStore(config, f.deps), next = await reviewCapabilities(store, MAINNET, config);
    const result = await approveCapabilities(store, MAINNET, config, password, digest(next));
    assert.equal(result.account, before.account); assert.equal(result.policy.enabled, false);
    await store.session(s => Journal.open(s));
  });
});

async function creation(t, point, file = false) {
  const f = await fixture(t, { existing: true }), values = new Map();
  const credentials = {
    read: async name => values.has(name) ? Buffer.from(values.get(name)) : undefined,
    create: async (name, value) => { assert.equal(values.has(name), false); values.set(name, Buffer.from(value)); },
    remove: async name => { values.get(name)?.fill(0); values.delete(name); },
  };
  t.after(() => { for (const value of values.values()) value.fill(0); });
  const deps = { ...f.deps, allowFileKey: file, credentials: async () => credentials };
  const store = new WalletStore(MAINNET, deps);
  const interrupted = new WalletStore(MAINNET, { ...deps, checkpoint: async name => { if (name === point) throw new Error("interrupted creation"); } });
  return { ...f, store, deps, values, interrupted };
}

test("oversized registry approval leaves pending reviews and the authenticated journal intact", async t => {
  const previous = withoutAgentRegistry(MAINNET);
  const f = await fixture(t, { config: previous });
  const prefix = "https://example.org/";
  const size = await f.store.session(async ({ envelope }) => Buffer.byteLength(canonicalJson({
    ...envelope, policy: { ...envelope.policy, restored: false, limits: { ...limits, independentRpcOrigins: [prefix] } },
  })));
  // Leave room for restore flags and OS credentials, but not a new registryFreeManifestId.
  const large = { ...limits, independentRpcOrigins: [prefix + "a".repeat(MAX_WALLET_JSON_BYTES - size - 32)] };
  await f.service.configure(large, password, true, digest([]));
  const id = randomUUID();
  assert.equal((await f.service.send("transfer", { ...args(id), amount: "0.00000000000002" })).status, "approval_required");
  const store = f.store.withConfig(MAINNET);
  const review = await reviewCapabilities(store, previous, MAINNET);
  const journal = join(f.root, "wallet", "operations", "journal.json");
  const before = await readFile(journal);
  await assert.rejects(approveCapabilities(store, previous, MAINNET, password, digest(review)), { code: "validation_failed" });
  assert.equal(before.equals(await readFile(journal)), true);
  assert.deepEqual(await reviewCapabilities(store, previous, MAINNET), review);
});

test("the largest accepted file-key policy can be backed up and restored into OS credentials", async t => {
  const template = await fixture(t), source = await fixture(t, { existing: true });
  // Size the policy in bytes without depending on the current network metadata length.
  const prefix = "https://example.org/";
  const remaining = await template.store.session(async ({ envelope }) => {
    const policy = { ...envelope.policy, enabled: false, restored: false, limits: { ...limits, independentRpcOrigins: [prefix] } };
    const keyStorage = { ...envelope.keyStorage, kind: "credential-store" };
    return MAX_WALLET_JSON_BYTES - Buffer.byteLength(canonicalJson({ ...envelope, policy, keyStorage }));
  });
  const sized = extra => ({ ...limits, independentRpcOrigins: [prefix + "a".repeat(remaining + extra)] });
  const refusal = { code: "validation_failed", message: /64 KiB/ };
  await assert.rejects(source.store.initialize(sized(1), password), refusal);
  const wallet = await source.store.initialize(sized(0), password);
  const out = join(source.parent, "backup.json");
  await assert.rejects(backupWallet(MAINNET, source.store, out, password, password, sized(1)), refusal);
  assert.equal(await exists(out), false);
  await backupWallet(MAINNET, source.store, out, password, password);
  const destination = await creation(t);
  const restored = await restoreWallet(MAINNET, destination.store, out, password);
  assert.equal(restored.account, wallet.account);
  assert.equal(restored.storage, "credential-store");
  assert.equal(restored.policy.enabled, false);
  assert.deepEqual(restored.policy.limits, wallet.policy.limits);
  assert.equal((await destination.store.createOrLoad()).account, wallet.account);
});

test("a backup on media without owner-only permissions is verified like a restore", async t => {
  const f = await fixture(t), out = join(f.parent, "backup.json");
  // exFAT, FAT and SMB mounts report every file as 0777 and ignore chmod; restore accepts such a file.
  const { lstat } = fs;
  const mock = t.mock.method(fs, "lstat", async (path, ...rest) => {
    const found = await lstat(path, ...rest);
    if (path === out) found.mode |= 0o777;
    return found;
  });
  syncBuiltinESMExports();
  try { await backupWallet(MAINNET, f.store, out, password, password); }
  finally { mock.mock.restore(); syncBuiltinESMExports(); }
  const destination = await fixture(t, { existing: true });
  assert.equal((await restoreWallet(MAINNET, destination.store, out, password)).account, (await f.store.createOrLoad()).account);
});

test("a backup that fails verification after it is written is removed", async t => {
  const f = await fixture(t), out = join(f.parent, "backup.json");
  const { stat } = fs;
  // Report the written file as oversized, so the restore read path rejects it.
  const mock = t.mock.method(fs, "stat", async (path, ...rest) => {
    const found = await stat(path, ...rest);
    if (path === out) found.size = 25 * 1024 * 1024;
    return found;
  });
  syncBuiltinESMExports();
  try { await assert.rejects(backupWallet(MAINNET, f.store, out, password, password), { code: "backup_authentication_failed" }); }
  finally { mock.mock.restore(); syncBuiltinESMExports(); }
  assert.equal(await exists(out), false);
});

test("a legacy wallet at the read limit cannot produce a verified but unrestorable backup", async t => {
  const f = await fixture(t), out = join(f.parent, "backup.json");
  await f.store.session(async s => {
    const prefix = "https://example.org/";
    const policy = { ...s.envelope.policy, enabled: false, limits: { ...limits, independentRpcOrigins: [prefix] } };
    const size = Buffer.byteLength(canonicalJson({ ...s.envelope, policy }));
    policy.limits.independentRpcOrigins[0] += "a".repeat(MAX_WALLET_JSON_BYTES - size);
    await s.savePolicy(policy);
  });
  await assert.rejects(backupWallet(MAINNET, f.store, out, password, password), { code: "validation_failed", message: /64 KiB/ });
  assert.equal(await exists(out), false);
  assert.equal((await f.store.createOrLoad()).policy.enabled, false);
});

test("interactive initialization establishes disabled policy, authenticated recovery and permanent commit evidence", async t => {
  const f = await creation(t);
  const wallet = await f.store.initialize(limits, password);
  assert.equal(wallet.policy.configured, true); assert.equal(wallet.policy.enabled, false);
  await f.store.session(async s => assert.equal((await Journal.open(s)).data.records.length, 0));
  assert.equal(await exists(join(f.root, "wallet.commit.json")), true);
  assert.ok([...f.values.keys()].some(name => name.startsWith("commit:")));
  await assert.rejects(f.store.reviewOrphan(), { code: "wallet_recovery_required" });
  await assert.rejects(f.store.initialize(limits, password), { code: "wallet_recovery_required" });
});

test("authenticated recovery discards only provably uncommitted incomplete attempts", async t => {
  for (const point of ["binding_written", "credential_anchor_written", "pending_credential_written", "staging_created", "file_key_written"]) await t.test(point, async t => {
    const f = await creation(t, point, point === "file_key_written");
    await assert.rejects(f.interrupted.initialize(limits, password));
    const review = await f.store.reviewOrphan();
    await assert.rejects(f.store.recoverOrphan(Buffer.from("incorrect password"), review.review_digest), { code: "policy_denied" });
    await assert.rejects(f.store.recoverOrphan(password, "stale review"), { code: "policy_denied" });
    assert.equal((await f.store.recoverOrphan(password, review.review_digest)).status, "orphan_discarded");
    assert.equal(await exists(join(f.root, "wallet.binding.json")), false); assert.equal(f.values.size, 0);
    const wallet = await f.store.initialize(limits, password); assert.notEqual(wallet.wallet_id, review.wallet_id);
  });
});

test("recovery preserves complete staged wallets and resumes their original owner", async t => {
  const f = await creation(t, "keystore_written");
  await assert.rejects(f.interrupted.initialize(limits, password));
  const binding = JSON.parse(await readFile(join(f.root, "wallet.binding.json"), "utf8"));
  const staged = JSON.parse(await readFile(join(f.root, `wallet.tmp-${binding.walletId}`, "wallet.json"), "utf8"));
  await assert.rejects(f.store.reviewOrphan(), { code: "wallet_recovery_required" });
  const loaded = await f.store.createOrLoad(); assert.equal(loaded.owner, staged.owner);
  await f.store.session(s => Journal.open(s));
});

test("lost committed filesystem evidence cannot turn into an authenticated orphan", async t => {
  const f = await creation(t);
  await f.store.initialize(limits, password);
  const binding = JSON.parse(await readFile(join(f.root, "wallet.binding.json"), "utf8"));
  await rm(join(f.root, "wallet"), { recursive: true });
  await rm(join(f.root, "wallet.commit.json"));
  // Even losing the ordinary committed credential leaves the independent barrier.
  f.values.delete(credentialNames(binding).committed);
  await assert.rejects(f.store.reviewOrphan(), { code: "wallet_recovery_required" });
  assert.equal(await exists(join(f.root, "wallet.binding.json")), true);
});

test("interrupted orphan cleanup remains authenticated and retryable", async t => {
  const f = await creation(t, "pending_credential_written");
  await assert.rejects(f.interrupted.initialize(limits, password));
  const review = await f.store.reviewOrphan();
  const crashing = new WalletStore(MAINNET, { ...f.deps, checkpoint: async point => { if (point === "orphan_pending_removed") throw new Error("interruption"); } });
  await assert.rejects(crashing.recoverOrphan(password, review.review_digest));
  const retry = await f.store.reviewOrphan();
  assert.equal((await f.store.recoverOrphan(password, retry.review_digest)).status, "orphan_discarded");
});

test("legacy creation orphans cannot be deleted without authenticated proof", async t => {
  const f = await creation(t, "pending_credential_written");
  await assert.rejects(f.interrupted.createOrLoad());
  await assert.rejects(f.store.reviewOrphan(), { code: "wallet_recovery_required" });
  assert.ok(f.values.size > 0);
});

test("a restore interrupted at the keystore write resumes with reviewed limits, stop and original history", async t => {
  const source = await fixture(t), id = randomUUID(), out = join(source.parent, "reviewed.json");
  await source.service.send("transfer", args(id));
  source.setReceipt({ success: true, actualGasCost: 200n, transactionHash: `0x${"33".repeat(32)}` });
  await source.service.operation(id);
  const reviewed = { ...limits, maxSlippageBps: 20 };
  await backupWallet(MAINNET, source.store, out, password, password, reviewed);
  const destination = await creation(t, "keystore_written");
  await assert.rejects(restoreWallet(MAINNET, destination.interrupted, out, password), { code: "wallet_recovery_required" });
  const wallet = await destination.store.createOrLoad();
  assert.equal(wallet.account, (await source.store.createOrLoad()).account);
  assert.deepEqual(wallet.policy.limits, reviewed);
  assert.equal(wallet.policy.enabled, false);
  await destination.store.session(async session => {
    assert.equal(await session.disabled(), true);
    const journal = await Journal.open(session);
    assert.equal(journal.data.records[0].requestId, id);
    assert.deepEqual(journal.used(), { native: "1200" });
  });
});

test("resume refuses to promote an incomplete staged restore with missing history", async t => {
  const source = await fixture(t), out = join(source.parent, "backup.json");
  await backupWallet(MAINNET, source.store, out, password, password);
  const destination = await creation(t, "operations_created", true);
  await assert.rejects(restoreWallet(MAINNET, destination.interrupted, out, password), { code: "wallet_recovery_required" });
  const staged = join(destination.root, `wallet.tmp-${(await source.store.createOrLoad()).wallet_id}`);
  await rm(join(staged, "operations", "journal.json"));
  await assert.rejects(destination.store.createOrLoad(), { code: "wallet_recovery_required" });
  await assert.rejects(restoreWallet(MAINNET, destination.store, out, password), e => e.code === "wallet_recovery_required" && !/create_agent_wallet/.test(e.message));
  assert.equal(await exists(join(staged, "wallet.json")), true);
  assert.equal(await exists(join(destination.root, "wallet")), false);
});

async function restoredHistory(t, destination, source, out, id) {
  const wallet = await restoreWallet(MAINNET, destination.store, out, password);
  assert.equal(wallet.account, (await source.store.createOrLoad()).account);
  const binding = JSON.parse(await readFile(join(destination.root, "wallet.binding.json"), "utf8"));
  assert.deepEqual([...destination.values.keys()].sort(), binding.storage === "file" ? [] : ["wallet-binding-v1", credentialNames(binding).committed].sort());
  await destination.store.session(async session => {
    assert.equal(await session.disabled(), true);
    assert.equal((await Journal.open(session)).data.records[0].requestId, id);
  });
}
const tree = async root => Object.fromEntries(await Promise.all((await readdir(root, { recursive: true })).sort().map(async name => [name, await readFile(join(root, name)).catch(() => "dir")])));
async function sentBackup(t) {
  const source = await fixture(t), id = randomUUID(), out = join(source.parent, "backup.json");
  await source.service.send("transfer", args(id));
  source.setReceipt({ success: true, actualGasCost: 200n, transactionHash: `0x${"33".repeat(32)}` });
  await source.service.operation(id);
  await backupWallet(MAINNET, source.store, out, password, password);
  return { source, id, out };
}

test("an interrupted restore is never committed without its history and is either retried or finished", async t => {
  const points = ["binding_written", "credential_anchor_written", "pending_credential_written", "staging_created", "file_key_written", "restore_operations_created", "restore_stop_written", "restore_history_written", "keystore_written", "operations_created"];
  for (const file of [false, true]) for (const point of points) {
    if (file ? point.startsWith("credential_") || point.startsWith("pending_") : point === "file_key_written") continue;
    await t.test(`${file ? "file" : "os"}:${point}`, async t => {
      const { source, id, out } = await sentBackup(t);
      const destination = await creation(t, point, file);
      await assert.rejects(restoreWallet(MAINNET, destination.interrupted, out, password), { code: "wallet_recovery_required" });
      const staged = join(destination.root, `wallet.tmp-${(await source.store.createOrLoad()).wallet_id}`);
      if (!await exists(join(staged, "wallet.json"))) {
        await assert.rejects(destination.store.createOrLoad(), { code: "keystore_missing", message: /wallet restore/ });
        if (file && point === "binding_written") {
          // A file binding without staging looks like a committed wallet whose directory is missing, so it is kept.
          const files = await tree(destination.root);
          await assert.rejects(restoreWallet(MAINNET, destination.store, out, password), { code: "wallet_recovery_required", message: /move wallet\.binding\.json/ });
          assert.deepEqual(await tree(destination.root), files);
          // Following the guidance: this profile never committed, so moving the binding aside lets the restore run.
          await rename(join(destination.root, "wallet.binding.json"), join(destination.parent, "wallet.binding.aside.json"));
          return restoredHistory(t, destination, source, out, id);
        }
        assert.equal(await exists(join(destination.root, "wallet")), false);
        return restoredHistory(t, destination, source, out, id);
      }
      // A staged keystore follows its stop and history: restoring again, perhaps from an older backup, must not discard it.
      const files = await tree(destination.root), values = [...destination.values.keys()].sort();
      await assert.rejects(restoreWallet(MAINNET, destination.store, out, password), { code: "wallet_recovery_required", message: /create_agent_wallet/ });
      assert.deepEqual(await tree(destination.root), files); assert.deepEqual([...destination.values.keys()].sort(), values);
      assert.equal((await destination.store.createOrLoad()).account, (await source.store.createOrLoad()).account);
      await destination.store.session(async session => {
        assert.equal(await session.disabled(), true);
        assert.equal((await Journal.open(session)).data.records[0].requestId, id);
      });
    });
  }
});

test("a restore whose history write fails leaves a retryable staging, never a wallet without history", async t => {
  const { source, id, out } = await sentBackup(t);
  const destination = await creation(t);
  const snapshot = await source.store.session(async s => ({ envelope: structuredClone(s.envelope), wrappingKey: Buffer.from(s.wrappingKey) }));
  const enospc = async () => { throw Object.assign(new Error("simulated ENOSPC"), { code: "ENOSPC" }); };
  await assert.rejects(destination.store.restore({ ...snapshot, initialize: enospc }), { code: "wallet_recovery_required" });
  await assert.rejects(destination.store.createOrLoad(), { code: "keystore_missing" });
  assert.equal(await exists(join(destination.root, "wallet")), false);
  await restoredHistory(t, destination, source, out, id);
});

test("interrupted cleanup of an interrupted restore stays retryable", async t => {
  // A file binding without staging is kept, so file mode must remove the empty staging directory after the binding.
  for (const file of [false, true]) for (const point of ["interrupted_restore_found", "interrupted_restore_credential_removed", "interrupted_restore_staging_emptied", "interrupted_restore_anchor_removed", "interrupted_restore_binding_removed"]) await t.test(`${file ? "file" : "os"}:${point}`, async t => {
    const { source, id, out } = await sentBackup(t);
    const destination = await creation(t, "restore_history_written", file);
    await assert.rejects(restoreWallet(MAINNET, destination.interrupted, out, password));
    const crashing = new WalletStore(MAINNET, { ...destination.deps, checkpoint: async name => { if (name === point) throw new Error("interrupted cleanup"); } });
    await assert.rejects(restoreWallet(MAINNET, crashing, out, password), { code: "wallet_recovery_required" });
    assert.equal(await exists(join(destination.root, "wallet")), false);
    await restoredHistory(t, destination, source, out, id);
  });
});

test("a restore never discards committed wallets, recoverable initializations, other keystores or unknown evidence", async t => {
  const { source, out } = await sentBackup(t);
  const walletId = (await source.store.createOrLoad()).wallet_id;
  const refused = async (destination, check) => {
    const files = await tree(destination.root), values = [...destination.values.keys()].sort();
    await assert.rejects(restoreWallet(MAINNET, destination.store, out, password), { code: "wallet_recovery_required" });
    assert.deepEqual(await tree(destination.root), files); assert.deepEqual([...destination.values.keys()].sort(), values);
    await check?.();
  };
  // Keyless staging must also survive a retry with an unrelated backup.
  const alternate = await sentBackup(t);
  for (const file of [false, true]) {
    const partial = await creation(t, "restore_history_written", file);
    await assert.rejects(restoreWallet(MAINNET, partial.interrupted, alternate.out, password));
    await refused(partial);
    const restored = await restoreWallet(MAINNET, partial.store, alternate.out, password);
    assert.equal(restored.account, (await alternate.source.store.createOrLoad()).account);
  }
  // A committed restore of the same wallet.
  const committed = await creation(t);
  await restoreWallet(MAINNET, committed.store, out, password);
  await refused(committed);
  // A committed file-mode wallet whose directory is missing leaves only its binding.
  const lost = await creation(t, undefined, true);
  await restoreWallet(MAINNET, lost.store, out, password);
  await rm(join(lost.root, "wallet"), { recursive: true });
  await refused(lost);
  await assert.rejects(restoreWallet(MAINNET, lost.store, out, password), { message: /Put that subdirectory back/ });
  // A staged keystore that cannot be read is not sent to create_agent_wallet.
  const truncated = await creation(t, "keystore_written");
  await assert.rejects(restoreWallet(MAINNET, truncated.interrupted, out, password));
  await writeFile(join(truncated.root, `wallet.tmp-${walletId}`, "wallet.json"), "{");
  const files = await tree(truncated.root);
  await assert.rejects(restoreWallet(MAINNET, truncated.store, out, password), e => e.code === "wallet_recovery_required" && !/create_agent_wallet/.test(e.message));
  assert.deepEqual(await tree(truncated.root), files);
  // A committed wallet whose staging reappeared beside it.
  const both = await creation(t, "keystore_written");
  await assert.rejects(restoreWallet(MAINNET, both.interrupted, out, password));
  await rm(join(both.root, `wallet.tmp-${walletId}`, "wallet.json"));
  // Use the wallet helper so Windows fixtures also get owner-only ACLs before restore checks the tree.
  await privateDirectory(join(both.root, "wallet"));
  await refused(both);
  // An authenticated initialization keeps its own orphan recovery.
  const initialized = await creation(t, "pending_credential_written");
  await assert.rejects(initialized.interrupted.initialize(limits, password));
  // Its load error does not point at wallet restore, which refuses it.
  await assert.rejects(initialized.store.createOrLoad(), e => e.code === "keystore_missing" && !/wallet restore/.test(e.message));
  await refused(initialized, async () => assert.equal((await initialized.store.reviewOrphan()).status, "uncommitted_orphan"));
  // A staged keystore of another wallet may have been the only copy of its key.
  const other = await creation(t, "keystore_written");
  await assert.rejects(other.interrupted.createOrLoad());
  await refused(other);
  // Unknown staged files, a disagreeing OS anchor, OS commit evidence or a non-empty staging without its binding.
  for (const tamper of ["unknown", "anchor", "committed", "unbound", "journal-directory", "stop-directory"]) {
    const destination = await creation(t, "restore_history_written");
    await assert.rejects(restoreWallet(MAINNET, destination.interrupted, out, password));
    const binding = JSON.parse(await readFile(join(destination.root, "wallet.binding.json"), "utf8"));
    if (tamper.endsWith("-directory")) {
      const path = join(destination.root, `wallet.tmp-${walletId}`, tamper === "journal-directory" ? "operations/journal.json" : "disabled");
      await rm(path);
      await privateDirectory(path);
      await writeNew(join(path, "keep"), "unknown evidence");
    }
    if (tamper === "unknown") await writeNew(join(destination.root, `wallet.tmp-${walletId}`, "notes.txt"), "keep");
    if (tamper === "anchor") destination.values.set("wallet-binding-v1", Buffer.from(canonicalJson({ ...binding, creationToken: randomUUID() })));
    if (tamper === "committed") destination.values.set(credentialNames(binding).committed, Buffer.alloc(32, 1));
    if (tamper === "unbound") { await rm(join(destination.root, "wallet.binding.json")); destination.values.clear(); }
    await refused(destination);
  }
});

test("a configured legacy wallet that fits but is not portable can still approve a new capability manifest", async t => {
  const f = await fixture(t), prefix = "https://example.org/", file = join(f.root, "wallet", "wallet.json");
  const size = async () => (await readFile(file)).length;
  // Older releases had no write-side reservation: size a file-key wallet five bytes under the read limit.
  await f.store.session(s => s.savePolicy({ ...s.envelope.policy, enabled: false, restored: false, limits: { ...limits, independentRpcOrigins: [prefix] } }));
  const pad = MAX_WALLET_JSON_BYTES - 5 - await size();
  await f.store.session(s => s.savePolicy({ ...s.envelope.policy, limits: { ...limits, independentRpcOrigins: [prefix + "a".repeat(pad)] } }));
  assert.equal(await size(), MAX_WALLET_JSON_BYTES - 5);
  const config = proposed(), store = f.store.withConfig(config);
  // Every ordinary session is refused until approval, so the policy cannot be reduced first.
  await assert.rejects(backupWallet(config, store, join(f.parent, "blocked.json"), password, password), { code: "capability_manifest_unapproved" });
  const approved = await approveCapabilities(store, MAINNET, config, password, digest(await reviewCapabilities(store, MAINNET, config)));
  assert.equal(approved.approval, "updated_policy_review_required");
  assert.equal(approved.policy.enabled, false);
  assert.equal(await size(), MAX_WALLET_JSON_BYTES - 5);
  // The approved wallet now opens, and backup still asks for a smaller policy rather than writing an unrestorable copy.
  await assert.rejects(backupWallet(config, store, join(f.parent, "large.json"), password, password), { code: "validation_failed", message: /64 KiB/ });
});

test("backup verification detects a different backup and preserves a replacement at the output path", async t => {
  const f = await fixture(t), out = join(f.parent, "out.json"), earlier = join(f.parent, "earlier.json");
  await backupWallet(MAINNET, f.store, earlier, password, password);
  const { stat } = fs;
  for (const replacement of [await readFile(earlier), Buffer.from("unrelated file")]) {
    const mock = t.mock.method(fs, "stat", async (path, ...rest) => {
      if (path === out) {
        await fs.rename(out, out + ".moved");
        await fs.writeFile(out, replacement);
      }
      return stat(path, ...rest);
    });
    syncBuiltinESMExports();
    try { await assert.rejects(backupWallet(MAINNET, f.store, out, password, password), { code: "backup_authentication_failed" }); }
    finally { mock.mock.restore(); syncBuiltinESMExports(); }
    assert.deepEqual(await readFile(out), replacement);
    await rm(out);
    await rm(out + ".moved");
  }
});
