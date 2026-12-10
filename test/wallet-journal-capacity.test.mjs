import assert from "node:assert/strict";
import test from "node:test";
import { randomUUID } from "node:crypto";
import { join } from "node:path";
import { MAINNET } from "../src/config.ts";
import { backupWallet, restoreWallet } from "../src/wallet/backup.ts";
import { fixture, args, password } from "../scripts/wallet-pipeline-fixture.mjs";
import { Journal, REFUSED_RETENTION_MS, UNSIGNED_RETENTION_MS, digest } from "../src/wallet/journal.ts";
import { assertNeedsApproval } from "../src/wallet/service.ts";

// Above the fixture policy's per-transaction limit, so each request needs local review.
const overLimit = id => ({ ...args(id), amount: "0.00000000000002" });
const journalOf = f => f.store.session(async s => { const j = await Journal.open(s); return { records: j.data.records, bytes: j.bytes }; });
const age = (f, ms) => f.store.session(async s => {
  const j = await Journal.open(s);
  for (const r of j.data.records) { r.createdAt -= ms; r.updatedAt -= ms; }
  j.data.sequence++; await j.save();
});

test("refused transfers and swaps never take journal capacity", async t => {
  const f = await fixture(t);
  const before = await journalOf(f);
  f.chain.simulate = async () => { throw new Error("simulation reverted"); };
  for (let i = 0; i < 25; i++) await assert.rejects(f.service.send("transfer", args(randomUUID())));
  f.chain.simulate = async () => {};
  f.chain.balances = async () => ({ native: "1" });
  for (let i = 0; i < 25; i++) await assert.rejects(f.service.send("transfer", args(randomUUID())), { code: "policy_denied" });
  const after = await journalOf(f);
  assert.equal(after.records.length, 0);
  assert.equal(after.bytes, before.bytes);
  assert.equal(f.submissions.length, 0);
});

test("review requests are capped, kept for their own retries, and lapse a day after they were first recorded", async t => {
  const f = await fixture(t), ids = [];
  for (let i = 0; i < 32; i++) {
    const id = randomUUID(); ids.push(id);
    assert.equal((await f.service.send("transfer", overLimit(id))).status, "approval_required");
  }
  const extra = randomUUID();
  await assert.rejects(f.service.send("transfer", overLimit(extra)), e => e.code === "policy_denied" && /already await local review/.test(e.message));
  await assert.rejects(f.service.operation(extra), { code: "operation_not_found" });
  // A request already awaiting review is re-evaluated under its own ID, beyond the cap.
  assert.equal((await f.service.send("transfer", overLimit(ids[0]))).status, "approval_required");
  // Transfers within policy still sign while the cap is reached.
  assert.equal((await f.service.send("transfer", args(randomUUID()))).status, "submitted");
  f.setReceipt({ success: true, actualGasCost: 1n, transactionHash: `0x${"55".repeat(32)}` });
  assert.equal((await journalOf(f)).records.length, 33);

  await age(f, UNSIGNED_RETENTION_MS + 1000);
  const next = randomUUID();
  assert.equal((await f.service.send("transfer", overLimit(next))).status, "approval_required");
  const { records } = await journalOf(f);
  // Only the signed transfer and the new review remain; the signed one is kept for the wallet's lifetime.
  assert.deepEqual(records.map(r => r.status).sort(), ["approval_required", "confirmed"]);
  assert.ok(records.some(r => r.requestId === next));
  // A lapsed review's request ID is evaluated afresh.
  assert.equal((await f.service.send("transfer", overLimit(ids[1]))).status, "approval_required");
});

test("a signed main-lane operation records the block its receipt search starts from", async t => {
  const f = await fixture(t), id = randomUUID();
  assert.equal((await f.service.send("transfer", args(id))).status, "submitted");
  const [record] = (await journalOf(f)).records;
  assert.equal(record.fromBlock, "1");
});

test("a lapsed review is evaluated afresh and an active approval survives the lapse", async t => {
  const f = await fixture(t), retried = randomUUID(), approved = randomUUID(), expired = randomUUID();
  assert.equal((await f.service.send("transfer", overLimit(retried))).status, "approval_required");
  assert.equal((await f.service.send("transfer", overLimit(approved))).status, "approval_required");
  assert.equal((await f.service.send("transfer", overLimit(expired))).status, "approval_required");
  await f.service.approve(approved, password, digest((await f.service.review(approved)).records[0]));
  await age(f, UNSIGNED_RETENTION_MS + 1000);
  const [lapsed] = (await f.service.review(expired)).records;
  assert.throws(() => assertNeedsApproval(lapsed), /review lapsed/);
  assert.match((await f.service.operation(expired)).next_action, /Retry with the same request ID/);
  assert.equal((await f.service.operation(approved)).next_action, undefined);
  await assert.rejects(f.service.approve(expired, password, digest(lapsed)),
    e => e.code === "approval_required" && /review lapsed/.test(e.message));
  const before = Date.now();
  assert.equal((await f.service.send("transfer", overLimit(retried))).status, "approval_required");
  const { records } = await journalOf(f);
  assert.deepEqual(records.map(r => r.requestId).sort(), [retried, approved].sort());
  assert.ok(records.find(r => r.requestId === retried).createdAt >= before);
});

test("a review that lapses during simulation cannot receive a new approval", async t => {
  const f = await fixture(t), id = randomUUID();
  let now = Date.now();
  t.mock.method(Date, "now", () => now);
  await f.service.send("transfer", overLimit(id));
  await age(f, UNSIGNED_RETENTION_MS - 1000);
  const [record] = (await f.service.review(id)).records;
  const simulation = f.chain.simulate;
  f.chain.simulate = async operation => {
    await simulation(operation);
    now += 1001;
  };
  await assert.rejects(f.service.approve(id, password, digest(record)),
    e => e.code === "approval_required" && /review lapsed/.test(e.message));
  assert.equal((await journalOf(f)).records[0].approval, undefined);
});

test("a review that lapses while its retry is prepared returns as a new review", async t => {
  const f = await fixture(t), id = randomUUID();
  let now = Date.now();
  t.mock.method(Date, "now", () => now);
  assert.equal((await f.service.send("transfer", overLimit(id))).status, "approval_required");
  const simulation = f.chain.simulate;
  f.chain.simulate = async operation => { await simulation(operation); now += UNSIGNED_RETENTION_MS + 1000; };
  const result = await f.service.send("transfer", overLimit(id));
  assert.equal(result.status, "approval_required");
  assert.doesNotMatch(result.next_action ?? "", /review lapsed/);
  const [record] = (await journalOf(f)).records;
  assert.equal(record.createdAt, now);
});

test("reviews refused on retry count against the cap for ten minutes", async t => {
  const f = await fixture(t), ids = [];
  for (let i = 0; i < 32; i++) {
    const id = randomUUID(); ids.push(id);
    assert.equal((await f.service.send("transfer", overLimit(id))).status, "approval_required");
  }
  const balances = f.chain.balances;
  f.chain.balances = async () => ({ native: "1" });
  for (const id of ids) await f.service.send("transfer", overLimit(id)).catch(() => undefined);
  f.chain.balances = balances;
  assert.ok((await journalOf(f)).records.every(r => r.status === "failed"));
  await assert.rejects(f.service.send("transfer", overLimit(randomUUID())), e => e.code === "policy_denied" && /already await local review/.test(e.message) && /Retry after \d{4}-/.test(e.message));
  // The user's own local test transfer is not capped.
  const local = randomUUID();
  assert.equal((await f.service.send("transfer", overLimit(local), true)).status, "approval_required");
  await f.store.session(async s => {
    const j = await Journal.open(s);
    j.data.records.find(r => r.requestId === local).createdAt -= UNSIGNED_RETENTION_MS + 1000;
    j.data.sequence++; await j.save();
  });
  // Retrying an unsigned request after it lapses is subject to the normal cap.
  await assert.rejects(f.service.send("transfer", overLimit(local)),
    e => e.code === "policy_denied" && /already await local review/.test(e.message));
  // Once the refused reviews lapse, the same ID can be evaluated afresh.
  await age(f, REFUSED_RETENTION_MS + 1000);
  assert.equal((await f.service.send("transfer", overLimit(local))).status, "approval_required");
  assert.deepEqual((await journalOf(f)).records.map(r => r.requestId), [local]);
});

test("an interrupted retry and a cancelled review lapse a day after they were first recorded", async t => {
  const f = await fixture(t), interrupted = randomUUID(), cancelled = randomUUID();
  for (const id of [interrupted, cancelled]) assert.equal((await f.service.send("transfer", overLimit(id))).status, "approval_required");
  await f.store.session(async s => {
    const j = await Journal.open(s);
    for (const r of j.data.records) { r.status = r.requestId === interrupted ? "preparing" : "cancelled"; r.updatedAt = Date.now(); }
    j.data.sequence++; await j.save();
  });
  // Ten minutes is not enough for either, and both still count against the cap.
  const status = f.store.session(async s => (await Journal.open(s)).openReviews(Date.now() + REFUSED_RETENTION_MS + 1000).count);
  assert.equal(await status, 2);
  await age(f, UNSIGNED_RETENTION_MS + 1000);
  assert.equal((await f.service.send("transfer", overLimit(randomUUID()))).status, "approval_required");
  const ids = (await journalOf(f)).records.map(r => r.requestId);
  assert.ok(!ids.includes(interrupted) && !ids.includes(cancelled));
});

test("journal pressure compacts final main-lane history and retains request bindings and spend", async t => {
  const f = await fixture(t), id = randomUUID(), legacyId = randomUUID();
  const transactionHash = `0x${"77".repeat(32)}`;
  await f.service.send("transfer", args(id));
  f.setReceipt({ success: true, actualGasCost: 150n, transactionHash });
  assert.equal((await f.service.operation(id)).status, "confirmed");
  const replacementHash = `0x${"88".repeat(32)}`, priorHash = `0x${"aa".repeat(32)}`;
  const hash = await f.store.session(async s => {
    const journal = await Journal.open(s), [current] = journal.data.records;
    const legacy = structuredClone(current);
    legacy.requestId = legacyId;
    const { to: registryParent, ...intent } = legacy.intent;
    legacy.intent = { ...intent, kind: "unlink_agent", registryParent, amount: "0" };
    legacy.intentHash = digest(legacy.intent);
    legacy.lastError = "registry_event_missing";
    legacy.priorReplacement = { operation: { signature: "0x01" }, userOpHash: priorHash,
      maxGasCost: "300", gasToken: registryParent, gasCharge: "1", signed: true, expiresAt: Date.now() };
    legacy.replacement = { operation: { signature: "0x" }, userOpHash: `0x${"bb".repeat(32)}`,
      maxGasCost: "400", signed: false, expiresAt: Date.now() };
    legacy.consumedAt = Date.now() - UNSIGNED_RETENTION_MS - 1000;
    current.settlementFinal = true;
    current.operation.padding = "0".repeat(9 * 1024 * 1024);
    current.replacement = { operation: { signature: "0x01" }, userOpHash: replacementHash, maxGasCost: "300", signed: true, expiresAt: Date.now() };
    journal.data.records.push(legacy);
    assert.deepEqual(journal.used(), { native: "1150" });
    await journal.save();
    return current.userOpHash;
  });

  await f.store.session(async s => {
    const journal = await Journal.open(s);
    assert.ok(journal.bytes > 8 * 1024 * 1024);
    await journal.save();
    assert.ok(journal.bytes < 16 * 1024);
    assert.equal(journal.data.records.length, 0);
    assert.equal(journal.data.mainArchive.length, 2);
    assert.deepEqual(journal.used(), { native: "1150" });
  });

  for (const key of [id, hash, replacementHash]) {
    const settled = await f.service.operation(key);
    assert.equal(settled.status, "confirmed");
    assert.equal(settled.archived, true);
    assert.equal(settled.actual_native_gas_cost_wei, "150");
    assert.equal(settled.replacement_user_op_hash, replacementHash);
  }
  const archivedLegacy = await f.service.operation(legacyId);
  assert.equal(archivedLegacy.archived, true);
  // As the live record shows it: the signed token-paid replacement is the one that could take the nonce.
  assert.equal(archivedLegacy.replacement_user_op_hash, priorHash);
  assert.equal(archivedLegacy.prior_replacement_user_op_hash, priorHash);
  assert.equal((await f.service.operation(priorHash)).request_id, legacyId);
  assert.equal(archivedLegacy.registry_error, "registry_event_missing");
  assert.match(archivedLegacy.next_action, /succeeded on-chain but its registry event was not found/);
  assert.equal((await f.service.send("transfer", args(id))).status, "confirmed");
  await assert.rejects(f.service.send("transfer", overLimit(id)), { code: "idempotency_conflict" });
  await assert.rejects(
    f.service.payX402({ url: "https://seller.example.test/weather", request_id: id, max_amount: "0.05" }),
    { code: "idempotency_conflict" },
  );
  assert.equal(f.submissions.length, 1);

  const snapshot = join(f.parent, "compacted-backup.json"), recovery = Buffer.from("PUBLIC_COMPACTION_RECOVERY_CANARY");
  await backupWallet(MAINNET, f.store, snapshot, password, recovery);
  const restored = await fixture(t, { root: join(f.parent, "restored"), existing: true });
  await restoreWallet(MAINNET, restored.store, snapshot, recovery);
  assert.equal((await restored.service.operation(replacementHash)).request_id, id);
  assert.equal((await restored.service.operation(priorHash)).prior_replacement_user_op_hash, priorHash);
  await restored.store.session(async s => assert.deepEqual((await Journal.open(s)).used(), { native: "1150" }));
});

test("journal admission preserves room for a pending receipt when no completed records can be compacted", async t => {
  const f = await fixture(t), id = randomUUID(), next = randomUUID(), reviewed = randomUUID();
  assert.equal((await f.service.send("transfer", overLimit(reviewed))).status, "approval_required");
  await f.service.approve(reviewed, password, digest((await f.service.review(reviewed)).records[0]));
  await f.service.send("transfer", args(id));
  await f.store.session(async s => {
    const journal = await Journal.open(s);
    journal.data.records.find(record => record.requestId === id).operation.padding = "0".repeat(13 * 1024 * 1024);
    await journal.save();
  });
  f.setReceipt({ success: true, actualGasCost: 150n, transactionHash: `0x${"99".repeat(32)}` });
  assert.equal((await f.service.operation(id)).status, "confirmed");
  await assert.rejects(f.service.send("transfer", args(next)), /nearly full/);
  await assert.rejects(f.service.send("transfer", overLimit(reviewed)), /nearly full/);
  await f.store.session(async s => s.savePolicy({
    ...s.envelope.policy,
    limits: { ...s.envelope.policy.limits, x402: { origins: { mode: "any" }, payTo: { mode: "any" }, maxPerPayment: "100000" } },
  }));
  let requests = 0;
  f.service.http = async () => {
    requests++;
    return { status: 200, headers: {}, body: Buffer.alloc(0), truncated: false };
  };
  await assert.rejects(f.service.payX402({
    url: "https://seller.example.test/weather", request_id: next, max_amount: "0.05", method: "POST", body: "{}",
  }), /nearly full/);
  assert.equal(requests, 0);
  await f.store.session(async s => assert.equal((await Journal.open(s)).data.probes, undefined));
  const after = await journalOf(f);
  assert.equal(after.records.length, 2);
  assert.equal(after.records.find(record => record.requestId === id).status, "confirmed");
  assert.equal(after.records.find(record => record.requestId === reviewed).status, "approval_required");
  assert.equal(f.submissions.length, 1);
});

test("a journal from version 0.4.0 at the hard limit saves its pending receipt once its transfers leave the spend window", async t => {
  const f = await fixture(t), id = randomUUID();
  await f.service.send("transfer", args(id));
  // Version 0.4.0 kept no receipt block for main-lane settlements, so they stay live for the 24-hour spend window.
  // Here they fill the journal to within a few bytes of its limit while this transfer still waits for its receipt.
  const fill = padding => f.store.session(async s => {
    const journal = await Journal.open(s), pending = journal.data.records.find(record => record.requestId === id);
    journal.data.records = [pending];
    for (let i = 0; i < 4; i++) {
      const settled = { ...structuredClone(pending), requestId: randomUUID(), status: "confirmed", userOpHash: `0x${(16 + i).toString(16).repeat(32)}`,
        transactionHash: `0x${(32 + i).toString(16).repeat(32)}`, consumed: { native: "100" }, consumedAt: Date.now() };
      settled.operation.padding = "0".repeat(i ? 4 * 1024 * 1024 : padding);
      journal.data.records.push(settled);
    }
    journal.data.sequence++; await journal.save();
    return journal.bytes;
  });
  const full = await fill(16 * 1024 * 1024 - 64 - await fill(0));
  assert.ok(full > 16 * 1024 * 1024 - 128 && full <= 16 * 1024 * 1024);
  f.setReceipt({ success: true, actualGasCost: 150n, transactionHash: `0x${"99".repeat(32)}` });
  // Inside the window nothing can be compacted, so the receipt does not fit and the journal stays as it was.
  await assert.rejects(f.service.operation(id), { code: "wallet_recovery_required" });
  assert.equal((await journalOf(f)).records.find(record => record.requestId === id).status, "submitted");
  // A day later the same call compacts those transfers before it records the receipt.
  const now = Date.now;
  Date.now = () => now() + UNSIGNED_RETENTION_MS;
  try { assert.equal((await f.service.operation(id)).status, "confirmed"); } finally { Date.now = now; }
  const after = await journalOf(f);
  assert.deepEqual(after.records.map(record => record.requestId), [id]);
  assert.ok(after.bytes < 64 * 1024);
});

test("compacted history keeps native replacements, superseded gas, external supersessions and reopenable settlements as the live record shows them", async t => {
  const f = await fixture(t), id = randomUUID(), nativeId = randomUUID(), supersededId = randomUUID(), externalId = randomUUID(), reopenable = randomUUID();
  await f.service.send("transfer", args(id));
  f.setReceipt({ success: true, actualGasCost: 150n, transactionHash: `0x${"77".repeat(32)}` });
  assert.equal((await f.service.operation(id)).status, "confirmed");
  const native = `0x${"c1".repeat(32)}`, review = `0x${"c2".repeat(32)}`, own = `0x${"c3".repeat(32)}`, outside = `0x${"c4".repeat(32)}`;
  await f.store.session(async s => {
    const journal = await Journal.open(s), [current] = journal.data.records;
    current.settlementFinal = true;
    // An earlier native replacement took the nonce; an unsigned review was left on top, so no current replacement is signed.
    const nativeSettled = { ...structuredClone(current), requestId: nativeId, settledReplacementHash: native,
      priorNativeReplacements: [{ operation: { signature: "0x01" }, userOpHash: native, maxGasCost: "300", signed: true, expiresAt: Date.now() }],
      replacement: { operation: { signature: "0x" }, userOpHash: review, maxGasCost: "400", signed: false, expiresAt: Date.now() } };
    // This wallet's own replacement superseded the original, so its gas is the request's cost.
    const superseded = { ...structuredClone(current), requestId: supersededId, status: "superseded", consumed: { native: "420" },
      replacement: { operation: { signature: "0x01" }, userOpHash: own, maxGasCost: "500", signed: true, expiresAt: Date.now() } };
    // An operation from outside this wallet took the nonce, so the gas it spent is not this request's cost.
    const external = { ...structuredClone(current), requestId: externalId, status: "superseded", consumed: { native: "420" }, externalUserOpHash: outside };
    journal.data.records.push(nativeSettled, superseded, external);
    journal.data.sequence++; await journal.save();
  });
  const keys = ["request_id", "status", "transaction_hash", "external_user_op_hash", "replacement_user_op_hash", "settled_replacement_user_op_hash",
    "prior_native_replacement_hashes", "prior_replacement_user_op_hash", "actual_native_gas_cost_wei"];
  const view = o => Object.fromEntries(keys.map(k => [k, o[k]]));
  const live = {
    native: view(await f.service.operation(native)), superseded: view(await f.service.operation(supersededId)), external: view(await f.service.operation(outside)),
  };
  assert.equal(live.native.settled_replacement_user_op_hash, native);
  assert.equal(live.superseded.actual_native_gas_cost_wei, "420");
  assert.equal(live.external.request_id, externalId);
  assert.equal(live.external.actual_native_gas_cost_wei, undefined);

  await f.store.session(async s => {
    const journal = await Journal.open(s);
    const current = journal.data.records.find(r => r.requestId === id);
    // A settlement with a recorded block can still be undone by a reorg, however old, until it is final.
    const unsettled = { ...structuredClone(current), requestId: reopenable, settledBlock: "1",
      settledBlockHash: `0x${"cc".repeat(32)}`, consumedAt: Date.now() - 2 * UNSIGNED_RETENTION_MS };
    delete unsettled.settlementFinal;
    journal.data.records.push(unsettled);
    current.operation.padding = "0".repeat(9 * 1024 * 1024);
    journal.data.sequence++; await journal.save();
  });
  await f.store.session(async s => {
    const journal = await Journal.open(s);
    await journal.save();
    assert.deepEqual(journal.data.records.map(r => r.requestId), [reopenable]);
    assert.deepEqual(journal.data.mainArchive.map(r => r.requestId).sort(), [id, nativeId, supersededId, externalId].sort());
  });

  const archivedNative = await f.service.operation(native);
  assert.equal(archivedNative.archived, true);
  assert.deepEqual(view(archivedNative), live.native);
  const archivedSuperseded = await f.service.operation(supersededId);
  assert.equal(archivedSuperseded.archived, true);
  assert.deepEqual(view(archivedSuperseded), live.superseded);
  assert.equal((await f.service.operation(own)).request_id, supersededId);
  const archivedExternal = await f.service.operation(outside);
  assert.equal(archivedExternal.archived, true);
  assert.deepEqual(view(archivedExternal), live.external);
  await assert.rejects(f.service.reviewReplacement(id), e => e.code === "operation_pending" && /already ended as confirmed and holds no nonce/.test(e.message));
});

test("a compaction whose write fails leaves the session's journal as the disk holds it", async t => {
  let failing = false;
  const f = await fixture(t, { checkpoint: async point => {
    if (failing && /^journal_[a-z_]+:temporary_flushed$/.test(point)) throw Object.assign(new Error("ENOSPC: no space left on device"), { code: "ENOSPC", errno: -28, syscall: "write" });
  } });
  const id = randomUUID();
  await f.service.send("transfer", args(id));
  f.setReceipt({ success: true, actualGasCost: 1n, transactionHash: `0x${"55".repeat(32)}` });
  assert.equal((await f.service.operation(id)).status, "confirmed");
  await f.store.session(async s => {
    const journal = await Journal.open(s);
    journal.data.records[0].settlementFinal = true;
    await journal.save();
    const before = structuredClone(journal.data);
    journal.bytes = 8 * 1024 * 1024;
    failing = true;
    await assert.rejects(journal.save(), { code: "ENOSPC" });
    assert.deepEqual(journal.data, before);

    // A journal refused as full before its write is not compacted in the session either.
    failing = false;
    const [settled] = journal.data.records;
    // A settlement not yet final stays in the journal, so its padding keeps the journal over the limit after compaction.
    const recent = structuredClone(settled);
    delete recent.settlementFinal;
    recent.requestId = randomUUID(); recent.operation.padding = "0".repeat(16 * 1024 * 1024);
    journal.data.records.push(recent);
    const full = structuredClone(journal.data);
    await assert.rejects(journal.save(), { code: "wallet_recovery_required", message: /journal is full/ });
    assert.deepEqual(journal.data, full);
    journal.data.records.pop();

    await journal.save();
    assert.equal(journal.archivedMainOperation(id)?.status, "confirmed");
  });
});
