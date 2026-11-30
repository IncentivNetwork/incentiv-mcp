import assert from "node:assert/strict";
import test from "node:test";
import { randomUUID } from "node:crypto";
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
