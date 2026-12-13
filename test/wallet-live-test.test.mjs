import assert from "node:assert/strict";
import test from "node:test";
import { randomUUID } from "node:crypto";
import { readFile, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { PassThrough } from "node:stream";
import { testTransfer } from "../src/wallet/cli.ts";
import { fixture, args, password, limits } from "../scripts/wallet-pipeline-fixture.mjs";
import { Journal, digest } from "../src/wallet/journal.ts";

async function approve(f, id) {
  const review = await f.service.review(id);
  await f.service.approve(id, password, digest(review.records[0]), true);
}
async function edit(f, change) {
  await f.store.session(async s => {
    const journal = await Journal.open(s);
    await change(journal.data.records, s);
    await journal.save();
  });
}

test("funded test signs one reviewed transfer while the general release gate remains closed", async t => {
  const f = await fixture(t, { releaseApproved: false }), id = randomUUID();
  const pending = await f.service.send("transfer", args(id));
  assert.equal(pending.status, "approval_required");
  assert.deepEqual(pending.reasons, ["release_test_approval_required"]);
  let review = await f.service.review(id);
  assert.equal(review.records[0].operation.signature, "0x");
  await assert.rejects(f.service.approve(id, password, digest(review.records[0])), { code: "wallet_release_unreviewed" });
  await assert.rejects(f.service.approve(id, Buffer.from("incorrect password"), digest(review.records[0]), true), { code: "policy_denied" });
  assert.equal(f.submissions.length, 0);
  await approve(f, id);
  // Reopening the local review must never sign an existing approved request.
  assert.equal((await f.service.send("transfer", args(id), true)).status, "approval_required");
  assert.equal(f.submissions.length, 0);
  assert.equal((await f.service.send("transfer", args(id))).status, "submitted");
  assert.equal(f.builds(), 1);
  assert.notEqual(f.submissions[0].signature, "0x");
  f.setReceipt({ success: true, actualGasCost: 200n, transactionHash: `0x${"77".repeat(32)}` });
  const confirmed = await f.service.operation(id);
  assert.equal(confirmed.status, "confirmed");
  assert.equal(confirmed.reasons, undefined);
  assert.equal(confirmed.actual_native_gas_cost_wei, "200");
  assert.equal((await f.service.send("transfer", args(id))).status, "confirmed");
  assert.equal(f.submissions.length, 1);
  f.setReceipt(undefined);
  const other = await f.service.send("transfer", args(randomUUID()));
  assert.equal(other.status, "approval_required");
  assert.equal((await f.service.get()).release_approved, false);
  assert.equal(f.submissions.length, 1);
});

test("live test approval cannot be copied, changed, expired, or used after a policy change", async t => {
  for (const scenario of ["request", "gas", "recipient", "amount", "expired", "policy", "disable"]) await t.test(scenario, async t => {
    const f = await fixture(t, { releaseApproved: false }), id = randomUUID();
    await f.service.send("transfer", args(id)); await approve(f, id);
    if (scenario === "request") await edit(f, records => { records[0].approval.liveTest.requestId = randomUUID(); });
    if (scenario === "gas") await edit(f, records => { records[0].operation.maxFeePerGas = "0x2"; });
    if (scenario === "recipient") await edit(f, records => { records[0].intent.to = "0x0000000000000000000000000000000000000003"; records[0].intentHash = digest(records[0].intent); });
    if (scenario === "amount") await edit(f, records => { records[0].intent.amount = "1001"; records[0].intentHash = digest(records[0].intent); });
    if (scenario === "expired") await edit(f, records => { records[0].approval.expiresAt = 1; });
    if (scenario === "policy") await f.store.session(s => s.savePolicy({ ...s.envelope.policy, limits: { ...s.envelope.policy.limits, maxGasUnits: "999999" } }));
    if (scenario === "disable") await f.store.disable();
    await f.service.send("transfer", args(id)).catch(() => {});
    assert.equal(f.submissions.length, 0);
    const review = await f.service.review(id);
    assert.equal(review.records[0].operation.signature, "0x");
  });
});

test("funded approval cannot override spending limits, simulation, or a stale review", async t => {
  for (const scenario of ["limit", "simulation", "review", "balance", "nonce"]) await t.test(scenario, async t => {
    const f = await fixture(t, { releaseApproved: false }), id = randomUUID();
    const input = scenario === "limit" ? { ...args(id), amount: "0.00000000000002" } : args(id);
    await f.service.send("transfer", input);
    const review = await f.service.review(id);
    if (scenario === "simulation") f.chain.simulate = async () => { throw new Error("simulation failed"); };
    if (scenario === "balance") f.chain.balances = async () => ({ native: "1000" });
    if (scenario === "nonce") { const state = f.chain.state; f.chain.state = async () => ({ ...await state(), nonce: 1n }); }
    await assert.rejects(f.service.approve(id, password, scenario === "review" ? digest({}) : digest(review.records[0]), true));
    assert.equal(f.submissions.length, 0);
    assert.equal((await f.service.review(id)).records[0].approval, undefined);
  });
});

test("test retry retains exact signed bytes, needs fresh approval after expiry, and cannot authorize a replacement", async t => {
  const f = await fixture(t, { releaseApproved: false }), id = randomUUID(), relay = f.chain.relay;
  await f.service.send("transfer", args(id)); await approve(f, id);
  f.chain.relay = async wire => { await relay(wire); throw new Error("lost response"); };
  assert.equal((await f.service.send("transfer", args(id))).status, "submission_unknown");
  await edit(f, records => { records[0].approval.expiresAt = 1; });
  await assert.rejects(f.service.send("transfer", args(id)), { code: "wallet_release_unreviewed" });
  assert.equal(f.submissions.length, 1);
  await approve(f, id);
  assert.equal((await f.service.send("transfer", args(id), true)).status, "submission_unknown");
  assert.equal(f.submissions.length, 1);
  f.chain.relay = relay;
  assert.equal((await f.service.send("transfer", args(id))).status, "submitted");
  assert.deepEqual(f.submissions[0], f.submissions[1]);
  assert.equal(f.builds(), 1);
  await assert.rejects(f.service.send("transfer", { ...args(id), to: "0x0000000000000000000000000000000000000003" }), { code: "idempotency_conflict" });
  const review = await f.service.reviewReplacement(id);
  await assert.rejects(f.service.replace(id, password, digest(review.records[0])), { code: "wallet_release_unreviewed" });
  assert.equal(f.submissions.length, 2);
});

test("a signed funded test whose approval lapsed is approved again rather than replaced", async t => {
  const f = await fixture(t), id = randomUUID(), relay = f.chain.relay;
  assert.equal((await f.service.send("transfer", args(id), true)).status, "approval_required");
  await approve(f, id);
  f.chain.relay = async wire => { await relay(wire); throw new Error("lost response"); };
  assert.equal((await f.service.send("transfer", args(id))).status, "submission_unknown");
  await edit(f, records => { records[0].approval.expiresAt = 1; });
  // With signing enabled the retry reaches the approval check, which names no replacement because wallet test-transfer can approve it again.
  await assert.rejects(f.service.send("transfer", args(id)), { code: "approval_required", message: "approval_required: Exact-operation approval expired or policy changed; reservation preserved" });
  await approve(f, id);
  f.chain.relay = relay;
  assert.equal((await f.service.send("transfer", args(id))).status, "submitted");
  assert.deepEqual(f.submissions[0], f.submissions[1]);
});

test("live test fails closed when policy is tightened between approval and signing", async t => {
  const f = await fixture(t, { releaseApproved: false }), id = randomUUID();
  await f.service.send("transfer", args(id)); await approve(f, id);
  await f.store.session(s => s.savePolicy({ ...s.envelope.policy, limits: { ...s.envelope.policy.limits, maxGasCostWei: "1" } }));
  const result = await f.service.send("transfer", args(id));
  assert.equal(result.status, "approval_required");
  assert.ok(result.reasons.includes("gas_limit"));
  assert.equal(f.submissions.length, 0);
  assert.equal((await f.service.review(id)).records[0].approval, undefined);
});

test("a funded approval that expires at the release gate after its nonce was used is not left preparing", async t => {
  const f = await fixture(t, { releaseApproved: false }), id = randomUUID(), now = Date.now;
  await f.service.send("transfer", args(id)); await approve(f, id);
  // Another request of this wallet was signed on this nonce and has since left the live journal.
  await edit(f, records => { records[0].nonceTakenBy = randomUUID(); });
  const canSubmit = f.service.canSubmit.bind(f.service);
  // The approval lapses while the release gate reads the wallet state.
  f.service.canSubmit = async (...input) => { Date.now = () => now() + 3_600_000; return canSubmit(...input); };
  t.after(() => { Date.now = now; });
  await assert.rejects(f.service.send("transfer", args(id)), { message: /new request ID/ });
  Date.now = now;
  const record = (await f.service.review(id)).records[0];
  assert.notEqual(record.status, "preparing");
  assert.equal(record.status, "failed");
  assert.equal(f.submissions.length, 0);
});

test("test-transfer cannot activate a wallet or clear a stop with a request-file policy", async t => {
  const f = await fixture(t, { existing: true });
  await f.store.createOrLoad();
  const { wallet } = await f.service.review();
  const path = join(f.parent, "request.json");
  const request = { ...args(randomUUID()), account: wallet.account, network_id: wallet.network_id };
  for (const stopped of [false, true]) {
    if (stopped) await f.store.disable();
    const markers = () => Promise.all(["disabled", "disabled.pending"].map(name => readFile(join(f.root, "wallet", name), "utf8")));
    const before = stopped && await markers();
    for (const policy of [limits, undefined]) {
      await writeFile(path, JSON.stringify({ ...request, policy }));
      await assert.rejects(testTransfer(f.service, path, "default"), { code: "policy_not_configured", message: /cannot activate.*incentiv-mcp setup.*wallet policy configure/ });
      assert.equal((await f.service.review()).wallet.policy.configured, false);
      await assert.rejects(f.service.send("transfer", args(randomUUID())), { code: "policy_not_configured" });
    }
    if (stopped) assert.deepEqual(await markers(), before);
  }
  assert.equal(f.builds(), 0);
  assert.equal(f.submissions.length, 0);
});

// Answers each prompt in order once its label is written, as a local terminal would.
function terminal(t, answers) {
  const stdin = new PassThrough();
  Object.assign(stdin, { isTTY: true, isRaw: false, setRawMode(raw) { this.isRaw = raw; return this; } });
  const original = Object.getOwnPropertyDescriptor(process, "stdin"), stderrTTY = process.stderr.isTTY;
  Object.defineProperty(process, "stdin", { configurable: true, get: () => stdin });
  process.stderr.isTTY = true;
  const prompts = [], output = [];
  t.mock.method(process.stderr, "write", (chunk, ...rest) => {
    const text = String(chunk);
    if (/Type SEND TEST|passphrase: $/.test(text)) {
      prompts.push(text);
      // An unexpected prompt ends input, so it fails this test instead of stalling the run.
      const answer = answers.shift();
      setImmediate(() => answer === undefined ? stdin.end() : stdin.write(answer));
    }
    rest.find(arg => typeof arg === "function")?.();
    return true;
  });
  t.mock.method(console, "error", (...line) => { output.push(line.join(" ")); });
  t.after(() => { Object.defineProperty(process, "stdin", original); process.stderr.isTTY = stderrTTY; });
  return { prompts, output };
}

async function requestFile(f, extra = {}) {
  const { wallet } = await f.service.review(), id = randomUUID(), path = join(f.parent, "request.json");
  await writeFile(path, JSON.stringify({ ...args(id), account: wallet.account, network_id: wallet.network_id, ...extra }));
  return { id, path };
}
const policyDigest = f => f.store.session(async s => digest(s.envelope.policy));

test("test-transfer refuses disabled, stopped and expired wallets before any review or prompt", async t => {
  const cases = [
    ["disabled policy", f => f.store.session(s => s.savePolicy({ ...s.envelope.policy, enabled: false })), { code: "wallet_locked", message: /cannot re-enable.*incentiv-mcp setup/ }],
    ["emergency stop", f => f.store.disable(), { code: "wallet_locked", message: /cannot re-enable/ }],
    ["expired policy", f => f.store.session(s => s.savePolicy({ ...s.envelope.policy, limits: { ...s.envelope.policy.limits, expiresAt: Date.now() - 1000 } })), { code: "policy_expired" }],
  ];
  const { prompts, output } = terminal(t, []);
  for (const [name, change, expected] of cases) {
    const f = await fixture(t);
    await change(f);
    const markers = () => Promise.all(["disabled", "disabled.pending"].map(file => readFile(join(f.root, "wallet", file), "utf8").catch(() => null)));
    const before = await markers();
    const { path } = await requestFile(f, { policy: { ...limits, recipients: { mode: "any" } } });
    const policy = await policyDigest(f);
    await assert.rejects(testTransfer(f.service, path, "default"), expected, name);
    assert.equal(prompts.length, 0, name);
    // Nothing is printed, including the banner that says permissions are in effect.
    assert.deepEqual(output, [], name);
    assert.equal(f.builds(), 0, name);
    assert.deepEqual(await markers(), before, name);
    assert.equal(await policyDigest(f), policy, name);
    assert.equal(f.submissions.length, 0, name);
  }
});

test("test-transfer refuses a transfer outside the installed policy before asking for SEND TEST", async t => {
  const f = await fixture(t, { releaseApproved: false });
  const { prompts, output } = terminal(t, []);
  // The request-file policy would allow any recipient, but only the installed allowlist applies.
  const { path } = await requestFile(f, { to: "0x0000000000000000000000000000000000000009", policy: { ...limits, recipients: { mode: "any" } } });
  await assert.rejects(testTransfer(f.service, path, "default"), { code: "policy_denied", message: /outside the wallet's policy \(recipient_not_allowed/ });
  assert.equal(prompts.length, 0);
  assert.ok(!output.some(line => /permissions stay in effect/.test(line)));
  assert.equal(f.submissions.length, 0);
});

test("cancelling test-transfer at SEND TEST reads no passphrase and changes no permission", async t => {
  const f = await fixture(t, { releaseApproved: false });
  const { prompts } = terminal(t, ["no\r"]);
  const { id, path } = await requestFile(f, { policy: { ...limits, recipients: { mode: "any" } } });
  const policy = await policyDigest(f);
  await assert.rejects(testTransfer(f.service, path, "default"), { code: "policy_denied", message: /cancelled/ });
  assert.equal(prompts.length, 1);
  const record = (await f.service.review(id)).records[0];
  assert.equal(record.status, "approval_required");
  assert.equal(record.approval, undefined);
  assert.equal(await policyDigest(f), policy);
  assert.equal(f.submissions.length, 0);
});

test("test-transfer sends after SEND TEST without changing the policy and zeroes the passphrase", async t => {
  const f = await fixture(t, { releaseApproved: false });
  terminal(t, ["SEND TEST\r", `${password.toString()}\r`]);
  const { path } = await requestFile(f, { policy: { ...limits, recipients: { mode: "any" } } });
  const policy = await policyDigest(f), secrets = [], approve = f.service.approve.bind(f.service);
  f.service.approve = async (id, secret, ...rest) => { secrets.push(secret); return approve(id, secret, ...rest); };
  f.setReceipt({ success: true, actualGasCost: 200n, transactionHash: `0x${"77".repeat(32)}` });
  await testTransfer(f.service, path, "default");
  assert.equal(f.submissions.length, 1);
  assert.ok(secrets[0].every(byte => byte === 0));
  assert.equal(await policyDigest(f), policy);
});

async function lostFundedTest(t) {
  const f = await fixture(t, { releaseApproved: false }), relay = f.chain.relay;
  const { id, path } = await requestFile(f);
  await f.service.send("transfer", { ...args(id), gas_token: "native" }, true);
  await approve(f, id);
  f.chain.relay = async wire => { await relay(wire); throw new Error("lost response"); };
  assert.equal((await f.service.send("transfer", { ...args(id), gas_token: "native" })).status, "submission_unknown");
  f.chain.relay = relay;
  await edit(f, records => { records[0].approval.expiresAt = 1; });
  return { f, id, path };
}

test("test-transfer retries a lapsed signed funded test even when its saved reasons are out of date", async t => {
  for (const reasons of [undefined, ["daily_limit"]]) {
    const { f, path } = await lostFundedTest(t);
    // Approve recomputes the assessment, so a signed record can keep a reason from its first review.
    if (reasons) await edit(f, records => { records[0].reasons = reasons; });
    const { prompts } = terminal(t, ["SEND TEST\r", `${password.toString()}\r`]);
    await testTransfer(f.service, path, "default");
    assert.equal(prompts.length, 2);
    assert.equal(f.submissions.length, 2);
    assert.equal(f.submissions[1].signature, f.submissions[0].signature);
  }
});

test("test-transfer shows a finished request after the policy expired, and refuses an expired retry before prompting", async t => {
  const f = await fixture(t, { releaseApproved: false });
  const { id, path } = await requestFile(f);
  await f.service.send("transfer", { ...args(id), gas_token: "native" }, true);
  await approve(f, id);
  f.setReceipt({ success: true, actualGasCost: 200n, transactionHash: `0x${"77".repeat(32)}` });
  await f.service.send("transfer", { ...args(id), gas_token: "native", wait_for_confirmation: true });
  const expire = f => f.store.session(s => s.savePolicy({ ...s.envelope.policy, limits: { ...s.envelope.policy.limits, expiresAt: Date.now() - 1000 } }));
  await expire(f);
  const { prompts, output } = terminal(t, []);
  await testTransfer(f.service, path, "default");
  assert.match(output.join("\n"), /"status": "confirmed"/);
  const lost = await lostFundedTest(t);
  await expire(lost.f);
  await assert.rejects(testTransfer(lost.f.service, lost.path, "default"), { code: "policy_expired", message: /Renew it with incentiv-mcp setup/ });
  assert.equal(prompts.length, 0);
  assert.equal(lost.f.submissions.length, 1);
});
