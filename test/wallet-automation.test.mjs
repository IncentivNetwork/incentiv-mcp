import assert from "node:assert/strict";
import test from "node:test";
import { randomUUID } from "node:crypto";
import { readdir } from "node:fs/promises";
import { join } from "node:path";
import { ResourceNotFoundRpcError, encodeAbiParameters, encodeEventTopics, encodeFunctionData, keccak256, parseAbiItem, zeroAddress } from "viem";
import { erc20Abi } from "../src/abi.ts";
import { MAINNET } from "../src/config.ts";
import { Ctx } from "../src/context.ts";
import { operationEvent } from "../src/userop-receipt.ts";
import { BundlerEstimateRejectedError, computeUserOpHash, encodeExecuteBatch } from "../src/userop.ts";
import { buildSwapCalls, planRoute } from "../src/swap.ts";
import { WalletChain } from "../src/wallet/chain.ts";
import { authenticateWallet, parseEnvelope, sealWallet, walletAad } from "../src/wallet/keystore.ts";
import { limitsSchema, newAdministration } from "../src/wallet/policy.ts";
import { Journal, digest } from "../src/wallet/journal.ts";
import { WalletService } from "../src/wallet/service.ts";
import { RpcDisagreementError, WalletError } from "../src/wallet/errors.ts";
import { args, fixture, limits, password, recipient, unsigned } from "../scripts/wallet-pipeline-fixture.mjs";

test("default local candidate signs within policy without implying publication approval", async t => {
  const f = await fixture(t);
  const service = new WalletService(new Ctx(MAINNET), f.store, f.chain);
  const state = await service.get();
  assert.equal(state.candidate_signing_enabled, true);
  assert.equal((await service.send("transfer", args(randomUUID()))).status, "submitted");
  assert.equal(f.submissions.length, 1);
});

test("dust in a token the policy does not list does not block spending", async t => {
  const f = await fixture(t), balances = f.chain.balances, weth = MAINNET.manifest.canonicalTokens.WETH.address.toLowerCase();
  // Anyone can send an unlisted canonical token to the public account address.
  f.chain.balances = async (wallet, tokens) => ({ ...await balances(wallet, tokens), [weth]: "1" });
  assert.equal((await f.service.send("transfer", args(randomUUID()))).status, "submitted");
});

test("a listed balance above its cap blocks a transfer that does not spend it", async t => {
  const f = await fixture(t), balances = f.chain.balances;
  const usdc = MAINNET.manifest.canonicalTokens.USDC.address.toLowerCase();
  await f.store.session(s => s.savePolicy({
    ...s.envelope.policy, limits: { ...limits, tokens: { ...limits.tokens, [usdc]: { ...limits.tokens.native, exposure: "5" } } },
  }));
  // The excess shows only if the listed USDC balance is read for a native transfer.
  f.chain.balances = async (wallet, tokens, block) => {
    const result = await balances(wallet, tokens, block);
    if (tokens.some(token => token.toLowerCase() === usdc)) result[usdc] = "6";
    return result;
  };
  const pending = await f.service.send("transfer", args(randomUUID()));
  assert.equal(pending.status, "approval_required");
  assert.ok(pending.reasons.includes("exposure_limit"));
  assert.equal(f.submissions.length, 0);
});

test("an unreadable unlisted balance does not block an unrelated transfer", async t => {
  const f = await fixture(t), balances = f.chain.balances;
  const weth = MAINNET.manifest.canonicalTokens.WETH.address.toLowerCase();
  f.chain.balances = async (wallet, tokens, block) => {
    assert.ok(!tokens.some(token => token.toLowerCase() === weth), "unrelated WETH balance must not be read");
    return balances(wallet, tokens, block);
  };
  assert.equal((await f.service.send("transfer", args(randomUUID()))).status, "submitted");
});

test("get_agent_wallet reports an unavailable unlisted balance without hiding wallet status", async t => {
  const f = await fixture(t), balances = f.chain.balances;
  const weth = MAINNET.manifest.canonicalTokens.WETH.address.toLowerCase();
  const usdc = MAINNET.manifest.canonicalTokens.USDC.address.toLowerCase();
  f.chain.balances = async (wallet, tokens, block) => {
    if (tokens.includes(weth)) throw new RpcDisagreementError("RPC balances disagree");
    return balances(wallet, tokens, block);
  };
  const state = await f.service.get();
  assert.equal(state.balances.native, "1000000");
  assert.equal(state.balances[usdc], "0");
  assert.equal(state.balances[weth], undefined);
  assert.equal(state.spendable_before_new_gas[weth], undefined);
  assert.deepEqual(state.unavailable_balance_assets, [weth]);

  await f.store.session(s => s.savePolicy({
    ...s.envelope.policy, limits: { ...limits, tokens: { ...limits.tokens, [weth]: limits.tokens.native } },
  }));
  await assert.rejects(f.service.get(), { code: "rpc_unavailable" });
});

test("spending an unlisted pinned token still requires exact-operation approval", async t => {
  const f = await fixture(t), id = randomUUID();
  const weth = MAINNET.manifest.canonicalTokens.WETH.address.toLowerCase();
  const request = { ...args(id), token: "WETH" };
  const nativeToken = f.chain.token;
  f.chain.token = ref => ref === "WETH" ? Promise.resolve({ address: weth, decimals: 18 }) : nativeToken(ref);
  const balances = f.chain.balances;
  f.chain.balances = async (...params) => {
    const result = await balances(...params);
    assert.ok(Object.hasOwn(result, weth), "the exact input balance must be read");
    result[weth] = "1000";
    return result;
  };
  f.chain.build = async (wallet, intent, state) => {
    const built = unsigned(wallet, intent, state);
    const data = encodeFunctionData({ abi: erc20Abi, functionName: "transfer", args: [intent.to, BigInt(intent.amount)] });
    built.op.callData = encodeExecuteBatch([{ to: weth, value: 0n, data }]);
    built.userOpHash = computeUserOpHash(built.op, MAINNET.identity.entryPoint.address, MAINNET.identity.chainId);
    return built;
  };

  const pending = await f.service.send("transfer", request);
  assert.equal(pending.status, "approval_required");
  assert.ok(pending.reasons.includes("per_transaction_limit"));
  assert.ok(pending.reasons.includes("daily_limit"));
  assert.equal(f.submissions.length, 0);
  const [reviewed] = (await f.service.review(id, { forApproval: true })).records;
  await f.service.approve(id, password, digest(reviewed));
  assert.equal((await f.service.send("transfer", request)).status, "submitted");
  assert.equal(f.submissions.length, 1);
});

test("trusted RPC policy is explicit, authenticated, and leaves legacy AAD unchanged", async () => {
  const key = Buffer.alloc(32, 1), wrapping = Buffer.alloc(32, 2);
  const binding = { schemaVersion: 1, walletId: randomUUID(), creationToken: randomUUID(), storage: "file" };
  const policy = { schemaVersion: 1, configured: true, enabled: true, limits, administration: await newAdministration(password) };
  const legacy = sealWallet(MAINNET, binding, key, wrapping, policy);
  const parsed = parseEnvelope(JSON.parse(JSON.stringify(legacy)));
  assert.deepEqual(walletAad(parsed), walletAad(legacy));
  assert.equal(Object.hasOwn(parsed.policy.limits, "trustedRpcOrigins"), false);
  authenticateWallet(MAINNET, parsed, wrapping);
  const trusted = { ...limits, trustedRpcOrigins: ["https://rpc.incentiv.io"] };
  const sealed = sealWallet(MAINNET, binding, key, wrapping, { ...policy, limits: trusted });
  authenticateWallet(MAINNET, parseEnvelope(sealed), wrapping);
  sealed.policy.limits.trustedRpcOrigins = ["https://malicious.test"];
  assert.throws(() => authenticateWallet(MAINNET, sealed, wrapping));
  for (const origin of ["https://rpc.incentiv.io/", "https://user:pass@rpc.incentiv.io", "https://rpc.incentiv.io/path", "file:///local"]) {
    assert.equal(limitsSchema.safeParse({ ...limits, trustedRpcOrigins: [origin] }).success, false);
  }
  key.fill(0); wrapping.fill(0);
});

test("a tightened policy or balance blocks signed retries without discarding their reservation", async t => {
  for (const scenario of ["policy", "balance"]) await t.test(scenario, async t => {
    const f = await fixture(t), id = randomUUID();
    await f.service.send("transfer", args(id));
    const original = (await f.service.review(id)).records[0];
    if (scenario === "policy") await f.store.session(s => s.savePolicy({ ...s.envelope.policy, limits: { ...limits, maxGasCostWei: "1" } }));
    else f.chain.balances = async () => ({ native: "1" });
    await assert.rejects(f.service.send("transfer", args(id)), { code: "policy_denied" });
    const current = (await f.service.review(id)).records[0];
    assert.deepEqual(current.operation, original.operation);
    assert.deepEqual(current.reservation, original.reservation);
    assert.equal(f.submissions.length, 1);
  });
});

test("the final relay callback prevents a policy change during connection from broadcasting", async t => {
  const f = await fixture(t), id = randomUUID(), relay = f.chain.relay;
  f.chain.relay = async (wire, beforeSubmit) => {
    await f.store.disable();
    return relay(wire, beforeSubmit);
  };
  // Nothing was sent, so the refusal reaches the caller and the request stays signed rather than possibly in flight.
  await assert.rejects(f.service.send("transfer", args(id)), { code: "wallet_locked" });
  assert.equal(f.submissions.length, 0);
  const record = (await f.service.review(id)).records[0];
  assert.equal(record.status, "signed"); assert.equal(record.attempts, 0); assert.equal(record.lastError, undefined);
  assert.notEqual(record.operation.signature, "0x");
  assert.deepEqual(record.reservation, { native: "1300" });
});

test("a policy that expires during approval's chain reads is refused as expired, not as an outdated review", async t => {
  const f = await fixture(t), id = randomUUID();
  let now = Date.now();
  t.mock.method(Date, "now", () => now);
  const expiresAt = now + 60_000;
  await f.store.session(s => s.savePolicy({ ...s.envelope.policy, limits: { ...limits, expiresAt } }));
  const request = { ...args(id), to: "0x0000000000000000000000000000000000000003" };
  assert.equal((await f.service.send("transfer", request)).status, "approval_required");
  const [record] = (await f.service.review(id)).records;
  const balances = f.chain.balances;
  f.chain.balances = async (...rest) => { now = expiresAt; return balances(...rest); };
  await assert.rejects(f.service.approve(id, password, digest(record)), { code: "policy_expired" });
});

test("expired policies refuse new transfers and exact approvals", async t => {
  const f = await fixture(t), pending = randomUUID(), fresh = randomUUID();
  let now = Date.now();
  t.mock.method(Date, "now", () => now);
  const expiresAt = now + 60_000;
  await f.store.session(s => s.savePolicy({ ...s.envelope.policy, limits: { ...limits, expiresAt } }));
  const request = { ...args(pending), to: "0x0000000000000000000000000000000000000003" };
  assert.equal((await f.service.send("transfer", request)).status, "approval_required");
  const [record] = (await f.service.review(pending)).records;

  f.chain.simulate = async () => { now = expiresAt; };
  await assert.rejects(f.service.approve(pending, password, digest(record)), { code: "policy_expired" });
  assert.deepEqual((await f.service.review(pending)).records, [record]);

  f.chain.simulate = async () => assert.fail("an expired policy refuses approval before simulation");
  await assert.rejects(f.service.approve(pending, password, digest(record)), { code: "policy_expired" });
  await assert.rejects(f.service.send("transfer", args(fresh)), { code: "policy_expired" });
  assert.equal((await f.service.review(fresh)).records.length, 0);
  assert.equal(f.submissions.length, 0);
});

test("expiry caps approvals and blocks an approved transfer while it is being prepared", async t => {
  const f = await fixture(t), id = randomUUID();
  let now = Date.now();
  t.mock.method(Date, "now", () => now);
  const expiresAt = now + 60_000;
  await f.store.session(s => s.savePolicy({ ...s.envelope.policy, limits: { ...limits, expiresAt } }));
  const request = { ...args(id), to: "0x0000000000000000000000000000000000000003" };
  assert.equal((await f.service.send("transfer", request)).status, "approval_required");
  const [record] = (await f.service.review(id)).records;
  await f.service.approve(id, password, digest(record));
  assert.equal((await f.service.review(id)).records[0].approval.expiresAt, expiresAt);
  f.chain.simulate = async () => { now = expiresAt; };

  await assert.rejects(f.service.send("transfer", request), { code: "policy_expired" });
  assert.equal(f.submissions.length, 0);
  const [interrupted] = (await f.service.review(id)).records;
  assert.equal(interrupted.status, "approval_required");
  assert.equal(interrupted.operation.signature, "0x");
  assert.equal(interrupted.approval, undefined);
  assert.equal(interrupted.reasons, undefined);
  assert.equal((await f.service.operation(id)).next_action, "Have the user renew the local wallet policy with incentiv-mcp setup, then retry with the same request ID.");

  f.chain.simulate = async () => {};
  const tighter = { native: { ...limits.tokens.native, perTransaction: "500" } };
  await f.store.session(s => s.savePolicy({ ...s.envelope.policy, limits: { ...limits, tokens: tighter, expiresAt: now + 60_000 } }));
  // The renewed policy also caps the amount, so approving the reasons found before expiry would hide that violation.
  await assert.rejects(f.service.approve(id, password, digest(interrupted)), { code: "validation_failed", message: "validation_failed: This request was set aside when the wallet policy expired, so it has nothing to approve until a retry reviews it again. Renew the policy with incentiv-mcp setup if it is still expired, then retry with the same request ID" });
  assert.equal((await f.service.send("transfer", request)).status, "approval_required");
  const [renewed] = (await f.service.review(id)).records;
  assert.deepEqual(renewed.reasons, ["per_transaction_limit", "recipient_not_allowed"]);
  await f.service.approve(id, password, digest(renewed));
  assert.equal((await f.service.send("transfer", request)).status, "submitted");
  assert.equal(f.submissions.length, 1);
});

test("policy renewal lets a pending request seek a fresh review after its capped approval expired", async t => {
  const f = await fixture(t), id = randomUUID();
  let now = Date.now();
  t.mock.method(Date, "now", () => now);
  const expiresAt = now + 60_000;
  await f.store.session(s => s.savePolicy({ ...s.envelope.policy, limits: { ...limits, expiresAt } }));
  const request = { ...args(id), to: "0x0000000000000000000000000000000000000003" };
  await f.service.send("transfer", request);
  await f.service.approve(id, password, digest((await f.service.review(id)).records[0]));
  now = expiresAt;
  await assert.rejects(f.service.send("transfer", request), { code: "policy_expired" });
  assert.equal((await f.service.operation(id)).status, "approval_required");

  await f.store.session(s => s.savePolicy({ ...s.envelope.policy, limits: { ...limits, expiresAt: now + 60_000 } }));
  assert.equal((await f.service.send("transfer", request)).status, "approval_required");
  assert.equal((await f.service.review(id)).records[0].approval, undefined);
  assert.equal(f.submissions.length, 0);
});

test("expiry during signing leaves the saved operation unsigned", async t => {
  const f = await fixture(t), id = randomUUID();
  let now = Date.now();
  t.mock.method(Date, "now", () => now);
  const expiresAt = now + 60_000;
  await f.store.session(s => s.savePolicy({ ...s.envelope.policy, limits: { ...limits, expiresAt } }));
  const request = { ...args(id), to: "0x0000000000000000000000000000000000000003" };
  assert.equal((await f.service.send("transfer", request)).status, "approval_required");
  await f.service.approve(id, password, digest((await f.service.review(id)).records[0]));

  const signRaw = f.service.signRaw.bind(f.service);
  f.service.signRaw = async (...input) => {
    const signature = await signRaw(...input);
    now = expiresAt;
    return signature;
  };
  await assert.rejects(f.service.send("transfer", request), { code: "policy_expired" });
  const [record] = (await f.service.review(id)).records;
  assert.equal(record.status, "approval_required");
  assert.equal(record.operation.signature, "0x");
  assert.equal(record.approval, undefined);
  assert.equal(f.submissions.length, 0);
});

test("a new transfer that expires during the final balance read leaves no review", async t => {
  const f = await fixture(t), id = randomUUID();
  let now = Date.now();
  t.mock.method(Date, "now", () => now);
  const expiresAt = now + 60_000;
  await f.store.session(s => s.savePolicy({ ...s.envelope.policy, limits: { ...limits, expiresAt } }));

  const balances = f.chain.balances;
  f.chain.simulate = async () => {
    f.chain.balances = async (...input) => {
      const result = await balances(...input);
      now = expiresAt;
      return result;
    };
  };
  await assert.rejects(f.service.send("transfer", args(id)), { code: "policy_expired" });
  assert.deepEqual((await f.service.review(id)).records, []);
  assert.equal(f.submissions.length, 0);
});

test("expiry before original relay retains signed evidence and permits reviewed cancellation", async t => {
  const f = await fixture(t), id = randomUUID();
  let now = Date.now();
  t.mock.method(Date, "now", () => now);
  const expiresAt = now + 60_000;
  await f.store.session(s => s.savePolicy({ ...s.envelope.policy, limits: { ...limits, expiresAt } }));
  const relay = f.chain.relay;
  f.chain.relay = async (wire, beforeSubmit) => {
    now = expiresAt;
    return relay(wire, beforeSubmit);
  };
  await assert.rejects(f.service.send("transfer", args(id)), error => error.code === "policy_expired" && /holds its nonce/.test(error.message));
  const [signed] = (await f.service.review(id)).records;
  assert.equal(signed.status, "signed");
  assert.equal(signed.attempts, 0);
  assert.equal(f.submissions.length, 0);
  f.chain.relay = relay;
  // These bytes were never approved, so a later policy change could still permit them, and the refusal offers a retry beside the replacement.
  await f.store.session(s => s.savePolicy({ ...s.envelope.policy, limits: { ...limits, recipients: { mode: "allowlist", addresses: ["0x0000000000000000000000000000000000000003"] }, expiresAt: now + 60_000 } }));
  await assert.rejects(f.service.send("transfer", args(id)), { code: "policy_denied", message: `policy_denied: Current policy does not permit this signed operation; reservation preserved. Retry once the policy permits it, or review a same-nonce replacement with wallet operation resolve ${id} --replace in your local terminal` });
  const [replacement] = (await f.service.reviewReplacement(id)).records;
  assert.equal((await f.service.replace(id, password, digest(replacement))).status, "superseding");
  assert.equal(f.submissions.length, 1);
});

test("a signed exception kept from relay by expiry names its replacement after renewal", async t => {
  const f = await fixture(t), id = randomUUID(), other = "0x0000000000000000000000000000000000000003";
  let now = Date.now();
  t.mock.method(Date, "now", () => now);
  const expiresAt = now + 60_000;
  await f.store.session(s => s.savePolicy({ ...s.envelope.policy, limits: { ...limits, expiresAt } }));
  const request = { ...args(id), to: other };
  assert.equal((await f.service.send("transfer", request)).status, "approval_required");
  await f.service.approve(id, password, digest((await f.service.review(id)).records[0]));
  const relay = f.chain.relay;
  f.chain.relay = async (wire, beforeSubmit) => {
    now = expiresAt;
    return relay(wire, beforeSubmit);
  };
  await assert.rejects(f.service.send("transfer", request), { code: "policy_expired" });
  f.chain.relay = relay;
  assert.equal((await f.service.review(id)).records[0].status, "signed");
  const replace = new RegExp(`cannot be approved again, so review a same-nonce replacement with wallet operation resolve ${id} --replace in your local terminal$`);
  // Renewed with the same limits, the policy still refuses the transfer, and its approval has lapsed for good.
  await f.store.session(s => s.savePolicy({ ...s.envelope.policy, limits: { ...limits, expiresAt: now + 60_000 } }));
  await assert.rejects(f.service.send("transfer", request), { code: "policy_denied", message: replace });
  // A renewed policy that now permits the transfer still cannot approve the signed bytes again.
  await f.store.session(s => s.savePolicy({ ...s.envelope.policy, limits: { ...limits, recipients: { mode: "allowlist", addresses: [recipient, other] }, expiresAt: now + 60_000 } }));
  await assert.rejects(f.service.send("transfer", request), { code: "approval_required", message: replace });
  assert.equal(f.submissions.length, 0);
  const [replacement] = (await f.service.reviewReplacement(id)).records;
  assert.equal((await f.service.replace(id, password, digest(replacement))).status, "superseding");
});

test("an old exposure review is checked against current balances before exact approval", async t => {
  const f = await fixture(t), id = randomUUID(), balances = f.chain.balances;
  const request = { ...args(id), to: "0x0000000000000000000000000000000000000003" };
  assert.equal((await f.service.send("transfer", request)).status, "approval_required");
  // An older build could record this reason for dust in an unlisted token.
  await f.store.session(async session => {
    const journal = await Journal.open(session);
    const record = journal.data.records.find(record => record.requestId === id);
    record.reasons.push("exposure_limit");
    await journal.save();
  });
  const [reviewed] = (await f.service.review(id, { forApproval: true })).records;
  assert.ok(reviewed.reasons.includes("exposure_limit"));

  f.chain.balances = async (...params) => ({ ...await balances(...params), native: "10000001" });
  await assert.rejects(f.service.approve(id, password, digest(reviewed)), { code: "policy_denied", message: /reduce wallet funding/ });
  assert.equal(f.submissions.length, 0);

  f.chain.balances = balances;
  await f.service.approve(id, password, digest(reviewed));
  assert.equal((await f.service.send("transfer", request)).status, "submitted");
});

test("a signed exception refused for exposure while its approval is live is offered a retry", async t => {
  const f = await fixture(t), id = randomUUID(), relay = f.chain.relay, balances = f.chain.balances;
  const request = { ...args(id), to: "0x0000000000000000000000000000000000000003" };
  assert.equal((await f.service.send("transfer", request)).status, "approval_required");
  await f.service.approve(id, password, digest((await f.service.review(id)).records[0]));
  f.chain.relay = async wire => { await relay(wire); throw new Error("lost response"); };
  assert.equal((await f.service.send("transfer", request)).status, "submission_unknown");
  // Funds that arrive after approval break the exposure limit, but the approval stays valid, so the refusal does not say it cannot be approved again.
  f.chain.balances = async (_wallet, tokens) => Object.fromEntries(tokens.map(token => [token.toLowerCase(), token === "native" ? "20000000" : "0"]));
  await assert.rejects(f.service.send("transfer", request), { code: "policy_denied", message: `policy_denied: Current policy does not permit this signed operation; reservation preserved. Retry once the policy permits it, or review a same-nonce replacement with wallet operation resolve ${id} --replace in your local terminal` });
  f.chain.balances = balances;
  f.chain.relay = relay;
  assert.equal((await f.service.send("transfer", request)).status, "submitted");
  assert.deepEqual(f.submissions[0], f.submissions[1]);
});

test("a gas token the paymaster cannot take reaches the agent with its reason, not a generic failure", async t => {
  const f = await fixture(t), id = randomUUID();
  f.chain.build = async () => { throw new WalletError("gas_token_unavailable", "Could not price gas in USDT: no USDT/WCENT pool at the paymaster's 0.3% fee quotes it. Use a new request ID with gas in CENT or USDC"); };
  await assert.rejects(f.service.send("transfer", args(id)), error => error.code === "gas_token_unavailable" && /Could not price gas in USDT/.test(error.message));
  assert.equal(f.submissions.length, 0);
  // Refused before review or signing, the transfer takes no journal capacity.
  assert.equal((await f.service.review(id)).records.length, 0);
});

test("in-policy swaps sign automatically and recheck the route before signing and broadcast", async t => {
  for (const failAt of [0, 2, 4]) await t.test(`failAt=${failAt}`, async t => {
    const f = await fixture(t), id = randomUUID(), ctx = new Ctx(MAINNET);
    const input = { address: MAINNET.manifest.canonicalTokens.USDC.address.toLowerCase(), decimals: 18, symbol: "USDC" };
    const output = { address: "native", decimals: 18, symbol: "CENT" };
    f.chain.token = async ref => ref === "USDC" || ref === input.address ? input : output;
    f.chain.balances = async () => ({ native: "1000000", [input.address]: "1000000" });
    let checks = 0;
    f.chain.verifySwap = async () => { if (++checks === failAt) throw new Error("quote changed"); };
    f.chain.build = async (wallet, intent, state, deadline) => {
      assert.ok(deadline <= Math.floor(Date.now() / 1000) + 60);
      const built = unsigned(wallet, { to: recipient, amount: intent.amount }, state);
      const calls = buildSwapCalls(ctx, input, output, planRoute(ctx, input, output), BigInt(intent.amount), BigInt(intent.minimumOut), wallet.account, true, BigInt(deadline));
      built.op.callData = encodeExecuteBatch(calls);
      built.userOpHash = computeUserOpHash(built.op, MAINNET.identity.entryPoint.address, MAINNET.identity.chainId);
      return built;
    };
    await f.store.session(async s => {
      const calls = buildSwapCalls(ctx, input, output, planRoute(ctx, input, output), 1000n, 995n, s.envelope.account, true, BigInt(Math.floor(Date.now() / 1000) + 60));
      const targets = {};
      for (const call of calls) (targets[call.to.toLowerCase()] ??= []).push(call.data.slice(0, 10));
      await s.savePolicy({ ...s.envelope.policy, limits: { ...limits, swaps: true, tokens: { ...limits.tokens, [input.address]: limits.tokens.native }, targets, maxBatchCalls: 4, trustedRpcOrigins: ["https://rpc.incentiv.io"] } });
    });
    const request = { request_id: id, token_in: "USDC", token_out: "CENT", amount_in: "0.000000000000001", minimum_out: "0.000000000000000995" };
    if (failAt) await assert.rejects(f.service.send("swap", request));
    else assert.equal((await f.service.send("swap", request)).status, "submitted");
    assert.equal(f.submissions.length, failAt ? 0 : 1);
    const record = (await f.service.review(id)).records[0];
    // A route refused at the broadcast boundary sent nothing, so the signed bytes stay signed.
    if (failAt === 4) assert.equal(record.status, "signed");
    // A swap refused before signing is not journaled.
    if (failAt === 2) assert.equal(record, undefined);
    else assert.equal(record.approval, undefined, "policy-authorized swaps need no per-operation approval");
    if (!failAt) {
      f.setReceipt({ success: true, actualGasCost: 200n, transactionHash: `0x${"55".repeat(32)}` });
      assert.equal((await f.service.operation(id)).status, "confirmed");
      assert.equal((await f.service.send("swap", request)).status, "confirmed");
      assert.equal(f.submissions.length, 1);
    }
  });
});

test("an unsigned swap near its deadline can be reviewed under the same request ID", async t => {
  for (const stage of ["before re-approval", "during re-approval simulation", "at the final send snapshot", "after a send simulation rejection"]) await t.test(stage, async t => {
    const f = await fixture(t), id = randomUUID(), ctx = new Ctx(MAINNET);
    const input = { address: "native", decimals: 18, symbol: "CENT" };
    const output = { address: MAINNET.manifest.canonicalTokens.USDC.address.toLowerCase(), decimals: 18, symbol: "USDC" };
    f.chain.token = async ref => ref === "USDC" || ref === output.address ? output : input;
    f.chain.verifySwap = async () => {};
    f.chain.build = async (wallet, intent, state, deadline) => {
      const built = unsigned(wallet, { to: recipient, amount: intent.amount }, state);
      const calls = buildSwapCalls(ctx, input, output, planRoute(ctx, input, output), BigInt(intent.amount), BigInt(intent.minimumOut), wallet.account, true, BigInt(deadline));
      built.op.callData = encodeExecuteBatch(calls);
      built.userOpHash = computeUserOpHash(built.op, MAINNET.identity.entryPoint.address, MAINNET.identity.chainId);
      return built;
    };
    let now = Date.now();
    t.mock.method(Date, "now", () => now);
    const request = { request_id: id, token_in: "CENT", token_out: "USDC", amount_in: "0.000000000000001", minimum_out: "0.000000000000000995" };
    assert.equal((await f.service.send("swap", request)).status, "approval_required");
    const [review] = (await f.service.review(id, { forApproval: true })).records;
    await f.service.approve(id, password, digest(review));
    const [approved] = (await f.service.review(id, { forApproval: true })).records;
    assert.ok(now < approved.approval.expiresAt);

    const simulate = f.chain.simulate, state = f.chain.state, balances = f.chain.balances;
    if (stage === "at the final send snapshot") {
      now = (approved.deadline - 12) * 1000;
      let reads = 0, signatures = 0;
      const sign = f.service.signRaw.bind(f.service);
      f.service.signRaw = (...args) => { signatures++; return sign(...args); };
      f.chain.balances = async (...args) => { const result = await balances(...args); reads++; return result; };
      f.chain.state = async () => {
        const current = await state();
        return reads < 2 ? current : { ...current, block: current.block + 1n, blockHash: `0x${"01".repeat(32)}`, timestamp: approved.deadline - 10 };
      };
      await assert.rejects(f.service.send("swap", request),
        { code: "approval_required", message: /swap deadline.*same request ID/ });
      assert.equal(signatures, 0);
    } else if (stage === "after a send simulation rejection") {
      // The local clock still shows time left, but the chain clock has passed the deadline, so the router reverts.
      now = (approved.deadline - 12) * 1000;
      f.chain.state = async () => ({ ...await state(), timestamp: approved.deadline + 1 });
      f.chain.simulate = async () => { throw new WalletError("simulation_failed", "Transaction too old"); };
      await assert.rejects(f.service.send("swap", request),
        { code: "approval_required", message: /swap deadline.*same request ID/ });
    } else {
      if (stage === "before re-approval") now = approved.deadline * 1000;
      else f.chain.simulate = async () => { now = approved.deadline * 1000; };
      await assert.rejects(f.service.approve(id, password, digest(approved)),
        { code: "approval_required", message: /reviewed swap deadline.*same request ID/ });
    }
    f.chain.simulate = simulate;
    f.chain.state = state;
    f.chain.balances = balances;
    const [stale] = (await f.service.review(id)).records;
    assert.equal(stale.approval, undefined);
    assert.equal(stale.status, "approval_required");

    assert.equal((await f.service.send("swap", request)).status, "approval_required");
    const [refreshed] = (await f.service.review(id, { forApproval: true })).records;
    assert.equal(refreshed.requestId, id);
    assert.equal(refreshed.intentHash, approved.intentHash);
    assert.notEqual(refreshed.userOpHash, approved.userOpHash);
    assert.ok(refreshed.deadline > approved.deadline);
    assert.equal(f.submissions.length, 0);
  });
});

test("swap preflight verifies fresh blocks, contract pins, pool identity and zero allowance", async () => {
  const config = structuredClone(MAINNET), code = "0x6001";
  for (const pin of [...Object.values(config.manifest.contracts), ...Object.values(config.manifest.canonicalTokens)]) pin.codeHash = keccak256(code);
  const chain = new WalletChain(new Ctx(config)), factory = recipient;
  const input = config.manifest.canonicalTokens.USDC.address, output = config.manifest.contracts.wcent.address;
  chain.token = async ref => ({ address: ref, decimals: 18, symbol: "test" });
  chain.quote = async (_intent, _limits, block) => assert.equal(block, 123n);
  let allowance = 0n, fee = 3000, runtime = code;
  chain.clients.splice(0, chain.clients.length, {
    getCode: async ({ blockNumber }) => { assert.equal(blockNumber, 123n); return runtime; },
    readContract: async ({ functionName, blockNumber }) => {
      assert.equal(blockNumber, 123n);
      return { factory, getPool: input, token0: input, token1: output, fee, allowance }[functionName];
    },
  });
  const intent = { kind: "swap", token: input, tokenOut: output, amount: "1000", minimumOut: "995", feeTier: 3000 };
  const state = { block: 123n, timestamp: Math.floor(Date.now() / 1000) };
  await chain.verifySwap({ account: recipient }, intent, limits, state);
  allowance = 1n; await assert.rejects(chain.verifySwap({ account: recipient }, intent, limits, state), /allowance/);
  allowance = 0n; fee = 100; await assert.rejects(chain.verifySwap({ account: recipient }, intent, limits, state), /pool/);
  fee = 3000; runtime = "0x6002"; await assert.rejects(chain.verifySwap({ account: recipient }, intent, limits, state), /code/);
  await assert.rejects(chain.verifySwap({ account: recipient }, intent, limits, { ...state, timestamp: state.timestamp - 61 }), /stale/);
});

test("receipt settlement requires canonical confirmed inclusion", async t => {
  const chain = new WalletChain(new Ctx(MAINNET)), hash = `0x${"11".repeat(32)}`, tx = `0x${"22".repeat(32)}`, blockHash = `0x${"33".repeat(32)}`;
  const event = parseAbiItem("event UserOperationEvent(bytes32 indexed userOpHash, address indexed sender, address indexed paymaster, uint256 nonce, bool success, uint256 actualGasCost, uint256 actualGasUsed)");
  const zero = `0x${"00".repeat(20)}`;
  const log = { address: MAINNET.identity.entryPoint.address, topics: encodeEventTopics({ abi: [event], eventName: "UserOperationEvent", args: { userOpHash: hash, sender: recipient, paymaster: zero } }), data: encodeAbiParameters([{ type: "uint256" }, { type: "bool" }, { type: "uint256" }, { type: "uint256" }], [0n, true, 200n, 100n]) };
  let canonical = blockHash;
  chain.clients.splice(0, chain.clients.length, {
    getTransactionReceipt: async () => ({ status: "success", transactionHash: tx, blockNumber: 10n, blockHash, logs: [log] }),
    getBlock: async () => ({ hash: canonical }), getBlockNumber: async () => 12n,
  });
  t.mock.method(globalThis, "fetch", async (_url, options) => {
    const request = JSON.parse(options.body);
    return Response.json({ jsonrpc: "2.0", id: request.id, result: { receipt: { transactionHash: tx } } });
  });
  const record = { intent: { kind: "transfer" }, userOpHash: hash, nonce: "0", operation: { sender: recipient } };
  assert.equal((await chain.receipt(record)).actualGasCost, 200n);
  canonical = `0x${"44".repeat(32)}`;
  await assert.rejects(chain.receipt(record), /canonical/);
});

test("a reorg reopens a main-lane settlement before a new transfer can sign", async t => {
  const f = await fixture(t), id = randomUUID(), state = f.chain.state;
  const blockHash = `0x${"11".repeat(32)}`, tx = `0x${"22".repeat(32)}`;
  let nonce = 0n, canonical = blockHash;
  f.chain.state = async () => ({ ...await state(), nonce, block: 12n });
  f.chain.canonicalBlockHash = async () => canonical;

  await f.service.send("transfer", args(id));
  nonce = 1n;
  f.setReceipt({ transactionHash: tx, success: true, actualGasCost: 100n, blockNumber: 10n, blockHash });
  assert.equal((await f.service.operation(id)).status, "confirmed");
  nonce = 0n;
  canonical = `0x${"33".repeat(32)}`;
  f.setReceipt(undefined);
  assert.equal((await f.service.operation(id)).status, "submission_unknown");
  await assert.rejects(f.service.send("transfer", args(randomUUID())), { code: "operation_pending" });
  assert.equal(f.submissions.length, 1);
  await f.store.session(async s => assert.deepEqual((await Journal.open(s)).used(), { native: "1300" }));
});

test("a new request fills an unused nonce below a request a reorg reopened, which is retried at its own nonce once that settles", async t => {
  const f = await fixture(t), reopened = randomUUID(), fresh = randomUUID(), state = f.chain.state;
  const blockHash = `0x${"11".repeat(32)}`, transactionHash = `0x${"22".repeat(32)}`;
  let nonce = 1n, canonical = blockHash, balance = 1_000_000n, settled = new Set();
  f.chain.state = async () => ({ ...await state(), nonce, block: 12n, deployed: true });
  f.chain.canonicalBlockHash = async () => canonical;
  f.chain.externalReceipt = async () => undefined;
  f.chain.balances = async (_wallet, tokens) => Object.fromEntries(tokens.map(token => [token.toLowerCase(), token === "native" ? balance.toString() : "0"]));
  f.chain.receipt = async record => settled.has(record.requestId) ? { transactionHash, success: true, actualGasCost: 100n, blockNumber: 10n, blockHash: canonical } : undefined;
  const used = () => f.store.session(async s => (await Journal.open(s)).used());

  // Another copy of the account used nonce 0 and this wallet settled nonce 1; a reorg then removes both.
  assert.equal((await f.service.send("transfer", args(reopened))).status, "submitted");
  nonce = 2n; settled.add(reopened);
  assert.equal((await f.service.operation(reopened)).status, "confirmed");
  nonce = 0n; canonical = `0x${"33".repeat(32)}`; settled.delete(reopened);
  assert.equal((await f.service.operation(reopened)).status, "submission_unknown");
  await assert.rejects(f.service.send("transfer", args(reopened)), { code: "operation_pending", message: /Another request can use that nonce, but only one the user needs, never a repeat of a recorded request under a new request ID/ });

  // The reopened request's reservation still counts beside the new one.
  balance = 2000n;
  await assert.rejects(f.service.send("transfer", args(randomUUID())), { code: "policy_denied" });
  balance = 1_000_000n;
  assert.equal((await f.service.send("transfer", args(fresh))).status, "submitted");
  assert.equal(BigInt(f.submissions.at(-1).nonce), 0n);
  assert.deepEqual(await used(), { native: "2600" });
  // The new request now owns the account nonce, so neither another request nor the reopened one can go first.
  await assert.rejects(f.service.send("transfer", args(randomUUID())), { code: "operation_pending", message: new RegExp(fresh) });
  await assert.rejects(f.service.send("transfer", args(reopened)), { code: "operation_pending", message: new RegExp(fresh) });

  nonce = 1n; settled.add(fresh);
  assert.equal((await f.service.operation(fresh)).status, "confirmed");
  const submissions = f.submissions.length;
  assert.equal((await f.service.send("transfer", args(reopened))).status, "submitted");
  assert.equal(f.submissions.length, submissions + 1);
  assert.deepEqual(f.submissions.at(-1), f.submissions[0]);
});

test("a new request's first submission still counts a reopened request's reservation, and only its retry leaves it out", async t => {
  const f = await fixture(t), reopened = randomUUID(), fresh = randomUUID(), state = f.chain.state;
  const blockHash = `0x${"11".repeat(32)}`, transactionHash = `0x${"22".repeat(32)}`;
  let nonce = 1n, canonical = blockHash, balance = 1_000_000n, settled = false;
  f.chain.state = async () => ({ ...await state(), nonce, block: 12n, deployed: true });
  f.chain.canonicalBlockHash = async () => canonical;
  f.chain.externalReceipt = async () => undefined;
  f.chain.balances = async (_wallet, tokens) => Object.fromEntries(tokens.map(token => [token.toLowerCase(), token === "native" ? balance.toString() : "0"]));
  f.chain.receipt = async () => settled ? { transactionHash, success: true, actualGasCost: 100n, blockNumber: 10n, blockHash: canonical } : undefined;

  // A reorg reopens the request at nonce 1 and frees nonce 0, which another copy of the account had used.
  assert.equal((await f.service.send("transfer", args(reopened))).status, "submitted");
  nonce = 2n; settled = true;
  assert.equal((await f.service.operation(reopened)).status, "confirmed");
  nonce = 0n; canonical = `0x${"33".repeat(32)}`; settled = false;
  assert.equal((await f.service.operation(reopened)).status, "submission_unknown");

  // The balance covers both requests while the new one is signed, and only one of them by the time it is first sent.
  balance = 2600n;
  const submissions = f.submissions.length, sign = f.service.signRaw.bind(f.service);
  f.service.signRaw = async (...a) => { const signature = await sign(...a); balance = 1300n; return signature; };
  await assert.rejects(f.service.send("transfer", args(fresh)), { code: "policy_denied", message: /Balance cannot cover/ });
  assert.equal((await f.service.review(fresh)).records[0].status, "signed");
  assert.equal(f.submissions.length, submissions);

  // Signed, it holds the account nonce, so nothing else can go first: its retry needs only its own spend.
  balance = 1299n;
  await assert.rejects(f.service.send("transfer", args(fresh)), { code: "policy_denied", message: /Balance cannot cover/ });
  balance = 1300n;
  assert.equal((await f.service.send("transfer", args(fresh))).status, "submitted");
  assert.equal(f.submissions.length, submissions + 1);
});

test("a nonce gap preserves an exact approval for a request above the gap", async t => {
  const f = await fixture(t), reopened = randomUUID(), approved = randomUUID(), state = f.chain.state;
  const blockHash = `0x${"11".repeat(32)}`, transactionHash = `0x${"22".repeat(32)}`;
  let nonce = 1n, canonical = blockHash, settled = false;
  f.chain.state = async () => ({ ...await state(), nonce, block: 12n, deployed: true });
  f.chain.canonicalBlockHash = async () => canonical;
  f.chain.externalReceipt = async () => undefined;
  f.chain.receipt = async record => settled && record.requestId === reopened
    ? { transactionHash, success: true, actualGasCost: 100n, blockNumber: 10n, blockHash: canonical } : undefined;
  const approvedArgs = { ...args(approved), to: "0x0000000000000000000000000000000000000003" };
  const review = async () => (await f.service.review(approved)).records[0];

  assert.equal((await f.service.send("transfer", args(reopened))).status, "submitted");
  nonce = 2n; settled = true;
  assert.equal((await f.service.operation(reopened)).status, "confirmed");
  assert.equal((await f.service.send("transfer", approvedArgs)).status, "approval_required");
  await f.service.approve(approved, password, digest(await review()));
  const exact = await review();

  nonce = 0n; canonical = `0x${"33".repeat(32)}`; settled = false;
  await assert.rejects(f.service.send("transfer", approvedArgs), {
    code: "operation_pending", message: new RegExp(`never a repeat of a recorded request under a new request ID; once it settles, retry request ${reopened}, then retry this request$`),
  });
  const postponed = await review();
  assert.equal(postponed.status, "approval_required");
  assert.deepEqual(postponed.approval, exact.approval);
  assert.equal(f.submissions.length, 1);

  nonce = 2n; settled = true;
  assert.equal((await f.service.send("transfer", approvedArgs)).status, "submitted");
  assert.equal((await review()).userOpHash, exact.userOpHash);
});

test("a nonce gap tells an approved request to retry before a reopened request at a higher nonce", async t => {
  const f = await fixture(t), approved = randomUUID(), reopened = randomUUID(), state = f.chain.state;
  const blockHash = `0x${"11".repeat(32)}`, transactionHash = `0x${"22".repeat(32)}`;
  let nonce = 1n, canonical = blockHash, settled = false;
  f.chain.state = async () => ({ ...await state(), nonce, block: 12n, deployed: true });
  f.chain.canonicalBlockHash = async () => canonical;
  f.chain.externalReceipt = async () => undefined;
  f.chain.receipt = async record => settled && record.requestId === reopened
    ? { transactionHash, success: true, actualGasCost: 100n, blockNumber: 10n, blockHash: canonical } : undefined;
  const approvedArgs = { ...args(approved), to: "0x0000000000000000000000000000000000000003" };

  assert.equal((await f.service.send("transfer", approvedArgs)).status, "approval_required");
  const [review] = (await f.service.review(approved)).records;
  await f.service.approve(approved, password, digest(review));
  // Another copy uses nonce 1, then this wallet uses nonce 2 before the chain reorgs.
  nonce = 2n;
  assert.equal((await f.service.send("transfer", args(reopened))).status, "submitted");
  nonce = 3n; settled = true;
  assert.equal((await f.service.operation(reopened)).status, "confirmed");
  nonce = 0n; settled = false; canonical = `0x${"33".repeat(32)}`;

  await assert.rejects(f.service.send("transfer", approvedArgs), {
    code: "operation_pending", message: /never a repeat of a recorded request under a new request ID; once it settles, retry this request$/,
  });
  nonce = 1n;
  assert.equal((await f.service.send("transfer", approvedArgs)).status, "submitted");
  assert.equal(BigInt(f.submissions.at(-1).nonce), 1n);
});

test("a nonce rollback during simulation keeps the exact approval for retry", async t => {
  const f = await fixture(t), id = randomUUID(), state = f.chain.state;
  const intent = { ...args(id), to: "0x0000000000000000000000000000000000000003" };
  const review = async () => (await f.service.review(id)).records[0];
  let nonce = 1n;
  f.chain.state = async () => ({ ...await state(), nonce, deployed: true });
  assert.equal((await f.service.send("transfer", intent)).status, "approval_required");
  await f.service.approve(id, password, digest(await review()));
  const exact = await review(), simulate = f.chain.simulate;
  f.chain.simulate = async validated => { await simulate(validated); nonce = 0n; };

  await assert.rejects(f.service.send("transfer", intent), {
    code: "operation_pending", message: /never a repeat of a recorded request under a new request ID; once it settles, retry this request$/,
  });
  const postponed = await review();
  assert.equal(postponed.status, "approval_required");
  assert.deepEqual(postponed.approval, exact.approval);
  assert.equal(f.submissions.length, 0);

  nonce = 1n;
  f.chain.simulate = simulate;
  assert.equal((await f.service.send("transfer", intent)).status, "submitted");
  assert.equal((await review()).userOpHash, exact.userOpHash);
});

test("a request built on the nonce a reopened request holds is sent again under a new request ID", async t => {
  const f = await fixture(t), approved = randomUUID(), reopened = randomUUID(), later = randomUUID(), state = f.chain.state;
  const blockHash = `0x${"11".repeat(32)}`, transactionHash = `0x${"22".repeat(32)}`;
  let nonce = 1n, canonical = blockHash, settled = false, laterSettled = false;
  f.chain.state = async () => ({ ...await state(), nonce, block: 12n, deployed: true });
  f.chain.canonicalBlockHash = async () => canonical;
  f.chain.externalReceipt = async () => undefined;
  f.chain.receipt = async record => (settled && record.requestId === reopened) || (laterSettled && record.requestId === later)
    ? { transactionHash, success: true, actualGasCost: 100n, blockNumber: 10n, blockHash: canonical } : undefined;
  const approvedArgs = { ...args(approved), to: "0x0000000000000000000000000000000000000003" };

  // A request awaiting review holds no nonce, so the next request is built on the very same one.
  assert.equal((await f.service.send("transfer", approvedArgs)).status, "approval_required");
  const [review] = (await f.service.review(approved)).records;
  await f.service.approve(approved, password, digest(review));
  assert.equal((await f.service.send("transfer", args(reopened))).status, "submitted");
  assert.equal(BigInt(f.submissions.at(-1).nonce), 1n);
  nonce = 2n; settled = true;
  assert.equal((await f.service.operation(reopened)).status, "confirmed");
  // Another copy of the account used nonce 0 and a reorg removed both operations.
  nonce = 0n; canonical = `0x${"33".repeat(32)}`; settled = false;
  assert.equal((await f.service.operation(reopened)).status, "submission_unknown");

  // Sending the reopened request spends the nonce this one was built on, so a retry of it could never follow.
  await assert.rejects(f.service.send("transfer", approvedArgs), {
    code: "operation_pending",
    message: new RegExp(`retry request ${reopened}, which takes the nonce this request was built on, so send this operation under a new request ID$`),
  });
  // The status read gives the same answer as the refusal, rather than a retry of this request ID.
  const takenAction = `Request ${reopened} holds the nonce this request was built on, so this request can never be sent. Send this operation under a new request ID instead.`;
  assert.equal((await f.service.operation(approved)).next_action, takenAction);
  assert.equal((await f.service.get()).pending_operations.find(op => op.request_id === approved).next_action, takenAction);
  // Once another request uses nonce 0, the reopened request holds the account nonce, and the refusal still names it as
  // the request that takes this one's nonce, not as one to wait for before a retry.
  nonce = 1n;
  await assert.rejects(f.service.send("transfer", approvedArgs), { code: "operation_pending", detail: takenAction });
  assert.equal((await f.service.operation(approved)).next_action, takenAction);
  nonce = 2n; settled = true;
  assert.equal((await f.service.operation(reopened)).status, "confirmed");
  // Once that request settles its nonce is used, and the approved bytes still cannot be sent.
  assert.equal((await f.service.operation(approved)).next_action, takenAction.replace("holds", "used"));
  // A later request holding the account nonce does not make this one worth retrying either.
  assert.equal((await f.service.send("transfer", args(later))).status, "submitted");
  await assert.rejects(f.service.send("transfer", approvedArgs), { code: "operation_pending", detail: takenAction.replace("holds", "used") });
  assert.equal((await f.service.operation(approved)).next_action, takenAction.replace("holds", "used"));
  nonce = 3n; laterSettled = true;
  assert.equal((await f.service.operation(later)).status, "confirmed");
  await assert.rejects(f.service.send("transfer", approvedArgs), { code: "validation_failed" });
  assert.equal(f.submissions.length, 2);
});


test("a request an RPC failure interrupted still reports the request that took its nonce", async t => {
  const f = await fixture(t), approved = randomUUID(), reopened = randomUUID(), state = f.chain.state;
  const blockHash = `0x${"11".repeat(32)}`, transactionHash = `0x${"22".repeat(32)}`;
  let nonce = 1n, canonical = blockHash, settled = false, stateReads = 0, failRead = 0;
  f.chain.state = async () => {
    if (++stateReads === failRead) throw new WalletError("rpc_unavailable", "RPC unavailable");
    return { ...await state(), nonce, block: 12n, deployed: true };
  };
  f.chain.canonicalBlockHash = async () => canonical;
  f.chain.externalReceipt = async () => undefined;
  f.chain.receipt = async record => settled && record.requestId === reopened
    ? { transactionHash, success: true, actualGasCost: 100n, blockNumber: 10n, blockHash: canonical } : undefined;
  const approvedArgs = { ...args(approved), to: "0x0000000000000000000000000000000000000003" };
  assert.equal((await f.service.send("transfer", approvedArgs)).status, "approval_required");
  await f.service.approve(approved, password, digest((await f.service.review(approved)).records[0]));
  assert.equal((await f.service.send("transfer", args(reopened))).status, "submitted");
  nonce = 2n; settled = true;
  assert.equal((await f.service.operation(reopened)).status, "confirmed");
  nonce = 0n; canonical = `0x${"33".repeat(32)}`; settled = false;
  assert.equal((await f.service.operation(reopened)).status, "submission_unknown");
  // The precheck passes over the gap, and the account read inside preparation then fails.
  failRead = stateReads + 3;
  await assert.rejects(f.service.send("transfer", approvedArgs), { code: "rpc_unavailable" });
  assert.equal((await f.service.review(approved)).records[0].lastError, "rpc_unavailable");

  // Another request used nonce 0, so the reopened request holds the account nonce and takes this one's nonce. The
  // refusal leaves the earlier error recorded, and the status still names that request rather than a retry.
  nonce = 1n;
  const takenAction = `Request ${reopened} holds the nonce this request was built on, so this request can never be sent. Send this operation under a new request ID instead.`;
  await assert.rejects(f.service.send("transfer", approvedArgs), { code: "operation_pending", detail: takenAction });
  assert.equal((await f.service.operation(approved)).next_action, takenAction);
  assert.equal((await f.service.get()).pending_operations.find(op => op.request_id === approved).next_action, takenAction);
  assert.equal(f.submissions.length, 1);
});

test("an expired policy asks for renewal, not a new request ID, even when another request took the approved nonce", async t => {
  const f = await fixture(t), approved = randomUUID(), reopened = randomUUID(), state = f.chain.state;
  const blockHash = `0x${"11".repeat(32)}`, transactionHash = `0x${"22".repeat(32)}`;
  let now = Date.now(), nonce = 1n, canonical = blockHash, settled = false;
  t.mock.method(Date, "now", () => now);
  const expiresAt = now + 3_600_000;
  await f.store.session(s => s.savePolicy({ ...s.envelope.policy, limits: { ...limits, expiresAt } }));
  f.chain.state = async () => ({ ...await state(), nonce, block: 12n, deployed: true });
  f.chain.canonicalBlockHash = async () => canonical;
  f.chain.externalReceipt = async () => undefined;
  f.chain.receipt = async record => settled && record.requestId === reopened
    ? { transactionHash, success: true, actualGasCost: 100n, blockNumber: 10n, blockHash: canonical } : undefined;
  const approvedArgs = { ...args(approved), to: "0x0000000000000000000000000000000000000003" };
  const review = async () => (await f.service.review(approved)).records[0];
  assert.equal((await f.service.send("transfer", approvedArgs)).status, "approval_required");
  await f.service.approve(approved, password, digest(await review()));
  assert.equal((await f.service.send("transfer", args(reopened))).status, "submitted");
  nonce = 2n; settled = true;
  assert.equal((await f.service.operation(reopened)).status, "confirmed");
  nonce = 1n; canonical = `0x${"33".repeat(32)}`; settled = false;
  assert.equal((await f.service.operation(reopened)).status, "submission_unknown");

  // send refuses an expired policy before anything else and records nothing, so the status reads the policy itself.
  now = expiresAt;
  await assert.rejects(f.service.send("transfer", approvedArgs), { code: "policy_expired" });
  const renewAction = "Have the user renew the local wallet policy with incentiv-mcp setup, then retry with the same request ID.";
  assert.equal((await f.service.operation(approved)).next_action, renewAction);
  assert.equal((await f.service.get()).pending_operations.find(op => op.request_id === approved).next_action, renewAction);

  // The renewed policy voids the old approval, so once the reopened request settles the same ID builds again.
  await f.store.session(s => s.savePolicy({ ...s.envelope.policy, limits: { ...limits, expiresAt: now + 3_600_000 } }));
  nonce = 2n; settled = true;
  assert.equal((await f.service.operation(reopened)).status, "confirmed");
  assert.equal((await f.service.send("transfer", approvedArgs)).status, "approval_required");
  assert.equal((await review()).nonce, "2");
});

test("a settlement recorded without its block is no proof that the approved nonce was used", async t => {
  const f = await fixture(t), approved = randomUUID(), legacy = randomUUID(), state = f.chain.state;
  const blockHash = `0x${"11".repeat(32)}`, transactionHash = `0x${"22".repeat(32)}`;
  let nonce = 1n, canonical = blockHash, settled = false;
  f.chain.state = async () => ({ ...await state(), nonce, block: 12n, deployed: true });
  f.chain.canonicalBlockHash = async () => canonical;
  f.chain.externalReceipt = async () => undefined;
  f.chain.receipt = async record => settled && record.requestId === legacy
    ? { transactionHash, success: true, actualGasCost: 100n, blockNumber: 10n, blockHash: canonical } : undefined;
  const approvedArgs = { ...args(approved), to: "0x0000000000000000000000000000000000000003" };
  assert.equal((await f.service.send("transfer", approvedArgs)).status, "approval_required");
  await f.service.approve(approved, password, digest((await f.service.review(approved)).records[0]));
  const approvedHash = (await f.service.review(approved)).records[0].userOpHash;
  assert.equal((await f.service.send("transfer", args(legacy))).status, "submitted");
  nonce = 2n; settled = true;
  assert.equal((await f.service.operation(legacy)).status, "confirmed");
  // Releases before v0.4.0 recorded no settlement block, so no reorg check can reopen this settlement.
  await f.store.session(async s => {
    const journal = await Journal.open(s), record = journal.data.records.find(r => r.requestId === legacy);
    delete record.settledBlock; delete record.settledBlockHash; await journal.save();
  });

  // A reorg removes the settlement and frees nonce 1, which the status cannot tell from the journal alone.
  nonce = 1n; canonical = `0x${"33".repeat(32)}`; settled = false;
  assert.equal((await f.service.operation(legacy)).status, "confirmed");
  assert.equal((await f.service.operation(approved)).next_action, undefined);
  assert.equal((await f.service.get()).pending_operations.find(op => op.request_id === approved).next_action, undefined);
  assert.equal((await f.service.send("transfer", approvedArgs)).status, "submitted");
  assert.equal(f.submissions.at(-1).nonce, "0x1");
  assert.equal((await f.service.operation(approved)).user_op_hash, approvedHash);
});

test("a request a balance read reopens on the nonce this one was built on is named as taking it", async t => {
  const f = await fixture(t), approved = randomUUID(), reopened = randomUUID(), state = f.chain.state;
  const blockHash = `0x${"11".repeat(32)}`, transactionHash = `0x${"22".repeat(32)}`;
  let nonce = 1n, canonical = blockHash, settled = false, hashReads = 0, reorg = false;
  f.chain.state = async () => ({ ...await state(), nonce, block: 12n, deployed: true });
  // The reorg shows only from the second block hash read of the send, the one its first balance read makes.
  f.chain.canonicalBlockHash = async () => {
    if (reorg && ++hashReads === 2) { canonical = `0x${"33".repeat(32)}`; settled = false; }
    return canonical;
  };
  f.chain.externalReceipt = async () => undefined;
  f.chain.receipt = async record => settled && record.requestId === reopened
    ? { transactionHash, success: true, actualGasCost: 100n, blockNumber: 10n, blockHash: canonical } : undefined;
  const approvedArgs = { ...args(approved), to: "0x0000000000000000000000000000000000000003" };
  assert.equal((await f.service.send("transfer", approvedArgs)).status, "approval_required");
  await f.service.approve(approved, password, digest((await f.service.review(approved)).records[0]));
  assert.equal((await f.service.send("transfer", args(reopened))).status, "submitted");
  nonce = 2n; settled = true;
  assert.equal((await f.service.operation(reopened)).status, "confirmed");
  // The removed block puts the request back on nonce 1 after the precheck has passed, with nothing pending.
  nonce = 1n; reorg = true;

  const takenAction = `Request ${reopened} holds the nonce this request was built on, so this request can never be sent. Send this operation under a new request ID instead.`;
  await assert.rejects(f.service.send("transfer", approvedArgs), { code: "operation_pending", detail: takenAction });
  assert.equal((await f.service.operation(reopened)).status, "submission_unknown");
  assert.equal((await f.service.operation(approved)).next_action, takenAction);
  assert.equal(f.submissions.length, 1);
});
test("a request whose exact approval a policy change voided keeps its request ID when another request took its nonce, since a retry builds it again", async t => {
  const f = await fixture(t), approved = randomUUID(), reopened = randomUUID(), state = f.chain.state;
  const blockHash = `0x${"11".repeat(32)}`, transactionHash = `0x${"22".repeat(32)}`;
  let nonce = 1n, canonical = blockHash, settled = false;
  f.chain.state = async () => ({ ...await state(), nonce, block: 12n, deployed: true });
  f.chain.canonicalBlockHash = async () => canonical;
  f.chain.externalReceipt = async () => undefined;
  f.chain.receipt = async record => settled && record.requestId === reopened
    ? { transactionHash, success: true, actualGasCost: 100n, blockNumber: 10n, blockHash: canonical } : undefined;
  const approvedArgs = { ...args(approved), to: "0x0000000000000000000000000000000000000003" };
  const review = async () => (await f.service.review(approved)).records[0];
  assert.equal((await f.service.send("transfer", approvedArgs)).status, "approval_required");
  await f.service.approve(approved, password, digest(await review()));
  assert.equal((await f.service.send("transfer", args(reopened))).status, "submitted");
  nonce = 2n; settled = true;
  assert.equal((await f.service.operation(reopened)).status, "confirmed");
  nonce = 0n; canonical = `0x${"33".repeat(32)}`; settled = false;
  assert.equal((await f.service.operation(reopened)).status, "submission_unknown");
  await assert.rejects(f.service.send("transfer", approvedArgs), { code: "operation_pending" });
  assert.match((await f.service.operation(approved)).next_action, new RegExp(`^Request ${reopened} holds the nonce`));

  // Saving a new policy leaves the approval in the journal, but send no longer honours it and builds the request again.
  await f.service.configure({ ...limits, maxSlippageBps: 40 }, password, false, digest((await f.service.review()).records));
  assert.ok((await review()).approval);
  assert.equal((await review()).nonce, "1");
  assert.match((await f.service.operation(approved)).next_action, /retry with the same request ID once it settles/);
  // Its retry builds again, so it waits for the request holding the account nonce once another request uses nonce 0.
  nonce = 1n;
  await assert.rejects(f.service.send("transfer", approvedArgs), { code: "operation_pending", detail: new RegExp(`^Request ${reopened} owns the account nonce;.*then retry this request$`) });
  nonce = 2n; settled = true;
  assert.equal((await f.service.operation(reopened)).status, "confirmed");
  assert.match((await f.service.operation(approved)).next_action, /retry with the same request ID once it settles/);
  assert.equal((await f.service.send("transfer", approvedArgs)).status, "approval_required");
  assert.equal((await review()).nonce, "2");
});

test("a reopened request later in the queue still takes the nonce this one was built on", async t => {
  const f = await fixture(t), approved = randomUUID(), lower = randomUUID(), same = randomUUID(), state = f.chain.state;
  const blockHash = `0x${"11".repeat(32)}`, transactionHash = `0x${"22".repeat(32)}`;
  let nonce = 1n, canonical = blockHash, settled = new Set();
  f.chain.state = async () => ({ ...await state(), nonce, block: 12n, deployed: true });
  f.chain.canonicalBlockHash = async () => canonical;
  f.chain.externalReceipt = async () => undefined;
  f.chain.receipt = async record => settled.has(record.requestId)
    ? { transactionHash, success: true, actualGasCost: 100n, blockNumber: 10n, blockHash: canonical } : undefined;
  const approvedArgs = { ...args(approved), to: "0x0000000000000000000000000000000000000003" };

  // Nonce 1 is spent and settles, so the approved request is built on nonce 2, which another request then spends.
  assert.equal((await f.service.send("transfer", args(lower))).status, "submitted");
  nonce = 2n; settled.add(lower);
  assert.equal((await f.service.operation(lower)).status, "confirmed");
  assert.equal((await f.service.send("transfer", approvedArgs)).status, "approval_required");
  const [review] = (await f.service.review(approved)).records;
  await f.service.approve(approved, password, digest(review));
  assert.equal(review.nonce, "2");
  assert.equal((await f.service.send("transfer", args(same))).status, "submitted");
  assert.equal(BigInt(f.submissions.at(-1).nonce), 2n);
  nonce = 3n; settled.add(same);
  assert.equal((await f.service.operation(same)).status, "confirmed");

  // A reorg takes the account back to nonce 0 and reopens both, so the earlier one is no longer the one that takes nonce 2.
  nonce = 0n; canonical = `0x${"33".repeat(32)}`; settled = new Set();
  assert.equal((await f.service.operation(lower)).status, "submission_unknown");
  assert.equal((await f.service.operation(same)).status, "submission_unknown");
  await assert.rejects(f.service.send("transfer", approvedArgs), {
    code: "operation_pending",
    message: new RegExp(`retry request ${lower}; request ${same} then takes the nonce this request was built on, so send this operation under a new request ID$`),
  });
  assert.match((await f.service.operation(approved)).next_action, new RegExp(`^Request ${same} holds the nonce this request was built on`));
  assert.equal(f.submissions.length, 2);
});

test("a simulation refusal caused by a nonce rollback keeps the exact approval too", async t => {
  const f = await fixture(t), id = randomUUID(), state = f.chain.state;
  const intent = { ...args(id), to: "0x0000000000000000000000000000000000000003" };
  const review = async () => (await f.service.review(id)).records[0];
  let nonce = 1n;
  f.chain.state = async () => ({ ...await state(), nonce, deployed: true });
  assert.equal((await f.service.send("transfer", intent)).status, "approval_required");
  await f.service.approve(id, password, digest(await review()));
  const exact = await review(), simulate = f.chain.simulate;
  // The bundler refuses the built nonce as soon as the account nonce rolls back under it, so the rollback is seen here first.
  f.chain.simulate = async () => { nonce = 0n; throw new WalletError("simulation_failed", "AA25 invalid account nonce"); };

  await assert.rejects(f.service.send("transfer", intent), {
    code: "operation_pending", message: /An earlier nonce is still unused/,
  });
  const postponed = await review();
  assert.equal(postponed.status, "approval_required");
  assert.deepEqual(postponed.approval, exact.approval);
  assert.equal(f.submissions.length, 0);
  // Nothing else waits on this nonce, so the status read keeps the retry of the same request ID.
  assert.match((await f.service.operation(id)).next_action, /retry with the same request ID once it settles\. If an earlier account nonce is unused, nothing settles until a request the user needs uses that nonce/);

  nonce = 1n;
  f.chain.simulate = simulate;
  assert.equal((await f.service.send("transfer", intent)).status, "submitted");
  assert.equal((await review()).userOpHash, exact.userOpHash);
});

test("a simulation refusal whose nonce recheck the RPCs cannot answer keeps the exact approval", async t => {
  // A reorg is when configured RPCs disagree, or lose the block a read names (-32001), on the account state or on the
  // balances read at that snapshot.
  const failures = {
    state: () => new RpcDisagreementError("Configured RPCs disagree"),
    "state block": () => new ResourceNotFoundRpcError(new Error("Resource not found")),
    "balances block": () => new ResourceNotFoundRpcError(new Error("Resource not found")),
  };
  for (const [read, failure] of Object.entries(failures)) {
    const f = await fixture(t), id = randomUUID(), state = f.chain.state, balances = f.chain.balances.bind(f.chain);
    const intent = { ...args(id), to: "0x0000000000000000000000000000000000000003" };
    const review = async () => (await f.service.review(id)).records[0];
    let nonce = 1n, failing = false;
    f.chain.state = async () => {
      if (failing && read.startsWith("state")) throw failure();
      return { ...await state(), nonce, deployed: true };
    };
    f.chain.balances = async (...input) => {
      if (failing && read === "balances block") throw failure();
      return balances(...input);
    };
    assert.equal((await f.service.send("transfer", intent)).status, "approval_required");
    await f.service.approve(id, password, digest(await review()));
    const exact = await review(), simulate = f.chain.simulate;
    f.chain.simulate = async () => { nonce = 0n; failing = true; throw new WalletError("simulation_failed", "AA25 invalid account nonce"); };

    await assert.rejects(f.service.send("transfer", intent), { code: "rpc_unavailable" }, read);
    const postponed = await review();
    assert.equal(postponed.status, "approval_required", read);
    assert.deepEqual(postponed.approval, exact.approval, read);
    assert.equal(f.submissions.length, 0, read);

    nonce = 1n; failing = false;
    f.chain.simulate = simulate;
    assert.equal((await f.service.send("transfer", intent)).status, "submitted", read);
    assert.equal((await review()).userOpHash, exact.userOpHash, read);
  }
});

test("a block a reorg removed while an unapproved retry rechecks its review keeps the review", async t => {
  const f = await fixture(t), id = randomUUID(), state = f.chain.state, simulate = f.chain.simulate.bind(f.chain);
  const intent = { ...args(id), to: "0x0000000000000000000000000000000000000003" };
  const review = async () => (await f.service.review(id)).records[0];
  let armed = false, simulated = false;
  f.chain.state = async () => {
    if (armed && simulated) { armed = false; throw new ResourceNotFoundRpcError(new Error("Resource not found")); }
    return { ...await state(), nonce: 1n, deployed: true };
  };
  f.chain.simulate = async validated => { await simulate(validated); simulated = true; };
  assert.equal((await f.service.send("transfer", intent)).status, "approval_required");
  const reviewed = await review();
  armed = true; simulated = false;
  await assert.rejects(f.service.send("transfer", intent), { code: "rpc_unavailable" });
  // The request is not failed: the next retry returns the same review.
  assert.equal((await review()).status, "approval_required");
  assert.equal((await f.service.send("transfer", intent)).status, "approval_required");
  const kept = await review();
  assert.deepEqual(kept.reasons, reviewed.reasons);
  assert.equal(kept.userOpHash, reviewed.userOpHash);
});

test("an expired approval whose nonce another request used ends as expired, never rebuilt", async t => {
  const f = await fixture(t), approved = randomUUID(), other = randomUUID(), state = f.chain.state;
  const blockHash = `0x${"11".repeat(32)}`;
  let nonce = 1n, settled = false;
  f.chain.state = async () => ({ ...await state(), nonce, block: 12n, deployed: true });
  f.chain.canonicalBlockHash = async () => blockHash;
  f.chain.externalReceipt = async () => undefined;
  f.chain.receipt = async record => settled && record.requestId === other
    ? { transactionHash: `0x${"22".repeat(32)}`, success: true, actualGasCost: 100n, blockNumber: 10n, blockHash } : undefined;
  const approvedArgs = { ...args(approved), to: "0x0000000000000000000000000000000000000003" };
  assert.equal((await f.service.send("transfer", approvedArgs)).status, "approval_required");
  await f.service.approve(approved, password, digest((await f.service.review(approved)).records[0]));
  // Another request is built on the same nonce and confirms on it.
  assert.equal((await f.service.send("transfer", args(other))).status, "submitted");
  nonce = 2n; settled = true;
  assert.equal((await f.service.operation(other)).status, "confirmed");
  await f.store.session(async s => {
    const journal = await Journal.open(s);
    journal.data.records.find(r => r.requestId === approved).approval.expiresAt = 1;
    await journal.save();
  });
  assert.equal((await f.service.send("transfer", approvedArgs)).status, "expired");
  assert.equal(f.submissions.length, 1);
});

test("an approval whose nonce another request used is never rebuilt once that request leaves the live journal", async t => {
  for (const stage of ["approved", "expired"]) await t.test(stage, async t => {
    const f = await fixture(t), approved = randomUUID(), other = randomUUID(), state = f.chain.state;
    const blockHash = `0x${"11".repeat(32)}`;
    let nonce = 1n, settled = false;
    f.chain.state = async () => ({ ...await state(), nonce, block: 12n, deployed: true });
    f.chain.canonicalBlockHash = async () => blockHash;
    f.chain.externalReceipt = async () => undefined;
    f.chain.receipt = async record => settled && record.requestId === other
      ? { transactionHash: `0x${"22".repeat(32)}`, success: true, actualGasCost: 100n, blockNumber: 10n, blockHash } : undefined;
    const approvedArgs = { ...args(approved), to: "0x0000000000000000000000000000000000000003" };
    assert.equal((await f.service.send("transfer", approvedArgs)).status, "approval_required");
    await f.service.approve(approved, password, digest((await f.service.review(approved)).records[0]));
    assert.equal((await f.service.send("transfer", args(other))).status, "submitted");
    nonce = 2n; settled = true;
    assert.equal((await f.service.operation(other)).status, "confirmed");
    const exact = (await f.service.review(approved)).records[0];
    assert.equal(exact.nonceTakenBy, other);
    // Compaction moves the settled request to an archive that keeps no nonce, so only the marker remains.
    await f.store.session(async s => {
      const journal = await Journal.open(s);
      journal.data.records = journal.data.records.filter(r => r.requestId !== other);
      if (stage === "expired") journal.data.records.find(r => r.requestId === approved).approval.expiresAt = 1;
      await journal.save();
    });
    if (stage === "expired") assert.equal((await f.service.send("transfer", approvedArgs)).status, "expired");
    else {
      await assert.rejects(f.service.send("transfer", approvedArgs), { code: "validation_failed", message: /new request ID/ });
      assert.equal((await f.service.review(approved)).records[0].userOpHash, exact.userOpHash);
    }
    assert.equal(f.submissions.length, 1);
  });
});

/** An approved request at nonce 1, and another request `other` sent on the same nonce and later settled at block 10. */
async function takenNonceFixture(t, options) {
  const f = await fixture(t, options), approved = randomUUID(), other = randomUUID(), state = f.chain.state;
  const blockHash = `0x${"11".repeat(32)}`;
  const chain = { nonce: 1n, settled: false };
  f.chain.state = async () => ({ ...await state(), nonce: chain.nonce, block: 12n, deployed: true });
  f.chain.canonicalBlockHash = async () => blockHash;
  f.chain.externalReceipt = async () => undefined;
  f.chain.receipt = async record => chain.settled && record.requestId === other
    ? { transactionHash: `0x${"22".repeat(32)}`, success: true, actualGasCost: 100n, blockNumber: 10n, blockHash } : undefined;
  const approvedArgs = { ...args(approved), to: "0x0000000000000000000000000000000000000003" };
  const review = async () => (await f.service.review(approved)).records[0];
  assert.equal((await f.service.send("transfer", approvedArgs)).status, "approval_required");
  await f.service.approve(approved, password, digest(await review()));
  return { f, approved, other, approvedArgs, review, chain };
}
/** Settles `other` and removes it from the live journal, as compaction does, so only a marker can show it used the nonce. */
async function settleAndArchive({ f, other, chain }) {
  chain.nonce = 2n; chain.settled = true;
  assert.equal((await f.service.operation(other)).status, "confirmed");
  await f.store.session(async s => {
    const journal = await Journal.open(s);
    journal.data.records = journal.data.records.filter(r => r.requestId !== other);
    await journal.save();
  });
}

test("a retry interrupted while preparing is marked when another request signs on its nonce", async t => {
  let crash = false;
  const c = await takenNonceFixture(t, { checkpoint: async point => {
    // The process stops right after the retry durably moved the approved request to preparing.
    if (crash && point === "journal_preparing:directory_flushed") { crash = false; throw new Error("process stopped"); }
  } });
  const { f, other, approvedArgs, review } = c;
  const exact = await review();
  crash = true;
  await assert.rejects(f.service.send("transfer", approvedArgs));
  assert.equal((await review()).status, "preparing");
  assert.equal((await f.service.send("transfer", args(other))).status, "submitted");
  assert.equal((await review()).nonceTakenBy, other);
  await settleAndArchive(c);
  await assert.rejects(f.service.send("transfer", approvedArgs), { code: "validation_failed" });
  assert.equal((await review()).userOpHash, exact.userOpHash);
  assert.equal(f.submissions.length, 1);
});

test("terminal approval keeps an approval whose nonce another request holds, so send never builds that ID again", async t => {
  const c = await takenNonceFixture(t), { f, other, approvedArgs, review, chain } = c;
  assert.equal((await f.service.send("transfer", args(other))).status, "submitted");
  const exact = await review();
  // The account nonce is now below the approved bytes, so approval would otherwise clear them as stale.
  chain.nonce = 0n;
  await assert.rejects(f.service.approve(c.approved, password, digest(exact)), { code: "operation_pending", message: new RegExp(`^operation_pending: Request ${other} holds the nonce`) });
  assert.deepEqual((await review()).approval, exact.approval);
  chain.nonce = 2n; chain.settled = true;
  assert.equal((await f.service.operation(other)).status, "confirmed");
  await assert.rejects(f.service.send("transfer", approvedArgs), { code: "validation_failed" });
  assert.equal((await review()).userOpHash, exact.userOpHash);
  assert.equal(f.submissions.length, 1);
});

test("a nonce rollback during the final balance read keeps the exact approval for retry", async t => {
  const f = await fixture(t), id = randomUUID(), state = f.chain.state, balances = f.chain.balances.bind(f.chain);
  const simulate = f.chain.simulate.bind(f.chain);
  const intent = { ...args(id), to: "0x0000000000000000000000000000000000000003" };
  const review = async () => (await f.service.review(id)).records[0];
  let nonce = 1n, simulated = false;
  f.chain.state = async () => ({ ...await state(), nonce, deployed: true });
  assert.equal((await f.service.send("transfer", intent)).status, "approval_required");
  await f.service.approve(id, password, digest(await review()));
  const exact = await review();
  // The rollback shows from the balance read after simulation, so only the final account read sees it.
  f.chain.simulate = async validated => { await simulate(validated); simulated = true; };
  f.chain.balances = async (...input) => { const read = await balances(...input); if (simulated) nonce = 0n; return read; };

  await assert.rejects(f.service.send("transfer", intent), {
    code: "operation_pending", message: /never a repeat of a recorded request under a new request ID; once it settles, retry this request$/,
  });
  const postponed = await review();
  assert.equal(postponed.status, "approval_required");
  assert.deepEqual(postponed.approval, exact.approval);
  assert.equal(f.submissions.length, 0);

  nonce = 1n; simulated = false;
  f.chain.balances = balances;
  assert.equal((await f.service.send("transfer", intent)).status, "submitted");
  assert.equal((await review()).userOpHash, exact.userOpHash);
});

test("a block a reorg removed under the expired-approval read keeps the request", async t => {
  const f = await fixture(t), id = randomUUID(), state = f.chain.state;
  const intent = { ...args(id), to: "0x0000000000000000000000000000000000000003" };
  const review = async () => (await f.service.review(id)).records[0];
  let missing = false;
  f.chain.state = async () => {
    if (missing) { missing = false; throw new ResourceNotFoundRpcError(new Error("Resource not found")); }
    return { ...await state(), nonce: 1n, deployed: true };
  };
  assert.equal((await f.service.send("transfer", intent)).status, "approval_required");
  await f.service.approve(id, password, digest(await review()));
  await f.store.session(async s => {
    const journal = await Journal.open(s);
    journal.data.records[0].approval.expiresAt = 1; await journal.save();
  });
  const expired = await review();
  missing = true;
  await assert.rejects(f.service.send("transfer", intent), { code: "rpc_unavailable" });
  assert.equal((await review()).status, "approval_required");
  assert.deepEqual((await review()).approval, expired.approval);
  // Once the read succeeds, an unchanged operation ends as expired.
  assert.equal((await f.service.send("transfer", intent)).status, "expired");
});

test("a review cleared after an account change tells a polling client to retry with the same request ID", async t => {
  const f = await fixture(t), id = randomUUID(), state = f.chain.state, simulate = f.chain.simulate.bind(f.chain);
  const intent = { ...args(id), to: "0x0000000000000000000000000000000000000003" };
  const review = async () => (await f.service.review(id)).records[0];
  let nonce = 1n;
  f.chain.state = async () => ({ ...await state(), nonce, deployed: true });
  assert.equal((await f.service.send("transfer", intent)).status, "approval_required");
  // A fresh review has its own guidance, and none of this.
  assert.equal((await f.service.operation(id)).next_action, undefined);
  await f.service.approve(id, password, digest(await review()));
  f.chain.simulate = async validated => { await simulate(validated); nonce = 2n; };
  await assert.rejects(f.service.send("transfer", intent), { code: "approval_required", message: /Account state changed/ });
  const status = await f.service.operation(id);
  assert.equal(status.status, "approval_required");
  assert.match(status.next_action, /Retry with the same request ID to review the current operation/);
  f.chain.simulate = simulate;
  assert.equal((await f.service.send("transfer", intent)).status, "approval_required");
  assert.equal((await review()).nonce, "2");
  assert.equal((await f.service.operation(id)).next_action, undefined);
});

test("an account change during a retry keeps an approval whose nonce another request was signed on", async t => {
  const c = await takenNonceFixture(t), { f, other, approvedArgs, review, chain } = c;
  assert.equal((await f.service.send("transfer", args(other))).status, "submitted");
  await settleAndArchive(c);
  // A reorg frees nonce 1 again, so the approved bytes match the account, then the nonce moves during simulation.
  chain.nonce = 1n;
  const exact = await review(), simulate = f.chain.simulate.bind(f.chain);
  f.chain.simulate = async validated => { await simulate(validated); chain.nonce = 2n; };
  // Nothing settles that a retry could wait for, so the request fails rather than telling status to retry this ID.
  await assert.rejects(f.service.send("transfer", approvedArgs), { code: "validation_failed", message: new RegExp(`Request ${other} was signed on the nonce.*new request ID`) });
  assert.deepEqual((await review()).approval, exact.approval);
  const status = await f.service.operation(c.approved);
  assert.equal(status.status, "failed");
  assert.equal(status.next_action, undefined);
  f.chain.simulate = simulate;
  assert.equal((await f.service.send("transfer", approvedArgs)).status, "failed");
  assert.equal((await review()).userOpHash, exact.userOpHash);
  assert.equal(f.submissions.length, 1);
});

test("an approval granted after another request signed on its nonce is marked, so it is never rebuilt", async t => {
  const f = await fixture(t), approved = randomUUID(), other = randomUUID(), state = f.chain.state;
  const blockHash = `0x${"11".repeat(32)}`;
  let nonce = 1n, settled = false;
  f.chain.state = async () => ({ ...await state(), nonce, block: 12n, deployed: true });
  f.chain.canonicalBlockHash = async () => blockHash;
  f.chain.externalReceipt = async () => undefined;
  f.chain.receipt = async record => settled && record.requestId === other
    ? { transactionHash: `0x${"22".repeat(32)}`, success: true, actualGasCost: 100n, blockNumber: 10n, blockHash } : undefined;
  const approvedArgs = { ...args(approved), to: "0x0000000000000000000000000000000000000003" };
  const review = async () => (await f.service.review(approved)).records[0];
  assert.equal((await f.service.send("transfer", approvedArgs)).status, "approval_required");
  // The other request signs on nonce 1 first; the account nonce has not moved yet, so approval still succeeds.
  assert.equal((await f.service.send("transfer", args(other))).status, "submitted");
  await f.service.approve(approved, password, digest(await review()));
  const exact = await review();
  assert.equal(exact.nonceTakenBy, other);
  nonce = 2n; settled = true;
  assert.equal((await f.service.operation(other)).status, "confirmed");
  await f.store.session(async s => {
    const journal = await Journal.open(s);
    journal.data.records = journal.data.records.filter(r => r.requestId !== other);
    await journal.save();
  });
  await assert.rejects(f.service.send("transfer", approvedArgs), { code: "validation_failed", message: /new request ID/ });
  assert.equal((await review()).userOpHash, exact.userOpHash);
  assert.equal(f.submissions.length, 1);
});

test("a rollback a refused simulation's later read shows does not drop the exact approval", async t => {
  const f = await fixture(t), id = randomUUID(), state = f.chain.state;
  const intent = { ...args(id), to: "0x0000000000000000000000000000000000000003" };
  const review = async () => (await f.service.review(id)).records[0];
  let refused = false, reads = 0;
  // Only the second read after the refusal shows the rollback; one read decides both the rollback wait and the stale check.
  f.chain.state = async () => {
    const rolled = refused && ++reads > 1;
    return { ...await state(), nonce: rolled ? 0n : 1n, block: rolled ? 13n : 12n, deployed: true };
  };
  assert.equal((await f.service.send("transfer", intent)).status, "approval_required");
  await f.service.approve(id, password, digest(await review()));
  const exact = await review();
  f.chain.simulate = async () => { refused = true; throw new WalletError("simulation_failed", "AA25 invalid account nonce"); };
  await assert.rejects(f.service.send("transfer", intent), { code: "simulation_failed" });
  assert.equal(reads, 1);
  const kept = await review();
  assert.deepEqual(kept.approval, exact.approval);
  assert.equal(kept.userOpHash, exact.userOpHash);
  assert.equal(f.submissions.length, 0);
});

test("a gas estimate the bundler rejects because the account moved keeps the review retryable", async t => {
  for (const moved of [true, false]) await t.test(moved ? "account moved" : "account unchanged", async t => {
    const f = await fixture(t), id = randomUUID(), state = f.chain.state, build = f.chain.build.bind(f.chain);
    const intent = { ...args(id), to: "0x0000000000000000000000000000000000000003" };
    const review = async () => (await f.service.review(id)).records[0];
    let nonce = 1n;
    f.chain.state = async () => ({ ...await state(), nonce, deployed: true });
    assert.equal((await f.service.send("transfer", intent)).status, "approval_required");
    f.chain.build = async () => { if (moved) nonce = 2n; throw new BundlerEstimateRejectedError("AA25 invalid account nonce"); };
    if (moved) {
      await assert.rejects(f.service.send("transfer", intent), { code: "approval_required", message: /Account state changed\. Retry with the same request ID/ });
      assert.equal((await review()).status, "approval_required");
      f.chain.build = build;
      assert.equal((await f.service.send("transfer", intent)).status, "approval_required");
      assert.equal((await review()).nonce, "2");
    } else {
      await assert.rejects(f.service.send("transfer", intent));
      assert.equal((await review()).status, "failed");
    }
    assert.equal(f.submissions.length, 0);
  });
});

test("a review an earlier build saved without its policy digest is not read as cleared", async t => {
  const f = await fixture(t), id = randomUUID();
  const intent = { ...args(id), to: "0x0000000000000000000000000000000000000003" };
  assert.equal((await f.service.send("transfer", intent)).status, "approval_required");
  await f.store.session(async s => {
    const journal = await Journal.open(s);
    delete journal.data.records[0].reviewPolicyDigest; await journal.save();
  });
  const status = await f.service.operation(id);
  assert.ok(status.reasons.length);
  assert.equal(status.next_action, undefined);
});

test("rebuilding after a policy change voided the approval clears the nonce marker", async t => {
  const c = await takenNonceFixture(t), { f, other, approvedArgs, review } = c;
  assert.equal((await f.service.send("transfer", args(other))).status, "submitted");
  await settleAndArchive(c);
  assert.equal((await review()).nonceTakenBy, other);
  await f.service.configure({ ...limits, maxSlippageBps: 40 }, password, false, digest((await f.service.review()).records));
  assert.equal((await f.service.send("transfer", approvedArgs)).status, "approval_required");
  const rebuilt = await review();
  assert.equal(rebuilt.nonce, "2");
  assert.equal(rebuilt.nonceTakenBy, undefined);
});

test("an approval without a nonce marker, as an earlier build wrote it, is still not rebuilt once its nonce was used", async t => {
  const c = await takenNonceFixture(t), { f, other, approvedArgs, review, chain } = c;
  assert.equal((await f.service.send("transfer", args(other))).status, "submitted");
  chain.nonce = 2n; chain.settled = true;
  assert.equal((await f.service.operation(other)).status, "confirmed");
  await f.store.session(async s => {
    const journal = await Journal.open(s);
    delete journal.data.records.find(r => r.requestId === c.approved).nonceTakenBy; await journal.save();
  });
  const exact = await review();
  await assert.rejects(f.service.send("transfer", approvedArgs), { code: "validation_failed" });
  assert.equal((await review()).userOpHash, exact.userOpHash);
  assert.equal(f.submissions.length, 1);
});

test("a lagging read right after simulation keeps the exact approval", async t => {
  const f = await fixture(t), id = randomUUID(), state = f.chain.state, simulate = f.chain.simulate.bind(f.chain);
  const intent = { ...args(id), to: "0x0000000000000000000000000000000000000003" };
  const review = async () => (await f.service.review(id)).records[0];
  let lagging = false;
  // A lagging RPC answers from an earlier block, which still shows the previous nonce.
  f.chain.state = async () => ({ ...await state(), ...(lagging ? { nonce: 0n, block: 11n } : { nonce: 1n, block: 12n }), deployed: true });
  assert.equal((await f.service.send("transfer", intent)).status, "approval_required");
  await f.service.approve(id, password, digest(await review()));
  const exact = await review();
  f.chain.simulate = async validated => { await simulate(validated); lagging = true; };
  await assert.rejects(f.service.send("transfer", intent), { code: "rpc_unavailable" });
  assert.deepEqual((await review()).approval, exact.approval);
  lagging = false; f.chain.simulate = simulate;
  assert.equal((await f.service.send("transfer", intent)).status, "submitted");
  assert.equal((await review()).userOpHash, exact.userOpHash);
});

test("a block a reorg removed under any snapshot read keeps the exact approval", async t => {
  // -32001 is neither a transport failure nor a disagreement, yet like them it says nothing about the request.
  for (const read of ["first state", "final state", "signing state", "balances"]) {
    const f = await fixture(t), id = randomUUID(), state = f.chain.state, balances = f.chain.balances.bind(f.chain);
    const simulate = f.chain.simulate.bind(f.chain);
    const intent = { ...args(id), to: "0x0000000000000000000000000000000000000003" };
    const review = async () => (await f.service.review(id)).records[0];
    let armed = false, simulated = false, afterSimulation = 0;
    const missing = () => { armed = false; return new ResourceNotFoundRpcError(new Error("Resource not found")); };
    f.chain.state = async () => {
      const reads = armed && simulated ? ++afterSimulation : 0;
      // The signing state is the account recheck after the balance reads, the second read after simulation.
      if (armed && (read === "first state" || (read === "final state" && reads === 1) || (read === "signing state" && reads === 2))) throw missing();
      return { ...await state(), nonce: 1n, deployed: true };
    };
    f.chain.balances = async (...input) => {
      if (armed && read === "balances") throw missing();
      return balances(...input);
    };
    f.chain.simulate = async validated => { await simulate(validated); simulated = true; };
    assert.equal((await f.service.send("transfer", intent)).status, "approval_required");
    await f.service.approve(id, password, digest(await review()));
    const exact = await review();
    armed = true; simulated = false; afterSimulation = 0;

    await assert.rejects(f.service.send("transfer", intent), { code: "rpc_unavailable" }, read);
    const postponed = await review();
    assert.equal(postponed.status, "approval_required", read);
    assert.deepEqual(postponed.approval, exact.approval, read);
    assert.equal(f.submissions.length, 0, read);
    assert.equal((await f.service.send("transfer", intent)).status, "submitted", read);
    assert.equal((await review()).userOpHash, exact.userOpHash, read);
  }

  // Only an RPC answer earns a retry: a local bug in the same read still closes the request.
  const f = await fixture(t), id = randomUUID(), state = f.chain.state, simulate = f.chain.simulate.bind(f.chain);
  const intent = { ...args(id), to: "0x0000000000000000000000000000000000000003" };
  let armed = false, simulated = false;
  f.chain.state = async () => { if (simulated) throw new Error("local bug"); return { ...await state(), nonce: 1n, deployed: true }; };
  f.chain.simulate = async validated => { await simulate(validated); simulated = armed; };
  assert.equal((await f.service.send("transfer", intent)).status, "approval_required");
  await f.service.approve(id, password, digest((await f.service.review(id)).records[0]));
  armed = true;
  await assert.rejects(f.service.send("transfer", intent), { code: "validation_failed" });
  armed = false; simulated = false;
  assert.equal((await f.service.review(id)).records[0].status, "failed");
});

test("a rollback that also undoes the settlement on the rolled-back nonce names that request, not an unused nonce", async t => {
  for (const refused of [true, false]) {
    const f = await fixture(t), settledId = randomUUID(), id = randomUUID(), state = f.chain.state;
    const blockHash = `0x${"11".repeat(32)}`, transactionHash = `0x${"22".repeat(32)}`;
    let nonce = 1n, canonical = blockHash, settled = false;
    f.chain.state = async () => ({ ...await state(), nonce, block: 12n, deployed: true });
    f.chain.canonicalBlockHash = async () => canonical;
    f.chain.externalReceipt = async () => undefined;
    f.chain.receipt = async record => settled && record.requestId === settledId
      ? { transactionHash, success: true, actualGasCost: 100n, blockNumber: 10n, blockHash: canonical } : undefined;
    const intent = { ...args(id), to: "0x0000000000000000000000000000000000000003" };
    const review = async () => (await f.service.review(id)).records[0];
    assert.equal((await f.service.send("transfer", args(settledId))).status, "submitted");
    nonce = 2n; settled = true;
    assert.equal((await f.service.operation(settledId)).status, "confirmed");
    assert.equal((await f.service.send("transfer", intent)).status, "approval_required");
    await f.service.approve(id, password, digest(await review()));
    const exact = await review(), simulate = f.chain.simulate;
    // The reorg takes the account back to nonce 1 and removes the block that settled the request on it, whether the
    // bundler then refuses the built nonce or simulation still passes.
    f.chain.simulate = async validated => {
      if (!refused) await simulate(validated);
      nonce = 1n; canonical = `0x${"33".repeat(32)}`; settled = false;
      if (refused) throw new WalletError("simulation_failed", "AA25 invalid account nonce");
    };

    await assert.rejects(f.service.send("transfer", intent), {
      code: "operation_pending", message: new RegExp(`^operation_pending: Request ${settledId} owns the account nonce`),
    });
    assert.equal((await f.service.operation(settledId)).status, "submission_unknown");
    const postponed = await review();
    assert.equal(postponed.status, "approval_required");
    assert.deepEqual(postponed.approval, exact.approval);
    assert.equal(f.submissions.length, 1);
  }
});

test("a gap below a request signed before v0.4.0 is never filled, since it recorded no signing block", async t => {
  const f = await fixture(t), legacy = randomUUID(), state = f.chain.state;
  const blockHash = `0x${"11".repeat(32)}`, transactionHash = `0x${"22".repeat(32)}`;
  let nonce = 1n, block = 12n, settled = false;
  f.chain.state = async () => ({ ...await state(), nonce, block, deployed: true });
  f.chain.canonicalBlockHash = async () => blockHash;
  f.chain.externalReceipt = async () => undefined;
  f.chain.receipt = async record => settled && record.requestId === legacy
    ? { transactionHash, success: true, actualGasCost: 100n, blockNumber: 11n, blockHash } : undefined;
  assert.equal((await f.service.send("transfer", args(legacy))).status, "submitted");
  // Releases before v0.4.0 journaled a signed main-lane request without the block it was signed at.
  await f.store.session(async s => { const journal = await Journal.open(s); delete journal.data.records[0].fromBlock; await journal.save(); });
  nonce = 2n; settled = true;
  assert.equal((await f.service.operation(legacy)).status, "confirmed");

  // An RPC behind the settlement shows block 9 and nonce 0 of the same chain, which reopens the request.
  nonce = 0n; block = 9n; settled = false;
  assert.equal((await f.service.operation(legacy)).status, "submission_unknown");
  for (const head of [9n, 500n]) {
    block = head;
    await assert.rejects(f.service.send("transfer", args(randomUUID())), {
      code: "operation_pending", message: new RegExp(`Request ${legacy} owns the account nonce`),
    });
  }
  assert.deepEqual(f.submissions.map(op => BigInt(op.nonce)), [1n]);
});

test("filling an unused nonce below a reopened request deploys an account the reorg left undeployed, but waits for a lagging head or an unreadable RPC", async t => {
  const f = await fixture(t), reopened = randomUUID(), state = f.chain.state;
  const blockHash = `0x${"11".repeat(32)}`, transactionHash = `0x${"22".repeat(32)}`;
  let nonce = 1n, deployed = true, block = 12n, canonical = blockHash, settled = true, stateError;
  f.chain.state = async () => { if (stateError) throw stateError; return { ...await state(), nonce, block, deployed }; };
  f.chain.canonicalBlockHash = async () => canonical;
  f.chain.externalReceipt = async () => undefined;
  f.chain.receipt = async record => settled && record.requestId === reopened ? { transactionHash, success: true, actualGasCost: 100n, blockNumber: 10n, blockHash: canonical } : undefined;
  assert.equal((await f.service.send("transfer", args(reopened))).status, "submitted");
  assert.equal(f.submissions[0].factory, undefined);
  nonce = 2n;
  assert.equal((await f.service.operation(reopened)).status, "confirmed");
  // The other copy's operation at nonce 0 deployed the account; the reorg removes it with this wallet's settlement.
  nonce = 0n; deployed = false; canonical = `0x${"33".repeat(32)}`; settled = false;
  assert.equal((await f.service.operation(reopened)).status, "submission_unknown");

  // An unreadable RPC, or a head below the block the reopened request was signed at, names it instead of filling the gap.
  stateError = new Error("fetch failed");
  await assert.rejects(f.service.send("transfer", args(randomUUID())), { code: "operation_pending", message: new RegExp(reopened) });
  stateError = new WalletError("validation_failed", "Deployed account ownership or factory mismatch");
  await assert.rejects(f.service.send("transfer", args(randomUUID())), { code: stateError.code, message: stateError.message });
  stateError = undefined; block = 11n;
  await assert.rejects(f.service.send("transfer", args(randomUUID())), { code: "operation_pending", message: new RegExp(reopened) });
  // Its own retry then says to wait as well, rather than sending the caller to a new request.
  await assert.rejects(f.service.send("transfer", args(reopened)), { code: "operation_pending", message: /wait for it to settle/ });
  assert.equal(f.submissions.length, 1);

  block = 12n;
  assert.equal((await f.service.send("transfer", args(randomUUID()))).status, "submitted");
  assert.ok(f.submissions.at(-1).factory);
  assert.equal(BigInt(f.submissions.at(-1).nonce), 0n);
});

test("with two requests waiting above an unused nonce, the later one's retry names the earlier one and the gap", async t => {
  const f = await fixture(t), earlier = randomUUID(), later = randomUUID(), state = f.chain.state;
  const blockHash = `0x${"11".repeat(32)}`;
  let nonce = 1n, canonical = blockHash;
  const settled = new Set();
  f.chain.state = async () => ({ ...await state(), nonce, block: 12n, deployed: true });
  f.chain.canonicalBlockHash = async () => canonical;
  f.chain.externalReceipt = async () => undefined;
  f.chain.receipt = async record => settled.has(record.requestId) ? { transactionHash: `0x${"22".repeat(32)}`, success: true, actualGasCost: 100n, blockNumber: 10n, blockHash: canonical } : undefined;
  for (const id of [earlier, later]) {
    assert.equal((await f.service.send("transfer", args(id))).status, "submitted");
    nonce++; settled.add(id);
    assert.equal((await f.service.operation(id)).status, "confirmed");
  }
  nonce = 0n; canonical = `0x${"33".repeat(32)}`; settled.clear();
  await assert.rejects(f.service.send("transfer", args(later)), { code: "operation_pending", message: new RegExp(`never a repeat of a recorded request under a new request ID; once it settles, retry request ${earlier}, then retry this request$`) });
});

test("a gap below reopened requests is not filled while the head is below where any of them was signed", async t => {
  const f = await fixture(t), earlier = randomUUID(), later = randomUUID(), state = f.chain.state;
  const blockHash = `0x${"11".repeat(32)}`;
  let nonce = 1n, canonical = blockHash, block = 10n;
  const settled = new Set();
  f.chain.state = async () => ({ ...await state(), nonce, block, deployed: true });
  f.chain.canonicalBlockHash = async () => canonical;
  f.chain.externalReceipt = async () => undefined;
  f.chain.receipt = async record => settled.has(record.requestId) ? { transactionHash: `0x${"22".repeat(32)}`, success: true, actualGasCost: 100n, blockNumber: 10n, blockHash: canonical } : undefined;
  for (const id of [earlier, later]) {
    assert.equal((await f.service.send("transfer", args(id))).status, "submitted");
    nonce++; settled.add(id);
    assert.equal((await f.service.operation(id)).status, "confirmed");
    block = 20n;
  }
  // The later request was signed at block 20, so a head at 15 may lag even though the earlier one was signed at 10.
  nonce = 0n; canonical = `0x${"33".repeat(32)}`; settled.clear(); block = 15n;
  await assert.rejects(f.service.send("transfer", args(randomUUID())), { code: "operation_pending", message: new RegExp(earlier) });
  await assert.rejects(f.service.send("transfer", args(later)), { code: "operation_pending", message: new RegExp(`${earlier} owns the account nonce`) });
  assert.equal(f.submissions.length, 2);
  block = 20n;
  assert.equal((await f.service.send("transfer", args(randomUUID()))).status, "submitted");
  assert.equal(BigInt(f.submissions.at(-1).nonce), 0n);
});

test("a gap below a request is not filled while the head is below where its replacement was signed", async t => {
  const f = await fixture(t), id = randomUUID(), state = f.chain.state;
  let nonce = 1n, block = 10n;
  f.chain.state = async () => ({ ...await state(), nonce, block, deployed: true });
  f.chain.externalReceipt = async () => undefined;
  assert.equal((await f.service.send("transfer", args(id))).status, "submitted");
  // The replacement is signed ten blocks later, so it is the latest proof that nonce 1 was still current.
  block = 20n;
  const [replacement] = (await f.service.reviewReplacement(id)).records;
  assert.equal((await f.service.replace(id, password, digest(replacement))).status, "superseding");
  await f.store.session(async s => {
    const r = (await Journal.open(s)).data.records.find(r => r.requestId === id);
    assert.equal(r.fromBlock, "10"); assert.equal(r.replacement.fromBlock, "20");
  });

  // A head at 15 shows nonce 0 unused, but it is below block 20, so the read may simply be behind.
  nonce = 0n; block = 15n;
  await assert.rejects(f.service.send("transfer", args(randomUUID())), { code: "operation_pending", message: new RegExp(`Request ${id} owns the account nonce`) });
  assert.equal(f.submissions.length, 2);
  block = 20n;
  assert.equal((await f.service.send("transfer", args(randomUUID()))).status, "submitted");
  assert.equal(BigInt(f.submissions.at(-1).nonce), 0n);
});

test("a reorg can replay the deploying operation before later pending operations", async t => {
  const f = await fixture(t), earlier = randomUUID(), later = randomUUID(), state = f.chain.state;
  const originalBlock = `0x${"11".repeat(32)}`, tx = `0x${"22".repeat(32)}`;
  let nonce = 0n, canonical = originalBlock;
  f.chain.state = async () => ({ ...await state(), nonce, deployed: nonce > 0n, block: 12n });
  f.chain.canonicalBlockHash = async () => canonical;
  f.chain.receipt = async record => record.requestId === earlier && nonce > 0n
    ? { transactionHash: tx, success: true, actualGasCost: 100n, blockNumber: 10n, blockHash: canonical }
    : undefined;

  assert.equal((await f.service.send("transfer", args(earlier))).status, "submitted");
  nonce = 1n;
  assert.equal((await f.service.operation(earlier)).status, "confirmed");
  assert.equal((await f.service.send("transfer", args(later))).status, "submitted");
  assert.ok(f.submissions[0].factory);
  assert.equal(f.submissions[1].factory, undefined);

  nonce = 0n;
  canonical = `0x${"33".repeat(32)}`;
  await assert.rejects(f.service.send("transfer", args(later)), { code: "operation_pending", message: new RegExp(earlier) });
  assert.equal((await f.service.send("transfer", args(earlier))).status, "submitted");
  assert.deepEqual(f.submissions.slice(2), [f.submissions[0]]);
});

test("a reorg holds a signed replacement until the earlier main nonce settles", async t => {
  const f = await fixture(t), earlier = randomUUID(), later = randomUUID();
  const originalState = f.chain.state;
  const blockHash = `0x${"11".repeat(32)}`, tx = `0x${"22".repeat(32)}`;
  let nonce = 0n, canonical = blockHash;
  f.chain.state = async () => ({ ...await originalState(), nonce, block: 12n, deployed: true });
  f.chain.canonicalBlockHash = async () => canonical;

  // Save the later request's unsigned review first so journal order differs from nonce order.
  const laterArgs = { ...args(later), to: "0x0000000000000000000000000000000000000003" };
  assert.equal((await f.service.send("transfer", laterArgs)).status, "approval_required");
  await f.service.send("transfer", args(earlier));
  nonce = 1n;
  f.chain.receipt = async record => record.requestId === earlier && nonce > 0n
    ? { transactionHash: tx, success: true, actualGasCost: 100n, blockNumber: 10n, blockHash: canonical }
    : undefined;
  assert.equal((await f.service.operation(earlier)).status, "confirmed");
  assert.equal((await f.service.send("transfer", laterArgs)).status, "approval_required");
  const [review] = (await f.service.review(later)).records;
  await f.service.approve(later, password, digest(review));
  assert.equal((await f.service.send("transfer", laterArgs)).status, "submitted");
  nonce = 0n;
  canonical = `0x${"33".repeat(32)}`;
  await assert.rejects(f.service.resolve(later, password), { code: "operation_pending", message: new RegExp(earlier) });
  await assert.rejects(f.service.reviewReplacement(later), { code: "operation_pending", message: new RegExp(earlier) });
  assert.equal(f.submissions.length, 2);

  nonce = 1n;
  const [replacement] = (await f.service.reviewReplacement(later)).records;
  assert.equal((await f.service.replace(later, password, digest(replacement))).status, "superseding");
  assert.equal(f.submissions.length, 3);

  nonce = 0n;
  canonical = `0x${"44".repeat(32)}`;
  await assert.rejects(f.service.send("transfer", args(randomUUID())), { code: "operation_pending", message: new RegExp(earlier) });
  await assert.rejects(f.service.resolve(later, password), { code: "operation_pending", message: new RegExp(earlier) });
  assert.equal(f.submissions.length, 3);
  assert.equal((await f.service.operation(later)).attempts, 2);

  nonce = 1n;
  assert.equal((await f.service.resolve(later, password)).status, "superseding");
  assert.equal(f.submissions.length, 4);
});

test("a main-lane replacement reorg clears the settled hash and restarts the receipt search", async t => {
  const f = await fixture(t), id = randomUUID(), state = f.chain.state;
  const blockHash = `0x${"11".repeat(32)}`, transactionHash = `0x${"22".repeat(32)}`;
  let nonce = 0n, canonical = blockHash;
  f.chain.state = async () => ({ ...await state(), nonce, block: 12n, deployed: true });
  f.chain.canonicalBlockHash = async () => canonical;
  await f.service.send("transfer", args(id));
  const [review] = (await f.service.reviewReplacement(id)).records;
  const replacementHash = review.replacement.userOpHash;
  await f.service.replace(id, password, digest(review));
  nonce = 1n;
  f.chain.receipt = async record => record.userOpHash === replacementHash
    ? { transactionHash, success: true, actualGasCost: 100n, blockNumber: 10n, blockHash }
    : undefined;
  const settled = await f.service.operation(replacementHash);
  assert.equal(settled.status, "superseded");
  assert.equal(settled.settled_replacement_user_op_hash, replacementHash);
  await f.store.session(async session => {
    const journal = await Journal.open(session);
    journal.data.records[0].replacement.searchedBlock = "11";
    await journal.save();
  });

  nonce = 0n;
  canonical = `0x${"33".repeat(32)}`;
  const searched = [];
  f.chain.receipt = async record => {
    if (record.userOpHash === replacementHash) searched.push(record.searchedBlock);
    return undefined;
  };
  const reopened = await f.service.operation(replacementHash);
  assert.deepEqual(searched, [undefined]);
  assert.equal(reopened.status, "superseding");
  assert.equal(reopened.transaction_hash, undefined);
  assert.equal(reopened.settled_replacement_user_op_hash, undefined);
});

test("a different canonical operation at the same nonce releases a main-lane request with conservative spend", async t => {
  const f = await fixture(t), id = randomUUID(), state = f.chain.state;
  const userOpHash = `0x${"44".repeat(32)}`;
  const relay = f.chain.relay;
  let nonce = 0n;
  f.chain.state = async () => ({ ...await state(), nonce, block: 12n });
  f.chain.relay = async () => { throw new Error("Submission outcome unknown"); };
  assert.equal((await f.service.send("transfer", args(id))).status, "submission_unknown");
  const [saved] = (await f.service.review(id)).records;
  const sender = saved.operation.sender;
  entryPointEvent(f, { sender, userOpHash, eventNonce: 1n });
  nonce = 1n;
  assert.equal((await f.service.operation(id)).status, "submission_unknown");
  const { tx } = entryPointEvent(f, { sender, userOpHash, eventNonce: 0n });
  const result = await f.service.operation(id);
  assert.equal(result.status, "superseded");
  assert.equal(result.external_user_op_hash, userOpHash);
  // The reservation is counted against the budget, but this wallet paid no gas for the other operation.
  assert.equal(result.actual_native_gas_cost_wei, undefined);
  assert.equal(result.transaction_hash, tx);
  await f.store.session(async s => assert.deepEqual((await Journal.open(s)).used(), { native: "1300" }));
  f.chain.relay = relay;
  assert.equal((await f.service.send("transfer", args(randomUUID()))).status, "submitted");
});

/**
 * Makes `chain` see one EntryPoint event from `sender`, mined in block 10, and the account's lane nonce as `lane`. The log query must name `asked`, which is `sender` unless the event comes from another account.
 * The log query and the transaction receipt are separate RPC answers: `logged` and `mined` replace the `userOpHash` or `eventNonce` in one of them alone.
 */
function entryPointEvent(f, { sender, userOpHash, eventNonce, lane = 1n, head = 12n, paymaster = zeroAddress, asked = sender, logged = {}, mined = {} }) {
  const blockHash = `0x${"55".repeat(32)}`, tx = `0x${"66".repeat(32)}`;
  const log = ({ userOpHash: hash = userOpHash, eventNonce: nonce = eventNonce }) => ({
    address: MAINNET.identity.entryPoint.address,
    transactionHash: tx,
    blockNumber: 10n,
    blockHash,
    args: { userOpHash: hash, nonce, sender },
    topics: encodeEventTopics({ abi: [operationEvent], eventName: "UserOperationEvent", args: { userOpHash: hash, sender, paymaster } }),
    data: encodeAbiParameters([{ type: "uint256" }, { type: "bool" }, { type: "uint256" }, { type: "uint256" }], [nonce, true, 30n, 5n]),
  });
  f.chain.canonicalBlockHash = async () => blockHash;
  f.chain.clients.splice(0, f.chain.clients.length, {
    getBlockNumber: async () => head,
    getBlock: async () => ({ hash: blockHash }),
    readContract: async () => lane,
    getLogs: async ({ args }) => { assert.equal(args.sender, asked); return [log(logged)]; },
    getTransactionReceipt: async () => ({ status: "success", transactionHash: tx, blockHash, blockNumber: 10n, logs: [log(mined)] }),
  });
  return { blockHash, tx };
}

test("an external operation keeps only the largest candidate's reservation in the budget, not every replacement's gas", async t => {
  const f = await fixture(t), id = randomUUID(), state = f.chain.state;
  let nonce = 0n;
  f.chain.state = async () => ({ ...await state(), nonce, block: 12n, deployed: true });
  await f.service.send("transfer", args(id));
  const [review] = (await f.service.reviewReplacement(id)).records;
  await f.service.replace(id, password, digest(review));
  const [saved] = (await f.service.review(id)).records;
  const used = () => f.store.session(async s => (await Journal.open(s)).used());
  // The original holds 1300 and the replacement's gas adds 600, but only one of them could have landed.
  assert.deepEqual(saved.reservation, { native: "1900" });
  assert.deepEqual(await used(), { native: "1300" });
  entryPointEvent(f, { sender: saved.operation.sender, userOpHash: `0x${"44".repeat(32)}`, eventNonce: 0n });
  nonce = 1n;
  assert.equal((await f.service.operation(id)).status, "superseded");
  assert.deepEqual(await used(), { native: "1300" });
});

test("an unsent signed main-lane request is superseded once an outside operation uses its nonce", async t => {
  const f = await fixture(t), id = randomUUID(), state = f.chain.state, userOpHash = `0x${"44".repeat(32)}`;
  let nonce = 0n, simulations = 0;
  f.chain.state = async () => ({ ...await state(), nonce, block: 12n, deployed: true });
  // The first simulation is the one before signing. The check before broadcast fails, so the request stays signed.
  f.chain.simulate = async () => { if (++simulations > 1) throw new WalletError("simulation_failed", "The paymaster no longer accepts this operation"); };
  await assert.rejects(f.service.send("transfer", args(id)), { code: "simulation_failed" });
  const [saved] = (await f.service.review(id)).records;
  assert.equal(saved.status, "signed");
  assert.equal(f.submissions.length, 0);

  entryPointEvent(f, { sender: saved.operation.sender, userOpHash, eventNonce: 0n });
  nonce = 1n;
  const result = await f.service.operation(id);
  assert.equal(result.status, "superseded");
  assert.equal(result.external_user_op_hash, userOpHash);
  f.chain.simulate = async () => {};
  assert.equal((await f.service.send("transfer", args(randomUUID()))).status, "submitted");
});

test("the external receipt search accepts only another signer's canonical operation at the exact nonce", async t => {
  const f = await fixture(t), id = randomUUID(), state = f.chain.state, outside = `0x${"44".repeat(32)}`;
  f.chain.state = async () => ({ ...await state(), nonce: 0n, block: 12n, deployed: true });
  await f.service.send("transfer", args(id));
  const [review] = (await f.service.reviewReplacement(id)).records;
  await f.service.replace(id, password, digest(review));
  const [saved] = (await f.service.review(id)).records;
  const sender = saved.operation.sender;
  for (const [name, event] of [
    ["the request's own hash", { userOpHash: saved.userOpHash }],
    ["a signed replacement's hash", { userOpHash: saved.replacement.userOpHash }],
    ["another nonce", { userOpHash: outside, eventNonce: 1n }],
    ["another account", { userOpHash: outside, sender: `0x${"77".repeat(20)}` }],
  ]) {
    entryPointEvent(f, { sender, asked: sender, eventNonce: 0n, ...event });
    assert.equal(await f.chain.externalReceipt(structuredClone(saved)), undefined, name);
  }
  // A block fewer than two deep is kept for another pass instead of being accepted or dropped.
  const shallow = structuredClone(saved);
  entryPointEvent(f, { sender, userOpHash: outside, eventNonce: 0n, head: 10n });
  assert.equal(await f.chain.externalReceipt(shallow), undefined);
  assert.equal(shallow.externalSearch.retryLogs.length, 1);
  // The other signer chose how to pay for gas, so a paymaster-paid operation counts.
  const { blockHash, tx } = entryPointEvent(f, { sender, userOpHash: outside, eventNonce: 0n, paymaster: `0x${"88".repeat(20)}` });
  const found = await f.chain.externalReceipt(structuredClone(saved));
  assert.equal(found.externalUserOpHash, outside);
  assert.equal(found.transactionHash, tx);
  assert.equal(found.blockHash, blockHash);
});

test("the external receipt search checks the nonce and the excluded hashes in the log query and again in the receipt", async t => {
  const f = await fixture(t), id = randomUUID(), state = f.chain.state, outside = `0x${"44".repeat(32)}`;
  f.chain.state = async () => ({ ...await state(), nonce: 0n, block: 12n, deployed: true });
  await f.service.send("transfer", args(id));
  const [review] = (await f.service.reviewReplacement(id)).records;
  await f.service.replace(id, password, digest(review));
  const [saved] = (await f.service.review(id)).records;
  const sender = saved.operation.sender;
  // Two RPC answers can differ, so each check must refuse when only its own answer is wrong.
  for (const answer of ["logged", "mined"]) for (const [name, wrong] of [
    ["another nonce", { eventNonce: 1n }],
    ["the request's own hash", { userOpHash: saved.userOpHash }],
    ["a signed replacement's hash", { userOpHash: saved.replacement.userOpHash }],
  ]) {
    entryPointEvent(f, { sender, userOpHash: outside, eventNonce: 0n, [answer]: wrong });
    assert.equal(await f.chain.externalReceipt(structuredClone(saved)), undefined, `${name}, in the ${answer === "logged" ? "log query" : "receipt"} only`);
  }
  entryPointEvent(f, { sender, userOpHash: outside, eventNonce: 0n });
  assert.equal((await f.chain.externalReceipt(structuredClone(saved))).externalUserOpHash, outside);
});

test("a main-lane settlement reopens when its block changes or the nonce falls back, and only then", async t => {
  for (const [name, status, change] of [
    ["the block hash changed", "submission_unknown", v => { v.canonical = `0x${"33".repeat(32)}`; }],
    ["the nonce fell below the request's", "submission_unknown", v => { v.nonce = 0n; }],
    ["nothing changed", "confirmed", () => {}],
  ]) await t.test(name, async t => {
    const f = await fixture(t), id = randomUUID(), state = f.chain.state;
    const blockHash = `0x${"11".repeat(32)}`, transactionHash = `0x${"22".repeat(32)}`;
    const v = { nonce: 1n, canonical: blockHash };
    f.chain.state = async () => ({ ...await state(), nonce: v.nonce, block: 12n, deployed: true });
    f.chain.canonicalBlockHash = async () => v.canonical;
    f.chain.externalReceipt = async () => undefined;
    await f.service.send("transfer", args(id));
    v.nonce = 2n;
    f.setReceipt({ transactionHash, success: true, actualGasCost: 100n, blockNumber: 10n, blockHash });
    assert.equal((await f.service.operation(id)).status, "confirmed");
    f.setReceipt(undefined);
    change(v);
    assert.equal((await f.service.operation(id)).status, status);
  });
});

test("retrying a finished request after a reorg sends it again instead of repeating the old answer", async t => {
  const f = await fixture(t), id = randomUUID(), state = f.chain.state;
  const blockHash = `0x${"11".repeat(32)}`, transactionHash = `0x${"22".repeat(32)}`;
  let nonce = 0n, canonical = blockHash;
  f.chain.state = async () => ({ ...await state(), nonce, block: 12n, deployed: true });
  f.chain.canonicalBlockHash = async () => canonical;
  f.chain.externalReceipt = async () => undefined;
  await f.service.send("transfer", args(id));
  nonce = 1n;
  f.setReceipt({ transactionHash, success: true, actualGasCost: 100n, blockNumber: 10n, blockHash });
  assert.equal((await f.service.send("transfer", args(id))).status, "confirmed");
  assert.equal(f.submissions.length, 1);

  nonce = 0n;
  canonical = `0x${"33".repeat(32)}`;
  f.setReceipt(undefined);
  // The same request ID is retried without reading the operation first, so only the retry itself can notice the reorg.
  assert.equal((await f.service.send("transfer", args(id))).status, "submitted");
  assert.equal(f.submissions.length, 2);
});

test("a reorg that shows while a new transfer is checked stops it before it is signed", async t => {
  // A new transfer reads the settled block's hash three times: when it reconciles, with its first balances and with its final ones.
  for (const [name, reorgAt, simulated] of [
    ["with the first balances", 2, 0],
    ["with the final balances", 3, 1],
  ]) await t.test(name, async t => {
    const f = await fixture(t), first = randomUUID(), state = f.chain.state, simulate = f.chain.simulate;
    const blockHash = `0x${"11".repeat(32)}`, transactionHash = `0x${"22".repeat(32)}`;
    let nonce = 0n, armed = false, reads = 0, simulations = 0;
    f.chain.state = async () => ({ ...await state(), nonce, block: 12n, deployed: true });
    f.chain.canonicalBlockHash = async () => armed && ++reads >= reorgAt ? `0x${"33".repeat(32)}` : blockHash;
    f.chain.externalReceipt = async () => undefined;
    f.chain.simulate = async (...rest) => { simulations++; return simulate(...rest); };
    await f.service.send("transfer", args(first));
    nonce = 1n;
    f.setReceipt({ transactionHash, success: true, actualGasCost: 100n, blockNumber: 10n, blockHash });
    assert.equal((await f.service.operation(first)).status, "confirmed");
    f.setReceipt(undefined);
    armed = true; simulations = 0;
    await assert.rejects(f.service.send("transfer", args(randomUUID())), { code: "operation_pending" });
    assert.equal(reads, reorgAt);
    assert.equal(f.submissions.length, 1);
    assert.equal(simulations, simulated);
    assert.equal((await f.service.review(first)).records[0].status, "submission_unknown");
  });
});

test("a request an outside operation superseded is found by that hash, and a reorg that undoes it opens the request again", async t => {
  const f = await fixture(t), id = randomUUID(), state = f.chain.state, outside = `0x${"44".repeat(32)}`;
  let nonce = 0n;
  f.chain.state = async () => ({ ...await state(), nonce, block: 12n, deployed: true });
  f.chain.relay = async () => { throw new Error("Submission outcome unknown"); };
  assert.equal((await f.service.send("transfer", args(id))).status, "submission_unknown");
  const [saved] = (await f.service.review(id)).records;
  const sender = saved.operation.sender;
  const stored = () => f.store.session(async s => (await Journal.open(s)).data.records[0]);
  // A block fewer than two deep only leaves the search progress for the outside operation in the journal.
  entryPointEvent(f, { sender, userOpHash: outside, eventNonce: 0n, head: 10n });
  nonce = 1n;
  assert.equal((await f.service.operation(id)).status, "submission_unknown");
  assert.ok((await stored()).externalSearch);

  entryPointEvent(f, { sender, userOpHash: outside, eventNonce: 0n });
  const superseded = await f.service.operation(outside);
  assert.equal(superseded.request_id, id);
  assert.equal(superseded.status, "superseded");
  assert.equal(superseded.external_user_op_hash, outside);

  // A reorg undoes the other operation: the request is open again and no longer answers to its hash.
  nonce = 0n;
  f.chain.canonicalBlockHash = async () => `0x${"33".repeat(32)}`;
  f.chain.externalReceipt = async () => undefined;
  const reopened = await f.service.operation(id);
  assert.equal(reopened.status, "submission_unknown");
  assert.equal(reopened.external_user_op_hash, undefined);
  assert.equal(reopened.last_error, "main_settlement_rolled_back");
  const record = await stored();
  assert.equal(record.externalUserOpHash, undefined);
  assert.equal(record.externalSearch, undefined);
  await assert.rejects(f.service.operation(outside), { code: "operation_not_found" });
});

/**
 * A fixture whose journal write fails before it replaces the journal while `failing(status)` holds. The status is the
 * journal's last record's, which in these single-record tests is the request's.
 */
async function failingWrites(t) {
  const control = { failing: () => false, failures: 0, point: "temporary_flushed" };
  const f = await fixture(t, { checkpoint: async point => {
    // "saved" is the checkpoint after the journal was replaced; the others are steps inside the write.
    const status = (control.point === "saved" ? /^journal_\d+_([a-z_]+)$/ : new RegExp(`^journal_([a-z_]+):${control.point}$`)).exec(point)?.[1];
    if (status && control.failing(status)) { control.failures++; throw control.error ?? Object.assign(new Error("ENOSPC: no space left on device"), { code: "ENOSPC", errno: -28, syscall: "write" }); }
  } });
  return { f, control };
}

test("a settlement whose journal write fails is not reported, and the next call records it", async t => {
  await t.test("an outside operation at the request's nonce", async t => {
    const { f, control } = await failingWrites(t), id = randomUUID(), state = f.chain.state, outside = `0x${"44".repeat(32)}`;
    let nonce = 0n;
    f.chain.state = async () => ({ ...await state(), nonce, block: 12n, deployed: true });
    f.chain.relay = async () => { throw new Error("Submission outcome unknown"); };
    assert.equal((await f.service.send("transfer", args(id))).status, "submission_unknown");
    const [saved] = (await f.service.review(id)).records;
    entryPointEvent(f, { sender: saved.operation.sender, userOpHash: outside, eventNonce: 0n });
    nonce = 1n;
    control.failing = status => status === "superseded";
    const unrecorded = await f.service.operation(id);
    assert.equal(control.failures, 1);
    assert.equal(unrecorded.status, "submission_unknown");
    assert.equal(unrecorded.external_user_op_hash, undefined);
    assert.equal(unrecorded.transaction_hash, undefined);
    await assert.rejects(f.service.operation(outside), { code: "operation_not_found" });
    control.failing = () => false;
    const recorded = await f.service.operation(outside);
    assert.equal(recorded.request_id, id);
    assert.equal(recorded.status, "superseded");
    assert.equal(recorded.external_user_op_hash, outside);
  });

  await t.test("the request's own receipt", async t => {
    const { f, control } = await failingWrites(t), id = randomUUID(), transactionHash = `0x${"22".repeat(32)}`;
    assert.equal((await f.service.send("transfer", args(id))).status, "submitted");
    f.setReceipt({ transactionHash, success: true, actualGasCost: 100n });
    control.failing = status => status === "confirmed";
    const unrecorded = await f.service.operation(id);
    assert.equal(control.failures, 1);
    assert.equal(unrecorded.status, "submitted");
    assert.equal(unrecorded.transaction_hash, undefined);
    assert.equal((await f.service.review(id)).records[0].status, "submitted");
    control.failing = () => false;
    const recorded = await f.service.operation(id);
    assert.equal(recorded.status, "confirmed");
    assert.equal(recorded.transaction_hash, transactionHash);
  });

  await t.test("a settled replacement", async t => {
    const { f, control } = await failingWrites(t), id = randomUUID(), state = f.chain.state, transactionHash = `0x${"22".repeat(32)}`;
    let nonce = 0n;
    f.chain.state = async () => ({ ...await state(), nonce, block: 12n, deployed: true });
    await f.service.send("transfer", args(id));
    const [review] = (await f.service.reviewReplacement(id)).records;
    const replacementHash = review.replacement.userOpHash;
    assert.equal((await f.service.replace(id, password, digest(review))).status, "superseding");
    nonce = 1n;
    f.chain.receipt = async record => record.userOpHash === replacementHash ? { transactionHash, success: true, actualGasCost: 100n } : undefined;
    control.failing = status => status === "superseded";
    const unrecorded = await f.service.operation(id);
    assert.equal(control.failures, 1);
    assert.equal(unrecorded.status, "superseding");
    assert.equal(unrecorded.settled_replacement_user_op_hash, undefined);
    assert.equal(unrecorded.transaction_hash, undefined);
    control.failing = () => false;
    const recorded = await f.service.operation(id);
    assert.equal(recorded.status, "superseded");
    assert.equal(recorded.settled_replacement_user_op_hash, replacementHash);
  });
});

test("a signed request's status writes are rolled back one at a time when they fail", async t => {
  const signed = async t => {
    const { f, control } = await failingWrites(t), id = randomUUID(), state = f.chain.state, submit = f.service.submit;
    let nonce = 0n;
    f.chain.state = async () => ({ ...await state(), nonce, block: 12n, deployed: true });
    f.service.submit = async () => {}; // The process stops between signing and submission.
    assert.equal((await f.service.send("transfer", args(id))).status, "signed");
    f.service.submit = submit;
    nonce = 1n;
    return { f, control, id };
  };

  await t.test("a failed submission_unknown write keeps the request signed", async t => {
    const { f, control, id } = await signed(t);
    control.failing = status => status === "submission_unknown";
    assert.equal((await f.service.operation(id)).status, "signed");
    assert.equal(control.failures, 1);
    control.failing = () => false;
    assert.equal((await f.service.operation(id)).status, "submission_unknown");
  });

  await t.test("a failed settlement after a written status returns to the written status", async t => {
    const { f, control, id } = await signed(t);
    f.setReceipt({ transactionHash: `0x${"22".repeat(32)}`, success: true, actualGasCost: 100n });
    control.failing = status => status === "confirmed";
    // submission_unknown is written first, so the failed settlement leaves the request there, not at signed.
    assert.equal((await f.service.operation(id)).status, "submission_unknown");
    assert.equal(control.failures, 1);
    assert.equal((await f.service.review(id)).records[0].status, "submission_unknown");
    control.failing = () => false;
    assert.equal((await f.service.operation(id)).status, "confirmed");
  });
});

test("a retry whose settlement write fails returns the request as journaled without sending it again", async t => {
  for (const path of ["send", "resolve"]) await t.test(path, async t => {
    const { f, control } = await failingWrites(t), id = randomUUID(), state = f.chain.state, transactionHash = `0x${"22".repeat(32)}`;
    let nonce = 0n;
    f.chain.state = async () => ({ ...await state(), nonce, block: 12n, deployed: true });
    const relay = f.chain.relay;
    f.chain.relay = async () => { throw new Error("Submission outcome unknown"); };
    assert.equal((await f.service.send("transfer", args(id))).status, "submission_unknown");
    f.chain.relay = relay;
    nonce = 1n;
    f.setReceipt({ transactionHash, success: true, actualGasCost: 100n });
    control.failing = status => status === "confirmed";
    const retry = () => path === "send" ? f.service.send("transfer", args(id)) : f.service.resolve(id, password);
    const unrecorded = await retry();
    assert.equal(control.failures, 1);
    assert.equal(unrecorded.status, "submission_unknown");
    assert.equal(f.submissions.length, 0);
    assert.equal((await f.store.session(async s => (await Journal.open(s)).data.records[0])).attempts, 1);
    control.failing = () => false;
    assert.equal((await retry()).status, "confirmed");
  });
});

test("a failed settlement write defers x402 compaction until the journal can be written", async t => {
  const { f, control } = await failingWrites(t), id = randomUUID();
  assert.equal((await f.service.send("transfer", args(id))).status, "submitted");
  const probe = { requestId: randomUUID(), request: digest(id), outcome: "payment_required", at: Date.now() - 2 * 86_400_000 };
  await f.store.session(async s => {
    const journal = await Journal.open(s);
    journal.data.probes = [probe];
    await journal.save();
  });
  const probes = () => f.store.session(async s => (await Journal.open(s)).data.probes);
  f.setReceipt({ transactionHash: `0x${"22".repeat(32)}`, success: true, actualGasCost: 100n });
  control.failing = () => true;

  assert.equal((await f.service.operation(id)).status, "submitted");
  assert.equal(control.failures, 1);
  assert.deepEqual(await probes(), [probe]);

  control.failing = () => false;
  assert.equal((await f.service.operation(id)).status, "confirmed");
  assert.deepEqual(await probes(), []);
});

test("receipt search records a settled replacement without an interim progress write", async t => {
  const { f, control } = await failingWrites(t), id = randomUUID(), state = f.chain.state;
  const transactionHash = `0x${"22".repeat(32)}`;
  let nonce = 0n;
  f.chain.state = async () => ({ ...await state(), nonce, block: 12n, deployed: true });
  assert.equal((await f.service.send("transfer", args(id))).status, "submitted");
  const [review] = (await f.service.reviewReplacement(id)).records;
  assert.equal((await f.service.replace(id, password, digest(review))).status, "superseding");
  const replacementHash = review.replacement.userOpHash;
  nonce = 1n;
  f.chain.receipt = async record => {
    if (record.userOpHash === replacementHash) return { transactionHash, success: true, actualGasCost: 100n };
    record.searchedBlock = "10";
  };
  // An attempted progress write would fail before reconciliation got to the replacement's receipt.
  control.failing = status => status === "superseding";

  const result = await f.service.operation(id);
  assert.equal(result.status, "superseded");
  assert.equal(result.transaction_hash, transactionHash);
  assert.equal(result.settled_replacement_user_op_hash, replacementHash);
  assert.equal(control.failures, 0);
  const [record] = (await f.service.review(id)).records;
  assert.equal(record.searchedBlock, "10");
});

test("the archive reports the size of the last committed journal after a settlement write error", async t => {
  const { f, control } = await failingWrites(t), id = randomUUID();
  const opened = () => f.store.session(async s => {
    const journal = await Journal.open(s);
    return { bytes: journal.bytes, sequence: journal.data.sequence };
  });
  assert.equal((await f.service.send("transfer", args(id))).status, "submitted");
  const before = await opened();
  f.setReceipt({ transactionHash: `0x${"22".repeat(32)}`, success: true, actualGasCost: 100n });
  control.failing = status => status === "confirmed";

  const archive = () => f.service.x402Archive(Date.now());
  assert.equal((await archive()).journal_bytes, before.bytes);
  await f.store.session(async s => {
    const journal = await Journal.open(s);
    await f.service.reconcile(journal);
    assert.equal(journal.data.sequence, before.sequence);
  });

  control.point = "directory_flushed";
  const committed = await archive(), after = await opened();
  assert.equal(committed.journal_bytes, after.bytes);
  assert.ok(after.bytes > before.bytes);
  assert.equal(after.sequence, before.sequence + 1);
  assert.equal((await f.service.operation(id)).status, "confirmed");
});

test("failed settlement retries discard their temporary journal files", async t => {
  const { f, control } = await failingWrites(t), id = randomUUID();
  await f.service.send("transfer", args(id));
  f.setReceipt({ transactionHash: `0x${"22".repeat(32)}`, success: true, actualGasCost: 100n });
  control.failing = status => status === "confirmed";

  for (let attempt = 0; attempt < 3; attempt++) {
    assert.equal((await f.service.operation(id)).status, "submitted");
  }
  assert.equal(control.failures, 3);
  const files = await f.store.session(s => readdir(join(s.directory, "operations")));
  assert.deepEqual(files.filter(name => name.startsWith(".commit-")), []);

  control.failing = () => false;
  assert.equal((await f.service.operation(id)).status, "confirmed");
});

test("a settlement that could not be saved blocks replacement review and signing", async t => {
  const { f, control } = await failingWrites(t), id = randomUUID();
  await f.service.send("transfer", args(id));
  const [reviewed] = (await f.service.reviewReplacement(id)).records;
  const sign = f.service.signRaw.bind(f.service);
  let signatures = 0;
  f.service.signRaw = (...params) => { signatures++; return sign(...params); };
  f.setReceipt({ transactionHash: `0x${"22".repeat(32)}`, success: true, actualGasCost: 100n });
  control.failing = status => status === "confirmed";
  const expected = { code: "operation_pending", message: /status could not be saved.*same request ID/ };
  await assert.rejects(f.service.reviewReplacement(id), expected);
  await assert.rejects(f.service.replace(id, password, digest(reviewed)), expected);
  assert.equal(control.failures, 2);
  assert.equal(signatures, 0);
  assert.equal(f.submissions.length, 1);

  control.failing = () => false;
  assert.equal((await f.service.operation(id)).status, "confirmed");
});

test("only a system error counts as a failed status write", async t => {
  const { f, control } = await failingWrites(t), id = randomUUID();
  await f.service.send("transfer", args(id));
  f.setReceipt({ transactionHash: `0x${"22".repeat(32)}`, success: true, actualGasCost: 100n });
  control.failing = status => status === "confirmed";
  // Node marks its own errors with a code but no errno. Such a defect fails the call, rather than reading as a failed
  // lookup that would record submission_unknown.
  for (const error of [new TypeError("defect"), Object.assign(new TypeError("defect"), { code: "ERR_INVALID_ARG_TYPE" })]) {
    control.error = error;
    await assert.rejects(f.service.operation(id), { code: "wallet_recovery_required" });
    assert.equal(await f.store.session(async s => (await Journal.open(s)).data.records[0].status), "submitted");
  }
  assert.equal(control.failures, 2);
  control.failing = () => false;
  assert.equal((await f.service.operation(id)).status, "confirmed");
});

test("an immutable wallet error after a journal rename still propagates", async t => {
  const { f, control } = await failingWrites(t), id = randomUUID();
  await f.service.send("transfer", args(id));
  f.setReceipt({ transactionHash: `0x${"22".repeat(32)}`, success: true, actualGasCost: 100n });
  control.error = Object.freeze(new WalletError("wallet_busy", "The wallet lock was lost"));
  control.point = "renamed";
  control.failing = status => status === "confirmed";
  await assert.rejects(f.service.operation(id), error => error === control.error);
  assert.equal((await f.service.operation(id)).status, "confirmed");
});

test("a settlement write that fails after the replaced journal is flushed is reported, since the journal holds it", async t => {
  for (const point of ["directory_flushed", "saved"]) await t.test(point, async t => {
  const { f, control } = await failingWrites(t), id = randomUUID(), transactionHash = `0x${"22".repeat(32)}`;
  assert.equal((await f.service.send("transfer", args(id))).status, "submitted");
  f.setReceipt({ transactionHash, success: true, actualGasCost: 100n });
  control.point = point;
  control.failing = status => status === "confirmed";
  const result = await f.service.operation(id);
  assert.equal(control.failures, 1);
  assert.equal(result.status, "confirmed");
  assert.equal(result.transaction_hash, transactionHash);
  control.failing = () => false;
  assert.equal((await f.service.review(id)).records[0].status, "confirmed");
  });
});

test("a settlement write that fails before the replaced journal is flushed is not reported", async t => {
  // A crash before the directory is flushed can bring back the old journal, so the rename alone does not count.
  const { f, control } = await failingWrites(t), id = randomUUID(), transactionHash = `0x${"22".repeat(32)}`;
  assert.equal((await f.service.send("transfer", args(id))).status, "submitted");
  f.setReceipt({ transactionHash, success: true, actualGasCost: 100n });
  control.point = "renamed";
  control.failing = status => status === "confirmed";
  const result = await f.service.operation(id);
  assert.equal(control.failures, 1);
  assert.equal(result.status, "submitted");
  assert.equal(result.transaction_hash, undefined);
  control.failing = () => false;
  const recorded = await f.service.operation(id);
  assert.equal(recorded.status, "confirmed");
  assert.equal(recorded.transaction_hash, transactionHash);
});

test("a status that could not be saved is not reported, whatever change it was", async t => {
  const { f, control } = await failingWrites(t), id = randomUUID();
  assert.equal((await f.service.send("transfer", args(id))).status, "submitted");
  // Without a receipt the request becomes submission_unknown, as after a failed lookup.
  control.failing = status => status === "submission_unknown";
  assert.equal((await f.service.operation(id)).status, "submitted");
  f.chain.receipt = async () => { throw new Error("RPC failed"); };
  assert.equal((await f.service.operation(id)).status, "submitted");
  assert.equal(control.failures, 2);

  control.failing = () => false;
  assert.equal((await f.service.operation(id)).status, "submission_unknown");
});

test("a retry whose search progress could not be saved returns the request without sending it again", async t => {
  const { f, control } = await failingWrites(t), id = randomUUID(), relay = f.chain.relay;
  f.chain.relay = async () => { throw new Error("Submission outcome unknown"); };
  assert.equal((await f.service.send("transfer", args(id))).status, "submission_unknown");
  f.chain.relay = relay;
  f.chain.receipt = async record => { record.searchedBlock = "10"; };
  control.failing = () => true;
  assert.equal((await f.service.send("transfer", args(id))).status, "submission_unknown");
  assert.equal(control.failures, 1);
  assert.equal(f.submissions.length, 0);

  control.failing = () => false;
  assert.equal((await f.service.send("transfer", args(id))).status, "submitted");
  assert.equal(f.submissions.length, 1);
});

test("a send that waits for confirmation still returns when the settlement's write fails", async t => {
  const { f, control } = await failingWrites(t), id = randomUUID(), transactionHash = `0x${"22".repeat(32)}`;
  const operation = f.service.operation.bind(f.service);
  let reads = 0;
  f.service.operation = async (...rest) => { reads++; return operation(...rest); };
  f.setReceipt({ transactionHash, success: true, actualGasCost: 100n });
  // Only the confirmation read in the send's own session fails to write; the next read records the settlement.
  control.failing = status => status === "confirmed" && control.failures === 0;
  const result = await f.service.send("transfer", { ...args(id), wait_for_confirmation: true });
  assert.equal(control.failures, 1);
  // The send's own result was the journaled submitted one, so the wait read the operation again.
  assert.equal(reads, 1);
  assert.equal(result.status, "confirmed");
  assert.equal(result.transaction_hash, transactionHash);
  assert.equal(f.submissions.length, 1);
});

test("a send that waits for confirmation still returns when a full disk also fails the later reads", async t => {
  let full = false, sessions = 0;
  const f = await fixture(t, { checkpoint: async point => {
    if (point === "wallet_authenticated") sessions++;
    // A full disk fails the settlement's write, then the public cache write that opens every later session.
    if (full && (point === "journal_confirmed:temporary_flushed" || point === "public_cache_written")) {
      throw Object.assign(new Error("ENOSPC: no space left on device"), { code: "ENOSPC", errno: -28, syscall: "write" });
    }
  } });
  const id = randomUUID(), receipt = { transactionHash: `0x${"22".repeat(32)}`, success: true, actualGasCost: 100n };
  sessions = 0;
  f.chain.receipt = async () => { full = true; return receipt; };
  const result = await f.service.send("transfer", { ...args(id), wait_for_confirmation: true });
  // The send's own session, then one read that could not open the wallet.
  assert.equal(sessions, 2);
  assert.equal(result.status, "submitted");
  assert.equal(result.transaction_hash, undefined);
  assert.equal(f.submissions.length, 1);
  // A call that sent nothing still reports the storage failure.
  await assert.rejects(f.service.operation(id), { code: "wallet_recovery_required" });

  full = false;
  f.chain.receipt = async () => receipt;
  assert.equal((await f.service.operation(id)).status, "confirmed");
});

test("a main-lane request pending under an earlier manifest opens only if this build settled it", async t => {
  for (const [name, settled] of [["settled by this build", true], ["never settled", false]]) await t.test(name, async t => {
    const f = await fixture(t), id = randomUUID(), earlier = `0x${"ab".repeat(32)}`;
    await f.service.send("transfer", args(id));
    await f.store.session(async s => {
      const journal = await Journal.open(s);
      const [record] = journal.data.records;
      journal.data.approvedManifestIds = [earlier];
      record.manifestId = earlier;
      if (settled) Object.assign(record, { settledBlock: "10", settledBlockHash: `0x${"11".repeat(32)}` });
      await journal.save();
    });
    const status = () => f.store.session(async s => (await Journal.open(s)).data.records[0].status);
    if (settled) assert.equal(await status(), "submitted");
    else await assert.rejects(status(), { code: "wallet_recovery_required" });
  });
});

test("after a reorg reopens two main-lane requests, the earlier one can use the balance the later one reserves", async t => {
  for (const path of ["retry", "terminal retry", "replacement"]) await t.test(path, async t => {
    const f = await fixture(t), earlier = randomUUID(), later = randomUUID(), state = f.chain.state;
    const blockHash = `0x${"11".repeat(32)}`, transactionHash = `0x${"22".repeat(32)}`;
    let nonce = 0n, canonical = blockHash, balance = 1_000_000n;
    const settled = new Set();
    f.chain.state = async () => ({ ...await state(), nonce, block: 12n, deployed: true });
    f.chain.canonicalBlockHash = async () => canonical;
    f.chain.externalReceipt = async () => undefined;
    f.chain.balances = async (_wallet, tokens) => Object.fromEntries(tokens.map(token => [token.toLowerCase(), token === "native" ? balance.toString() : "0"]));
    f.chain.receipt = async record => settled.has(record.userOpHash) ? { transactionHash, success: true, actualGasCost: 100n, blockNumber: 10n, blockHash: canonical } : undefined;
    const hash = async id => (await f.service.review(id)).records[0].userOpHash;

    for (const id of [earlier, later]) {
      assert.equal((await f.service.send("transfer", args(id))).status, "submitted");
      nonce++; settled.add(await hash(id));
      assert.equal((await f.service.operation(id)).status, "confirmed");
    }
    // A reorg removes both, and the balance is back to what it was before the earlier one: it covers only one request.
    nonce = 0n; canonical = `0x${"33".repeat(32)}`; settled.clear();
    for (const id of [earlier, later]) assert.equal((await f.service.operation(id)).status, "submission_unknown");
    // 1300 covers either request (1300) or a replacement's gas (600), but not one of them beside the other request.
    balance = 1300n;
    const submissions = f.submissions.length;

    if (path === "retry") assert.equal((await f.service.send("transfer", args(earlier))).status, "submitted");
    else if (path === "terminal retry") assert.equal((await f.service.resolve(earlier, password)).status, "submitted");
    else {
      const [review] = (await f.service.reviewReplacement(earlier)).records;
      assert.equal((await f.service.replace(earlier, password, digest(review))).status, "superseding");
    }
    assert.equal(f.submissions.length, submissions + 1);
    // The later request's reservation still counts in the daily budget, and a replacement adds only its largest candidate.
    const used = await f.store.session(async s => (await Journal.open(s)).used());
    assert.deepEqual(used, { native: "2600" });

    // The earlier nonce is used, but until its receipt is found its reservation still counts beside the later request.
    nonce = 1n;
    await assert.rejects(f.service.send("transfer", args(later)), { code: "policy_denied", message: /Balance cannot cover/ });
    assert.equal((await f.service.operation(earlier)).status, path === "replacement" ? "superseding" : "submission_unknown");

    // Once the earlier nonce settles, the later request is refused until the balance covers it.
    settled.add(await hash(earlier));
    assert.equal((await f.service.operation(earlier)).status, "confirmed");
    balance = 700n;
    await assert.rejects(f.service.send("transfer", args(later)), { code: "policy_denied", message: /Balance cannot cover/ });
    assert.equal(f.submissions.length, submissions + 1);
    balance = 2000n;
    assert.equal((await f.service.send("transfer", args(later))).status, "submitted");
  });
});
