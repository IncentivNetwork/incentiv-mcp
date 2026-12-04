import assert from "node:assert/strict";
import test from "node:test";
import { randomUUID } from "node:crypto";
import { encodeAbiParameters, encodeEventTopics, keccak256, parseAbiItem } from "viem";
import { MAINNET } from "../src/config.ts";
import { Ctx } from "../src/context.ts";
import { computeUserOpHash, encodeExecuteBatch } from "../src/userop.ts";
import { buildSwapCalls, planRoute } from "../src/swap.ts";
import { WalletChain } from "../src/wallet/chain.ts";
import { authenticateWallet, parseEnvelope, sealWallet, walletAad } from "../src/wallet/keystore.ts";
import { limitsSchema, newAdministration } from "../src/wallet/policy.ts";
import { Journal, digest } from "../src/wallet/journal.ts";
import { WalletService } from "../src/wallet/service.ts";
import { WalletError } from "../src/wallet/errors.ts";
import { args, fixture, limits, password, recipient, unsigned } from "../scripts/wallet-pipeline-fixture.mjs";

test("default local candidate signs within policy without implying publication approval", async t => {
  const f = await fixture(t);
  const service = new WalletService(new Ctx(MAINNET), f.store, f.chain);
  const state = await service.get();
  assert.equal(state.candidate_signing_enabled, true);
  assert.equal((await service.send("transfer", args(randomUUID()))).status, "submitted");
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
