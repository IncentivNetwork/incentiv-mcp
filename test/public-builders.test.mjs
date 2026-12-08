import assert from "node:assert/strict";
import test from "node:test";
import { decodeFunctionData, encodeAbiParameters, encodeEventTopics, formatUnits, getAddress, HttpRequestError, RpcRequestError, zeroAddress } from "viem";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import { MAINNET } from "../src/config.ts";
import { Ctx } from "../src/context.ts";
import { IndexerClient } from "../src/indexer.ts";
import { accountAbi, erc20Abi, swapRouterAbi } from "../src/abi.ts";
import { computeUserOpHash, userOpToJson, waitForUserOp } from "../src/userop.ts";
import { operationEvent, verifiedUserOperationReceipt } from "../src/userop-receipt.ts";
import { makeServer } from "../src/server.ts";
import { WormholeScreening } from "../src/wormhole-screening.ts";

const account = "0x0000000000000000000000000000000000000001";
const recipient = "0x0000000000000000000000000000000000000002";
const indivisible = "0x0000000000000000000000000000000000000003";
const usdc = MAINNET.manifest.canonicalTokens.USDC.address;
const max = 2n ** 256n - 1n;

function context() {
  const ctx = new Ctx(MAINNET), reads = [];
  ctx.indexer = {
    listAssets: async () => ({ items: [
      { contract: usdc, symbol: "USDC", name: "USD Coin", type: "ERC20", decimals: 18, price: 2 },
      { contract: indivisible, symbol: "WHOLE", name: "Indivisible", type: "ERC20", decimals: 6 },
    ] }),
    accountAssets: async () => ({ items: [{ assetId: usdc }] }),
  };
  ctx.client = {
    getBlock: async () => ({ baseFeePerGas: 1n }),
    getCode: async () => "0x6000",
    getBalance: async () => max,
    getTransactionCount: async () => 7,
    estimateGas: async () => 21000n,
    readContract: async ({ address, functionName }) => {
      reads.push({ address, functionName });
      if (functionName === "decimals") return address.toLowerCase() === indivisible ? 0 : 6;
      if (functionName === "balanceOf") return max;
      if (functionName === "readBalances") return [1000000n];
      if (functionName === "checkApproval") return { reject: 0 };
      if (functionName === "getNonce") return 0n;
      if (functionName === "quoteExactInputSingle") return [10n ** 18n, 0n, 0, 100000n];
      assert.fail(`Unexpected contract read: ${functionName}`);
    },
  };
  return { ctx, reads };
}

async function connect(t, ctx, screening) {
  const bundle = makeServer(ctx, () => [], screening);
  const client = new Client({ name: "public-builders-test", version: "1" });
  const [a, b] = InMemoryTransport.createLinkedPair();
  await bundle.server.connect(b); await client.connect(a);
  t.after(async () => { await client.close(); await bundle.server.close(); });
  return client;
}

function data(response) {
  assert.ok(!response.isError, JSON.stringify(response));
  return JSON.parse(response.content[0].text);
}

test("gas options survive explorer errors and bound optional token discovery", async t => {
  const ctx = new Ctx(structuredClone(MAINNET));
  const wcent = ctx.config.manifest.contracts.wcent.address;
  const optional = Array.from({ length: 100 }, (_, i) => ({ contract: `0x${(1000 + i).toString(16).padStart(40, "0")}` }));
  const checked = [];
  let explorerFailure = "oversized", poolDown = false, pricingDown = false, fatal = "";
  let feeDown = false, nativeBalanceDown = false, usdcBalanceDown = false;
  const outage = () => new HttpRequestError({ url: "https://rpc.example.test", status: 503 });
  const rateLimited = () => new RpcRequestError({ url: "https://rpc.example.test", status: 429, body: {}, error: { code: -32007, message: "request rate exceeded" } });
  let explorerRequests = 0, cancelled = false, pageSize = optional.length, nextPage = true;
  const explorerDeadline = new AbortController(), timeout = AbortSignal.timeout;
  let explorerAborted = false, useExplorerDeadline = true;
  t.mock.method(AbortSignal, "timeout", ms => {
    if (ms === 5_000 && explorerFailure === "timeout" && useExplorerDeadline) {
      useExplorerDeadline = false;
      return explorerDeadline.signal;
    }
    return timeout(ms);
  });
  t.mock.method(globalThis, "fetch", async (url, { signal }) => {
    explorerRequests++;
    assert.equal(new URL(url).searchParams.get("type"), "ERC-20");
    if (explorerFailure === "http") return new Response("Service unavailable", { status: 503 });
    if (explorerFailure === "timeout") {
      explorerDeadline.abort(new DOMException("Explorer timed out", "TimeoutError"));
      explorerAborted = signal.aborted;
      // The tool should return its available prices even if fetch ignores cancellation.
      return new Promise(() => {});
    }
    if (explorerFailure === "oversized") return new Response(new ReadableStream({
      start(controller) {
        controller.enqueue(new Uint8Array(128 * 1024));
        controller.enqueue(new Uint8Array(129 * 1024));
      },
      cancel() { cancelled = true; },
    }));
    const items = [{ contract: usdc.toLowerCase() }, ...optional.slice(0, pageSize)].map(({ contract }) => ({ address_hash: contract }));
    return Response.json({
      items: [null, {}, ...Array(24).fill({ address_hash: usdc.toLowerCase() }), ...items],
      next_page_params: nextPage ? { page: 2 } : undefined,
    });
  });
  ctx.client = {
    getBlock: async () => {
      if (fatal === "fees") throw new Error("invalid fee response");
      if (feeDown) throw outage();
      return { baseFeePerGas: 1n };
    },
    getBalance: async () => {
      if (nativeBalanceDown) throw outage();
      return 10n ** 18n;
    },
    readContract: async ({ address, functionName, args }) => {
      switch (functionName) {
        case "usdcToken": return usdc;
        case "usdcPoolFee": return 3000;
        case "overheadGas": return 50000n;
        case "maxVerificationGas": return 1000000n;
        case "requiredPaymentUsdc":
          if (fatal === "pricing") throw new Error("pricing call reverted");
          if (pricingDown) throw rateLimited();
          return 50000n;
        case "name":
        case "symbol": return address.toLowerCase() === usdc.toLowerCase() ? "USDC" : address.toLowerCase() === wcent.toLowerCase() ? "WCENT" : "OTHER";
        case "decimals": return 6;
        case "balanceOf":
          if (usdcBalanceDown && address.toLowerCase() === usdc.toLowerCase()) throw outage();
          return 1_000_000n;
        case "allowedPaymentToken": {
          checked.push(args[0]);
          if (poolDown && args[0].toLowerCase() === optional[4].contract) {
            await new Promise(resolve => setImmediate(resolve));
            throw rateLimited();
          }
          if (poolDown && args[0].toLowerCase() === optional[5].contract) throw rateLimited();
          return false;
        }
        case "quoteExactInputSingle":
          if (poolDown) throw rateLimited();
          return [1000000n];
        default: assert.fail(functionName);
      }
    },
  };
  ctx.deadlineClient = () => ctx.client;
  const client = await connect(t, ctx);
  const call = async (args = {}) => data(await client.callTool({ name: "get_gas_payment_options", arguments: args }, undefined, { timeout: 2_000 }));
  const fallback = await call();
  assert.equal(fallback.discovery_available, false);
  assert.equal(fallback.discovery_truncated, undefined);
  assert.equal(cancelled, true);
  assert.equal(explorerRequests, 1);
  assert.deepEqual(fallback.options.map(o => o.token), ["CENT", "USDC", "WCENT"]);

  const address = "0x0000000000000000000000000000000000000001";
  for (const mode of ["http", "timeout"]) {
    explorerFailure = mode;
    const options = await call({ address });
    assert.equal(options.discovery_available, false);
    assert.deepEqual(options.options.map(o => o.token), ["CENT", "USDC", "WCENT"]);
    assert.equal(options.options[0].balance, "1");
    assert.equal(options.options[0].sufficient, true);
  }
  assert.equal(explorerAborted, true);

  explorerFailure = ""; poolDown = true; checked.length = 0;
  const limited = await call();
  assert.equal(limited.discovery_available, true);
  assert.equal(limited.discovery_truncated, true);
  assert.equal(explorerRequests, 4);
  assert.deepEqual(limited.options.map(o => o.token), ["CENT", "USDC"]);
  assert.deepEqual(limited.temporarily_unavailable, [wcent, ...optional.slice(4, 6).map(({ contract }) => getAddress(contract))]);
  assert.deepEqual(checked.filter(token => optional.some(({ contract }) => contract === token.toLowerCase())),
    optional.slice(0, 24).map(({ contract }) => getAddress(contract)));

  pricingDown = true;
  const nativeOnly = await call();
  assert.equal(nativeOnly.token_pricing_available, false);
  assert.deepEqual(nativeOnly.options.map(o => o.token), ["CENT"]);
  assert.equal(limited.token_pricing_available, true);

  pricingDown = false; poolDown = false; nativeBalanceDown = true; usdcBalanceDown = true;
  const partial = await call({ address });
  assert.equal(partial.native_pricing_available, true);
  assert.deepEqual(partial.options.map(o => [o.token, o.balance_available]), [["CENT", false], ["USDC", false], ["WCENT", true]]);
  assert.equal(partial.options[2].sufficient, false);
  assert.deepEqual(partial.temporarily_unavailable, []);

  feeDown = true; usdcBalanceDown = false;
  const tokensOnly = await call({ address });
  assert.equal(tokensOnly.native_pricing_available, false);
  assert.equal(tokensOnly.token_pricing_available, true);
  assert.deepEqual(tokensOnly.options.map(o => [o.token, o.balance_available]), [["USDC", true], ["WCENT", true]]);
  assert.equal(tokensOnly.options[0].sufficient, true);

  feeDown = false;
  for (const [part, expected] of [["fees", /invalid fee response/], ["pricing", /pricing call reverted/]]) {
    fatal = part;
    const response = await client.callTool({ name: "get_gas_payment_options", arguments: {} });
    assert.equal(response.isError, true);
    assert.match(response.content[0].text, expected);
  }

  // Discovery is truncated when more than 24 tokens remain after the seeds or the explorer has a next page.
  fatal = "";
  for (const [size, next, truncated] of [[24, false, false], [25, false, true], [24, true, true]]) {
    pageSize = size; nextPage = next;
    assert.equal((await call()).discovery_truncated, truncated, `${size} additional tokens, next page ${next}`);
  }
});

test("the gas discovery client disables CCIP Read", () => {
  const ctx = new Ctx(structuredClone(MAINNET));
  assert.equal(ctx.deadlineClient(new AbortController().signal).ccipRead, false);
  assert.notEqual(ctx.client.ccipRead, false);
});

test("the deadline client retries a rate-limited read and stops retrying once its deadline passes", async t => {
  const ctx = new Ctx(structuredClone(MAINNET));
  let requests = 0, limited = 1;
  t.mock.method(globalThis, "fetch", async (_url, init) => {
    requests++;
    if (init.signal?.aborted) throw init.signal.reason;
    if (limited-- > 0) return new Response("rate limited", { status: 429 });
    const { id } = JSON.parse(init.body);
    return Response.json({ jsonrpc: "2.0", id, result: "0x10" });
  });
  assert.equal(await ctx.deadlineClient(new AbortController().signal).getBlockNumber(), 16n);
  assert.equal(requests, 2);
  // A deadline aborts with a TimeoutError and a cancel can carry its own reason; neither is retried.
  for (const reason of [new DOMException("deadline", "TimeoutError"), "client cancelled", undefined]) {
    const expired = new AbortController();
    expired.abort(reason);
    requests = 0; limited = 10;
    await assert.rejects(ctx.deadlineClient(expired.signal).getBlockNumber());
    assert.equal(requests, 0, String(reason));
  }
});

test("the deadline client cancels an already scheduled RPC retry", { timeout: 2_000 }, async t => {
  const ctx = new Ctx(structuredClone(MAINNET));
  const deadline = new AbortController();
  const retryScheduled = Promise.withResolvers();
  const setTimer = globalThis.setTimeout;
  const clearTimer = globalThis.clearTimeout;
  const timerCleared = t.mock.method(globalThis, "clearTimeout", clearTimer);
  t.mock.method(globalThis, "setTimeout", (callback, delay, ...args) => {
    const timer = setTimer(callback, delay, ...args);
    if (delay === 30_000) retryScheduled.resolve(timer);
    return timer;
  });
  const fetchRpc = t.mock.method(globalThis, "fetch", async () =>
    new Response("rate limited", { status: 429, headers: { "Retry-After": "30" } }));

  const rejected = assert.rejects(ctx.deadlineClient(deadline.signal).getBlockNumber(), { name: "AbortError" });
  const retryTimer = await retryScheduled.promise;
  t.after(() => clearTimer(retryTimer));
  deadline.abort(new DOMException("request deadline", "TimeoutError"));
  assert.ok(timerCleared.mock.calls.some(call => call.arguments[0] === retryTimer), "retry timer was not cleared");
  await rejected;
  assert.equal(fetchRpc.mock.callCount(), 1);
});

test("gas options abort a hanging fee or paymaster read and keep the priced options", { timeout: 2_000 }, async t => {
  const ctx = new Ctx(structuredClone(MAINNET));
  const wcent = ctx.config.manifest.contracts.wcent.address;
  const createClient = ctx.deadlineClient.bind(ctx);
  const timeout = AbortSignal.timeout;
  let deadlineMs = 100;
  t.mock.method(AbortSignal, "timeout", ms => timeout(ms === 45_000 ? deadlineMs : ms));
  ctx.indexer.sampleAssetAddresses = async () => ({ addresses: [], truncated: false });
  let hang, requests = 0, aborted = 0;
  let started = Promise.withResolvers();
  const replies = [];
  const cancelled = Promise.withResolvers();
  t.mock.method(globalThis, "fetch", async (_url, { signal }) => {
    requests++;
    started.resolve();
    // Observe cancellation, but leave the transport pending to prove the tool has its own deadline.
    signal.addEventListener("abort", () => {
      aborted++;
      if (deadlineMs === 45_000) cancelled.resolve();
    }, { once: true });
    const reply = Promise.withResolvers();
    replies.push(reply);
    return reply.promise;
  });
  ctx.deadlineClient = signal => {
    const rpc = createClient(signal);
    return {
      getBlock: async () => {
        if (hang === "fees") return rpc.getBlock();
        if (hang === "fatal") {
          await started.promise;
          throw new Error("invalid fee response");
        }
        return { baseFeePerGas: 1n };
      },
      readContract: async call => {
        switch (call.functionName) {
          case "usdcToken": return usdc;
          case "usdcPoolFee": return 3000;
          case "overheadGas": return 50_000n;
          case "maxVerificationGas": return 1_000_000n;
          case "requiredPaymentUsdc": return hang === "fees" ? 50_000n : rpc.readContract(call);
          case "decimals": return 6;
          case "symbol":
          case "name": return call.address === wcent ? "WCENT" : "USDC";
          case "quoteExactInputSingle": return [1_000_000n];
          default: assert.fail(call.functionName);
        }
      },
    };
  };
  t.after(() => {
    for (const reply of replies) reply.reject(new Error("test transport closed"));
  });
  const client = await connect(t, ctx);
  for (const [part, options] of [["fees", ["USDC", "WCENT"]], ["paymaster", ["CENT"]]]) {
    hang = part;
    const result = data(await client.callTool({ name: "get_gas_payment_options", arguments: {} }));
    assert.equal(result.native_pricing_available, part !== "fees");
    assert.equal(result.token_pricing_available, part !== "paymaster");
    assert.deepEqual(result.options.map(option => option.token), options);
  }
  hang = "fatal";
  started = Promise.withResolvers();
  const failure = await client.callTool({ name: "get_gas_payment_options", arguments: {} });
  assert.equal(failure.isError, true);
  assert.match(failure.content[0].text, /invalid fee response/);
  assert.equal(requests, 3);
  assert.equal(aborted, 3);

  deadlineMs = 45_000;
  hang = "fees";
  started = Promise.withResolvers();
  const caller = new AbortController();
  const pending = client.callTool({ name: "get_gas_payment_options", arguments: {} }, undefined, { signal: caller.signal });
  await started.promise;
  caller.abort();
  await assert.rejects(pending, /abort/i);
  await cancelled.promise;
  assert.equal(aborted, 4);
});

test("stalled token reads leave or release queue slots for explorer tokens", { timeout: 2_000 }, async t => {
  const ctx = new Ctx(structuredClone(MAINNET));
  let optional = indivisible;
  const wcent = ctx.config.manifest.contracts.wcent.address;
  let deadline, overallSignal, mode;
  const slowTokens = ["0x0000000000000000000000000000000000000011", "0x0000000000000000000000000000000000000012"];
  const timeout = AbortSignal.timeout;
  t.mock.method(AbortSignal, "timeout", ms => {
    if (ms === 45_000) {
      overallSignal = ["all-price", "all-balance", "symbol"].includes(mode)
        ? AbortSignal.any([deadline.signal, timeout(500)]) : deadline.signal;
      return overallSignal;
    }
    return timeout((["all-price", "all-balance"].includes(mode) && ms === 5_000) || (mode === "symbol" && ms === 1_000) ? 50 : ms);
  });
  ctx.indexer.sampleAssetAddresses = async () => ({ addresses: ["all-price", "all-balance"].includes(mode) ? [...slowTokens, optional] : [optional], truncated: false });
  let stalled, optionalBalance;
  const stalledPrices = [];
  const stalledBalances = new Map();
  let stalledLabel;
  ctx.deadlineClient = signal => ({
    getBlock: async () => ({ baseFeePerGas: 1n }),
    getBalance: async () => 1n,
    readContract: async ({ address, functionName, args }) => {
      switch (functionName) {
        case "usdcToken": return usdc;
        case "usdcPoolFee": return 3000;
        case "overheadGas": return 50_000n;
        case "maxVerificationGas": return 1_000_000n;
        case "requiredPaymentUsdc": return 50_000n;
        case "decimals":
          if ((mode === "price" && address === usdc) || (mode === "all-price" && address !== optional)) {
            stalledPrices.push(signal);
            stalled.resolve();
            return new Promise(() => {});
          }
          return 6;
        case "symbol":
          if (mode === "symbol" && address === optional) {
            stalledLabel = signal;
            stalled.resolve();
            return new Promise(() => {});
          }
          return address === wcent ? "WCENT" : address === usdc ? "USDC" : "OPTIONAL";
        case "name": return address === wcent ? "WCENT" : address === usdc ? "USDC" : "OPTIONAL";
        case "allowedPaymentToken": return args[0] === optional || (mode === "all-balance" && slowTokens.includes(args[0]));
        case "quoteExactOutputSingle": return [1_000_000n];
        case "quoteExactInputSingle": return [args[0].tokenIn === usdc ? 500_000n : 1_000_000n];
        case "balanceOf":
          if (mode === "all-balance" && address !== optional) {
            stalledBalances.set(address, signal);
            stalled.resolve();
            return new Promise(() => {});
          }
          if (address === optional) {
            if (mode === "all-balance") {
              assert.equal(stalledBalances.size, 4);
              assert.ok([...stalledBalances.values()].some(slot => slot.aborted));
              assert.equal(overallSignal.aborted, false);
            }
            optionalBalance.resolve();
          }
          if (mode === "balance" && address === usdc) {
            stalled.resolve();
            return new Promise(() => {});
          }
          return 1_000_000n;
        default: assert.fail(functionName);
      }
    },
  });
  const client = await connect(t, ctx);
  for (mode of ["all-price", "price", "balance", "symbol", "all-balance"]) {
    optional = mode === "symbol" ? "0x0000000000000000000000000000000000000013" : indivisible;
    deadline = new AbortController();
    stalled = Promise.withResolvers();
    optionalBalance = Promise.withResolvers();
    const response = client.callTool({ name: "get_gas_payment_options", arguments: { address: account } });
    assert.equal(await Promise.race([stalled.promise.then(() => true), response.then(() => false)]), true, mode);
    assert.equal(await Promise.race([optionalBalance.promise.then(() => true), response.then(() => false)]), true, mode);
    await new Promise(resolve => setImmediate(resolve));
    if (mode === "all-price") {
      assert.ok(stalledPrices.filter(signal => signal.aborted).length >= 4);
    }
    if (mode !== "all-balance") deadline.abort();
    const result = data(await response);
    assert.deepEqual(result.options.map(option => option.token),
      mode === "all-price" ? ["CENT", "OPTIONAL"] : mode === "price" ? ["CENT", "WCENT", "OPTIONAL"]
      : mode === "all-balance" ? ["CENT", "USDC", "WCENT", "OPTIONAL", "OPTIONAL", "OPTIONAL"]
        : ["CENT", "USDC", "WCENT", mode === "symbol" ? "?" : "OPTIONAL"]);
    if (mode === "all-price") {
      const seeds = Object.values(ctx.config.manifest.canonicalTokens).map(pin => getAddress(pin.address));
      assert.deepEqual(new Set(result.temporarily_unavailable), new Set([getAddress(usdc), getAddress(wcent), ...seeds, ...slowTokens]));
    }
    else assert.deepEqual(result.temporarily_unavailable, mode === "price" ? [usdc] : []);
    if (mode === "balance") assert.equal(result.options.find(option => option.token === "USDC").balance_available, false);
    if (mode === "all-balance") {
      assert.equal(overallSignal.aborted, false);
      for (const [address, slot] of stalledBalances) {
        assert.equal(slot.aborted, true);
        assert.equal(result.options.find(option => option.address === address).balance_available, false);
      }
    }
    const option = result.options.find(option => option.address === optional);
    assert.equal(option.balance_available, true);
    if (mode === "symbol") assert.equal(stalledLabel.aborted, true);
  }
});

test("gas options keep quotes when labels stall near the overall deadline", { timeout: 3_000 }, async t => {
  for (const pendingLabel of ["symbol", "name"]) await t.test(pendingLabel, async t => {
    const ctx = new Ctx(structuredClone(MAINNET));
    const wcent = ctx.config.manifest.contracts.wcent.address;
    const timeout = AbortSignal.timeout;
    t.mock.method(AbortSignal, "timeout", ms => timeout(ms === 45_000 ? 450 : ms));
    ctx.indexer.sampleAssetAddresses = async () => ({ addresses: [], truncated: false });
    let labelSignal, quotes = 0;
    ctx.deadlineClient = signal => ({
      getBlock: async () => ({ baseFeePerGas: 1n }),
      readContract: async ({ address, functionName }) => {
        switch (functionName) {
          case "usdcToken": return usdc;
          case "usdcPoolFee": return 3000;
          case "overheadGas": return 50_000n;
          case "maxVerificationGas": return 1_000_000n;
          case "requiredPaymentUsdc":
            await new Promise(resolve => setTimeout(resolve, 150));
            return 50_000n;
          case "decimals": return 6;
          case "symbol":
          case "name":
            if (address === wcent && functionName === pendingLabel) {
              labelSignal = signal;
              return new Promise(() => {});
            }
            return address === wcent ? "WCENT" : "USDC";
          case "allowedPaymentToken": return false;
          case "quoteExactInputSingle": quotes++; return [500_000n];
          default: assert.fail(functionName);
        }
      },
    });
    const client = await connect(t, ctx);
    const result = data(await client.callTool({ name: "get_gas_payment_options", arguments: {} }));
    assert.equal(quotes, 1);
    assert.equal(labelSignal?.aborted, true);
    assert.deepEqual(result.temporarily_unavailable, []);
    const option = result.options.find(option => option.address === wcent);
    assert.equal(option.token, pendingLabel === "symbol" ? "?" : "WCENT");
    assert.match(option.estimated_cost, /^0\.51 /);
  });
});

test("a pending gas quote preserves a newer explorer refresh for duplicate tickers", async t => {
  const { ctx } = context();
  const first = "0x0000000000000000000000000000000000000011";
  const second = "0x0000000000000000000000000000000000000012";
  let now = Date.now(), refreshed = false;
  t.mock.method(Date, "now", () => now);
  ctx.indexer.listAssets = async () => ({ items: [
    { contract: first, symbol: "DUP", name: "First", type: "ERC20", totalHolders: refreshed ? 1 : 1000 },
    { contract: second, symbol: "DUP", name: "Second", type: "ERC20", totalHolders: refreshed ? 80 : 10 },
  ] });
  ctx.indexer.sampleAssetAddresses = async () => ({ addresses: [first], truncated: false });
  const quoteStarted = Promise.withResolvers(), resumeQuote = Promise.withResolvers();
  ctx.deadlineClient = () => ({
    getBlock: async () => ({ baseFeePerGas: 1n }),
    readContract: async ({ functionName, args }) => {
      switch (functionName) {
        case "usdcToken": return usdc;
        case "usdcPoolFee": return 3000;
        case "overheadGas": return 50_000n;
        case "maxVerificationGas": return 1_000_000n;
        case "requiredPaymentUsdc": return 50_000n;
        case "decimals": return 6;
        case "symbol":
        case "name": return "TOKEN";
        case "allowedPaymentToken": return args[0] === first;
        case "quoteExactInputSingle": return [args[0].tokenIn === usdc ? 500_000n : 1_000_000n];
        case "quoteExactOutputSingle":
          assert.equal(args[0].tokenIn, first);
          quoteStarted.resolve();
          await resumeQuote.promise;
          return [1_000_000n];
        default: assert.fail(functionName);
      }
    },
  });
  t.mock.method(globalThis, "fetch", async (url, options) => {
    assert.equal(url, MAINNET.endpoints.bundlerUrl);
    assert.equal(JSON.parse(options.body).method, "eth_estimateUserOperationGas");
    return Response.json({ result: { callGasLimit: "0x100", verificationGasLimit: "0x100", preVerificationGas: "0x100" } });
  });
  const client = await connect(t, ctx);
  assert.equal((await ctx.resolveToken("DUP")).address, first);
  now += 299_999;
  const pending = client.callTool({ name: "get_gas_payment_options", arguments: {} }, undefined, { timeout: 2_000 });
  try {
    await Promise.race([quoteStarted.promise, pending.then(() => assert.fail("Gas quote did not pause"))]);
    refreshed = true;
    now += 2;
    const tokens = await ctx.knownTokens();
    assert.deepEqual(tokens.filter(token => token.symbol === "DUP").map(token => token.holders), [1, 80]);
  } finally {
    resumeQuote.resolve();
  }
  assert.ok(data(await pending).options.some(option => option.address === first));
  const transfer = data(await client.callTool({ name: "build_transfer", arguments: { account, to: recipient, token: "DUP", amount: "1" } }));
  const batch = decodeFunctionData({ abi: accountAbi, data: transfer.user_operation.callData });
  assert.equal(batch.args[0][0], second);
  assert.deepEqual((await ctx.knownTokens()).filter(token => token.symbol === "DUP").map(token => token.holders), [1, 80]);
});

test("aborting explorer sampling cancels a stalled response body", async t => {
  const indexer = new IndexerClient("https://explorer.example.test/api/v2");
  const caller = new AbortController();
  const reading = Promise.withResolvers();
  let bodyCancelled = false;
  t.mock.method(globalThis, "fetch", async () => new Response(new ReadableStream({
    pull() { reading.resolve(); },
    cancel() { bodyCancelled = true; },
  }, { highWaterMark: 0 })));

  const sample = indexer.sampleAssetAddresses(10, caller.signal);
  await reading.promise;
  caller.abort();
  await assert.rejects(sample, { name: "AbortError" });
  assert.equal(bodyCancelled, true);
});

test("explorer token sampling reports a cut page or a following page as truncated", async t => {
  const page = {}, tokens = ["0x00000000000000000000000000000000000000a1", "0x00000000000000000000000000000000000000a2", "0x00000000000000000000000000000000000000a3"];
  t.mock.method(globalThis, "fetch", async () => Response.json(page));
  const indexer = new IndexerClient("https://explorer.example.test/api/v2");
  for (const [count, next, truncated] of [[2, false, false], [3, false, true], [2, true, true]]) {
    page.items = tokens.slice(0, count).map(address_hash => ({ address_hash }));
    page.next_page_params = next ? { page: 2 } : undefined;
    assert.deepEqual(await indexer.sampleAssetAddresses(2), { addresses: tokens.slice(0, 2), truncated }, `${count} tokens, next page ${next}`);
  }
});

test("temporary token metadata failures are retried without changing cached units", async t => {
  const ctx = new Ctx(MAINNET);
  let down = true, decimalsReads = 0;
  t.mock.method(ctx.indexer, "listAssets", async () => ({ items: [] }));
  t.mock.method(ctx.client, "readContract", async ({ functionName }) => {
    if (functionName === "decimals") { decimalsReads++; return 6; }
    if (down) throw new Error("Metadata temporarily unavailable");
    return functionName === "symbol" ? "USDC" : "USD Coin";
  });
  const first = await ctx.resolveToken(usdc, { loadExplorer: false });
  assert.equal(first.symbol, "?");
  assert.equal(first.name, "?");
  down = false;
  const second = await ctx.resolveToken(usdc);
  assert.equal(second.symbol, "USDC");
  assert.equal(second.name, "USD Coin");
  assert.equal(decimalsReads, 1);
});

test("resolved token units come from chain and survive explorer refreshes, including zero decimals", async t => {
  const { ctx, reads } = context();
  let now = Date.now(); t.mock.method(Date, "now", () => now);
  assert.equal((await ctx.resolveToken("USDC")).decimals, 6);
  assert.equal((await ctx.resolveToken(usdc)).decimals, 6);
  assert.equal((await ctx.resolveToken("WHOLE")).decimals, 0);
  assert.equal((await ctx.resolveToken(indivisible)).decimals, 0);
  now += 300001;
  assert.equal((await ctx.resolveToken("USDC")).decimals, 6);
  assert.equal((await ctx.resolveToken("WHOLE")).decimals, 0);
  assert.equal(reads.filter(r => r.functionName === "decimals").length, 2);
  assert.equal((await ctx.resolveToken("CENT")).decimals, 18);
});

test("explorer metadata cannot bypass failed or invalid on-chain decimal reads", async () => {
  for (const invalid of [undefined, -1, 256, 1.5]) {
    const { ctx } = context();
    ctx.client.readContract = async () => invalid;
    await assert.rejects(ctx.resolveToken("USDC"), /Invalid on-chain token decimals/);
  }
  const { ctx } = context();
  ctx.client.readContract = async () => { throw new Error("RPC unavailable"); };
  await assert.rejects(ctx.resolveToken(usdc), /RPC unavailable/);
});

test("public transfers, swaps and portfolio use authoritative units instead of explorer decimals", async t => {
  const { ctx } = context(), client = await connect(t, ctx);
  t.mock.method(globalThis, "fetch", async (url, options) => {
    assert.equal(url, MAINNET.endpoints.bundlerUrl);
    assert.equal(JSON.parse(options.body).method, "eth_estimateUserOperationGas");
    return Response.json({ result: { callGasLimit: "0x100", verificationGasLimit: "0x100", preVerificationGas: "0x100" } });
  });
  const transfer = data(await client.callTool({ name: "build_transfer", arguments: { account, to: recipient, token: "USDC", amount: "1" } }));
  const batch = decodeFunctionData({ abi: accountAbi, data: transfer.user_operation.callData });
  assert.equal(decodeFunctionData({ abi: erc20Abi, data: batch.args[2][0] }).args[1], 1000000n);
  assert.match(transfer.amount, /^1 USDC /);
  const swap = data(await client.callTool({ name: "build_swap", arguments: { account, token_in: "USDC", token_out: "CENT", amount_in: "1" } }));
  const swapBatch = decodeFunctionData({ abi: accountAbi, data: swap.user_operation.callData });
  assert.equal(decodeFunctionData({ abi: swapRouterAbi, data: swapBatch.args[2][1] }).args[0].amountIn, 1000000n);
  const portfolio = data(await client.callTool({ name: "get_portfolio", arguments: { address: account } }));
  assert.equal(portfolio.positions.find(p => p.address?.toLowerCase() === usdc.toLowerCase()).balance, "1");
  const largest = data(await client.callTool({ name: "build_transfer", arguments: { account, to: recipient, token: "WHOLE", amount: max.toString() } }));
  const largestBatch = decodeFunctionData({ abi: accountAbi, data: largest.user_operation.callData });
  assert.equal(decodeFunctionData({ abi: erc20Abi, data: largestBatch.args[2][0] }).args[1], max);
});

test("public amount inputs reject rounding, ambiguous decimals, zero and uint256 overflow before estimation", async t => {
  const { ctx } = context(), client = await connect(t, ctx);
  t.mock.method(globalThis, "fetch", async () => { assert.fail("Invalid amounts must not reach estimation"); });
  for (const amount of ["0", "-1", "01", "1e3", "", "1.0000001", formatUnits(max + 1n, 6)]) {
    for (const [name, input] of [
      ["build_transfer", { account, to: recipient, token: "USDC", amount }],
      ["build_swap", { account, token_in: "USDC", token_out: "CENT", amount_in: amount }],
      ["get_swap_quote", { token_in: "USDC", token_out: "CENT", amount_in: amount }],
    ]) {
      const response = await client.callTool({ name, arguments: input });
      assert.equal(response.isError, true, `${name}: ${amount}`);
      assert.match(response.content[0].text, /Amount/);
    }
  }
  const response = await client.callTool({ name: "build_transfer", arguments: { account, to: recipient, token: "WHOLE", amount: "0.5" } });
  assert.equal(response.isError, true); assert.match(response.content[0].text, /rounding/);
});

test("plain transactions preserve zero and exact values but reject rounding and failed simulation", async t => {
  const { ctx } = context(), client = await connect(t, ctx);
  let estimates = 0;
  ctx.client.estimateGas = async () => { estimates++; return 21000n; };
  for (const value of [undefined, "0", "0.000000000000000001", formatUnits(max, 18)]) {
    const result = data(await client.callTool({ name: "build_transaction", arguments: { from: account, to: recipient, ...(value === undefined ? {} : { value }) } }));
    assert.equal(BigInt(result.unsigned_transaction.value), value === undefined || value === "0" ? 0n : value === "0.000000000000000001" ? 1n : max);
    assert.equal(BigInt(result.unsigned_transaction.gas), 25200n);
  }
  assert.equal(estimates, 4);
  for (const value of ["", "-1", "01", "1e3", "0.0000000000000000001", formatUnits(max + 1n, 18)]) {
    assert.equal((await client.callTool({ name: "build_transaction", arguments: { from: account, to: recipient, value } })).isError, true);
  }
  assert.equal(estimates, 4);
  ctx.client.estimateGas = async () => { throw new Error("execution reverted at https://rpc.test/SECRET_CANARY"); };
  const rejected = await client.callTool({ name: "build_transaction", arguments: { from: account, to: recipient, value: "0" } });
  assert.equal(rejected.isError, true);
  assert.match(rejected.content[0].text, /execution reverted/);
  assert.doesNotMatch(rejected.content[0].text, /CANARY/);
});

const hash = byte => `0x${byte.repeat(32)}`;
const signedUserOp = {
  sender: account,
  nonce: 3n,
  callData: "0x",
  callGasLimit: 100n,
  verificationGasLimit: 100n,
  preVerificationGas: 100n,
  maxFeePerGas: 10n,
  maxPriorityFeePerGas: 1n,
  signature: "0x01",
};

const entryPoint = MAINNET.identity.entryPoint.address;

function operationLog(userOpHash, success = true, {
  sender = signedUserOp.sender, paymaster = zeroAddress, nonce = signedUserOp.nonce, actualGasCost = 123n,
} = {}) {
  return {
    address: entryPoint,
    topics: encodeEventTopics({ abi: [operationEvent], eventName: "UserOperationEvent", args: {
      userOpHash, sender, paymaster,
    } }),
    data: encodeAbiParameters([{ type: "uint256" }, { type: "bool" }, { type: "uint256" }, { type: "uint256" }],
      [nonce, success, actualGasCost, 30n]),
  };
}

function bundleReceipt(transactionHash, logs) {
  return { transactionHash, status: "success", blockHash: hash("33"), blockNumber: 8n, logs };
}

test("public broadcast reports an unexpected or malformed bundler hash even when screening is unavailable", async t => {
  const { ctx } = context();
  const client = await connect(t, ctx, new WormholeScreening({ mode: "on", warn: () => {} }));
  const expected = computeUserOpHash(signedUserOp, entryPoint, MAINNET.identity.chainId);
  const results = [hash("77"), null, `0X${expected.slice(2)}`, [expected]];
  t.mock.method(globalThis, "fetch", async (url, options) => {
    assert.equal(url, MAINNET.endpoints.bundlerUrl);
    assert.equal(JSON.parse(options.body).method, "eth_sendUserOperation");
    return Response.json({ jsonrpc: "2.0", id: 1, result: results.shift() });
  });
  const request = { name: "broadcast_user_operation", arguments: { user_operation: userOpToJson(signedUserOp), wait: false } };
  for (const result of [...results]) {
    const response = await client.callTool(request);
    assert.equal(response.isError, true, String(result));
    assert.match(response.content[0].text, /unexpected operation hash.*may still have submitted/);
    assert.ok(response.content[0].text.includes(expected));
  }
});

test("public broadcast reports uncertain submission even when screening is unavailable", async t => {
  const { ctx } = context();
  const client = await connect(t, ctx, new WormholeScreening({ mode: "on", warn: () => {} }));
  t.mock.method(globalThis, "fetch", async () => { throw new Error("Connection closed"); });
  const response = await client.callTool({ name: "broadcast_user_operation", arguments: { user_operation: userOpToJson(signedUserOp) } });
  const expected = computeUserOpHash(signedUserOp, entryPoint, MAINNET.identity.chainId);
  assert.equal(response.isError, true);
  assert.match(response.content[0].text, /may already have been submitted/);
  assert.ok(response.content[0].text.includes(expected));
});

test("public broadcast treats uncorrelated and ambiguous replies as uncertain", async t => {
  const { ctx } = context(), client = await connect(t, ctx);
  const rejection = { code: -32500, message: "AA24 signature error" };
  const expected = computeUserOpHash(signedUserOp, MAINNET.identity.entryPoint.address, MAINNET.identity.chainId);
  const ambiguousReplies = [
    new Response("proxy failed", { status: 400 }),
    Response.json({ jsonrpc: "2.0", id: 2, error: rejection }, { status: 400 }),
    Response.json({ jsonrpc: "2.0", error: rejection }, { status: 400 }),
    Response.json({ jsonrpc: "2.0", result: expected }),
    Response.json({ jsonrpc: "1.0", id: 1, error: rejection }),
    Response.json({ jsonrpc: "2.0", id: 1, error: { code: -32602, message: "already known" } }, { status: 400 }),
    Response.json({ jsonrpc: "2.0", id: 1, error: { code: -32603, message: "internal error" } }),
  ];
  const replies = [
    ...ambiguousReplies,
    Response.json({ jsonrpc: "2.0", id: 1, error: rejection }, { status: 400 }),
    Response.json({ jsonrpc: "2.0", id: 1, error: { code: -32602, message: "invalid params" } }, { status: 400 }),
    Response.json({ jsonrpc: "2.0", id: 1, error: { code: -32603, message: "internal error", data: "0x08c379a0" } }),
    Response.json({ jsonrpc: "2.0", id: 1, result: `0x${expected.slice(2).toUpperCase()}` }),
  ];
  t.mock.method(globalThis, "fetch", async () => replies.shift());
  const call = () => client.callTool({ name: "broadcast_user_operation", arguments: { user_operation: userOpToJson(signedUserOp), wait: false } });
  for (const _ of ambiguousReplies) {
    const response = await call();
    assert.equal(response.isError, true);
    assert.match(response.content[0].text, /may already have been submitted/);
    assert.ok(response.content[0].text.includes(expected));
  }
  assert.match((await call()).content[0].text, /Bundler rejected the operation.*AA24/);
  assert.match((await call()).content[0].text, /Bundler rejected the operation.*invalid params/);
  assert.match((await call()).content[0].text, /Bundler rejected the operation.*-32603/);
  assert.equal(data(await call()).user_op_hash, expected);
});

test("public confirmation times out during receipt verification", { timeout: 2_000 }, async t => {
  const ctx = new Ctx(MAINNET);
  const expected = computeUserOpHash(signedUserOp, entryPoint, MAINNET.identity.chainId);
  const transactionHash = hash("11"), blockHash = hash("22");
  t.mock.method(globalThis, "fetch", async () => Response.json({ result: { transactionHash } }));
  const pending = Promise.withResolvers();
  const started = Promise.withResolvers();
  ctx.client = {
    getTransactionReceipt: () => { started.resolve(); return pending.promise; },
    getBlockNumber: t.mock.fn(async () => 10n),
  };
  ctx.indexer.getUserOperation = t.mock.fn(async () => undefined);
  const confirmation = waitForUserOp(ctx, signedUserOp, expected, 25);
  await started.promise;
  assert.equal(await confirmation, undefined);
  pending.resolve({ transactionHash, blockHash, blockNumber: 8n, status: "success", logs: [] });
  await new Promise(resolve => setImmediate(resolve));
  assert.equal(ctx.client.getBlockNumber.mock.callCount(), 0);
  assert.equal(ctx.indexer.getUserOperation.mock.callCount(), 1);
});

test("public polling ignores a different operation and uses the verified EntryPoint outcome", async t => {
  const expected = computeUserOpHash(signedUserOp, entryPoint, MAINNET.identity.chainId);
  const bundled = hash("11"), indexed = hash("22");
  const ctx = new Ctx(MAINNET);
  let stalledBundler;
  let stall = false;
  t.mock.method(globalThis, "fetch", async (_url, options) => {
    if (stall) {
      stalledBundler = options.signal;
      return new Promise((_, reject) => options.signal.addEventListener("abort", () => reject(options.signal.reason), { once: true }));
    }
    assert.equal(JSON.parse(options.body).method, "eth_getUserOperationReceipt");
    return Response.json({ result: { success: true, receipt: { transactionHash: bundled } } });
  });
  let verifiedHint = false, indexedPolls = 0;
  ctx.indexer.getUserOperation = async () => {
    if (stall && ++indexedPolls === 1) return undefined;
    return { transactionHash: verifiedHint ? indexed : bundled, success: true };
  };
  ctx.client = {
    getBlockNumber: async () => 10n,
    getBlock: async () => ({ hash: hash("33") }),
    getTransactionReceipt: async ({ hash: transactionHash }) => bundleReceipt(transactionHash, [
      operationLog(transactionHash === indexed ? expected : hash("44"), false),
    ]),
  };
  assert.equal(await waitForUserOp(ctx, signedUserOp, expected, 40), undefined);
  verifiedHint = true;
  const receipt = await waitForUserOp(ctx, signedUserOp, expected, 500);
  assert.equal(receipt?.transactionHash, indexed);
  assert.equal(receipt.success, false);

  stall = true;
  const explorerReceipt = await waitForUserOp(ctx, signedUserOp, expected, 5_000);
  assert.equal(explorerReceipt?.transactionHash, indexed);
  assert.equal(stalledBundler.aborted, true);
  assert.equal(indexedPolls, 2);
});

test("public broadcast includes send time in the confirmation budget", { timeout: 2_000 }, async t => {
  const ctx = new Ctx(MAINNET), client = await connect(t, ctx);
  const expected = computeUserOpHash(signedUserOp, entryPoint, MAINNET.identity.chainId);
  const polling = Promise.withResolvers();
  let now = 0;
  t.mock.method(performance, "now", () => now);
  t.mock.timers.enable({ apis: ["setTimeout"] });
  t.mock.method(globalThis, "fetch", async (_url, { body, signal }) => {
    if (JSON.parse(body).method === "eth_sendUserOperation") {
      now += 30_000;
      return Response.json({ jsonrpc: "2.0", id: 1, result: expected });
    }
    return new Promise((_, reject) => signal.addEventListener("abort", () => reject(signal.reason), { once: true }));
  });
  ctx.indexer.getUserOperation = async (_hash, signal) => {
    polling.resolve(signal);
    return new Promise((_, reject) => signal.addEventListener("abort", () => reject(signal.reason), { once: true }));
  };

  const response = client.callTool({ name: "broadcast_user_operation", arguments: { user_operation: userOpToJson(signedUserOp) } });
  const signal = await polling.promise;
  t.mock.timers.tick(14_999);
  assert.equal(signal.aborted, false);
  t.mock.timers.tick(1);
  assert.equal(signal.aborted, true);
  const pending = data(await response);
  assert.match(pending.status, /submitted \(confirmation pending/);
  assert.equal(pending.user_op_hash, expected);
  assert.equal(pending.transaction_hash, undefined);
});

test("receipt verification requires one matching EntryPoint event in a canonical successful bundle", async t => {
  const transactionHash = hash("11");
  const userOpHash = computeUserOpHash(signedUserOp, entryPoint, MAINNET.identity.chainId);
  const log = operationLog(userOpHash);
  const receipt = bundleReceipt(transactionHash, [log]);
  const rpc = (reply, canonicalHash = reply.blockHash, head = 10n) => ({
    getTransactionReceipt: async () => reply,
    getBlockNumber: async () => head,
    getBlock: async () => ({ hash: canonicalHash }),
  });
  const expected = { ...signedUserOp, userOpHash };
  const verify = (other) => verifiedUserOperationReceipt([rpc(receipt), other], entryPoint, transactionHash, expected);
  const verified = await verify(rpc(receipt));
  assert.equal(verified.transactionHash, transactionHash);
  assert.equal(verified.success, true);

  for (const [name, other, error] of [
    ["different emitter", rpc({ ...receipt, logs: [{ ...log, address: recipient }] }), /Receipt event mismatch/],
    ["reverted bundle", rpc({ ...receipt, status: "reverted" }), /Receipt disagreement/],
    ["non-canonical bundle", rpc(receipt, hash("44")), /not in the canonical chain/],
    ["duplicate event", rpc({ ...receipt, logs: [log, log] }), /Receipt event mismatch/],
    ["different transaction", rpc({ ...receipt, transactionHash: hash("55") }), /Receipt disagreement/],
    ["different block hash", rpc({ ...receipt, blockHash: hash("44") }, receipt.blockHash), /Receipt disagreement/],
    ["different block number", rpc({ ...receipt, blockNumber: 7n }), /Receipt disagreement/],
    ["different sender", rpc({ ...receipt, logs: [operationLog(userOpHash, true, { sender: recipient })] }), /Receipt event mismatch/],
    ["different nonce", rpc({ ...receipt, logs: [operationLog(userOpHash, true, { nonce: signedUserOp.nonce + 1n })] }), /Receipt event mismatch/],
    ["different paymaster", rpc({ ...receipt, logs: [operationLog(userOpHash, true, { paymaster: recipient })] }), /Receipt event mismatch/],
    ["different outcome", rpc({ ...receipt, logs: [operationLog(userOpHash, false)] }), /Receipt event mismatch/],
    ["different gas cost", rpc({ ...receipt, logs: [operationLog(userOpHash, true, { actualGasCost: 124n })] }), /Receipt event mismatch/],
  ]) {
    await t.test(name, async () => { await assert.rejects(verify(other), error); });
  }
  await t.test("less than 2 blocks deep", async () => { assert.equal(await verify(rpc(receipt, undefined, 9n)), undefined); });
});

test("public broadcast confirms the explorer bundle when the bundler points to a different operation", { timeout: 2_000 }, async t => {
  const ctx = new Ctx(MAINNET), client = await connect(t, ctx);
  const expected = computeUserOpHash(signedUserOp, entryPoint, MAINNET.identity.chainId);
  const bundled = hash("11"), indexed = hash("22");
  const wrongBundleRead = Promise.withResolvers();
  t.mock.method(globalThis, "fetch", async (_url, { body }) => {
    const { method } = JSON.parse(body);
    if (method === "eth_sendUserOperation") return Response.json({ jsonrpc: "2.0", id: 1, result: expected });
    assert.equal(method, "eth_getUserOperationReceipt");
    return Response.json({ result: { receipt: { transactionHash: bundled } } });
  });
  ctx.indexer.getUserOperation = async () => {
    await wrongBundleRead.promise;
    return { transactionHash: indexed };
  };
  ctx.client = {
    getBlockNumber: async () => 10n,
    getBlock: async () => ({ hash: hash("33") }),
    getTransactionReceipt: async ({ hash: transactionHash }) => {
      if (transactionHash === bundled) wrongBundleRead.resolve();
      return bundleReceipt(transactionHash, [operationLog(transactionHash === indexed ? expected : hash("44"))]);
    },
  };

  const response = data(await client.callTool({ name: "broadcast_user_operation", arguments: { user_operation: userOpToJson(signedUserOp) } }));
  assert.equal(response.status, "confirmed");
  assert.equal(response.user_op_hash, expected);
  assert.equal(response.transaction_hash, indexed);
});
