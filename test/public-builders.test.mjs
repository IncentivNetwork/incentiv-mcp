import assert from "node:assert/strict";
import test from "node:test";
import { setTimeout as sleep } from "node:timers/promises";
import { concatHex, fromRlp, keccak256, serializeTransaction, toRlp, decodeFunctionData, encodeAbiParameters, encodeEventTopics, formatUnits, getAddress, HttpRequestError, RpcRequestError, zeroAddress } from "viem";
import { ContractFunctionRevertedError as RevertedError, InvalidInputRpcError } from "viem";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import { MAINNET } from "../src/config.ts";
import { Ctx } from "../src/context.ts";
import { ContractFunctionExecutionError, ContractFunctionRevertedError, decodeFunctionResult } from "viem";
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
    accountAssets: async () => ({ items: [{ assetId: usdc, symbol: "USDC", name: "USD Coin", price: 2 }] }),
  };
  ctx.client = {
    getBlock: async () => ({ baseFeePerGas: 1n, number: 42n, hash: "0x" + "ab".repeat(32) }),
    getCode: async () => "0x6000",
    getBalance: async () => max,
    getTransactionCount: async () => 7,
    estimateGas: async () => 21000n,
    readContract: async ({ address, functionName, args }) => {
      reads.push({ address, functionName });
      if (functionName === "decimals") return address.toLowerCase() === indivisible ? 0 : 6;
      if (functionName === "symbol") return address.toLowerCase() === indivisible ? "WHOLE" : "USDC";
      if (functionName === "balanceOf") return max;
      if (functionName === "readBalances") return args[1].map(token => token.toLowerCase() === usdc.toLowerCase() ? 1000000n : 0n);
      if (functionName === "checkApproval") return { reject: 0 };
      if (functionName === "getNonce") return 0n;
      if (functionName === "quoteExactInputSingle") return [10n ** 18n, 0n, 0, 100000n];
      assert.fail(`Unexpected contract read: ${functionName}`);
    },
  };
  ctx.deadlineClient = () => ctx.client;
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

test("get_block distinguishes complete, capped and unavailable transaction lists on the requested block", async t => {
  const { ctx } = context();
  const hash = "0x" + "ab".repeat(32);
  ctx.indexer = new IndexerClient("https://explorer.example.test");
  let next = null, count = 50;
  const paths = [];
  t.mock.method(globalThis, "fetch", async url => {
    paths.push(url.pathname);
    if (url.pathname === "/blocks/123") return Response.json({ height: 123, hash });
    if (url.search) return Response.json({ items: [{ hash }], next_page_params: null });
    return Response.json({ items: Array.from({ length: count }, () => ({ hash })), next_page_params: next });
  });
  const client = await connect(t, ctx);
  const lookup = async include_transactions => data(await client.callTool({ name: "get_block", arguments: { block: "123", include_transactions } }));
  assert.equal((await lookup(false)).transactions_available, undefined);
  assert.deepEqual(paths, ["/blocks/123"]);
  assert.equal((await lookup(true)).transactions_truncated, false);
  assert.equal(paths.at(-1), `/blocks/${hash}/transactions`);
  next = { index: 50 };
  const capped = await lookup(true);
  assert.equal(capped.transactions_available, true);
  assert.equal(capped.transactions_truncated, true);
  assert.equal(capped.transactions.length, 50);
  // A full page with a malformed cursor keeps its entries, and more may exist.
  next = undefined;
  const unchecked = await lookup(true);
  assert.equal(unchecked.transactions_available, true);
  assert.equal(unchecked.transactions_truncated, true);
  assert.equal(unchecked.transactions.length, 50);
  // A short page with a malformed cursor could pass for a complete list, so it is unavailable.
  count = 49;
  const incomplete = await lookup(true);
  assert.equal(incomplete.block.hash, hash);
  assert.equal(incomplete.transactions_available, false);
  assert.equal(incomplete.transactions_truncated, undefined);
});

test("get_block keeps a full first page as capped when the page that checks for more fails", async t => {
  const { ctx } = context();
  const hash = "0x" + "cd".repeat(32);
  ctx.indexer = new IndexerClient("https://explorer.example.test");
  let second = () => new Response("unavailable", { status: 503 });
  t.mock.method(globalThis, "fetch", async url => {
    if (url.pathname === "/blocks/7") return Response.json({ height: 7, hash });
    if (url.search) return second();
    return Response.json({ items: Array.from({ length: 50 }, () => ({ hash })), next_page_params: { index: 50 } });
  });
  const client = await connect(t, ctx);
  const lookup = async () => data(await client.callTool({ name: "get_block", arguments: { block: "7", include_transactions: true } }));
  let result = await lookup();
  assert.equal(result.transactions_available, true);
  assert.equal(result.transactions_truncated, true);
  assert.equal(result.transactions.length, 50);
  // A failure before a full page still reports the list as unavailable rather than as a short complete list.
  second = () => Response.json({ items: [{ hash }], next_page_params: [] });
  result = await lookup();
  assert.equal(result.transactions_truncated, true);
  t.mock.method(globalThis, "fetch", async url => url.pathname === "/blocks/7" ? Response.json({ height: 7, hash })
    : Response.json({ items: [{ hash }], next_page_params: { index: 1 } }, { status: url.search ? 503 : 200 }));
  result = await lookup();
  assert.equal(result.transactions_available, false);
  assert.deepEqual(result.transactions, []);
});

test("get_portfolio still reports canonical tokens, and says discovery failed, when the explorer is down", async t => {
  const { ctx } = context();
  const weth = MAINNET.manifest.canonicalTokens.WETH.address;
  const down = async () => { throw new Error("explorer unavailable"); };
  ctx.indexer.listAssets = down;
  ctx.indexer.accountAssets = down;
  const requested = [];
  const readBalances = ctx => {
    const read = ctx.client.readContract;
    ctx.client.readContract = async call => {
      if (call.functionName !== "readBalances") return read(call);
      requested.push(...call.args[1]);
      return call.args[1].map(token => token.toLowerCase() === weth.toLowerCase() ? 5n * 10n ** 18n : 0n);
    };
  };
  readBalances(ctx);
  const portfolio = data(await (await connect(t, ctx)).callTool({ name: "get_portfolio", arguments: { address: account } }));
  assert.equal(portfolio.discovery_available, false);
  assert.equal(portfolio.discovery_truncated, undefined);
  assert.match(portfolio.warning, /could not list/);
  for (const pin of Object.values(MAINNET.manifest.canonicalTokens)) assert.ok(requested.some(token => token.toLowerCase() === pin.address.toLowerCase()), pin.address);
  assert.ok(requested.includes(getAddress(MAINNET.manifest.contracts.wcent.address)));
  assert.equal(portfolio.positions.find(p => p.address?.toLowerCase() === weth.toLowerCase())?.token, "WETH");

  const { ctx: healthy } = context();
  let catalogLoads = 0;
  healthy.indexer.listAssets = async () => { catalogLoads++; return { items: [] }; };
  readBalances(healthy);
  const complete = data(await (await connect(t, healthy)).callTool({ name: "get_portfolio", arguments: { address: account } }));
  assert.equal(complete.discovery_available, true);
  assert.equal(complete.discovery_truncated, false);
  assert.equal(complete.warning, undefined);
  assert.equal(catalogLoads, 0, "complete discovery must not load the global catalog");
  assert.ok(complete.positions.some(p => p.address?.toLowerCase() === weth.toLowerCase()));
});

test("get_portfolio keeps completed pages when explorer discovery is interrupted", async t => {
  // Nothing has loaded the token catalog yet, as in a fresh server process.
  const { ctx } = context();
  const indexer = new IndexerClient("https://explorer.example.test/api/v2");
  ctx.indexer.accountAssets = indexer.accountAssets.bind(indexer);
  const holdings = Array.from({ length: 201 }, (_, i) => ({
    token: { address_hash: "0x" + (1000 + i).toString(16).padStart(40, "0") },
  }));
  let failure, observedAbort = false;
  const deadline = new AbortController(), timeout = AbortSignal.timeout;
  t.mock.method(AbortSignal, "timeout", ms => ms === 10_000 ? deadline.signal : timeout(ms));
  t.mock.method(globalThis, "fetch", async (url, { signal }) => {
    const next = new URL(url).searchParams.has("page");
    if (failure === "initial" || (failure === "malformed" && next)) return Response.json({ error: "busy" });
    if (failure === "invalid holding") return Response.json({ items: [{ token: { address_hash: "invalid" } }, ...holdings.slice(1, 200)] });
    if (failure === "timeout" && next) {
      deadline.abort(new DOMException("Discovery timed out", "TimeoutError"));
      observedAbort = signal.aborted;
      signal.throwIfAborted();
    }
    return Response.json(next
      ? { items: holdings.slice(200), next_page_params: null }
      : { items: holdings.slice(0, 200), next_page_params: { page: 2 } });
  });
  const batches = [];
  const verified = getAddress(holdings[199].token.address_hash);
  const read = ctx.client.readContract;
  ctx.client.readContract = async call => {
    const { functionName, args, blockNumber } = call;
    if (functionName !== "readBalances") return read(call);
    assert.equal(blockNumber, 42n);
    batches.push(args[1]);
    return args[1].map(token => token === verified ? 3_000_000n : 0n);
  };
  ctx.client.getBalance = async ({ blockNumber }) => {
    assert.equal(blockNumber, 42n);
    return 0n;
  };
  const client = await connect(t, ctx);
  const portfolio = async () => data(await client.callTool({ name: "get_portfolio", arguments: { address: account } }));
  const partial = await portfolio();
  assert.equal(partial.discovery_available, true);
  assert.equal(partial.discovery_truncated, true);
  assert.match(partial.warning, /reached its limit/);
  assert.ok(batches.length > 1);
  assert.ok(batches.every(batch => batch.length <= 200));
  assert.ok(batches.flat().includes(getAddress(holdings[199].token.address_hash)));
  assert.ok(batches.flat().includes(getAddress(indivisible)));

  failure = "initial";
  const unavailable = await portfolio();
  assert.equal(unavailable.discovery_available, false);
  assert.match(unavailable.warning, /could not list/);
  assert.ok(!unavailable.positions.some(position => position.address === verified));

  for (const outcome of ["malformed", "invalid holding", "timeout"]) {
    failure = outcome;
    const incomplete = await portfolio();
    assert.equal(incomplete.discovery_available, true);
    assert.equal(incomplete.discovery_truncated, true, outcome);
    assert.match(incomplete.warning, /incomplete list/);
    assert.equal(incomplete.positions.find(position => position.address === verified)?.balance, "3");
  }
  assert.equal(observedAbort, true);
});

test("get_portfolio keeps snapshot decimals separate from the latest units", async t => {
  const { ctx } = context();
  assert.equal((await ctx.resolveToken(usdc)).decimals, 6);
  const read = ctx.client.readContract;
  ctx.client.readContract = async call => {
    if (call.functionName !== "decimals") return read(call);
    if (call.blockNumber === undefined) return 6;
    assert.equal(call.blockNumber, 42n);
    return 3;
  };
  const client = await connect(t, ctx);
  const portfolio = data(await client.callTool({ name: "get_portfolio", arguments: { address: account } }));
  const position = portfolio.positions.find(p => p.address?.toLowerCase() === usdc.toLowerCase());
  assert.equal(position.balance, "1000");
  assert.equal(position.value_usd, 2000);
  assert.equal((await ctx.resolveToken(usdc)).decimals, 6);
});

test("get_portfolio refuses balances when the block hash changes at the same height", async t => {
  const { ctx } = context();
  const getBlock = ctx.client.getBlock, read = ctx.client.readContract;
  let reorganized = false;
  ctx.client.readContract = async call => {
    if (call.functionName === "decimals") reorganized = true;
    return read(call);
  };
  ctx.client.getBlock = async args => {
    const block = await getBlock();
    return reorganized && args.blockNumber === block.number ? { ...block, hash: "0x" + "cd".repeat(32) } : block;
  };
  const client = await connect(t, ctx);
  const result = await client.callTool({ name: "get_portfolio", arguments: { address: account } });
  assert.equal(result.isError, true);
  assert.match(result.content[0].text, /snapshot changed/);
});

test("get_portfolio reads snapshot decimals in parallel and never shows base units as a balance", async t => {
  const { ctx } = context();
  const weth = MAINNET.manifest.canonicalTokens.WETH.address.toLowerCase();
  const read = ctx.client.readContract;
  let inFlight = 0, peak = 0;
  ctx.client.readContract = async call => {
    if (call.functionName === "readBalances") return call.args[1].map(() => 5n);
    if (call.functionName !== "decimals") return read(call);
    inFlight++;
    peak = Math.max(peak, inFlight);
    await sleep(5);
    inFlight--;
    if (call.address.toLowerCase() === weth) throw new Error("RPC unavailable");
    return read(call);
  };
  const portfolio = data(await (await connect(t, ctx)).callTool({ name: "get_portfolio", arguments: { address: account } }));
  const pinnedCount = new Set([...Object.values(MAINNET.manifest.canonicalTokens), MAINNET.manifest.contracts.wcent].map(pin => pin.address.toLowerCase())).size;
  assert.ok(pinnedCount > 1);
  assert.ok(peak > 1 && peak <= 16, `peak ${peak}`);
  const failed = portfolio.positions.find(p => p.address?.toLowerCase() === weth);
  assert.equal(failed.token, "WETH");
  assert.equal(failed.raw, "5");
  assert.equal(failed.balance, undefined);
  assert.match(failed.note, /decimals unavailable/i);
  assert.equal(portfolio.positions.find(p => p.address?.toLowerCase() === usdc.toLowerCase()).balance, "0.000005");
});

test("get_portfolio stops waiting for a stalled token catalog", async t => {
  const { ctx } = context();
  const timeout = AbortSignal.timeout;
  t.mock.method(AbortSignal, "timeout", ms => timeout(ms === 5_000 ? 20 : ms));
  ctx.indexer.accountAssets = async () => { throw new Error("explorer unavailable"); };
  ctx.indexer.listAssets = () => new Promise(() => {});
  const client = await connect(t, ctx);
  const portfolio = data(await client.callTool({ name: "get_portfolio", arguments: { address: account } }, undefined, { timeout: 2_000 }));
  assert.equal(portfolio.discovery_available, false);
  assert.equal(portfolio.positions.find(p => p.address?.toLowerCase() === usdc.toLowerCase()).balance, "1");
});

test("get_portfolio bounds stalled reads and stops them when the caller cancels", async t => {
  const stalled = stall => {
    const { ctx } = context();
    const calls = [], started = Promise.withResolvers(), stopped = Promise.withResolvers();
    ctx.deadlineClient = signal => Object.fromEntries(Object.entries(ctx.client).map(([method, run]) => [method, async call => {
      signal.throwIfAborted();
      const name = call?.functionName ?? method;
      calls.push(name);
      if (name !== stall) return run(call);
      started.resolve();
      return new Promise((_, reject) => signal.addEventListener("abort", () => { stopped.resolve(); reject(signal.reason); }, { once: true }));
    }]));
    return { ctx, calls, started, stopped };
  };
  const timeout = AbortSignal.timeout;
  let shortened;
  t.mock.method(AbortSignal, "timeout", ms => timeout(ms === shortened ? 20 : ms));
  const call = (client, options) => client.callTool({ name: "get_portfolio", arguments: { address: account } }, undefined, { timeout: 2_000, ...options });

  // Metadata that stalls costs only the formatting, and the snapshot is still confirmed.
  shortened = 35_000;
  const metadata = stalled("decimals");
  const position = data(await call(await connect(t, metadata.ctx))).positions.find(p => p.address?.toLowerCase() === usdc.toLowerCase());
  assert.equal(position.raw, "1000000");
  assert.equal(position.balance, undefined);
  assert.equal(metadata.calls.at(-1), "getBlock");

  shortened = 45_000;
  const result = await call(await connect(t, stalled("readBalances").ctx));
  assert.equal(result.isError, true);
  assert.match(result.content[0].text, /could not be read in time/);

  shortened = undefined;
  for (const stall of ["readBalances", "decimals"]) {
    const cancelled = stalled(stall), caller = new AbortController();
    const rejected = assert.rejects(call(await connect(t, cancelled.ctx), { signal: caller.signal }));
    await cancelled.started.promise;
    caller.abort();
    await rejected;
    await cancelled.stopped.promise;
    await sleep(20);
    assert.equal(cancelled.calls.at(-1), stall, "a cancelled request must not start more reads");
  }
});

test("get_portfolio formats optional holdings while canonical decimals are stalled", async t => {
  const { ctx } = context();
  const timeout = AbortSignal.timeout;
  t.mock.method(AbortSignal, "timeout", ms => timeout(ms === 35_000 ? 20 : ms));
  const list = ctx.indexer.accountAssets;
  ctx.indexer.accountAssets = async () => ({
    items: [...(await list()).items, { assetId: indivisible, symbol: "WHOLE", name: "Indivisible", price: 2 }],
  });
  const read = ctx.client.readContract;
  ctx.deadlineClient = signal => ({ ...ctx.client, readContract: async call => {
    signal.throwIfAborted();
    if (call.functionName === "readBalances" && call.args[1].includes(indivisible)) {
      return call.args[1].map(token => token === indivisible ? 7n : 0n);
    }
    if (call.functionName === "decimals" && call.address.toLowerCase() === usdc.toLowerCase()) {
      return new Promise((_, reject) => signal.addEventListener("abort", () => reject(signal.reason), { once: true }));
    }
    return read(call);
  } });

  const client = await connect(t, ctx);
  const result = data(await client.callTool({ name: "get_portfolio", arguments: { address: account } }, undefined, { timeout: 2_000 }));
  const canonical = result.positions.find(p => p.address?.toLowerCase() === usdc.toLowerCase());
  assert.equal(canonical.raw, "1000000");
  assert.equal(canonical.balance, undefined);
  const optional = result.positions.find(p => p.address === indivisible);
  assert.equal(optional.balance, "7");
  assert.equal(optional.value_usd, 14);
});

test("get_portfolio formats completed batches and keeps metadata slots moving", async t => {
  const { ctx } = context();
  const tokens = Array.from({ length: 40 }, (_, i) => getAddress("0x" + (1000 + i).toString(16).padStart(40, "0")));
  ctx.indexer.accountAssets = async () => ({ items: tokens.map(assetId => ({ assetId, symbol: "T", name: "Token" })) });
  const timeout = AbortSignal.timeout;
  t.mock.method(AbortSignal, "timeout", ms => timeout(ms === 35_000 ? 50 : ms));
  const read = ctx.client.readContract;
  let inFlight = 0, peak = 0;
  ctx.deadlineClient = signal => ({ ...ctx.client, readContract: async call => {
    signal.throwIfAborted();
    const stall = () => new Promise((_, reject) => signal.addEventListener("abort", () => reject(signal.reason), { once: true }));
    if (call.functionName === "readBalances" && call.args[1].includes(tokens[20])) {
      if (call.args[1].includes(tokens[0])) throw new RevertedError({ abi: [], functionName: "readBalances", message: "execution reverted" });
      return stall();
    }
    if (call.functionName === "readBalances" && call.args[1].includes(tokens[0])) return call.args[1].map(() => 5n);
    if (call.functionName !== "decimals") return read(call);
    inFlight++;
    peak = Math.max(peak, inFlight);
    try {
      if (call.address === tokens[0]) return await stall();
      await sleep(2);
      return 0;
    } finally {
      inFlight--;
    }
  } });

  const client = await connect(t, ctx);
  const result = data(await client.callTool({ name: "get_portfolio", arguments: { address: account } }, undefined, { timeout: 2_000 }));
  assert.equal(result.positions.find(p => p.address === tokens[0]).balance, undefined);
  assert.equal(result.positions.find(p => p.address === tokens[19]).balance, "5");
  assert.deepEqual(result.unreadable_tokens, tokens.slice(20));
  assert.ok(peak > 1 && peak <= 16, `peak ${peak}`);
});

test("get_portfolio releases a full set of stalled metadata slots", async t => {
  const { ctx } = context();
  const tokens = Array.from({ length: 17 }, (_, i) => getAddress("0x" + (1000 + i).toString(16).padStart(40, "0")));
  const healthy = tokens.at(-1);
  ctx.indexer.accountAssets = async () => ({ items: tokens.map(assetId => ({ assetId, symbol: "T", name: "Token" })) });
  const timeout = AbortSignal.timeout;
  t.mock.method(AbortSignal, "timeout", ms => timeout(ms === 5_000 ? 20 : ms === 35_000 ? 150 : ms));
  const read = ctx.client.readContract;
  let timedOut = 0;
  ctx.deadlineClient = signal => ({ ...ctx.client, readContract: async call => {
    signal.throwIfAborted();
    if (call.functionName === "readBalances") return call.args[1].map(token => tokens.includes(token) ? 5n : 0n);
    if (call.functionName !== "decimals") return read(call);
    if (call.address === healthy) return 0;
    return new Promise((_, reject) => signal.addEventListener("abort", () => {
      timedOut++;
      reject(signal.reason);
    }, { once: true }));
  } });
  const client = await connect(t, ctx);
  const result = data(await client.callTool({ name: "get_portfolio", arguments: { address: account } }, undefined, { timeout: 2_000 }));
  assert.equal(timedOut, 16);
  assert.equal(result.positions.find(p => p.address === tokens[0]).raw, "5");
  assert.equal(result.positions.find(p => p.address === healthy).balance, "5");
});

test("get_portfolio isolates tokens whose balance cannot be read", async t => {
  const { ctx } = context();
  const addr = i => getAddress("0x" + (1000 + i).toString(16).padStart(40, "0"));
  const bad = [addr(7), addr(150)], good = addr(8);
  ctx.indexer.accountAssets = async () => ({ items: Array.from({ length: 200 }, (_, i) => ({ assetId: addr(i), symbol: "T" + i, name: "T" })) });
  const read = ctx.client.readContract;
  let reads = 0, failure = () => new RevertedError({ abi: [], functionName: "readBalances", message: "execution reverted" });
  ctx.client.readContract = async call => {
    if (call.functionName !== "readBalances") return read(call);
    reads++;
    if (call.args[1].some(token => bad.includes(token))) throw failure();
    return call.args[1].map(token => token === good || token.toLowerCase() === usdc.toLowerCase() ? 1000000n : 0n);
  };
  const client = await connect(t, ctx);
  const call = () => client.callTool({ name: "get_portfolio", arguments: { address: account } });
  // Over HTTP, viem reports a -32000 answer as invalid input, which also covers RPC failures.
  const outOfGas = () => new InvalidInputRpcError(new RpcRequestError({ body: {}, url: "https://rpc.example", error: { code: -32000, message: "out of gas" } }));
  for (const next of [failure, outOfGas]) {
    failure = next;
    reads = 0;
    const portfolio = data(await call());
    assert.deepEqual(portfolio.unreadable_tokens, bad);
    assert.match(portfolio.warning, /unknown, not zero/);
    for (const held of [usdc, good]) assert.equal(portfolio.positions.find(p => p.address?.toLowerCase() === held.toLowerCase()).balance, "1");
    assert.ok(reads < 40, `${reads} reads`);
  }

  // An RPC outage is not a bad token, so it fails the call without splitting.
  failure = () => new HttpRequestError({ url: "https://rpc.example", status: 503 });
  reads = 0;
  assert.equal((await call()).isError, true);
  assert.equal(reads, 2);

  // When time runs out, unread tokens are named and the pinned balances still return.
  const timeout = AbortSignal.timeout;
  t.mock.method(AbortSignal, "timeout", ms => timeout(ms === 15_000 ? 20 : ms));
  ctx.deadlineClient = signal => ({ ...ctx.client, readContract: async request => {
    signal.throwIfAborted();
    const stalls = request.functionName === "readBalances" && request.args[1].includes(good);
    if (!stalls) return ctx.client.readContract(request);
    return new Promise((_, reject) => signal.addEventListener("abort", () => reject(signal.reason), { once: true }));
  } });
  const partial = data(await call());
  assert.equal(partial.unreadable_tokens.length, 200);
  assert.equal(partial.positions.find(p => p.address?.toLowerCase() === usdc.toLowerCase()).balance, "1");

  // The budget also ends at the metadata deadline, so a late start still leaves time to confirm the snapshot.
  t.mock.method(AbortSignal, "timeout", ms => timeout(ms === 35_000 ? 50 : ms));
  const started = Date.now();
  const late = data(await call());
  assert.ok(Date.now() - started < 1_000, `${Date.now() - started} ms`);
  assert.equal(late.unreadable_tokens.length, 200);
  assert.equal(late.positions.find(p => p.address?.toLowerCase() === usdc.toLowerCase()).balance, "1");
});

test("portfolio prices respect current holdings and expire when the catalog is unavailable", async t => {
  const { ctx } = context(), client = await connect(t, ctx);
  let now = Date.now();
  t.mock.method(Date, "now", () => now);
  await ctx.knownTokens();
  const portfolio = async () => data(await client.callTool({ name: "get_portfolio", arguments: { address: account } }));
  ctx.indexer.accountAssets = async () => ({ items: [{ assetId: usdc, price: 0 }] });
  assert.equal((await portfolio()).total_value_usd_excl_native, 0);
  ctx.indexer.accountAssets = async () => ({ items: [{ assetId: usdc }] });
  assert.equal((await portfolio()).total_value_usd_excl_native, undefined);
  ctx.indexer.accountAssets = ctx.indexer.listAssets = async () => { throw new Error("offline"); };
  const recent = await portfolio();
  assert.equal(recent.total_value_usd_excl_native, 2);
  assert.equal(recent.positions[1].catalog_price_fetched_at_ms, now);
  now += 300_001;
  assert.equal((await portfolio()).total_value_usd_excl_native, undefined);
  ctx.indexer.listAssets = async () => ({ items: [] });
  now += 20_001;
  assert.equal((await portfolio()).total_value_usd_excl_native, undefined);
});

test("search and get_asset cannot return an expired catalog price through cached labels", async t => {
  const { ctx } = context(), client = await connect(t, ctx);
  let now = Date.now();
  t.mock.method(Date, "now", () => now);
  ctx.indexer.getAsset = async () => { throw new Error("offline"); };
  const asset = async () => data(await client.callTool({ name: "get_asset", arguments: { asset: "USDC" } }));
  const search = async () => data(await client.callTool({ name: "search", arguments: { query: usdc } })).token;
  assert.equal((await asset()).price, 2);
  assert.equal((await search()).price, 2);
  ctx.indexer.listAssets = async () => { throw new Error("offline"); };
  now += 300_000;
  assert.equal((await asset()).price, undefined);
  assert.equal((await search()).price, undefined);
  assert.equal(ctx.cachedTokens().find(token => token.address.toLowerCase() === usdc.toLowerCase()).price, undefined);
});

test("search refreshes an expired catalog price when the explorer is reachable", async t => {
  const { ctx } = context(), client = await connect(t, ctx);
  let now = Date.now(), loads = 0, price = 2;
  t.mock.method(Date, "now", () => now);
  ctx.indexer.listAssets = async () => {
    loads++;
    return { items: [{ contract: usdc, symbol: "USDC", name: "USD Coin", type: "ERC20", decimals: 18, price }] };
  };
  const search = async () => data(await client.callTool({ name: "search", arguments: { query: usdc } })).token;
  assert.equal((await search()).price, 2);
  price = 3;
  now += 300_000;
  await search();
  assert.equal((await search()).price, 3);
  assert.equal(loads, 2);
});

test("a clock that moves backwards refreshes the catalog instead of hiding prices", async t => {
  const { ctx } = context(), client = await connect(t, ctx);
  let now = Date.now(), loads = 0;
  t.mock.method(Date, "now", () => now);
  const listAssets = ctx.indexer.listAssets;
  ctx.indexer.listAssets = async (...args) => { loads++; return listAssets(...args); };
  const search = async () => data(await client.callTool({ name: "search", arguments: { query: usdc } })).token;
  assert.equal((await search()).price, 2);
  now -= 60_000;
  await search();
  assert.equal((await search()).price, 2);
  assert.equal(loads, 2);
});

test("get_portfolio preserves finite valuations when explorer prices overflow", async t => {
  const { ctx } = context();
  let usdcPrice = 2, otherBalance = 2n;
  ctx.indexer.accountAssets = async () => ({ items: [
    { assetId: usdc, price: usdcPrice },
    { assetId: indivisible, price: 1e308 },
  ] });
  const read = ctx.client.readContract;
  ctx.client.readContract = async call => call.functionName === "readBalances"
    ? call.args[1].map(address => address.toLowerCase() === usdc.toLowerCase() ? 1000000n : address === indivisible ? otherBalance : 0n)
    : read(call);
  const client = await connect(t, ctx);
  const portfolio = async () => data(await client.callTool({ name: "get_portfolio", arguments: { address: account } }));

  const partial = await portfolio();
  assert.equal(partial.total_value_usd_excl_native, 2);
  assert.equal(partial.positions.find(p => p.address === indivisible).value_usd, undefined);
  assert.match(partial.valuation_warning, /omit holdings/);

  usdcPrice = 1e308;
  otherBalance = 1n;
  const overflow = await portfolio();
  assert.equal(overflow.positions.find(p => p.address === indivisible).value_usd, 1e308);
  assert.equal(overflow.total_value_usd_excl_native, undefined);
  assert.match(overflow.valuation_warning, /subtotal exceeds/);
});

test("account discovery treats a missing or empty cursor as incomplete and keeps that page's holdings", async t => {
  const indexer = new IndexerClient("https://explorer.example.test/api/v2");
  let page;
  t.mock.method(globalThis, "fetch", async () => Response.json(page));
  for (const body of [{ items: [{ token: { address_hash: indivisible } }] }, { items: [{ token: { address_hash: indivisible } }], next_page_params: {} }]) {
    page = body;
    const holdings = await indexer.accountAssets(account);
    assert.equal(holdings.interrupted, true, JSON.stringify(body));
    assert.deepEqual(holdings.items.map(item => item.assetId), [indivisible]);
  }
  page = { items: [{ token: { address_hash: indivisible } }], next_page_params: null };
  assert.equal((await indexer.accountAssets(account)).interrupted, false);
});

test("get_portfolio reports a canonical token that cannot report its balance and keeps the others", async t => {
  const { ctx } = context();
  const weth = getAddress(MAINNET.manifest.canonicalTokens.WETH.address);
  const read = ctx.client.readContract;
  ctx.client.readContract = async call => {
    if (call.functionName !== "readBalances") return read(call);
    if (call.args[1].includes(weth)) throw new RevertedError({ abi: [], functionName: "readBalances", message: "execution reverted" });
    return call.args[1].map(token => token.toLowerCase() === usdc.toLowerCase() ? 1000000n : 0n);
  };
  const client = await connect(t, ctx);
  const portfolio = data(await client.callTool({ name: "get_portfolio", arguments: { address: account } }));
  assert.deepEqual(portfolio.unreadable_tokens, [weth]);
  assert.match(portfolio.warning, /unknown, not zero/);
  assert.equal(portfolio.positions.find(p => p.address?.toLowerCase() === usdc.toLowerCase()).balance, "1");
  const { tools } = await client.listTools();
  const description = tools.find(tool => tool.name === "get_portfolio").description;
  for (const field of ["discovery_available", "discovery_truncated", "unreadable_tokens", "valuation_warning"]) assert.match(description, new RegExp(field));
});

test("account discovery stops at a repeated cursor and keeps the received holdings", async t => {
  const indexer = new IndexerClient("https://explorer.example.test/api/v2");
  let reads = 0;
  t.mock.method(globalThis, "fetch", async () => Response.json({
    items: [{ token: { address_hash: reads++ ? recipient : indivisible } }],
    next_page_params: { page: 2 },
  }));
  const holdings = await indexer.accountAssets(account);
  assert.equal(reads, 2);
  assert.equal(holdings.interrupted, true);
  assert.deepEqual(holdings.items.map(item => item.assetId), [indivisible, recipient]);
});

test("explorer valuations accept numeric prices and reject coerced values", async t => {
  const indexer = new IndexerClient("https://explorer.example.test/api/v2");
  const rates = [true, [2], "0x10", "-5", "2.5e-1", 2];
  const tokens = rates.map(exchange_rate => ({ address_hash: indivisible, exchange_rate }));
  t.mock.method(globalThis, "fetch", async url => Response.json({
    items: new URL(url).pathname.includes("/addresses/") ? tokens.map(token => ({ token })) : tokens,
  }));
  const expected = [undefined, undefined, undefined, undefined, 0.25, 2];
  assert.deepEqual((await indexer.accountAssets(account)).items.map(item => item.price), expected);
  assert.deepEqual((await indexer.listAssets()).items.map(item => item.price), expected);
});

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
    for (const option of result.options) {
      assert.equal(option.wallet_supported, ["CENT", "USDC", "WCENT"].includes(option.token));
    }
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
  assert.deepEqual((await ctx.knownTokens()).filter(token => token.symbol === "DUP").map(token => token.holders), [1000, 10]);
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
  assert.deepEqual((await ctx.knownTokens()).filter(token => token.symbol === "DUP").map(token => token.holders), [1, 80]);
});

test("a duplicate ticker is refused with its candidates, even when one has far more holders", async t => {
  const { ctx } = context();
  const popular = "0x0000000000000000000000000000000000000011";
  const copycat = "0x0000000000000000000000000000000000000012";
  // Airdropping dust is a cheap way to make a copycat look dominant by holder count.
  ctx.indexer.listAssets = async ({ q } = {}) => ({ items: [
    { contract: popular, symbol: "DUP", name: "Original", type: "ERC20", totalHolders: 50 },
    ...(q ? [{ contract: copycat, symbol: "DUP", name: "Untrusted explorer label", type: "ERC20", totalHolders: 50_000 }] : []),
  ] });
  ctx.indexer.sampleAssetAddresses = async () => ({ addresses: [], truncated: false });
  ctx.deadlineClient = () => ({ readContract: async ({ functionName }) => functionName === "decimals" ? 18 : "DUP" });
  ctx.client = ctx.deadlineClient();
  await assert.rejects(ctx.resolveToken("DUP"), error => error.message.includes(popular) && error.message.includes(copycat) && /ambiguous/.test(error.message) && /confirm the address with the user/i.test(error.message));
  const response = await (await connect(t, ctx)).callTool({ name: "build_transfer", arguments: { account, to: recipient, token: "DUP", amount: "1" } });
  assert.equal(response.isError, true);
  const message = JSON.stringify(response.content);
  assert.match(message, /ambiguous/);
  assert.doesNotMatch(message, /Untrusted explorer label/);
  // search must not report a duplicate ticker as nonexistent.
  const found = data(await (await connect(t, ctx)).callTool({ name: "search", arguments: { query: "DUP" } }));
  assert.equal(found.kind, "ambiguous_token");
  assert.deepEqual(found.candidates, [popular, copycat]);
  assert.match(found.note, /confirm the address with the user/i);
  const searchClient = await connect(t, ctx);
  // A symbol no candidate carries is still reported as missing.
  assert.equal(data(await searchClient.callTool({ name: "search", arguments: { query: "NOPE" } })).kind, "none");
  const { tools } = await searchClient.listTools();
  assert.match(tools.find(tool => tool.name === "search").description, /ambiguous_token[\s\S]*unverified_token/);

  // A duplicate already in the cache counts even when the targeted search misses it, and candidates are sorted.
  const later = "0x0000000000000000000000000000000000000009";
  ctx.indexer.listAssets = async ({ q } = {}) => ({ items: q
    ? [{ contract: copycat, symbol: "SOLO", type: "ERC20" }]
    : [{ contract: later, symbol: "SOLO", type: "ERC20" }] });
  await ctx.knownTokens();
  assert.deepEqual(data(await searchClient.callTool({ name: "search", arguments: { query: "SOLO" } })).candidates, [later, copycat].sort());
  // A cached token the targeted search misses is not reported as nonexistent.
  ctx.indexer.listAssets = async () => ({ items: [] });
  assert.equal(data(await searchClient.callTool({ name: "search", arguments: { query: "SOLO" } })).kind, "unverified_token");
  await assert.rejects(ctx.resolveToken("SOLO"), /Could not verify a unique address/);
  // A matching row without a usable address could hide a duplicate.
  ctx.indexer.listAssets = async () => ({ items: [{ contract: popular, symbol: "DUP", type: "ERC20" }, { symbol: "DUP", type: "ERC20" }] });
  assert.equal(data(await searchClient.callTool({ name: "search", arguments: { query: "DUP" } })).kind, "unverified_token");
});

test("a cached noncanonical symbol requires a successful, untruncated targeted lookup", async t => {
  const { ctx } = context();
  const realListAssets = ctx.indexer.listAssets;
  await ctx.knownTokens();
  ctx.indexer.listAssets = async () => { throw new Error("explorer offline"); };
  await assert.rejects(ctx.resolveToken("WHOLE"), /Could not verify a unique address/);
  const found = data(await (await connect(t, ctx)).callTool({ name: "search", arguments: { query: "WHOLE" } }));
  assert.equal(found.kind, "unverified_token");
  assert.match(found.note, /Could not verify a unique address/);
  assert.equal((await ctx.resolveToken(indivisible)).address, indivisible);
  assert.equal((await ctx.resolveToken("USDC")).address, usdc);
  assert.equal((await ctx.resolveToken("WCENT")).address, getAddress(MAINNET.manifest.contracts.wcent.address));

  const { items } = await realListAssets();
  ctx.indexer.listAssets = async () => ({ items: [...items, ...items] });
  assert.equal((await ctx.resolveToken("WHOLE")).address, indivisible);
  ctx.indexer.listAssets = async () => ({ items: [
    ...items, ...Array.from({ length: 49 }, () => ({ symbol: "OTHER" })),
  ] });
  await assert.rejects(ctx.resolveToken("WHOLE"), /Could not verify a unique address/);

  // A cut-off search must not present the duplicates it happened to see as the complete candidate list.
  ctx.indexer.listAssets = async () => ({ items: [
    ...items, { contract: recipient, symbol: "WHOLE", type: "ERC20" }, ...Array.from({ length: 48 }, () => ({ symbol: "OTHER" })),
  ] });
  const cutOff = data(await (await connect(t, ctx)).callTool({ name: "search", arguments: { query: "WHOLE" } }));
  assert.equal(cutOff.kind, "unverified_token");
  assert.equal(cutOff.candidates, undefined);
});

test("search reports a failed token read instead of saying nothing matches", async t => {
  const { ctx } = context();
  const read = ctx.client.readContract;
  ctx.client.readContract = async call => {
    if (call.functionName === failing) throw new HttpRequestError({ url: "https://rpc.example", status: 503, details: "RPC unavailable" });
    return call.functionName === "symbol" ? "WHOLE" : read(call);
  };
  let failing = "decimals";
  const client = await connect(t, ctx);
  for (const [query, read] of [["USDC", "decimals"], ["WHOLE", "decimals"], ["WHOLE", "symbol"]]) {
    failing = read;
    const result = await client.callTool({ name: "search", arguments: { query } });
    assert.equal(result.isError, true, `${query} ${read}`);
    assert.match(result.content[0].text, /RPC unavailable/);
  }
  // A contract that rejects symbol() still cannot be verified.
  ctx.client.readContract = async call => {
    if (call.functionName === "symbol") throw new ContractFunctionRevertedError({ abi: [], functionName: "symbol", message: "execution reverted" });
    return read(call);
  };
  assert.equal(data(await client.callTool({ name: "search", arguments: { query: "WHOLE" } })).kind, "unverified_token");
  // A symbol() that answers bytes32 instead of a string cannot be decoded, so it cannot be verified either.
  const bytes32Symbol = `0x${Buffer.from("WHOLE").toString("hex").padEnd(64, "0")}`;
  ctx.client.readContract = async call => {
    if (call.functionName !== "symbol") return read(call);
    try {
      return decodeFunctionResult({ abi: erc20Abi, functionName: "symbol", data: bytes32Symbol });
    } catch (cause) {
      // viem's readContract wraps a decoding failure this way.
      throw new ContractFunctionExecutionError(cause, { abi: erc20Abi, functionName: "symbol", contractAddress: call.address });
    }
  };
  const undecodable = data(await client.callTool({ name: "search", arguments: { query: "WHOLE" } }));
  assert.equal(undecodable.kind, "unverified_token");
  await assert.rejects(ctx.resolveToken("WHOLE"), /Could not verify a unique address/);
  // An empty query is not a symbol, so it must not list the whole catalog as candidates.
  ctx.indexer.listAssets = async () => assert.fail("an empty query must not search");
  for (const query of ["", "  "]) assert.equal(data(await client.callTool({ name: "search", arguments: { query } })).kind, "none");
});

test("symbol lookup checks the contract and does not wait for the global explorer catalog", async () => {
  const { ctx } = context();
  const list = ctx.indexer.listAssets, searches = [];
  ctx.indexer.listAssets = (params = {}) => {
    searches.push(params);
    return list();
  };
  assert.equal((await ctx.resolveToken("WHOLE")).address, indivisible);
  // A catalog load would call listAssets without q; its failures are swallowed, so record calls instead of asserting inside.
  assert.equal(searches.length, 1);
  assert.equal(searches[0].q, "WHOLE");
  assert.equal(searches[0].type, "ERC20");
  assert.equal(searches[0].requireCompletePages, true);
  // One row past the limit is what shows a search was cut off.
  assert.equal(searches[0].max, 51);
  const read = ctx.client.readContract;
  ctx.client.readContract = args => args.functionName === "symbol" ? Promise.resolve("RENAMED") : read(args);
  await assert.rejects(ctx.resolveToken("WHOLE"), /Could not verify a unique address/);
  assert.equal((await ctx.resolveToken(indivisible, { loadExplorer: false })).address, indivisible);
});

test("targeted explorer pagination preserves the filters and caps the decoded response", async t => {
  const indexer = new IndexerClient("https://explorer.example.test/api/v2");
  let oversized = false;
  const queries = [];
  t.mock.method(globalThis, "fetch", async url => {
    const query = new URL(url).searchParams;
    queries.push(query);
    if (oversized) return Response.json({ items: [], padding: "x".repeat(1024 * 1024) });
    return Response.json(query.has("page")
      ? { items: [], next_page_params: null }
      : { items: [{ address_hash: indivisible, symbol: "WHOLE" }], next_page_params: { page: 2, q: "OTHER", type: "ERC-721" } });
  });
  const params = { q: "WHOLE", type: "ERC20", requireCompletePages: true };
  assert.equal((await indexer.listAssets(params)).items.length, 1);
  assert.equal(queries.length, 2);
  assert.equal(queries[1].get("q"), "WHOLE");
  assert.equal(queries[1].get("type"), "ERC-20");
  oversized = true;
  await assert.rejects(indexer.listAssets(params), /exceeds the byte limit/);
});

test("a symbol search refuses a page without a cursor or a repeated cursor as unverifiable", async t => {
  const foo = "0x00000000000000000000000000000000000000f1";
  let next;
  t.mock.method(globalThis, "fetch", async () => Response.json({
    items: Array.from({ length: 50 }, (_, i) => ({ address_hash: i ? `0x${(i + 1).toString(16).padStart(40, "0")}` : foo, symbol: i ? `OTHER${i}` : "FOO", type: "ERC-20" })),
    ...(next === undefined ? {} : { next_page_params: next }),
  }));
  const indexer = new IndexerClient("https://explorer.example.test/api/v2");
  // Above one page, as the 51-row symbol search is, so the cursor is followed.
  const params = { q: "FOO", type: "ERC20", max: 200, requireCompletePages: true };
  // The explorer ends a list with an explicit null; a page without the field could hide a second FOO on the next one.
  next = undefined;
  await assert.rejects(indexer.listAssets(params), /invalid list or pagination cursor/);
  assert.equal((await indexer.listAssets({ q: "FOO", type: "ERC20" })).items.length, 50, "a plain listing still reads it");
  const ctx = new Ctx(MAINNET);
  await assert.rejects(ctx.resolveToken("FOO"), /Could not verify a unique address/);
  next = { page: 2 };
  await assert.rejects(indexer.listAssets(params), /repeated a pagination cursor/);
  next = null;
  assert.equal((await indexer.listAssets(params)).items.length, 50);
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

test("temporary metadata failures are retried and token units are refreshed", async t => {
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
  assert.equal(decimalsReads, 2);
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
  assert.equal(reads.filter(r => r.functionName === "decimals").length, 6);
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

test("unsigned transfers and swaps refresh units and enforce slippage down to one base unit", async t => {
  const { ctx } = context(), client = await connect(t, ctx);
  t.mock.method(globalThis, "fetch", async () => Response.json({
    result: { callGasLimit: "0x100", verificationGasLimit: "0x100", preVerificationGas: "0x100" },
  }));
  assert.equal((await ctx.resolveToken(usdc)).decimals, 6);
  let quote = 1n;
  const read = ctx.client.readContract;
  ctx.client.readContract = async call => {
    if (call.functionName === "decimals") return 3;
    if (call.functionName === "quoteExactInputSingle") return [quote, 0n, 0, 100000n];
    return read(call);
  };
  const batch = async (name, args) => {
    const result = data(await client.callTool({ name, arguments: { account, ...args } }));
    return decodeFunctionData({ abi: accountAbi, data: result.user_operation.callData }).args[2];
  };
  const transfer = await batch("build_transfer", { to: recipient, token: "USDC", amount: "1" });
  assert.equal(decodeFunctionData({ abi: erc20Abi, data: transfer[0] }).args[1], 1000n);
  for (const [out, expected] of [[1n, 1n], [10n, 10n], [100n, 99n], [101n, 100n]]) {
    quote = out;
    const swap = await batch("build_swap", { token_in: "USDC", token_out: "CENT", amount_in: "1", slippage_bps: 100 });
    const trade = decodeFunctionData({ abi: swapRouterAbi, data: swap[1] }).args[0];
    assert.equal(trade.amountIn, 1000n);
    assert.equal(trade.amountOutMinimum, expected);
    assert.equal(decodeFunctionData({ abi: swapRouterAbi, data: swap[2] }).args[0], expected);
  }
});

test("build_transaction requires whole calldata bytes before estimating gas", async t => {
  const { ctx } = context(), client = await connect(t, ctx);
  const estimated = [];
  ctx.client.estimateGas = async ({ data }) => { estimated.push(data); return 21000n; };
  const build = data => client.callTool({ name: "build_transaction", arguments: { from: account, to: recipient, data } });
  for (const value of ["", "abcd", "0x1", "0xZZ", "0x00 "]) assert.equal((await build(value)).isError, true);
  for (const value of ["0x", "0x00aB"]) assert.equal(data(await build(value)).unsigned_transaction.data, value);
  assert.deepEqual(estimated, ["0x", "0x00aB"]);
});

test("get_smart_account distinguishes omitted and blank CREATE2 salts", async t => {
  const { ctx } = context(), client = await connect(t, ctx);
  const derive = salt => client.callTool({ name: "get_smart_account", arguments: { owner: account, salt } });
  for (const salt of ["", "  ", "-1", (max + 1n).toString()]) assert.equal((await derive(salt)).isError, true);
  assert.equal(data(await derive()).account, data(await derive("0x0")).account);
  assert.equal(data(await derive("0x10")).account, data(await derive("16")).account);
});

test("build_transaction selects the nonce after pending transactions", async t => {
  const { ctx } = context(), client = await connect(t, ctx);
  ctx.client.getTransactionCount = async ({ blockTag }) => blockTag === "pending" ? 8 : 7;
  const tx = data(await client.callTool({ name: "build_transaction", arguments: { from: account, to: recipient } }));
  assert.equal(tx.unsigned_transaction.nonce, "0x8");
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
  const routerSwap = decodeFunctionData({ abi: swapRouterAbi, data: swapBatch.args[2][1] }).args[0];
  assert.equal(routerSwap.amountIn, 1000000n);
  // The router deadline embedded in the calls is disclosed, with when it must be broadcast by.
  assert.equal(BigInt(swap.swap_deadline), routerSwap.deadline);
  assert.ok(Math.abs(swap.swap_deadline - Date.now() / 1000 - 900) < 5);
  assert.equal(swap.swap_deadline_utc, new Date(swap.swap_deadline * 1000).toISOString());
  assert.ok(swap.next_step.includes(`swap_deadline (${swap.swap_deadline_utc}`), swap.next_step);
  const portfolio = data(await client.callTool({ name: "get_portfolio", arguments: { address: account } }));
  const usdcPosition = portfolio.positions.find(p => p.address?.toLowerCase() === usdc.toLowerCase());
  assert.equal(usdcPosition.balance, "1");
  assert.equal(usdcPosition.value_usd, 2);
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

function bundleRpcResult(method, params, logs) {
  switch (method) {
    case "eth_blockNumber": return "0xa";
    case "eth_getBlockByNumber": return { hash: hash("33") };
    case "eth_getTransactionReceipt": return { ...bundleReceipt(params[0], logs(params[0])), status: "0x1", blockNumber: "0x8" };
    default: assert.fail(method);
  }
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
  for (const reason of [/AA24/, /invalid params/, /-32603/]) {
    const response = await call();
    assert.equal(response.isError, true);
    const refused = JSON.parse(response.content[0].text);
    assert.equal(refused.status, "Bundler rejected the operation");
    assert.match(refused.bundler_error, reason);
    assert.equal(refused.user_op_hash, expected);
  }
  assert.equal(data(await call()).user_op_hash, expected);
});

test("a bundler refusal of a retried operation keeps the hash and the earlier-send caveat, even when screening withholds its text", async t => {
  const { ctx } = context();
  // Screening is on but unavailable, so the bundler's own text is withheld.
  const client = await connect(t, ctx, new WormholeScreening({ mode: "on", warn: () => {} }));
  const expected = computeUserOpHash(signedUserOp, entryPoint, MAINNET.identity.chainId);
  const replies = [
    // The connection drops after the bundler may have accepted the operation.
    async () => { throw new Error("socket hang up"); },
    // The retry of the same signed bytes finds the nonce already used by the first send.
    async () => Response.json({ jsonrpc: "2.0", id: 1, error: { code: -32500, message: "AA25 invalid account nonce" } }),
  ];
  t.mock.method(globalThis, "fetch", async () => replies.shift()());
  const call = () => client.callTool({ name: "broadcast_user_operation", arguments: { user_operation: userOpToJson(signedUserOp), wait: false } });
  assert.match((await call()).content[0].text, /may already have been submitted/);
  const retry = await call();
  assert.equal(retry.isError, true);
  const refused = JSON.parse(retry.content[0].text);
  assert.equal(refused.status, "Bundler rejected the operation");
  assert.equal(refused.user_op_hash, expected);
  assert.match(refused.next_step, /earlier send may already be pending or included/);
  assert.match(refused.next_step, /get_user_operation before rebuilding/);
  assert.match(refused.bundler_error, /withheld/);
  // An unsigned operation is refused locally, without contacting the bundler or claiming a bundler refusal.
  t.mock.method(globalThis, "fetch", async () => { throw new Error("bundler contacted"); });
  const unsigned = await client.callTool({ name: "broadcast_user_operation", arguments: { user_operation: { ...userOpToJson(signedUserOp), signature: "0x" }, wait: false } });
  assert.equal(unsigned.isError, true);
  assert.match(unsigned.content[0].text, /has no signature/);
  assert.doesNotMatch(unsigned.content[0].text, /Bundler rejected/);
});

test("get_account_activity describes the sender-only operations it queries", async t => {
  const ctx = new Ctx(MAINNET);
  const paths = [];
  t.mock.method(globalThis, "fetch", async url => { paths.push(String(url)); return Response.json({ items: [], next_page_params: null }); });
  const client = await connect(t, ctx);
  const { description } = (await client.listTools()).tools.find(tool => tool.name === "get_account_activity");
  assert.doesNotMatch(description, /incoming and outgoing/);
  assert.match(description, /sent by/);
  assert.match(description, /get_transfers/);
  await client.callTool({ name: "get_account_activity", arguments: { address: account } });
  assert.equal(paths.length, 1);
  assert.match(paths[0], /operations\?sender=/);
});

test("explorer and bundler bodies are read up to a byte limit", async t => {
  const indexer = new IndexerClient("https://explorer.example.test/api/v2");
  let streamed = 0;
  const endless = (prefix, status = 200) => new Response(new ReadableStream({
    start(controller) { controller.enqueue(new TextEncoder().encode(prefix)); },
    // 16 MiB, then the stream ends, so an unbounded reader finishes (and fails the assertions) instead of hanging.
    pull(controller) { if (streamed++ < 16) controller.enqueue(new TextEncoder().encode(" ".repeat(1024 * 1024))); else controller.close(); },
  }), { status, headers: { "content-type": "application/json" } });
  let reply = () => endless('{"hash":"0x1"');
  t.mock.method(globalThis, "fetch", async () => reply());
  // A single lookup stops at its limit instead of buffering the stream until the timeout.
  await assert.rejects(indexer.getTransaction(hash("11")), /exceeds the byte limit/);
  assert.ok(streamed <= 9, String(streamed));
  // An oversized error body is dropped, keeping the status.
  streamed = 0;
  reply = () => endless("boom", 502);
  await assert.rejects(indexer.getTransaction(hash("11")), error => error.message === `Explorer API /transactions/${hash("11")} returned HTTP 502`);
  assert.ok(streamed <= 2, String(streamed));
  // A page well above the paged-list limit still fits the default.
  reply = () => Response.json({ hash: "0x2", padding: "x".repeat(3 * 1024 * 1024) });
  assert.equal((await indexer.getTransaction(hash("11"))).hash, "0x2");
  // Response.json() accepted a leading UTF-8 BOM before the bounded reader was introduced.
  reply = () => new Response('\uFEFF{"hash":"0x3"}');
  assert.equal((await indexer.getTransaction(hash("11"))).hash, "0x3");
  // An oversized bundler answer to a send says nothing about the operation, so submission stays uncertain.
  const { ctx } = context(), client = await connect(t, ctx);
  streamed = 0;
  reply = () => endless('{"jsonrpc":"2.0","id":1,"result":"');
  const response = await client.callTool({ name: "broadcast_user_operation", arguments: { user_operation: userOpToJson(signedUserOp), wait: false } });
  assert.equal(response.isError, true);
  assert.match(response.content[0].text, /may already have been submitted/);
  assert.ok(streamed <= 3, String(streamed));
});

test("public confirmation times out during receipt verification", { timeout: 2_000 }, async t => {
  const ctx = new Ctx(MAINNET);
  const expected = computeUserOpHash(signedUserOp, entryPoint, MAINNET.identity.chainId);
  const transactionHash = hash("11");
  const started = Promise.withResolvers();
  const calls = [];
  t.mock.method(globalThis, "fetch", async (_url, { body, signal }) => {
    const { method } = JSON.parse(body);
    calls.push(method);
    if (method === "eth_getUserOperationReceipt") return Response.json({ result: { transactionHash } });
    assert.equal(method, "eth_getTransactionReceipt");
    started.resolve(signal);
    await new Promise((_, reject) => signal.addEventListener("abort", () => reject(signal.reason), { once: true }));
  });
  ctx.indexer.getUserOperation = t.mock.fn(async () => undefined);
  const confirmation = waitForUserOp(ctx, signedUserOp, expected, 100);
  const signal = await started.promise;
  assert.equal(await confirmation, undefined);
  assert.equal(signal.aborted, true);
  assert.deepEqual(calls, ["eth_getUserOperationReceipt", "eth_getTransactionReceipt"]);
  assert.equal(ctx.indexer.getUserOperation.mock.callCount(), 1);
});

test("public polling ignores a different operation and uses the verified EntryPoint outcome", async t => {
  const expected = computeUserOpHash(signedUserOp, entryPoint, MAINNET.identity.chainId);
  const bundled = hash("11"), indexed = hash("22");
  const ctx = new Ctx(MAINNET);
  let stalledBundler;
  let stall = false;
  t.mock.method(globalThis, "fetch", async (_url, options) => {
    const { method, params } = JSON.parse(options.body);
    if (method !== "eth_getUserOperationReceipt") return Response.json({
      result: bundleRpcResult(method, params, transactionHash => [
        operationLog(transactionHash === indexed ? expected : hash("44"), false),
      ]),
    });
    if (stall) {
      stalledBundler = options.signal;
      return new Promise((_, reject) => options.signal.addEventListener("abort", () => reject(options.signal.reason), { once: true }));
    }
    return Response.json({ result: { success: true, receipt: { transactionHash: bundled } } });
  });
  let verifiedHint = false, indexedPolls = 0;
  ctx.indexer.getUserOperation = async () => {
    if (stall && ++indexedPolls === 1) return undefined;
    return { transactionHash: verifiedHint ? indexed : bundled, success: true };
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

test("caller cancellation aborts remote broadcast preflight and UserOperation submission", async t => {
  const client = await connect(t, new Ctx(MAINNET));
  let started, stopped;
  const methods = [];
  t.mock.method(globalThis, "fetch", async (_url, { body, signal }) => {
    methods.push(JSON.parse(body).method);
    started.resolve();
    return new Promise((_, reject) => {
      signal.addEventListener("abort", () => { stopped.resolve(true); reject(signal.reason); }, { once: true });
    });
  });

  const chain = Object.keys(MAINNET.manifest.bridge.remoteChains)[0];
  for (const [args, method] of [
    [{ name: "broadcast_transaction", arguments: { chain, signed_transaction: "0x01" } }, "eth_chainId"],
    [{ name: "broadcast_user_operation", arguments: { user_operation: userOpToJson(signedUserOp) } }, "eth_sendUserOperation"],
  ]) {
    started = Promise.withResolvers();
    stopped = Promise.withResolvers();
    methods.length = 0;
    const caller = new AbortController();
    const response = client.callTool(args, undefined, { signal: caller.signal });
    await started.promise;
    caller.abort();
    await assert.rejects(response, /abort/i);
    assert.equal(await Promise.race([stopped.promise, sleep(500, false)]), true, method);
    assert.ok(methods.length > 0);
    assert.ok(methods.every(actual => actual === method), methods.join(", "));
  }
});

test("broadcast_transaction returns the hash and aborts a stalled receipt within one budget", { timeout: 2_000 }, async t => {
  const client = await connect(t, new Ctx(MAINNET));
  const transactionHash = hash("11"), sending = Promise.withResolvers(), polling = Promise.withResolvers();
  const sendResult = Promise.withResolvers();
  t.mock.timers.enable({ apis: ["setTimeout"] });
  const setTimeout = globalThis.setTimeout;
  t.mock.method(globalThis, "setTimeout", (callback, ms, ...args) =>
    setTimeout(callback, ms === 45_000 ? 150 : ms, ...args));
  const fetch = t.mock.method(globalThis, "fetch", async (_url, { body, signal }) => {
    const { method, id } = JSON.parse(body);
    switch (method) {
      case "eth_sendRawTransaction":
        sending.resolve();
        await sendResult.promise;
        return Response.json({ jsonrpc: "2.0", id, result: transactionHash });
      case "eth_getTransactionReceipt":
        polling.resolve(signal);
        return new Promise((_, reject) => signal.addEventListener("abort", () => reject(signal.reason), { once: true }));
      default: assert.fail(body);
    }
  });
  const response = client.callTool({ name: "broadcast_transaction", arguments: { signed_transaction: "0x01" } });
  await sending.promise;
  t.mock.timers.tick(100);
  sendResult.resolve();
  const signal = await polling.promise;
  t.mock.timers.tick(49);
  assert.equal(signal.aborted, false);
  t.mock.timers.tick(1);
  const result = data(await response);
  assert.match(result.status, /submitted \(confirmation pending/);
  assert.equal(result.transaction_hash, transactionHash);
  assert.equal(signal.aborted, true);
  assert.equal(fetch.mock.callCount(), 2);
});

test("broadcast_transaction reports the local hash when the RPC cannot acknowledge the send", async t => {
  const client = await connect(t, new Ctx(MAINNET));
  const signature = { r: hash("11"), s: hash("22"), yParity: 0 };
  const raw = serializeTransaction({
    type: "eip1559", chainId: MAINNET.identity.chainId, nonce: 0, gas: 21_000n, to: recipient,
    maxFeePerGas: 10n, maxPriorityFeePerGas: 1n,
  }, signature);
  const blobTx = {
    type: "eip4844", chainId: MAINNET.identity.chainId, nonce: 0, gas: 21_000n, to: recipient, maxFeePerGas: 10n,
    maxPriorityFeePerGas: 1n, maxFeePerBlobGas: 10n, blobVersionedHashes: [`0x01${"00".repeat(31)}`],
  };
  const wrapper = serializeTransaction({
    ...blobTx, sidecars: [{ blob: "0x00", commitment: "0x00", proof: "0x00" }],
  }, signature);
  const blobEnvelope = serializeTransaction(blobTx, signature);
  const blobHash = keccak256(blobEnvelope);
  const versionedWrapper = concatHex(["0x03", toRlp([
    fromRlp(`0x${blobEnvelope.slice(4)}`), "0x01", ["0x00"], ["0x00"], ["0x00"],
  ])]);
  const replyFor = (fields, init) => id => Response.json({ jsonrpc: "2.0", id, ...fields }, init);
  let answer;
  let sends = 0;
  t.mock.method(globalThis, "fetch", async (_url, { body }) => {
    const { method, id } = JSON.parse(body);
    assert.equal(method, "eth_sendRawTransaction");
    sends++;
    return answer(id);
  });

  for (const [transaction, expected, reply, rpcError] of [
    [raw, keccak256(raw), () => new Response("Unavailable", { status: 503 })],
    [raw, keccak256(raw), replyFor({ error: { code: -32000, message: "insufficient funds" } }, { status: 503 }), "insufficient funds"],
    [raw, keccak256(raw), replyFor({ error: { code: -32000, message: "already known" } }, { status: 429 }), "already known"],
    [raw, keccak256(raw), replyFor({ error: { code: -32000, message: "nonce too high" } }, { status: 408 }), "nonce too high"],
    [raw, keccak256(raw), replyFor({ error: { code: -32602, message: "nonce too low" } }), "nonce too low"],
    [raw, keccak256(raw), replyFor({ error: { code: -32003, message: "upstream submission failed at https://rpc.example.com/private?token=secret" } }), "upstream submission failed at https://rpc.example.com"],
    [raw, keccak256(raw), replyFor({ result: hash("33") })],
    [raw, keccak256(raw), replyFor({ id: "other request", result: keccak256(raw) })],
    [raw, keccak256(raw), replyFor({ id: "other request", error: { code: -32000, message: "insufficient funds" } })],
    [raw, keccak256(raw), replyFor({ id: undefined, error: { code: -32000, message: "already known" } })],
    [raw, keccak256(raw), replyFor({ jsonrpc: "1.0", error: { code: -32000, message: "already known" } })],
    [raw, keccak256(raw), replyFor({ jsonrpc: undefined, result: keccak256(raw) })],
    [raw, keccak256(raw), replyFor({ error: { code: -32000, message: "insufficient funds" }, result: keccak256(raw) })],
    // JSON-RPC 2.0 forbids a reply with both members, even when the error is null.
    [raw, keccak256(raw), replyFor({ error: null, result: keccak256(raw) })],
    [raw, keccak256(raw), replyFor({ error: { code: "-32000", message: "insufficient funds" } })],
    [raw, keccak256(raw), replyFor({ result: keccak256(raw) }, { status: 400 })],
    [raw, keccak256(raw), replyFor({ result: keccak256(raw), extra: "a".repeat(70_000) })],
    [raw, keccak256(raw), replyFor({ error: { code: -32000, message: "tx fee (" + "x".repeat(2_000) } }), "RPC error message exceeded the diagnostic limit"],
    [blobEnvelope, blobHash, replyFor({ result: null })],
    [wrapper, blobHash, replyFor({ result: null })],
    [versionedWrapper, blobHash, () => new Response("Unavailable", { status: 503 })],
  ]) {
    answer = reply;
    sends = 0;
    const response = await client.callTool({ name: "broadcast_transaction", arguments: { signed_transaction: transaction } });
    // An unacknowledged send may have reached the node, so it is never repeated.
    assert.equal(sends, 1);
    assert.equal(response.isError, true);
    const result = JSON.parse(response.content[0].text);
    assert.match(result.status, /submission unknown/);
    assert.equal(result.transaction_hash, expected);
    assert.equal(result.rpc_error, rpcError);
    assert.equal(result.explorer, new Ctx(MAINNET).explorerTx(expected));
  }
  // The node refused these attempts with a generic -32000, which says nothing about an earlier send of the same bytes.
  for (const message of ["insufficient funds for gas * price + value", "replacement transaction underpriced", "transaction underpriced", "nonce too high",
    "max fee per gas less than block base fee", "exceeds block gas limit", "only replay-protected (EIP-155) transactions allowed over RPC",
    "transaction type not supported", "max priority fee per gas higher than max fee per gas",
    "max initcode size exceeded", "oversized data", "txpool is full", "tx fee (1.50 ether) exceeds the configured cap (1.00 ether)"]) {
    answer = replyFor({ error: { code: -32000, message } });
    const rejected = await client.callTool({ name: "broadcast_transaction", arguments: { signed_transaction: raw } });
    assert.equal(rejected.isError, true, message);
    const result = JSON.parse(rejected.content[0].text);
    assert.equal(result.status, "Broadcast rejected", message);
    assert.ok(result.rpc_error.startsWith(message), message);
    assert.equal(result.transaction_hash, keccak256(raw), message);
    assert.equal(result.explorer, new Ctx(MAINNET).explorerTx(keccak256(raw)), message);
    assert.doesNotMatch(result.next_step, /will not be mined|Change the nonce/, message);
    // A nonce refusal fills the lower nonces and resends the same bytes, never re-signs at another nonce.
    assert.match(result.next_step, /Never sign a replacement with a different nonce.*missing lower nonces, then send these same bytes again/, message);
    assert.match(result.next_step, /check the transaction hash first.*keep the same nonce/, message);
  }
  // Bytes that cannot be parsed have no hash to report.
  answer = replyFor({ error: { code: -32000, message: "transaction type not supported" } });
  const unparsed = await client.callTool({ name: "broadcast_transaction", arguments: { signed_transaction: "0x01" } });
  assert.equal(unparsed.isError, true);
  const unparsedResult = JSON.parse(unparsed.content[0].text);
  assert.equal(unparsedResult.status, "Broadcast rejected");
  assert.ok(!("transaction_hash" in unparsedResult) && !("explorer" in unparsedResult));
  // With no hash to check, the caller confirms the bytes with the signer instead.
  assert.doesNotMatch(unparsedResult.next_step, /check the transaction hash|keep the same nonce/);
  assert.match(unparsedResult.next_step, /no transaction hash to check.*confirm the signed transaction with whoever signed it/);
  // A node that already holds this exact transaction leaves its local hash to follow.
  answer = replyFor({ error: { code: -32602, message: "already known" } });
  const known = data(await client.callTool({ name: "broadcast_transaction", arguments: { signed_transaction: raw, wait: false } }));
  assert.match(known.status, /submitted/);
  assert.equal(known.transaction_hash, keccak256(raw));
});

test("broadcast_transaction keeps the hash when the bytes of an unacknowledged send are refused", async t => {
  const client = await connect(t, new Ctx(MAINNET));
  const raw = serializeTransaction({
    type: "eip1559", chainId: MAINNET.identity.chainId, nonce: 0, gas: 21_000n, to: recipient,
    maxFeePerGas: 10n, maxPriorityFeePerGas: 1n,
  }, { r: hash("11"), s: hash("22"), yParity: 0 });
  const sent = [];
  t.mock.method(globalThis, "fetch", async (_url, { body }) => {
    const { method, params, id } = JSON.parse(body);
    assert.equal(method, "eth_sendRawTransaction");
    sent.push(params[0]);
    // One node takes the bytes but its reply is lost. Another node behind the same URL then refuses them.
    return sent.length === 1 ? new Response("Unavailable", { status: 503 })
      : Response.json({ jsonrpc: "2.0", id, error: { code: -32000, message: "txpool is full" } });
  });
  const send = async () => {
    const response = await client.callTool({ name: "broadcast_transaction", arguments: { signed_transaction: raw } });
    assert.equal(response.isError, true);
    const result = JSON.parse(response.content[0].text);
    assert.equal(result.transaction_hash, keccak256(raw));
    assert.equal(result.explorer, new Ctx(MAINNET).explorerTx(keccak256(raw)));
    return result;
  };

  assert.match((await send()).status, /submission unknown/);
  const refused = await send();
  assert.equal(refused.status, "Broadcast rejected");
  assert.equal(refused.rpc_error, "txpool is full");
  assert.doesNotMatch(refused.next_step, /will not be mined/);
  assert.match(refused.next_step, /check the transaction hash first.*keep the same nonce/);
  assert.deepEqual(sent, [raw, raw]);
});

test("broadcast_transaction never sends bytes signed for another chain, and names where to check them", async t => {
  // A node of the selected chain may still answer with the expected hash, so nothing is sent at all.
  t.mock.method(globalThis, "fetch", async () => assert.fail("nothing may be sent"));
  const base = MAINNET.manifest.bridge.remoteChains.base;
  const baseExplorer = h => `${MAINNET.endpoints.remoteChains.base.explorerUrl.replace(/\/$/, "")}/tx/${h}`;
  const sign = chainId => serializeTransaction({
    type: "eip1559", chainId, nonce: 0, gas: 21_000n, to: recipient, maxFeePerGas: 10n, maxPriorityFeePerGas: 1n,
  }, { r: hash("11"), s: hash("22"), yParity: 0 });
  const call = async (client, signed, chain) => {
    const response = await client.callTool({ name: "broadcast_transaction", arguments: { signed_transaction: signed, ...(chain ? { chain } : {}) } });
    assert.equal(response.isError, true);
    const result = JSON.parse(response.content[0].text);
    assert.equal(result.status, "Wrong chain: nothing was sent");
    assert.equal(result.transaction_hash, keccak256(signed));
    assert.match(result.next_step, /check the transaction hash on chain \d+ first/);
    return result;
  };
  const client = await connect(t, new Ctx(MAINNET));
  const forBase = await call(client, sign(base.chainId));
  assert.equal(forBase.signed_chain_id, base.chainId);
  assert.equal(forBase.explorer, baseExplorer(keccak256(sign(base.chainId))));
  assert.match(forBase.next_step, /chain "base"/);
  const forIncentiv = await call(client, sign(MAINNET.identity.chainId), "base");
  assert.equal(forIncentiv.explorer, new Ctx(MAINNET).explorerTx(keccak256(sign(MAINNET.identity.chainId))));
  assert.match(forIncentiv.next_step, /chain "incentiv"/);
  // No configured network has the chain, so there is no link and no chain to name.
  const unknown = await call(client, sign(999_999));
  assert.ok(!("explorer" in unknown));
  assert.match(unknown.next_step, /No configured network has chain 999999/);

  // Two networks share the chain ID, so neither the link nor the chain to use follows the manifest's order.
  const shared = structuredClone(MAINNET);
  shared.manifest.bridge.remoteChains = { mirror: { ...base, name: "Mirror" }, ...shared.manifest.bridge.remoteChains };
  shared.endpoints.remoteChains = { mirror: { ...shared.endpoints.remoteChains.base, explorerUrl: "https://mirror.example" }, ...shared.endpoints.remoteChains };
  const ambiguous = await call(await connect(t, new Ctx(shared)), sign(base.chainId));
  assert.ok(!("explorer" in ambiguous));
  assert.match(ambiguous.next_step, /More than one configured network has chain \d+/);
});

test("broadcast_transaction refuses malformed signed bytes without sending them", async t => {
  t.mock.method(globalThis, "fetch", async () => assert.fail("nothing may be sent"));
  // The fixed refusal stays visible when Wormhole screening is on but unavailable.
  for (const screening of [undefined, new WormholeScreening({ mode: "on", warn: () => {} })]) {
    const client = await connect(t, new Ctx(MAINNET), screening);
    for (const signed of ["", "0x", "not hex", "0xzz", "0x123", "1234", " 0x1234"]) {
      const response = await client.callTool({ name: "broadcast_transaction", arguments: { signed_transaction: signed, chain: "base" } });
      assert.equal(response.isError, true, signed);
      assert.match(response.content[0].text, /^Broadcast rejected: signed_transaction must be 0x-prefixed hex/, signed);
    }
  }
});

test("broadcast_transaction screens an ambiguous RPC error while preserving the local hash", async t => {
  const screening = new WormholeScreening({ mode: "on", warn: () => {} });
  const client = await connect(t, new Ctx(MAINNET), screening);
  const raw = serializeTransaction({
    type: "eip1559", chainId: MAINNET.identity.chainId, nonce: 0, gas: 21_000n, to: recipient,
    maxFeePerGas: 10n, maxPriorityFeePerGas: 1n,
  }, { r: hash("11"), s: hash("22"), yParity: 0 });
  t.mock.method(globalThis, "fetch", async (_url, { body }) => Response.json({
    jsonrpc: "2.0", id: JSON.parse(body).id, error: { code: -32000, message: "nonce too low" },
  }));

  const response = await client.callTool({ name: "broadcast_transaction", arguments: { signed_transaction: raw } });
  assert.equal(response.isError, true);
  const result = JSON.parse(response.content[0].text);
  assert.equal(result.rpc_error, "[withheld: Wormhole unchecked]");
  assert.deepEqual(result.wormhole.withheld, ["rpc_error"]);
  assert.equal(result.transaction_hash, keccak256(raw));
});

test("broadcast_transaction keeps a node refusal visible when screening withholds its text", async t => {
  const screening = new WormholeScreening({ mode: "on", warn: () => {} });
  const client = await connect(t, new Ctx(MAINNET), screening);
  const raw = serializeTransaction({
    type: "eip1559", chainId: MAINNET.identity.chainId, nonce: 0, gas: 21_000n, to: recipient,
    maxFeePerGas: 10n, maxPriorityFeePerGas: 1n,
  }, { r: hash("11"), s: hash("22"), yParity: 0 });
  t.mock.method(globalThis, "fetch", async (_url, { body }) => Response.json({
    jsonrpc: "2.0", id: JSON.parse(body).id, error: { code: -32000, message: "insufficient funds for gas * price + value: balance 0" },
  }));

  const response = await client.callTool({ name: "broadcast_transaction", arguments: { signed_transaction: raw } });
  assert.equal(response.isError, true);
  const result = JSON.parse(response.content[0].text);
  assert.equal(result.status, "Broadcast rejected");
  assert.match(result.next_step, /check the transaction hash first.*keep the same nonce/);
  assert.equal(result.rpc_error, "[withheld: Wormhole unchecked]");
  assert.deepEqual(result.wormhole.withheld, ["rpc_error"]);
  assert.equal(result.transaction_hash, keccak256(raw));
  assert.equal(result.explorer, new Ctx(MAINNET).explorerTx(keccak256(raw)));
});

test("broadcast_transaction keeps waiting for the receipt after a failed read", { timeout: 10_000 }, async t => {
  const client = await connect(t, new Ctx(MAINNET));
  const transactionHash = hash("11");
  let receipts = 0;
  t.mock.method(globalThis, "fetch", async (_url, { body }) => {
    const { method, id } = JSON.parse(body);
    switch (method) {
      case "eth_sendRawTransaction": return Response.json({ jsonrpc: "2.0", id, result: transactionHash });
      case "eth_blockNumber": return Response.json({ jsonrpc: "2.0", id, result: "0xa" });
      // Not mined yet, then a provider failure, then the receipt.
      case "eth_getTransactionReceipt":
        if (++receipts === 1) return Response.json({ jsonrpc: "2.0", id, result: null });
        if (receipts === 2) return new Response("Unavailable", { status: 503 });
        return Response.json({ jsonrpc: "2.0", id, result: { transactionHash, blockNumber: "0xa", blockHash: hash("33"), status: "0x1", logs: [] } });
      case "eth_getTransactionByHash": return Response.json({ jsonrpc: "2.0", id, result: {
        hash: transactionHash, from: recipient, to: recipient, nonce: "0x0", value: "0x0", gas: "0x5208", input: "0x", type: "0x2",
        maxFeePerGas: "0x1", maxPriorityFeePerGas: "0x1", chainId: "0x1", blockHash: null, blockNumber: null, transactionIndex: null,
        v: "0x0", r: hash("44"), s: hash("55"),
      } });
      default: assert.fail(method);
    }
  });
  const result = data(await client.callTool({ name: "broadcast_transaction", arguments: { signed_transaction: "0x01" } }));
  assert.equal(result.status, "confirmed");
  assert.equal(result.transaction_hash, transactionHash);
  assert.equal(receipts, 3);
});

test("broadcast_transaction retries receipts when block height is unavailable or unchanged", async t => {
  const { privateKeyToAccount } = await import("viem/accounts");
  const sender = privateKeyToAccount(hash("41"));
  const raw = await sender.signTransaction({
    type: "eip1559", chainId: MAINNET.identity.chainId, nonce: 7, gas: 21_000n,
    maxFeePerGas: 10n, maxPriorityFeePerGas: 1n, to: recipient,
  });
  const transactionHash = keccak256(raw);
  const receipt = { transactionHash, blockNumber: "0xa", blockHash: hash("33"), status: "0x1", logs: [] };
  for (const blockHeight of ["unavailable", "unchanged"]) {
    await t.test(blockHeight, { timeout: 5_000 }, async t => {
      const client = await connect(t, new Ctx(MAINNET));
      const setTimeout = globalThis.setTimeout;
      t.mock.method(globalThis, "setTimeout", (callback, ms, ...args) =>
        setTimeout(callback, ms === 45_000 ? 3_000 : ms, ...args));
      let receiptReads = 0;
      let blockReads = 0;
      t.mock.method(globalThis, "fetch", async (_url, { body }) => {
        const { method, params, id } = JSON.parse(body);
        const reply = result => Response.json({ jsonrpc: "2.0", id, result });
        switch (method) {
          case "eth_sendRawTransaction": return reply(transactionHash);
          case "eth_blockNumber":
            blockReads++;
            return blockHeight === "unavailable" ? new Response("Unavailable", { status: 503 }) : reply("0xa");
          case "eth_getTransactionByHash":
            return reply({ hash: transactionHash, from: sender.address, nonce: "0x7", blockNumber: "0xa" });
          case "eth_getTransactionReceipt":
            assert.deepEqual(params, [transactionHash]);
            if (++receiptReads === 1) return new Response("Unavailable", { status: 503 });
            // The first height notification can prompt one additional read before polling stalls.
            if (blockHeight === "unchanged" && receiptReads === 2) return reply(null);
            return reply(receipt);
          default: assert.fail(method);
        }
      });
      const result = data(await client.callTool({ name: "broadcast_transaction", arguments: { signed_transaction: raw } }));
      assert.ok(blockReads > 0);
      assert.equal(result.status, "confirmed");
      assert.equal(result.transaction_hash, transactionHash);
    });
  }
});

test("broadcast_transaction distinguishes a mined replacement from an unrelated or incomplete receipt", { timeout: 5_000 }, async t => {
  const ctx = new Ctx(MAINNET), client = await connect(t, ctx);
  const original = hash("11"), replacement = hash("22");
  const receipt = { transactionHash: replacement, blockNumber: "0xa", blockHash: hash("33"), status: "0x1", logs: [] };
  const transaction = { hash: original, nonce: "0x0", from: account, to: recipient, value: "0x1", input: "0x", blockNumber: null };
  let replacementReceipt = receipt;
  let immediateReceipt, receiptReads = 0, deadlineMs = 100;
  // An incomplete or unrelated receipt is waited past until the deadline, so keep the deadline short.
  const setTimeout = globalThis.setTimeout;
  t.mock.method(globalThis, "setTimeout", (callback, ms, ...args) => setTimeout(callback, ms === 45_000 ? deadlineMs : ms, ...args));
  t.mock.method(globalThis, "fetch", async (_url, { body }) => {
    const { method, params, id } = JSON.parse(body);
    if (method === "eth_getTransactionReceipt") receiptReads++;
    switch (method) {
      case "eth_sendRawTransaction": return Response.json({ jsonrpc: "2.0", id, result: original });
      case "eth_getTransactionReceipt": return Response.json({ result: immediateReceipt ?? (params[0] === replacement ? replacementReceipt : null) });
      case "eth_blockNumber": return Response.json({ result: "0xa" });
      case "eth_getTransactionByHash": return Response.json({ result: transaction });
      case "eth_getBlockByNumber": return Response.json({
        result: { number: "0xa", transactions: [{ ...transaction, hash: replacement, value: "0x0", to: account, blockNumber: "0xa" }] },
      });
      default: assert.fail(method);
    }
  });
  const call = async () => data(await client.callTool({ name: "broadcast_transaction", arguments: { signed_transaction: "0x01" } }));
  const replaced = await call();
  assert.equal(replaced.transaction_hash, original);
  assert.equal(replaced.status, "replaced");
  assert.equal(replaced.replacement_transaction_hash, replacement);
  assert.equal(replaced.replacement_status, "confirmed");
  assert.equal(replaced.block_number, undefined);

  for (const invalid of [
    receipt,
    { ...receipt, transactionHash: original, status: undefined },
    { ...receipt, transactionHash: original, status: "0x2" },
    { ...receipt, transactionHash: original, status: ["0x1"] },
    { ...receipt, transactionHash: original, status: ["0x0"] },
    { ...receipt, transactionHash: original, blockNumber: null },
    { ...receipt, transactionHash: original, blockNumber: true },
    { ...receipt, transactionHash: original, blockNumber: "0x0a" },
    { ...receipt, transactionHash: original, blockHash: null },
    { ...receipt, transactionHash: original, blockHash: [receipt.blockHash] },
  ]) {
    immediateReceipt = invalid;
    receiptReads = 0;
    // One case outlasts the one-second pause, to show the wait goes on past an unsettled receipt.
    deadlineMs = invalid === receipt ? 1_500 : 100;
    const pending = await call();
    if (invalid === receipt) assert.ok(receiptReads > 1);
    assert.match(pending.status, /confirmation pending/);
    assert.equal(pending.transaction_hash, original);
    assert.equal(pending.block_number, undefined);
    assert.equal(pending.replacement_transaction_hash, undefined);
  }
  immediateReceipt = undefined;
  for (const fields of [{ status: ["0x1"] }, { blockNumber: true }]) {
    replacementReceipt = { ...receipt, ...fields };
    const pending = await call();
    assert.match(pending.status, /confirmation pending/);
    assert.equal(pending.transaction_hash, original);
    assert.equal(pending.replacement_transaction_hash, undefined);
  }
  immediateReceipt = { ...receipt, transactionHash: original, status: "0x0" };
  assert.equal((await call()).status, "reverted");
});

test("broadcast_transaction finds a replacement after the node dropped the original", async t => {
  const { privateKeyToAccount } = await import("viem/accounts");
  const sender = privateKeyToAccount(hash("41"));
  const raw = await sender.signTransaction({
    type: "eip1559", chainId: MAINNET.identity.chainId, nonce: 7, gas: 21_000n,
    maxFeePerGas: 10n, maxPriorityFeePerGas: 1n, to: recipient,
  });
  const original = keccak256(raw), replacement = hash("22");
  const client = await connect(t, new Ctx(MAINNET));
  const queries = [];
  let replacementNonce = "0x7";
  let checks = 0;
  const slotTransaction = () => ({
    hash: replacement, nonce: replacementNonce, from: sender.address.toLowerCase(),
    to: recipient, value: "0x0", input: "0x", blockNumber: "0xa", blockHash: hash("33"),
  });
  t.mock.method(globalThis, "fetch", async (_url, { body }) => {
    const { method, params, id } = JSON.parse(body);
    queries.push({ method, params });
    const reply = result => Response.json({ jsonrpc: "2.0", id, result });
    switch (method) {
      case "eth_sendRawTransaction": return reply(original);
      case "eth_blockNumber": return reply("0xa");
      case "eth_getTransactionByHash":
        if (params[0] !== replacement) return reply(null);
        checks++;
        return reply(slotTransaction());
      case "eth_getTransactionBySenderAndNonce": return reply(slotTransaction());
      case "eth_getTransactionReceipt":
        if (params[0] !== replacement) return reply(null);
        // A slow answer reaches viem's wait and the receipt poll together.
        await new Promise(resolve => globalThis.setTimeout(resolve, 1_500));
        return reply({ transactionHash: replacement, blockNumber: "0xa", blockHash: hash("33"), status: "0x1", logs: [] });
      default: assert.fail(method);
    }
  });

  const call = async () => data(await client.callTool({ name: "broadcast_transaction", arguments: { signed_transaction: raw } }, undefined, { timeout: 5_000 }));
  const result = await call();
  const slot = queries.find(query => query.method === "eth_getTransactionBySenderAndNonce");
  assert.deepEqual(slot?.params, [sender.address, "0x7"]);
  assert.equal(result.transaction_hash, original);
  assert.equal(result.status, "replaced");
  assert.equal(result.replacement_transaction_hash, replacement);
  // Both waiters share one check of the raw transaction.
  assert.equal(checks, 1);

  replacementNonce = "0x8";
  const setTimeout = globalThis.setTimeout;
  t.mock.method(globalThis, "setTimeout", (callback, ms, ...args) => setTimeout(callback, ms === 45_000 ? 100 : ms, ...args));
  const pending = await call();
  assert.match(pending.status, /confirmation pending/);
  assert.equal(pending.replacement_transaction_hash, undefined);
});

test("broadcast_transaction retries the receipt of a nonce-slot replacement while block height is unchanged", async t => {
  const { privateKeyToAccount } = await import("viem/accounts");
  const sender = privateKeyToAccount(hash("41"));
  const raw = await sender.signTransaction({
    type: "eip1559", chainId: MAINNET.identity.chainId, nonce: 7, gas: 21_000n,
    maxFeePerGas: 10n, maxPriorityFeePerGas: 1n, to: recipient,
  });
  const original = keccak256(raw), replacement = hash("22");
  // viem coerces a malformed nonce such as ["0x7"] or "0x07" to 7, so only a canonical raw nonce holds the slot.
  // A receipt from a block that a reorganization removed no longer matches the transaction's current block.
  const cases = [
    { slotNonce: "0x7" }, { slotNonce: "0x7", stalled: true }, { slotNonce: "0x8" }, { slotNonce: ["0x7"] }, { slotNonce: "0x07" },
    { slotNonce: "0x7", slotBlock: null }, { slotNonce: "0x7", slotBlock: hash("34") },
  ];
  for (const { slotNonce, stalled, slotBlock = hash("33") } of cases) {
    const title = `slot nonce ${JSON.stringify(slotNonce)}${stalled ? " while the original read stalls" : ""}${slotBlock === hash("33") ? "" : ` in block ${slotBlock}`}`;
    await t.test(title, { timeout: 5_000 }, async t => {
      const client = await connect(t, new Ctx(MAINNET));
      const setTimeout = globalThis.setTimeout;
      t.mock.method(globalThis, "setTimeout", (callback, ms, ...args) =>
        setTimeout(callback, ms === 45_000 ? 2_000 : ms, ...args));
      let indexedAt;
      let replacementReads = 0;
      let originalReads = 0;
      const slotTransaction = {
        hash: replacement, nonce: slotNonce, from: sender.address.toLowerCase(),
        to: recipient, value: "0x0", input: "0x", blockNumber: slotBlock ? "0xa" : null, blockHash: slotBlock,
      };
      t.mock.method(globalThis, "fetch", async (_url, { body, signal }) => {
        const { method, params, id } = JSON.parse(body);
        const reply = result => Response.json({ jsonrpc: "2.0", id, result });
        switch (method) {
          case "eth_sendRawTransaction": return reply(original);
          case "eth_blockNumber": return reply("0xa");
          case "eth_getTransactionByHash": return reply(params[0] === replacement ? slotTransaction : null);
          case "eth_getTransactionBySenderAndNonce": return reply(slotTransaction);
          case "eth_getTransactionReceipt":
            if (params[0] !== replacement) {
              // A stalled read of the original must not hold back the replacement.
              if (stalled && originalReads++ > 0) return new Promise((_, reject) => signal.addEventListener("abort", () => reject(signal.reason), { once: true }));
              return reply(null);
            }
            replacementReads++;
            // viem finds the replacement before its receipt is indexed and the height never changes again.
            indexedAt ??= Date.now() + 300;
            return reply(Date.now() < indexedAt
              ? null
              : { transactionHash: replacement, blockNumber: "0xa", blockHash: hash("33"), status: "0x1", logs: [] });
          default: assert.fail(method);
        }
      });
      const result = data(await client.callTool({ name: "broadcast_transaction", arguments: { signed_transaction: raw } }));
      assert.equal(result.transaction_hash, original);
      // A malformed nonce passes viem, so its available receipt is read before the raw check refuses it.
      if (slotNonce !== "0x8") assert.ok(replacementReads > 1);
      if (slotNonce === "0x7" && slotBlock === hash("33")) {
        assert.equal(result.status, "replaced");
        assert.equal(result.replacement_transaction_hash, replacement);
        assert.equal(result.replacement_status, "confirmed");
      } else {
        assert.match(result.status, /confirmation pending/);
        assert.equal(result.replacement_transaction_hash, undefined);
      }
    });
  }
});

test("broadcast_transaction polls a newer replacement while a read of an older one stalls", { timeout: 10_000 }, async t => {
  const { privateKeyToAccount } = await import("viem/accounts");
  const sender = privateKeyToAccount(hash("41"));
  const raw = await sender.signTransaction({
    type: "eip1559", chainId: MAINNET.identity.chainId, nonce: 7, gas: 21_000n,
    maxFeePerGas: 10n, maxPriorityFeePerGas: 1n, to: recipient,
  });
  const original = keccak256(raw), first = hash("22"), second = hash("23");
  const client = await connect(t, new Ctx(MAINNET));
  const setTimeout = globalThis.setTimeout;
  t.mock.method(globalThis, "setTimeout", (callback, ms, ...args) =>
    setTimeout(callback, ms === 45_000 ? 6_000 : ms, ...args));
  const reads = { [first]: 0, [second]: 0 };
  const checks = { [first]: 0, [second]: 0 };
  const slotTransaction = holder => ({
    hash: holder, nonce: "0x7", from: sender.address.toLowerCase(),
    to: recipient, value: "0x0", input: "0x", blockNumber: "0xa", blockHash: hash("33"),
  });
  t.mock.method(globalThis, "fetch", async (_url, { body, signal }) => {
    const { method, params, id } = JSON.parse(body);
    const reply = result => Response.json({ jsonrpc: "2.0", id, result });
    switch (method) {
      case "eth_sendRawTransaction": return reply(original);
      case "eth_blockNumber": return reply("0xa");
      // The slot moves to a second replacement once the first one has been read.
      case "eth_getTransactionBySenderAndNonce": return reply(slotTransaction(reads[first] ? second : first));
      case "eth_getTransactionByHash":
        if (!(params[0] in checks)) return reply(null);
        checks[params[0]]++;
        return reply(slotTransaction(params[0]));
      case "eth_getTransactionReceipt": {
        const [target] = params;
        if (!(target in reads)) return reply(null);
        const count = ++reads[target];
        // The first replacement fails once and then never answers. The second is indexed after its first read and answers slowly.
        if (target === first) {
          return count === 1
            ? new Response("Unavailable", { status: 503 })
            : new Promise((_, reject) => signal.addEventListener("abort", () => reject(signal.reason), { once: true }));
        }
        if (count === 1) return reply(null);
        await new Promise(resolve => setTimeout(resolve, 2_500));
        return reply({ transactionHash: second, blockNumber: "0xa", blockHash: hash("33"), status: "0x1", logs: [] });
      }
      default: assert.fail(method);
    }
  });
  const result = data(await client.callTool({ name: "broadcast_transaction", arguments: { signed_transaction: raw } }));
  assert.ok(reads[first] > 1);
  assert.ok(reads[second] > 1);
  // Later ticks skip a hash whose read is still in flight, so the slow answer is checked once.
  assert.equal(checks[second], 1);
  assert.equal(result.transaction_hash, original);
  assert.equal(result.status, "replaced");
  assert.equal(result.replacement_transaction_hash, second);
});

test("broadcast_transaction keeps a block-scan replacement after a failed read once the height moves on", async t => {
  const { privateKeyToAccount } = await import("viem/accounts");
  const sender = privateKeyToAccount(hash("41"));
  const raw = await sender.signTransaction({
    type: "eip1559", chainId: MAINNET.identity.chainId, nonce: 7, gas: 21_000n,
    maxFeePerGas: 10n, maxPriorityFeePerGas: 1n, to: recipient,
  });
  const original = keccak256(raw), replacement = hash("22");
  const cases = [
    { fails: "eth_getTransactionReceipt", nonce: "0x7" },
    { fails: "eth_getTransactionByHash", nonce: "0x7" },
    { fails: "eth_getTransactionByHash", nonce: "0x07" },
  ];
  for (const { fails, nonce } of cases) {
    await t.test(`${fails} fails once, replacement nonce ${nonce}`, { timeout: 5_000 }, async t => {
      const client = await connect(t, new Ctx(MAINNET));
      const setTimeout = globalThis.setTimeout;
      t.mock.method(globalThis, "setTimeout", (callback, ms, ...args) =>
        setTimeout(callback, ms === 45_000 ? 2_500 : ms, ...args));
      let height = "0xa";
      let failed = false;
      const scans = [];
      const slotTransaction = {
        hash: replacement, nonce, from: sender.address.toLowerCase(),
        to: recipient, value: "0x0", input: "0x", blockNumber: "0xa", blockHash: hash("33"),
      };
      t.mock.method(globalThis, "fetch", async (_url, { body }) => {
        const { method, params, id } = JSON.parse(body);
        const reply = result => Response.json({ jsonrpc: "2.0", id, result });
        // The replacement is found once. Its next read fails, and a new block arrives before the wait restarts.
        if (method === fails && params[0] === replacement && !failed) {
          failed = true;
          height = "0xb";
          return new Response("Unavailable", { status: 503 });
        }
        switch (method) {
          case "eth_sendRawTransaction": return reply(original);
          case "eth_blockNumber": return reply(height);
          // The node dropped the original and, like Incentiv nodes, has no nonce-slot lookup.
          case "eth_getTransactionBySenderAndNonce":
            return Response.json({ jsonrpc: "2.0", id, error: { code: -32601, message: `the method ${method} does not exist/is not available` } });
          case "eth_getTransactionByHash": return reply(params[0] === replacement ? slotTransaction : null);
          case "eth_getBlockByNumber":
            scans.push(params[0]);
            return reply({ number: params[0], hash: hash("33"), transactions: params[0] === "0xa" ? [slotTransaction] : [] });
          case "eth_getTransactionReceipt":
            return reply(params[0] === replacement
              ? { transactionHash: replacement, blockNumber: "0xa", blockHash: hash("33"), status: "0x1", logs: [] }
              : null);
          default: assert.fail(method);
        }
      });
      const result = data(await client.callTool({ name: "broadcast_transaction", arguments: { signed_transaction: raw } }));
      assert.ok(failed);
      // Only the first scan covered the replacement block, so a later outcome comes from a retried read.
      assert.deepEqual(scans.filter(block => block === "0xa"), ["0xa"]);
      assert.equal(result.transaction_hash, original);
      if (nonce === "0x7") {
        assert.equal(result.status, "replaced");
        assert.equal(result.replacement_transaction_hash, replacement);
        assert.equal(result.replacement_status, "confirmed");
      } else {
        assert.match(result.status, /confirmation pending/);
        assert.equal(result.replacement_transaction_hash, undefined);
      }
    });
  }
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
    const { method, params } = JSON.parse(body);
    if (method === "eth_sendUserOperation") return Response.json({ jsonrpc: "2.0", id: 1, result: expected });
    if (method === "eth_getUserOperationReceipt") return Response.json({ result: { receipt: { transactionHash: bundled } } });
    return Response.json({ result: bundleRpcResult(method, params, transactionHash => {
      if (transactionHash === bundled) wrongBundleRead.resolve();
      return [operationLog(transactionHash === indexed ? expected : hash("44"))];
    }) });
  });
  ctx.indexer.getUserOperation = async () => {
    await wrongBundleRead.promise;
    return { transactionHash: indexed };
  };

  const response = data(await client.callTool({ name: "broadcast_user_operation", arguments: { user_operation: userOpToJson(signedUserOp) } }));
  assert.equal(response.status, "confirmed");
  assert.equal(response.user_op_hash, expected);
  assert.equal(response.transaction_hash, indexed);
});

test("TransferGate checks every final call as the sender, including USDC gas", async t => {
  const { ctx } = context(), checks = [];
  const read = ctx.client.readContract;
  ctx.client.readContract = async call => {
    if (call.functionName === "checkApproval") {
      checks.push(call);
      return { reject: checks.length === 1 ? 1 : 0 };
    }
    const values = { usdcToken: usdc, usdcPoolFee: 3000, overheadGas: 100n, maxVerificationGas: 1000000n,
      requiredPaymentUsdc: call.args?.[0] === 100n ? 26000n : 30000n };
    return values[call.functionName] ?? read(call);
  };
  t.mock.method(globalThis, "fetch", async () => Response.json({
    result: { callGasLimit: "0x100", verificationGasLimit: "0x100", preVerificationGas: "0x100" },
  }));
  const client = await connect(t, ctx);
  const result = data(await client.callTool({ name: "build_transfer", arguments: {
    account, token: "CENT", amount: "1", to: recipient, gas_token: "USDC",
  } }));
  const [targets, values, payloads] = decodeFunctionData({ abi: accountAbi, data: result.user_operation.callData }).args;
  assert.equal(checks.length, 2);
  assert.deepEqual(checks.map(c => c.account), [account, account]);
  assert.deepEqual(checks.map(c => c.args), targets.map((target, i) => [target, values[i], payloads[i]]));
  assert.deepEqual(result.transfer_gate.map(c => c.result), ["PENDING", "APPROVED"]);
});

test("explorer API paths preserve the configured query on every page", async t => {
  const indexer = new IndexerClient("https://explorer.example/api/v2/?key=example%2Btoken");
  const requests = [];
  t.mock.method(globalThis, "fetch", async url => {
    requests.push(url);
    return Response.json({ items: [{}], next_page_params: requests.length === 1 ? { id: 9 } : null });
  });
  await indexer.listAssets({ type: "ERC20" });
  assert.equal(requests.length, 2);
  for (const url of requests) {
    assert.equal(url.pathname, "/api/v2/tokens");
    assert.equal(url.searchParams.get("key"), "example+token");
    assert.equal(url.searchParams.get("type"), "ERC-20");
  }
  assert.equal(requests[1].searchParams.get("id"), "9");
});

test("get_user_operation separates same-sender executions and marks uncertain transfers as bundle data", async t => {
  const ctx = new Ctx(MAINNET), client = await connect(t, ctx);
  const tx = hash("ab"), first = hash("11"), second = hash("22");
  const boundary = { address: entryPoint, logIndex: 4, topics: encodeEventTopics({
    abi: [{ type: "event", name: "BeforeExecution", inputs: [] }], eventName: "BeforeExecution",
  }) };
  const logs = [boundary, { ...operationLog(first), logIndex: 6 }, { ...operationLog(second), logIndex: 8 }];
  ctx.client.getTransactionReceipt = async () => bundleReceipt(tx, logs);
  let missing = false, blockHash;
  t.mock.method(globalThis, "fetch", async url => {
    if (url.pathname.endsWith("/token-transfers")) return Response.json({
      items: [3, 5, 7].map(i => ({ transaction_hash: tx, from: account, to: recipient, value: String(i),
        log_index: missing ? undefined : String(i), block_number: 8, block_hash: blockHash })), next_page_params: null,
    });
    return Response.json({ sender: account, hash: url.pathname.split("/").at(-1), transaction_hash: tx });
  });
  const get = async hash => data(await client.callTool({ name: "get_user_operation", arguments: { hash } }));
  assert.deepEqual((await get(first)).transfers.map(t => t.amount), ["5"]);
  assert.deepEqual((await get(second)).transfers.map(t => t.amount), ["7"]);
  blockHash = hash("44");
  assert.equal((await get(second)).transfer_scope, "bundle");
  blockHash = hash("33");
  assert.equal((await get(second)).transfer_scope, "operation");
  for (const noIndex of [true, false]) {
    missing = noIndex;
    if (!missing) logs.shift();
    const uncertain = await get(second);
    assert.equal(uncertain.transfer_scope, "bundle");
    assert.equal(uncertain.transfers, undefined);
    assert.equal(uncertain.bundle_transfers.length, 3);
  }
});

test("get_transaction distinguishes empty, capped and unavailable explorer lists independently", async t => {
  const client = await connect(t, new Ctx(MAINNET));
  const tx = hash("ab");
  let operations, transfers;
  t.mock.method(globalThis, "fetch", async url => {
    if (url.pathname.endsWith(tx)) return Response.json({ hash: tx });
    const list = url.pathname.endsWith("/operations") ? operations : transfers;
    if (!list) return new Response(null, { status: 503 });
    return Response.json(list);
  });
  const get = async () => data(await client.callTool({ name: "get_transaction", arguments: { hash: tx } }));
  const page = n => ({ items: Array.from({ length: n }, () => ({ transaction_hash: tx })), next_page_params: null });
  operations = page(0);
  transfers = page(101);
  const capped = await get();
  assert.equal(capped.transfers.length, 100);
  assert.equal(capped.transfers_truncated, true);
  assert.equal(capped.transfers_available, true);
  assert.deepEqual(capped.user_operations, []);
  assert.equal(capped.user_operations_available, true);
  assert.equal(capped.user_operations_truncated, false);

  operations = page(101);
  transfers = undefined;
  const outage = await get();
  assert.equal(outage.user_operations.length, 100);
  assert.equal(outage.user_operations_truncated, true);
  assert.equal(outage.transfers_available, false);
  assert.deepEqual(outage.transfers, []);
  assert.equal(outage.transfers_truncated, undefined);

  operations = { items: [] };
  transfers = page(100);
  const malformed = await get();
  assert.equal(malformed.user_operations_available, false);
  assert.equal(malformed.transfers_truncated, false);
});

test("network status rejects failed and unrelated bundler replies and cancels unused bodies", async t => {
  const { ctx } = context(), client = await connect(t, ctx);
  ctx.indexer.listBlocks = async () => ({ items: [{ number: 12 }] });
  let reply, cancelled = false;
  t.mock.method(globalThis, "fetch", async () => reply);
  const healthy = async () => data(await client.callTool({ name: "get_network_status", arguments: {} })).services.bundler.ok;
  const result = [MAINNET.identity.entryPoint.address];
  reply = Response.json({ id: 1, result }, { status: 503 });
  assert.equal(await healthy(), false);
  reply = Response.json({ id: 2, result });
  assert.equal(await healthy(), false);
  reply = new Response(new ReadableStream({ cancel() { cancelled = true; } }), { status: 401 });
  assert.equal(await healthy(), false);
  assert.equal(cancelled, true);
  reply = Response.json({ id: 1, result });
  assert.equal(await healthy(), true);
});

test("transfer and bridge builders refuse zero recipients before network reads", async t => {
  const { ctx, reads } = context();
  const client = await connect(t, ctx);
  for (const [name, args] of [
    ["build_transfer", { account, token: "CENT", to: zeroAddress }],
    ["build_bridge_transfer", { sender: account, token: "USDC", from_chain: "ethereum", recipient: zeroAddress }],
    ["build_bridge_transfer_out", { account, token: "USDC", to_chain: "ethereum", recipient: zeroAddress }],
  ]) {
    const reply = await client.callTool({ name, arguments: { ...args, amount: "1" } });
    assert.equal(reply.isError, true);
    assert.match(reply.content[0].text, /zero address/);
  }
  assert.deepEqual(reads, []);
});

test("failed code reads cannot classify an address as an EOA or undeployed", async t => {
  const { ctx } = context(), client = await connect(t, ctx);
  ctx.client.getCode = async () => { throw new Error("RPC offline"); };
  for (const [name, args] of [["get_account", { address: account }], ["search", { query: account }]]) {
    assert.equal((await client.callTool({ name, arguments: args })).isError, true);
  }
  ctx.client.getCode = async () => undefined;
  assert.equal(data(await client.callTool({ name: "get_account", arguments: { address: account } })).deployed, false);
});

test("search distinguishes missing records from outages and still finds a later match", async t => {
  const ctx = new Ctx(MAINNET), client = await connect(t, ctx);
  const query = "0x" + "ab".repeat(32);
  let response = () => new Response(null, { status: 404 });
  t.mock.method(globalThis, "fetch", async url => response(url.pathname));
  const search = (q = query, type) => client.callTool({ name: "search", arguments: { query: q, type } });
  assert.equal(data(await search()).kind, "none");
  assert.equal(data(await search("42")).kind, "none");
  for (const reply of [() => new Response(null, { status: 503 }), () => Response.json({}), () => { throw new Error("offline"); }]) {
    response = reply;
    assert.equal((await search()).isError, true);
    assert.equal((await search("42")).isError, true);
  }
  response = path => path.includes("/transactions/") ? Response.json({ hash: query }) : new Response(null, { status: 503 });
  assert.equal(data(await search()).kind, "transaction");
  assert.equal((await search(query, "userOperation")).isError, true);
  assert.equal((await search(account, "transaction")).isError, true);
  response = () => Response.json({ hash: query, height: 42 });
  assert.equal(data(await search("042", "block")).kind, "block");
  assert.equal((await search("43", "block")).isError, true);
  response = () => Response.json({ hash: "0x" + "cd".repeat(32) });
  assert.equal((await search()).isError, true);
});

test("invalid account history pages cannot appear as empty histories", async t => {
  const client = await connect(t, new Ctx(MAINNET));
  t.mock.method(globalThis, "fetch", async () => Response.json({ error: "unavailable" }));
  for (const name of ["get_account_activity", "get_transactions", "get_transfers"]) {
    assert.equal((await client.callTool({ name, arguments: { address: account } })).isError, true);
  }
});
