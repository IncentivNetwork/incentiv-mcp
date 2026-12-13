import { ExplorerNotFound } from "./indexer.js";
import { operationLogRange } from "./userop-receipt.js";
import { z } from "zod";
import { setTimeout as sleep } from "node:timers/promises";
import { publicErrorMessage, publicServiceUrl } from "./public-output.js";
import { WormholeScreening, type WormholeReport } from "./wormhole-screening.js";
import { NetworkError, networkStatusFields, verifyNetwork } from "./network.js";
import type { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import {
  createPublicClient,
  decodeFunctionData,
  encodeFunctionData,
  formatTransactionReceipt,
  formatUnits,
  http,
  isAddress,
  zeroAddress,
  numberToHex,
  getAddress,
  parseUnits,
  recoverTransactionAddress,
  TransactionReceiptNotFoundError,
  type Address,
  type Hex,
  type PublicClient,
  type TransactionReceipt,
} from "viem";
import { waitForTransactionReceipt } from "viem/actions";
import type { Ctx, TokenInfo } from "./context.js";
import { NATIVE, TokenSymbolError } from "./context.js";
import { isTransportFailure } from "./agent-registry.js";
import {
  accountAbi,
  bulkBalanceReaderAbi,
  erc20Abi,
  paymasterAbi,
  transferGateAbi,
  TRANSFER_GATE_REASONS,
} from "./abi.js";
import {
  broadcastRpcClient,
  broadcastUserOp,
  BundlerUnavailableError,
  buildUserOpUnsigned,
  computeGasTokenAmount,
  computeUserOpHash,
  getFees,
  getPaymasterConfig,
  requiredPaymentUsdc,
  userOpFromJson,
  userOpToJson,
  BROADCAST_TIMEOUT_MS,
  bundlerRpc,
  withBroadcastDeadline,
  waitForUserOp,
  type Call,
} from "./userop.js";
import { buildSwapCalls, planRoute, quoteRoute, DEFAULT_FEE_TIER, SWAP_DEADLINE_SECONDS } from "./swap.js";
import { buildUnsignedTx, broadcastRawTx, isRawTransactionHex, signedTransactionDetails } from "./eoa.js";
import {
  assertBridgeChainNames,
  getBridgeConfig,
  findRoute,
  buildInboundBridge,
  buildOutboundBridge,
  checkDelivered,
  warpAbi,
} from "./bridge.js";

type ToolResult = {
  content: { type: "text"; text: string }[];
  isError?: boolean;
  _meta?: { wormhole: NonNullable<ReturnType<WormholeReport["metadata"]>> };
};

const EXPLORER_STATUSES = new Set<unknown>(["ok", "error", "success", "failed", "pending", "reverted"]);

function ok(data: unknown): ToolResult {
  return {
    content: [
      {
        type: "text",
        text: typeof data === "string" ? data : JSON.stringify(data, (_k, v) => (typeof v === "bigint" ? v.toString() : v), 2),
      },
    ],
  };
}

function displaySymbol(token: TokenInfo, report: WormholeReport, path: string): string {
  return token.address === NATIVE ? token.symbol : report.text(token.symbol, path);
}

function tokenLabel(t: TokenInfo, symbol: string): string {
  return t.address === NATIVE ? `${symbol} (native)` : `${symbol} (${t.address})`;
}

function parseAmount(amount: string, decimals: number, allowZero = false): bigint {
  if (!Number.isInteger(decimals) || decimals < 0 || decimals > 255 ||
      !/^(?:0|[1-9][0-9]*)(?:\.[0-9]+)?$/.test(amount) || (amount.split(".")[1]?.length ?? 0) > decimals) {
    throw new Error(`Amount must be a decimal with at most ${decimals} decimal places; rounding is not allowed`);
  }
  const raw = parseUnits(amount, decimals);
  if (raw < 0n || (!allowZero && raw === 0n) || raw >= 2n ** 256n) throw new Error("Amount is out of range");
  return raw;
}

async function parseTokenAmount(ctx: Ctx, tokenRef: string, amount: string): Promise<{ token: TokenInfo; raw: bigint }> {
  const token = await ctx.resolveToken(tokenRef);
  const raw = parseAmount(amount, token.decimals);
  return { token, raw };
}

const GAS_OPTION_READ_TIMEOUT_MS = 5_000;
const GAS_OPTION_LABEL_TIMEOUT_MS = 1_000;

async function tokenBalance(ctx: Pick<Ctx, "client">, token: TokenInfo, account: Address): Promise<bigint> {
  if (token.address === NATIVE) return ctx.client.getBalance({ address: account });
  return ctx.client.readContract({ address: token.address as Address, abi: erc20Abi, functionName: "balanceOf", args: [account] });
}

/** Check each call against TransferGate, as the account will. */
async function gateCheck(ctx: Ctx, account: Address, callData: Hex, screening: WormholeScreening) {
  // Inspect the final batch, including the exact gas payment prepended during estimation.
  const batch = decodeFunctionData({ abi: accountAbi, data: callData });
  if (batch.functionName !== "executeBatch") throw new Error("Expected a smart-account batch");
  const [targets, values, payloads] = batch.args;
  const out = [];
  for (const [i, target] of targets.entries()) {
    try {
      const r = await ctx.client.readContract({
        address: ctx.config.manifest.contracts.transferGate.address,
        abi: transferGateAbi,
        functionName: "checkApproval",
        account,
        args: [target, values[i], payloads[i]],
      });
      const reason = TRANSFER_GATE_REASONS[Number(r.reject)] ?? `UNKNOWN(${r.reject})`;
      out.push({ target, result: reason, ok: reason === "APPROVED" });
    } catch (e) {
      const report = screening.report();
      const message = report.text(publicErrorMessage(e), "result");
      out.push(report.output({ target, result: `check failed: ${message}`, ok: false }));
    }
  }
  return out;
}

interface TransferArgs {
  account: string;
  token: string;
  to: string;
  amount: string;
  gas_token?: string;
  owner?: string;
  salt?: string;
}

function transferRecipient(address: string): Address {
  if (!isAddress(address)) throw new Error(`Recipient is not a valid address: ${address}`);
  if (address === zeroAddress) throw new Error("Recipient cannot be the zero address");
  return getAddress(address);
}

async function buildTransferCalls(ctx: Ctx, args: TransferArgs) {
  const account = ctx.resolveAccount(args.account);
  const to = transferRecipient(args.to);
  const { token, raw } = await parseTokenAmount(ctx, args.token, args.amount);
  const calls: Call[] =
    token.address === NATIVE
      ? [{ to, value: raw, data: "0x" as Hex }]
      : [
          {
            to: token.address as Address,
            value: 0n,
            data: encodeFunctionData({ abi: erc20Abi, functionName: "transfer", args: [to, raw] }),
          },
        ];
  const gasToken = args.gas_token ? await ctx.resolveToken(args.gas_token) : undefined;
  return { account, token, to, raw, calls, gasToken };
}

interface SwapArgs {
  account: string;
  token_in: string;
  token_out: string;
  amount_in: string;
  slippage_bps?: number;
  fee_tier?: number;
  gas_token?: string;
  owner?: string;
  salt?: string;
}

// BigInt treats an empty or whitespace-only string as zero, selecting the default account.
function accountSalt(value: string): bigint {
  if (!value.trim()) throw new Error("Provide a CREATE2 salt or omit it to use zero");
  const salt = BigInt(value);
  if (salt < 0n || salt >= 2n ** 256n) throw new Error("CREATE2 salt must fit in uint256");
  return salt;
}

/** Parse the optional owner and salt used to deploy an account. */
function deployArgs(ctx: Ctx, args: { owner?: string; salt?: string }): { owner?: Address; salt?: bigint } {
  return {
    owner: args.owner ? ctx.resolveAccount(args.owner) : undefined,
    salt: args.salt !== undefined ? accountSalt(args.salt) : undefined,
  };
}

async function buildSwapPlan(ctx: Ctx, args: SwapArgs, routeSymbol: (token: TokenInfo) => string) {
  const account = ctx.resolveAccount(args.account);
  const { token: tokenIn, raw: amountIn } = await parseTokenAmount(ctx, args.token_in, args.amount_in);
  const tokenOut = await ctx.resolveToken(args.token_out);
  const feeTier = args.fee_tier ?? DEFAULT_FEE_TIER;
  const slippageBps = BigInt(args.slippage_bps ?? 100);
  if (slippageBps < 0n || slippageBps > 5000n) throw new Error("slippage_bps must be between 0 and 5000");
  const route = planRoute(ctx, tokenIn, tokenOut, feeTier, routeSymbol);
  const { amountOut } = await quoteRoute(ctx, route, amountIn);
  if (amountOut === 0n) {
    return { error: `No liquidity for ${route.description} at the ${feeTier / 10_000}% fee tier. The quote is zero, so this swap cannot execute. Try another route, fee tier, or amount.` };
  }
  // Round the required output up to a whole base unit so slippage never exceeds the requested cap.
  const minOut = route.kind === "wrap" || route.kind === "unwrap" ? amountOut
    : (amountOut * (10_000n - slippageBps) + 9_999n) / 10_000n;
  const gasToken = args.gas_token ? await ctx.resolveToken(args.gas_token) : undefined;
  // Router swaps revert after this deadline, still charging gas; wrapping and unwrapping have none.
  const deadline = route.kind === "wrap" || route.kind === "unwrap" ? undefined : Math.floor(Date.now() / 1000) + SWAP_DEADLINE_SECONDS;
  const calls = buildSwapCalls(ctx, tokenIn, tokenOut, route, amountIn, minOut, account, true, deadline === undefined ? undefined : BigInt(deadline));
  return { account, tokenIn, tokenOut, amountIn, amountOut, minOut, route, slippageBps, gasToken, calls, deadline };
}

function describeEstimationError(e: unknown): string {
  const msg = publicErrorMessage(e);
  let hint = "";
  if (msg.includes("AA21")) hint = ". The account cannot prefund gas in CENT. Fund it, or pass gas_token to pay in another token.";
  else if (msg.includes("AA23")) hint = ". Validation reverted: check the signature and the account.";
  else if (msg.includes("AA31") || msg.toLowerCase().includes("paymaster")) hint = ". The paymaster rejected the operation: check the gas token balance and minimum payment.";
  else if (msg.includes("-32521") || msg.includes("execution reverted")) hint = ". The calls revert in simulation, usually because the account lacks the funds it is sending.";
  else if (msg.includes("balance")) hint = ". Insufficient balance for the amount or gas.";
  return msg + hint;
}

export interface ToolDoc {
  name: string;
  title?: string;
  description?: string;
  params: { name: string; required: boolean }[];
  readOnly: boolean;
  /** Signs with the wallet key without changing chain state. */
  signs?: boolean;
  /** Signs a payment and hands it to a third party, which settles it on chain and so spends from the wallet. */
  pays?: boolean;
  /** Sends the caller's request to a third party, which may act on it, without signing or changing chain state. */
  requests?: boolean;
}

/** Register the keyless public tool surface and return its documentation catalog. */
export function registerPublicTools(server: McpServer, ctx: Ctx, screening = WormholeScreening.load()): ToolDoc[] {
  const cfg = ctx.config;
  assertBridgeChainNames(cfg);
  const { routes: ROUTES, remoteChains: REMOTE_CHAINS, domain: INCENTIV_DOMAIN, note: NON_EVM_NOTE } = getBridgeConfig(cfg);
  const catalog: ToolDoc[] = [];

  function err(message: string, report = screening.report()): ToolResult {
    let text = report.text(message, "message");
    const wormhole = report.metadata();
    if (wormhole?.withheld.includes("message")) {
      const reason = wormhole.decision === "abstain" ? "abstain" : wormhole.codes.join(", ");
      text = wormhole.decision === "unchecked" ? "The error text was withheld because Wormhole screening was unavailable."
        : `The error text was withheld by Wormhole screening (${reason}).`;
    }
    if (wormhole?.withheld.length) wormhole.withheld = ["message"];
    return { content: [{ type: "text", text }], isError: true, ...(wormhole ? { _meta: { wormhole } } : {}) };
  }

  function wrap(fn: (args: never, signal?: AbortSignal) => Promise<ToolResult>) {
    return async (args: unknown, extra?: { signal: AbortSignal }) => {
      try {
        return await fn(args as never, extra?.signal);
      } catch (error) {
        return err(publicErrorMessage(error));
      }
    };
  }

  const screenToken = <T extends { symbol?: unknown; name?: unknown }>(item: T) =>
    screening.fields(item, ["symbol", "name"]);
  const screenTransfer = <T extends { symbol?: unknown; method?: unknown; type?: unknown }>(item: T) =>
    screening.fields(item, typeof item.type === "string" && /^ERC[0-9]{1,5}$/.test(item.type)
      ? ["symbol", "method"] : ["symbol", "method", "type"]);
  const screenTx = <T extends { method?: unknown; status?: unknown }>(item: T) =>
    screening.fields(item, EXPLORER_STATUSES.has(item.status) ? ["method"] : ["method", "status"]);
  const screenOpSummary = <T extends { status?: unknown }>(item: T) =>
    EXPLORER_STATUSES.has(item.status) ? item : screening.fields(item, ["status"]);
  const screenOp = <T extends { revertReason?: unknown; status?: unknown; decodedCallData?: unknown }>(item: T) =>
    screening.fields(item, EXPLORER_STATUSES.has(item.status) ? ["revertReason"] : ["revertReason", "status"], "decodedCallData");

  // Record each registration, then delegate.
  const passthrough = server.registerTool.bind(server);
  const record = ((name: string, config: Record<string, unknown>, handler: unknown) => {
    if (!cfg.manifest.bridge.enabled && name.includes("bridge")) return;
    const shape = (config.inputSchema ?? {}) as Record<string, { isOptional?: () => boolean }>;
    catalog.push({
      name,
      title: config.title as string | undefined,
      description: config.description as string | undefined,
      params: Object.entries(shape).map(([p, schema]) => ({
        name: p,
        required: typeof schema?.isOptional === "function" ? !schema.isOptional() : true,
      })),
      readOnly: (config.annotations as { readOnlyHint?: boolean } | undefined)?.readOnlyHint === true,
    });
    return passthrough(name as never, config as never, handler as never);
  }) as typeof server.registerTool;
  server = new Proxy(server, {
    get: (t, prop, r) => (prop === "registerTool" ? record : Reflect.get(t, prop, r)),
  });

  // Account
  server.registerTool(
    "get_account",
    {
      title: "Get account",
      description:
        "Inspect any Incentiv account by address: type (EOA vs smart account/contract), deployment status, and native CENT balance.",
      inputSchema: {
        address: z.string().describe("Account address to inspect (0x...)"),
      },
      annotations: { readOnlyHint: true },
    },
    wrap(async (args: { address: string }) => {
      const address = ctx.resolveAccount(args.address);
      const [balance, code] = await Promise.all([
        ctx.client.getBalance({ address }),
        ctx.client.getCode({ address }),
      ]);
      const hasCode = !!code && code !== "0x";
      return ok({
        address,
        type: hasCode ? "contract (smart account or other contract)" : "EOA or undeployed account (no code on chain)",
        deployed: hasCode,
        native_balance: `${formatUnits(balance, 18)} ${cfg.identity.nativeSymbol}`,
        network: { name: cfg.identity.name, chainId: cfg.identity.chainId },
        explorer: ctx.explorerAddress(address),
      });
    }),
  );

  server.registerTool(
    "get_smart_account",
    {
      title: "Get the smart account for an owner",
      description:
        "Derive the Incentiv smart account controlled by an owner EOA. The address is deterministic and exists before the account is deployed — it can receive funds immediately, and deploys itself with its first signed operation (pass `owner` to build_transfer/build_swap to do that). Signer is the owner EOA; passkeys are not used.",
      inputSchema: {
        owner: z.string().describe("Owner EOA address (0x...) — the key that will sign this account's operations"),
        salt: z.string().optional().describe("CREATE2 salt (default 0). Different salts give the same owner different accounts."),
      },
      annotations: { readOnlyHint: true },
    },
    wrap(async (args: { owner: string; salt?: string }) => {
      const owner = ctx.resolveAccount(args.owner);
      const salt = args.salt !== undefined ? accountSalt(args.salt) : 0n;
      const account = await ctx.deriveSmartAccount(owner, salt);
      const [deployed, balance] = await Promise.all([
        ctx.isDeployed(account),
        ctx.client.getBalance({ address: account }),
      ]);
      return ok({
        owner,
        salt: salt.toString(),
        account,
        deployed,
        native_balance: `${formatUnits(balance, 18)} ${cfg.identity.nativeSymbol}`,
        status: deployed
          ? "Deployed and ready to use."
          : "Not deployed yet — it looks like a plain address on chain. It can already receive funds; the first signed operation from it will deploy it (pass `owner` to build_transfer/build_swap).",
        funding_note: deployed
          ? undefined
          : `You can fund this address before it exists. If it holds a paymaster-supported token, pass gas_token so the first operation deploys the account and pays its own gas in that token — no ${cfg.identity.nativeSymbol} needed.`,
        explorer: ctx.explorerAddress(account),
      });
    }),
  );

  server.registerTool(
    "get_portfolio",
    {
      title: "Get portfolio",
      description:
        "Get native and canonical token balances plus ERC-20 holdings discovered by the explorer, with USD prices where available. `discovery_available` is false when the explorer could not list the account's tokens, and `discovery_truncated` is true when its list was cut off or incomplete; in both cases other holdings may be missing. Tokens whose balances could not be read, or not in time, are listed in `unreadable_tokens`; their balances are unknown, not zero. `warning` explains each of these. `valuation_warning` says when a USD value or the subtotal was left out because it exceeds the supported numeric range.",
      inputSchema: {
        address: z.string().describe("Account address (0x...)"),
      },
      annotations: { readOnlyHint: true },
    },
    wrap(async (args: { address?: string }, requestSignal) => {
      const address = ctx.resolveAccount(args.address);
      const within = (ms: number) => {
        const deadline = AbortSignal.timeout(ms);
        return requestSignal ? AbortSignal.any([deadline, requestSignal]) : deadline;
      };
      // One deadline bounds the whole call. Metadata stops earlier, so a stalled token still leaves time to confirm the snapshot.
      const signal = within(45_000), reserved = within(35_000);
      const stopped = new AbortController();
      const metadataSignal = AbortSignal.any([reserved, stopped.signal]);
      const client = ctx.deadlineClient(signal);
      const read = <T>(pending: Promise<T>) => pending.catch(error => {
        requestSignal?.throwIfAborted();
        if (signal.aborted) throw new Error("The portfolio could not be read in time. Retry get_portfolio");
        throw error;
      });
      const batchSize = 200;
      const discovery = await ctx.indexer.accountAssets(address, batchSize, within(10_000)).catch(() => undefined);
      requestSignal?.throwIfAborted();
      const listed = new Map(discovery?.items.map(item => [item.assetId.toLowerCase(), item]));
      const pinned = new Map(Object.entries({
        ...cfg.manifest.canonicalTokens,
        WCENT: cfg.manifest.contracts.wcent,
      }).map(([symbol, pin]) => [pin.address.toLowerCase(), symbol]));
      // Always check pinned holdings, including when the explorer is reachable but behind the chain.
      const incomplete = !discovery || discovery.truncated || discovery.interrupted;
      if (incomplete) {
        // The catalog load is shared with other calls, so stop waiting for it instead of cancelling it.
        const wait = within(5_000);
        await Promise.race([ctx.knownTokens(), new Promise<void>(resolve => {
          if (wait.aborted) resolve();
          else wait.addEventListener("abort", () => resolve(), { once: true });
        })]);
        requestSignal?.throwIfAborted();
      }
      const fallback = incomplete
        ? ctx.cachedTokens().filter(token => token.address !== NATIVE).map(token => token.address)
        : [];
      const tokens = [...new Set([...listed.keys(), ...pinned.keys(), ...fallback].map(token => token.toLowerCase()))];
      const balances = new Map<string, bigint>();
      const unreadable: string[] = [];
      const { number: blockNumber, hash: blockHash } = await read(client.getBlock({ blockTag: "latest" }));
      if (blockNumber === null || !blockHash) throw new Error("Could not determine the portfolio balance snapshot");
      const readBalances = async (batch: string[], client: PublicClient) => {
        const values = await client.readContract({
          address: cfg.manifest.contracts.bulkBalanceReader.address,
          abi: bulkBalanceReaderAbi,
          functionName: "readBalances",
          args: [address, batch.map(token => getAddress(token))],
          blockNumber,
        });
        if (values.length !== batch.length) throw new Error("Balance reader returned the wrong number of token balances");
        batch.forEach((token, i) => balances.set(token, values[i]));
      };
      // One bad contract can revert a whole batch. Split it to preserve the other balances.
      const readSplit = async (batch: string[], budget: AbortSignal, budgetClient: PublicClient, onRead: (batch: string[]) => void): Promise<void> => {
        if (!budget.aborted) {
          try {
            await readBalances(batch, budgetClient);
            onRead(batch);
            return;
          } catch (error) {
            requestSignal?.throwIfAborted();
            if (!budget.aborted) {
              // RPC providers can report a token that exhausts the call's gas as an RPC failure.
              if (isTransportFailure(error) && !/out of gas/i.test(String(error))) throw error;
              if (batch.length > 1) {
                const middle = Math.ceil(batch.length / 2);
                await readSplit(batch.slice(0, middle), budget, budgetClient, onRead);
                await readSplit(batch.slice(middle), budget, budgetClient, onRead);
                return;
              }
            }
          }
        }
        unreadable.push(...batch.map(token => getAddress(token)));
      };
      // Canonical tokens are split too, so one that reverts cannot hide the others.
      await read(readSplit([...pinned.keys()], signal, client, () => {}));
      const native = await read(client.getBalance({ address, blockNumber }));
      const metadata = new Map<string, TokenInfo>();
      const awaitingMetadata: string[] = [];
      const pendingMetadata = new Set<Promise<void>>();
      let nextMetadata = 0;
      const readMetadata = async (token: string) => {
        const holding = listed.get(token), pinnedSymbol = pinned.get(token);
        // Release the slot when a single token stalls, within the overall metadata deadline.
        const slot = AbortSignal.any([metadataSignal, AbortSignal.timeout(5_000)]);
        const read = ctx.readAddressToken(getAddress(token), ctx.deadlineClient(slot), blockNumber);
        const info = await ((pinnedSymbol ?? holding?.symbol) && (holding?.name || pinnedSymbol)
          ? read.token : read.withLabels());
        metadata.set(token, info);
      };
      const startMetadata = () => {
        while (!metadataSignal.aborted && pendingMetadata.size < 16 && nextMetadata < awaitingMetadata.length) {
          const job = readMetadata(awaitingMetadata[nextMetadata++]).catch(() => undefined).finally(() => {
            pendingMetadata.delete(job);
            startMetadata();
          });
          pendingMetadata.add(job);
        }
      };
      const queueMetadata = (batch: string[]) => {
        awaitingMetadata.push(...batch.filter(token => balances.get(token)));
        startMetadata();
      };
      queueMetadata([...pinned.keys()]);

      const othersSignal = AbortSignal.any([within(15_000), reserved]), othersClient = ctx.deadlineClient(othersSignal);
      const readOthers = (batch: string[]) => readSplit(batch, othersSignal, othersClient, queueMetadata);
      const others = tokens.filter(token => !pinned.has(token));
      try {
        for (let start = 0; start < others.length; start += batchSize) await readOthers(others.slice(start, start + batchSize));
        while (pendingMetadata.size) await Promise.all(pendingMetadata);
        requestSignal?.throwIfAborted();
      } finally {
        stopped.abort();
      }

      const positions: Record<string, unknown>[] = [];
      let totalUsd = 0;
      let pricedCount = 0;
      let outOfRangeValuations = false;
      positions.push({
        token: cfg.identity.nativeSymbol,
        type: "native",
        balance: formatUnits(native, 18),
        raw: native.toString(),
      });
      for (const token of tokens) {
        const bal = balances.get(token);
        if (!bal) continue;
        const holding = listed.get(token), pinnedSymbol = pinned.get(token);
        const address = getAddress(token);
        const symbol = pinnedSymbol ?? holding?.symbol;
        const name = holding?.name || pinnedSymbol;
        const info = metadata.get(token);
        if (!info) {
          // Without decimals the integer is not a display balance, so only `raw` carries it.
          positions.push({ token: pinnedSymbol ?? address, address, raw: bal.toString(), note: "Token decimals unavailable; raw is in base units and the balance could not be formatted." });
          continue;
        }
        const human = Number(formatUnits(bal, info.decimals));
        // A current holding supersedes the catalog, including a zero or missing exchange rate.
        const catalog = holding ? undefined : ctx.catalogPrice(address);
        const price = holding?.price ?? catalog?.price;
        const usd = price === undefined ? undefined : human * price;
        const valueUsd = usd !== undefined && Number.isFinite(usd) ? usd : undefined;
        if (valueUsd !== undefined) {
          totalUsd += valueUsd;
          pricedCount++;
        } else if (usd !== undefined) {
          outOfRangeValuations = true;
        }
        positions.push(screening.fields({
          token: symbol || info.symbol,
          name: name || info.name,
          address,
          balance: formatUnits(bal, info.decimals),
          raw: bal.toString(),
          price_usd: price,
          catalog_price_fetched_at_ms: catalog?.fetchedAt,
          value_usd: valueUsd === undefined ? undefined : Number(valueUsd.toFixed(2)),
        }, ["token", "name"]));
      }
      const canonical = await read(client.getBlock({ blockNumber }));
      if (canonical.hash !== blockHash) throw new Error("The portfolio balance snapshot changed during the read. Retry get_portfolio");
      const totalInRange = Number.isFinite(totalUsd);
      return ok({
        account: address,
        positions,
        // A zero total would read as a valuation rather than missing prices.
        total_value_usd_excl_native: pricedCount > 0 && totalInRange ? Number(totalUsd.toFixed(2)) : undefined,
        note: pricedCount > 0
          ? "USD values cover only tokens with a known price."
          : "No USD valuations are available for these holdings.",
        valuation_warning: !totalInRange
          ? "The USD subtotal exceeds the supported numeric range."
          : outOfRangeValuations
            ? "USD values omit holdings whose valuation exceeds the supported numeric range."
            : undefined,
        discovery_available: discovery !== undefined,
        // As in get_gas_payment_options: set whenever the listing is cut off or incomplete, so it need not be parsed from `warning`.
        discovery_truncated: discovery === undefined ? undefined : Boolean(discovery.truncated || discovery.interrupted),
        unreadable_tokens: unreadable.length ? unreadable : undefined,
        warning: [
          !discovery
            ? "The explorer could not list this account's tokens. Canonical and known tokens were checked. Other holdings may be missing."
            : discovery.interrupted
              ? "Explorer token discovery returned an incomplete list. Discovered, canonical and known tokens were checked. Other holdings may be missing."
              : discovery.truncated
                ? "Explorer token discovery reached its limit. Discovered, canonical and known tokens were checked. Other holdings may be missing."
                : undefined,
          unreadable.length ? "Balances of the tokens in unreadable_tokens could not be read and are unknown, not zero." : undefined,
        ].filter(Boolean).join(" ") || undefined,
        explorer: ctx.explorerAddress(address),
      });
    }),
  );

  server.registerTool(
    "get_account_activity",
    {
      title: "Get account activity",
      description: "Recent user operations sent by the agent account or a given address (it is the operation sender). Incoming funds do not appear here; use get_transfers for tokens received and get_transactions for plain transactions.",
      inputSchema: {
        address: z.string().describe("Account address (0x...)"),
        limit: z.number().int().min(1).max(100).optional().describe("Max results (default 10)"),
      },
      annotations: { readOnlyHint: true },
    },
    wrap(async (args: { address?: string; limit?: number }) => {
      const address = await ctx.resolveAccount(args.address);
      const { items } = await ctx.indexer.accountUserOpActivity(address, undefined, args.limit ?? 10);
      if (items.length === 0) {
        return ok({
          account: address,
          activity: [],
          note: "No user operations for this account. If this is an EOA, that is expected — EOAs send plain transactions, not user operations; use get_transactions for its history.",
        });
      }
      return ok({ account: address, activity: items.map(screenOpSummary) });
    }),
  );

  server.registerTool(
    "get_transactions",
    {
      title: "Get plain transactions",
      description:
        "Plain (classic EVM) transaction history for an address — the only surface where EOA activity appears. Smart-account actions show here as the bundle transactions that carried their user operations.",
      inputSchema: {
        address: z.string().describe("Address (0x...) — for an EOA this shows plain-tx history"),
        limit: z.number().int().min(1).max(100).optional().describe("Max results (default 10)"),
      },
      annotations: { readOnlyHint: true },
    },
    wrap(async (args: { address?: string; limit?: number }) => {
      const address = await ctx.resolveAccount(args.address);
      const { items } = await ctx.indexer.accountTransactions(address, undefined, args.limit ?? 10);
      return ok({ account: address, transactions: items.map(screenTx), explorer: ctx.explorerAddress(address) });
    }),
  );

  server.registerTool(
    "get_transfers",
    {
      title: "Get token transfers",
      description: "Token transfer history for the agent account or a given address.",
      inputSchema: {
        address: z.string().describe("Account address (0x...)"),
        limit: z.number().int().min(1).max(100).optional().describe("Max results (default 25)"),
      },
      annotations: { readOnlyHint: true },
    },
    wrap(async (args: { address?: string; limit?: number }) => {
      const address = await ctx.resolveAccount(args.address);
      const { items } = await ctx.indexer.accountTransfers(address, args.limit ?? 25);
      return ok({ account: address, transfers: items.map(screenTransfer) });
    }),
  );

  // Market
  server.registerTool(
    "list_assets",
    {
      title: "List assets",
      description: "List tokens/assets on the Incentiv network with metadata and USD prices. Optionally filter by type or search by symbol/name.",
      inputSchema: {
        search: z.string().optional().describe("Filter by symbol or name substring"),
        type: z.string().optional().describe("Asset type filter, e.g. ERC20, ERC721"),
        limit: z.number().int().min(1).max(200).optional().describe("Max results (default 50)"),
      },
      annotations: { readOnlyHint: true },
    },
    wrap(async (args: { search?: string; type?: string; limit?: number }) => {
      const wanted = args.limit ?? 50;
      // Over-fetch and filter locally so substrings the server misses match.
      const { items } = await ctx.indexer.listAssets({
        type: args.type,
        q: args.search,
        max: args.search ? Math.max(wanted, 200) : wanted,
      });
      let out = items as Record<string, unknown>[];
      if (args.search) {
        const q = args.search.toLowerCase();
        out = out.filter(
          (a) => String(a.symbol ?? "").toLowerCase().includes(q) || String(a.name ?? "").toLowerCase().includes(q),
        );
      }
      const slim = out.slice(0, wanted).map((a) => screenToken({
        symbol: a.symbol,
        name: a.name,
        address: a.contract ?? a.assetId,
        type: a.type,
        decimals: a.decimals,
        price_usd: typeof a.price === "number" && a.price > 0 ? a.price : undefined,
        holders: a.totalHolders,
      }));
      return ok({ count: slim.length, assets: slim });
    }),
  );

  server.registerTool(
    "get_asset",
    {
      title: "Get asset details",
      description: "Details for one token/asset (by symbol or address): supply, holders, price, volume.",
      inputSchema: { asset: z.string().describe("Token symbol (e.g. USDC) or 0x address") },
      annotations: { readOnlyHint: true },
    },
    wrap(async (args: { asset: string }) => {
      // Addresses work for NFTs too, which have no ERC-20 metadata.
      if (isAddress(args.asset)) {
        const details = await ctx.indexer.getAsset(args.asset).catch(() => undefined);
        if (details && Object.keys(details as object).length > 0) return ok(screenToken(details));
      }
      const token = await ctx.resolveToken(args.asset);
      if (token.address === NATIVE) {
        return ok({ symbol: token.symbol, type: "native", decimals: 18, note: "Native gas token of Incentiv. Wrapped form: WCENT " + cfg.manifest.contracts.wcent.address });
      }
      const details = await ctx.indexer.getAsset(String(token.address)).catch(() => undefined);
      return ok(screenToken(details ?? token));
    }),
  );

  server.registerTool(
    "get_swap_quote",
    {
      title: "Get swap quote",
      description:
        "Quote a token swap on Incentiv's native DEX (Uniswap-V3-style). Returns expected output, route, and price impact info. Does not execute anything.",
      inputSchema: {
        token_in: z.string().describe("Token to sell: symbol, 0x address, or CENT for native"),
        token_out: z.string().describe("Token to buy: symbol, 0x address, or CENT for native"),
        amount_in: z.string().describe('Human amount of token_in to sell, e.g. "1.5"'),
        fee_tier: z.number().int().optional().describe("Pool fee tier in hundredths of a bip (default 3000 = 0.3%)"),
      },
      annotations: { readOnlyHint: true },
    },
    wrap(async (args: { token_in: string; token_out: string; amount_in: string; fee_tier?: number }) => {
      const { token: tokenIn, raw: amountIn } = await parseTokenAmount(ctx, args.token_in, args.amount_in);
      const tokenOut = await ctx.resolveToken(args.token_out);
      const report = screening.report();
      const route = planRoute(ctx, tokenIn, tokenOut, args.fee_tier ?? DEFAULT_FEE_TIER, token => displaySymbol(token, report, "route"));
      const { amountOut, gasEstimate } = await quoteRoute(ctx, route, amountIn);
      const price = Number(formatUnits(amountOut, tokenOut.decimals)) / Number(formatUnits(amountIn, tokenIn.decimals));
      return ok(report.output({
        sell: `${formatUnits(amountIn, tokenIn.decimals)} ${tokenLabel(tokenIn, displaySymbol(tokenIn, report, "sell"))}`,
        receive_estimate: `${formatUnits(amountOut, tokenOut.decimals)} ${tokenLabel(tokenOut, displaySymbol(tokenOut, report, "receive_estimate"))}`,
        route: route.description,
        effective_price: `1 ${displaySymbol(tokenIn, report, "effective_price")} = ${price.toPrecision(6)} ${displaySymbol(tokenOut, report, "effective_price")}`,
        swap_gas_estimate: gasEstimate.toString(),
        note: "Use build_swap to construct the signable operation.",
      }));
    }),
  );

  server.registerTool(
    "get_gas_payment_options",
    {
      title: "Get gas payment options",
      description:
        "Estimate gas payment costs for a typical transfer in native CENT, configured tokens, and a bounded sample of other tokens. Pass an account address to also show its balance and sufficiency per token.",
      inputSchema: {
        address: z.string().optional().describe("Account address (0x...) to show balances/sufficiency for"),
      },
      annotations: { readOnlyHint: true },
    },
    wrap(async (args: { address?: string }, requestSignal) => {
      const account = args.address ? ctx.resolveAccount(args.address) : undefined;
      const maxAdditionalTokens = 24;
      const configuredTokens = Object.values(cfg.manifest.canonicalTokens).map(pin => pin.address);
      const walletTokens = new Set([...configuredTokens, cfg.manifest.contracts.wcent.address].map(a => a.toLowerCase()));
      const sample = { callGasLimit: 350_000n, verificationGasLimit: 400_000n, preVerificationGas: 60_000n };
      const controller = new AbortController();
      const deadline = AbortSignal.timeout(45_000);
      const signal = AbortSignal.any([controller.signal, deadline, ...(requestSignal ? [requestSignal] : [])]);
      const expired = new Promise<undefined>(resolve => {
        signal.addEventListener("abort", () => resolve(undefined), { once: true });
      });
      const withinDeadline = <T>(read: () => Promise<T>) => signal.aborted
        ? Promise.resolve(undefined)
        : Promise.race([read(), expired]);
      const rpc = { config: cfg, client: ctx.deadlineClient(signal) };
      // Release each price or balance slot promptly if a token stalls, so queued tokens can still be tried.
      const withinSlot = async <T>(read: (client: typeof rpc, signal: AbortSignal) => Promise<T>) => {
        if (signal.aborted) return;
        const finished = new AbortController();
        const slot = AbortSignal.any([signal, finished.signal, AbortSignal.timeout(GAS_OPTION_READ_TIMEOUT_MS)]);
        const expired = new Promise<undefined>(resolve => slot.addEventListener("abort", () => resolve(undefined), { once: true }));
        try {
          return await Promise.race([
            read({ config: cfg, client: ctx.deadlineClient(slot) }, slot).catch(error => {
              if (!slot.aborted) throw error;
              return undefined;
            }),
            expired,
          ]);
        } finally {
          finished.abort();
        }
      };
      const transportFallback = (error: unknown) => {
        if (!signal.aborted && !isTransportFailure(error)) throw error;
        return undefined;
      };
      // Allow space for samples that duplicate the canonical tokens, WCENT or the paymaster's USDC.
      const discover = withinDeadline(() => ctx.indexer.sampleAssetAddresses(maxAdditionalTokens + configuredTokens.length + 2, signal))
        .catch(() => undefined);
      const readBalance = (token: TokenInfo) => account
        ? withinSlot(client => tokenBalance(client, token, account)).catch(() => undefined)
        : undefined;
      const priceNative = async () => {
        const fees = await withinDeadline(() => getFees(rpc)).catch(transportFallback);
        if (!fees) return undefined;
        const cost = (sample.callGasLimit + sample.verificationGasLimit + sample.preVerificationGas) * fees.maxFeePerGas;
        const balance = await readBalance(ctx.nativeToken());
        return {
          token: cfg.identity.nativeSymbol,
          method: "native (no paymaster)",
          wallet_supported: true,
          estimated_cost: `${formatUnits(cost, 18)} ${cfg.identity.nativeSymbol} (max)`,
          balance: balance !== undefined ? formatUnits(balance, 18) : undefined,
          balance_available: account ? balance !== undefined : undefined,
          sufficient: balance !== undefined ? balance >= cost : undefined,
        };
      };
      const priceTokens = async () => {
        const pricing = await withinDeadline(async () => {
          const pmCfg = await getPaymasterConfig(rpc);
          signal.throwIfAborted();
          return { pmCfg, requiredUsdc: await requiredPaymentUsdc(rpc, pmCfg, sample) };
        }).catch(transportFallback);
        const addresses = new Map<string, Address>();
        for (const address of [pricing?.pmCfg.usdcToken, cfg.manifest.contracts.wcent.address, ...configuredTokens]) {
          if (typeof address === "string" && isAddress(address) && !/^0x0{40}$/i.test(address)) addresses.set(address.toLowerCase(), getAddress(address));
        }
        // Separate four-slot queues keep pricing, balances and labels from blocking each other.
        const queued = <T>() => {
          const active = new Set<Promise<T>>();
          return async (read: () => Promise<T>) => {
            while (active.size >= 4) await Promise.race(active);
            const pending = read();
            active.add(pending);
            try { return await pending; }
            finally { active.delete(pending); }
          };
        };
        const queueBalance = queued<bigint | undefined>();
        const queueLabels = queued<TokenInfo>();
        const readPrice = async (address: Address) => {
          if (!pricing) return {};
          try {
            const priced = await withinSlot(async (scopedRpc, slotSignal) => {
              const reads = ctx.readAddressToken(address, scopedRpc.client);
              const token = await reads.token;
              slotSignal.throwIfAborted();
              const amount = await computeGasTokenAmount(scopedRpc, pricing.pmCfg, token, pricing.requiredUsdc);
              return { token, amount, withLabels: reads.withLabels };
            });
            if (!priced) return { unavailable: address };
            const balance = queueBalance(async () => readBalance(priced.token));
            const labels = queueLabels(async () => {
              if (signal.aborted) return priced.token;
              const labelSignal = AbortSignal.any([signal, AbortSignal.timeout(GAS_OPTION_LABEL_TIMEOUT_MS)]);
              return priced.withLabels(labelSignal);
            });
            return { option: { amount: priced.amount, balance, labels } };
          } catch (error) {
            return signal.aborted || isTransportFailure(error) ? { unavailable: address } : {};
          }
        };
        const queuePrice = queued<Awaited<ReturnType<typeof readPrice>>>();
        const price = (address: Address) => queuePrice(() => readPrice(address));
        const seeds = Promise.all([...addresses.values()].map(price));
        const discovery = await discover;
        const additional = discovery?.addresses.filter(address => !addresses.has(address.toLowerCase())) ?? [];
        const sampled = Promise.all(additional.slice(0, maxAdditionalTokens).map(address => price(getAddress(address))));
        const results = [...await seeds, ...await sampled];
        const pricedOptions = results.flatMap(result => result.option ? [result.option] : []);
        const temporarilyUnavailable = results.flatMap(result => result.unavailable ? [result.unavailable] : []);
        const options: Record<string, unknown>[] = await Promise.all(pricedOptions.map(async ({ labels, amount, balance: pending }) => {
          const [token, balance] = await Promise.all([labels, pending]);
          const report = screening.report();
          return report.output({
            token: displaySymbol(token, report, "token"),
            address: token.address,
            method: "Unified Token Paymaster",
            wallet_supported: walletTokens.has(token.address.toLowerCase()),
            estimated_cost: `${formatUnits(amount, token.decimals)} ${displaySymbol(token, report, "estimated_cost")}`,
            balance: balance !== undefined ? formatUnits(balance, token.decimals) : undefined,
            balance_available: account ? balance !== undefined : undefined,
            sufficient: balance !== undefined ? balance >= amount : undefined,
          });
        }));
        return { pricing, options, temporarilyUnavailable, discovery, additional };
      };
      const [native, { pricing, options, temporarilyUnavailable, discovery, additional }] =
        await Promise.all([priceNative(), priceTokens()]).finally(() => controller.abort());
      if (native) options.unshift(native);
      return ok({
        account,
        discovery_available: discovery !== undefined,
        discovery_truncated: discovery === undefined ? undefined : discovery.truncated || additional.length > maxAdditionalTokens,
        native_pricing_available: native !== undefined,
        token_pricing_available: pricing !== undefined,
        temporarily_unavailable: temporarilyUnavailable,
        note: "Estimates assume a typical single-transfer user operation. Explorer discovery samples one page. A missing token may be outside the sample. Only wallet_supported options are recognized by send_transfer, send_swap and link_agent. Policy and balance checks still apply. Other priced tokens can be used with unsigned builders.",
        options,
      });
    }),
  );

  server.registerTool(
    "get_network_status",
    {
      title: "Get network status",
      description: "Incentiv network status: chain ID, latest block, base fee, entry point, and service health (RPC, bundler, indexer).",
      inputSchema: {},
      annotations: { readOnlyHint: true },
    },
    wrap(async () => {
      const [block, fees] = await Promise.all([ctx.client.getBlock(), getFees(ctx)]);
      let bundlerOk = false;
      try {
        const entries = await bundlerRpc(ctx, "eth_supportedEntryPoints", [], AbortSignal.timeout(8000));
        bundlerOk = Array.isArray(entries) && entries.some(e =>
          typeof e === "string" && e.toLowerCase() === cfg.identity.entryPoint.address.toLowerCase());
      } catch {
        /* bundler unreachable */
      }
      let explorerOk = false;
      let latestIndexed: unknown;
      try {
        const { items } = await ctx.indexer.listBlocks({ max: 1 });
        explorerOk = items.length > 0;
        latestIndexed = (items[0] as Record<string, unknown>)?.number;
      } catch {
        /* explorer API unreachable */
      }
      return ok({
        ...networkStatusFields(cfg),
        network: cfg.identity.name,
        chain_id: cfg.identity.chainId,
        latest_block: Number(block.number),
        base_fee_per_gas: `${formatUnits(block.baseFeePerGas ?? 0n, 9)} gwei`,
        suggested_max_fee_per_gas: `${formatUnits(fees.maxFeePerGas, 9)} gwei`,
        entry_point: cfg.identity.entryPoint.address,
        services: {
          rpc: { url: publicServiceUrl(cfg.endpoints.rpcUrls[0]), ok: true },
          bundler: { url: publicServiceUrl(cfg.endpoints.bundlerUrl), ok: bundlerOk },
          explorer_api: { url: publicServiceUrl(cfg.endpoints.explorerApiUrl), ok: explorerOk, latest_indexed_block: latestIndexed },
        },
        explorer: cfg.endpoints.explorerUrl,
      });
    }),
  );

  // Explorer
  server.registerTool(
    "get_transaction",
    {
      title: "Get transaction",
      description: "Look up a transaction by hash, including up to 100 user operations and 100 token transfers. Check user_operations_available and transfers_available before interpreting empty lists, and user_operations_truncated and transfers_truncated for additional results.",
      inputSchema: { hash: z.string().describe("Transaction hash (0x...)") },
      annotations: { readOnlyHint: true },
    },
    wrap(async (args: { hash: string }) => {
      const [tx, userops, transfers] = await Promise.all([
        ctx.indexer.getTransaction(args.hash),
        ctx.indexer.transactionUserOperations(args.hash).catch(() => undefined),
        ctx.indexer.transactionTransfers(args.hash).catch(() => undefined),
      ]);
      return ok({
        transaction: screenTx(tx),
        user_operations: userops?.items.map(screenOpSummary) ?? [],
        user_operations_available: !!userops,
        user_operations_truncated: userops?.truncated,
        transfers: transfers?.items.map(screenTransfer) ?? [],
        transfers_available: !!transfers,
        transfers_truncated: transfers?.truncated,
        explorer: ctx.explorerTx(args.hash),
      });
    }),
  );

  server.registerTool(
    "get_user_operation",
    {
      title: "Get user operation",
      description: "Look up an Incentiv user operation (AA transaction) by its hash, including token transfers between its EntryPoint log boundaries. If attribution fails, bundle_transfers covers the whole transaction.",
      inputSchema: { hash: z.string().describe("User operation hash (0x...)") },
      annotations: { readOnlyHint: true },
    },
    wrap(async (args: { hash: string }) => {
      const op = await ctx.indexer.getUserOperation(args.hash);
      const summary = { user_operation: screenOp(op), explorer: ctx.explorerOp(args.hash) };
      const tx = op.transactionHash;
      if (typeof tx !== "string" || !/^0x[0-9a-f]{64}$/i.test(tx)) return ok({ ...summary, transfer_scope: "unavailable" });
      const [page, receipt] = await Promise.all([
        ctx.indexer.transactionTransfers(tx).catch(() => undefined),
        ctx.client.getTransactionReceipt({ hash: tx as Hex }).catch(() => undefined),
      ]);
      if (!page) return ok({ ...summary, transfer_scope: "unavailable" });
      const transfers = page.items.map(screenTransfer);
      const range = receipt && receipt.transactionHash.toLowerCase() === tx.toLowerCase()
        ? operationLogRange(receipt, cfg.identity.entryPoint.address, args.hash) : undefined;
      const result = { ...summary, transfers_truncated: page.truncated };
      if (!range || page.items.some(item => item.logIndex === undefined ||
        typeof item.transactionHash !== "string" || item.transactionHash.toLowerCase() !== tx.toLowerCase() ||
        (item.blockHash != null && (typeof item.blockHash !== "string" || item.blockHash.toLowerCase() !== receipt?.blockHash?.toLowerCase())) ||
        (item.blockNumber !== undefined && String(item.blockNumber) !== String(receipt?.blockNumber)))) {
        return ok({ ...result, transfer_scope: "bundle", bundle_transfers: transfers });
      }
      return ok({ ...result, transfer_scope: "operation", transfers: transfers.filter((_, i) => {
        const index = page.items[i].logIndex!;
        return range.start < index && index < range.end;
      }) });
    }),
  );

  server.registerTool(
    "get_block",
    {
      title: "Get block",
      description: "Look up a block by number or hash; optionally include up to 50 transactions. Check transactions_available and transactions_truncated.",
      inputSchema: {
        block: z.string().describe("Block number or 0x hash (or 'latest')"),
        include_transactions: z.boolean().optional(),
      },
      annotations: { readOnlyHint: true },
    },
    wrap(async (args: { block: string; include_transactions?: boolean }) => {
      let id = args.block;
      if (id === "latest") {
        const { items } = await ctx.indexer.listBlocks({ max: 1 });
        id = String((items[0] as Record<string, unknown>)?.number ?? "");
      }
      const block = await ctx.indexer.getBlock(id);
      if (!args.include_transactions) return ok({ block });
      // Keep the list on the same block even if the canonical chain changes between reads.
      const page = await ctx.indexer.blockTransactions(typeof block.hash === "string" && /^0x[0-9a-f]{64}$/i.test(block.hash) ? block.hash : id).catch(() => undefined);
      return ok({
        block, transactions: page?.items.map(screenTx) ?? [],
        transactions_available: !!page, transactions_truncated: page?.truncated,
      });
    }),
  );

  server.registerTool(
    "search",
    {
      title: "Search Incentiv",
      description: "Search the Incentiv explorer for a block, transaction, user operation, address, or token. A token symbol that several contracts share returns kind `ambiguous_token` with candidate addresses, and one that cannot be checked returns `unverified_token`; confirm the token's address with the user before using either.",
      inputSchema: {
        query: z.string().describe("Hash, address, block number, or token symbol"),
        type: z.enum(["block", "transaction", "userOperation"]).optional().describe("Restrict lookup to one kind"),
      },
      annotations: { readOnlyHint: true },
    },
    wrap(async (args: { query: string; type?: string }) => {
      const q = args.query.trim();
      const want = (k: string) => !args.type || args.type === k;

      if (args.type && !/^0x[0-9a-fA-F]{64}$/.test(q) && !(args.type === "block" && /^\d+$/.test(q))) {
        return err("A restricted search requires a 32-byte hash or, for a block, a block number.");
      }

      // Classify an address by its code and the token registry.
      if (isAddress(q)) {
        const [code, token] = await Promise.all([
          ctx.client.getCode({ address: getAddress(q) }),
          ctx.resolveToken(q).catch(() => undefined),
        ]);
        return ok({
          kind: code && code !== "0x" ? "contract" : "account",
          address: getAddress(q),
          token: token && token.symbol !== "?" ? screenToken(token) : undefined,
          explorer: ctx.explorerAddress(q),
        });
      }

      // A failed lookup does not rule out a match. Still try the remaining kinds, since
      // the account abstraction service and the main explorer can fail independently.
      let incomplete = false;
      async function lookup<T extends { hash: unknown }>(read: () => Promise<T>): Promise<T | undefined> {
        try {
          const result = await read();
          if (/^\d+$/.test(q) && (!("number" in result) || String(result.number) !== q.replace(/^0+(?=\d)/, ""))) {
            incomplete = true;
            return;
          }
          if (typeof result.hash === "string" && /^0x[0-9a-f]{64}$/i.test(result.hash)
            && (!q.startsWith("0x") || result.hash.toLowerCase() === q.toLowerCase())) return result;
          incomplete = true;
        } catch (error) {
          if (!(error instanceof ExplorerNotFound)) incomplete = true;
        }
      }
      const noMatch = () => incomplete
        ? err("Explorer search was incomplete. Retry before assuming there is no match.")
        : ok({ kind: "none", note: "No match in the requested explorer categories." });

      // A 32-byte hash may be a user operation, transaction, or block hash.
      if (/^0x[0-9a-fA-F]{64}$/.test(q)) {
        if (want("userOperation")) {
          const op = await lookup(() => ctx.indexer.getUserOperation(q));
          if (op?.hash) return ok({ kind: "userOperation", user_operation: screenOp(op), explorer: ctx.explorerOp(q) });
        }
        if (want("transaction")) {
          const tx = await lookup(() => ctx.indexer.getTransaction(q));
          if (tx?.hash) return ok({ kind: "transaction", transaction: screenTx(tx), explorer: ctx.explorerTx(q) });
        }
        if (want("block")) {
          const block = await lookup(() => ctx.indexer.getBlock(q));
          if (block?.hash) return ok({ kind: "block", block });
        }
        return noMatch();
      }

      // All digits: a block number.
      if (/^\d+$/.test(q) && want("block")) {
        const block = await lookup(() => ctx.indexer.getBlock(q));
        if (block?.hash) return ok({ kind: "block", block });
        return noMatch();
      }

      // Otherwise a token symbol.
      let symbolError: TokenSymbolError | undefined;
      const token = await ctx.resolveToken(q).catch(e => {
        // Any other failure, such as an RPC outage, does not show that nothing matches.
        if (!(e instanceof TokenSymbolError)) throw e;
        if (e.reason !== "unknown") symbolError = e;
        return undefined;
      });
      // The symbol is shared by several contracts, or the lookup could not verify one: say so rather than report it missing.
      if (symbolError) {
        return ok({
          kind: symbolError.reason === "ambiguous" ? "ambiguous_token" : "unverified_token",
          candidates: symbolError.candidates.length ? symbolError.candidates : undefined,
          note: symbolError.message,
        });
      }
      if (token) return ok({ kind: "token", token: token.address === NATIVE ? token : screenToken(token) });
      return ok({ kind: "none", results: [], note: "Nothing on Incentiv matches this query (checked user operations, transactions, blocks, tokens)." });
    }),
  );

  // Build and broadcast. Build tools return an unsigned transaction and the
  // hash to sign; the caller signs it and submits it through a broadcast tool.

  const gasTokenParam = z
    .string()
    .optional()
    .describe(`Token to pay gas with (symbol or address) via the Unified Token Paymaster. Default: native ${cfg.identity.nativeSymbol}.`);

  const ownerParam = z
    .string()
    .optional()
    .describe(
      "Owner EOA of the account. Required only if the account is not deployed yet — the operation then also creates it (deploy on first use).",
    );

  const saltParam = z
    .string()
    .optional()
    .describe("CREATE2 salt used to derive the account (default 0). Must match what get_smart_account used.");

  const userOpObject = z
    .object({
      sender: z.string(),
      nonce: z.string(),
      callData: z.string(),
      callGasLimit: z.string(),
      verificationGasLimit: z.string(),
      preVerificationGas: z.string(),
      maxFeePerGas: z.string(),
      maxPriorityFeePerGas: z.string(),
      signature: z.string().optional(),
      factory: z.string().optional(),
      factoryData: z.string().optional(),
      paymaster: z.string().optional(),
      paymasterVerificationGasLimit: z.string().optional(),
      paymasterPostOpGasLimit: z.string().optional(),
      paymasterData: z.string().optional(),
    })
    .passthrough();

  const SIGNING_NOTE =
    "Sign `sign_hash` as an EIP-191 personal message (personal_sign / eth_sign of the 32-byte hash) with the OWNER key of `user_operation.sender`, put the 65-byte signature into `user_operation.signature`, then call broadcast_user_operation.";

  const buildOpResponse = async (
    account: Address,
    calls: Call[],
    gasToken: TokenInfo | undefined,
    extra: Record<string, unknown>,
    report: WormholeReport,
    deploy?: { owner?: Address; salt?: bigint },
    nextStep = SIGNING_NOTE,
  ): Promise<ToolResult> => {
    let prepared;
    try {
      prepared = await buildUserOpUnsigned(ctx, { account, calls, gasToken, ...deploy });
    } catch (e) {
      return err(`Could not build the operation: ${describeEstimationError(e)}`);
    }
    const gate = await gateCheck(ctx, prepared.op.sender, prepared.op.callData, screening);
    const deploysAccount = !!prepared.op.factory;
    return ok(report.output({
      ...extra,
      account,
      execution: "Incentiv smart account (ERC-4337 v0.7 user operation)",
      deploys_account: deploysAccount || undefined,
      deployment_note: deploysAccount
        ? "This account is not deployed yet — signing and broadcasting this operation creates it. Its gas is included in the quote below."
        : undefined,
      transfer_gate: gate,
      gas_payment: prepared.gasToken
        ? `${formatUnits(prepared.gasToken.tokenAmount, prepared.gasToken.token.decimals)} ${displaySymbol(prepared.gasToken.token, report, "gas_payment")} (via Unified Token Paymaster)`
        : `native ${cfg.identity.nativeSymbol}`,
      max_gas_cost: `${formatUnits(prepared.maxGasCostWei, 18)} ${cfg.identity.nativeSymbol}`,
      user_operation: userOpToJson(prepared.op),
      sign_hash: prepared.userOpHash,
      signing_scheme: "EIP-191 personal_sign over sign_hash by the account owner key",
      next_step: nextStep,
    }));
  };

  server.registerTool(
    "build_transfer",
    {
      title: "Build a transfer (unsigned)",
      description:
        "Construct an UNSIGNED Incentiv user operation that transfers a token from a smart account. Returns the operation, a compliance (TransferGate) check, the gas quote, and the hash to sign. The caller signs it client-side with their own key and submits it via broadcast_user_operation. This build tool never accesses wallet keys.",
      inputSchema: {
        account: z.string().describe("The sender smart account (0x...)"),
        token: z.string().describe(`Token to send: symbol, 0x address, or ${cfg.identity.nativeSymbol} for native`),
        to: z.string().describe("Recipient address (0x...)"),
        amount: z.string().describe('Human amount to send, e.g. "10.5"'),
        gas_token: gasTokenParam,
        owner: ownerParam,
        salt: saltParam,
      },
      annotations: { readOnlyHint: true },
    },
    wrap(async (args: TransferArgs) => {
      const t = await buildTransferCalls(ctx, args);
      const balance = await tokenBalance(ctx, t.token, t.account);
      const report = screening.report();
      const warnings: string[] = [];
      if (balance < t.raw)
        warnings.push(
          `Account ${displaySymbol(t.token, report, "warnings[0]")} balance is ${formatUnits(balance, t.token.decimals)}, below the ${formatUnits(t.raw, t.token.decimals)} being sent — fund it before broadcasting.`,
        );
      return buildOpResponse(
        t.account,
        t.calls,
        t.gasToken,
        {
          action: "TRANSFER",
          to: t.to,
          amount: `${formatUnits(t.raw, t.token.decimals)} ${tokenLabel(t.token, displaySymbol(t.token, report, "amount"))}`,
          warnings: warnings.length ? warnings : undefined,
        },
        report,
        deployArgs(ctx, args),
      );
    }),
  );

  server.registerTool(
    "build_swap",
    {
      title: "Build a swap (unsigned)",
      description:
        "Construct an UNSIGNED Incentiv user operation that swaps tokens on the native DEX from a smart account. Returns the operation, quote, minimum received for the slippage, a compliance check, the gas quote, and the hash to sign. The caller signs client-side and submits via broadcast_user_operation. This build tool never accesses wallet keys.",
      inputSchema: {
        account: z.string().describe("The sender smart account (0x...)"),
        token_in: z.string().describe("Token to sell: symbol, 0x address, or CENT for native"),
        token_out: z.string().describe("Token to buy: symbol, 0x address, or CENT for native"),
        amount_in: z.string().describe('Human amount of token_in to sell, e.g. "1.5"'),
        slippage_bps: z.number().int().min(0).max(5000).optional().describe("Max slippage in basis points (default 100 = 1%)"),
        fee_tier: z.number().int().optional().describe("Pool fee tier (default 3000 = 0.3%)"),
        gas_token: gasTokenParam,
        owner: ownerParam,
        salt: saltParam,
      },
      annotations: { readOnlyHint: true },
    },
    wrap(async (args: SwapArgs) => {
      const report = screening.report();
      const s = await buildSwapPlan(ctx, args, token => displaySymbol(token, report, "route"));
      if (s.error !== undefined) return err(publicErrorMessage(s.error), report);
      const balance = await tokenBalance(ctx, s.tokenIn, s.account);
      const warnings: string[] = [];
      if (balance < s.amountIn)
        warnings.push(
          `Account ${displaySymbol(s.tokenIn, report, "warnings[0]")} balance is ${formatUnits(balance, s.tokenIn.decimals)}, below the ${formatUnits(s.amountIn, s.tokenIn.decimals)} being swapped — fund it before broadcasting.`,
        );
      return buildOpResponse(
        s.account,
        s.calls,
        s.gasToken,
        {
          action: "SWAP",
          sell: `${formatUnits(s.amountIn, s.tokenIn.decimals)} ${tokenLabel(s.tokenIn, displaySymbol(s.tokenIn, report, "sell"))}`,
          receive_estimate: `${formatUnits(s.amountOut, s.tokenOut.decimals)} ${tokenLabel(s.tokenOut, displaySymbol(s.tokenOut, report, "receive_estimate"))}`,
          minimum_received: `${formatUnits(s.minOut, s.tokenOut.decimals)} ${displaySymbol(s.tokenOut, report, "minimum_received")} (slippage ${Number(s.slippageBps) / 100}%)`,
          route: s.route.description,
          swap_deadline: s.deadline,
          swap_deadline_utc: s.deadline === undefined ? undefined : new Date(s.deadline * 1000).toISOString(),
          warnings: warnings.length ? warnings : undefined,
        },
        report,
        deployArgs(ctx, args),
        s.deadline === undefined ? SIGNING_NOTE : `${SIGNING_NOTE} The swap must be included before swap_deadline (${new Date(s.deadline * 1000).toISOString()}, ${SWAP_DEADLINE_SECONDS / 60} minutes after this build): after it the router reverts the swap ("Transaction too old") and the gas is still charged. If it has passed, build the swap again.`,
      );
    }),
  );

  server.registerTool(
    "broadcast_user_operation",
    {
      title: "Broadcast a signed user operation",
      description:
        "Submit a client-signed Incentiv user operation to the bundler. Pass the `user_operation` object returned by build_transfer/build_swap with its `signature` field filled in (or pass `signature` separately). Executes on-chain.",
      inputSchema: {
        user_operation: userOpObject.describe("The user_operation object from build_transfer/build_swap, with signature filled in"),
        signature: z.string().optional().describe("The signature, if not already set inside user_operation"),
        wait: z.boolean().optional().describe("Wait for the receipt (default true)"),
      },
      annotations: { readOnlyHint: false, destructiveHint: true },
    },
    wrap(async (args: { user_operation: Record<string, unknown>; signature?: string; wait?: boolean }, requestSignal) => {
      const deadline = performance.now() + BROADCAST_TIMEOUT_MS;
      const raw = { ...args.user_operation };
      if (args.signature) raw.signature = args.signature;
      const op = userOpFromJson(raw);
      // Refused locally before the bundler is contacted, so it is not reported as a bundler refusal of a possible retry.
      if (!op.signature || op.signature === "0x") return { ...ok("user_operation has no signature. Sign sign_hash client-side first."), isError: true };
      const userOpHash = computeUserOpHash(op, cfg.identity.entryPoint.address, cfg.identity.chainId);
      let returnedHash;
      try {
        returnedHash = await withBroadcastDeadline(signal => broadcastUserOp(ctx, op, signal), deadline - performance.now(), requestSignal);
      } catch (e) {
        if (e instanceof BundlerUnavailableError) {
          // The warning and hash are local. Only the bundler's own error text below needs screening.
          return { ...ok(`The bundler did not confirm submission. The operation may already have been submitted. Check ${userOpHash} before retrying.`), isError: true };
        }
        // A retry of an operation whose earlier send landed or is pending is refused too (AA25 invalid nonce, or a
        // replacement refusal for the same sender and nonce). The hash and caveat are local, so they stay visible
        // when screening withholds the bundler's text, and the agent checks before rebuilding with a new nonce.
        return { ...ok(screening.fields({
          status: "Bundler rejected the operation",
          user_op_hash: userOpHash,
          explorer: ctx.explorerOp(userOpHash),
          bundler_error: describeEstimationError(e),
          next_step: "The bundler refused this attempt. If this same signed operation was sent before, that earlier send may already be pending or included, which is why a retry is refused (for example AA25 invalid account nonce, or replacement underpriced). Check user_op_hash with get_user_operation before rebuilding: a rebuilt operation takes a new nonce and would execute as well. Otherwise fix the cause and build the operation again.",
        }, ["bundler_error"])), isError: true };
      }
      if (returnedHash === undefined) {
        return { ...ok(`Submission was not acknowledged. Check ${userOpHash} before retrying.`), isError: true };
      }
      if (typeof returnedHash !== "string" || !/^0x[0-9a-fA-F]{64}$/.test(returnedHash) || returnedHash.toLowerCase() !== userOpHash.toLowerCase()) {
        return { ...ok(`The bundler returned an unexpected operation hash. It may still have submitted the operation. Check ${userOpHash} before retrying.`), isError: true };
      }
      const receipt = args.wait === false ? undefined : await waitForUserOp(ctx, op, userOpHash, deadline - performance.now(), requestSignal);
      return ok({
        action: "USER OPERATION BROADCAST",
        user_op_hash: userOpHash,
        status: receipt ? (receipt.success ? "confirmed" : "failed") : "submitted (confirmation pending — check the explorer)",
        transaction_hash: receipt?.transactionHash,
        explorer: ctx.explorerOp(userOpHash),
      });
    }),
  );

  server.registerTool(
    "build_transaction",
    {
      title: "Build a plain transaction (unsigned)",
      description:
        "Construct an UNSIGNED EIP-1559 transaction for a plain EOA (nonce, gas, fees, chainId all filled). The nonce comes after transactions pending at the RPC, so it queues behind a stuck transaction and does not replace it. Returns it for the caller to sign with their own key and submit via broadcast_transaction. Native CENT gas only; no paymaster or batching. Use build_transfer/build_swap for smart-account (paymaster/batched) operations.",
      inputSchema: {
        from: z.string().describe("Sender EOA address (0x...)"),
        to: z.string().describe("Target address (0x...)"),
        value: z.string().optional().describe(`Native ${cfg.identity.nativeSymbol} amount to send, human units (default 0)`),
        data: z.string().optional().describe("Calldata hex (default 0x)"),
      },
      annotations: { readOnlyHint: true },
    },
    wrap(async (args: { from: string; to: string; value?: string; data?: string }) => {
      const from = ctx.resolveAccount(args.from);
      if (!isAddress(args.to)) throw new Error(`Not a valid address: ${args.to}`);
      const value = parseAmount(args.value ?? "0", 18, true);
      const data = args.data ?? "0x";
      if (!/^0x(?:[0-9a-fA-F]{2})*$/.test(data)) throw new Error("Calldata must be 0x-prefixed hex with two digits per byte");
      const tx = await buildUnsignedTx(ctx, from, { to: getAddress(args.to), value, data: data as Hex });
      return ok({
        action: "TRANSACTION",
        unsigned_transaction: tx,
        next_step: "Sign this EIP-1559 transaction with the `from` key, then submit the raw signed tx via broadcast_transaction.",
      });
    }),
  );

  // Bridge
  server.registerTool(
    "get_bridge_routes",
    {
      title: "List Incentiv Bridge routes",
      description:
        "Which tokens the official Incentiv Bridge (Hyperlane warp routes) moves, between which chains, with optional live interchain gas quotes. Use this before build_bridge_transfer.",
      inputSchema: {
        token: z.string().optional().describe("Filter by token symbol, e.g. USDC"),
        chain: z.string().optional().describe("Filter by remote chain, e.g. base"),
        include_gas: z.boolean().optional().describe("Request live interchain gas quotes (default false)"),
      },
      annotations: { readOnlyHint: true },
    },
    wrap(async (args: { token?: string; chain?: string; include_gas?: boolean }) => {
      let rows = ROUTES;
      const tokenFilter = args.token?.trim().toUpperCase();
      const chainFilter = args.chain?.trim().toLowerCase();
      if (tokenFilter) rows = rows.filter((r) => r.token === tokenFilter);
      if (chainFilter) rows = rows.filter((r) => r.chain === chainFilter);

      const quoteChains = args.include_gas && rows.length
        ? ["incentiv", ...new Set(rows.filter(route => !route.inboundNote).map(route => route.chain))] : [];
      const deadline = quoteChains.length ? AbortSignal.timeout(8_000) : undefined;
      const checks = new Map(quoteChains.map(chain => [chain, (async () => {
        const local = chain === "incentiv";
        try {
          await verifyNetwork(cfg, undefined, local ? "local" : { remoteChain: chain, includeLocal: false }, deadline);
          const url = local ? cfg.endpoints.rpcUrls[0] : cfg.endpoints.remoteChains[chain].rpcUrls[0];
          return { client: createPublicClient({ transport: http(url, { fetchOptions: { redirect: "error", signal: deadline }, retryCount: 0 }) }) };
        } catch (error) {
          return error instanceof NetworkError && error.pinMismatch ? { mismatch: { chain, reason: error.message } } : {};
        }
      })()]));
      const quote = async (chain: string, router: Address, domain: number, symbol: string) => {
        const client = (await checks.get(chain))?.client;
        if (client && !deadline?.aborted) try {
          const value = await client.readContract({ address: router, abi: warpAbi, functionName: "quoteGasPayment", args: [domain] });
          return `${formatUnits(value, 18)} ${symbol}`;
        } catch { /* This direction's live quote is unavailable. */ }
        return "unavailable";
      };
      const routes = await Promise.all(
        rows.map(async (r) => {
          const chain = REMOTE_CHAINS[r.chain];
          const [intoIncentiv, outOfIncentiv] = await Promise.all([
            args.include_gas && !r.inboundNote ? quote(r.chain, r.remoteRouter, INCENTIV_DOMAIN, chain.nativeSymbol) : undefined,
            args.include_gas ? quote("incentiv", r.localRouter, chain.domain, cfg.identity.nativeSymbol) : undefined,
          ]);

          return {
            token: r.token,
            chain: r.chain,
            chain_id: chain.chainId,
            decimals: r.decimals,
            incentiv_token: r.incentivToken,
            remote_token: r.remoteToken,
            remote_router: r.remoteRouter,
            interchain_gas_into_incentiv: intoIncentiv,
            interchain_gas_out_of_incentiv: outOfIncentiv,
            unavailable: r.inboundNote,
          };
        }),
      );
      const unverified = (await Promise.all(checks.values())).flatMap(result => result.mismatch ? [result.mismatch] : []);
      return ok({
        bridge: "Incentiv Bridge (Hyperlane warp routes)",
        routes,
        network_unverified: unverified.length ? unverified : undefined,
        note: NON_EVM_NOTE,
        how: "build_bridge_transfer constructs the unsigned transaction(s); you sign them and submit with broadcast_transaction (pass the same `chain`).",
      });
    }),
  );

  server.registerTool(
    "build_bridge_transfer",
    {
      title: "Build a bridge transfer (unsigned)",
      description:
        "Build unsigned transactions to bridge a token into Incentiv. Sign on the source chain and verify each step succeeds before sending the next (optional allowance reset and approval, then transferRemote). Use build_bridge_transfer_out for a UserOperation from an Incentiv smart account.",
      inputSchema: {
        token: z.string().describe("Token symbol to bridge, e.g. USDC"),
        from_chain: z.string().describe('Source chain: "incentiv", or a remote chain such as "base", "ethereum", "arbitrum", "optimism"'),
        amount: z.string().describe('Human amount to bridge, e.g. "25"'),
        sender: z.string().describe("The address sending on the source chain (0x...)"),
        recipient: z.string().optional().describe("Destination address (0x...). Defaults to the sender address."),
      },
      annotations: { readOnlyHint: true },
    },
    wrap(async (args: { token: string; from_chain: string; amount: string; sender: string; recipient?: string }) => {
      const sender = ctx.resolveAccount(args.sender);
      const recipient = transferRecipient(args.recipient ?? args.sender);
      const from = args.from_chain.trim().toLowerCase();
      if (from === "incentiv") {
        return err(
          "This tool bridges INTO Incentiv from a remote chain. To bridge out of Incentiv, use build_bridge_transfer_out (it builds a user operation from your smart account).",
        );
      }

      const route = findRoute(cfg, args.token, from);
      const raw = parseAmount(args.amount, route.decimals);
      const chain = REMOTE_CHAINS[route.chain];
      await verifyNetwork(cfg, undefined, { remoteChain: route.chain, includeLocal: true });

      const { steps, gasPayment, balance, allowance } = await buildInboundBridge(cfg, route, sender, recipient, raw);
      const warnings: string[] = [];
      if (balance < raw)
        warnings.push(`Sender holds ${formatUnits(balance, route.decimals)} ${route.token} on ${chain.name}, less than the ${args.amount} being bridged.`);

      return ok({
        action: "BRIDGE INTO INCENTIV",
        token: route.token,
        amount: `${formatUnits(raw, route.decimals)} ${route.token}`,
        from: `${chain.name} (chain ${chain.chainId})`,
        to: `Incentiv (chain ${cfg.identity.chainId})`,
        sender,
        recipient,
        recipient_note:
          "The recipient may be an Incentiv smart account that is not deployed yet — its address can receive funds before it exists.",
        interchain_gas: `${formatUnits(gasPayment, 18)} ${chain.nativeSymbol} (attached to the transferRemote call)`,
        current_allowance: formatUnits(allowance, route.decimals),
        unsigned_transactions: steps,
        warnings: warnings.length ? warnings : undefined,
        next_step: `Sign each transaction in order with the ${sender} key on ${chain.name} and submit it via broadcast_transaction with chain="${route.chain}". Verify that the intended transaction succeeded before signing and sending the next. Then poll get_bridge_status.`,
      });
    }),
  );

  server.registerTool(
    "build_bridge_transfer_out",
    {
      title: "Build a bridge transfer out of Incentiv (unsigned)",
      description:
        "Construct an UNSIGNED Incentiv user operation that bridges a token from an Incentiv smart account to a remote chain over the official Incentiv Bridge. Returns the operation and the hash to sign, like build_transfer.",
      inputSchema: {
        account: z.string().describe("The sending Incentiv smart account (0x...)"),
        token: z.string().describe("Token symbol to bridge, e.g. USDC"),
        to_chain: z.string().describe('Destination chain, e.g. "base", "ethereum", "arbitrum", "optimism"'),
        amount: z.string().describe('Human amount to bridge, e.g. "25"'),
        recipient: z.string().describe("Address you control on the destination chain (0x...). An Incentiv smart-account address may not be controlled there."),
        gas_token: gasTokenParam,
        owner: ownerParam,
        salt: saltParam,
      },
      annotations: { readOnlyHint: true },
    },
    wrap(async (args: {
      account: string; token: string; to_chain: string; amount: string;
      recipient: string; gas_token?: string; owner?: string; salt?: string;
    }) => {
      const account = ctx.resolveAccount(args.account);
      const recipient = transferRecipient(args.recipient);
      const route = findRoute(cfg, args.token, args.to_chain);
      const raw = parseAmount(args.amount, route.decimals);
      const chain = REMOTE_CHAINS[route.chain];
      await verifyNetwork(cfg, undefined, { remoteChain: route.chain, includeLocal: true });

      const { to, value, data, gasPayment } = await buildOutboundBridge(ctx, route, recipient, raw);
      const gasToken = args.gas_token ? await ctx.resolveToken(args.gas_token) : undefined;

      const isNative = route.incentivStandard === "native";
      const nativeBal = await ctx.client.getBalance({ address: account });
      // A native route bridges the native balance itself.
      const tokenBal = isNative
        ? nativeBal
        : await ctx.client.readContract({ address: route.incentivToken, abi: erc20Abi, functionName: "balanceOf", args: [account] });
      const warnings: string[] = [];
      if (tokenBal < raw)
        warnings.push(`Account holds ${formatUnits(tokenBal, route.decimals)} ${route.token}, less than the ${args.amount} being bridged.`);
      // The interchain gas rides as msg.value, which a paymaster cannot cover.
      if (nativeBal < value) {
        return err(
          `Bridging ${route.token} out of Incentiv attaches ${formatUnits(value, 18)} ${cfg.identity.nativeSymbol} to the call` +
            (isNative
              ? ` (${formatUnits(raw, 18)} being bridged + ${formatUnits(gasPayment, 18)} Hyperlane interchain gas)`
              : ` as Hyperlane interchain gas`) +
            `, but ${account} holds ${formatUnits(nativeBal, 18)} ${cfg.identity.nativeSymbol}. ` +
            `This ${cfg.identity.nativeSymbol} is required even when gas_token pays the transaction fee — a paymaster can sponsor the fee, not the value the call carries. Fund the account with at least ${formatUnits(value, 18)} ${cfg.identity.nativeSymbol} and retry.`,
        );
      }

      return buildOpResponse(
        account,
        [{ to, value, data }],
        gasToken,
        {
          action: "BRIDGE OUT OF INCENTIV",
          token: route.token,
          amount: `${formatUnits(raw, route.decimals)} ${route.token}`,
          to_chain: `${chain.name} (chain ${chain.chainId})`,
          recipient,
          interchain_gas: `${formatUnits(gasPayment, 18)} ${cfg.identity.nativeSymbol}`,
          warnings: warnings.length ? warnings : undefined,
        },
        screening.report(),
        deployArgs(ctx, args),
      );
    }),
  );

  server.registerTool(
    "get_bridge_status",
    {
      title: "Check bridge delivery",
      description:
        "Check whether a bridged message has been delivered on the destination chain, using the Hyperlane message id emitted by the transferRemote transaction.",
      inputSchema: {
        message_id: z.string().describe("The Hyperlane message id (0x..., 32 bytes) returned by transferRemote"),
        destination: z.string().describe('Destination chain: "incentiv", or a remote chain such as "base"'),
      },
      annotations: { readOnlyHint: true },
    },
    wrap(async (args: { message_id: string; destination: string }) => {
      const dest = args.destination.trim().toLowerCase();
      if (dest !== "incentiv" && !Object.hasOwn(REMOTE_CHAINS, dest)) return err("Unknown bridge destination");
      await verifyNetwork(cfg, undefined, dest === "incentiv" ? "local" : { remoteChain: dest, includeLocal: false });
      const r = await checkDelivered(args.message_id as Hex, dest, ctx);
      return ok({
        message_id: args.message_id,
        destination: r.chain,
        delivered: r.delivered,
        mailbox: r.mailbox,
        status: r.delivered
          ? "Delivered — the funds have arrived on the destination chain."
          : "Not delivered yet. Hyperlane relayers usually take a few minutes; re-check shortly.",
      });
    }),
  );

  server.registerTool(
    "broadcast_transaction",
    {
      title: "Broadcast a signed transaction",
      description: "Submit a client-signed raw transaction (0x...) to Incentiv via eth_sendRawTransaction. Executes on-chain.",
      inputSchema: {
        signed_transaction: z.string().describe("The raw signed transaction hex (0x...)"),
        chain: z.string().optional().describe('Chain to broadcast on: "incentiv" (default), or a bridge source chain such as "base"'),
        wait: z.boolean().optional().describe("Wait for the receipt (default true)"),
      },
      annotations: { readOnlyHint: false, destructiveHint: true },
    },
    wrap(async (args: { signed_transaction: string; chain?: string; wait?: boolean }, requestSignal) => {
      const chainName = (args.chain ?? "incentiv").trim().toLowerCase();
      const remote = Object.hasOwn(REMOTE_CHAINS, chainName) ? REMOTE_CHAINS[chainName] : undefined;
      if (chainName !== "incentiv" && !remote) {
        return err(`Unknown chain "${args.chain}". Use "incentiv" or one of: ${Object.keys(REMOTE_CHAINS).join(", ")}.`);
      }
      // The node would refuse these bytes before decoding them, so refuse them without sending.
      // The text is fixed and holds no input, so it needs no screening and stays visible without it.
      if (!isRawTransactionHex(args.signed_transaction)) {
        return { ...ok("Broadcast rejected: signed_transaction must be 0x-prefixed hex of whole bytes."), isError: true };
      }
      const signed = signedTransactionDetails(args.signed_transaction);
      const expected = signed?.hash;
      const explorerTx = (hash: Hex) => remote ? remote.explorerTx(hash) : ctx.explorerTx(hash);
      // A transaction with a chain ID can be mined only on that chain, and a node of another chain may still answer with
      // its hash, so bytes signed for another chain are never sent. An earlier send of them may have been mined where they
      // were signed, so the reply names that chain, and links it only when exactly one configured network has its ID.
      const selectedChainId = remote ? remote.chainId : cfg.identity.chainId;
      if (signed?.chainId !== undefined && signed.chainId !== selectedChainId) {
        const signedOn = signed.chainId;
        const matches: [string, (hash: Hex) => string][] = [
          ...(signedOn === cfg.identity.chainId ? [["incentiv", (hash: Hex) => ctx.explorerTx(hash)] as [string, (hash: Hex) => string]] : []),
          ...Object.entries(REMOTE_CHAINS).filter(([, chain]) => chain.chainId === signedOn).map(([name, chain]): [string, (hash: Hex) => string] => [name, chain.explorerTx]),
        ];
        const only = matches.length === 1 ? matches[0] : undefined;
        const where = `chain ${signedOn}`;
        return { ...ok({
          status: "Wrong chain: nothing was sent",
          signed_chain_id: signedOn,
          selected_chain: `${remote ? remote.name : cfg.identity.name} (chain ${selectedChainId})`,
          transaction_hash: signed.hash,
          explorer: only?.[1](signed.hash),
          next_step: `These bytes were signed for ${where}, so this server did not send them to the selected chain. If they were sent before, check the transaction hash on ${where} first. ` + (only
            ? `To send them, call broadcast_transaction with chain "${only[0]}".`
            : matches.length
              ? `More than one configured network has ${where}, so this server cannot tell which one to use; send them with a client for that chain.`
              : `No configured network has ${where}; send them with a client for that chain.`),
        }), isError: true };
      }
      let attempted = false;
      let rpcError: string | undefined;
      /** Set when the node explicitly refused this attempt. An earlier send of the same bytes may still be mined. */
      let rejected = false;
      let hash: Hex | undefined;
      /** A mined receipt of this transaction, or of the replacement viem saw. */
      const settle = (receipt: TransactionReceipt, sent: Hex, replacedBy?: Hex) => {
        const mined = typeof receipt.blockNumber === "bigint"
          && typeof receipt.blockHash === "string" && /^0x[0-9a-f]{64}$/i.test(receipt.blockHash)
          && (receipt.status === "success" || receipt.status === "reverted");
        const receiptHash = mined && typeof receipt.transactionHash === "string" ? receipt.transactionHash.toLowerCase() : undefined;
        if (!receiptHash) return undefined;
        if (receiptHash === sent.toLowerCase()) return { confirmed: receipt, replacement: undefined };
        if (replacedBy && /^0x[0-9a-f]{64}$/i.test(replacedBy) && receiptHash === replacedBy.toLowerCase()) return { confirmed: undefined, replacement: receipt };
        return undefined;
      };
      const settlement = await withBroadcastDeadline(async signal => {
        if (remote) await verifyNetwork(cfg, undefined, { remoteChain: chainName, includeLocal: false }, signal);
        signal.throwIfAborted();
        const url = remote ? cfg.endpoints.remoteChains[chainName].rpcUrls[0] : cfg.endpoints.rpcUrls[0];
        attempted = true;
        const reply = await broadcastRawTx(url, args.signed_transaction as Hex, signal);
        if (!reply || signal.aborted) return;
        if ("result" in reply) {
          const returned = reply.result;
          if (typeof returned !== "string" || !/^0x[0-9a-f]{64}$/i.test(returned) || (expected && returned.toLowerCase() !== expected)) return;
          hash = returned as Hex;
        } else {
          const { error: reason, status } = reply;
          if (reason.length > MAX_RPC_DIAGNOSTIC_CHARS) {
            rpcError = "RPC error message exceeded the diagnostic limit";
            return;
          }
          if (reason) rpcError = publicErrorMessage(reason);
          // A gateway timeout, rate limit, or server failure cannot establish what the node did with the send.
          if (status === 408 || status === 429 || status >= 500) return;
          // Only an explicit node refusal establishes rejection. "Already known" follows the signed hash.
          if (/\balready known\b/i.test(reason)) {
            if (!expected) return;
            hash = expected;
          } else if (TXPOOL_REJECTIONS.test(reason)) {
            rejected = true;
            rpcError = describeEstimationError(new Error(reason));
            return;
          } else return;
        }
        if (args.wait === false || signal.aborted) return;
        const sent = hash;
        // A node can drop the original before the first receipt poll. Identify its nonce slot from the signed bytes.
        const sender = signed && Number.isSafeInteger(signed.nonce)
          ? await recoverTransactionAddress({ serializedTransaction: signed.envelope }).catch(() => undefined)
          : undefined;
        const replacement = sender && signed?.nonce !== undefined ? { from: sender, nonce: signed.nonce } : undefined;
        const inSlot = (transaction: { from?: unknown; nonce?: unknown }) => !replacement || (typeof transaction.from === "string"
          && transaction.from.toLowerCase() === replacement.from.toLowerCase()
          && transaction.nonce === replacement.nonce);
        /** Another transaction viem found in the nonce slot, by lookup or block scan. viem forgets it when a later read fails. */
        let slotHolder: Hex | undefined;
        const client = broadcastRpcClient(url, signal).extend(rpc => ({
          async getTransactionReceipt({ hash }: { hash: Hex }) {
            // viem reads the receipt of another hash only for a replacement it found. A restarted wait scans only newer blocks.
            if (replacement && hash.toLowerCase() !== sent.toLowerCase()) slotHolder = hash;
            const receipt = await rpc.request({ method: "eth_getTransactionReceipt", params: [hash] }, { dedupe: true });
            if (receipt === null) throw new TransactionReceiptNotFoundError({ hash });
            // viem coerces status and blockNumber when formatting both original and replacement receipts.
            if (typeof receipt.blockNumber !== "string" || !/^0x(?:0|[1-9a-f][0-9a-f]*)$/i.test(receipt.blockNumber)
              || (receipt.status !== "0x0" && receipt.status !== "0x1")) throw new Error("Invalid transaction receipt fields");
            return formatTransactionReceipt(receipt);
          },
        }));
        /**
         * viem coerces a malformed nonce, so a replacement counts only if its raw transaction holds the original's nonce slot.
         * A late receipt can come from a block a reorganization removed, so the transaction must still be in the receipt's block.
         */
        const accept = async (receipt: TransactionReceipt, replacedBy?: Hex) => {
          const settled = settle(receipt, sent, replacedBy);
          if (!settled?.replacement || !replacement) return settled;
          const replacedHash = settled.replacement.transactionHash.toLowerCase();
          // viem and the receipt poll can settle the same receipt together, so they share one read.
          const raw = await client.request({ method: "eth_getTransactionByHash", params: [replacedHash as Hex] }, { dedupe: true }).catch(() => null);
          return raw && typeof raw.hash === "string" && raw.hash.toLowerCase() === replacedHash
            && typeof raw.from === "string" && raw.from.toLowerCase() === replacement.from.toLowerCase()
            && typeof raw.nonce === "string" && raw.nonce.toLowerCase() === numberToHex(replacement.nonce)
            && typeof raw.blockHash === "string" && raw.blockHash.toLowerCase() === settled.replacement.blockHash.toLowerCase() ? settled : undefined;
        };
        const waitForReplacement = async () => {
          while (!signal.aborted) {
            let replacedBy: Hex | undefined;
            const found = await waitForTransactionReceipt(client, {
              hash: sent, signal, timeout: 0, replacement,
              onReplaced: ({ transaction }) => {
                if (inSlot(transaction)) replacedBy = transaction.hash;
              },
            }).catch(() => undefined);
            const settled = found && await accept(found, replacedBy);
            if (settled) return settled;
            await sleep(RECEIPT_RETRY_MS, undefined, { signal }).catch(() => undefined);
          }
        };
        /** Reads the original and the latest slot holder every second. A hash has at most one read in flight, so a stalled read delays no other hash. */
        const pollReceipts = () => new Promise<Awaited<ReturnType<typeof accept>>>(resolve => {
          const reading = new Set<Hex>();
          const read = (hash: Hex) => {
            if (reading.has(hash)) return;
            reading.add(hash);
            void client.getTransactionReceipt({ hash })
              .then(found => accept(found, hash === sent ? undefined : hash))
              .then(settled => { if (settled) resolve(settled); }, () => undefined)
              .finally(() => reading.delete(hash));
          };
          void (async () => {
            // viem reads immediately, then waits for new block heights. Retry by time even if heights stall.
            while (!signal.aborted) {
              await sleep(RECEIPT_RETRY_MS, undefined, { signal }).catch(() => undefined);
              if (signal.aborted) break;
              read(sent);
              if (slotHolder) read(slotHolder);
            }
            resolve(undefined);
          })();
        });
        // The broadcast deadline aborts the other waits when one finds a valid receipt.
        return Promise.race([waitForReplacement(), pollReceipts()]);
      }, BROADCAST_TIMEOUT_MS, requestSignal);
      if (rejected) {
        // The outcome and the hash are local, so they stay visible when screening withholds the node's text.
        return { ...ok(screening.fields({
          status: "Broadcast rejected",
          transaction_hash: expected,
          explorer: expected ? explorerTx(expected) : undefined,
          rpc_error: rpcError,
          next_step: expected
            ? "The node refused this attempt. If these signed bytes were sent before, that send may still be mined, so check the transaction hash first. Never sign a replacement with a different nonce, since an earlier send of these bytes could then be mined as well. If the nonce is too high, send the transactions for the missing lower nonces, then send these same bytes again. Otherwise fix the cause and keep the same nonce, so that only one of them can be mined."
            // Without a parsed signature there is no hash to check, and the bytes may not be what the signer produced.
            : "The node refused these bytes, and they could not be decoded as a signed transaction, so there is no transaction hash to check. Before sending again, confirm the signed transaction with whoever signed it.",
        }, ["rpc_error"])), isError: true };
      }
      if (!hash) {
        if (!attempted) return { ...ok(requestSignal?.aborted ? "Broadcast was cancelled before submission started." : "The broadcast deadline expired before submission started."), isError: true };
        return { ...ok(screening.fields({
          status: "submission unknown (check the explorer)",
          transaction_hash: expected,
          explorer: expected ? explorerTx(expected) : undefined,
          rpc_error: rpcError,
          next_step: "The RPC did not acknowledge this signed transaction. Check its status before retrying.",
        }, ["rpc_error"])), isError: true };
      }
      const { confirmed, replacement } = settlement ?? {};
      return ok({
        action: "TRANSACTION BROADCAST",
        chain: remote ? remote.name : cfg.identity.name,
        transaction_hash: hash,
        status: replacement ? "replaced" : confirmed ? (confirmed.status === "success" ? "confirmed" : "reverted") : "submitted (confirmation pending — check the explorer)",
        block_number: confirmed ? Number(confirmed.blockNumber) : undefined,
        explorer: explorerTx(hash),
        ...(replacement ? {
          replacement_transaction_hash: replacement.transactionHash,
          replacement_status: replacement.status === "success" ? "confirmed" : "reverted",
          replacement_explorer: explorerTx(replacement.transactionHash),
        } : {}),
        next_step: remote && !replacement
          ? "If this was a transferRemote, take the Hyperlane message id from the logs and poll get_bridge_status with destination=\"incentiv\"."
          : undefined,
      });
    }),
  );

  return catalog;
}

/** Bound diagnostic screening and classification before interpreting provider text. */
const MAX_RPC_DIAGNOSTIC_CHARS = 1_024;

/** Explicit refusals from the RPC or its transaction pool. */
const TXPOOL_REJECTIONS = /\b(?:insufficient funds|intrinsic gas too low|invalid sender|nonce too high|transaction underpriced|max fee per gas less than block base fee|fee cap less than block base fee|exceeds block gas limit|only replay-protected|invalid transaction type|invalid chain id|unsupported transaction type|transaction type not supported|max priority fee per gas higher than max fee per gas|max initcode size exceeded|oversized data|txpool is full|tx fee \([^)]*\) exceeds the configured cap)\b/i;
/** Pause between receipt retries. */
const RECEIPT_RETRY_MS = 1_000;
