import { setTimeout as delay } from "node:timers/promises";
import {
  concatHex,
  createPublicClient,
  http,
  encodeAbiParameters,
  encodeFunctionData,
  keccak256,
  numberToHex,
  pad,
  toHex,
  type Address,
  type Hex,
} from "viem";
import { generatePrivateKey, privateKeyToAccount } from "viem/accounts";
import type { Ctx, TokenInfo } from "./context.js";
import { NATIVE, ZERO32 } from "./context.js";
import { isTransportFailure } from "./agent-registry.js";
import { WalletError } from "./wallet/errors.js";
import { verifiedUserOperationReceipt } from "./userop-receipt.js";
import { readBoundedBody } from "./indexer.js";
import {
  accountAbi,
  accountFactoryAbi,
  entryPointAbi,
  erc20Abi,
  paymasterAbi,
  quoterAbi,
} from "./abi.js";

export interface Call {
  to: Address;
  value: bigint;
  data: Hex;
}

/** ERC-4337 v0.7 user operation, unpacked bundler wire format. */
export interface UserOp {
  sender: Address;
  nonce: bigint;
  factory?: Address;
  factoryData?: Hex;
  callData: Hex;
  callGasLimit: bigint;
  verificationGasLimit: bigint;
  preVerificationGas: bigint;
  maxFeePerGas: bigint;
  maxPriorityFeePerGas: bigint;
  paymaster?: Address;
  paymasterVerificationGasLimit?: bigint;
  paymasterPostOpGasLimit?: bigint;
  paymasterData?: Hex;
  signature: Hex;
}

export interface GasTokenPlan {
  token: TokenInfo;
  /** Amount transferred to the paymaster as the gas payment. */
  tokenAmount: bigint;
  /** USDC the paymaster's fee schedule requires for this operation's billable gas. */
  requiredUsdc: bigint;
}

export interface PreparedOp {
  op: UserOp;
  userOpHash: Hex;
  gasToken?: GasTokenPlan;
  /** Maximum gas cost in wei. */
  maxGasCostWei: bigint;
}

const DEFAULT_POOL_FEE = 3000;

export function encodeExecuteBatch(calls: Call[]): Hex {
  return encodeFunctionData({
    abi: accountAbi,
    functionName: "executeBatch",
    args: [calls.map((c) => c.to), calls.map((c) => c.value), calls.map((c) => c.data)],
  });
}

function packUint128Pair(high: bigint, low: bigint): Hex {
  return concatHex([pad(numberToHex(high), { size: 16 }), pad(numberToHex(low), { size: 16 })]);
}

function packInitCode(op: UserOp): Hex {
  return op.factory ? concatHex([op.factory, op.factoryData ?? "0x"]) : "0x";
}

function packPaymasterAndData(op: UserOp): Hex {
  if (!op.paymaster) return "0x";
  return concatHex([
    op.paymaster,
    pad(numberToHex(op.paymasterVerificationGasLimit ?? 0n), { size: 16 }),
    pad(numberToHex(op.paymasterPostOpGasLimit ?? 0n), { size: 16 }),
    op.paymasterData ?? "0x",
  ]);
}

/** EntryPoint v0.7 getUserOpHash. */
export function computeUserOpHash(op: UserOp, entryPoint: Address, chainId: number): Hex {
  const packedHash = keccak256(
    encodeAbiParameters(
      [
        { type: "address" }, // sender
        { type: "uint256" }, // nonce
        { type: "bytes32" }, // keccak(initCode)
        { type: "bytes32" }, // keccak(callData)
        { type: "bytes32" }, // accountGasLimits
        { type: "uint256" }, // preVerificationGas
        { type: "bytes32" }, // gasFees
        { type: "bytes32" }, // keccak(paymasterAndData)
      ],
      [
        op.sender,
        op.nonce,
        keccak256(packInitCode(op)),
        keccak256(op.callData),
        packUint128Pair(op.verificationGasLimit, op.callGasLimit),
        op.preVerificationGas,
        packUint128Pair(op.maxPriorityFeePerGas, op.maxFeePerGas),
        keccak256(packPaymasterAndData(op)),
      ],
    ),
  );
  return keccak256(
    encodeAbiParameters(
      [{ type: "bytes32" }, { type: "address" }, { type: "uint256" }],
      [packedHash, entryPoint, BigInt(chainId)],
    ),
  );
}

function opToWire(op: UserOp): Record<string, string> {
  const wire: Record<string, string> = {
    sender: op.sender,
    nonce: toHex(op.nonce),
    callData: op.callData,
    callGasLimit: toHex(op.callGasLimit),
    verificationGasLimit: toHex(op.verificationGasLimit),
    preVerificationGas: toHex(op.preVerificationGas),
    maxFeePerGas: toHex(op.maxFeePerGas),
    maxPriorityFeePerGas: toHex(op.maxPriorityFeePerGas),
    signature: op.signature,
  };
  if (op.factory) {
    wire.factory = op.factory;
    wire.factoryData = op.factoryData ?? "0x";
  }
  if (op.paymaster) {
    wire.paymaster = op.paymaster;
    wire.paymasterVerificationGasLimit = toHex(op.paymasterVerificationGasLimit ?? 0n);
    wire.paymasterPostOpGasLimit = toHex(op.paymasterPostOpGasLimit ?? 0n);
    wire.paymasterData = op.paymasterData ?? "0x";
  }
  return wire;
}

/** The bundler could not be reached or answered with a server error, so the call says nothing about the operation itself. */
export class BundlerUnavailableError extends Error {}
/** The bundler rejected this operation while estimating its gas. */
export class BundlerEstimateRejectedError extends Error {}
/**
 * JSON-RPC errors that reflect the bundler's own state, not the operation: internal error, limit exceeded, and
 * ERC-4337's -32504, a throttled or banned paymaster, factory or aggregator.
 */
const BUNDLER_RETRYABLE_CODES = [-32603, -32005, -32504];
/** Some bundlers report a validation or execution revert as -32603; one that carries revert data or names a revert is about the operation. */
const bundlerRejection = (code: number, message: string, data: unknown) =>
  code === -32603 && ((typeof data === "string" && /^0x[0-9a-f]{8,}$/i.test(data)) || /revert|\bAA\d\d\b/i.test(message));

/** ERC-4337 bundler codes that reject the operation itself; -32504 (a throttled or banned entity) is not one of them. */
const BUNDLER_REJECTION_CODES = [-32500, -32501, -32502, -32503, -32505, -32506, -32507, -32508, -32521];
/** Whether a busy status's RPC error still reports the operation's own rejection, rather than the bundler's state. */
const reportsRejection = (error: { code: number; message: string; data?: unknown }) => BUNDLER_REJECTION_CODES.includes(error.code)
  || /revert|\bAA\d\d\b/i.test(error.message) || (typeof error.data === "string" && /^0x[0-9a-f]{8,}$/i.test(error.data));
const wellFormedRpcError = (error: unknown) => !!error && typeof error === "object" && "code" in error && Number.isInteger(error.code) && "message" in error && typeof error.message === "string";

const MAX_BUNDLER_RESPONSE_BYTES = 1024 * 1024;

export async function bundlerRpc(ctx: Ctx, method: string, params: unknown[], signal?: AbortSignal): Promise<unknown> {
  const sending = method === "eth_sendUserOperation";
  let res: Response;
  const timeout = AbortSignal.timeout(30_000);
  const requestSignal = signal ? AbortSignal.any([signal, timeout]) : timeout;
  try {
    res = await fetch(ctx.config.endpoints.bundlerUrl, {
      method: "POST",
      redirect: "error",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }),
      signal: requestSignal,
    });
  } catch (error) { throw new BundlerUnavailableError(`Bundler unreachable: ${(error as Error).message}`); }
  // Busy, or not a usable endpoint at all (a wrong URL or an expired key): neither says anything about the operation.
  const busy = res.status === 408 || res.status === 429 || res.status >= 500;
  const unusable = res.status === 401 || res.status === 403 || res.status === 404 || res.status === 407;
  if (unusable) {
    void res.body?.cancel().catch(() => {});
    throw new BundlerUnavailableError(`Bundler HTTP ${res.status}`);
  }
  // Another error status is about the request; its body, if it is an RPC error, says why.
  const refused = !busy && !res.ok;
  const unreadable = (detail: string) => {
    if (!res.ok) {
      const message = `Bundler HTTP ${res.status}`;
      return busy || sending ? new BundlerUnavailableError(message) : new Error(message);
    }
    return new BundlerUnavailableError(detail);
  };
  let body: unknown;
  // An RPC answer is small; a larger body is unreadable rather than buffered until the timeout.
  try { body = JSON.parse(await readBoundedBody(res, MAX_BUNDLER_RESPONSE_BYTES, requestSignal, "Bundler answer")); }
  catch { throw unreadable("Bundler answer is not valid JSON or exceeds the byte limit"); }
  if (!body || typeof body !== "object" || Array.isArray(body)) throw unreadable("Bundler answer is not an RPC response");
  if (("id" in body && body.id !== 1) || (sending && !("id" in body))) {
    throw new BundlerUnavailableError("Bundler answer does not match the RPC request ID");
  }
  if (sending && "jsonrpc" in body && body.jsonrpc !== "2.0") {
    throw new BundlerUnavailableError("Bundler answer has an invalid RPC version");
  }
  // A success may carry "error": null, and an error may carry "result": null.
  const errorOnly = "error" in body && body.error != null && wellFormedRpcError(body.error) && (!("result" in body) || body.result === null);
  // Some bundlers send a rejected operation's RPC error with HTTP 500. Any other busy answer, a rate limiter's own
  // error code included, and every 408 or 429, is an outage.
  if (busy && !(errorOnly && res.status >= 500 && reportsRejection((body as { error: { code: number; message: string; data?: unknown } }).error))) throw unreadable("");
  if (refused && !errorOnly) throw unreadable("");
  if ("error" in body && body.error != null) {
    const { error } = body;
    if (!errorOnly || !error || typeof error !== "object" || !("code" in error) || !Number.isInteger(error.code) ||
        !("message" in error) || typeof error.message !== "string") throw new BundlerUnavailableError("Bundler answer has an invalid RPC error");
    const data = "data" in error && error.data ? ` ${JSON.stringify(error.data)}` : "";
    // An internal error or exceeded limit says nothing about the operation, as for the chain RPC, unless it reports a revert.
    const code = error.code as number;
    const revert = bundlerRejection(code, error.message, "data" in error ? error.data : undefined);
    const message = `Bundler error ${code}: ${error.message}${data}`;
    if (sending) {
      // Rundler returns "already known" as invalid params (-32602) even though it has the operation.
      if (/\balready known\b/i.test(error.message) || (!BUNDLER_REJECTION_CODES.includes(code) && code !== -32602 && !revert)) {
        throw new BundlerUnavailableError(message);
      }
    } else if (BUNDLER_RETRYABLE_CODES.includes(code) && !revert) {
      throw new BundlerUnavailableError(message);
    }
    if (method === "eth_estimateUserOperationGas" && (BUNDLER_REJECTION_CODES.includes(code) || revert)) {
      throw new BundlerEstimateRejectedError(message);
    }
    throw new Error(message);
  }
  if (!("result" in body)) throw new BundlerUnavailableError("Bundler answer omitted its RPC result");
  return body.result;
}

export async function estimateUserOpGas(ctx: Ctx, op: UserOp) {
  const estimate = await bundlerRpc(ctx, "eth_estimateUserOperationGas", [opToWire(op), ctx.config.identity.entryPoint.address]);
  if (!estimate || typeof estimate !== "object" || Array.isArray(estimate)) throw new BundlerUnavailableError("Bundler answer has no gas estimate");
  const fields = estimate as Record<string, unknown>;
  const gas = (value: unknown): bigint => {
    if (typeof value === "string" && /^(?:[0-9]+|0x[0-9a-f]+)$/i.test(value)) return BigInt(value);
    if (typeof value === "number" && Number.isSafeInteger(value) && value >= 0) return BigInt(value);
    throw new BundlerUnavailableError("Bundler answer has an invalid or missing gas estimate field");
  };
  return { callGasLimit: gas(fields.callGasLimit), verificationGasLimit: gas(fields.verificationGasLimit ?? fields.verificationGas), preVerificationGas: gas(fields.preVerificationGas) };
}

export interface FeeData {
  maxFeePerGas: bigint;
  maxPriorityFeePerGas: bigint;
  baseFeePerGas: bigint;
}

export async function getFees(ctx: Pick<Ctx, "client" | "config">): Promise<FeeData> {
  const block = await ctx.client.getBlock();
  const base = block.baseFeePerGas ?? 12_600_000_000_000n;
  const tip = 1_000_000_000n; // 1 gwei
  return { maxFeePerGas: base * 2n + tip, maxPriorityFeePerGas: tip, baseFeePerGas: base };
}

export interface PaymasterConfig {
  usdcToken: Address;
  usdcPoolFee: number;
  /** Fixed gas the paymaster adds to `preVerificationGas + callGasLimit` before applying its USDC schedule. */
  overheadGas: bigint;
  maxVerificationGas: bigint;
}

const pmConfigCache = new WeakMap<Ctx["config"], { at: number; cfg: PaymasterConfig }>();

/** The paymaster's settings, read again once older than `maxAgeMs`. */
export async function getPaymasterConfig(ctx: Pick<Ctx, "client" | "config">, maxAgeMs = 300_000): Promise<PaymasterConfig> {
  const cached = pmConfigCache.get(ctx.config);
  if (cached && Date.now() - cached.at < maxAgeMs) return cached.cfg;
  const pm = ctx.config.manifest.contracts.unifiedTokenPaymaster.address;
  const read = <T,>(functionName: string) =>
    ctx.client.readContract({ address: pm, abi: paymasterAbi, functionName: functionName as never }) as Promise<T>;
  const [usdcToken, usdcPoolFee, overheadGas, maxVerificationGas] = await Promise.all([
    read<Address>("usdcToken"),
    read<number>("usdcPoolFee"),
    read<bigint>("overheadGas"),
    read<bigint>("maxVerificationGas"),
  ]);
  const cfg = { usdcToken, usdcPoolFee: Number(usdcPoolFee), overheadGas, maxVerificationGas };
  pmConfigCache.set(ctx.config, { at: Date.now(), cfg });
  return cfg;
}

/** The gas the paymaster bills: verification gas is not billed. */
export function billableGas(cfg: PaymasterConfig, limits: { callGasLimit: bigint; preVerificationGas: bigint }): bigint {
  return limits.preVerificationGas + limits.callGasLimit + cfg.overheadGas;
}

/**
 * The USDC the paymaster requires for these limits, read from its own fee schedule. The schedule is fixed in
 * USDC, so the price does not move with the base fee.
 */
export async function requiredPaymentUsdc(
  ctx: Pick<Ctx, "client" | "config">,
  cfg: PaymasterConfig,
  limits: { callGasLimit: bigint; preVerificationGas: bigint },
): Promise<bigint> {
  return ctx.client.readContract({
    address: ctx.config.manifest.contracts.unifiedTokenPaymaster.address,
    abi: paymasterAbi,
    functionName: "requiredPaymentUsdc",
    args: [billableGas(cfg, limits)],
  }) as Promise<bigint>;
}

async function quoteExactOutputToWcent(ctx: Pick<Ctx, "client" | "config">, tokenIn: Address, fee: number, wcentOut: bigint): Promise<bigint> {
  const [amountIn] = await ctx.client.readContract({
    address: ctx.config.manifest.contracts.quoter.address,
    abi: quoterAbi,
    functionName: "quoteExactOutputSingle",
    args: [{ tokenIn, tokenOut: ctx.config.manifest.contracts.wcent.address, amount: wcentOut, fee, sqrtPriceLimitX96: 0n }],
  });
  return amountIn;
}

async function quoteExactInputToWcent(ctx: Pick<Ctx, "client" | "config">, tokenIn: Address, fee: number, amountIn: bigint): Promise<bigint> {
  const [amountOut] = await ctx.client.readContract({
    address: ctx.config.manifest.contracts.quoter.address,
    abi: quoterAbi,
    functionName: "quoteExactInputSingle",
    args: [{ tokenIn, tokenOut: ctx.config.manifest.contracts.wcent.address, amountIn, fee, sqrtPriceLimitX96: 0n }],
  });
  return amountOut;
}

/** Margin for pool movement between this quote and the paymaster's own, at validation. */
const QUOTE_MARGIN_PERCENT = 102n;

/**
 * The token amount that satisfies the paymaster's check for `requiredUsdc`, mirroring it: USDC is compared
 * directly; WCENT must cover the USDC amount's WCENT quote; any other token must be on the paymaster's
 * allowlist and quote to that WCENT through its default pool.
 */
export async function computeGasTokenAmount(
  ctx: Pick<Ctx, "client" | "config">,
  cfg: PaymasterConfig,
  token: TokenInfo,
  requiredUsdc: bigint,
): Promise<bigint> {
  if (token.address === NATIVE) throw new Error("native CENT does not go through the paymaster");
  if (token.address.toLowerCase() === cfg.usdcToken.toLowerCase()) return requiredUsdc;
  const otherGas = `Use a new request ID with gas in ${ctx.config.identity.nativeSymbol} or USDC`;
  const listedGas = `Use a new request ID with gas in ${ctx.config.identity.nativeSymbol}, USDC or another token get_gas_payment_options lists`;
  const isWcent = token.address.toLowerCase() === ctx.config.manifest.contracts.wcent.address.toLowerCase();
  // Beyond USDC and WCENT, the paymaster accepts only tokens on its allowlist, whatever their pools quote. Checked before
  // any quote, so an unlisted token is refused for good rather than made retryable by a failing quote.
  if (!isWcent && !await ctx.client.readContract({ address: ctx.config.manifest.contracts.unifiedTokenPaymaster.address, abi: paymasterAbi, functionName: "allowedPaymentToken", args: [token.address] })) throw gasTokenUnavailable(`The paymaster does not accept ${token.symbol} for gas. ${listedGas}`);
  if (cfg.usdcToken === "0x0000000000000000000000000000000000000000" || cfg.usdcPoolFee === 0) throw gasTokenUnavailable(`The paymaster's USDC route is not configured, so it accepts only USDC for gas. ${otherGas}`);
  const requiredCent = await quoted(() => quoteExactInputToWcent(ctx, cfg.usdcToken, cfg.usdcPoolFee, requiredUsdc), `Could not price gas in ${token.symbol}: the paymaster's USDC-to-WCENT quote failed. ${otherGas}`);
  if (requiredCent === 0n) throw gasTokenUnavailable(`Could not price gas in ${token.symbol}: the paymaster's USDC quote returned zero. ${otherGas}`);
  const target = (requiredCent * QUOTE_MARGIN_PERCENT) / 100n;
  if (isWcent) return target;
  const noPool = `Could not price gas in ${token.symbol}: no ${token.symbol}/WCENT pool at the paymaster's ${DEFAULT_POOL_FEE / 10_000}% fee quotes it. ${listedGas}`;
  const tokenIn = token.address;
  let amount = await quoted(() => quoteExactOutputToWcent(ctx, tokenIn, DEFAULT_POOL_FEE, target), noPool);
  for (let i = 0; i < 5; i++) {
    if (await quoted(() => quoteExactInputToWcent(ctx, tokenIn, DEFAULT_POOL_FEE, amount), noPool) >= target) return amount;
    amount = (amount * 105n) / 100n;
  }
  throw gasTokenUnavailable(`Could not price gas in ${token.symbol}: its pool does not quote enough WCENT. ${listedGas}`);
}

/** The paymaster cannot take this token for this operation; retrying the same request will not change that. */
const gasTokenUnavailable = (detail: string) => new WalletError("gas_token_unavailable", detail);

/** A quoter revert means the pool cannot price the token; an RPC failure is passed on so the request stays retryable. */
async function quoted(read: () => Promise<bigint>, refusal: string): Promise<bigint> {
  try { return await read(); } catch (error) {
    if (isTransportFailure(error)) throw error;
    throw gasTokenUnavailable(refusal);
  }
}

export interface BuildOptions {
  /** Locally cross-checked state, supplied only by the wallet pipeline. */
  state?: { deployed: boolean; nonce: bigint; fees: FeeData };
  /** Sender smart account. */
  account: Address;
  calls: Call[];
  /** Pay gas in this token via the Unified Token Paymaster. */
  gasToken?: TokenInfo;
  /** Owner EOA. Required only when the account is not yet deployed. */
  owner?: Address;
  /** CREATE2 salt used to derive the account (default 0). */
  salt?: bigint;
}

/**
 * Build and estimate an unsigned user operation. Returns the populated
 * operation with an empty signature and the hash the caller must sign.
 */
export async function buildUserOpUnsigned(ctx: Ctx, opts: BuildOptions): Promise<PreparedOp> {
  const sender = opts.account;

  // Accounts are deployed by their first operation. Carry initCode when the
  // address has no code yet.
  const deployed = opts.state?.deployed ?? await ctx.isDeployed(sender);
  let init: { factory?: Address; factoryData?: Hex } = {};
  if (!deployed) {
    if (!opts.owner) {
      throw new Error(
        `Smart account ${sender} is not deployed yet. Pass \`owner\` (the EOA that controls it) so this first operation can deploy it, or use get_smart_account to derive the address from an owner.`,
      );
    }
    const derived = await ctx.deriveSmartAccount(opts.owner, opts.salt ?? 0n);
    if (derived.toLowerCase() !== sender.toLowerCase()) {
      throw new Error(
        `Owner ${opts.owner} controls ${derived}, not ${sender}. Pass the matching account/owner pair (salt ${opts.salt ?? 0n}).`,
      );
    }
    init = {
      factory: ctx.config.identity.accountFactory.address,
      factoryData: encodeFunctionData({
        abi: accountFactoryAbi,
        functionName: "createAccount",
        args: [opts.owner, [ZERO32, ZERO32], opts.salt ?? 0n],
      }),
    };
  }

  const [nonce, fees] = opts.state ? [opts.state.nonce, opts.state.fees] : await Promise.all([
    ctx.client.readContract({
      address: ctx.config.identity.entryPoint.address,
      abi: entryPointAbi,
      functionName: "getNonce",
      args: [sender, 0n],
    }),
    getFees(ctx),
  ]);

  const useGasToken = opts.gasToken && opts.gasToken.address !== NATIVE;
  // Read fresh: the token payment is exactly the paymaster's minimum, so a stale overheadGas would underpay.
  const pmCfg = useGasToken ? await getPaymasterConfig(ctx, 0) : undefined;

  const makeCallData = (gasPayment?: { token: Address; amount: bigint }): Hex => {
    const calls = gasPayment
      ? [
          {
            to: gasPayment.token,
            value: 0n,
            data: encodeFunctionData({
              abi: erc20Abi,
              functionName: "transfer",
              args: [ctx.config.manifest.contracts.unifiedTokenPaymaster.address, gasPayment.amount],
            }),
          },
          ...opts.calls,
        ]
      : opts.calls;
    return encodeExecuteBatch(calls);
  };

  // The first estimate executes both transfers without the paymaster. Use its minimum
  // charge so an inflated provisional transfer cannot exceed a balance that covers the final fee.
  let seedAmount: bigint | undefined;
  if (useGasToken && pmCfg) {
    const seedUsdc = await requiredPaymentUsdc(ctx, pmCfg, { callGasLimit: 0n, preVerificationGas: 0n });
    seedAmount = await computeGasTokenAmount(ctx, pmCfg, opts.gasToken!, seedUsdc);
  }

  const op: UserOp = {
    sender,
    nonce,
    ...init,
    callData: makeCallData(
      useGasToken ? { token: opts.gasToken!.address as Address, amount: seedAmount! } : undefined,
    ),
    callGasLimit: 0n,
    verificationGasLimit: 0n,
    preVerificationGas: 0n,
    maxFeePerGas: fees.maxFeePerGas,
    maxPriorityFeePerGas: fees.maxPriorityFeePerGas,
    signature: "0x",
  };
  if (useGasToken) {
    op.paymaster = ctx.config.manifest.contracts.unifiedTokenPaymaster.address;
    op.paymasterVerificationGasLimit = 500_000n;
    op.paymasterPostOpGasLimit = 50_000n;
    op.paymasterData = "0x";
  }

  // Estimation needs a well-formed signature or the account's ECDSA check
  // reverts. This throwaway key never appears in the returned operation.
  const ephemeral = privateKeyToAccount(generatePrivateKey());
  let gasToken: GasTokenPlan | undefined;

  const iterations = useGasToken ? 2 : 1;
  for (let i = 0; i < iterations; i++) {
    // Estimate without the paymaster. A zero verificationGasLimit makes the
    // bundler simulate above the paymaster's cap, which reverts.
    const estOp: UserOp = {
      sender: op.sender,
      nonce: op.nonce,
      factory: op.factory,
      factoryData: op.factoryData,
      callData: op.callData,
      callGasLimit: 0n,
      verificationGasLimit: 0n,
      preVerificationGas: 0n,
      maxFeePerGas: op.maxFeePerGas,
      maxPriorityFeePerGas: op.maxPriorityFeePerGas,
      signature: "0x",
    };
    estOp.signature = await ephemeral.signMessage({
      message: { raw: computeUserOpHash(estOp, ctx.config.identity.entryPoint.address, ctx.config.identity.chainId) },
    });
    const est = await estimateUserOpGas(ctx, estOp);
    op.callGasLimit = (est.callGasLimit * 120n) / 100n;
    op.verificationGasLimit = (est.verificationGasLimit * 110n) / 100n;
    op.preVerificationGas = (est.preVerificationGas * 105n) / 100n;
    if (op.paymaster) {
      // Under the paymaster cap, and excluded from the token charge.
      op.paymasterVerificationGasLimit = 300_000n;
      if (pmCfg && op.verificationGasLimit > pmCfg.maxVerificationGas && pmCfg.maxVerificationGas !== 0n) {
        throw new Error(
          `This operation needs ${op.verificationGasLimit} verification gas, above the paymaster's cap of ${pmCfg.maxVerificationGas}. Pay gas in ${ctx.config.identity.nativeSymbol} instead (omit gas_token).`,
        );
      }
    }
    if (useGasToken && pmCfg) {
      const requiredUsdc = await requiredPaymentUsdc(ctx, pmCfg, op);
      const tokenAmount = await computeGasTokenAmount(ctx, pmCfg, opts.gasToken!, requiredUsdc);
      gasToken = { token: opts.gasToken!, tokenAmount, requiredUsdc };
      op.callData = makeCallData({ token: opts.gasToken!.address as Address, amount: tokenAmount });
    }
  }

  // Hash over the finished operation with an empty signature.
  op.signature = "0x";
  const userOpHash = computeUserOpHash(op, ctx.config.identity.entryPoint.address, ctx.config.identity.chainId);

  const maxGasCostWei =
    (op.callGasLimit + op.verificationGasLimit + op.preVerificationGas +
      (op.paymasterVerificationGasLimit ?? 0n) + (op.paymasterPostOpGasLimit ?? 0n)) *
    op.maxFeePerGas;

  return { op, userOpHash, gasToken, maxGasCostWei };
}

/** Serialize to hex strings for the tool boundary. */
export function userOpToJson(op: UserOp): Record<string, string> {
  return opToWire(op);
}

/** Parse a client-provided user operation. */
export function userOpFromJson(j: Record<string, unknown>): UserOp {
  const s = (k: string) => (j[k] === undefined || j[k] === null ? undefined : String(j[k]));
  const req = (k: string) => {
    const v = s(k);
    if (v === undefined) throw new Error(`user_operation is missing required field "${k}"`);
    return v;
  };
  const op: UserOp = {
    sender: req("sender") as Address,
    nonce: BigInt(req("nonce")),
    callData: req("callData") as Hex,
    callGasLimit: BigInt(req("callGasLimit")),
    verificationGasLimit: BigInt(req("verificationGasLimit")),
    preVerificationGas: BigInt(req("preVerificationGas")),
    maxFeePerGas: BigInt(req("maxFeePerGas")),
    maxPriorityFeePerGas: BigInt(req("maxPriorityFeePerGas")),
    signature: req("signature") as Hex,
  };
  if (s("factory")) {
    op.factory = s("factory") as Address;
    op.factoryData = (s("factoryData") ?? "0x") as Hex;
  }
  if (s("paymaster")) {
    op.paymaster = s("paymaster") as Address;
    op.paymasterVerificationGasLimit = BigInt(s("paymasterVerificationGasLimit") ?? "0");
    op.paymasterPostOpGasLimit = BigInt(s("paymasterPostOpGasLimit") ?? "0");
    op.paymasterData = (s("paymasterData") ?? "0x") as Hex;
  }
  return op;
}

/** Submit a signed user operation to the bundler. */
export async function broadcastUserOp(ctx: Ctx, op: UserOp, signal?: AbortSignal): Promise<Hex> {
  if (!op.signature || op.signature === "0x") {
    throw new Error("user_operation has no signature — sign the userOpHash client-side first.");
  }
  signal?.throwIfAborted();
  const result = await bundlerRpc(ctx, "eth_sendUserOperation", [opToWire(op), ctx.config.identity.entryPoint.address], signal);
  return result as Hex;
}

/** Keep the public broadcast tool's total budget below the MCP SDK's 60-second request timeout. */
export const BROADCAST_TIMEOUT_MS = 45_000;

/** Stop waiting and abort outstanding RPCs at the broadcast deadline or when the caller cancels. */
export async function withBroadcastDeadline<T>(
  run: (signal: AbortSignal) => Promise<T>,
  timeoutMs = BROADCAST_TIMEOUT_MS,
  requestSignal?: AbortSignal,
) {
  if (timeoutMs <= 0 || requestSignal?.aborted) return;
  const controller = new AbortController();
  let stop!: () => void;
  const stopped = new Promise<undefined>(resolve => {
    stop = () => { resolve(undefined); controller.abort(); };
  });
  const timer = setTimeout(stop, timeoutMs);
  requestSignal?.addEventListener("abort", stop, { once: true });
  try {
    return await Promise.race([run(controller.signal), stopped]);
  } finally {
    clearTimeout(timer);
    requestSignal?.removeEventListener("abort", stop);
    controller.abort();
  }
}

export function broadcastRpcClient(url: string, signal: AbortSignal) {
  return createPublicClient({
    transport: http(url, { fetchOptions: { redirect: "error", signal }, timeout: 20_000, retryCount: 0 }),
  });
}

/** Use provider data only to locate a bundle. Its outcome comes from the canonical EntryPoint event. */
export function waitForUserOp(ctx: Ctx, op: UserOp, userOpHash: Hex, timeoutMs = BROADCAST_TIMEOUT_MS, requestSignal?: AbortSignal) {
  return withBroadcastDeadline(signal => pollUserOp(ctx, op, userOpHash, signal), timeoutMs, requestSignal);
}

async function pollUserOp(ctx: Ctx, op: UserOp, userOpHash: Hex, signal: AbortSignal) {
  const clients = ctx.config.endpoints.rpcUrls.map(url => broadcastRpcClient(url, signal));
  const entryPoint = ctx.config.identity.entryPoint.address;
  const checked = new Map<Hex, ReturnType<typeof verifiedUserOperationReceipt>>();
  const verify = async (hint: unknown) => {
    signal.throwIfAborted();
    if (typeof hint !== "string" || !/^0x[0-9a-f]{64}$/i.test(hint)) return;
    const hash = hint.toLowerCase() as Hex;
    const existing = checked.get(hash);
    if (existing) return existing;
    const pending = verifiedUserOperationReceipt(clients, entryPoint, hash, { ...op, userOpHash }, signal);
    checked.set(hash, pending);
    try { return await pending; }
    finally { checked.delete(hash); }
  };
  const locate = async (read: () => Promise<unknown>) => {
    while (!signal.aborted) {
      try {
        const receipt = await verify(await read());
        if (receipt) return receipt;
      } catch { /* Try again while this locator is active. */ }
      await delay(3_000, undefined, { signal }).catch(() => undefined);
    }
    throw signal.reason;
  };
  // Each locator retries on its own schedule. A slow provider cannot delay polling another provider.
  return Promise.any([
    locate(async () => {
      const result = await bundlerRpc(ctx, "eth_getUserOperationReceipt", [userOpHash], signal);
      const hint = result as { receipt?: { transactionHash?: unknown }; transactionHash?: unknown } | null | undefined;
      return hint?.receipt?.transactionHash ?? hint?.transactionHash;
    }),
    locate(async () => (await ctx.indexer.getUserOperation(userOpHash, signal))?.transactionHash),
  ]).catch(() => undefined);
}
