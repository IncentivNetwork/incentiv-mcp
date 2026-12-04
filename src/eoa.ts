import { concatHex, fromRlp, keccak256, parseTransaction, toHex, toRlp, type Address, type Hex, type TransactionSerialized } from "viem";
import type { Ctx } from "./context.js";
import type { Call } from "./userop.js";

/**
 * Unsigned transaction building and raw broadcast for plain EOAs.
 * Gas is native CENT only; the paymaster applies to user operations.
 */

export interface UnsignedTx {
  from: Address;
  to?: Address;
  value: string; // hex wei
  data: Hex;
  nonce: string; // hex
  gas: string; // hex
  maxFeePerGas: string; // hex
  maxPriorityFeePerGas: string; // hex
  chainId: number;
  type: "0x2"; // EIP-1559
}

/** Build an unsigned EIP-1559 transaction. */
export async function buildUnsignedTx(ctx: Ctx, from: Address, call: Call): Promise<UnsignedTx> {
  const block = await ctx.client.getBlock();
  const base = block.baseFeePerGas ?? 12_600_000_000_000n;
  const tip = 1_000_000_000n;
  const maxFeePerGas = base * 2n + tip;

  const [nonce, gas] = await Promise.all([
    ctx.client.getTransactionCount({ address: from }),
    ctx.client.estimateGas({ account: from, to: call.to, value: call.value, data: call.data }),
  ]);

  return {
    from,
    to: call.to,
    value: toHex(call.value),
    data: call.data,
    nonce: toHex(nonce),
    gas: toHex((gas * 120n) / 100n),
    maxFeePerGas: toHex(maxFeePerGas),
    maxPriorityFeePerGas: toHex(tip),
    chainId: ctx.config.identity.chainId,
    type: "0x2",
  };
}

/** Submit a signed raw transaction. */
export async function broadcastRawTx(ctx: Pick<Ctx, "client">, rawSigned: Hex): Promise<Hex> {
  return ctx.client.request({
    method: "eth_sendRawTransaction",
    params: [rawSigned],
  }) as Promise<Hex>;
}


/** Hash the signed envelope, excluding blob sidecars carried only in the RPC submission wrapper. */
export function signedTransactionHash(raw: string): Hex | undefined {
  if (!/^0x(?:[0-9a-fA-F]{2})+$/.test(raw)) return;
  try {
    const tx = parseTransaction(raw as TransactionSerialized);
    if (!tx.r || !tx.s) return;
    if (tx.type === "eip4844" && tx.sidecars) {
      const wrapper = fromRlp(`0x${raw.slice(4)}` as Hex);
      if (!Array.isArray(wrapper) || !Array.isArray(wrapper[0])) return;
      return keccak256(concatHex(["0x03", toRlp(wrapper[0])]));
    }
    return keccak256(raw as Hex);
  } catch {
    return undefined;
  }
}
