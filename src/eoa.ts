import { randomUUID } from "node:crypto";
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
    ctx.client.getTransactionCount({ address: from, blockTag: "pending" }),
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

/** A send reply should contain one hash or error, so bound the decoded response before parsing it. */
const MAX_SEND_RESPONSE_BYTES = 64 * 1024;

/** Submit once and retain the RPC envelope until the acknowledgement has been validated. */
export async function broadcastRawTx(url: string, rawSigned: Hex, deadline: AbortSignal):
  Promise<{ result: unknown } | { error: string; status: number } | undefined> {
  const signal = AbortSignal.any([deadline, AbortSignal.timeout(20_000)]);
  const id = randomUUID();
  try {
    signal.throwIfAborted();
    const response = await fetch(url, {
      method: "POST", redirect: "error", headers: { "content-type": "application/json" }, signal,
      body: JSON.stringify({ jsonrpc: "2.0", id, method: "eth_sendRawTransaction", params: [rawSigned] }),
    });
    const reader = response.body?.getReader();
    if (!reader) return;
    const cancel = () => { void reader.cancel().catch(() => {}); };
    signal.addEventListener("abort", cancel, { once: true });
    const chunks: Uint8Array[] = [];
    let bytes = 0;
    try {
      signal.throwIfAborted();
      for (;;) {
        const { done, value } = await reader.read();
        if (done) break;
        bytes += value.byteLength;
        if (bytes > MAX_SEND_RESPONSE_BYTES) {
          cancel();
          return;
        }
        chunks.push(value);
      }
      signal.throwIfAborted();
    } catch {
      cancel();
      return;
    } finally {
      signal.removeEventListener("abort", cancel);
      reader.releaseLock();
    }

    const body: unknown = JSON.parse(Buffer.concat(chunks, bytes).toString("utf8"));
    if (!body || typeof body !== "object" || Array.isArray(body) || !("id" in body) || body.id !== id
      || !("jsonrpc" in body) || body.jsonrpc !== "2.0") return;
    if ("error" in body) {
      const error = body.error;
      if (!("result" in body) && error && typeof error === "object"
        && "code" in error && Number.isInteger(error.code)
        && "message" in error && typeof error.message === "string") {
        return { error: error.message, status: response.status };
      }
    } else if (response.ok && "result" in body) {
      return { result: body.result };
    }
  } catch { /* An unreadable acknowledgement says nothing about the send. */ }
}

/** A signed transaction is sent as whole bytes in 0x-prefixed hex; anything else cannot reach the chain. */
export function isRawTransactionHex(raw: string) {
  return /^0x(?:[0-9a-fA-F]{2})+$/.test(raw);
}

/** Parse and hash the signed envelope, excluding blob sidecars carried only in the RPC submission wrapper. */
export function signedTransactionDetails(raw: string) {
  if (!isRawTransactionHex(raw)) return;
  try {
    let envelope = raw as TransactionSerialized;
    if (raw.startsWith("0x03")) {
      const fields = fromRlp(`0x${raw.slice(4)}` as Hex);
      if (Array.isArray(fields) && Array.isArray(fields[0])) {
        // EIP-4844 carries three sidecar lists. EIP-7594 inserts a version before them.
        const sidecars = fields.length === 5 && fields[1] === "0x01" ? fields.slice(2) : fields.slice(1);
        if (sidecars.length !== 3 || !sidecars.every(Array.isArray)) return;
        envelope = concatHex(["0x03", toRlp(fields[0])]) as TransactionSerialized;
      }
    }
    const tx = parseTransaction(envelope);
    if (!tx.r || !tx.s) return;
    // Absent for a legacy transaction signed without EIP-155 replay protection, which any chain can include.
    return { envelope, hash: keccak256(envelope), nonce: tx.nonce, chainId: tx.chainId };
  } catch {
    return undefined;
  }
}
