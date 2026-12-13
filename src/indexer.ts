import { isAddress, zeroAddress, type Address } from "viem";
import type { Config } from "./config.js";

export class ExplorerNotFound extends Error {}

type Rec = Record<string, unknown>;

/** Blockscout returns addresses as objects. */
function addr(v: unknown): string | undefined {
  if (typeof v === "string") return v;
  if (v && typeof v === "object" && typeof (v as Rec).hash === "string") return (v as Rec).hash as string;
  return undefined;
}

function num(v: unknown): number | undefined {
  if (v === null || v === undefined || v === "") return undefined;
  const n = Number(v);
  return Number.isFinite(n) ? n : undefined;
}

function exchangeRate(value: unknown): number | undefined {
  if (typeof value === "string" && !/^(?:\d+(?:\.\d*)?|\.\d+)(?:e[+-]?\d+)?$/i.test(value.trim())) return undefined;
  if (typeof value !== "string" && typeof value !== "number") return undefined;
  const rate = num(value);
  return rate !== undefined && rate >= 0 ? rate : undefined;
}

/** "ERC-20" to "ERC20". */
function normType(v: unknown): string | undefined {
  return typeof v === "string" ? v.replace(/-/g, "") : undefined;
}

/** "ERC20" to "ERC-20" for the Blockscout type filter. */
function toBsType(v?: string): string | undefined {
  if (!v) return undefined;
  const m = v.toUpperCase().match(/^ERC-?(\d+)$/);
  return m ? `ERC-${m[1]}` : v;
}

/** Default for explorer JSON: a page of 50 transactions can carry a block's worth of calldata, several MB as hex. */
const MAX_EXPLORER_BYTES = 8 * 1024 * 1024;
/** Error bodies are only quoted in part. */
export const MAX_ERROR_BODY_BYTES = 16 * 1024;

/**
 * Read a response body of at most `maxBytes`, so a broken or hostile endpoint cannot make the server buffer an
 * unbounded body until its timeout. Cancels the body when the limit is passed or the signal aborts.
 */
export async function readBoundedBody(res: Response, maxBytes: number, signal?: AbortSignal, label = "Response"): Promise<string> {
  const reader = res.body?.getReader();
  if (!reader) throw new Error(`${label} has no body`);
  const chunks: Uint8Array[] = [];
  let bytes = 0;
  const cancelBody = () => { void reader.cancel().catch(() => {}); };
  signal?.addEventListener("abort", cancelBody, { once: true });
  try {
    signal?.throwIfAborted();
    for (;;) {
      const { done, value } = await reader.read();
      signal?.throwIfAborted();
      if (done) break;
      bytes += value.byteLength;
      if (bytes > maxBytes) throw new Error(`${label} exceeds the byte limit`);
      chunks.push(value);
    }
  } catch (error) {
    cancelBody();
    throw error;
  } finally {
    signal?.removeEventListener("abort", cancelBody);
    reader.releaseLock();
  }
  // Match Response.json() and Response.text() when a UTF-8 byte order mark is present.
  return new TextDecoder().decode(Buffer.concat(chunks, bytes));
}

/**
 * Read client for the Blockscout v2 API, including its account-abstraction
 * service. Balances returned here are display-only; callers re-read them
 * on-chain. Lists use cursor pagination via next_page_params.
 */
export class IndexerClient {
  constructor(private apiBase: string) {}

  private async get(
    path: string,
    params?: Rec,
    { maxBytes, signal }: { maxBytes?: number; signal?: AbortSignal } = {},
  ): Promise<Rec> {
    const url = new URL(this.apiBase);
    url.pathname = url.pathname.replace(/\/$/, "") + path;
    for (const [k, v] of Object.entries(params ?? {})) {
      // next_page_params includes null-valued keys. Dropping them makes the
      // server ignore the cursor and repeat the first page.
      if (v === undefined) continue;
      url.searchParams.set(k, v === null ? "" : String(v));
    }
    const timeout = AbortSignal.timeout(30_000);
    const requestSignal = signal ? AbortSignal.any([signal, timeout]) : timeout;
    const res = await fetch(url, { redirect: "error", headers: { accept: "application/json" }, signal: requestSignal });
    if (!res.ok) {
      if (res.status === 404) {
        void res.body?.cancel().catch(() => {});
        throw new ExplorerNotFound(`Explorer API ${path} returned HTTP 404`);
      }
      if (maxBytes !== undefined) {
        void res.body?.cancel().catch(() => {});
        throw new Error(`Explorer API ${path} returned HTTP ${res.status}`);
      }
      // Only the start of an error body is shown, so a larger one is dropped rather than buffered.
      const detail = await readBoundedBody(res, MAX_ERROR_BODY_BYTES, requestSignal).then(b => `: ${b.slice(0, 300)}`, () => "");
      throw new Error(`Explorer API ${path} returned HTTP ${res.status}${detail}`);
    }
    const body = await readBoundedBody(res, maxBytes ?? MAX_EXPLORER_BYTES, requestSignal, "Explorer response");
    return JSON.parse(body) as Rec;
  }

  /** Follow cursor pagination up to `max` items. */
  private async getPaged(path: string, params: Rec, max: number, requireCompletePages = false, signal?: AbortSignal, onPage?: (items: Rec[]) => void, pageBytes = 1024 * 1024): Promise<Rec[]> {
    const out: Rec[] = [];
    let cursor: Rec | undefined;
    const filters = Object.fromEntries(Object.entries(params).filter(([, value]) => value !== undefined));
    const maxBytes = requireCompletePages || signal ? pageBytes : undefined;
    const visited = new Set<string>();
    for (let page = 0; page < 200 && out.length < max; page++) {
      const params = { ...cursor, ...filters };
      if (requireCompletePages) {
        const key = JSON.stringify(Object.keys(params).sort().map(name => [name, String(params[name] ?? "")]));
        if (visited.has(key)) throw new Error("Explorer repeated a pagination cursor");
        visited.add(key);
      }
      const body = await this.get(path, params, { maxBytes, signal });
      const batch = Array.isArray(body?.items) ? (body.items as Rec[]) : undefined;
      const next = body?.next_page_params;
      const invalid = () => new Error("Explorer returned an invalid list or pagination cursor");
      if (requireCompletePages && !batch) throw invalid();
      // Keep a valid page's items even when its cursor is bad, so a caller can use what arrived.
      if (batch) {
        const items = batch.slice(0, max - out.length);
        out.push(...items);
        onPage?.(items);
      }
      // The last page says so with a null cursor; a page without one is malformed, not complete.
      if (requireCompletePages && (next === undefined || (next !== null && (
        !batch!.length || typeof next !== "object" || Array.isArray(next) || !Object.keys(next).length
      )))) throw invalid();
      if (!next || !batch?.length) return out.slice(0, max);
      cursor = next as Rec;
    }
    if (requireCompletePages && cursor && out.length < max) throw new Error("Explorer pagination did not finish");
    return out.slice(0, max);
  }

  // Tokens
  async listAssets(params: { type?: string; q?: string; max?: number; requireCompletePages?: boolean; signal?: AbortSignal } = {}) {
    const max = params.max ?? 50;
    const raw = await this.getPaged("/tokens", { type: toBsType(params.type), q: params.q }, max, params.requireCompletePages, params.signal);
    return { total: undefined as number | undefined, items: raw.map(mapToken) };
  }

  /** Discover distinct token addresses from one ERC-20 page with a bounded decoded body. */
  async sampleAssetAddresses(max: number, requestSignal?: AbortSignal) {
    const timeout = AbortSignal.timeout(5_000);
    const signal = requestSignal ? AbortSignal.any([requestSignal, timeout]) : timeout;
    signal.throwIfAborted();
    // Return control at the sample deadline even if a transport does not settle on abort.
    let onAbort: () => void;
    const stopped = new Promise<never>((_, reject) => {
      onAbort = () => reject(signal.reason);
      signal.addEventListener("abort", onAbort, { once: true });
    });
    const page = await Promise.race([
      this.get("/tokens", { type: "ERC-20" }, { maxBytes: 256 * 1024, signal }),
      stopped,
    ]).finally(() => signal.removeEventListener("abort", onAbort));
    if (!Array.isArray(page?.items)) throw new Error("Explorer response has no token list");
    const addresses = new Set<Address>();
    for (const item of page.items) {
      if (addresses.size > max) break;
      const address: unknown = item?.address_hash;
      if (typeof address === "string" && isAddress(address) && address !== zeroAddress) {
        addresses.add(address.toLowerCase() as Address);
      }
    }
    return { addresses: [...addresses].slice(0, max), truncated: addresses.size > max || !!page.next_page_params };
  }

  async getAsset(assetId: string) {
    const t = await this.get(`/tokens/${assetId}`);
    return mapToken(t);
  }

  // Accounts
  async accountAssets(address: string, max = 200, signal?: AbortSignal) {
    // ERC-20 holdings only.
    const received: Rec[] = [];
    let interrupted = false;
    const raw = await this.getPaged(`/addresses/${address}/tokens`, { type: "ERC-20" }, max + 1, true, signal,
      page => { received.push(...page); }).catch(error => {
      if (received.length === 0) throw error;
      interrupted = true;
      return received;
    });
    const items = raw.slice(0, max).flatMap(r => {
      const token = (r?.token ?? {}) as Rec;
      if (typeof token.address_hash !== "string" || !isAddress(token.address_hash) || token.address_hash.toLowerCase() === zeroAddress) {
        interrupted = true;
        return [];
      }
      return [{
        assetId: token.address_hash,
        symbol: typeof token.symbol === "string" ? token.symbol : undefined,
        name: typeof token.name === "string" ? token.name : undefined,
        price: exchangeRate(token.exchange_rate),
        decimals: num(token.decimals),
        balance: r.value, // display-only; caller re-reads on-chain
      }];
    });
    if (interrupted && items.length === 0) throw new Error("Explorer returned no usable holdings");
    return { total: undefined as number | undefined, truncated: raw.length > max, interrupted, items };
  }

  async accountTransfers(address: string, max = 25) {
    const raw = await this.getPaged(`/addresses/${address}/token-transfers`, {}, max, true, undefined, undefined, MAX_EXPLORER_BYTES);
    return { total: undefined as number | undefined, items: raw.map(mapTransfer) };
  }

  /** User operations sent by this account. */
  async accountUserOpActivity(address: string, _direction?: string, max = 10) {
    const raw = await this.getPaged("/proxy/account-abstraction/operations", { sender: address }, max, true, undefined, undefined, MAX_EXPLORER_BYTES);
    return { total: undefined as number | undefined, items: raw.map(mapOpSummary) };
  }

  /** Plain transactions, where EOA activity appears. */
  async accountTransactions(address: string, _direction?: string, max = 10) {
    const raw = await this.getPaged(`/addresses/${address}/transactions`, {}, max, true, undefined, undefined, MAX_EXPLORER_BYTES);
    return { total: undefined as number | undefined, items: raw.map(mapTx) };
  }

  // User operations
  async getUserOperation(hash: string, signal?: AbortSignal) {
    const o = await this.get(`/proxy/account-abstraction/operations/${hash}`, undefined, { signal });
    return {
      hash: o.hash,
      sender: addr(o.sender),
      status: o.status === true ? "success" : o.status === false ? "failed" : o.status,
      success: o.status === true,
      transactionHash: o.transaction_hash,
      blockNumber: o.block_number,
      timestamp: o.timestamp,
      entryPoint: addr(o.entry_point),
      entryPointVersion: o.entry_point_version,
      nonce: o.nonce,
      fee: o.fee,
      gasUsed: o.gas_used,
      revertReason: o.revert_reason,
      paymaster: addr(o.paymaster),
      bundler: addr(o.bundler),
      executeTarget: addr(o.execute_target),
      callData: o.call_data,
      decodedCallData: o.decoded_call_data ?? o.decoded_execute_call_data,
    };
  }

  // Transactions
  async getTransaction(hash: string) {
    return mapTx(await this.get(`/transactions/${hash}`));
  }

  async transactionUserOperations(hash: string) {
    const raw = await this.getPaged("/proxy/account-abstraction/operations", { transaction_hash: hash }, 101, true);
    return { total: undefined as number | undefined, items: raw.slice(0, 100).map(mapOpSummary), truncated: raw.length > 100 };
  }

  async transactionTransfers(hash: string) {
    const raw = await this.getPaged(`/transactions/${hash}/token-transfers`, {}, 101, true);
    return { total: undefined as number | undefined, items: raw.slice(0, 100).map(mapTransfer), truncated: raw.length > 100 };
  }

  // Blocks
  async getBlock(hashOrNumber: string) {
    return mapBlock(await this.get(`/blocks/${hashOrNumber}`));
  }

  async blockTransactions(hashOrNumber: string, max = 50) {
    // One extra entry shows whether the block has more. Once `max` entries have arrived, a failure while
    // looking for it (a failed next page or a bad cursor) keeps them, reported as capped: more may exist.
    // Fewer entries stay an error, since they could pass for a complete list.
    const arrived: Rec[] = [];
    let raw: Rec[];
    try {
      raw = await this.getPaged(`/blocks/${hashOrNumber}/transactions`, {}, max + 1, true, undefined, items => arrived.push(...items), MAX_EXPLORER_BYTES);
    } catch (error) {
      if (arrived.length < max) throw error;
      return { truncated: true, items: arrived.slice(0, max).map(mapTx) };
    }
    return { truncated: raw.length > max, items: raw.slice(0, max).map(mapTx) };
  }

  async listBlocks(params: { max?: number } = {}) {
    const raw = await this.getPaged("/blocks", {}, params.max ?? 1);
    return { total: undefined as number | undefined, items: raw.map(mapBlock) };
  }
}

// Mappers
function mapToken(t: Rec) {
  return {
    assetId: t.address_hash,
    contract: t.address_hash,
    symbol: t.symbol,
    name: t.name,
    decimals: num(t.decimals),
    type: normType(t.type),
    price: exchangeRate(t.exchange_rate),
    totalHolders: num(t.holders_count),
    totalSupply: t.total_supply,
  };
}

function mapTransfer(r: Rec) {
  const token = (r.token ?? {}) as Rec;
  const total = (r.total ?? {}) as Rec;
  const index = typeof r.log_index === "string" && /^\d+$/.test(r.log_index) ? Number(r.log_index) : r.log_index;
  return {
    from: addr(r.from),
    to: addr(r.to),
    token: token.address_hash,
    symbol: token.symbol,
    decimals: num(total.decimals ?? token.decimals),
    amount: total.value ?? r.value,
    tokenId: total.token_id,
    logIndex: typeof index === "number" && Number.isSafeInteger(index) && index >= 0 ? index : undefined,
    transactionHash: r.transaction_hash,
    blockHash: r.block_hash,
    blockNumber: r.block_number, // present on both list variants; timestamp/method are only on the address-scoped one
    timestamp: r.timestamp ?? undefined,
    method: r.method ?? undefined,
    type: normType(token.type),
  };
}

function mapOpSummary(o: Rec) {
  return {
    hash: o.hash,
    sender: addr(o.sender ?? o.address),
    success: o.status === true,
    status: o.status === true ? "success" : o.status === false ? "failed" : o.status,
    transactionHash: o.transaction_hash,
    blockNumber: o.block_number,
    timestamp: o.timestamp,
    fee: o.fee,
    entryPointVersion: o.entry_point_version,
  };
}

function mapTx(t: Rec) {
  const fee = (t.fee ?? {}) as Rec;
  return {
    hash: t.hash,
    blockNumber: t.block_number,
    timestamp: t.timestamp,
    from: addr(t.from),
    to: addr(t.to),
    value: t.value,
    status: t.status ?? t.result,
    method: t.method,
    fee: fee.value ?? t.fee,
    gasUsed: t.gas_used,
    nonce: t.nonce,
    isBundle: t.method === "handleOps" || undefined,
  };
}

function mapBlock(b: Rec) {
  return {
    hash: b.hash,
    number: b.height ?? b.number,
    timestamp: b.timestamp,
    gasUsed: b.gas_used,
    gasLimit: b.gas_limit,
    baseFeePerGas: b.base_fee_per_gas,
    miner: addr(b.miner),
    txCount: b.transactions_count ?? b.transaction_count,
    burntFees: b.burnt_fees,
  };
}

export function makeIndexer(config: Config): IndexerClient {
  return new IndexerClient(config.endpoints.explorerApiUrl);
}
