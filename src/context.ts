import {
  BaseError,
  createPublicClient,
  http,
  formatUnits,
  getAddress,
  isAddress,
  type Address,
  type PublicClient,
} from "viem";
import type { Config } from "./config.js";
import { deriveSmartAccount } from "./network.js";
import { IndexerClient, makeIndexer } from "./indexer.js";
import { erc20Abi } from "./abi.js";
import { isTransportFailure } from "./agent-registry.js";

const CATALOG_TTL_MS = 300_000;
export const NATIVE = "native" as const;
/** Zero P-256 public key selects the EOA-owner path in the factory. */
export const ZERO32 = `0x${"0".repeat(64)}` as const;

export interface TokenInfo {
  /** Token contract address, or "native" for CENT. */
  address: Address | typeof NATIVE;
  symbol: string;
  name: string;
  decimals: number;
  /** USD price reported by the explorer, when available. */
  price?: number;
  /** Holder count, reported by the explorer, when available. */
  holders?: number;
}

export class Ctx {
  readonly client: PublicClient;
  readonly indexer: IndexerClient;
  private readonly gasDiscoveryClient: PublicClient;
  private tokenCache = new Map<string, TokenInfo>(); // key: lowercase address or "native"
  private tokenDecimals = new Map<string, number>(); // on-chain units, never overwritten by the explorer
  private tokenListLoaded = 0;
  private catalogPrices = new Map<string, number>();
  private tokenListFailedAt = 0;
  private tokenListInflight?: Promise<void>;

  constructor(readonly config: Config) {
    const transport = http(config.endpoints.rpcUrls[0], { fetchOptions: { redirect: "error" }, timeout: 20_000 });
    this.client = createPublicClient({ transport });
    this.gasDiscoveryClient = createPublicClient({ transport, ccipRead: false });
    this.indexer = makeIndexer(config);
  }

  /**
   * Keep gas discovery on the configured RPC and scope its fetches and retry delays to the signal.
   * Forward deadline and caller reasons as an AbortError, which viem's public actions recognize as cancellation.
   */
  deadlineClient(signal: AbortSignal): PublicClient {
    const ended = new AbortController();
    if (signal.aborted) ended.abort();
    else signal.addEventListener("abort", () => ended.abort(), { once: true });
    return this.gasDiscoveryClient.scope({ signal: ended.signal });
  }

  async isDeployed(address: Address): Promise<boolean> {
    const code = await this.client.getCode({ address });
    return !!code && code !== "0x";
  }

  /**
   * The smart account an owner EOA controls. The CREATE2 address is
   * deterministic and can receive funds before the account is deployed.
   */
  async deriveSmartAccount(owner: Address, salt = 0n): Promise<Address> {
    return deriveSmartAccount(this.config, owner, salt);
  }

  /** Validate and checksum an address argument. */
  resolveAccount(address?: string): Address {
    if (!address) throw new Error("An `address` is required.");
    if (!isAddress(address)) throw new Error(`Not a valid address: ${address}`);
    return getAddress(address);
  }

  /** Load the token list into the cache, refreshed every five minutes. */
  private async loadTokenList(): Promise<void> {
    // A clock that moves backwards ends the wait, as catalogPrice treats a future load as expired.
    const since = (at: number) => Date.now() - at;
    if (since(this.tokenListLoaded) >= 0 && since(this.tokenListLoaded) < CATALOG_TTL_MS) return;
    if (since(this.tokenListFailedAt) >= 0 && since(this.tokenListFailedAt) < 20_000) return; // backoff after a failure
    if (this.tokenListInflight) return this.tokenListInflight; // dedupe concurrent callers

    this.tokenListInflight = (async () => {
      try {
        const { items } = await this.indexer.listAssets({ max: 5000, signal: AbortSignal.timeout(5_000) });
        const prices = new Map<string, number>();
        for (const raw of items) {
          const a = raw as Record<string, unknown>;
          const contract = (a.contract || a.assetId) as string | undefined;
          if (!contract || !isAddress(contract)) continue;
          if (a.type !== "ERC20" && a.type !== "erc20" && a.type !== "native") continue;
          if (typeof a.price === "number" && Number.isFinite(a.price) && a.price >= 0) prices.set(contract.toLowerCase(), a.price);
          else prices.delete(contract.toLowerCase());
          this.tokenCache.set(contract.toLowerCase(), {
            address: getAddress(contract),
            symbol: String(a.symbol ?? ""),
            name: String(a.name ?? ""),
            decimals: Number(a.decimals ?? 18),
            holders: typeof a.totalHolders === "number" ? a.totalHolders : undefined,
          });
        }
        this.catalogPrices = prices;
        this.tokenListLoaded = Date.now();
        this.tokenListFailedAt = 0;
      } catch {
        // Explorer unavailable; addresses still resolve on-chain.
        this.tokenListFailedAt = Date.now();
      } finally {
        this.tokenListInflight = undefined;
      }
    })();
    return this.tokenListInflight;
  }

  nativeToken(): TokenInfo {
    return { address: NATIVE, symbol: this.config.identity.nativeSymbol, name: `${this.config.identity.nativeSymbol} (native)`, decimals: 18 };
  }

  /** Resolve authoritative units separately from optional labels. */
  readAddressToken(address: Address, client = this.client, blockNumber?: bigint) {
    const key = address.toLowerCase(), listed = this.tokenCache.get(key);
    const token = (async () => {
      const cachedDecimals = blockNumber === undefined ? this.tokenDecimals.get(key) : undefined;
      const decimals = cachedDecimals ?? await client.readContract({ address, abi: erc20Abi, functionName: "decimals", blockNumber });
      if (!Number.isInteger(decimals) || decimals < 0 || decimals > 255) throw new Error("Invalid on-chain token decimals");
      if (blockNumber === undefined) this.tokenDecimals.set(key, decimals);
      return { ...listed, address, symbol: listed?.symbol ?? "?", name: listed?.name ?? "?", decimals };
    })();
    const withLabels = async (signal?: AbortSignal): Promise<TokenInfo> => {
      const labelClient = signal && (!listed?.symbol || !listed?.name) && !signal.aborted
        ? this.deadlineClient(signal) : client;
      const expired = signal && !signal.aborted ? new Promise<undefined>(resolve => {
        signal.addEventListener("abort", () => resolve(undefined), { once: true });
      }) : undefined;
      const readLabel = (functionName: "symbol" | "name") => {
        if (signal?.aborted) return;
        const read = labelClient.readContract({ address, abi: erc20Abi, functionName, blockNumber }).catch(() => undefined);
        return expired ? Promise.race([read, expired]) : read;
      };
      const [info, symbol, name] = await Promise.all([
        token, listed?.symbol ?? readLabel("symbol"), listed?.name ?? readLabel("name"),
      ]);
      const labelled = { ...info, symbol: symbol ?? "?", name: name ?? "?" };
      // Pricing or label reads can outlast an explorer refresh. Keep the newer entry.
      if (blockNumber === undefined && symbol !== undefined && name !== undefined && this.tokenCache.get(key) === listed) {
        this.tokenCache.set(key, labelled);
      }
      // Labels can outlive their catalog snapshot. Attach a price only at read time.
      return { ...labelled, price: this.catalogPrice(address)?.price };
    };
    return { token, withLabels };
  }

  /** Resolve a symbol, address, or the native symbol to a token. */
  async resolveToken(ref: string, { loadExplorer = true, client = this.client }: { loadExplorer?: boolean; client?: PublicClient } = {}): Promise<TokenInfo> {
    const trimmed = ref.trim();
    if (trimmed.toUpperCase() === this.config.identity.nativeSymbol || trimmed.toLowerCase() === "native") {
      return this.nativeToken();
    }
    if (isAddress(trimmed)) {
      if (loadExplorer) {
        // Cached labels outlive catalog prices. Refresh an expired catalog without delaying a cached lookup.
        if (!this.tokenCache.has(trimmed.toLowerCase())) await this.loadTokenList();
        else void this.loadTokenList();
      }
      return this.readAddressToken(getAddress(trimmed), client).withLabels();
    }
    const symbol = trimmed.toUpperCase();
    // An empty query would list every token rather than search for one.
    if (!symbol) throw new TokenSymbolError("unknown", "Pass a token symbol or the token's 0x address.");
    const { canonicalTokens, contracts } = this.config.manifest;
    const canonical = symbol === "WCENT" ? contracts.wcent : canonicalTokens[symbol];
    if (canonical) return this.resolveToken(canonical.address, { loadExplorer, client });

    // The catalog cache may omit tokens beyond its limit, and a prior address lookup can populate it.
    // Confirm a noncanonical symbol with a fresh targeted search before using it in an operation.
    const searchLimit = 50;
    const unverifiable = () => new TokenSymbolError(
      "unverifiable",
      `Could not verify a unique address for token symbol "${ref}". Confirm the token's 0x address with the user and pass it directly.`,
    );
    const search = await this.indexer.listAssets({
      q: trimmed, type: "ERC20", max: searchLimit + 1, requireCompletePages: true, signal: AbortSignal.timeout(10_000),
    }).catch(() => { throw unverifiable(); });
    // A cut-off search can miss a contract with this symbol, so neither a match nor a candidate list is complete.
    if (search.items.length > searchLimit) throw unverifiable();

    const matches = new Map<Address, (typeof search.items)[number]>();
    for (const candidate of search.items) {
      if (String(candidate.symbol ?? "").toUpperCase() !== symbol) continue;
      const contract = candidate.contract || candidate.assetId;
      if (typeof contract !== "string" || !isAddress(contract)) throw unverifiable();
      matches.set(getAddress(contract), candidate);
    }
    const addresses = new Set(matches.keys());
    for (const token of this.tokenCache.values()) {
      if (token.address !== NATIVE && token.symbol.toUpperCase() === symbol) addresses.add(getAddress(token.address));
    }
    if (addresses.size === 0) {
      throw new TokenSymbolError(
        "unknown",
        `Unknown token "${ref}". Use list_assets to see available tokens, or pass the token's 0x address.`,
      );
    }
    if (addresses.size > 1) {
      const candidates = [...addresses].sort();
      throw new TokenSymbolError(
        "ambiguous",
        `Token symbol "${ref}" is ambiguous on Incentiv: ${candidates.join(", ")}. Confirm the address with the user, then pass it directly.`,
        candidates,
      );
    }
    // A token known only from the cache is missing from the search, so the search cannot confirm it.
    if (matches.size === 0) throw unverifiable();
    const [address, candidate] = matches.entries().next().value!;
    // Explorer metadata can lag a contract update. Check the selected address's symbol before using it.
    // An RPC failure is reported as itself, since retrying can succeed. A contract that rejects the read, or answers
    // with something other than a string (some older tokens return bytes32), cannot be verified.
    const actualSymbol = await client.readContract({ address, abi: erc20Abi, functionName: "symbol" }).catch((error: unknown) => {
      throw error instanceof BaseError && !isTransportFailure(error) ? unverifiable() : error;
    });
    if (typeof actualSymbol !== "string" || actualSymbol.toUpperCase() !== symbol) throw unverifiable();
    const info = await this.readAddressToken(address, client).token;
    return {
      ...info,
      symbol: actualSymbol,
      name: typeof candidate.name === "string" && candidate.name ? candidate.name : info.name,
      price: candidate.price,
      holders: candidate.totalHolders ?? info.holders,
    };
  }

  /** Token discovery metadata; resolve a token before using its units. */
  async knownTokens(): Promise<TokenInfo[]> {
    await this.loadTokenList();
    return this.cachedTokens();
  }

  /** Only the most recent complete catalog load can supply fallback prices. */
  catalogPrice(address: Address) {
    const age = Date.now() - this.tokenListLoaded;
    if (age < 0 || age >= CATALOG_TTL_MS) return;
    const price = this.catalogPrices.get(address.toLowerCase());
    return price === undefined ? undefined : { price, fetchedAt: this.tokenListLoaded };
  }

  cachedTokens(): TokenInfo[] {
    return [...this.tokenCache.values()].map(token => ({
      ...token, price: token.address === NATIVE ? undefined : this.catalogPrice(token.address)?.price,
    }));
  }

  explorerTx(hash: string): string {
    return `${this.config.endpoints.explorerUrl}/tx/${hash}`;
  }
  explorerOp(hash: string): string {
    return `${this.config.endpoints.explorerUrl}/op/${hash}`;
  }
  explorerAddress(addr: string): string {
    return `${this.config.endpoints.explorerUrl}/address/${addr}`;
  }
}

/** A symbol that no contract has, that several share, or whose lookup could not verify a single address. */
export class TokenSymbolError extends Error {
  constructor(
    readonly reason: "unknown" | "ambiguous" | "unverifiable",
    message: string,
    readonly candidates: Address[] = [],
  ) {
    super(message);
    this.name = "TokenSymbolError";
  }
}

export function fmtAmount(raw: bigint, decimals: number): string {
  return formatUnits(raw, decimals);
}
