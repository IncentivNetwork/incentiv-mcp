import { readBoundedBody } from "./indexer.js";
import { agentRegistryAbi, registryPinsMatch, REGISTRY_IMPLEMENTATION_SLOT } from "./agent-registry.js";
import { homedir } from "node:os";
import { join } from "node:path";
import { setTimeout as delay } from "node:timers/promises";
import { concatHex, decodeFunctionResult, encodeAbiParameters, encodeFunctionData, getContractAddress, keccak256, parseAbi, toHex, type Address, type Hex } from "viem";
import { canonicalJson, localContractPins, parseConfig, registryContractPins, registryFreeManifestId, remoteContractPins, type Config, type ContractPin, type WalletNetworkIdentity } from "./config.js";

export class NetworkError extends Error {
  constructor(readonly code: "wallet_network_mismatch" | "capability_manifest_unapproved" | "network_verification_failed", message: string,
    readonly pinMismatch = false) {
    super(`${code}: ${message}`);
  }
}

// Legacy default namespace. Named profiles are explicit local startup choices;
// network configuration never selects another wallet path.
export function walletDirectory(): string {
  return join(homedir(), ".incentiv-mcp", "wallet");
}

export function assertWalletNetwork(cfg: Config, wallet: {
  networkIdentity: WalletNetworkIdentity;
  approvedCapabilityManifestId: Hex;
  registryFreeManifestId?: Hex;
}): void {
  if (canonicalJson(wallet.networkIdentity) !== canonicalJson(cfg.identity)) {
    throw new NetworkError("wallet_network_mismatch", "The existing wallet belongs to a different network identity. For the supported Incentiv account upgrade, use wallet upgrade-implementation in your local terminal");
  }
  // The registry is optional: a wallet that has not approved these registry pins keeps every other capability
  // it did approve. Registry operations require approval themselves (assertRegistryApproved).
  const registryFree = registryFreeManifestId(cfg);
  if (wallet.approvedCapabilityManifestId !== cfg.manifest.manifestId && wallet.approvedCapabilityManifestId !== registryFree && wallet.registryFreeManifestId !== registryFree) {
    throw new NetworkError("capability_manifest_unapproved", "The wallet has not approved this capability manifest. Review it with wallet capabilities approve in your local terminal");
  }
}

const factoryAbi = parseAbi([
  "function accountBeacon() view returns (address)",
  "function getAddress(address owner, bytes32[2] publicKey, uint256 salt) view returns (address)",
]);
const beaconAbi = parseAbi(["function implementation() view returns (address)"]);
const initializeAbi = parseAbi(["function initialize(address owner, bytes32[2] publicKey)"]);
const zero32 = toHex(0n, { size: 32 });

export function deriveSmartAccount(cfg: Config, owner: Address, salt = 0n): Address {
  if (/^0x0{40}$/i.test(owner) || salt < 0n || salt >= 2n ** 256n) throw new Error("Invalid account owner or salt");
  if (keccak256(cfg.accountCreationCode) !== cfg.identity.accountInitCodeHash) throw new Error("Account creation bytecode hash mismatch");
  const initializer = encodeFunctionData({ abi: initializeAbi, functionName: "initialize", args: [owner, [zero32, zero32]] });
  const bytecode = concatHex([cfg.accountCreationCode, encodeAbiParameters(
    [{ type: "address" }, { type: "bytes" }], [cfg.identity.accountBeacon.address, initializer],
  )]);
  return getContractAddress({ opcode: "CREATE2", from: cfg.identity.accountFactory.address, salt: toHex(salt, { size: 32 }), bytecode });
}

export type RpcRequest = (url: string, method: string, params: unknown[]) => Promise<unknown>;

// Verification reads one value at a time (bytecode, genesis block without full transactions,
// or a small scalar/ABI result). Bound decoded bytes even when an endpoint streams or compresses them.
const MAX_VERIFICATION_RESPONSE_BYTES = 1024 * 1024;

class RpcUnavailable extends Error {}
async function rpcRequest(url: string, method: string, params: unknown[], signal?: AbortSignal): Promise<unknown> {
  // These are verification reads only. Retry transient transport failures, never
  // a returned identity/code mismatch, and never signing or broadcast work.
  for (let attempt = 0; ; attempt++) {
    signal?.throwIfAborted();
    let reason = "invalid RPC response", retry = false;
    try {
      const timeout = AbortSignal.timeout(20_000);
      const requestSignal = signal ? AbortSignal.any([signal, timeout]) : timeout;
      const response = await fetch(url, {
        redirect: "error", method: "POST", headers: { "content-type": "application/json" },
        body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }), signal: requestSignal,
      });
      if (!response.ok) {
        reason = `HTTP ${response.status}`;
        retry = [408, 429, 500, 502, 503, 504].includes(response.status);
        await response.body?.cancel().catch(() => {});
      } else {
        const body = JSON.parse(await readBoundedBody(response, MAX_VERIFICATION_RESPONSE_BYTES, requestSignal)) as { result?: unknown; error?: { code?: number } } | null;
        if (body && !body.error && body.result !== undefined) return body.result;
        const code = body?.error?.code;
        if (typeof code === "number" && Number.isSafeInteger(code)) {
          reason = `RPC error ${code}`;
          retry = [-32000, -32002, -32005, -32007, -32603].includes(code);
        }
      }
    } catch (error) {
      signal?.throwIfAborted();
      const code = (error as { cause?: { code?: string } })?.cause?.code;
      retry = (error instanceof Error && error.name === "TimeoutError") || ["ECONNRESET", "ETIMEDOUT", "EAI_AGAIN", "UND_ERR_CONNECT_TIMEOUT", "UND_ERR_HEADERS_TIMEOUT", "UND_ERR_SOCKET"].includes(code ?? "");
      reason = retry ? "connection interrupted or timed out" : "connection or response failure";
    }
    if (!retry || attempt === 2) throw new RpcUnavailable(`${method} unavailable (${reason}; ${attempt + 1} attempt(s))`);
    await delay(500 * (attempt + 1), undefined, { signal });
  }
}

class ContractMismatch extends Error {}

async function verifyPins(url: string, pins: ContractPin[], block: Hex, request: RpcRequest, signal?: AbortSignal): Promise<void> {
  const unique = new Map(pins.map((p) => [p.address.toLowerCase(), p]));
  const checks = [...unique.values()].map(async (pin) => {
    const code = await request(url, "eth_getCode", [pin.address, block]);
    // Empty bytecode proves the contract is absent. A malformed response proves nothing.
    if (typeof code !== "string" || !/^0x(?:[0-9a-fA-F]{2})*$/.test(code)) {
      throw new RpcUnavailable("eth_getCode returned invalid bytecode");
    }
    if (code === "0x" || keccak256(code as Hex) !== pin.codeHash) {
      throw new ContractMismatch(`Contract code mismatch at ${pin.address}`);
    }
  });
  await verifyChecks(checks, signal, error => error instanceof ContractMismatch);
}

// Deadline-bound callers (bridge quotes and remote broadcasts) prefer a verified mismatch over
// a sibling outage, both among pins on one RPC and among RPCs on the selected networks.
// A mismatch is reported as soon as it arrives; an outage waits for siblings that may still prove one.
async function verifyChecks(checks: Promise<void>[], signal: AbortSignal | undefined, mismatch: (error: unknown) => boolean) {
  if (!signal) {
    await Promise.all(checks);
    return;
  }
  const mismatched = new Promise<never>((_, reject) => {
    for (const check of checks) check.catch(error => { if (mismatch(error)) reject(error); });
  });
  const failures = (await Promise.race([Promise.allSettled(checks), mismatched])).filter(result => result.status === "rejected");
  const failure = failures.find(result => mismatch(result.reason)) ?? failures[0];
  if (failure) throw failure.reason;
}

export type NetworkScope = "local" | "all" | "capability" | { remoteChain: string; includeLocal: boolean };

/** Verify the selected networks and their pins. Capability approval also checks the registry. */
export async function verifyNetwork(cfg: Config, request?: RpcRequest, scope: NetworkScope = "all", signal?: AbortSignal): Promise<void> {
  parseConfig(cfg);
  const read: RpcRequest = request ?? ((url, method, params) => rpcRequest(url, method, params, signal));
  const checkRegistry = scope === "capability" && !!cfg.manifest.agentRegistry;
  const verifyChain = async (url: string, expectedChain: number, pins: ContractPin[], local: boolean, label: string) => {
    try {
      // As with bytecode, only a well-formed reply can prove a mismatch. A malformed one is an outage.
      const chain = await read(url, "eth_chainId", []);
      if (typeof chain !== "string" || !/^0x[0-9a-fA-F]+$/.test(chain)) throw new RpcUnavailable("eth_chainId returned an invalid response");
      if (BigInt(chain) !== BigInt(expectedChain)) throw new Error("Chain ID mismatch");
      if (local) {
        const genesis = await read(url, "eth_getBlockByNumber", ["0x0", false]) as { hash?: unknown } | null;
        const hash = genesis?.hash;
        if (typeof hash !== "string" || !/^0x[0-9a-fA-F]{64}$/.test(hash)) throw new RpcUnavailable("eth_getBlockByNumber returned an invalid response");
        if (hash.toLowerCase() !== cfg.identity.genesisHash.toLowerCase()) throw new Error("Genesis hash mismatch");
      }
      const block = await read(url, "eth_blockNumber", []);
      if (typeof block !== "string" || !/^0x[0-9a-f]+$/i.test(block)) throw new Error("Invalid block height");
      await verifyPins(url, pins, block as Hex, read, signal);
      if (local) {
        const call = async (to: Address, data: Hex) => {
          const result = await read(url, "eth_call", [{ to, data }, block]);
          // Empty return data is a well-formed reply; a non-hex or odd-length one proves nothing.
          if (typeof result !== "string" || !/^0x(?:[0-9a-fA-F]{2})*$/.test(result)) throw new RpcUnavailable("eth_call returned an invalid response");
          return result.toLowerCase() as Hex;
        };
        if (checkRegistry) {
          const proxy = cfg.manifest.agentRegistry!.proxy.address;
          const slot = await read(url, "eth_getStorageAt", [proxy, REGISTRY_IMPLEMENTATION_SLOT, block]);
          // Compared before the domain call: an upgraded implementation may not answer it, which would read as an RPC failure.
          if (typeof slot !== "string" || !/^0x[0-9a-fA-F]+$/.test(slot)) throw new RpcUnavailable("eth_getStorageAt returned an invalid response");
          if (BigInt(slot) !== BigInt(cfg.manifest.agentRegistry!.implementation.address)) throw new Error("Registry implementation mismatch");
          const data = await call(proxy, encodeFunctionData({ abi: agentRegistryAbi, functionName: "eip712Domain" }));
          const domain = decodeFunctionResult({ abi: agentRegistryAbi, functionName: "eip712Domain", data });
          if (!registryPinsMatch(cfg, slot, domain)) throw new Error("Registry implementation or signing domain mismatch");
        }
        const { accountFactory, accountBeacon, accountImplementation } = cfg.identity;
        const beacon = await call(accountFactory.address, encodeFunctionData({ abi: factoryAbi, functionName: "accountBeacon" }));
        const encodedAddress = (address: Address) => encodeAbiParameters([{ type: "address" }], [address]);
        if (beacon !== encodedAddress(accountBeacon.address)) throw new Error("Factory beacon mismatch");
        const implementation = await call(accountBeacon.address, encodeFunctionData({ abi: beaconAbi, functionName: "implementation" }));
        if (implementation !== encodedAddress(accountImplementation.address)) throw new Error("Account implementation mismatch");
        const owner = "0x0000000000000000000000000000000000000001";
        const account = await call(accountFactory.address, encodeFunctionData({ abi: factoryAbi, functionName: "getAddress", args: [owner, [zero32, zero32], 0n] }));
        if (account !== encodedAddress(deriveSmartAccount(cfg, owner))) throw new Error("Factory derivation mismatch");
      }
    } catch (error) {
      // Avoid forwarding RPC bodies, URL credentials or generic serialized objects.
      const mismatch = error instanceof Error && /^(Chain ID|Genesis hash|Contract code|Factory beacon|Account implementation|Factory derivation|Registry )/.test(error.message);
      const reason = error instanceof RpcUnavailable || mismatch || (error instanceof Error && error.message === "Invalid block height")
        ? error.message : "RPC verification unavailable";
      throw new NetworkError("wallet_network_mismatch", `${label}: ${reason}`, mismatch);
    }
  };
  const selected = typeof scope === "object" ? scope : undefined;
  const remoteNames = scope === "local" || !cfg.manifest.bridge.enabled ? []
    : selected ? [selected.remoteChain] : Object.keys(cfg.manifest.bridge.remoteChains);
  if (selected && (!remoteNames.length || !Object.hasOwn(cfg.manifest.bridge.remoteChains, selected.remoteChain))) {
    throw new NetworkError("wallet_network_mismatch", "Unknown bridge network");
  }
  const checks = [
    ...(selected?.includeLocal === false ? [] : cfg.endpoints.rpcUrls.map((url, index) => verifyChain(url, cfg.identity.chainId, [...localContractPins(cfg), ...(checkRegistry ? registryContractPins(cfg) : [])], true, `local RPC ${index + 1}`))),
    ...remoteNames.flatMap(name => cfg.endpoints.remoteChains[name].rpcUrls.map((url, index) =>
      verifyChain(url, cfg.manifest.bridge.remoteChains[name].chainId, remoteContractPins(cfg, name), false, `${name} RPC ${index + 1}`))),
  ];
  await verifyChecks(checks, signal, error => error instanceof NetworkError && error.pinMismatch);
}

export function networkStatusFields(cfg: Config) {
  const i = cfg.identity;
  return {
    network_id: i.networkId, network_identity: i, manifest_id: cfg.manifest.manifestId, capability_manifest: cfg.manifest,
    genesis_hash: i.genesisHash, account_derivation: i.accountDerivation, account_init_code_hash: i.accountInitCodeHash,
    account_version: i.accountVersion, native_symbol: i.nativeSymbol, user_op_version: i.userOpVersion, signing_scheme: i.signingScheme,
  };
}

/** Phase 3 calls this before wallet creation/loading and every signing session. */
export async function verifyWalletSession(cfg: Config, wallet?: Parameters<typeof assertWalletNetwork>[1], scope: NetworkScope = "local"): Promise<void> {
  if (wallet) assertWalletNetwork(cfg, wallet);
  await verifyNetwork(cfg, undefined, scope);
}
