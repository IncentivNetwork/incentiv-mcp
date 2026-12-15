import { BaseError, BlockNotFoundError, ContractFunctionRevertedError, ContractFunctionZeroDataError, HttpRequestError, InternalRpcError, InvalidInputRpcError, LimitExceededRpcError, ResourceUnavailableRpcError, RpcRequestError, TimeoutError, decodeErrorResult, decodeEventLog, encodeFunctionData, getAddress, getContract, hashTypedData, keccak256, parseAbi, type Address, type Hex, type PublicClient } from "viem";
import { z } from "zod";
import type { Config } from "./config.js";
import type { Intent } from "./wallet/journal.js";
import { WalletError } from "./wallet/errors.js";
import { sameAddress, uint } from "./wallet/policy.js";

export const REGISTRY_IMPLEMENTATION_SLOT = "0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc";
export const agentRegistryAbi = parseAbi([
  "function link(address parent,address agent,uint256 parentDeadline,bytes parentSig,uint256 agentDeadline,bytes agentSig)",
  "function unlink()", "function unlinkAgent(address agent)", "function invalidateNonce()",
  "function parentOf(address agent) view returns(address)", "function agentsOf(address parent) view returns(address[])",
  "function agentCount(address parent) view returns(uint256)", "function maxAgentsPerParent() view returns(uint256)",
  "function isIncentivAccount(address account) view returns(bool)", "function isAccountFactory(address factory) view returns(bool)",
  "function parentLinkDigest(address parent,address agent,uint256 deadline) view returns(bytes32)",
  "function agentLinkDigest(address parent,address agent,uint256 deadline) view returns(bytes32)",
  "function nonces(address account) view returns(uint256)",
  "function eip712Domain() view returns(bytes1 fields,string name,string version,uint256 chainId,address verifyingContract,bytes32 salt,uint256[] extensions)",
  "event AgentLinked(address indexed parent,address indexed agent)",
  "event AgentUnlinked(address indexed parent,address indexed agent,address indexed by)",
  "event NonceInvalidated(address indexed account,uint256 nonce)",
  "error AgentLimitReached(address parent,uint256 maxAgents)", "error AgentAlreadyHasParent(address agent)",
  "error ParentIsAgent(address parent)", "error AgentIsParent(address agent)",
  "error ParentNotIncentivAccount(address parent)", "error AgentNotIncentivAccount(address agent)",
  "error NotLinked(address account)", "error SelfLink()", "error UnlinkDisabled()",
  "error InvalidParentSignature()", "error InvalidAgentSignature()", "error SignatureExpired(uint256 deadline)",
]);
const accountSignatureAbi = parseAbi(["function isValidSignature(bytes32 hash,bytes signature) view returns(bytes4)"]);
/** A registry participant: any address except zero, which the registry uses for "none". */
export const registryAddressSchema = z.string().regex(/^0x[0-9a-fA-F]{40}$/).refine(a => !/^0x0{40}$/i.test(a), "Zero address is not an account");
export const registryApprovalSchema = z.strictObject({
  version: z.literal(1), chain_id: z.number().int().positive().max(Number.MAX_SAFE_INTEGER), registry: registryAddressSchema,
  parent: registryAddressSchema, agent: registryAddressSchema, parent_nonce: uint,
  parent_deadline: uint.refine(s => BigInt(s) <= BigInt(Number.MAX_SAFE_INTEGER)),
  // Generous for EOA and passkey signatures; every accepted request occupies the capped journal.
  parent_signature: z.string().max(8194).regex(/^0x(?:[0-9a-fA-F]{2})+$/),
});
export type RegistryApproval = z.infer<typeof registryApprovalSchema>;
export function registryRevertCode(data: Hex): string | undefined {
  try {
    const { errorName } = decodeErrorResult({ abi: agentRegistryAbi, data });
    return ({ NotLinked: "registry_link_changed", UnlinkDisabled: "registry_unlink_unsupported", SelfLink: "registry_ineligible", InvalidAgentSignature: "registry_agent_signature_invalid", InvalidParentSignature: "registry_approval_invalid", SignatureExpired: "registry_approval_expired", AgentLimitReached: "registry_limit_reached", AgentAlreadyHasParent: "registry_already_linked", ParentIsAgent: "registry_ineligible", AgentIsParent: "registry_ineligible", ParentNotIncentivAccount: "registry_ineligible", AgentNotIncentivAccount: "registry_ineligible" } as Record<string, string>)[errorName];
  } catch { return undefined; }
}
/**
 * The contract itself refused the call. viem also reports a node's -32603 internal error as a revert, which says nothing
 * about the contract. Some nodes report a revert without data as -32000 "execution reverted", which viem does not decode.
 */
export function isContractRejection(error: unknown): boolean {
  if (!(error instanceof BaseError)) return false;
  if (error.walk(cause => cause instanceof ContractFunctionZeroDataError || (cause instanceof InvalidInputRpcError && /revert/i.test(cause.message)))) return true;
  const reverted = error.walk(cause => cause instanceof ContractFunctionRevertedError) as ContractFunctionRevertedError | null;
  if (!reverted) return false;
  return !error.walk(cause => cause instanceof InternalRpcError) || !!reverted.data || !!reverted.signature || /revert/i.test(reverted.reason ?? "");
}
/** The RPC failed to answer, so the call may succeed on retry. */
export function isTransportFailure(error: unknown): boolean {
  // Some nodes report contract reverts as -32603; an answer from the contract is never retryable.
  if (!(error instanceof BaseError) || isContractRejection(error)) return false;
  // A lagging node behind a load-balanced URL misses the pinned block, or answers -32000 ("header not found",
  // "missing trie node"), as the pin verification transport also retries. Some nodes use -32000 for a revert without data.
  // Providers report rate limits as -32007 or 429, in a 200 or a 429 response. HTTP 408 and 5xx are outages, as in the pin
  // verification and bundler transports.
  return !!error.walk(cause => cause instanceof InvalidInputRpcError ? !/revert/i.test(cause.message)
    : cause instanceof RpcRequestError && (cause.code === -32007 || cause.code === 429 || cause.status === 408 || cause.status === 429 || (cause.status !== undefined && cause.status >= 500))
      || [HttpRequestError, TimeoutError, InternalRpcError, LimitExceededRpcError, ResourceUnavailableRpcError, BlockNotFoundError].some(type => cause instanceof type));
}
export const isRegistryIntent = (intent: Intent) => intent.kind === "link_agent" || intent.kind === "unlink_agent" || intent.kind === "revoke_agent_consent";
export function registryCapability(cfg: Config) {
  const capability = cfg.manifest.agentRegistry;
  if (!capability) throw new WalletError("registry_unavailable", "Agent Registry is not enabled in this network's approved manifest");
  return capability;
}
/** A wallet can open under a manifest that adds the registry before approving it; registry use still requires approval. */
export function assertRegistryApproved(cfg: Config, wallet: { approvedCapabilityManifestId: string }) {
  registryCapability(cfg);
  if (wallet.approvedCapabilityManifestId !== cfg.manifest.manifestId) throw new WalletError("capability_manifest_unapproved", "This wallet has not approved the Agent Registry. Review it with wallet capabilities approve in your local terminal");
}
/** The registry's EIP-712 signing domain name and version, pinned at deployment checks and used for local digests. */
export const REGISTRY_DOMAIN = { name: "Incentiv Agent Registry", version: "1" } as const;
export function registryPinsMatch(cfg: Config, slot: string | undefined, domain: readonly [string, string, string, bigint, string, ...unknown[]]): boolean {
  const cap = registryCapability(cfg);
  return !!slot && /^0x[0-9a-fA-F]+$/.test(slot) && BigInt(slot) === BigInt(cap.implementation.address)
    && domain[0] === "0x0f" && domain[1] === REGISTRY_DOMAIN.name && domain[2] === REGISTRY_DOMAIN.version
    && domain[3] === BigInt(cfg.identity.chainId) && sameAddress(domain[4], cap.proxy.address);
}
export async function verifyRegistryDeployment(client: PublicClient, cfg: Config, blockNumber: bigint) {
  const cap = registryCapability(cfg);
  const [proxy, implementation, slot, domain] = await Promise.all([
    client.getCode({ address: cap.proxy.address, blockNumber }), client.getCode({ address: cap.implementation.address, blockNumber }),
    client.getStorageAt({ address: cap.proxy.address, slot: REGISTRY_IMPLEMENTATION_SLOT, blockNumber }),
    client.readContract({ address: cap.proxy.address, abi: agentRegistryAbi, functionName: "eip712Domain", blockNumber }),
  ]);
  if (!proxy || !implementation || keccak256(proxy) !== cap.proxy.codeHash || keccak256(implementation) !== cap.implementation.codeHash || !registryPinsMatch(cfg, slot, domain)) {
    throw new WalletError("registry_verification_failed", "Registry implementation or signing domain changed");
  }
}
export async function registryStatus(client: PublicClient, cfg: Config, agent: Address, parent?: Address, blockNumber?: bigint) {
  const cap = registryCapability(cfg);
  const { read } = getContract({ address: cap.proxy.address, abi: agentRegistryAbi, client });
  const opts = { blockNumber };
  const [agentParent, agentChildren, agentEligible, factoryAllowed, maximum] = await Promise.all([
    read.parentOf([agent], opts), read.agentCount([agent], opts), read.isIncentivAccount([agent], opts),
    read.isAccountFactory([cfg.identity.accountFactory.address], opts), read.maxAgentsPerParent(opts),
  ]);
  const parentState = parent ? await Promise.all([read.isIncentivAccount([parent], opts), read.parentOf([parent], opts), read.agentCount([parent], opts), read.nonces([parent], opts)]) : undefined;
  return { chain_id: cfg.identity.chainId, registry: cap.proxy.address, agent, parent: agentParent as Address,
    agent_is_parent: agentChildren > 0n, agent_eligible: Boolean(agentEligible), factory_allowed: Boolean(factoryAllowed),
    max_agents: maximum.toString(), requested_parent: parent, parent_eligible: parentState ? Boolean(parentState[0]) : undefined,
    parent_is_agent: parentState ? !/^0x0{40}$/i.test(parentState[1]) : undefined,
    parent_agent_count: parentState?.[2].toString(), parent_nonce: parentState?.[3].toString() };
}
/** Why this agent cannot link to any parent; the contract checks a deployed agent itself and the factory only for a new one. */
export function linkBlocker(status: { parent: string; agent_is_parent: boolean; agent_eligible: boolean; factory_allowed: boolean }, deployed: boolean): [code: string, message: string] | undefined {
  if (!/^0x0{40}$/i.test(status.parent)) return ["registry_already_linked", "Agent is already permanently connected to a Portal account"];
  if (status.agent_is_parent) return ["registry_ineligible", "Account roles or allowed factories do not permit this link"];
  // The registry's factory allowlist can change, so this refusal is temporary. A deployed agent is eligible exactly when the
  // factory that deployed it (the configured one, checked when reading state) is allowed, so the same refusal applies to it.
  if (!status.factory_allowed && (!deployed || !status.agent_eligible)) return ["registry_factory_not_allowed", "The Agent Registry does not currently allow this account's factory, so this agent cannot link yet; retry once it does"];
  if (deployed && !status.agent_eligible) return ["registry_ineligible", "Account roles or allowed factories do not permit this link"];
}
export function registryCall(cfg: Config, agent: Address, intent: Intent) {
  const cap = registryCapability(cfg);
  if (intent.kind === "revoke_agent_consent") return { to: cap.proxy.address, value: 0n, data: encodeFunctionData({ abi: agentRegistryAbi, functionName: "invalidateNonce" }) };
  if (intent.kind === "unlink_agent") return { to: cap.proxy.address, value: 0n, data: encodeFunctionData({ abi: agentRegistryAbi, functionName: "unlink" }) };
  const a = registryApprovalSchema.parse(intent.registryApproval);
  if (a.chain_id !== cfg.identity.chainId || !sameAddress(a.registry, cap.proxy.address) || !sameAddress(a.agent, agent)
    || !intent.registryParent || !sameAddress(a.parent, intent.registryParent) || sameAddress(a.parent, agent)
    || intent.amount !== "0" || intent.token !== intent.gasToken) throw new WalletError("validation_failed", "Registry approval does not match this wallet, network and parent");
  return { to: cap.proxy.address, value: 0n, data: encodeFunctionData({ abi: agentRegistryAbi, functionName: "link", args: [getAddress(a.parent), agent, BigInt(a.parent_deadline), a.parent_signature as Hex, 0n, "0x"] }) };
}
/** Agent connections are permanent. Unlink records from earlier builds still parse and reconcile, but are never prepared, approved, signed or sent. */
export function assertNotUnlink(intent: Intent): asserts intent is Intent & { kind: Exclude<Intent["kind"], "unlink_agent"> } {
  if (intent.kind === "unlink_agent") throw new WalletError("registry_unlink_unsupported", "Agent connections are permanent; this wallet does not unlink agents");
}
/**
 * `notAfter` is the local policy's expiry in seconds. A link operation carries no validity window of its own, so once
 * signed it can land until the parent's deadline; that deadline is held to the bounds a signed consent has.
 */
export async function verifyRegistryIntent(client: PublicClient, cfg: Config, wallet: { account: string }, intent: Intent, state: { block: bigint; timestamp: number; deployed: boolean }, notAfter?: number) {
  assertNotUnlink(intent);
  await verifyRegistryDeployment(client, cfg, state.block);
  registryCall(cfg, wallet.account as Address, intent);
  if (intent.kind === "revoke_agent_consent") {
    freshBlockTime(state.timestamp);
    const nonce = await client.readContract({ address: registryCapability(cfg).proxy.address, abi: agentRegistryAbi, functionName: "nonces", args: [wallet.account as Address], blockNumber: state.block });
    if (nonce.toString() !== intent.registryNonce) throw new WalletError("registry_link_changed", "The agent registry nonce changed; check registry status before reviewing revocation again");
    return;
  }
  const status = await registryStatus(client, cfg, wallet.account as Address, intent.registryParent as Address, state.block);
  const a = intent.registryApproval!;
  const now = freshBlockTime(state.timestamp);
  if (Number(a.parent_deadline) <= now + 10) throw new WalletError("registry_approval_expired", "Portal approval expired or is too close to expiry; obtain a fresh approval");
  if (Number(a.parent_deadline) > now + AGENT_LINK_REQUEST_SECONDS) throw new WalletError("registry_approval_invalid", "Portal approval lasts more than 24 hours, longer than this wallet accepts; obtain a fresh approval");
  // Its own code: renewing the policy clears it, so signed bytes refused only for this stay sendable.
  if (notAfter !== undefined && Number(a.parent_deadline) > notAfter) throw new WalletError("registry_approval_outlasts_policy", "Portal approval lasts past the local wallet policy's expiry; renew the policy with incentiv-mcp setup in your local terminal, or obtain a fresh approval");
  const blocked = linkBlocker(status, state.deployed) ?? parentBlocker(status, a.parent);
  if (blocked) throw new WalletError(...blocked);
  if (status.parent_nonce !== a.parent_nonce) throw new WalletError("registry_approval_stale", "Parent nonce changed; obtain a fresh Portal approval");
  const cap = registryCapability(cfg);
  const digest = await client.readContract({ address: cap.proxy.address, abi: agentRegistryAbi, functionName: "parentLinkDigest", args: [a.parent as Address, wallet.account as Address, BigInt(a.parent_deadline)], blockNumber: state.block });
  if (!await acceptsSignature(client, a.parent as Address, digest, a.parent_signature as Hex, state.block)) throw new WalletError("registry_approval_invalid", "Parent signature is invalid; obtain a fresh Portal approval");
}
/**
 * Whether `account` accepts `signature` over `digest` through ERC-1271, as the registry checks it. A rejecting
 * or codeless account does not accept it; an RPC failure says nothing about it, so it is thrown.
 */
async function acceptsSignature(client: PublicClient, account: Address, digest: Hex, signature: Hex, blockNumber: bigint) {
  const magic = await client.readContract({ address: account, abi: accountSignatureAbi, functionName: "isValidSignature", args: [digest, signature], blockNumber }).catch((error: unknown) => {
    if (isContractRejection(error)) return "0x";
    throw error;
  });
  return magic === "0x1626ba7e";
}
/**
 * Incentiv makes blocks only when there is traffic, so on a quiet chain the head is often more than a minute old
 * while its state is still current. A registry check trusts a head up to this old; swaps, whose quotes go stale,
 * keep a one-minute bound.
 */
export const MAX_BLOCK_AGE_SECONDS = 300;
/**
 * The current time for a registry check: the later of the local clock and the block's, refusing a block
 * too far from the local clock to trust either.
 */
export function freshBlockTime(timestamp: number, [code, message]: [string, string] = ["registry_rpc_unavailable", "Registry RPC block is stale or in the future, or the local clock is wrong; retry this request"], maxAge = MAX_BLOCK_AGE_SECONDS): number {
  const localNow = Math.floor(Date.now() / 1000);
  if (!Number.isSafeInteger(timestamp) || timestamp < localNow - maxAge || timestamp > localNow + 30) throw new WalletError(code, message);
  return Math.max(localNow, timestamp);
}
/** How long an agent-signed link request stays valid. It may wait in Portal until the user trusts the agent. */
export const AGENT_LINK_REQUEST_SECONDS = 24 * 60 * 60;
/** The shortest agent-signed link request worth handing out; a policy expiring sooner signs nothing. */
export const AGENT_LINK_MIN_SECONDS = 15 * 60;
/** The AgentLink EIP-712 digest, computed locally so a changed registry cannot choose what the agent key signs. */
export function agentLinkDigest(cfg: Config, agent: Address, parent: Address, nonce: bigint, deadline: bigint): Hex {
  const cap = registryCapability(cfg);
  return hashTypedData({
    domain: { ...REGISTRY_DOMAIN, chainId: cfg.identity.chainId, verifyingContract: cap.proxy.address },
    types: { AgentLink: [{ name: "agent", type: "address" }, { name: "parent", type: "address" }, { name: "nonce", type: "uint256" }, { name: "deadline", type: "uint256" }] },
    primaryType: "AgentLink",
    message: { agent, parent, nonce, deadline },
  });
}
/** Why `parent` cannot take this agent right now, read from a registryStatus that named it. */
export function parentBlocker(status: { agent: string; parent_eligible?: boolean; parent_is_agent?: boolean; parent_agent_count?: string; max_agents: string }, parent: string): [code: string, message: string] | undefined {
  if (sameAddress(parent, status.agent) || status.parent_is_agent) return ["registry_ineligible", "Account roles or allowed factories do not permit this link"];
  // The registry judges a parent through its factory allowlist, which can change, so as for the agent this refusal is temporary.
  if (!status.parent_eligible) return ["registry_parent_not_eligible", "The Agent Registry does not currently accept this Portal account as a parent, for example while its factory is not allowed; retry once it does"];
  if (BigInt(status.parent_agent_count ?? "0") >= BigInt(status.max_agents)) return ["registry_limit_reached", "This Portal account has reached its agent limit"];
}
/**
 * The digest this agent signs to consent to `parent`, at one pinned block whose registry deployment the
 * caller has verified: the local digest must equal the registry's own `agentLinkDigest`, or nothing is signed.
 */
export async function readAgentLinkDigest(client: PublicClient, cfg: Config, agent: Address, parent: Address, deadline: bigint, blockNumber: bigint) {
  const cap = registryCapability(cfg);
  const [nonce, onChain] = await Promise.all([
    client.readContract({ address: cap.proxy.address, abi: agentRegistryAbi, functionName: "nonces", args: [agent], blockNumber }),
    client.readContract({ address: cap.proxy.address, abi: agentRegistryAbi, functionName: "agentLinkDigest", args: [parent, agent, deadline], blockNumber }),
  ]);
  const digest = agentLinkDigest(cfg, agent, parent, nonce, deadline);
  if (onChain.toLowerCase() !== digest.toLowerCase()) throw new WalletError("registry_verification_failed", "Registry agent-link digest does not match the expected signing format");
  return { nonce, digest };
}
/** The agent account itself must accept the signature, as the registry will check it through ERC-1271. */
export async function assertAgentSignature(client: PublicClient, agent: Address, digest: Hex, signature: Hex, blockNumber: bigint) {
  if (!await acceptsSignature(client, agent, digest, signature, blockNumber)) throw new WalletError("registry_agent_signature_invalid", "This agent account did not accept its own link signature");
}
// Only inspect the log interval belonging to this operation within an EntryPoint bundle.
/**
 * Whether `logs` hold the registry event for this intent, emitted by `proxy`: the registry the operation called, which
 * may differ from the current manifest's after a release moves it. Without one (undefined, including bytes that cannot be
 * decoded) it falls back to the current manifest's registry; an event from a moved registry is then reported missing.
 */
export function hasRegistryEvent(cfg: Config, intent: Intent, agent: string, logs: { address: string; data: Hex; topics: readonly Hex[] }[], proxy: string | undefined = cfg.manifest.agentRegistry?.proxy.address) {
  const event = intent.kind === "link_agent" ? "AgentLinked" : "AgentUnlinked";
  // A receipt may be reconciled under a manifest without the registry; report the event as missing rather than blocking the wallet.
  return !!proxy && logs.some(log => {
    if (!sameAddress(log.address, proxy)) return false;
    try {
      const decoded = decodeEventLog({ abi: agentRegistryAbi, data: log.data, topics: log.topics as [Hex, ...Hex[]], strict: true });
      if (intent.kind === "revoke_agent_consent") return decoded.eventName === "NonceInvalidated"
        && sameAddress(decoded.args.account, agent) && decoded.args.nonce.toString() === intent.registryNonce;
      return decoded.eventName === event && "parent" in decoded.args && sameAddress(decoded.args.parent, intent.registryParent!) && sameAddress(decoded.args.agent, agent)
        && (decoded.eventName !== "AgentUnlinked" || sameAddress(decoded.args.by, agent));
    } catch { return false; }
  });
}
