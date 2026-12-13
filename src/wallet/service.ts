import { AGENT_LINK_MIN_SECONDS, MAX_BLOCK_AGE_SECONDS, assertRegistryApproved, isRegistryIntent, registryCapability, linkBlocker } from "../agent-registry.js";
import { randomBytes, randomUUID } from "node:crypto";
import { setTimeout as delay } from "node:timers/promises";
import { BaseError, ContractFunctionExecutionError, formatUnits, getAddress } from "viem";
import { privateKeyToAccount } from "viem/accounts";
import { type Hex } from "viem";
import { z } from "zod";
import { X402_MIN_USDC_GAS } from "../setup-policy.js";
import { type Config } from "../config.js";
import { Ctx } from "../context.js";
import { NetworkError } from "../network.js";
import { BundlerEstimateRejectedError, BundlerUnavailableError, userOpToJson } from "../userop.js";
import { publicWallet, unlockWallet, WalletError } from "./keystore.js";
import { RpcDisagreementError, WalletLockBusyError } from "./errors.js";
import { rpcOutage } from "./outage.js";
import { activationDigest, assertPortablePolicy, localWalletStore, recordStop, rememberStop, type WalletSession, type WalletStore } from "./store.js";
import { archivedSchema, Journal, digest, holdsMainNonce, intentSchema, ownsNonce, pendingReservation, signedReplacements, terminal, unsignedReviewLapsed, type ArchivedMainOperation, type Intent, type OperationRecord } from "./journal.js";
import { addSpend, assessPolicy, authorize, limitsSchema, newAdministration, policyViolations, registryParentAllowed, x402QuoteViolations, x402Violations, type Limits, type PolicyAssessment, type Spend } from "./policy.js";
import { MIN_SWAP_REMAINING_SECONDS, REORG_MARGIN_BLOCKS, SWAP_DEADLINE_SECONDS, WalletChain, isTransportFailure, type ChainState } from "./chain.js";
import { hostIdentity, isCommittedWriteError } from "./files.js";
import type { JournalData, Probe } from "./journal.js";
import { validateOperation } from "./validate.js";
import { httpsTransport, unsentError, sentNothing, X402RequestCancelled, type HttpRequest, type HttpResponse, type HttpTransport } from "../x402/http.js";
import { incentivX402, listingExtensions, listingToSend, parsePaymentRequired, paymentHeader, paymentHeadersFit, paymentNonceKey, PAYMENT_SIGNATURE_TEMPLATE, sizeRequirements, settlement, x402Config, X402_NETWORK, X402_SCHEME, type PaymentExtensions, type PaymentRequirements, type SettleResponse } from "../x402/protocol.js";
import { MAX_RESPONSE_BYTES, recordedUrl, responseContent, unpaidContent, usdcAmount, USDC_DECIMALS, x402Request, type X402Request } from "../x402/request.js";

// Source-controlled signing gate. When false, the wallet builds and reviews operations but never signs them.
// Every request still needs the authenticated wallet policy and all transaction checks.
// There is no environment-variable or MCP-argument override.
export const WALLET_CANDIDATE_SIGNING_ENABLED = true;

const APPROVAL_FLOW = "Open Portal, review and sign the connection (it is permanent: Portal and this wallet offer no way to disconnect it), then pass its approval JSON to link_agent with a new request UUID. Never sign a supplied digest.";
const BASE_FEE_TOO_HIGH = "Gas fee no longer covers the current base fee";
/** Local conditions that sign_agent_link reports as link_blocked. Any other error, such as a damaged journal, stays an error. */
const LINK_CONSENT_REFUSALS = ["policy_not_configured", "wallet_locked", "policy_expired", "registry_parent_not_allowed", "wallet_release_unreviewed", "capability_manifest_unapproved", "operation_pending"];
const linkRefusal = (status: object, [code, message]: [string, string]) => ({ ...status, link_blocked: code, next_action: `${message.replace(/\.$/, "")}. Do not ask the user to sign in Portal.` });

// Longer than normal request and wallet-session waits, but finite even if the recorded PID still exists.
const X402_FLIGHT_MAX_AGE_MS = 10 * 60_000;
const X402_COMPLETION_RETRY_MS = 30_000;
const X402_CREDENTIAL_RETRY_MS = 2_000;
const X402_WRITE_BUSY = "Another wallet operation held the wallet when this x402 request was due to be sent, so this attempt sent nothing and paid nothing. Retry with the same request ID: it reuses any payment already signed for it, and an unsent payment expires unpaid";
type X402Flight = NonNullable<JournalData["x402Flights"]>[number];
type HttpOutcome = { response: HttpResponse } | { error: unknown };
type X402Dispatch = {
  request: HttpRequest;
  authorize: (session: WalletSession, journal: Journal) => Promise<() => void>;
  complete: (session: WalletSession, journal: Journal, outcome: HttpOutcome) => Promise<object>;
  /** What the caller learns if the wallet stays busy after the answer; by default, to look up the payment. */
  busy?: string;
};
type X402Prepare = (session: WalletSession, journal: Journal) => Promise<object>;
type X402OfferSearch = {
  required: ReturnType<typeof parsePaymentRequired>;
  sized?: ReturnType<typeof sizeRequirements>;
  listedAtSend: boolean;
  paymentId: Hex;
  nextOffer: number;
  contextDigest?: Hex;
  restarts: number;
  /** New builds in every batch and restart of this purchase. */
  builds: number;
  firstRefusal?: { record: OperationRecord; error: WalletError };
};
// This also lets the same process recover a flight if a lock timeout interrupted its final cleanup.
const localFlightOwner = randomUUID();
const localFlights = new Set<string>();
function flightExpired(flight: X402Flight): boolean {
  return flight.startedAt === undefined || Date.now() >= flight.startedAt + X402_FLIGHT_MAX_AGE_MS;
}
async function flightActive(flight: X402Flight): Promise<boolean> {
  if (flightExpired(flight)) return false;
  if (flight.host !== await hostIdentity()) return true;
  // This process holds that PID now, so a claim it did not make was left by an earlier process, such as a
  // restarted container that reuses the same PID.
  if (flight.pid === process.pid) return flight.owner === localFlightOwner && localFlights.has(flight.token);
  try { process.kill(flight.pid, 0); return true; }
  catch (error) { return (error as NodeJS.ErrnoException).code !== "ESRCH"; }
}
const dispatch = (dispatch: X402Dispatch) => ({ dispatch });

export class WalletService {
  constructor(readonly ctx: Ctx, readonly store: WalletStore = localWalletStore(ctx.config), readonly chain: WalletChain = new WalletChain(ctx), private readonly signingEnabled = WALLET_CANDIDATE_SIGNING_ENABLED, readonly http: HttpTransport = httpsTransport) {}
  /** Loads `@incentiv/x402` on first payment; tests replace it. */
  x402Loader: typeof incentivX402 = incentivX402;
  create() { return this.store.createOrLoad(); }
  async signingDisabled(): Promise<boolean> {
    return this.store.session(async s => await latchDisabled(s) || !s.envelope.policy.enabled);
  }
  private async enabled(s: WalletSession): Promise<Limits> {
    const disabled = await latchDisabled(s);
    if (!s.envelope.policy.configured) throw new WalletError("policy_not_configured", "Run incentiv-mcp setup in your local terminal");
    if (disabled || !s.envelope.policy.enabled) throw new WalletError("wallet_locked", "Wallet is disabled; local administration authorization is required");
    return s.envelope.policy.limits;
  }
  /**
   * Records an emergency disable in the authenticated policy, so deleting the `disabled` marker cannot undo it.
   * Needs no passphrase: the session already holds the wrapping key. It does not rely on the marker, which a
   * concurrent re-enable may have just cleared. False if no policy is configured, so nothing can sign anyway.
   */
  async latchDisable(): Promise<boolean> {
    return this.store.session(async s => {
      const policy = s.envelope.policy;
      // Reseal even an unconfigured wallet to invalidate any pending first activation.
      await s.savePolicy({ ...policy, enabled: false });
      return policy.configured;
    });
  }
  /** The owner's EIP-191 signature over `hash` as raw bytes, which is what the account checks. */
  private async signRaw(s: WalletSession, hash: Hex): Promise<Hex> {
    const privateKey = unlockWallet(this.ctx.config, s.envelope, s.wrappingKey);
    try {
      // viem requires a hex string; V8 cannot guarantee zeroization of that temporary.
      return await privateKeyToAccount(`0x${privateKey.toString("hex")}`).signMessage({ message: { raw: hash } });
    } finally { privateKey.fill(0); }
  }
  private liveTestApproved(s: WalletSession, r?: OperationRecord): boolean {
    const a = r?.approval;
    return !!r && !!a?.liveTest && !!r.operation && r.intent.kind === "transfer" && r.intent.gasToken === "native"
      && a.liveTest.requestId === r.requestId && a.liveTest.policyDigest === digest(s.envelope.policy)
      && a.intentHash === r.intentHash && r.intentHash === digest(r.intent) && a.userOpHash === r.userOpHash
      && a.operationDigest === digest({ ...r.operation, signature: "0x" }) && a.expiresAt > Date.now();
  }
  private async canSubmit(s: WalletSession, r?: OperationRecord): Promise<void> {
    await s.assertOwned();
    const limits = await this.enabled(s);
    if (r && r.intent.kind !== "x402_payment" && r.intent.kind !== "revoke_agent_consent") assertSpendPolicyLive(limits, r);
    if (!this.signingEnabled && !this.liveTestApproved(s, r)) throw new WalletError("wallet_release_unreviewed", "Candidate signing is disabled; a funded transfer needs local approval of this exact operation");
  }
  private approved(s: WalletSession, r: OperationRecord): boolean {
    const a = r.approval;
    return !!a && !!r.operation && a.policyDigest === digest(s.envelope.policy)
      && a.intentHash === digest(r.intent) && a.userOpHash === r.userOpHash
      && a.operationDigest === digest({ ...r.operation, signature: "0x" }) && a.expiresAt > Date.now();
  }
  /**
   * `retry` marks a signed request sent again, not a draft or a first submission: only then are later reservations left out (see covers).
   * `postSimulationRevocationState` is the state read after a revocation draft's simulation: its bytes are checked there without simulating again.
   */
  private async revalidate(s: WalletSession, journal: Journal, r: OperationRecord, retry = false, postSimulationRevocationState?: ChainState): Promise<void> {
    await this.canSubmit(s, r);
    const limits = await this.enabled(s), state = postSimulationRevocationState ?? await this.chain.state(s.envelope);
    const revocationDraft = r.intent.kind === "revoke_agent_consent" && r.status === "preparing";
    if (postSimulationRevocationState && !revocationDraft) throw new Error("A post-simulation state applies only to a consent revocation draft");
    if (!r.operation || !r.userOpHash) throw new WalletError("wallet_recovery_required", revocationDraft ? "Revocation review is missing its prepared operation. Review revocation again" : "Signed operation is missing");
    assertCurrentNonce(journal, r, state, "retry this request");
    const validated = validateOperation(this.ctx.config, s.envelope, r.intent, { ...r.operation, signature: "0x" }, { nonce: state.nonce, deployed: state.deployed, hash: r.userOpHash, deadline: r.deadline });
    if (digest(validated.spend) !== digest(r.reservation)) throw new WalletError("wallet_recovery_required", "Operation reservation does not match the signed spend");
    const balances = await this.spendingBalances(journal, this.spendBalanceTokens(limits, r.intent), state), used = journal.used();
    if (r.intent.kind === "revoke_agent_consent") {
      // The spending read can reopen a settled operation.
      if (revocationDraft) {
        assertRevocationNonce(journal, state, "retry revocation");
      } else {
        const reopened = earliestMainNonce(journal, r);
        if (reopened && BigInt(reopened.nonce!) <= validated.op.nonce) throw mainNoncePending(reopened, "retry revocation");
      }
    }
    assertDeploysOnce(state.deployed, journal, r);
    if (ownsNonce(r.status)) for (const [token, amount] of Object.entries(pendingReservation(r))) addSpend(used, token, -BigInt(amount));
    const policyInput = { ...this.registryPolicy(r.intent), token: r.intent.token, tokenOut: r.intent.tokenOut, amount: r.intent.amount, to: r.intent.to, swap: r.intent.kind === "swap", slippage: r.intent.slippageBps, spend: validated.spend, used, balances, gasCost: validated.gasCost, fee: validated.op.maxFeePerGas, gasUnits: validated.gasUnits, gasToken: r.intent.gasToken, gasCharge: validated.gasCharge, calls: validated.calls };
    const permitted = () => {
      const assessment = assessPolicy(limits, policyInput);
      if (r.intent.kind === "revoke_agent_consent") {
        assessment.reasons = assessment.reasons.filter(reason => reason !== "target_or_selector_not_allowed" && reason !== "policy_expired");
      }
      if (revocationDraft && assessment.reasons.length) throw new WalletError("policy_denied", `Current policy refuses revocation: ${assessment.reasons.join(", ")}. Nothing was signed`);
      const approved = this.approved(s, r);
      // Only a funded test can be approved again once signed; any other signed request whose approval lapsed is cleared by a same-nonce replacement.
      // Other signed bytes the policy refuses may pass once it changes, so their refusal offers a retry beside the replacement.
      const resolve = `review a same-nonce replacement with wallet operation resolve ${r.requestId} --replace in your local terminal`;
      const replace = r.approval && !approved && !r.approval.liveTest ? `. A signed request cannot be approved again, so ${resolve}` : "";
      if (assessment.reasons.length && (!approved || hasUnapprovedViolations(r, assessment))) throw new WalletError("policy_denied", `Current policy does not permit this signed operation; reservation preserved${replace || `. Retry once the policy permits it, or ${resolve}`}`);
      if (r.approval && !approved) throw new WalletError("approval_required", `Exact-operation approval expired or policy changed; reservation preserved${replace}`);
    };
    permitted();
    if (!covers(balances, journal, validated.spend, r, retry)) throw new WalletError("policy_denied", revocationDraft
      ? "Native CENT balance cannot cover maximum revocation gas. Nothing was signed"
      : "Balance cannot cover input plus maximum gas beside other pending operations");
    if (state.fees.baseFeePerGas > validated.op.maxFeePerGas) throw new WalletError("validation_failed", revocationDraft
      ? "Gas fee no longer covers the current base fee. Nothing was signed. Review revocation again"
      : "Gas fee no longer covers the current base fee");
    if (isRegistryIntent(r.intent)) await this.chain.verifyRegistry(s.envelope, r.intent, state).catch((error: unknown) => {
      // These signed bytes can never succeed, yet they still hold the nonce, so a fresh request would be refused until they are replaced.
      // Other refusals, such as an unverifiable read or a full parent, can clear, so the request stays retryable as it is.
      if (!(error instanceof WalletError) || !UNSENDABLE_REGISTRY_ERRORS.includes(error.code)) throw error;
      if (revocationDraft) throw new WalletError(error.code, `${error.detail}. Nothing was signed`);
      throw new WalletError(error.code, `${error.detail}. Signed request ${r.requestId} cannot be sent but still holds the account nonce, so first clear it with wallet operation resolve ${r.requestId} --replace in your local terminal${r.intent.kind === "link_agent" ? ", then use a fresh Portal approval with a new request ID" : ""}`);
    });
    if (r.intent.kind === "swap") await this.chain.verifySwap(s.envelope, r.intent, limits, state);
    if (!postSimulationRevocationState) await this.chain.simulate(validated).catch((error: unknown) => {
      // The same bytes may never pass again, for example once the paymaster stops accepting their gas payment, yet they still hold the nonce.
      if (!(error instanceof WalletError) || error.code !== "simulation_failed") throw error;
      if (revocationDraft) throw new WalletError(error.code, `${error.detail}. Nothing was signed`);
      throw new WalletError(error.code, `${error.detail}. Signed request ${r.requestId} still holds the account nonce. If retrying later does not help, clear it with wallet operation resolve ${r.requestId} --replace${r.intent.gasToken === "native" ? "" : " --native-gas"} in your local terminal`);
    });
    await this.chain.assertCanonicalSnapshot(state).catch(rethrowSnapshotError);
    await this.canSubmit(s, r);
    if (r.deadline && r.deadline <= Math.floor(Date.now() / 1000) + MIN_SWAP_REMAINING_SECONDS) throw new WalletError("operation_pending", `Operation deadline is too close; reconcile, or review a same-nonce replacement with wallet operation resolve ${r.requestId} --replace in your local terminal`);
    // Policy and approval expiry may pass during the reads above, so they are checked again with nothing awaited before the broadcast.
    permitted();
  }
  private spendingBalances(journal: Journal, tokens: string[], state?: ChainState): Promise<Spend> {
    return this.reconcileSettlements(journal, true, { tokens, state });
  }

  private async reconcileSettlements(journal: Journal, forSpending: boolean, spend?: { tokens: string[]; state?: ChainState }, mainOnly = false): Promise<Spend> {
    const recent = Date.now() - X402_RECONFIRM_MS;
    // A settlement past the reorg margin is marked final once, so it no longer needs the RPC on every wallet call.
    const settled = journal.data.records.filter(r => !r.settlementFinal
      && (r.intent.kind === "x402_payment"
        ? !mainOnly && (r.settledBlock !== undefined || (r.consumedAt ?? 0) > recent)
        : settlementTracked(r))
      && r.nonce !== undefined && (r.status === "confirmed" || r.status === "reverted" || r.status === "superseded"));
    if (!settled.length && !spend) return {};
    const wallet = journal.session.envelope;
    // Reads can still show older, recorded settlements during an outage. Spending needs a fresh check because
    // a failing receipt or nonce read does not imply that balance reads and simulation are unavailable.
    const outage = Symbol("outage");
    const read = <T>(value: Promise<T>) => value.catch((error: unknown): never => {
      if (!forSpending && rpcFault(error) && settled.every(r => (r.consumedAt ?? 0) <= recent)) throw outage;
      // Every spend reads its balances here, so an x402 message only fits when x402 settlements were rechecked.
      if (settled.some(r => r.intent.kind === "x402_payment")) rethrowX402RecheckError(error);
      rethrowSnapshotError(error);
    });
    try {
      const snapshot = spend?.state ?? await read(this.chain.state(wallet));
      const { block } = snapshot;
      const mainNonce = snapshot.mainNonce ?? snapshot.nonce;
      // Each settlement's lane nonce, and each settlement block's hash once, read through one bounded pool, so
      // the recheck before every spend stays quick without exceeding X402_SETTLEMENT_CONCURRENCY reads per provider.
      const height = (r: OperationRecord) => r.settledBlock === undefined ? undefined : BigInt(r.settledBlock);
      const heights = [...new Set(settled.flatMap(r => { const n = height(r); return n !== undefined && n <= block && r.settledBlockHash ? [n] : []; }))];
      const hashes = new Map<bigint, Hex>(), nonces = new Map<OperationRecord, bigint>();
      await pooled([
        ...heights.map(n => async () => { hashes.set(n, await read(this.chain.canonicalBlockHash(n))); }),
        ...settled.map(r => async () => { nonces.set(r, r.intent.kind === "x402_payment" ? await read(this.chain.laneNonce(wallet, BigInt(r.nonce!) >> 64n, block)) : mainNonce); }),
      ], X402_SETTLEMENT_CONCURRENCY);
      const checks = settled.map(r => {
        const settledBlock = height(r), nonce = BigInt(r.nonce!);
        const behind = settledBlock !== undefined && block < settledBlock;
        const hash = !behind && settledBlock !== undefined && r.settledBlockHash ? hashes.get(settledBlock) : undefined;
        const orphaned = behind || (hash !== undefined && hash.toLowerCase() !== r.settledBlockHash);
        // A lagging RPC also shows the lane unused, or a head below the settlement; the payment is held either way.
        return { r, reopen: nonces.get(r)! <= nonce || orphaned, final: settledBlock !== undefined && block >= settledBlock + REORG_MARGIN_BLOCKS };
      });
      // Use the same height for balances and nonce reads. Discard the whole read if its block changed,
      // before changing any reservation or marking a settlement final.
      const balances = await (spend ? this.chain.balances(wallet, spend.tokens, block) : Promise.resolve({}))
        .catch(snapshotFault)
        .finally(() => read(this.chain.assertCanonicalSnapshot(snapshot)));
      for (const { r, reopen } of checks) if (reopen) await this.reopenSettlement(journal, r);
      // A reorg may have occurred while the wallet was idle. The settlement was verified above before its checks retire.
      const finalized = checks.filter(({ reopen, final }) => !reopen && final).map(({ r }) => ({ r, sequence: r.sequence }));
      if (finalized.length) {
        const sequence = journal.data.sequence;
        for (const { r } of finalized) { r.settlementFinal = true; r.sequence = ++journal.data.sequence; }
        await journal.save().catch((error: unknown) => {
          if (isCommittedWriteError(error) || !systemError(error)) throw error;
          // The mark only retires rechecks, so a failed write is undone and a later call marks these settlements again.
          for (const { r, sequence } of finalized) { delete r.settlementFinal; r.sequence = sequence; }
          journal.data.sequence = sequence;
          // Optional maintenance waits too, so the same disk error cannot fail this call through another write.
          maintenanceDeferred.add(journal);
        });
      }
      return balances;
    } catch (error) {
      if (error !== outage) throw error;
      return {};
    }
  }

  private async reopenSettlement(journal: Journal, r: OperationRecord): Promise<void> {
    // consumedAt and settledBlockHash are kept: while the record is open they count for nothing, and if a lagging
    // RPC caused the reopen, the payment confirms again in the same block and keeps its original spend time.
    delete r.consumed;
    delete r.transactionHash;
    delete r.settledReplacementHash;
    delete r.settledBlock;
    delete r.settlementFinal;
    delete r.externalSearch;
    delete r.externalUserOpHash;
    delete r.searchedBlock;
    delete r.discoveredBlock;
    delete r.retryLogs;
    for (const replacement of signedReplacements(r)) { delete replacement.searchedBlock; delete replacement.discoveredBlock; delete replacement.retryLogs; }
    const confirmed = r.status === "confirmed";
    const payment = r.intent.kind === "x402_payment";
    r.lastError = payment ? (confirmed ? "x402_confirmation_rolled_back" : "x402_settlement_rolled_back") : "main_settlement_rolled_back";
    const status = signedReplacements(r).length ? "superseding" : payment && confirmed ? "submitted" : "submission_unknown";
    await journal.transition(r, status);
  }

  /** Returns the requests whose new status could not be written, which the caller must not act on. */
  private async reconcile(journal: Journal, forSpending = false, requestedOperation?: string): Promise<Set<OperationRecord>> {
    const unrecorded = new Set<OperationRecord>();
    await this.reconcileSettlements(journal, forSpending);
    // Connections are permanent: an unlink an earlier build left awaiting approval can never be approved, so it is cancelled.
    for (const r of journal.data.records) if (r.intent.kind === "unlink_agent" && (r.status === "preparing" || r.status === "approval_required")) {
      delete r.approval; r.lastError = "registry_unlink_unsupported"; await journal.transition(r, "cancelled");
    }
    // Reconciliation runs at the start of a locked session, so an x402 payment still preparing was interrupted
    // before it was signed: nothing can send it, so it is closed.
    for (const r of journal.data.records) if (r.intent.kind === "x402_payment" && r.status === "preparing") { r.lastError = "x402_preparation_interrupted"; await journal.transition(r, "failed"); }
    if (journal.data.x402Flights?.length) {
      const flights = journal.data.x402Flights;
      const active = await Promise.all(flights.map(flightActive));
      if (active.some(value => !value)) {
        journal.data.x402Flights = flights.filter((_, index) => active[index]);
        if (!journal.data.x402Flights.length) delete journal.data.x402Flights;
        journal.data.sequence++; await journal.save();
      }
    }
    // Signed payments share one account state read; each reads only its own lane at that block.
    let shared: Promise<ChainState> | undefined;
    const state = () => shared ??= this.chain.state(journal.session.envelope);
    for (const r of journal.data.records.filter(r => ownsNonce(r.status))) {
      const delivering = r.status === "submitting" && r.intent.kind === "x402_payment" &&
        journal.data.x402Flights?.some(flight => flight.requestId === r.requestId);
      // An explicit status lookup can find a receipt before the seller answers. Other wallet calls
      // skip that lookup, and a missing receipt leaves the live delivery in submitting.
      if (delivering && (requestedOperation === undefined ||
        (requestedOperation !== r.requestId && requestedOperation !== r.userOpHash))) continue;
      // A status is reported only once the journal holds it. If its write fails, the record returns to the copy last
      // written, which also drops search progress past a settlement, and the next reconciliation writes it again.
      let journaled = structuredClone(r);
      // A save that fails other than as a system error is a defect, not a failed lookup, so it ends the call.
      let writeFailed = false;
      const write = async (change: () => Promise<unknown>): Promise<boolean> => {
        const sequence = journal.data.sequence;
        try { await change(); } catch (error) {
          // A write that failed once the replaced journal was flushed left it holding the change.
          if (!isCommittedWriteError(error)) {
            restoreRecord(r, journaled);
            journal.data.sequence = sequence;
            // Only a system error (errno) is absorbed, so a full disk stops neither this call nor the other requests.
            if (!systemError(error)) { writeFailed = true; throw error; }
            unrecorded.add(r);
            return false;
          }
          if (error instanceof WalletError) throw error;
        }
        journaled = structuredClone(r);
        return true;
      };
      const submissionUnknown = () => journal.transition(r, "submission_unknown");
      if (r.status === "signed" && r.intent.kind === "x402_payment" && !await write(() => this.reconcileSignedX402(journal, r, state))) continue;
      if (!ownsNonce(r.status)) continue;
      if (r.status === "signed") {
        if (r.intent.kind === "x402_payment") continue;
        const current = await state().catch((error: unknown) => {
          if (forSpending) rethrowSnapshotError(error);
          return undefined;
        });
        if (!current || current.nonce <= BigInt(r.nonce!)) continue;
        if (!await write(submissionUnknown)) continue;
      }
      if (r.status === "submitting" && !delivering && !await write(submissionUnknown)) continue;
      try {
        const searched = searchProgress(r);
        // Search each signed candidate independently. Report lookup failures only if none yields a receipt.
        let lookupFailure: { error: unknown } | undefined;
        // RPCs that disagree, one lagging behind say, leave a lookup unfinished rather than failing the wallet.
        const findReceipt = (record: OperationRecord) => this.chain.receipt(record).catch((error: unknown) => {
          if (!lookupFailure || (error instanceof WalletError && !(error instanceof RpcDisagreementError))) lookupFailure = { error };
          return undefined;
        });
        const receipt = await findReceipt(r);
        let progressChanged = searchProgress(r) !== searched;
        let settled = false;
        // Each signed replacement is looked up, including a token-paid one a native replacement was reviewed over.
        for (const candidate of receipt ? [] : signedReplacements(r)) {
          // A replacement has its own search start and progress: the payment's say nothing about it.
          const lookup: OperationRecord = { ...r, operation: candidate.operation, userOpHash: candidate.userOpHash, replacement: candidate, transactionHash: undefined, fromBlock: candidate.fromBlock ?? r.fromBlock, searchedBlock: candidate.searchedBlock, discoveredBlock: candidate.discoveredBlock, retryLogs: candidate.retryLogs };
          const replaced = await findReceipt(lookup);
          if (!replaced && searchProgress(lookup) !== searchProgress(candidate)) {
            for (const key of ["searchedBlock", "discoveredBlock", "retryLogs"] as const) {
              if (lookup[key] === undefined) delete candidate[key]; else Object.assign(candidate, { [key]: lookup[key] });
            }
            progressChanged = true;
          }
          if (!replaced) continue;
          await write(async () => {
            const gasToken = candidate.gasToken ?? "native";
            const blockHash = replaced.blockHash?.toLowerCase() as Hex | undefined;
            r.consumed = gasToken === "native" ? { native: replaced.actualGasCost.toString() } : { [gasToken]: candidate.gasCharge! };
            r.consumedAt = sameSettlement(r, blockHash) ? r.consumedAt : Date.now(); r.transactionHash = replaced.transactionHash;
            if (replaced.blockNumber !== undefined) r.settledBlock = replaced.blockNumber.toString();
            if (blockHash) r.settledBlockHash = blockHash; else delete r.settledBlockHash;
            // A mined replacement consumes the nonce even if its execution reverted.
            r.settledReplacementHash = candidate.userOpHash;
            await journal.transition(r, "superseded");
          });
          settled = true; break;
        }
        if (settled) continue;
        if (!receipt && r.intent.kind !== "x402_payment" && await this.reconcileExternalNonce(journal, r, state, write)) continue;
        // Save progress only after checking all candidates. If one settles, its write also keeps the progress.
        if (!receipt && (progressChanged || digest(r.externalSearch ?? {}) !== digest(journaled.externalSearch ?? {}))) {
          if (!await write(async () => { r.sequence = ++journal.data.sequence; await journal.save(); })) continue;
        }
        if (lookupFailure) throw lookupFailure.error;
        // For an x402 payment, submitted means the seller reported its settlement; keep that until the receipt shows.
        const settledBySeller = r.intent.kind === "x402_payment" && r.status === "submitted";
        if (!receipt) { if (r.status === "submitted" && !settledBySeller) await write(submissionUnknown); continue; }
        await write(async () => {
          const spend: Spend = {};
          if (receipt.success) addSpend(spend, r.intent.token, BigInt(r.intent.amount));
          // Token-paymaster refunds are not inferred from an untrusted relay. Retain the
          // full authorized token payment conservatively, including reverted operations.
          const input = r.intent.token === r.intent.gasToken ? BigInt(r.intent.amount) : 0n;
          // If the original wins, release the unused replacements' gas reservations.
          const replacementGas = signedReplacements(r).filter(x => (x.gasToken ?? "native") === r.intent.gasToken)
            .reduce((sum, x) => sum + BigInt(x.gasCharge ?? x.maxGasCost), 0n);
          const gas = r.intent.gasToken === "native" ? receipt.actualGasCost : BigInt(r.reservation[r.intent.gasToken] ?? "0") - input - replacementGas;
          if (gas < 0n) throw new WalletError("wallet_recovery_required", "Invalid persisted gas reservation");
          addSpend(spend, r.intent.gasToken, gas);
          if (receipt.registryError) r.lastError = receipt.registryError;
          else if (r.lastError === "main_settlement_rolled_back") delete r.lastError;
          const blockHash = receipt.blockHash?.toLowerCase() as Hex | undefined;
          r.consumed = spend; r.consumedAt = sameSettlement(r, blockHash) ? r.consumedAt : Date.now(); r.transactionHash = receipt.transactionHash;
          if (receipt.blockNumber !== undefined) r.settledBlock = receipt.blockNumber.toString();
          if (blockHash) r.settledBlockHash = blockHash; else delete r.settledBlockHash;
          await journal.transition(r, receipt.success ? "confirmed" : "reverted");
        });
      } catch (error) {
        if (writeFailed || (error instanceof WalletError && !(error instanceof RpcDisagreementError))) throw error;
        if (r.status === "submitted" && r.intent.kind !== "x402_payment") await write(submissionUnknown);
      }
    }
    // When a status could not be written, defer optional maintenance so another write failure cannot hide
    // the journaled result. A later reconciliation can write the status and compact the journal.
    if (!unrecorded.size && !maintenanceDeferred.has(journal)) await compactX402(journal);
    return unrecorded;
  }
  /** Only a canonical event for this account and full nonce can settle a request using a different hash. */
  private async reconcileExternalNonce(journal: Journal, r: OperationRecord, state: () => Promise<ChainState>, write: (change: () => Promise<void>) => Promise<boolean>): Promise<boolean> {
    const current = await state().catch(() => undefined);
    if (!current || current.nonce <= BigInt(r.nonce!)) return false;
    const receipt = await this.chain.externalReceipt(r).catch(() => undefined);
    if (!receipt?.externalUserOpHash || receipt.blockNumber === undefined || !receipt.blockHash) return false;
    const blockHash = receipt.blockHash.toLowerCase() as Hex;
    // Without the write the request stays as the journal holds it, so a lookup by the other hash finds nothing yet.
    await write(async () => {
      r.transactionHash = receipt.transactionHash;
      r.settledBlock = receipt.blockNumber!.toString();
      r.consumedAt = sameSettlement(r, blockHash) ? r.consumedAt : Date.now();
      r.settledBlockHash = blockHash;
      r.externalUserOpHash = receipt.externalUserOpHash;
      // The other operation's authorization is unknown. Keep what this request held in the daily budget: the most any
      // one signed candidate could spend, not the historical sum of every replacement's gas.
      r.consumed = { ...pendingReservation(r) };
      delete r.lastError;
      await journal.transition(r, "superseded");
    });
    return true;
  }
  /**
   * Connections are permanent: an unlink an earlier build signed is never sent, whatever the current policy says.
   * Checked before policy, so the refusal names the only way to free the nonce it holds.
   */
  private refuseUnlink(r: OperationRecord): void {
    if (r.intent.kind === "unlink_agent") throw new WalletError("registry_unlink_unsupported", `Agent connections are permanent; this wallet does not unlink agents. Signed request ${r.requestId} cannot be sent but still holds the account nonce, so first clear it with wallet operation resolve ${r.requestId} --replace in your local terminal`);
  }
  private async submit(s: WalletSession, journal: Journal, r: OperationRecord, retry = false): Promise<void> {
    if (r.intent.kind === "x402_payment") throw new WalletError("validation_failed", "This wallet never relays an x402 payment itself");
    this.refuseUnlink(r);
    await this.canSubmit(s, r);
    if (!r.operation || !r.userOpHash) throw new WalletError("wallet_recovery_required", "Signed operation is missing");
    if (r.deadline && r.deadline <= Math.floor(Date.now() / 1000)) throw new WalletError("operation_pending", `Signed operation deadline expired; review a same-nonce replacement with wallet operation resolve ${r.requestId} --replace in your local terminal`);
    // A registry request signed under pins this release no longer approves, or before a release without the registry,
    // cannot be sent; approving new pins waits for its nonce, so only a same-nonce replacement clears it.
    if (isRegistryIntent(r.intent)) try { assertRegistryApproved(this.ctx.config, s.envelope); } catch (error) {
      if (!(error instanceof WalletError)) throw error;
      if (error.code === "capability_manifest_unapproved") throw new WalletError(error.code, `Registry request ${r.requestId} was signed before this release changed the Agent Registry pins, so it cannot be sent. Clear it with wallet operation resolve ${r.requestId} --replace in your local terminal, then run wallet capabilities approve`);
      if (error.code === "registry_unavailable") throw new WalletError(error.code, `Registry request ${r.requestId} was signed, but this release does not include the Agent Registry, so it cannot be sent. Clear it with wallet operation resolve ${r.requestId} --replace in your local terminal`);
      throw error;
    }
    // An RPC or bundler outage while rechecking says nothing about the signed bytes, so the same request ID stays usable.
    const recheck = () => this.revalidate(s, journal, r, retry).catch((error: unknown) => { throw rpcOutage(error); });
    await recheck();
    // Reconcile happened under the same cross-process lock before this retry.
    const prior = r.status as "signed" | "submission_unknown";
    r.attempts++;
    await journal.transition(r, "submitting");
    // Only a check that refused is known to have sent nothing; any other failure may follow a broadcast.
    let refusal: { error: unknown } | undefined;
    const check = async (step: () => Promise<void>) => { try { await step(); } catch (error) { refusal = { error }; throw error; } };
    try {
      await check(() => this.canSubmit(s, r));
      const returned = await this.chain.relay(r.operation, () => check(recheck));
      if (returned !== r.userOpHash) throw new Error();
    } catch {
      // The request keeps its state, and the refusal keeps its own guidance, such as how to replace bytes that can never land.
      if (refusal) { r.attempts--; await journal.transition(r, prior); throw refusal.error; }
      r.lastError = "submission_unknown";
      await journal.transition(r, "submission_unknown"); return;
    }
    await journal.transition(r, "submitted");
  }
  private async prepareUnsignedOperation(s: WalletSession, record: OperationRecord, state: ChainState): Promise<void> {
    if (record.intent.kind === "link_agent") record.deadline = Number(record.intent.registryApproval!.parent_deadline);
    if (record.intent.kind === "swap") record.deadline = Math.min(Math.floor(Date.now() / 1000), state.timestamp) + SWAP_DEADLINE_SECONDS;
    const built = await this.chain.build(s.envelope, record.intent, state, record.deadline);
    record.operation = userOpToJson(built.op); record.userOpHash = built.userOpHash; record.nonce = built.op.nonce.toString();
    // A request rebuilt after a policy change voided its approval no longer holds the nonce another request used.
    delete record.nonceTakenBy;
  }

  private async simulateUnsignedReview(
    s: WalletSession, validated: ReturnType<typeof validateOperation>, state: ChainState, refuseStaleReview: (reason: string) => Promise<never>,
    checkDeadline: (fresh: ChainState) => Promise<void>, beforeStaleCheck?: (fresh: ChainState) => Promise<void>,
  ): Promise<void> {
    try {
      await this.chain.simulate(validated);
    } catch (error) {
      if (error instanceof WalletError && error.code === "simulation_failed") {
        // A rejection may arrive before the normal post-simulation account check.
        const fresh = await this.chain.state(s.envelope).catch((error: unknown) => { if (snapshotFailure(error)) snapshotFault(error); throw rpcOutage(error); });
        // A lagging RPC can both reject the current nonce and still show the previous one.
        assertSnapshotNotBehind(fresh, state);
        // The rollback wait sees the same read as the stale checks, so a rollback it misses cannot drop the approval.
        await beforeStaleCheck?.(fresh);
        if (validated.op.nonce !== fresh.nonce || Boolean(validated.op.factory) === fresh.deployed) await refuseStaleReview("Account state changed");
        if (fresh.fees.baseFeePerGas > validated.op.maxFeePerGas) await refuseStaleReview(BASE_FEE_TOO_HIGH);
        // The chain clock can pass a swap deadline the local clock has not, and the router then reverts.
        await checkDeadline(fresh);
      }
      throw error;
    }
  }

  private async recheckAccount(
    s: WalletSession, snapshot: ChainState, refuseChangedAccount: () => Promise<never>, rolledBack?: (current: ChainState) => Promise<void>,
  ): Promise<ChainState> {
    const current = await this.chain.state(s.envelope).catch(snapshotFault);
    assertSnapshotNotBehind(current, snapshot);
    if (current.nonce < snapshot.nonce) await rolledBack?.(current);
    if (current.nonce !== snapshot.nonce || current.deployed !== snapshot.deployed) await refuseChangedAccount();
    if (current.block > snapshot.block) await this.chain.assertCanonicalSnapshot(snapshot).catch(rethrowSnapshotError);
    return current;
  }

  async send(kind: Intent["kind"], args: Record<string, unknown>, prepareOnly = false) {
    if (kind === "revoke_agent_consent") throw new WalletError("policy_denied", "Use wallet agent-consent revoke in your local terminal");
    const requestId = z.string().uuid().parse(args.request_id).toLowerCase();
    let response = await this.store.session(async s => {
      const limits = await this.enabled(s);
      const journal = await Journal.open(s);
      const flight = journal.data.x402Flights?.find(flight => flight.requestId === requestId);
      if (flight && await flightActive(flight)) throw new WalletError("operation_pending", "This request ID belongs to an x402 purchase in progress");
      const intent = intentSchema.parse(await this.chain.normalize(kind, args).catch((error: unknown) => { throw rpcOutage(error); }));
      const now = Date.now();
      const archived = journal.archivedMainOperation(requestId);
      if (archived) {
        if (archived.intentHash !== digest(intent)) throw new WalletError("idempotency_conflict", "This request ID is bound to a different intent");
        return archivedMainResult(archived);
      }
      let r = journal.data.records.find(r => r.requestId === requestId);
      const transferOrSwap = kind === "transfer" || kind === "swap";
      if (transferOrSwap && r && unsignedReviewLapsed(r, now)) r = undefined;
      if ((r && r.intentHash !== digest(intent)) || (!r && (journal.data.probes?.some(p => p.requestId === requestId) || journal.data.archived?.some(a => a.requestId === requestId)))) throw new WalletError("idempotency_conflict", "This request ID is bound to a different intent");
      // Recheck recorded main-lane settlements without depending on unrelated x402 lanes.
      if (r && terminal(r.status)) {
        if (r.settledBlockHash !== undefined && !r.settlementFinal) await this.reconcileSettlements(journal, false, undefined, true);
        if (terminal(r.status)) return result(r);
      }
      const unrecorded = await this.reconcile(journal, true);
      // Reconciliation may have just settled it, so it is returned rather than prepared again. One whose new
      // status could not be written is not sent again either: the request is returned as the journal holds it.
      if (r && (terminal(r.status) || unrecorded.has(r))) return result(r);
      if (r && ownsNonce(r.status)) {
        if (prepareOnly) return result(r);
        if (r.status === "superseding") await this.submitReplacement(s, journal, r);
        else if (r.status === "signed" || r.status === "submission_unknown") await this.submit(s, journal, r, true);
        if (args.wait_for_confirmation === true) await confirmationRead(() => this.reconcile(journal));
        return result(r);
      }
      assertSpendPolicyLive(limits, r);
      // A retry never rebuilds an exact approval, so once another request holds or used its nonce, a refusal that would
      // wait for a holder says instead that it can never be sent under this ID, as its status does. The journal is read
      // at the refusal, since a balance read can reopen a settlement on that nonce in between.
      const takenBy = () => r && approvedNonceTaker(journal, r, digest(s.envelope.policy));
      // Rebuilding a stale approval also needs no request of this wallet ever to have been signed on its nonce: the one
      // that was may since be archived, or settled untracked, where takenBy no longer finds it.
      const nonceUsedHere = () => !!r?.nonceTakenBy || !!takenBy();
      const waitFor = (holder: OperationRecord) => { const taken = takenBy(); return taken ? nonceTakenError(taken) : mainNoncePending(holder, "retry this request"); };
      // Read the chain only when a request is pending: a main-lane one may wait above the account nonce, which this request then fills.
      if (journal.data.records.some(o => ownsNonce(o.status))) {
        const current = await this.pendingMainNonce(s, journal, "retry this request").catch((error: unknown) => {
          const taken = takenBy();
          throw taken && error instanceof WalletError && error.code === "operation_pending" ? nonceTakenError(taken) : error;
        });
        assertDeploysOnce(current.deployed, journal);
      }
      // Rejected new registry requests must not consume journal capacity. An existing record is checked below, where a failure closes it.
      const existing = !!r;
      const retryingReview = r?.status === "approval_required" || (r?.status === "preparing" && r.operation !== undefined);
      // An unsigned review still needs room for signed bytes and eventual settlement.
      if (r) await journal.reserveNewOperation(now);
      if (!existing && intent.kind === "link_agent") {
        // Reusing one Portal approval under new request IDs must not be able to fill the journal,
        // so attempts are counted per approval rather than per intent (which varies with gas token).
        const approval = digest(intent.registryApproval);
        const attempts = journal.data.records.filter(o => o.intent.kind === "link_agent" && digest(o.intent.registryApproval) === approval);
        const open = attempts.find(o => !terminal(o.status));
        if (open) throw new WalletError("operation_pending", `Request ${open.requestId} already holds this Portal approval; retry with that request ID`);
        const archivedAttempts = journal.data.mainArchive?.filter(r => r.registryApprovalHash === approval).length ?? 0;
        if (attempts.length + archivedAttempts >= MAX_LINK_ATTEMPTS) throw new WalletError("policy_denied", "This Portal approval has been tried too many times; obtain a fresh approval");
      }
      if (!existing && isRegistryIntent(intent)) {
        assertNoPendingRegistry(journal);
        await this.chain.verifyRegistry(s.envelope, intent);
      }
      if (r?.status === "approval_required") {
        if (r.lastError === "policy_expired" || TEMPORARY_ERRORS.includes(r.lastError ?? "")) delete r.lastError;
        const policyDigest = digest(s.envelope.policy);
        if (r.approval && !approvalCoveredByPolicy(r, policyDigest)) delete r.approval;
        if (r.approval && r.approval.expiresAt <= Date.now()) {
          const state = await this.chain.state(s.envelope).catch(snapshotFault);
          // Rebuilding is for a stale review only: once another request held or used its nonce, it ends as before.
          if (matchesAccountState(r.operation, state) || nonceUsedHere()) {
            await journal.transition(r, "expired");
            return result(r);
          }
          clearUnsignedReview(r);
        }
        await journal.transition(r, "preparing");
      }
      // Transfers and swaps are journaled only once they await review or are signed: refusals take no capacity.
      const draft = !r && transferOrSwap;
      if (draft) { await journal.reserveNewOperation(); journal.pruneUnsigned(now); }
      r ??= draft ? journal.draft(requestId, intent) : await journal.create(requestId, intent);
      const requireFreshReview = async (record: OperationRecord, reason: string): Promise<never> => {
        // Clearing lets the next retry build the request on another nonce. Once a request of this wallet was signed on this
        // approval's nonce, the agent may already have sent it under a new request ID, so the approval is kept, as in approve.
        if (record.approval && nonceUsedHere()) {
          const taken = takenBy();
          // With only the marker left, nothing settles that a retry could wait for, and status cannot tell this from a reorg
          // that freed the nonce, so the request fails here, as the next retry on the moved nonce would.
          throw taken ? nonceTakenError(taken) : new WalletError("validation_failed", nonceUsedByAction(record.nonceTakenBy!));
        }
        clearUnsignedReview(record);
        await journal.transition(record, "approval_required");
        throw new WalletError("approval_required", `${reason}. Retry with the same request ID to review the current operation`);
      };
      const assertUsableDeadline = async (record: OperationRecord, state: ChainState): Promise<void> => {
        const now = Math.max(Math.floor(Date.now() / 1000), state.timestamp);
        if (!record.deadline || record.deadline > now + MIN_SWAP_REMAINING_SECONDS) return;
        if (record.intent.kind === "link_agent") throw new WalletError("registry_approval_expired", "Portal approval expired or is too close to expiry. Obtain a fresh Portal approval and use a new request ID");
        if (retryingReview) await requireFreshReview(record, "The swap deadline passed or is too close");
        // Also reached after signRaw: the signature is discarded before it is journaled or relayed.
        throw new WalletError("validation_failed", "Operation deadline is too close. No signature was sent or recorded");
      };
      const refuseChangedAccount = async (record: OperationRecord): Promise<never> => {
        if (!retryingReview) throw new WalletError("validation_failed", journal.saved(record)
          ? "Account state changed during build; use a new request ID after review"
          : "Account state changed during build. Nothing was signed or recorded; retry with the same request ID");
        return requireFreshReview(record, "Account state changed");
      };
      // A new review request is refused, unjournaled, once too many already await review.
      const review = async (record: OperationRecord, assessment: PolicyAssessment) => {
        // Preparation can outlast a saved review, which then returns as a new one: capped, with a fresh day.
        const at = Date.now(), renewed = journal.saved(record) && unsignedReviewLapsed(record, at);
        // The user's own local test transfer is not capped.
        const open = !prepareOnly && (!journal.saved(record) || renewed) ? journal.openReviews(at) : undefined;
        if (open && open.count >= MAX_OPEN_REVIEWS) throw new WalletError("policy_denied", `${MAX_OPEN_REVIEWS} transfers or swaps already await local review or were just refused after it, so this one was not recorded. Retry after ${new Date(open.nextLapse!).toISOString()}, when the first of them lapses, or have the user approve one with incentiv-mcp wallet approve REQUEST_ID and retry that request within five minutes`);
        if (renewed) record.createdAt = at;
        record.reasons = assessment.reasons;
        if (assessment.dailyLimitAssets.length) record.reviewDailyLimitAssets = assessment.dailyLimitAssets;
        else delete record.reviewDailyLimitAssets;
        record.reviewPolicyDigest = digest(s.envelope.policy);
        await journal.transition(record, "approval_required"); return result(record);
      };
      try {
        // A registry request awaiting review builds a new operation too, so it waits like a new one; the refusal returns it to review.
        if (existing && isRegistryIntent(intent)) {
          assertNoPendingRegistry(journal);
          await this.chain.verifyRegistry(s.envelope, intent);
        }
        const state = await this.chain.state(s.envelope).catch(snapshotFault);
        const balances = await this.spendingBalances(journal, this.spendBalanceTokens(limits, intent), state);
        const previous = mainNonceHolder(journal, state);
        if (previous) throw waitFor(previous);
        if (isRegistryIntent(intent)) assertNoPendingRegistry(journal);
        assertDeploysOnce(state.deployed, journal);
        const used = journal.used();
        // First policy evaluation precedes building; violations may build an unsigned review candidate.
        const initialSpend: Spend = {}; addSpend(initialSpend, intent.token, BigInt(intent.amount));
        const initial = policyViolations(limits, { ...this.registryPolicy(intent), token: intent.token, tokenOut: intent.tokenOut, amount: intent.amount, to: intent.to, swap: kind === "swap", slippage: intent.slippageBps, spend: initialSpend, used, balances, gasCost: 0n, fee: 0n, gasUnits: 0n, gasToken: intent.gasToken, gasCharge: 0n, calls: [] });
        if (kind === "swap") await this.chain.verifySwap(s.envelope, intent, limits, state);
        if (r.approval && !this.approved(s, r)) delete r.approval;
        // An exact approval above the unused nonce can still be used once the gap is filled.
        if (r.approval && r.nonce !== undefined && BigInt(r.nonce) > state.nonce) {
          assertCurrentNonce(journal, r, state, "retry this request");
        }
        const building = r;
        // Building estimates gas at the bundler, which rejects the estimate if the account moved after this snapshot.
        // That is a changed account, as during simulation; a rejection with the account unchanged still fails the request.
        const prepare = () => this.prepareUnsignedOperation(s, building, state).catch(async (error: unknown) => {
          if (error instanceof BundlerEstimateRejectedError) await this.recheckAccount(s, state, () => refuseChangedAccount(building));
          throw error;
        });
        if (!r.approval) {
          await prepare();
        } else if (!matchesAccountState(r.operation, state) && !nonceUsedHere()) {
          // A stale approval is rebuilt for a fresh review, unless another request held or used its nonce: that one can
          // never be sent under this request ID, as its status says.
          clearUnsignedReview(r);
          await prepare();
        } else if (!matchesAccountState(r.operation, state) && r.nonceTakenBy && !takenBy()) {
          throw new WalletError("validation_failed", nonceUsedByAction(r.nonceTakenBy));
        }
        const validated = validateOperation(this.ctx.config, s.envelope, intent, r.operation!, { nonce: state.nonce, deployed: state.deployed, hash: r.userOpHash!, deadline: r.deadline });
        const assessment = assessPolicy(limits, { ...this.registryPolicy(intent), token: intent.token, tokenOut: intent.tokenOut, amount: intent.amount, to: intent.to, swap: kind === "swap", slippage: intent.slippageBps, spend: validated.spend, used, balances, gasCost: validated.gasCost, fee: validated.op.maxFeePerGas, gasUnits: validated.gasUnits, gasToken: intent.gasToken, gasCharge: validated.gasCharge, calls: validated.calls });
        assessment.reasons = [...new Set([...initial, ...assessment.reasons])];
        if (!covers(balances, journal, validated.spend, r)) throw new WalletError("policy_denied", "Insufficient input balance plus maximum gas payment beside other pending operations");
        r.reservation = validated.spend;
        const record = r;
        // The rollback may also have undone the settlement that now holds the rolled-back nonce, so settlements are
        // reconciled at the same snapshot before the wait is described.
        const rolledBack = async (rolled: ChainState) => {
          await this.spendingBalances(journal, this.spendBalanceTokens(limits, intent), rolled);
          assertCurrentNonce(journal, record, rolled, "retry this request");
        };
        // A rollback under the built nonce makes the bundler refuse it, so an exact approval stays usable once that nonce
        // is current again. This runs before a failed review simulation is refused as stale, which would drop the approval.
        const keepRolledBackApproval = async (read?: ChainState) => {
          if (!record.approval) return;
          // RPCs disagree, fail or lose the block they were asked about most often during the very reorg that rolls a nonce
          // back, so such a read keeps the request too, as on the other snapshot reads.
          const rolled = read ?? await this.chain.state(s.envelope).catch((read: unknown) => { if (snapshotFailure(read)) snapshotFault(read); return undefined; });
          // A read behind the snapshot is a lagging RPC, which the review check below refuses without dropping the review.
          if (rolled && rolled.nonce < state.nonce && !snapshotBehind(rolled, state)) await rolledBack(rolled);
        };
        if (retryingReview) await this.simulateUnsignedReview(s, validated, state, reason => requireFreshReview(record, reason), fresh => assertUsableDeadline(record, fresh), fresh => keepRolledBackApproval(fresh));
        else await this.chain.simulate(validated).catch(async (error: unknown) => {
          if (error instanceof WalletError && error.code === "simulation_failed") await keepRolledBackApproval();
          throw error;
        });
        assertSpendPolicyLive(limits, r);
        if (hasUnapprovedViolations(r, assessment)) {
          let reviewState = state;
          if (retryingReview) {
            reviewState = await this.chain.state(s.envelope).catch(snapshotFault);
            assertSnapshotNotBehind(reviewState, state);
            if (!matchesAccountState(r.operation, reviewState)) await refuseChangedAccount(r);
            // Approval would only refuse a review whose fee cap the base fee has already passed.
            if (reviewState.fees.baseFeePerGas > validated.op.maxFeePerGas) await requireFreshReview(r, BASE_FEE_TOO_HIGH);
          }
          await assertUsableDeadline(r, reviewState);
          delete r.approval;
          return await review(r, assessment);
        }
        // Check whether the account changed before applying the approval's expiry to the old operation.
        const fresh = await this.chain.state(s.envelope).catch(snapshotFault);
        assertSnapshotNotBehind(fresh, state);
        // A rollback during simulation leaves the same exact approval usable once its nonce is current again.
        if (r.approval && fresh.nonce < state.nonce) await rolledBack(fresh);
        if (fresh.nonce !== state.nonce || fresh.deployed !== state.deployed) await refuseChangedAccount(r);
        if (r.approval && (r.approval.intentHash !== r.intentHash || r.approval.userOpHash !== validated.hash || r.approval.operationDigest !== digest(r.operation))) throw new WalletError("approval_required", "Approval no longer matches the exact operation");
        if (r.approval && r.approval.expiresAt <= Date.now()) await requireFreshReview(r, "Exact-operation approval expired");
        if (isRegistryIntent(intent)) await this.chain.verifyRegistry(s.envelope, intent, fresh);
        if (kind === "swap") await this.chain.verifySwap(s.envelope, intent, limits, fresh);
        const freshBalances = await this.spendingBalances(journal, this.spendBalanceTokens(limits, intent), fresh);
        const reopened = mainNonceHolder(journal, fresh);
        if (reopened) throw waitFor(reopened);
        if (isRegistryIntent(intent)) assertNoPendingRegistry(journal);
        // Balance reads can outlast the snapshot even when the operation will need another review.
        // A rollback here also leaves the exact approval usable once its nonce is current again, as after simulation.
        const signingState = await this.recheckAccount(s, fresh, () => refuseChangedAccount(record), async rolled => { if (record.approval) await rolledBack(rolled); });
        assertDeploysOnce(fresh.deployed, journal);
        assertSpendPolicyLive(limits, r);
        await assertUsableDeadline(r, signingState);
        if (signingState.fees.baseFeePerGas > validated.op.maxFeePerGas) {
          if (retryingReview) await requireFreshReview(r, BASE_FEE_TOO_HIGH);
          throw new WalletError("validation_failed", BASE_FEE_TOO_HIGH);
        }
        const finalAssessment = assessPolicy(limits, { ...this.registryPolicy(intent), token: intent.token, tokenOut: intent.tokenOut, amount: intent.amount, to: intent.to, swap: kind === "swap", slippage: intent.slippageBps, spend: validated.spend, used: journal.used(), balances: freshBalances, gasCost: validated.gasCost, fee: validated.op.maxFeePerGas, gasUnits: validated.gasUnits, gasToken: intent.gasToken, gasCharge: validated.gasCharge, calls: validated.calls });
        if (hasUnapprovedViolations(r, finalAssessment)) {
          delete r.approval;
          return await review(r, finalAssessment);
        }
        if (!covers(freshBalances, journal, validated.spend, r)) throw new WalletError("policy_denied", "Balance changed before signing");
        if (prepareOnly || (!this.signingEnabled && !this.liveTestApproved(s, r))) {
          // A local test review keeps the exceptions an administrator approved for the agent unchanged, so the agent's retry still
          // matches them even if the current assessment is narrower for now.
          const agentApproval = prepareOnly && r.approval && !r.approval.liveTest;
          return await review(r, agentApproval ? { reasons: r.reasons ?? [], dailyLimitAssets: r.reviewDailyLimitAssets ?? [] } : { reasons: ["release_test_approval_required"], dailyLimitAssets: [] });
        }
        await this.canSubmit(s, r);
        if (r.approval && r.approval.expiresAt <= Date.now()) await requireFreshReview(r, "Exact-operation approval expired");
        if (r.deadline) await assertUsableDeadline(r, signingState);
        const signature = await this.signRaw(s, validated.hash);
        await this.canSubmit(s, r);
        if (r.approval && r.approval.expiresAt <= Date.now()) await requireFreshReview(r, "Exact-operation approval expired");
        if (r.deadline) await assertUsableDeadline(r, signingState);
        r.operation!.signature = signature;
        // The receipt search starts here if the bundler cannot report this operation.
        r.fromBlock = signingState.block.toString();
        await journal.transition(r, "signed"); // fsync completes before any submission.
      } catch (error) {
        // An RPC outage says nothing about the request, so its ID and any local approval stay usable.
        const mapped = rpcOutage(error), failure = mapped instanceof WalletError ? mapped : undefined;
        // Without an approval the operation may have been rebuilt, so earlier reasons may not describe it; a retry evaluates it again.
        // A draft is dropped: a retry of its request ID is evaluated afresh.
        if (!journal.saved(r)) { /* nothing journaled */ }
        else if (r.status === "preparing" && failure?.code === "policy_expired") {
          // Only a retry under the renewed policy can continue it, so reasons found under the expired one are dropped.
          delete r.approval;
          delete r.reasons;
          delete r.reviewDailyLimitAssets;
          delete r.reviewPolicyDigest;
          r.lastError = "policy_expired";
          await journal.transition(r, "approval_required");
        }
        else if (r.status === "preparing" && failure?.code === "wallet_release_unreviewed" &&
                 r.approval?.liveTest && r.approval.expiresAt <= Date.now()) {
          // The release gate can notice a funded approval expiring while it reads the wallet state. A refusal to clear it,
          // because another request took its nonce, still leaves the record as the same refusal in the try block would.
          const refusal = await requireFreshReview(r, "Exact-operation approval expired").catch((error: unknown) => error);
          if (r.status === "preparing" && refusal instanceof WalletError) {
            r.lastError = refusal.code;
            await journal.transition(r, refusal.code === "operation_pending" ? "approval_required" : "failed");
          }
          throw refusal;
        }
        else if (r.status === "preparing" && TEMPORARY_ERRORS.includes(failure?.code ?? "")) {
          r.lastError = failure!.code;
          if (!r.approval) { delete r.reasons; delete r.reviewDailyLimitAssets; delete r.reviewPolicyDigest; }
          await journal.transition(r, "approval_required");
        }
        else if (r.status === "preparing") { r.lastError = failure?.code ?? "validation_failed"; await journal.transition(r, "failed"); }
        if (failure) throw failure;
        throw new WalletError("validation_failed", "Local operation preparation failed");
      }
      await this.submit(s, journal, r);
      if (args.wait_for_confirmation === true) await confirmationRead(() => this.reconcile(journal));
      return result(r);
    });
    if (!prepareOnly && args.wait_for_confirmation === true) {
      const deadline = Date.now() + 30_000;
      while (ownsNonce(response.status) && Date.now() < deadline) {
        await new Promise(resolve => setTimeout(resolve, 1000));
        // An archived record is an x402 payment, which a request ID bound to this intent never is.
        const next = await confirmationRead(() => this.operation(requestId) as Promise<typeof response>);
        if (!next) break;
        response = next;
      }
    }
    return response;
  }
  /**
   * Refuses a new request while a pending main-lane request holds the account nonce, and returns the state it read.
   * If the state cannot be read, the earliest pending request is named.
   */
  private async pendingMainNonce(s: WalletSession, journal: Journal, next: string): Promise<ChainState> {
    const earliest = earliestMainNonce(journal);
    const current = await this.chain.state(s.envelope).catch((error: unknown) => {
      const failure = rpcOutage(error);
      if (earliest && (rpcFault(error) || (failure instanceof WalletError && failure.code === "rpc_unavailable"))) {
        throw mainNoncePending(earliest, next);
      }
      throw failure;
    });
    const holder = mainNonceHolder(journal, current);
    if (holder) throw mainNoncePending(holder, next);
    return current;
  }
  private registryPolicy(intent: Intent) {
    return intent.kind === "link_agent" || intent.kind === "unlink_agent" ? { registryKind: intent.kind, registryParent: intent.registryParent } : {};
  }
  async registryStatus(parent?: string) {
    return this.store.session(s => this.chain.registryStatus(s.envelope, parent ? getAddress(parent) : undefined));
  }
  private agentLinkUrl(s: WalletSession) {
    const cap = registryCapability(this.ctx.config), url = new URL(this.ctx.config.endpoints.portalUrl!);
    url.searchParams.set("agent", s.envelope.account);
    url.searchParams.set("chain_id", String(this.ctx.config.identity.chainId));
    url.searchParams.set("registry", cap.proxy.address);
    return url;
  }
  /** The Portal URL that asks the user to approve this agent's connection for link_agent. Reads only. */
  async prepareAgentLink() {
    return this.store.session(async s => {
      const url = this.agentLinkUrl(s);
      // A Portal approval for a wallet that cannot sign is unusable, so the user is not asked for one.
      try {
        const limits = await this.linkPolicy(s);
        assertOutlastsApproval(limits);
        if (!this.signingEnabled) throw new WalletError("wallet_release_unreviewed", "This release has candidate signing disabled, so it cannot send link_agent. Use a release with signing enabled to connect this agent");
        // Local refusals come before any registry read, so they hold whatever the RPC does.
        assertRegistryApproved(this.ctx.config, s.envelope);
        if (!limits.agentRegistry?.parents.length) throw new WalletError("registry_parent_not_allowed", "Local wallet policy allows no Portal account to connect this agent. Add one with incentiv-mcp setup in your local terminal, then call prepare_agent_link again");
        // A Portal approval lasts minutes, so it is asked for only once link_agent could send: no operation holding
        // the account nonce, and no registry request waiting for one.
        const journal = await Journal.open(s); await this.reconcile(journal);
        if (earliestMainNonce(journal)) await this.pendingMainNonce(s, journal, "call prepare_agent_link again");
        assertNoPendingRegistry(journal, "call prepare_agent_link again");
        const status = await this.chain.registryStatus(s.envelope);
        const blocked = linkBlocker(status, status.deployed);
        if (blocked) return linkRefusal(status, blocked);
        // A pending payment would deploy an undeployed agent, and link_agent refuses to deploy it a second time.
        assertDeploysOnce(status.deployed, journal);
        // The policy can expire during the registry read.
        assertOutlastsApproval(await this.linkPolicy(s));
        return { ...status, portal_url: url.href, next_action: APPROVAL_FLOW };
      } catch (error) {
        if (error instanceof WalletError && ["policy_not_configured", "wallet_locked", "policy_expired", "capability_manifest_unapproved", "registry_parent_not_allowed", "wallet_release_unreviewed", "operation_pending"].includes(error.code)) return linkRefusal({ agent: s.envelope.account }, [error.code, error.detail]);
        throw error;
      }
    });
  }
  private async linkPolicy(s: WalletSession): Promise<Limits> {
    const limits = await this.enabled(s);
    assertSpendPolicyLive(limits);
    return limits;
  }
  /**
   * The local conditions for signing link consent to `parent`, each refused with a WalletError: an enabled
   * policy that allows the parent, a release that may sign, an approved registry capability, and no
   * registry request that may still land. Requests that only await approval are returned as `queued`.
   */
  private async linkConsentChecks(s: WalletSession, parent: string) {
    const limits = await this.linkPolicy(s);
    if (!registryParentAllowed(limits, parent)) throw new WalletError("registry_parent_not_allowed", "Local wallet policy does not allow this parent. Add it with incentiv-mcp setup in your local terminal, then call sign_agent_link again");
    if (!this.signingEnabled) throw new WalletError("wallet_release_unreviewed", "This release has candidate signing disabled, so it cannot sign link consent or send link_agent. Use a release with signing enabled to connect this agent");
    assertRegistryApproved(this.ctx.config, s.envelope);
    // Settle requests that already landed, so a confirmed link is not reported as still unresolved.
    const journal = await Journal.open(s); await this.reconcile(journal);
    const registry = journal.data.records.filter(r => isRegistryIntent(r.intent) && !terminal(r.status));
    // A link or unlink that may still land would change this agent's registry nonce, voiding any consent signed now.
    const pending = registry.find(r => ownsNonce(r.status));
    // A signed request, or one the network may have dropped, settles only when it is sent again or replaced.
    const resendable = pending?.status === "signed" || pending?.status === "submission_unknown";
    if (resendable && pending.deadline && pending.deadline <= Math.floor(Date.now() / 1000)) throw new WalletError("operation_pending", `Registry request ${pending.requestId} was ${pending.status === "signed" ? "signed but never submitted" : "never confirmed"}, and its deadline has passed. Resolve it with wallet operation resolve ${pending.requestId} --replace in your local terminal, then call sign_agent_link again`);
    // An unlink recorded by an earlier build is never sent again, so only a same-nonce replacement clears it.
    if (pending?.intent.kind === "unlink_agent" && pending.status === "signed") throw new WalletError("operation_pending", `Registry request ${pending.requestId} is an unlink signed by an earlier build, which this wallet no longer sends. Clear it with wallet operation resolve ${pending.requestId} --replace in your local terminal, then call sign_agent_link again`);
    if (pending?.intent.kind === "unlink_agent" && pending.status === "submission_unknown") throw new WalletError("operation_pending", `Registry request ${pending.requestId} is an unlink from an earlier build that was submitted but never confirmed. Check it with get_agent_operation; if it does not confirm, clear it with wallet operation resolve ${pending.requestId} --replace in your local terminal, then call sign_agent_link again`);
    if (pending?.intent.kind === "revoke_agent_consent") throw new WalletError("operation_pending", `Registry revocation ${pending.requestId} may still land. Check get_agent_operation, or use wallet operation resolve ${pending.requestId} in your local terminal before signing new consent`);
    if (pending?.status === "signed") throw new WalletError("operation_pending", `Registry request ${pending.requestId} is signed but was never submitted. Retry link_agent with that request_id to submit it, then call sign_agent_link again`);
    if (pending?.status === "submission_unknown") throw new WalletError("operation_pending", `Registry request ${pending.requestId} was submitted but has not been confirmed and may have been dropped. Retry link_agent with that request_id to send it again, check it with get_agent_operation, then call sign_agent_link again`);
    if (pending) throw new WalletError("operation_pending", `Registry request ${pending.requestId} is still unresolved. Check it with get_agent_operation until it settles, then call sign_agent_link again`);
    // An unlink from an earlier build that awaits approval can never be approved now, so it cannot land.
    return { limits, journal, queued: registry.filter(r => r.intent.kind !== "unlink_agent").map(r => r.requestId) };
  }
  /**
   * This agent's own AgentLink consent to `parent`, in a Portal URL, so Portal can submit the link from the
   * parent's account once the user trusts this agent. That needs the same authenticated local policy as
   * link_agent: the parent must be allowed, and the wallet enabled for signing. The signature names this one
   * parent, which still has to send the link itself, so it gives nobody else a way to link this agent. It
   * expires no later than the local policy and can be withdrawn by invalidating the registry nonce.
   */
  async signAgentLink(parent: string) {
    return this.store.session(async s => {
      const url = this.agentLinkUrl(s), requested = getAddress(parent);
      // Local checks decide before any registry read, and their refusals take the same shape as the registry's.
      let local: Awaited<ReturnType<WalletService["linkConsentChecks"]>>;
      try { local = await this.linkConsentChecks(s, requested); } catch (error) {
        if (error instanceof WalletError && LINK_CONSENT_REFUSALS.includes(error.code)) return linkRefusal({ agent: s.envelope.account, requested_parent: requested }, [error.code, error.detail]);
        throw error;
      }
      const { limits, journal, queued } = local;
      // How soon the policy ends is decided against the block's clock, with the deadline, in agentLinkConsent.
      const { status, blocked, consent } = await this.chain.agentLinkConsent(s.envelope, requested, limits.expiresAt ? Math.floor(limits.expiresAt / 1000) : undefined);
      if (blocked) return linkRefusal(status, blocked);
      // The registry checks a signature through the agent account's ERC-1271, so an undeployed agent cannot consent this way.
      if (!consent) return { ...status, link_blocked: "registry_agent_not_deployed", next_action: "This agent is not deployed yet, so it cannot sign link consent. Call prepare_agent_link and use the Portal approval flow with link_agent instead." };
      let signature: Hex;
      try {
        await this.canSubmit(s);
        assertSpendPolicyLive(limits);
        signature = await this.signRaw(s, consent.digest);
        await this.chain.verifyAgentLinkSignature(s.envelope, consent.digest, signature, consent.block);
        await this.canSubmit(s);
        assertSpendPolicyLive(limits);
        const registry = registryCapability(this.ctx.config).proxy.address.toLowerCase();
        const nonce = consent.nonce.toString(), deadline = consent.deadline.toString();
        const cutoff = consentRetentionCutoff();
        const outstanding = (journal.data.agentConsents ?? []).filter(issued =>
          BigInt(issued.deadline) >= cutoff && issued.digest !== consent.digest);
        // A registry nonce can roll back. Keep consent metadata through the signed deadline.
        if (outstanding.length >= 256) throw new WalletError("policy_denied", "The wallet has 256 unexpired registry consents recorded. Wait for a recorded consent to expire before signing another");
        journal.data.agentConsents = [...outstanding, { registry, parent: requested.toLowerCase(), nonce, deadline, digest: consent.digest }];
        journal.data.sequence++; await journal.save();
        await this.canSubmit(s);
        assertSpendPolicyLive(limits);
      } catch (error) {
        if (error instanceof SpendPolicyExpiredError) return linkRefusal(status, [error.code, error.detail]);
        throw error;
      }
      url.searchParams.set("parent", requested);
      url.searchParams.set("agent_nonce", consent.nonce.toString());
      url.searchParams.set("agent_deadline", consent.deadline.toString());
      url.searchParams.set("agent_signature", signature);
      return { ...status, portal_url: url.href, agent_signed: true, agent_link: { parent: requested, agent_nonce: consent.nonce.toString(), agent_deadline: consent.deadline.toString() },
        ...(queued.length ? { warning: `Registry request ${queued.join(", ")} has not been sent yet. If it is later approved or retried and lands, it changes this agent's registry nonce and this consent stops working.` } : {}),
        next_action: "Give this URL to the user and tell them the connection is permanent: once made, neither Portal nor this wallet offers a way to disconnect it. In Portal they trust this agent, then submit the connection from their account and pay its fee. Do not call link_agent. Check get_agent_registry_status afterwards. The request expires at agent_deadline, which is never later than local policy expiry, or earlier if this agent's registry nonce changes. To withdraw outstanding requests, use wallet agent-consent revoke in your local terminal." };
    });
  }
  private consentsAt(journal: Journal, registry: string, nonce: string, blockTime: number) {
    return (journal.data.agentConsents ?? []).filter(consent =>
      consent.registry === registry && consent.nonce === nonce && BigInt(consent.deadline) >= BigInt(blockTime));
  }

  async reviewAgentConsentRevocation() {
    return this.store.session(async s => {
      await this.canSubmit(s);
      const journal = await Journal.open(s); await this.reconcile(journal, true);
      const state = await this.pendingMainNonce(s, journal, "review revocation");
      assertNoPendingRegistry(journal, "review revocation");
      if (!state.deployed) throw new WalletError("validation_failed", "The agent account must be deployed before it can revoke consent");
      const nonce = (await this.chain.registryConsentNonce(s.envelope, state)).toString();
      const registry = registryCapability(this.ctx.config).proxy.address.toLowerCase();
      const intent = intentSchema.parse({ intentSchemaVersion: 1, kind: "revoke_agent_consent", token: "native", amount: "0",
        gasToken: "native", feeTier: 3000, slippageBps: 0, registryNonce: nonce });
      const built = await this.chain.build(s.envelope, intent, state);
      const record = journal.draft(randomUUID(), intent);
      record.operation = userOpToJson(built.op); record.userOpHash = built.userOpHash; record.nonce = state.nonce.toString();
      const validated = validateOperation(this.ctx.config, s.envelope, intent, record.operation, { nonce: state.nonce, deployed: true, hash: built.userOpHash });
      record.reservation = validated.spend;
      await this.revalidate(s, journal, record);
      // Requests waiting above the unused nonce this revocation fills may go through once their nonces come up, so the user is told.
      const unblocks = waitingAbove(journal, state.nonce)
        .map(o => ({ request_id: o.requestId, kind: o.intent.kind, status: o.status, nonce: o.nonce! }));
      return { record, registry, outstanding: this.consentsAt(journal, registry, nonce, state.timestamp), unblocks, policyDigest: digest(s.envelope.policy), expiresAt: Date.now() + 300_000 };
    });
  }

  async revokeAgentConsent(review: Awaited<ReturnType<WalletService["reviewAgentConsentRevocation"]>>, passphrase: Buffer) {
    return this.store.session(async s => {
      await authorize(s.envelope.policy, passphrase);
      const journal = await Journal.open(s); await this.reconcile(journal, true);
      const current = await this.pendingMainNonce(s, journal, "retry revocation");
      assertNoPendingRegistry(journal, "retry revocation");
      const { record, registry } = review;
      const changed = () => new WalletError("approval_required", "Registry consent, account nonce, waiting requests or wallet policy changed. Nothing was signed. Review revocation again");
      const checkReview = async (state: ChainState) => {
        if (!state.deployed) throw new WalletError("validation_failed", "The agent account is no longer deployed. Nothing was signed. Review revocation again once the account is deployed");
        const nonce = (await this.chain.registryConsentNonce(s.envelope, state)).toString();
        if (record.nonce !== state.nonce.toString() || nonce !== record.intent.registryNonce ||
          digest(this.consentsAt(journal, registry, nonce, state.timestamp)) !== digest(review.outstanding)) throw changed();
        // A request reopened since the review, say by a reorg, would wait above this nonce without the user having been told.
        const shown = new Set(review.unblocks.map(o => o.request_id));
        if (waitingAbove(journal, state.nonce).some(o => !shown.has(o.requestId))) throw changed();
      };
      if (record.intent.kind !== "revoke_agent_consent" || !record.operation || !record.userOpHash ||
        review.policyDigest !== digest(s.envelope.policy) || review.expiresAt <= Date.now() ||
        registry !== registryCapability(this.ctx.config).proxy.address.toLowerCase()) throw changed();
      await checkReview(current);
      await journal.reserveNewOperation();
      await this.revalidate(s, journal, record);
      // Deployment or nonce state can change while the bundler simulates the reviewed bytes.
      const state = await this.chain.state(s.envelope);
      await checkReview(state);
      // Recheck reservations and policy at the same snapshot used to confirm the review.
      await this.revalidate(s, journal, record, false, state);
      const checkExpiry = () => {
        if (review.expiresAt <= Date.now()) throw new WalletError("approval_required", "Revocation review expired. Review revocation again");
      };
      await this.canSubmit(s, record);
      checkExpiry();
      const signature = await this.signRaw(s, record.userOpHash as Hex);
      await this.canSubmit(s, record);
      checkExpiry();
      const saved = { ...record, operation: { ...record.operation, signature }, fromBlock: state.block.toString() };
      await journal.transition(saved, "signed");
      await this.submit(s, journal, saved);
      return result(saved);
    });
  }

  private consentParentsOutsidePolicy(journal: Journal, limits: Limits) {
    const registry = this.ctx.config.manifest.agentRegistry?.proxy.address.toLowerCase();
    const cutoff = consentRetentionCutoff();
    return [...new Set((journal.data.agentConsents ?? []).filter(consent =>
      consent.registry === registry && BigInt(consent.deadline) >= cutoff && !registryParentAllowed(limits, consent.parent)).map(consent => consent.parent))];
  }

  async agentConsentsRemovedBy(limits: Limits) {
    return this.store.session(async s => this.consentParentsOutsidePolicy(await Journal.open(s, !s.envelope.policy.configured), limits));
  }

  /** Asks an x402 resource what it costs, without paying. Signs and records nothing. */
  async x402Requirements(args: Record<string, unknown>, signal?: AbortSignal) {
    assertX402Active(signal);
    const req = x402Request(args);
    // The request goes out from this computer and the endpoint may act on it, so x402 must be on and the site allowed.
    const checkPolicy = async (s: WalletSession) => {
      await s.assertOwned();
      const stopped = await latchDisabled(s);
      const policy = s.envelope.policy;
      if (!policy.configured) throw new WalletError("policy_not_configured", "Run incentiv-mcp setup in your local terminal; nothing was sent");
      if (stopped || !policy.enabled) throw new WalletError("wallet_locked", "Wallet is disabled, so it sends no x402 requests; local administration authorization is required. Nothing was sent");
      assertPolicyLive(policy.limits, "nothing was sent");
      if (!policy.limits.x402) throw new WalletError("policy_denied", "x402 payments are off in local wallet policy, so this wallet sends no x402 requests; the user can enable them with incentiv-mcp setup");
      if (x402Violations(policy.limits, req.origin, ZERO_ADDRESS, "0").includes("x402_origin_not_allowed")) throw new WalletError("policy_denied", "Local wallet policy does not allow this site for x402, so nothing was sent");
      return siteListed(policy.limits);
    };
    let listedAtSend = false, wrote = false;
    let writeSession: Promise<void> | undefined;
    // Start connecting under the initial policy. Release that session before taking the short write-time lock.
    const authorized = this.store.session(async s => {
      listedAtSend = await checkPolicy(s);
      assertX402Active(signal);
      const authorizeWrite = async (write: () => void) => {
        await authorized;
        assertX402Active(signal);
        writeSession = this.store.session(async current => {
          listedAtSend = await checkPolicy(current);
          wrote = true; write();
        });
        await writeSession;
      };
      const pending = this.http({ ...req, signal, authorizeWrite, maxBytes: MAX_RESPONSE_BYTES, timeoutMs: UNPAID_REQUEST_TIMEOUT_MS })
        .then(response => ({ response }), (error: unknown) => ({ error }));
      return { pending };
    });
    const { pending } = await authorized;
    const answer = await pending;
    // An answer can arrive while the write-time session still holds the wallet lock, so let it release first.
    // A refusal before the write is the outcome, whatever the transport returned.
    const refusal = await writeSession?.then(() => undefined, (error: unknown) => ({ error: unsentError(error) }));
    const result = refusal && !wrote ? refusal : answer;
    if ("error" in result && result.error instanceof WalletError) throw result.error;
    const postActed = req.method === "POST" ? " The resource may already have acted on the POST. Check before sending it again." : "";
    // Only a valid x402 challenge shows the resource did not act on a POST; a plain or cut-off 402 does not.
    const unproven = (error: WalletError) => postActed ? new WalletError(error.code, `${error.detail}.${postActed}`) : error;
    // Use the same fresh policy for seller content and payment eligibility.
    const current = await this.store.session(async s => {
      const stopped = await latchDisabled(s);
      const policy = s.envelope.policy;
      if (!policy.configured) return { limits: undefined, reasons: ["policy_not_configured"] };
      const disabled = stopped || !policy.enabled;
      return { limits: policy.limits, reasons: disabled ? ["wallet_disabled"] : [] };
    }).catch((error: unknown) => {
      // Keep a known non-payment HTTP outcome even if the wallet cannot reopen after transmission.
      if ("response" in result && result.response.status === 402 &&
        error instanceof WalletError && WALLET_DAMAGE_CODES.includes(error.code)) {
        try { parsePaymentRequired(result.response); } catch { throw unproven(error); }
        throw error;
      }
      return { limits: undefined, reasons: ["wallet_unavailable"] };
    });
    const origins = current.limits?.x402?.origins;
    const listed = listedAtSend && !current.reasons.length && origins?.mode === "allowlist" && origins.origins.includes(req.origin);
    // Wallet state explains a withheld answer only for a site that was listed when the request was sent.
    const withheld = !listedAtSend || !current.reasons.length ? undefined
      : current.reasons[0] === "wallet_disabled" ? "The answer is withheld because the wallet was disabled before processing it."
      : "The answer is withheld because the wallet could not verify its site policy after the request.";
    if ("error" in result) {
      const unsent = neverSent(result.error);
      const outcome = unsent ? "The request was not sent" : "The resource did not return a complete response";
      throw new WalletError("x402_request_failed", `${outcome}${transportDiagnostic(result.error, listed)}. Nothing was paid.${unsent ? "" : postActed}`);
    }
    const { response } = result;
    if (httpSucceeded(response.status) && !response.incomplete) return {
      url: req.url, payment_required: false, content: unpaidContent(response, listed, withheld),
      next_action: listed ? "This request needs no payment; its answer is in content." : withheld ?? "This request needs no payment. Its answer is withheld because the site is not on the local x402 site list.",
    };
    if (response.status !== 402) {
      // An HTTP error, a redirect or a cut-off answer can follow a POST side effect, as on the purchase path.
      const failure = unpaidHttpFailure(response, listed, withheld);
      return { url: req.url, ...failure, next_action: `${failure.next_action}${postActed}` };
    }
    let required: ReturnType<typeof parsePaymentRequired>;
    try { required = parsePaymentRequired(response); }
    catch (error) { throw error instanceof WalletError ? unproven(error) : error; }
    const usdc = x402Config(this.ctx.config).usdc;
    const violations = (o: PaymentRequirements) => current.limits ? x402QuoteViolations(current.limits, usdc, req.origin, o.payTo, o.amount) : [];
    let accepted: PaymentRequirements | undefined, unsupported: string | undefined;
    let exactSizeAtPurchase = false;
    try {
      const sized = sizeRequirements(required, this.ctx.config, listed, req);
      const permitted = sized.filter(({ option }) => !violations(option).length);
      const eligible = permitted.length ? permitted : sized;
      const quote = eligible.find(({ estimatedFit }) => estimatedFit) ?? eligible[0];
      accepted = quote.option;
      exactSizeAtPurchase = current.reasons.length === 0 && permitted.length > 0 && !permitted[0].estimatedFit;
    } catch (error) { if (!(error instanceof WalletError)) throw error; unsupported = error.detail; }
    const reasons = accepted ? [...current.reasons, ...violations(accepted)] : undefined;
    return {
      url: req.url, payment_required: true, payable: !!accepted, ...(unsupported ? { unsupported } : {}),
      ...(accepted ? { price: { amount: formatUnits(BigInt(accepted.amount), USDC_DECIMALS), amount_atomic: accepted.amount, asset: "USDC", pay_to: getAddress(accepted.payTo), scheme: accepted.scheme, network: accepted.network, max_timeout_seconds: accepted.maxTimeoutSeconds, settles_before_handler: accepted.extra?.paymentFlow === "upfront" } } : {}),
      gas: `Paid on top of the price: about 0.03 USDC through the paymaster (minimum ${formatUnits(X402_MIN_USDC_GAS, USDC_DECIMALS)}), or CENT with gas_token native.`,
      // Seller prose reaches the agent unpaid, so only a listed site's description is returned.
      description: listed && typeof required.resource?.description === "string" ? required.resource.description.slice(0, 1024) : undefined,
      ...(reasons ? { policy: { allowed: reasons.length === 0, reasons } } : {}),
      ...(exactSizeAtPurchase ? { exact_size_checked_at_purchase: true } : {}),
      next_action: !accepted ? "This wallet cannot pay this resource." : reasons?.length ? "Local wallet policy would refuse this payment; the user can change it with incentiv-mcp setup." : "To pay, call pay_x402_resource with the same request and max_amount set to at most the price you accept." + (exactSizeAtPurchase ? " The wallet checks the exact header size at purchase." : ""),
    };
  }

  /**
   * Pays an x402 resource from the smart account and returns its answer. The payment is an `incentiv-userop`
   * user operation on its own nonce lane, which only the seller's facilitator submits; this wallet signs it only
   * after the same validation, simulation and policy checks as a transfer, and journals it before it leaves.
   */
  async payX402(args: Record<string, unknown>, signal?: AbortSignal) {
    assertX402Active(signal);
    const requestId = z.string().uuid().parse(args.request_id).toLowerCase();
    const req = x402Request(args);
    const maxAmount = usdcAmount(args.max_amount);
    const cfg = this.ctx.config, xcfg = x402Config(cfg);
    const gasRef = String(args.gas_token ?? "USDC");
    const gasToken = ["native", cfg.identity.nativeSymbol.toLowerCase()].includes(gasRef.toLowerCase()) ? "native" : gasRef.toUpperCase() === "USDC" || gasRef.toLowerCase() === xcfg.usdc.toLowerCase() ? xcfg.usdc.toLowerCase() : undefined;
    if (!gasToken) throw new WalletError("validation_failed", "gas_token must be USDC or native for an x402 payment");
    const request = digest({ ...req, maxAmount: maxAmount.toString(), gasToken });
    const flight = { requestId, token: randomUUID(), owner: localFlightOwner, pid: process.pid, host: await hostIdentity(), startedAt: Date.now() };
    const claimLost = () => new WalletError("operation_pending", "The x402 request is no longer in flight. Check get_agent_operation for this request ID before retrying");
    const authenticated = <T>(work: (s: WalletSession, journal: Journal) => Promise<T>) => this.store.session(async s => {
      const journal = await Journal.open(s);
      const active = journal.data.x402Flights?.find(active => active.requestId === requestId && active.token === flight.token);
      if (!active || flightExpired(active)) throw claimLost();
      return work(s, journal);
    });
    let claimed = false;
    localFlights.add(flight.token);
    try {
      let phase: object = await this.store.session(async s => {
        await this.enabled(s);
        const journal = await Journal.open(s);
        const unrecorded = await this.reconcile(journal, true);
        const flights = journal.data.x402Flights ?? [];
        if (flights.some(active => active.requestId === requestId)) throw new WalletError("operation_pending", "This x402 request is already in progress; retry with the same request ID");
        const unsaved = [...unrecorded].find(r => r.requestId === requestId);
        if (unsaved) {
          assertX402Binding(unsaved, request);
          // Its new status could not be written, so it is shown as journaled: nothing is claimed or sent.
          return { ...x402Result(unsaved), content_delivered: false, next_action: "This payment's latest status could not be recorded yet; nothing was sent. Retry this request ID, or check get_agent_operation, once the wallet can write to its disk." };
        }
        if (flights.length >= 64) throw new WalletError("operation_pending", "Too many x402 purchases in progress; retry with the same request ID");
        flight.startedAt = Date.now();
        journal.data.x402Flights = [...flights, flight];
        claimed = true; journal.data.sequence++; await journal.save();
        return this.payX402In(s, journal, requestId, req, request, maxAmount, gasToken, signal);
      });
      while ("dispatch" in phase || "prepareOffers" in phase) {
        if ("prepareOffers" in phase) {
          assertX402Active(signal);
          phase = await authenticated(phase.prepareOffers as X402Prepare);
          continue;
        }
        const { request, authorize, complete, busy } = phase.dispatch as X402Dispatch;
        let writeSession: Promise<void> | undefined, wrote = false;
        const answer = await this.http({
          ...request, authorizeWrite: write => {
            let entered = false;
            writeSession = authenticated(async (s, journal) => {
              entered = true;
              const checkDeadline = await authorize(s, journal);
              await s.assertOwned();
              // Emergency disable writes its marker without taking the wallet lock.
              await this.enabled(s);
              if (flightExpired(flight)) throw claimLost();
              assertX402Active(request.signal);
              checkDeadline();
              wrote = true; write();
            }).catch((error: unknown) => {
              // A lock held elsewhere stopped only this send. Earlier phases may already have signed a payment.
              if (!entered && error instanceof WalletLockBusyError) throw new WalletLockBusyError(X402_WRITE_BUSY);
              throw error;
            });
            return writeSession;
          },
        }).then(response => ({ response }), (error: unknown) => ({ error }));
        // A fast seller can answer before the write-time session has released its lock. If that session refused
        // before writing, its refusal is the outcome whatever the transport returned: the seller never got the payment.
        const refusal = await writeSession?.then(() => undefined, (error: unknown) => ({ error: unsentError(error) }));
        const outcome: HttpOutcome = refusal && !wrote ? refusal : answer;
        phase = await this.completeX402Dispatch(() => {
          let entered = false;
          return authenticated((s, journal) => {
            entered = true;
            return complete(s, journal, outcome);
          }).catch((error: unknown) => {
            if (!entered && error instanceof WalletLockBusyError) return undefined;
            if (!entered && error instanceof WalletError && error.code === "wallet_locked") return error;
            throw error;
          });
        }, busy);
      }
      return phase;
    } catch (error) {
      if (isTransportFailure(error)) throw new WalletError("rpc_unavailable", "Could not read chain state from RPC; retry with the same request ID");
      throw error;
    } finally {
      localFlights.delete(flight.token);
      if (claimed) await this.store.session(async s => {
        const journal = await Journal.open(s);
        const remaining = (journal.data.x402Flights ?? []).filter(active => active.token !== flight.token);
        if (remaining.length === journal.data.x402Flights?.length || journal.data.x402Flights === undefined) return;
        if (remaining.length) journal.data.x402Flights = remaining;
        else delete journal.data.x402Flights;
        journal.data.sequence++; await journal.save();
      }).catch(() => {
        // A later reconciliation can reap an abandoned claim. The signed record or POST binding remains durable.
      });
    }
  }
  private async completeX402Dispatch(
    tryComplete: () => Promise<object | WalletError | undefined>,
    outcomeNote = "The payment may already have been sent and the seller may have received the request. Check get_agent_operation for this request ID before retrying",
  ): Promise<object> {
    const lockDeadline = performance.now() + X402_COMPLETION_RETRY_MS;
    let credentialDeadline: number | undefined;
    for (;;) {
      const result = await tryComplete();
      if (!(result instanceof WalletError) && result !== undefined) return result;
      const now = performance.now();
      if (result instanceof WalletError) {
        credentialDeadline ??= Math.min(lockDeadline, now + X402_CREDENTIAL_RETRY_MS);
        if (now >= credentialDeadline) {
          throw new WalletError("wallet_locked", `${result.detail} while recording the x402 outcome. ${outcomeNote}`);
        }
      } else if (now >= lockDeadline) {
        throw new WalletError("operation_pending", `The wallet stayed busy while recording the x402 outcome. ${outcomeNote}`);
      }
      await delay(100);
    }
  }

  private async payX402In(s: WalletSession, journal: Journal, requestId: string, req: X402Request, request: Hex, maxAmount: bigint, gasToken: string, signal?: AbortSignal): Promise<object> {
    const limits = await this.enabled(s);
    const archived = journal.data.archived?.find(a => a.requestId === requestId);
    if (archived) {
      if (archived.request !== request) throw new WalletError("idempotency_conflict", "This request ID is permanently bound to a different request");
      const paid = archived.status === "confirmed";
      return { request_id: requestId, status: archived.status, user_op_hash: archived.userOpHash, transaction_hash: archived.transactionHash, last_error: archivedError(archived), archived: true, content_delivered: false,
        ...(archived.settledReplacementHash ? { settled_replacement_user_op_hash: archived.settledReplacementHash } : {}),
        next_action: paid
          ? "This payment settled and its record is archived, so its answer is no longer available. Buying again with a new request ID pays again."
          // Any outcome other than confirmed (never sent, expired, cancelled, reverted) left the seller unpaid.
          : `This request ID's payment ended as ${archived.status}${archivedError(archived) ? ` (${archivedError(archived)})` : ""} without paying the seller, and its record is archived. This retry sent no payment. Use a new request ID to try again.` };
    }
    const existing = journal.data.records.find(r => r.requestId === requestId);
    if (existing) {
      assertX402Binding(existing, request);
      // Any send needs current wallet policy (checked in deliverX402): even after an uncertain attempt, the seller
      // may never have received the signature. A payment the seller may hold is resent unchanged.
      if (existing.status === "signed") return this.deliverX402(s, journal, existing, req, limits, signal);
      if (existing.status === "submission_unknown") {
        // The seller may already have run a POST it received; sending it again could run it twice.
        if (!replayable(req)) return { ...x402Result(existing), content_delivered: false, next_action: `The seller may already have received and acted on this POST, so this wallet does not send it again without an Idempotency-Key header. ${X402_UNKNOWN_ACTION(existing.requestId)}` };
        return this.deliverX402(s, journal, existing, req, limits, signal);
      }
      // Whether an answer handed back earlier reached the caller is unknown here, so a retry may ask the seller again.
      if (existing.status === "submitted" || existing.status === "confirmed") return this.redeliverX402(s, journal, existing, req, limits, signal);
      // Either the payment or its cancellation will take the nonce lane; a new request ID uses another lane, so both could pay.
      if (existing.status === "superseding") return { ...x402Result(existing), next_action: `A cancellation of this payment is pending, and the payment itself may still settle instead. Check get_agent_operation and wait until it shows superseded (cancelled, nothing paid), reverted (the payment failed on chain, so the seller was not paid) or confirmed (paid; ${answerAdvice(req)}). Buying again with a new request ID before then may pay twice.` };
      return { ...x402Result(existing), next_action: "Use a new request ID to try again." };
    }
    if (journal.archivedMainOperation(requestId)) throw new WalletError("idempotency_conflict", "This request ID is permanently bound to a wallet operation");
    if (!limits.x402) throw new WalletError("policy_denied", "x402 payments are off in local wallet policy; the user can enable them with incentiv-mcp setup");
    const early = x402Violations(limits, req.origin, "0x0000000000000000000000000000000000000000", "0").filter(r => r !== "x402_pay_to_not_allowed");
    if (early.length) throw new WalletError("policy_denied", `Local wallet policy refuses this resource: ${early.join(", ")}`);

    // Bind every unpaid POST before sending. Even with a seller-side key, only an identical request can replay safely.
    const probe = journal.data.probes?.find(p => p.requestId === requestId);
    if (probe) {
      // A valid 402 shows the resource did not act on the POST, so that binding may change, say to a higher max_amount, as a GET's can.
      if (probe.request !== request && probe.outcome !== "payment_required") throw new WalletError("idempotency_conflict", "This request ID is permanently bound to a different request");
      if (!replayable(req) && probe.outcome === "not_required") return { request_id: requestId, status: "not_required", content_delivered: false, next_action: "This POST was already sent under this request ID and needed no payment; its answer was returned then. This wallet does not send it again: use a new request ID to send it again." };
      if (!replayable(req) && probe.outcome === "sending") throw new WalletError("x402_request_uncertain", "This POST may already have reached the resource under this request ID, which may have acted on it. Nothing was paid. This wallet does not send it again: use a new request ID to send it again.");
    }
    assertX402Active(signal);
    assertPolicyLive(limits, "nothing was sent or paid");
    if (!probe && req.method === "POST") await journal.reserveNewOperation();
    if (probe?.outcome !== "not_required") await this.bindX402Probe(journal, req, requestId, request, "sending");
    let listedAtSend = originListed(limits, req.origin);
    const authorize = async (current: WalletSession) => {
      const policy = await this.enabled(current);
      assertX402Active(signal);
      if (!policy.x402 || x402Violations(policy, req.origin, ZERO_ADDRESS, "0").includes("x402_origin_not_allowed")) {
        throw new WalletError("policy_denied", "Local wallet policy no longer permits this resource; nothing was sent");
      }
      listedAtSend = originListed(policy, req.origin);
      return () => assertPolicyLive(policy, "nothing was sent or paid");
    };
    try {
      const checkDeadline = await authorize(s);
      checkDeadline();
    }
    catch (error) {
      if (req.method === "POST") await this.bindX402Probe(journal, req, requestId, probe?.request ?? request, probe?.outcome, probe?.at);
      throw error;
    }
    return dispatch({
      request: { ...req, signal, maxBytes: MAX_RESPONSE_BYTES, timeoutMs: UNPAID_REQUEST_TIMEOUT_MS },
      authorize,
      complete: (current, history, outcome) => this.finishUnpaidX402(current, history, requestId, req, request, maxAmount, gasToken, listedAtSend, probe, outcome, signal),
      // Nothing is paid in this phase, so get_agent_operation has no record of it.
      busy: `The seller's answer is not returned. Nothing was paid. ${replayable(req) ? "Retry with the same request ID." : "The resource may already have acted on this POST, and this wallet does not send it again under this request ID; check with the seller before sending it under a new one."}`,
    });
  }

  private async bindX402Probe(journal: Journal, req: X402Request, requestId: string, request: string, outcome: Probe["outcome"] | undefined, at = Date.now()) {
    if (req.method !== "POST") return;
    const probes = (journal.data.probes ?? []).filter(p => p.requestId !== requestId);
    if (outcome === "sending" && probes.length >= MAX_PROBES) throw new WalletError("policy_denied", `This wallet already keeps ${MAX_PROBES} unpaid POST requests bound to their request IDs, so it cannot bind a new POST request ID; nothing was sent or paid. The user can clear old bindings with incentiv-mcp wallet x402 clear-bindings in their own terminal`);
    if (outcome) probes.push({ requestId, request, outcome, at });
    journal.data.probes = probes;
    await journal.save();
  }

  private async finishUnpaidX402(s: WalletSession, journal: Journal, requestId: string, req: X402Request, request: Hex, maxAmount: bigint, gasToken: string, listedAtSend: boolean, probe: Probe | undefined, outcome: HttpOutcome, signal?: AbortSignal): Promise<object> {
    const bind = (status: Probe["outcome"]) => this.bindX402Probe(journal, req, requestId, request, status);
    const restoreProbe = () => this.bindX402Probe(journal, req, requestId, probe?.request ?? request, probe?.outcome, probe?.at);
    const policy = s.envelope.policy;
    const mayReturnContent = async () => listedAtSend && policy.configured && policy.enabled &&
      originListed(policy.limits, req.origin) && !await latchDisabled(s);
    if ("error" in outcome) {
      const error = outcome.error;
      if (neverSent(error)) await restoreProbe();
      if (error instanceof WalletError) throw error;
      const uncertain = !neverSent(error) && !replayable(req) ? " The resource may have received this POST, so this wallet does not send it again under this request ID." : "";
      throw new WalletError("x402_request_failed", `The resource could not be reached, so nothing was paid${transportDiagnostic(error, await mayReturnContent())}.${uncertain}`);
    }
    const unpaid = outcome.response;
    if (httpSucceeded(unpaid.status) && !unpaid.incomplete) {
      await bind("not_required");
      const listed = await mayReturnContent();
      return { request_id: requestId, status: "not_required", content: unpaidContent(unpaid, listed), next_action: listed ? "No payment was needed or made." : "No payment was needed or made. The answer is withheld under the current wallet settings." };
    }
    if (unpaid.status !== 402) {
      // An HTTP error or redirect can follow a POST side effect. Keep its existing uncertain binding.
      const failure = unpaidHttpFailure(unpaid, await mayReturnContent());
      const nextAction = replayable(req) ? failure.next_action : `${failure.next_action} The resource may already have acted on this POST, so the wallet keeps its request ID bound.`;
      return { request_id: requestId, ...failure, next_action: nextAction };
    }
    // Only a valid x402 challenge shows the resource did not act on the request; a plain 402 may follow a side
    // effect, so the binding stays uncertain if it is not one.
    const required = parsePaymentRequired(unpaid);
    // A challenge on a later retry says nothing about an earlier POST that might have run for free.
    if (probe && probe.outcome !== "payment_required") {
      await restoreProbe();
      if (probe.outcome === "not_required") return { request_id: requestId, status: "not_required", content_delivered: false, next_action: "This POST previously needed no payment. The seller asked for payment on this retry, so the wallet did not pay or recover its answer." };
      throw new WalletError("x402_request_uncertain", "The seller asked for payment on this retry, but it may have acted on the earlier unpaid POST. Nothing was paid. Check the seller's result before making a new request.");
    }
    await bind("payment_required");
    const search = {
      required, listedAtSend,
      paymentId: `0x${randomBytes(32).toString("hex")}` as Hex, nextOffer: 0, restarts: 0, builds: 0,
    };
    return this.prepareX402Offers(s, journal, requestId, req, request, maxAmount, gasToken, search, signal);
  }

  private async prepareX402Offers(s: WalletSession, journal: Journal, requestId: string, req: X402Request, request: Hex,
    maxAmount: bigint, gasToken: string, search: X402OfferSearch, signal?: AbortSignal): Promise<object> {
    // Each batch acquires the wallet again and uses its current policy, reservations, and chain state.
    const cfg = this.ctx.config, xcfg = x402Config(cfg);
    const limits = await this.enabled(s);
    assertX402Active(signal);
    assertPolicyLive(limits, "nothing was paid");
    await this.reconcile(journal, true);
    const { required, paymentId } = search;
    const sized = search.sized ??= sizeRequirements(required, cfg,
      search.listedAtSend && originListed(limits, req.origin) && !await latchDisabled(s), req);
    const allowed = sized.filter(({ option }) => BigInt(option.amount) <= maxAmount
      && !x402QuoteViolations(limits, xcfg.usdc, req.origin, option.payTo, option.amount).length);
    if (!allowed.length) {
      const { option } = sized[0];
      const amount = BigInt(option.amount);
      if (amount > maxAmount) throw new WalletError("x402_price_above_max", `The resource asks ${formatUnits(amount, USDC_DECIMALS)} USDC, above max_amount ${formatUnits(maxAmount, USDC_DECIMALS)}; nothing was paid`);
      const reasons = x402Violations(limits, req.origin, option.payTo, option.amount);
      if (reasons.length) throw new WalletError("policy_denied", `Local wallet policy refuses this payment: ${reasons.join(", ")}; nothing was paid`);
      // Report the full spend-policy refusal for the cheapest price below.
    }
    // Refusals that need no built operation (the price against USDC limits, exposure and the balance) come before
    // anything is journaled, so an agent retrying a refused purchase under new request IDs cannot fill the journal.
    // The unpaid request can take a while; a settlement rolled back meanwhile must hold its reservation again
    // before the balance is counted, or the restored funds would pay twice.
    const state = await this.chain.state(s.envelope).catch(rethrowSnapshotError);
    const balances = await this.spendingBalances(journal, Object.keys(limits.tokens), state);
    assertDeploysOnce(state.deployed, journal);
    // Deployment and fees can change the encoded header. Spend state can make a refused offer affordable.
    const { baseFeePerGas, maxFeePerGas, maxPriorityFeePerGas } = state.fees;
    const contextDigest = digest({
      policy: s.envelope.policy, deployed: state.deployed,
      fees: [baseFeePerGas, maxFeePerGas, maxPriorityFeePerGas].map(String),
      balances, reserved: reservedSpend(journal), used: journal.used(),
    });
    if (search.contextDigest !== undefined && search.contextDigest !== contextDigest) {
      if (search.restarts >= MAX_X402_SEARCH_RESTARTS) {
        throw new WalletError("operation_pending", "Wallet or fee conditions kept changing while comparing payment offers; nothing was paid. Retry with the same request ID");
      }
      search.restarts++;
      search.nextOffer = 0;
      delete search.firstRefusal;
    }
    search.contextDigest = contextDigest;
    const preparedOffers = new Map<string, {
      validUntil: number; laneNonce: bigint; prepared: Awaited<ReturnType<WalletChain["build"]>>;
    }>();
    const rejectedOffers = new Map<string, number>();
    let firstRefusal = search.firstRefusal, built = 0, untried = false;
    const clearProbe = () => {
      if (journal.data.probes) journal.data.probes = journal.data.probes.filter(p => p.requestId !== requestId);
    };
    const offers = allowed.length ? allowed : sized.slice(0, 1);
    for (let index = search.nextOffer; index < offers.length; index++) {
      const { option: accepted } = offers[index];
      assertX402Active(signal);
      assertPolicyLive(limits, "nothing was paid");
      const payTo = getAddress(accepted.payTo).toLowerCase();
      const price: Spend = { [xcfg.usdc.toLowerCase()]: accepted.amount };
      const priced = policyViolations(limits, { token: xcfg.usdc.toLowerCase(), amount: accepted.amount, swap: false, slippage: 0, spend: price, used: journal.used(), balances, gasCost: 0n, fee: 0n, gasUnits: 0n, gasToken, gasCharge: 0n, calls: [], x402: { origin: req.origin, payTo } });
      const coversPrice = covers(balances, journal, price);
      if (firstRefusal && (priced.length || !coversPrice)) break;
      if (priced.length) throw new WalletError("policy_denied", `Local wallet policy refuses this payment: ${priced.join(", ")}; nothing was paid`);
      if (!coversPrice) throw new WalletError("policy_denied", "Balance cannot cover the price beside other pending operations; nothing was paid");
      // The unpaid request reached the resource, so a capacity refusal only rules out payment.
      if (index === search.nextOffer) await journal.reserveNewOperation(Date.now(), "Nothing was paid");

      const buildKey = JSON.stringify([payTo, accepted.amount, accepted.maxTimeoutSeconds]);
      const now = Math.floor(Date.now() / 1000);
      const previous = preparedOffers.get(buildKey);
      // A build is shared only while half its window is left, so the checks after it cannot run it out.
      const reuseUntil = now + Math.max(5, Math.ceil(accepted.maxTimeoutSeconds / 2));
      const cached = previous && previous.validUntil > reuseUntil ? previous : undefined;
      // Offers sharing a current estimate or simulation rejection would try the same operation again.
      if ((rejectedOffers.get(buildKey) ?? 0) > reuseUntil) continue;
      const validUntil = cached?.validUntil ?? now + accepted.maxTimeoutSeconds;
      // The seller chooses the size of its terms; terms too large to journal are its error, not this wallet's.
      const parsed = intentSchema.safeParse({
        intentSchemaVersion: 1, kind: "x402_payment", token: xcfg.usdc.toLowerCase(), amount: accepted.amount, gasToken, to: payTo, slippageBps: 0, feeTier: 3000,
        x402: { url: recordedUrl(req.url), origin: req.origin, method: req.method, request, maxAmount: maxAmount.toString(), accepted: JSON.stringify(accepted), ...(required.resource ? { resource: JSON.stringify(required.resource) } : {}), paymentId, validUntil },
      });
      // Every offer's terms were sized above, so a record that cannot be kept is the request's, not this offer's.
      if (!parsed.success) throw new WalletError("x402_invalid_response", "The resource's payment terms or URL are too large to record; nothing was paid");
      const intent = parsed.data;
      if (!cached) {
        // The seller sets how many offers there are, so one purchase builds a bounded number of operations.
        if (search.builds >= MAX_X402_BUILDS_PER_PURCHASE) { untried = true; break; }
        // Release the wallet between batches while keeping the same authenticated purchase flight and price order.
        if (++built > MAX_X402_BUILDS_PER_BATCH) {
          search.nextOffer = index;
          search.firstRefusal = firstRefusal;
          const prepareOffers: X402Prepare = (current, history) =>
            this.prepareX402Offers(current, history, requestId, req, request, maxAmount, gasToken, search, signal);
          return { prepareOffers };
        }
        search.builds++;
      }
      const r = journal.draft(requestId, intent);
      try {
        const build = async () => {
          const key = paymentNonceKey(paymentId, validUntil);
          const laneNonce = await this.chain.laneNonce(s.envelope, key, state.block);
          // Only the recipient, amount and nonce lane vary between offers. Seller metadata still gets checked for each header.
          const prepared = await this.chain.build(s.envelope, intent, { ...state, nonce: laneNonce }).catch((error: unknown) => {
            if (error instanceof WalletError || isTransportFailure(error) || error instanceof BundlerUnavailableError || error instanceof BundlerEstimateRejectedError) throw error;
            throw new WalletError("validation_failed", `Could not prepare the payment: ${error instanceof Error ? error.message.slice(0, 300) : "unknown error"}`);
          });
          preparedOffers.set(buildKey, { validUntil, laneNonce, prepared });
          return preparedOffers.get(buildKey)!;
        };
        const [candidate, x402] = await Promise.all([cached ?? build(), this.x402Loader()]);
        const { laneNonce, prepared } = candidate;
        try { x402.checkPaysRequirements(x402.decodePaymentOp(prepared.op as Parameters<typeof x402.decodePaymentOp>[0], xcfg), accepted); }
        catch { throw new WalletError("validation_failed", "The prepared payment does not pay exactly what the resource asked"); }
        const wire = userOpToJson(prepared.op);
        // EIP-191 signatures are 65 bytes. Check the full wire size before producing one. The seller's Bazaar
        // extensions go so that the facilitator can list the resource, but only when the built payment fits with them.
        const headerWith = (listed?: PaymentExtensions) => paymentHeader(accepted, required.resource, { ...wire, signature: PAYMENT_SIGNATURE_TEMPLATE }, prepared.userOpHash, paymentId, validUntil, listed);
        const extensions = listingToSend(listingExtensions(required), req, headerWith);
        const template = headerWith(extensions ? JSON.parse(extensions) : undefined);
        if (!paymentHeadersFit(req, Buffer.byteLength(template))) continue;
        assertX402Active(signal);
        const validated = validateOperation(cfg, s.envelope, intent, wire, { nonce: laneNonce, deployed: state.deployed, hash: prepared.userOpHash });
        const used = journal.used();
        const violations = policyViolations(limits, { token: intent.token, amount: intent.amount, swap: false, slippage: 0, spend: validated.spend, used, balances, gasCost: validated.gasCost, fee: validated.op.maxFeePerGas, gasUnits: validated.gasUnits, gasToken, gasCharge: validated.gasCharge, calls: validated.calls, x402: { origin: req.origin, payTo } });
        if (violations.length || !covers(balances, journal, validated.spend)) {
          if (violations.length) r.reasons = violations;
          const detail = violations.length
            ? `Local wallet policy refuses this payment: ${violations.join(", ")}; nothing was paid`
            : "Balance cannot cover the price plus the maximum gas payment beside other pending operations; nothing was paid";
          firstRefusal ??= { record: r, error: new WalletError("policy_denied", detail) };
          continue;
        }
        r.operation = wire; if (extensions) r.x402Extensions = extensions; else delete r.x402Extensions; r.userOpHash = validated.hash; r.nonce = laneNonce.toString(); r.deadline = validUntil; r.reservation = validated.spend; r.fromBlock = state.block.toString();
        try {
          await this.chain.simulate(validated);
        } catch (error) {
          if (!(error instanceof WalletError) || error.code !== "simulation_failed") throw error;
          assertX402Active(signal);
          rejectedOffers.set(buildKey, validUntil);
          firstRefusal ??= { record: r, error };
          continue;
        }
        await this.chain.assertCanonicalSnapshot(state).catch(rethrowSnapshotError);
        assertPolicyLive(limits, "it expired while the payment was prepared; nothing was paid");
        await this.canSubmit(s, r);
        assertX402Active(signal);
        const hasPaymentTime = () => validUntil > Math.floor(Date.now() / 1000) + 5;
        const signature = hasPaymentTime() ? await this.signRaw(s, validated.hash) : undefined;
        if (signature) {
          await this.canSubmit(s, r);
          assertX402Active(signal);
        }
        if (!signature || !hasPaymentTime()) {
          firstRefusal ??= { record: r, error: new WalletError("validation_failed", "The seller's payment window closed while the payment was prepared; retry with a new request ID") };
          continue;
        }
        r.operation.signature = signature;
        // The payment record now binds the request ID, so its probe is no longer needed.
        clearProbe();
        await journal.transition(r, "signed"); // fsync completes before the payment leaves this computer.
      } catch (error) {
        if (error instanceof X402RequestCancelled && r.status === "preparing") throw error;
        if (error instanceof BundlerEstimateRejectedError) {
          assertX402Active(signal);
          rejectedOffers.set(buildKey, validUntil);
          firstRefusal ??= { record: r, error: new WalletError("validation_failed", `The bundler rejected the payment during gas estimation (${error.message.slice(0, 300)}); nothing was paid`) };
          continue;
        }
        // A failure after choosing this candidate closes its request ID, as before. A size refusal skips it above.
        const mapped = rpcOutage(error);
        const failure = mapped instanceof WalletError && mapped.code === "rpc_unavailable" ? new WalletError("rpc_unavailable", "Could not reach the RPC or bundler while preparing the payment, so nothing was paid; retry with a new request ID")
          : mapped instanceof WalletError ? mapped : undefined;
        if (r.status === "preparing") {
          r.lastError = failure?.code ?? "validation_failed";
          clearProbe();
          await journal.transition(r, "failed");
        }
        if (failure) throw failure;
        throw new WalletError("validation_failed", "Local x402 payment preparation failed");
      }
      return this.deliverX402(s, journal, r, req, limits, signal, true);
    }
    if (firstRefusal) {
      const { record, error } = firstRefusal;
      record.lastError = error.code;
      clearProbe();
      await journal.transition(record, "failed");
      throw error;
    }
    const checked = untried ? `the cheapest eligible offers, and costlier offers were left untried after ${MAX_X402_BUILDS_PER_PURCHASE} payment builds` : "the eligible offers";
    throw new WalletError("x402_invalid_response", `The prepared payment terms and request headers are too large to send for ${checked}; nothing was paid. Retry with the same request ID and fewer or shorter headers`);
  }

  /**
   * Sending a signed payment may release it to the seller for the first time, even after an uncertain attempt, so
   * every send must still pass current wallet policy, balance and its nonce lane, as it did when signed. Its own
   * reservation is excluded from what is already used. A refusal sends nothing and keeps the record as it was.
   */
  private async recheckX402(s: WalletSession, journal: Journal, r: OperationRecord, limits: Limits, consequence: string, freshlySimulated: boolean): Promise<ChainState> {
    const state = await this.chain.stateFor(s.envelope, r).catch(rethrowSendCheckError);
    if (state.nonce !== BigInt(r.nonce!)) throw new WalletError("operation_pending", "This payment's nonce lane has moved; check get_agent_operation");
    const validated = validateOperation(this.ctx.config, s.envelope, r.intent, { ...r.operation!, signature: "0x" }, { nonce: state.nonce, deployed: state.deployed, hash: r.userOpHash! });
    if (digest(validated.spend) !== digest(r.reservation)) throw new WalletError("wallet_recovery_required", "Operation reservation does not match the signed spend");
    const balances = await this.spendingBalances(journal, Object.keys(limits.tokens), state).catch(rethrowSendCheckError), used = journal.used();
    for (const [token, amount] of Object.entries(pendingReservation(r))) addSpend(used, token, -BigInt(amount));
    const violations = policyViolations(limits, { token: r.intent.token, amount: r.intent.amount, swap: false, slippage: 0, spend: validated.spend, used, balances, gasCost: validated.gasCost, fee: validated.op.maxFeePerGas, gasUnits: validated.gasUnits, gasToken: r.intent.gasToken, gasCharge: validated.gasCharge, calls: validated.calls, x402: { origin: r.intent.x402!.origin, payTo: r.intent.to! } });
    if (violations.length) throw new WalletError("policy_denied", `Local wallet policy no longer allows this payment: ${violations.join(", ")}; ${consequence}`);
    if (!covers(balances, journal, validated.spend, r)) throw new WalletError("policy_denied", `Balance no longer covers this payment beside other pending operations; ${consequence}`);
    if (state.fees.baseFeePerGas > validated.op.maxFeePerGas) throw new WalletError("validation_failed", `The signed gas fee no longer covers the current base fee; ${consequence}`);
    // A persisted payment may have been simulated against older TransferGate rules or paymaster terms.
    if (!freshlySimulated) await this.chain.simulate(validated).catch((error: unknown) => {
      if (error instanceof WalletError && error.code === "simulation_failed") throw new WalletError(error.code, `${error.detail}; ${consequence}`);
      throw rpcOutage(error);
    });
    return state;
  }

  /**
   * The seller reported or the chain shows this payment settled, but its answer may not have reached the caller:
   * the process can stop after the answer is recorded and before the tool returns. For a GET, or a POST that
   * carries an Idempotency-Key, the same signed payment is offered to the seller once more; it owns one nonce, so
   * it cannot be charged again, and the seller may serve it. Any other POST is never repeated: a seller that
   * accepts the payment again would run its handler a second time.
   */
  private async redeliverX402(s: WalletSession, journal: Journal, r: OperationRecord, req: X402Request, limits: Limits, signal?: AbortSignal) {
    const x = r.intent.x402!;
    // Neither a seller's report nor a confirmation the chain later drops is proof: while the nonce is unused, the
    // seller could still submit the payment, so sending it again would be a send under no current policy.
    const state = await this.chain.stateFor(s.envelope, r).catch(rethrowSnapshotError);
    if (state.nonce === BigInt(r.nonce!)) {
      // Past the reorg margin a settlement is not rechecked, so an unused lane only means this RPC is behind.
      if (r.status === "confirmed" && r.settlementFinal) throw new WalletError("rpc_unavailable", "The RPC shows this settled payment's nonce as unused, so it is behind; retry this request ID later. Nothing more was paid");
      if (r.status === "confirmed") {
        await this.chain.assertCanonicalSnapshot(state).catch(rethrowSnapshotError);
        await this.reopenSettlement(journal, r);
      }
      return { ...x402Result(r), content_delivered: false, next_action: `${r.lastError === "x402_confirmation_rolled_back" ? "The RPC no longer shows this payment's settlement: the chain reorganized, or the RPC is behind" : "The seller reported settling this payment, but it is not on chain yet"}, so this wallet does not send it again. Check get_agent_operation before buying again; once it shows confirmed, ${answerAdvice(req)}. Nothing more was paid. ${X402_UNKNOWN_ACTION(r.requestId)}` };
    }
    if (replayable(req)) {
      // Asking again sends a request from this computer, so it needs current policy like any other x402 request.
      // The payment itself has settled, so a refusal only withholds the answer.
      await this.chain.assertCanonicalSnapshot(state).catch(rethrowSnapshotError);
      await s.assertOwned(); await this.enabled(s);
      const refused = !limits.x402 ? "x402 payments are now off in local wallet policy"
        : x402Violations(limits, req.origin, ZERO_ADDRESS, "0").includes("x402_origin_not_allowed") ? "local wallet policy no longer allows this site"
        : limits.expiresAt && Date.now() >= limits.expiresAt ? "local wallet policy expired" : undefined;
      if (refused) return { ...x402Result(r), content_delivered: false, next_action: `This payment ${r.status === "confirmed" ? "settled" : "was reported settled by the seller"}, but ${refused}, so this wallet did not ask the seller for its answer again. Nothing more was paid. To retrieve the answer, the user can allow it again with incentiv-mcp setup and you retry this request ID; buying again with a new request ID pays again.` };
      const header = paymentHeader(JSON.parse(x.accepted), x.resource ? JSON.parse(x.resource) : undefined, r.operation!, r.userOpHash as Hex, x.paymentId as Hex, x.validUntil, r.x402Extensions ? JSON.parse(r.x402Extensions) : undefined);
      assertX402Active(signal);
      return dispatch({
        request: { ...req, signal, headers: { ...req.headers, "payment-signature": header }, maxBytes: MAX_RESPONSE_BYTES, timeoutMs: PAID_REQUEST_TIMEOUT_MS },
        authorize: async (current, history) => {
          const policy = await this.enabled(current);
          assertPolicyLive(policy, "nothing was sent again");
          if (!policy.x402 || x402Violations(policy, req.origin, ZERO_ADDRESS, "0").includes("x402_origin_not_allowed")) {
            throw new WalletError("policy_denied", "Local wallet policy no longer permits this resource; nothing was sent again");
          }
          const currentRecord = this.deliveryRecord(history, r);
          const fresh = await this.chain.stateFor(current.envelope, currentRecord).catch(rethrowSnapshotError);
          if ((currentRecord.status !== "confirmed" && currentRecord.status !== "submitted") || fresh.nonce <= BigInt(currentRecord.nonce!)) {
            throw new WalletError("operation_pending", "The payment no longer has a used nonce; check its current status");
          }
          await this.chain.assertCanonicalSnapshot(fresh).catch(rethrowSnapshotError);
          await this.enabled(current);
          return () => assertPolicyLive(policy, "nothing was sent again");
        },
        complete: async (_current, history, outcome) => {
          const currentRecord = this.deliveryRecord(history, r);
          if ("error" in outcome && outcome.error instanceof WalletError) throw outcome.error;
          const response = "response" in outcome ? outcome.response : undefined;
          return this.finishX402Redelivery(history, currentRecord, req, response);
        },
      });
    }
    return this.finishX402Redelivery(journal, r, req);
  }

  private async finishX402Redelivery(journal: Journal, r: OperationRecord, req: X402Request, response?: HttpResponse) {
    const served = response !== undefined && httpSucceeded(response.status) && !response.incomplete;
    if (r.status !== "confirmed" && r.status !== "submitted") {
      // As with a first delivery, an answer the seller served is already here, so it goes back with the new status.
      if (served && !r.delivered) { r.delivered = true; r.sequence = ++journal.data.sequence; await journal.save(); }
      return { ...x402Result(r), content_delivered: served, ...(served ? { content: responseContent(response) } : {}), next_action: "The payment status changed while waiting for the seller. Check get_agent_operation before retrying." };
    }
    if (served) {
      r.delivered = true; r.sequence = ++journal.data.sequence; await journal.save();
      return { ...x402Result(r), content_delivered: true, content: responseContent(response), next_action: "This payment had settled without its answer; the seller has now served it. Nothing more was paid." };
    }
    // The lane is used, but until a receipt is verified the settlement is only what the seller reported.
    const where = r.status === "confirmed" ? `settled${r.transactionHash ? ` in ${r.transactionHash}` : ""}` : "was reported settled by the seller and its nonce is used; get_agent_operation confirms it on chain";
    const answer = r.delivered ? "its answer was handed back when it was paid, but this wallet cannot tell whether it reached you" : "its answer was lost";
    const again = replayable(req) ? "the seller did not serve it again" : "this wallet does not resend a paid POST without an Idempotency-Key header, because the seller could run it a second time";
    return { ...x402Result(r), content_delivered: false, ...(response ? { http_status: response.status } : {}), next_action: `This payment ${where}, and ${answer}; ${again}. Nothing more was paid. Buying again with a new request ID pays again; if the answer was lost, ask the seller to honour this payment instead.` };
  }

  /** The seller's deadline passed: an unsent payment expires; one the seller may hold stays reserved until resolved. */
  private async pastDeadlineX402(journal: Journal, r: OperationRecord) {
    if (r.status === "signed") {
      const expired = await this.reconcileSignedX402(journal, r);
      if (expired) return { ...x402Result(r), next_action: "The payment expired before it was sent, so nothing was paid. Use a new request ID." };
      // It never left this computer, so it will expire unpaid; only the lane read that would release it failed.
      if (expired === undefined) throw new WalletError("rpc_unavailable", "Could not read this payment's nonce lane from RPC. It was never sent and its deadline has passed, so it expires unpaid; retry with the same request ID when RPC is available to release its reservation. Do not cancel it.");
    }
    return { ...x402Result(r), next_action: X402_UNKNOWN_ACTION(r.requestId) };
  }
  /**
   * Rechecks a signed payment whose delivery was never recorded. A spent lane needs receipt reconciliation
   * immediately. An unused lane can expire only after the seller's deadline. Returns whether the payment expired,
   * or undefined when the lane could not be read.
   */
  private async reconcileSignedX402(journal: Journal, r: OperationRecord, state?: () => Promise<ChainState>): Promise<boolean | undefined> {
    const wallet = journal.session.envelope;
    const lane = await (state ? state().then(async s => ({ ...s, nonce: await this.chain.laneNonce(wallet, BigInt(r.nonce!) >> 64n, s.block) })) : this.chain.stateFor(wallet, r)).catch(() => undefined);
    if (!lane) return undefined;
    if (lane.nonce !== BigInt(r.nonce!)) {
      r.lastError = "submission_unknown";
      await journal.transition(r, "submission_unknown");
      return false;
    }
    if (r.deadline === undefined || r.deadline > Math.floor(Date.now() / 1000)) return false;
    r.lastError = "x402_payment_expired";
    await journal.transition(r, "expired");
    return true;
  }
  /** Sends the signed payment with the request, and records what the seller answered. */
  private async deliverX402(s: WalletSession, journal: Journal, r: OperationRecord, req: X402Request, limits: Limits, signal?: AbortSignal, freshlySimulated = false) {
    const x = r.intent.x402!;
    if (x.validUntil <= Math.floor(Date.now() / 1000)) return this.pastDeadlineX402(journal, r);
    // Every send is checked against current policy: a first send is a fresh spend, and after an uncertain attempt
    // (say the process stopped before the request started) the seller may still never have received it.
    const before = r.status, first = before === "signed";
    const consequence = first ? "it was never sent and expires unpaid" : `it was not sent again. The seller may already hold it, so it stays reserved; ${X402_UNKNOWN_ACTION(r.requestId)}`;
    assertX402Active(signal);
    const snapshot = await this.recheckX402(s, journal, r, limits, consequence, freshlySimulated);
    await this.canSubmit(s, r);
    assertPolicyLive(limits, consequence);
    r.attempts++;
    await journal.transition(r, "submitting"); // From here the seller may hold the signed payment.
    // The chain, wallet enablement, policy expiry and deadline can change during the write. A refusal here
    // restores the previous delivery state because this attempt never left the wallet.
    const unsent = async () => { r.attempts--; await journal.transition(r, before); };
    try {
      await this.chain.assertCanonicalSnapshot(snapshot).catch(rethrowSnapshotError);
      await this.canSubmit(s, r);
      assertPolicyLive(limits, consequence);
      assertX402Active(signal);
    }
    catch (error) { await unsent(); throw error; }
    if (x.validUntil <= Math.floor(Date.now() / 1000)) { await unsent(); return this.pastDeadlineX402(journal, r); }
    const header = paymentHeader(JSON.parse(x.accepted), x.resource ? JSON.parse(x.resource) : undefined, r.operation!, r.userOpHash as Hex, x.paymentId as Hex, x.validUntil, r.x402Extensions ? JSON.parse(r.x402Extensions) : undefined);
    return dispatch({
      request: { ...req, signal, headers: { ...req.headers, "payment-signature": header }, maxBytes: MAX_RESPONSE_BYTES, timeoutMs: PAID_REQUEST_TIMEOUT_MS },
      authorize: async (current, history) => {
        const fresh = this.deliveryRecord(history, r);
        if (fresh.status !== "submitting") throw new WalletError("operation_pending", "The x402 payment changed before transmission; check its status");
        const policy = await this.enabled(current);
        const currentSnapshot = await this.recheckX402(current, history, fresh, policy, consequence, false);
        await this.chain.assertCanonicalSnapshot(currentSnapshot).catch(rethrowSnapshotError);
        await this.canSubmit(current, fresh);
        return () => {
          assertPolicyLive(policy, consequence);
          if (x.validUntil <= Math.floor(Date.now() / 1000)) throw new WalletError("x402_payment_expired", "The payment deadline passed before this attempt was sent");
        };
      },
      complete: (current, history, outcome) => this.finishX402Delivery(current, history, this.deliveryRecord(history, r), req, before as "signed" | "submission_unknown", outcome),
    });
  }

  private deliveryRecord(journal: Journal, expected: OperationRecord): OperationRecord {
    const current = journal.data.records.find(r => r.requestId === expected.requestId && r.userOpHash === expected.userOpHash);
    if (!current) throw new WalletError("operation_pending", "The x402 operation changed; check its status before retrying");
    return current;
  }
  private async finishX402Delivery(s: WalletSession, journal: Journal, r: OperationRecord, req: X402Request, before: "signed" | "submission_unknown", outcome: HttpOutcome) {
    // Another wallet session can have advanced the payment or its cancellation while HTTP was in flight.
    const statusChanged = r.status !== "submitting";
    const checkStatus = "The payment status changed while waiting for the seller. Check get_agent_operation before retrying.";
    if ("error" in outcome) {
      const error = outcome.error;
      if (neverSent(error)) {
        r.attempts--;
        if (statusChanged) {
          r.sequence = ++journal.data.sequence;
          await journal.save();
          return { ...x402Result(r), next_action: checkStatus };
        }
        await journal.transition(r, before);
        if (error instanceof WalletError && error.code === "x402_payment_expired") return this.pastDeadlineX402(journal, r);
        if (error instanceof WalletError) throw error;
        throw new WalletError("x402_request_failed", `The seller could not be reached, so this attempt sent nothing: ${error instanceof Error ? error.message.slice(0, 200) : "unknown error"}. ${before === "signed" ? "Retry with the same request ID while the deadline is open; an unsent payment expires unpaid." : X402_UNKNOWN_ACTION(r.requestId)}`);
      }
      if (statusChanged) return { ...x402Result(r), next_action: checkStatus };
      r.lastError = "submission_unknown"; await journal.transition(r, "submission_unknown");
      return { ...x402Result(r), next_action: `The seller did not answer, so the payment may or may not settle. ${replayable(req) ? "Retry pay_x402_resource with the same request ID while the deadline is open; " : ""}${X402_UNKNOWN_ACTION(r.requestId)}` };
    }
    const response = outcome.response;
    const settled = sellerSettlement(settlement(response), s.envelope.account);
    const served = httpSucceeded(response.status) && !response.incomplete;
    // The seller's report of a successful settlement is kept whatever the HTTP status, since an upfront payment
    // can settle before a handler fails. Reconciliation verifies it on chain either way.
    const paid = settled?.success === true && response.status !== 402;
    const hint = settled?.success === true ? settled.transaction : undefined;
    const newHint = hint !== undefined && r.transactionHash !== hint && (r.status === "submitting" || r.status === "superseding");
    const newlyDelivered = served && !r.delivered;
    if (newHint) r.transactionHash = hint;
    if (newlyDelivered) r.delivered = true;
    if (statusChanged) {
      if (newHint || newlyDelivered) { r.sequence = ++journal.data.sequence; await journal.save(); }
    } else if (paid) { delete r.lastError; await journal.transition(r, "submitted"); }
    else {
      r.lastError = response.status === 402 ? "x402_payment_refused" : "x402_settlement_unconfirmed";
      await journal.transition(r, "submission_unknown");
    }
    let sellerError: string | undefined;
    if (response.status === 402) try { sellerError = String(parsePaymentRequired(response).error ?? "").slice(0, 300) || undefined; } catch { /* no readable reason */ }
    const recover = replayable(req) ? "Retry with the same request ID to ask the seller for it again; nothing more is paid." : "This wallet does not resend a paid POST without an Idempotency-Key header; ask the seller for the answer.";
    return {
      ...x402Result(r), settlement: settled,
      ...(sellerError ? { seller_error: sellerError } : {}),
      // Content the seller served is returned even when settlement is unconfirmed: it is already here.
      // The seller's report is not a receipt: settlement stays pending until get_agent_operation shows confirmed.
      seller_reported_settlement: paid, settlement_confirmed: r.status === "confirmed",
      ...(served ? { content: responseContent(response) } : { http_status: response.status }),
      ...(response.incomplete ? { response_incomplete: true } : {}),
      next_action: statusChanged ? checkStatus : paid && served ? "The seller reported settling the payment; it is pending until get_agent_operation shows it confirmed on chain. Check it before buying again."
        : paid ? `The seller reported settling the payment but ${response.incomplete ? "the response ended before its answer was complete" : `answered HTTP ${response.status} without its answer`}. ${recover} Settlement is pending until get_agent_operation shows it confirmed on chain.`
        : response.status === 402 ? `The seller refused the payment. ${X402_UNKNOWN_ACTION(r.requestId)}`
        : served ? `The seller served its answer without confirming settlement. ${X402_UNKNOWN_ACTION(r.requestId)}`
        : `The seller answered without confirming settlement. ${X402_UNKNOWN_ACTION(r.requestId)}`,
    };
  }
  private spendBalanceTokens(limits: Limits, { token, gasToken }: Pick<Intent, "token" | "gasToken">): string[] {
    // Exposure needs every policy-listed balance; sufficiency also needs the exact input and gas assets.
    return [...Object.keys(limits.tokens), token, gasToken];
  }
  async get() {
    return this.store.session(async s => {
      // Latch before reconciliation and status reads, which can fail after the wallet session opens.
      const latched = await latchDisabled(s);
      const journal = await Journal.open(s, !s.envelope.policy.configured);
      await this.reconcile(journal);
      const state = await this.chain.state(s.envelope).catch((error: unknown) => { throw rpcOutage(error); }), policy = s.envelope.policy;
      const required = ["native", ...(policy.configured ? Object.keys(policy.limits.tokens).map(token => token.toLowerCase()) : [])];
      const manifest = this.ctx.config.manifest;
      const optional = policy.configured
        ? [...new Set([...Object.values(manifest.canonicalTokens), manifest.contracts.wcent].map(pin => pin.address.toLowerCase()))]
            .filter(token => !required.includes(token))
        : [];
      const [balances, extraBalances] = await Promise.all([
        this.chain.balances(s.envelope, required).catch((error: unknown) => { throw rpcOutage(error); }),
        Promise.all(optional.map(async token => {
          try {
            const values = await this.chain.balances(s.envelope, [token]);
            return [token, values[token]] as const;
          } catch (error) {
            const outage = rpcOutage(error);
            if (outage === error && !(error instanceof ContractFunctionExecutionError)) throw error;
            return [token, undefined] as const;
          }
        })),
      ]);
      const unavailableBalanceAssets: string[] = [];
      for (const [token, balance] of extraBalances) {
        if (balance === undefined) unavailableBalanceAssets.push(token);
        else balances[token] = balance;
      }
      const reserved: Spend = {};
      for (const r of journal.data.records.filter(r => ownsNonce(r.status))) for (const [token, amount] of Object.entries(pendingReservation(r))) addSpend(reserved, token, BigInt(amount));
      const spendable = Object.fromEntries(Object.entries(balances).map(([token, amount]) => [token, (BigInt(amount) > BigInt(reserved[token] ?? "0") ? BigInt(amount) - BigInt(reserved[token] ?? "0") : 0n).toString()]));
      const gasDeposit = await this.chain.gasDeposit(s.envelope);
      // The CLI writes the marker without the wallet lock, including while these reads are in flight.
      const disabled = latched || await latchDisabled(s) || !policy.enabled;
      // release_approved is retained as a legacy alias for the local signing gate.
      // It never attests to public release review or npm publication.
      const expired = policy.configured && spendPolicyExpired(policy.limits);
      const reason = !policy.configured ? "policy_not_configured" : disabled ? "wallet_disabled"
        : expired ? "policy_expired" : "operation_required_for_gas_estimate";
      const nextAction = !policy.configured ? "Run incentiv-mcp setup in your own terminal"
        // A stop outranks expiry in reason, so guidance names it rather than steering the user into clearing it silently.
        : disabled && expired ? "Signing is stopped (emergency stop or disabled) and the policy has expired. Renewing the expired policy in your terminal with incentiv-mcp wallet policy configure or incentiv-mcp setup re-enables signing, so do it only if you mean to resume signing."
        : expired ? "Renew the expired policy in your terminal with incentiv-mcp wallet policy configure or rebuild permissions with incentiv-mcp setup. Saving the renewed policy enables signing."
        : disabled ? "Run incentiv-mcp setup to review permissions, back up and re-enable"
        : "Provide a transfer or swap intent to check exact transfer-plus-gas readiness";
      return { ...publicWallet(s.envelope), reason, deployed: state.deployed, balances, ...(unavailableBalanceAssets.length ? { unavailable_balance_assets: unavailableBalanceAssets } : {}), entrypoint_gas_deposit_wei: gasDeposit, pending_reservations: reserved, spendable_before_new_gas: spendable, gas_options: policy.configured ? Object.keys(policy.limits.tokens) : [], estimated_max_gas_payment: null, pending_operations: journal.data.records.filter(r => !terminal(r.status)).map(statusResult(s, journal)), candidate_signing_enabled: this.signingEnabled, release_approved: this.signingEnabled, next_action: nextAction };
    });
  }
  async operation(id: string) {
    return this.store.session(async s => {
      const key = id.toLowerCase();
      const journal = await Journal.open(s); await this.reconcile(journal, false, key);
      const r = journal.data.records.find(r => r.requestId === key || r.userOpHash === key ||
        r.replacement?.userOpHash === key || signedReplacements(r).some(candidate => candidate.userOpHash === key));
      const archived = r ? undefined : journal.data.archived?.find(a => a.requestId === key || a.userOpHash === key ||
        a.replacementUserOpHash === key || a.priorReplacementUserOpHash === key || a.priorNativeReplacementHashes?.includes(key));
      if (archived) return archivedResult(archived);
      const operation = r ?? journal.data.records.find(record => record.externalUserOpHash === key);
      const main = operation ? undefined : journal.archivedMainOperation(key);
      if (main) return archivedMainResult(main);
      if (!operation) throw new WalletError("operation_not_found", "No journaled operation matches this ID or hash");
      // An x402 payment is shown as pay_x402_resource shows it, in USDC rather than atomic units.
      return statusResult(s, journal)(operation);
    });
  }
  async review(id?: string, { forApproval = false } = {}) {
    return this.store.session(async s => {
      const marker = await reviewedDisableMarker(s);
      const journal = await Journal.open(s, !s.envelope.policy.configured); await this.reconcile(journal);
      const records = journal.data.records.filter(r => id ? r.requestId === id : !terminal(r.status));
      if (forApproval) {
        const [record] = records;
        if (!id || !record) throw new WalletError("operation_not_found", "Unknown request ID");
        if (record.status !== "approval_required") throw new WalletError("approval_required", "Review the current locally validated operation first");
        assertApprovalReview(record, digest(s.envelope.policy));
        if (!record.operation || !record.userOpHash) throw new WalletError("approval_required", "Review the current locally validated operation first");
      }
      return { wallet: publicWallet(s.envelope), records, activationDigest: activationDigest(s.envelope, marker) };
    });
  }
  async configure(limits: Limits, passphrase: Buffer, acknowledgedRestored: boolean, reviewedDigest: Hex, enabled = true, reviewedConsentParents: readonly string[] = [], reviewedActivation?: string) {
    return this.saveConfiguration(limits, passphrase, acknowledgedRestored, reviewedDigest, enabled ? "enable" : "disable", reviewedConsentParents, reviewedActivation);
  }

  /** Interactive recovery for an isolated test buyer. Never open a signing window. */
  async clearReviewedStops(limits: Limits, passphrase: Buffer, reviewedDigest: Hex, reviewedActivation: string) {
    await this.saveConfiguration(limits, passphrase, false, reviewedDigest, "clear-stops", [], reviewedActivation);
  }

  private async saveConfiguration(limits: Limits, passphrase: Buffer, acknowledgedRestored: boolean, reviewedDigest: Hex,
    mode: "enable" | "disable" | "clear-stops", reviewedConsentParents: readonly string[], reviewedActivation?: string) {
    const enabled = mode === "enable";
    // Keep the validated snapshot across asynchronous review and persistence.
    limits = limitsSchema.parse(limits);
    return this.store.session(async s => {
      // Authorization and journal reconciliation can both exit before the final activation checks.
      const stop = await reviewedDisableMarker(s);
      const old = s.envelope.policy;
      if (mode === "clear-stops" && (!old.configured || !stop || !reviewedActivation)) {
        throw new WalletError("approval_required", "Review a configured wallet with an emergency stop before clearing it");
      }
      if (old.configured) await authorize(old, passphrase);
      if (enabled) assertNewDeadlineLive(limits);
      const journal = await Journal.open(s, !old.configured); await this.reconcile(journal);
      if (digest(journal.data.records.filter(r => !terminal(r.status))) !== reviewedDigest) throw new WalletError("approval_required", "Pending operations changed; review them again");
      if (this.consentParentsOutsidePolicy(journal, limits).some(parent => !reviewedConsentParents.includes(parent))) {
        throw new WalletError("approval_required", "Outstanding consent changed. Review the wallet policy and affected parents again");
      }
      if (mode !== "disable" && old.configured && old.restored && !acknowledgedRestored) throw new WalletError("policy_denied", "Confirm the source wallet is disabled or destroyed before re-enabling this restored wallet");
      const checkActivation = async () => {
        if (!enabled && reviewedActivation === undefined) return;
        const marker = await reviewedDisableMarker(s);
        // Unreviewed edits may only update an already active policy.
        if (reviewedActivation === undefined ? !old.enabled || marker !== undefined : activationDigest(s.envelope, marker) !== reviewedActivation) {
          throw new WalletError("approval_required", "Wallet disable status changed. Review permissions before re-enabling");
        }
        if (enabled) assertNewDeadlineLive(limits);
        return marker;
      };
      // Reject an oversized policy before clearing a reviewed stop.
      const administration = old.configured ? old.administration : await newAdministration(passphrase);
      assertPortablePolicy({ ...s.envelope, policy: { schemaVersion: 1, configured: true, enabled, limits, administration } });
      await checkActivation();
      await this.chain.state(s.envelope); // Reconcile the live nonce before re-enable.
      // A stop during reconciliation must be recorded even when the deadline also passed.
      await checkActivation();
      await journal.save();
      const reviewedDisable = await checkActivation();
      if (enabled && reviewedDisable) {
        // Invalidate all earlier reviews before a crash can leave a partial set of markers.
        await s.savePolicy({ ...old, enabled: false });
        assertNewDeadlineLive(limits);
        await s.clearDisabled(reviewedDisable);
        assertNewDeadlineLive(limits);
      }
      await s.savePolicy({ schemaVersion: 1, configured: true, enabled, limits, administration, ...(enabled ? { restored: false } : old.configured && old.restored !== undefined ? { restored: old.restored } : {}) });
      if (mode === "clear-stops") {
        if (!reviewedDisable) throw new WalletError("approval_required", "Wallet stop changed. Review it again");
        // The disabled policy is durable before either file is claimed.
        await s.clearDisabled(reviewedDisable);
        if (await latchDisabled(s)) throw new WalletError("wallet_locked", "Wallet disabled again during recovery. Review it again");
        return;
      }
      // Carry the original marker through setup's own disabled policy write.
      if (!enabled && reviewedActivation !== undefined) {
        if (reviewedDisable) await rememberStop(s, reviewedDisable);
        return activationDigest(s.envelope, reviewedDisable);
      }
      if (enabled && await latchDisabled(s)) throw new WalletError("wallet_locked", "Wallet disabled during configuration. Review permissions before re-enabling");
      // Journal and policy writes can outlast a short deadline. The save is durable at this point,
      // so tell the administrator what actually happened. This stays the session's last step so an
      // early return from the session cannot skip it.
      if (enabled && spendPolicyExpired(limits)) {
        throw new WalletError("policy_expired", "The policy was saved but has already expired. Renew it with wallet policy configure or rebuild permissions with incentiv-mcp setup.");
      }
    });
  }
  async approve(id: string, passphrase: Buffer, reviewedDigest: Hex, liveTest = false) {
    await this.store.session(async s => {
      await authorize(s.envelope.policy, passphrase); const limits = await this.enabled(s);
      assertSpendPolicyLive(limits);
      if (!liveTest && !this.signingEnabled) throw new WalletError("wallet_release_unreviewed", "Use wallet test-transfer for an explicitly reviewed funded test");
      const journal = await Journal.open(s); await this.reconcile(journal);
      const r = journal.data.records.find(r => r.requestId === id);
      const retry = liveTest && !!r?.approval?.liveTest && (r.status === "signed" || r.status === "submission_unknown");
      if (!r || (r.status !== "approval_required" && !retry) || !r.operation || !r.userOpHash) throw new WalletError("approval_required", "Review the current locally validated operation first");
      const policyDigest = digest(s.envelope.policy);
      assertApprovalReview(r, policyDigest);
      if (digest(r) !== reviewedDigest) throw new WalletError("approval_required", "Review the current locally validated operation first");
      if (liveTest && (r.intent.kind !== "transfer" || r.intent.gasToken !== "native" || r.replacement)) throw new WalletError("policy_denied", "Funded test approval only permits a transfer with native gas and no replacement");
      // Clearing an approval lets send build the request again. Once another request of this wallet held or used its nonce,
      // the agent may already have sent the operation under a new request ID, so the approval is kept and the ID refused.
      const keepUsedApproval = () => {
        if (!r.approval) return;
        const taken = approvedNonceTaker(journal, r, policyDigest);
        if (taken) throw nonceTakenError(taken);
        if (r.nonceTakenBy) throw new WalletError("operation_pending", nonceUsedByAction(r.nonceTakenBy));
      };
      const usableUntil = r.deadline ? (r.deadline - MIN_SWAP_REMAINING_SECONDS) * 1000 : Infinity;
      const clearUnsignedApproval = async () => {
        if (r.status !== "approval_required" || !r.approval) return;
        keepUsedApproval();
        delete r.approval;
        r.sequence = ++journal.data.sequence;
        await journal.save();
      };
      const refuseExpiredReview = async () => {
        if (r.intent.kind === "link_agent") throw new WalletError("registry_approval_expired", "The reviewed Portal approval expired or is too close to expiry. Obtain a fresh Portal approval and use a new request ID");
        await clearUnsignedApproval();
        throw new WalletError("approval_required", "The reviewed swap deadline passed or is too close. Retry with the same request ID to review a fresh swap");
      };
      const refuseStaleReview = async (reason: string): Promise<never> => {
        if (retry) throw new WalletError("operation_pending", "Account state changed. Check the signed request status and reconcile its nonce before retrying");
        keepUsedApproval();
        clearUnsignedReview(r);
        r.sequence = ++journal.data.sequence;
        await journal.save();
        throw new WalletError("approval_required", `${reason}. Retry with the same request ID to review the current operation`);
      };
      const refuseChangedAccount = () => refuseStaleReview("Account state changed");
      if (usableUntil <= Date.now()) await refuseExpiredReview();
      const state = await this.chain.state(s.envelope);
      if (usableUntil <= Math.max(Date.now(), state.timestamp * 1000)) await refuseExpiredReview();
      const unsigned = { ...r.operation, signature: "0x" };
      if (!matchesAccountState(r.operation, state)) await refuseChangedAccount();
      const validated = validateOperation(this.ctx.config, s.envelope, r.intent, unsigned, { nonce: state.nonce, deployed: state.deployed, hash: r.userOpHash, deadline: r.deadline });
      if (isRegistryIntent(r.intent)) await this.chain.verifyRegistry(s.envelope, r.intent, state);
      if (r.intent.kind === "swap") await this.chain.verifySwap(s.envelope, r.intent, limits, state);
      if (!retry) await this.simulateUnsignedReview(s, validated, state, refuseStaleReview, async fresh => {
        if (usableUntil <= Math.max(Date.now(), fresh.timestamp * 1000)) await refuseExpiredReview();
      });
      else await this.chain.simulate(validated);
      assertSpendPolicyLive(limits, r);
      // Simulation can outlast the snapshot used for the initial review checks.
      const fresh = await this.chain.state(s.envelope);
      assertSnapshotNotBehind(fresh, state);
      if (fresh.nonce !== state.nonce || fresh.deployed !== state.deployed) await refuseChangedAccount();
      const balances = await this.spendingBalances(journal, this.spendBalanceTokens(limits, r.intent), fresh), used = journal.used();
      const approvalState = retry ? fresh : await this.recheckAccount(s, fresh, refuseChangedAccount);
      // The policy or reviewed deadline may expire while these reads run.
      const approvedAt = Date.now();
      assertSpendPolicyLive(limits, r, approvedAt);
      assertReviewCurrent(r, approvedAt);
      if (usableUntil <= Math.max(approvedAt, approvalState.timestamp * 1000)) await refuseExpiredReview();
      if (!retry && approvalState.fees.baseFeePerGas > validated.op.maxFeePerGas) await refuseStaleReview(BASE_FEE_TOO_HIGH);
      // An exact funded-test retry already owns this reservation.
      if (ownsNonce(r.status)) for (const [token, amount] of Object.entries(pendingReservation(r))) addSpend(used, token, -BigInt(amount));
      const assessment = assessPolicy(limits, { ...this.registryPolicy(r.intent), token: r.intent.token, tokenOut: r.intent.tokenOut, amount: r.intent.amount, to: r.intent.to, swap: r.intent.kind === "swap", slippage: r.intent.slippageBps, spend: validated.spend, used, balances, gasCost: validated.gasCost, fee: validated.op.maxFeePerGas, gasUnits: validated.gasUnits, gasToken: r.intent.gasToken, gasCharge: validated.gasCharge, calls: validated.calls });
      // Saved reviews can carry an exposure reason from older builds or a higher past balance.
      if (assessment.reasons.includes("exposure_limit")) throw new WalletError("policy_denied", "Change exposure limits interactively or reduce wallet funding first");
      if (liveTest) {
        if (assessment.reasons.length || Object.entries(validated.spend).some(([token, amount]) => BigInt(balances[token] ?? "0") < BigInt(amount))) throw new WalletError("policy_denied", "A funded test must satisfy every policy and balance limit; it cannot approve exceptions");
        if (retry && approvalState.fees.baseFeePerGas > validated.op.maxFeePerGas) throw new WalletError("validation_failed", "Reviewed gas fee no longer covers the current base fee");
      } else if (hasUnreviewedExceptions(r, assessment)) {
        await clearUnsignedApproval();
        throw new WalletError("approval_required", "New policy exceptions are required. Retry with the same request ID to review the current operation");
      }
      const expiresAt = Math.min(approvedAt + 300_000, limits.expiresAt ?? Infinity, usableUntil);
      r.approval = { intentHash: r.intentHash, userOpHash: r.userOpHash, operationDigest: digest(unsigned), policyDigest, expiresAt, ...(liveTest ? { liveTest: { requestId: r.requestId, policyDigest } } : {}) };
      // A request signed on this nonce before the approval marked nothing, and it may later leave the live journal.
      const taken = approvedNonceTaker(journal, r, policyDigest);
      if (taken) r.nonceTakenBy = taken.requestId;
      r.sequence = ++journal.data.sequence; await journal.save();
    });
  }
  async resolve(id: string, passphrase: Buffer) {
    return this.store.session(async s => {
      await authorize(s.envelope.policy, passphrase);
      const journal = await Journal.open(s); const unrecorded = await this.reconcile(journal, true);
      const r = journal.data.records.find(r => r.requestId === id);
      // Reconciliation archives a payment that ended without reaching a seller, possibly in this same pass.
      const archived = r ? undefined : journal.data.archived?.find(a => a.requestId === id);
      if (archived) return archivedResult(archived);
      const main = r ? undefined : journal.archivedMainOperation(id);
      if (main) return archivedMainResult(main);
      if (!r) throw new WalletError("operation_not_found", "Unknown request ID");
      // A status not yet written is shown as journaled rather than resent.
      if (unrecorded.has(r)) return operationResult(r);
      if (r.status === "superseding") await this.submitReplacement(s, journal, r);
      // Only the seller submits an x402 payment; this wallet never relays it, and cancels it only by replacement.
      else if (r.intent.kind !== "x402_payment" && (r.status === "signed" || r.status === "submission_unknown")) await this.submit(s, journal, r, true);
      return operationResult(r);
    });
  }

  /**
   * The saved bindings of unpaid POSTs made at or before `cutoff`, for the user to review before clearing them.
   * A cleared request ID is free again, so a retry under it would send its POST once more.
   */
  async x402Bindings(cutoff: number) {
    return this.store.session(async s => {
      const journal = await Journal.open(s); await this.reconcile(journal);
      const probes = journal.data.probes ?? [], clearable = probes.filter(p => p.at <= cutoff && !journal.data.x402Flights?.some(flight => flight.requestId === p.requestId));
      return { wallet: publicWallet(s.envelope), cutoff: new Date(cutoff).toISOString(), total: probes.length, limit: MAX_PROBES, clearable: clearable.length,
        by_outcome: Object.fromEntries(["sending", "not_required", "payment_required"].map(o => [o, clearable.filter(p => p.outcome === o).length])),
        request_ids: clearable.map(p => p.requestId) };
    });
  }
  /** Clears exactly the reviewed bindings, with the administration passphrase. */
  async clearX402Bindings(cutoff: number, passphrase: Buffer, reviewedDigest: Hex) {
    return this.store.session(async s => {
      await authorize(s.envelope.policy, passphrase);
      const journal = await Journal.open(s); await this.reconcile(journal);
      const ids = (journal.data.probes ?? []).filter(p => p.at <= cutoff && !journal.data.x402Flights?.some(flight => flight.requestId === p.requestId)).map(p => p.requestId);
      if (digest(ids) !== reviewedDigest) throw new WalletError("approval_required", "Saved POST bindings changed; review them again");
      const cleared = new Set(ids);
      journal.data.probes = (journal.data.probes ?? []).filter(p => !cleared.has(p.requestId));
      journal.data.sequence++; await journal.save();
      return { cleared: ids.length, remaining: journal.data.probes.length };
    });
  }

  /** Archived x402 payments ended at or before `cutoff`, for the user to review before clearing them. */
  async x402Archive(cutoff: number) {
    return this.store.session(async s => {
      const journal = await Journal.open(s); await this.reconcile(journal);
      const archive = journal.data.archived ?? [], clearable = archive.filter(a => a.at <= cutoff);
      return { wallet: publicWallet(s.envelope), cutoff: new Date(cutoff).toISOString(), total: archive.length, journal_bytes: journal.bytes, clearable: clearable.length, request_ids: clearable.map(a => a.requestId) };
    });
  }
  /**
   * Clears the reviewed archive entries that are still archived and older than the cutoff, with the administration
   * passphrase. Their request IDs could then pay again. A payment archived after the review is left for the next one.
   */
  async clearX402Archive(cutoff: number, passphrase: Buffer, reviewed: readonly string[]) {
    return this.store.session(async s => {
      await authorize(s.envelope.policy, passphrase);
      const journal = await Journal.open(s); await this.reconcile(journal);
      const shown = new Set(reviewed);
      const ids = (journal.data.archived ?? []).filter(a => a.at <= cutoff && shown.has(a.requestId)).map(a => a.requestId);
      const cleared = new Set(ids);
      journal.data.archived = (journal.data.archived ?? []).filter(a => !cleared.has(a.requestId));
      journal.data.sequence++; await journal.save();
      return { cleared: ids.length, remaining: journal.data.archived.length, journal_bytes: journal.bytes };
    });
  }

  async reviewReplacement(id: string, nativeGas = false) {
    return this.store.session(async s => {
      await this.enabled(s);
      const journal = await Journal.open(s); const unrecorded = await this.reconcile(journal);
      const main = journal.archivedMainOperation(id);
      if (main) throw new WalletError("operation_pending", `Request ${id} already ended as ${main.status} and holds no nonce to replace`);
      const r = journal.data.records.find(r => r.requestId === id);
      if (r && unrecorded.has(r)) throw new WalletError("operation_pending", UNRECORDED_STATUS);
      const archived = r ? undefined : journal.data.archived?.find(a => a.requestId === id);
      if (archived) throw new WalletError("operation_pending", `Request ${id} already ended as ${archived.status} and is archived; it holds no nonce, so there is nothing to replace`);
      if (!r || !ownsNonce(r.status)) throw new WalletError("operation_pending", "Replacement requires an unresolved original operation");
      const gasToken = nativeGas ? "native" : r.intent.gasToken;
      if (gasToken !== "native" && signedReplacements(r).length) throw new WalletError("operation_pending", `Request ${id} already has a signed replacement. To review another replacement, run wallet operation resolve ${id} --replace --native-gas`);
      // For an x402 payment this cancels it: any operation on its nonce lane makes the payment unusable (SPEC 6).
      const state = await this.chain.stateFor(s.envelope, r).catch((error: unknown) => { throw rpcOutage(error); });
      assertCurrentNonce(journal, r, state, "retry this replacement");
      const built = await this.replacementStep(r.requestId, gasToken, () => this.chain.buildReplacement(s.envelope, r, state, gasToken));
      const wire = userOpToJson(built.op);
      const validated = validateOperation(this.ctx.config, s.envelope, this.replacementIntent(s, gasToken), wire, { nonce: BigInt(r.nonce!), deployed: state.deployed, hash: built.userOpHash });
      await this.replacementStep(r.requestId, gasToken, () => this.chain.simulate(validated));
      if (validated.hash === r.userOpHash || signedReplacements(r).some(candidate => candidate.userOpHash === validated.hash)) {
        throw new WalletError("validation_failed", "Replacement must use a new operation hash");
      }
      if (r.replacement?.signed) {
        if (r.replacement.gasToken === undefined) r.priorNativeReplacements = [r.replacement, ...(r.priorNativeReplacements ?? [])];
        else r.priorReplacement = r.replacement;
      }
      r.replacement = { operation: wire, userOpHash: validated.hash, maxGasCost: validated.gasCost.toString(), ...(gasToken !== "native" ? { gasToken, gasCharge: validated.gasCharge.toString() } : {}), signed: false, expiresAt: Date.now() + 300_000 };
      r.sequence = ++journal.data.sequence; await journal.save();
      return { wallet: publicWallet(s.envelope), records: [structuredClone(r)] };
    });
  }
  /** A stuck nonce is urgent: say what to do next rather than suggesting storage damage. */
  private async replacementStep<T>(id: string, gasToken: string, step: () => Promise<T> | T): Promise<T> {
    try { return await step(); } catch (error) {
      // An outage says nothing about the gas token, so paying in native gas would not help.
      if (rpcOutage(error) !== error) throw new WalletError("rpc_unavailable", "Could not reach the RPC or bundler to prepare this replacement; retry");
      // The paymaster's refusal suggests a new request ID, but this request still holds the nonce, so only native gas can replace it.
      if (error instanceof WalletError && error.code === "gas_token_unavailable" && gasToken !== "native") throw new WalletError(error.code, `${error.detail.replace(/\s*Use a new request ID\b.*$/s, "")} Request ${id} still holds the account nonce, so a new request ID would be refused. To pay this replacement's gas in ${this.ctx.config.identity.nativeSymbol}, run wallet operation resolve ${id} --replace --native-gas in your local terminal.`);
      // Only gas payment problems can be cleared by paying in native gas; other errors keep their own guidance.
      if (error instanceof WalletError) throw GAS_FIXABLE_ERRORS.includes(error.code) ? new WalletError(error.code, `${error.message.slice(error.code.length + 2)}.${nativeGasHint(this.ctx.config, gasToken)}`) : error;
      if (error instanceof NetworkError) throw error;
      throw new WalletError("validation_failed", `Could not prepare this replacement; retry.${nativeGasHint(this.ctx.config, gasToken)}`);
    }
  }
  private replacementIntent(s: WalletSession, gasToken = "native"): Intent {
    return { intentSchemaVersion: 1, kind: "transfer", token: "native", amount: "0", gasToken, to: s.envelope.account, slippageBps: 0, feeTier: 3000 };
  }
  async replace(id: string, passphrase: Buffer, reviewedDigest: Hex) {
    return this.store.session(async s => {
      await authorize(s.envelope.policy, passphrase); await this.canSubmit(s);
      const journal = await Journal.open(s); const unrecorded = await this.reconcile(journal, true);
      const r = journal.data.records.find(r => r.requestId === id);
      if (r && unrecorded.has(r)) throw new WalletError("operation_pending", UNRECORDED_STATUS);
      if (!r || !ownsNonce(r.status) || !r.replacement || r.replacement.signed || r.replacement.expiresAt <= Date.now() || digest(r) !== reviewedDigest) throw new WalletError("approval_required", "Replacement changed or expired; review it again");
      const state = await this.chain.stateFor(s.envelope, r).catch((error: unknown) => { throw rpcOutage(error); });
      assertCurrentNonce(journal, r, state, "retry this replacement");
      const replacement = r.replacement;
      const validated = validateOperation(this.ctx.config, s.envelope, this.replacementIntent(s, replacement.gasToken ?? "native"), replacement.operation, { nonce: state.nonce, deployed: state.deployed, hash: replacement.userOpHash });
      if (validated.gasCost.toString() !== replacement.maxGasCost) throw new WalletError("validation_failed", "Replacement gas ceiling changed");
      const gasToken = replacement.gasToken ?? "native";
      if (gasToken !== "native" && validated.gasCharge.toString() !== replacement.gasCharge) throw new WalletError("validation_failed", "Replacement token gas payment changed");
      await this.replacementStep(r.requestId, gasToken, () => this.chain.simulate(validated));
      await this.checkReplacementBalance(journal, r, gasToken, validated.gasCharge.toString(), state).catch((error: unknown) => { throw rpcOutage(error); });
      await this.canSubmit(s);
      if (replacement.expiresAt <= Date.now()) throw new WalletError("approval_required", "Replacement review expired before signing");
      const signature = await this.signRaw(s, validated.hash);
      await this.canSubmit(s);
      if (replacement.expiresAt <= Date.now()) throw new WalletError("approval_required", "Replacement review expired during signing");
      replacement.operation.signature = signature;
      replacement.signed = true; replacement.fromBlock = state.block.toString();
      // Keep all signed candidates' reservations until the winning operation is known.
      addSpend(r.reservation, gasToken, validated.gasCharge);
      if (r.status === "superseding") { r.sequence = ++journal.data.sequence; await journal.save(); }
      else await journal.transition(r, "superseding");
      await this.submitReplacement(s, journal, r);
      return operationResult(r);
    });
  }
  private async checkReplacementBalance(journal: Journal, r: OperationRecord, gasToken: string, gasCharge: string, state?: ChainState) {
    const balances = await this.spendingBalances(journal, [gasToken], state);
    // The original and replacements share one nonce. Other lanes may still settle independently.
    if (!covers(balances, journal, { [gasToken]: gasCharge }, r, true)) throw new WalletError("policy_denied", `Balance cannot cover the reviewed replacement gas payment beside other pending operations.${nativeGasHint(this.ctx.config, gasToken)}`);
  }
  private async submitReplacement(s: WalletSession, journal: Journal, r: OperationRecord) {
    await this.canSubmit(s);
    // A new unsigned review leaves the latest signed candidate available for retry.
    const [signed] = signedReplacements(r);
    if (!signed || r.status !== "superseding") throw new WalletError("wallet_recovery_required", "Missing signed replacement");
    r.attempts++; r.sequence = ++journal.data.sequence; await journal.save();
    let refusal: { error: unknown } | undefined, landed = false;
    try {
      const hash = await this.chain.relay(signed.operation, async () => {
        try {
          const state = await this.chain.stateFor(s.envelope, r).catch(rethrowSnapshotError);
          // A used nonce means the original or a replacement already landed and paid its gas, so the balance
          // no longer shows it. Relaying again does nothing; reconciliation finds which one won.
          if (state.nonce > BigInt(r.nonce!)) { landed = true; throw new Error("Nonce already used"); }
          assertCurrentNonce(journal, r, state, "retry this replacement");
          await this.checkReplacementBalance(journal, r, signed.gasToken ?? "native", signed.gasCharge ?? signed.maxGasCost, state);
          await this.canSubmit(s);
        } catch (error) {
          if (!landed) refusal = { error: rpcOutage(error) };
          throw error;
        }
      });
      if (hash !== signed.userOpHash) throw new Error();
      delete r.lastError;
    } catch {
      if (refusal || landed) r.attempts--;
      else r.lastError = "submission_unknown";
    }
    r.sequence = ++journal.data.sequence; await journal.save();
    if (refusal) throw refusal.error;
  }
}
const UNRECORDED_STATUS = "This request's latest status could not be saved. Retry the same request ID after the journal can be written.";
const httpSucceeded = (status: number) => status >= 200 && status < 300;

/** An unpaid error body is seller-written text the tool screens. A non-text body can't be screened, so it is only described. */
function errorContent(response: HttpResponse, siteListed: boolean, withheldReason?: string) {
  if (!siteListed) return unpaidContent(response, false, withheldReason);
  const { base64: _binary, ...content } = responseContent(response) as ReturnType<typeof responseContent> & { base64?: string };
  return content;
}
/** An unpaid error answer is still the site's content, so it is withheld like a free answer unless the site is listed. */
function unpaidHttpFailure(response: HttpResponse, siteListed: boolean, withheldReason?: string) {
  return {
    status: "request_failed",
    http_status: response.status,
    content: errorContent(response, siteListed, withheldReason),
    next_action: response.incomplete
      ? "The resource response was interrupted before a payment was sent. Check the resource before retrying."
      : `The resource returned HTTP ${response.status} before a payment was sent. Check the resource response before retrying.`,
  } as const;
}

/**
 * A payment or cancellation reopened while an RPC lagged, found again in the same block, is the same settlement: its
 * spend keeps its original time instead of counting against the daily limit for another day.
 */
const sameSettlement = (r: OperationRecord, blockHash: Hex | undefined) => r.consumedAt !== undefined && blockHash !== undefined && blockHash === r.settledBlockHash;
/** Sessions whose optional journal maintenance waits for a later call, after a write that could not be made. */
const maintenanceDeferred = new WeakSet<Journal>();
/** A failed system call (errno), such as a write to a full disk, rather than a refusal or a defect. */
const systemError = (error: unknown) => !(error instanceof WalletError) && typeof (error as { errno?: unknown } | undefined)?.errno === "number";
/** Puts `r` back as `copy` holds it, in place, so every reference to the record sees the journaled state. */
function restoreRecord(r: OperationRecord, copy: OperationRecord) {
  for (const key of Object.keys(r) as (keyof OperationRecord)[]) if (!(key in copy)) delete r[key];
  Object.assign(r, structuredClone(copy));
}
/** A receipt search's saved progress, compared to see whether a pass moved it. */
const searchProgress = (x: Pick<OperationRecord, "searchedBlock" | "discoveredBlock" | "retryLogs">) => JSON.stringify([x.searchedBlock, x.discoveredBlock, x.retryLogs]);
/** A failed read, or configured RPCs that disagree (one lagging behind, say): neither says anything about the wallet. */
const rpcFault = (error: unknown) => !(error instanceof WalletError) || error instanceof RpcDisagreementError;
/**
 * Any failed read in the settlement recheck, including a lagging node's missing block or header or RPCs that
 * disagree, says nothing about the wallet: it becomes rpc_unavailable rather than escaping as
 * wallet_recovery_required or validation_failed.
 */
function rethrowX402RecheckError(error: unknown): never {
  if (!rpcFault(error)) throw error;
  throw new WalletError("rpc_unavailable", "Could not recheck recent x402 settlements; retry when RPC is available");
}

/**
 * A confirmation read after the operation was sent. The send already happened and is journaled, so a failed read
 * (an outage, RPCs that disagree, or a system error such as a full disk) must not report the call as failed: the
 * result as journaled is returned, and get_agent_operation reconciles it later. Returns undefined when the read
 * failed that way.
 */
async function confirmationRead<T>(read: () => Promise<T>): Promise<T | undefined> {
  try { return await read(); } catch (error) {
    if (rpcFault(error) || (error instanceof WalletError && (error.code === "rpc_unavailable" || systemError(error.cause)))) return undefined;
    throw error;
  }
}

const MAX_LINK_ATTEMPTS = 8;
/** Transfers and swaps that may await local review at once; new review requests beyond it are refused unjournaled. */
const MAX_OPEN_REVIEWS = 32;
/** A failed read in the checks before a signed payment is sent or resent: this call sends nothing, and the record keeps its request ID. */
function rethrowSendCheckError(error: unknown): never {
  if (!rpcFault(error)) throw error;
  throw new WalletError("rpc_unavailable", "Could not read chain state from RPC before sending this payment, so this call did not send it; retry with the same request ID");
}
/** A chain read for an ordinary spend that failed, or whose block was replaced; retrying reads a new snapshot. */
function rethrowSnapshotError(error: unknown): never {
  if (!rpcFault(error)) throw error;
  throw new WalletError("rpc_unavailable", "Chain state changed or RPC is unavailable during the wallet check; retry this request");
}
/** Whether an RPC answered that the block or other resource a read named does not exist (EIP-1474 -32001), as once a reorg removes it. */
const missingResource = (error: unknown) => error instanceof BaseError && !!error.walk(cause => (cause as { code?: unknown }).code === -32001);
/** Whether a snapshot read failed for a reason that says nothing about the request: an outage, or a block a reorg removed. */
const snapshotFailure = (error: unknown) => rpcOutage(error) !== error || missingResource(error);
/**
 * A snapshot read's failure: an outage as rpcOutage reports it and a removed block as rpc_unavailable too, so a request
 * being prepared keeps its approval. Any other error, such as a local bug, is rethrown and still closes the request.
 */
function snapshotFault(error: unknown): never {
  if (!snapshotFailure(error)) throw error;
  const outage = rpcOutage(error);
  throw outage !== error ? outage : new WalletError("rpc_unavailable", "Chain state changed or RPC is unavailable during the wallet check; retry this request");
}
/** Runs tasks with at most `limit` in flight. On a failure it starts no more, waits for those running, then throws. */
async function pooled(tasks: (() => Promise<void>)[], limit: number): Promise<void> {
  let next = 0, failure: { error: unknown } | undefined;
  await Promise.all(Array.from({ length: Math.min(limit, tasks.length) }, async () => {
    while (!failure && next < tasks.length) {
      const task = tasks[next++];
      try { await task(); } catch (error) { failure ??= { error }; }
    }
  }));
  if (failure) throw failure.error;
}
/** An RPC or bundler outage, or configured RPCs that disagree, says nothing about a request, so it becomes a retryable rpc_unavailable; anything else is returned as is. */
/** Refusals that say nothing about the request itself, so an unsigned request returns to approval_required and keeps its ID. */
// Renewing the local policy clears registry_approval_outlasts_policy, so the request keeps its ID for that too.
// A full parent stays retryable as for signed bytes: the registry's limit can change.
const TEMPORARY_ERRORS = ["registry_rpc_unavailable", "rpc_unavailable", "registry_factory_not_allowed", "registry_parent_not_eligible", "registry_approval_outlasts_policy", "registry_limit_reached", "operation_pending"];
/** Registry refusals that the same signed bytes can never get past. */
const UNSENDABLE_REGISTRY_ERRORS = ["registry_approval_stale", "registry_approval_expired", "registry_approval_invalid", "registry_link_changed", "registry_unlink_unsupported",
  // Connections are permanent, so an agent that is already linked, or an account role that forbids the link, does not change.
  "registry_already_linked", "registry_ineligible"];
const PORTAL_APPROVAL_ERRORS = ["registry_approval_stale", "registry_approval_expired", "registry_approval_invalid"];
/** What an agent should do after the registry reverted its request; only a link's parent consent comes from a Portal approval. */
function registryNextAction(kind: Intent["kind"], code: string) {
  if (kind === "revoke_agent_consent") return "Check registry status and review revocation again in your local terminal";
  // Only an unlink recorded by an earlier build reaches this: connections are permanent, so it is never retried.
  if (kind === "unlink_agent") return code === "registry_link_changed"
    ? "This agent is no longer linked to that parent, so there was nothing to unlink. Check get_agent_registry_status; no Portal approval is needed."
    : `The registry refused this unlink (${code}). Connections are permanent and this wallet no longer sends unlinks; check get_agent_registry_status.`;
  return PORTAL_APPROVAL_ERRORS.includes(code)
    ? "Refresh registry status. Invalid or expired parent consent requires a fresh approval in Portal and a new request UUID."
    : `The registry refused this link (${code}). Check get_agent_registry_status before asking the user for a fresh Portal approval with a new request UUID.`;
}
const GAS_FIXABLE_ERRORS = ["policy_denied", "simulation_failed", "validation_failed"];
const nativeGasHint = (cfg: Config, gasToken: string) => gasToken === "native" ? "" : ` To pay gas in ${cfg.identity.nativeSymbol} instead, review again with --native-gas.`;

const LAPSED_REVIEW_ACTION = "This review lapsed. Retry with the same request ID and review the new operation if approval is required.";

function assertReviewCurrent(r: OperationRecord, now: number) {
  if (unsignedReviewLapsed(r, now)) throw new WalletError("approval_required", LAPSED_REVIEW_ACTION);
}

/** Every policy exception records its reasons. Without any, a retry re-evaluates the request, so there is nothing to approve. */
export function assertNeedsApproval(r: OperationRecord) {
  assertReviewCurrent(r, Date.now());
  if (r.status === "approval_required" && !r.reasons?.length) throw new WalletError("validation_failed", r.lastError === "policy_expired"
    ? `This request was set aside when the wallet policy expired, so it has nothing to approve until a retry reviews it again. Renew the policy with incentiv-mcp setup if it is still expired, then retry with the same request ID${r.intent.kind === "link_agent" ? " while the Portal approval is still valid" : ""}`
    : "This request does not need terminal approval; retry it with the same request ID");
}

/** Match reason codes and the assets whose daily limit was shown during review. */
function hasUnreviewedExceptions(record: OperationRecord, assessment: PolicyAssessment) {
  return assessment.reasons.some(reason => !record.reasons?.includes(reason))
    || assessment.dailyLimitAssets.some(asset => !record.reviewDailyLimitAssets?.includes(asset));
}

/** A later read below, or beside, the snapshot it follows comes from a lagging RPC or a reorg, so a retry reads again. */
function snapshotBehind(later: Pick<ChainState, "block" | "blockHash">, earlier: Pick<ChainState, "block" | "blockHash">): boolean {
  return later.block < earlier.block || (later.block === earlier.block && later.blockHash !== earlier.blockHash);
}

function assertSnapshotNotBehind(later: Pick<ChainState, "block" | "blockHash">, earlier: Pick<ChainState, "block" | "blockHash">): void {
  if (snapshotBehind(later, earlier)) {
    throw new RpcDisagreementError("RPC account state is behind the snapshot this operation was checked against");
  }
}

function clearUnsignedReview(record: OperationRecord): void {
  delete record.approval;
  delete record.reasons;
  delete record.reviewDailyLimitAssets;
  delete record.reviewPolicyDigest;
}

function matchesAccountState(operation: OperationRecord["operation"], state: Pick<ChainState, "nonce" | "deployed">): boolean {
  return !!operation && BigInt(operation.nonce) === state.nonce && Boolean(operation.factory) !== state.deployed;
}

/** Terminal approval covers only the displayed exceptions. Exposure cannot be approved per operation. */
function hasUnapprovedViolations(record: OperationRecord, assessment: PolicyAssessment) {
  return assessment.reasons.length > 0 && (!record.approval || record.approval.liveTest
    || assessment.reasons.includes("exposure_limit") || hasUnreviewedExceptions(record, assessment));
}

function lacksDailyLimitScope(record: OperationRecord) {
  return record.reasons?.includes("daily_limit") && !record.reviewDailyLimitAssets?.length;
}
/** Whether the policy with `policyDigest` still covers `record`'s exact approval: send drops one it does not and builds the request again. */
function approvalCoveredByPolicy(record: OperationRecord, policyDigest: string): boolean {
  return !!record.approval && record.approval.policyDigest === policyDigest && record.reviewPolicyDigest === policyDigest && !lacksDailyLimitScope(record);
}

function assertApprovalReview(record: OperationRecord, policyDigest: Hex) {
  assertNeedsApproval(record);
  if (record.status !== "approval_required") return;
  if (record.reviewPolicyDigest !== policyDigest) throw new WalletError("approval_required", "This review does not match the current wallet policy. Retry with the same request ID to review it under the current policy");
  if (lacksDailyLimitScope(record)) throw new WalletError("approval_required", "This review does not identify which assets exceeded their daily limit. Retry with the same request ID to review the current operation");
}

/** Refuses a retry that does not repeat the x402 request its ID is bound to. */
function assertX402Binding(r: OperationRecord, request: Hex) {
  if (r.intent.kind === "x402_payment" && r.intent.x402!.request === request) return;
  // A changed argument must not lead the agent to a new request ID while the bound payment can still settle.
  // A signed payment never left this computer and expires unpaid.
  const pending = r.intent.kind === "x402_payment" && ownsNonce(r.status) && r.status !== "signed";
  throw new WalletError("idempotency_conflict", pending
    ? `This request ID is bound to a different request, whose payment is ${r.status} and may still settle. Check get_agent_operation before buying again under a new request ID. ${X402_UNKNOWN_ACTION(r.requestId)}`
    : "This request ID is permanently bound to a different request");
}
/** Whether a paid request may be sent again: a GET, or a POST the caller marked with an Idempotency-Key for the seller. */
const replayable = (req: X402Request) => req.method === "GET" || !!req.headers["idempotency-key"]?.trim();
/** What a retry can do for a paid answer: a POST without an Idempotency-Key is never sent again, even once paid. */
const answerAdvice = (req: X402Request) => replayable(req) ? "retry this request ID for the answer" : "its answer can't be requested again, since this wallet does not resend a paid POST without an Idempotency-Key";

/**
 * How long a paid request waits for its answer: longer than the stock facilitator's 60-second settle window, so a
 * slow settlement still returns the answer instead of finishing after the wallet stopped waiting.
 */
const PAID_REQUEST_TIMEOUT_MS = 90_000;
/** Limit new builds per wallet session so the remaining offers can be checked after releasing the lock. */
const MAX_X402_BUILDS_PER_BATCH = 6;
/** Distinct payment operations built and checked for one purchase, across batches and restarts, before the remaining offers are left untried. */
const MAX_X402_BUILDS_PER_PURCHASE = 5 * MAX_X402_BUILDS_PER_BATCH;
const MAX_X402_SEARCH_RESTARTS = 2;
/** Quotes and unpaid purchase requests share a 30-second timeout. */
const UNPAID_REQUEST_TIMEOUT_MS = 30_000;
/**
 * Reorg check window for existing settlements that predate recording their receipt block.
 */
const X402_RECONFIRM_MS = 60 * 60_000;
/** Maximum simultaneous settlement reads per configured RPC. */
export const X402_SETTLEMENT_CONCURRENCY = 4;
/** Terminal x402 payments older than this are archived; the daily limit only looks back one day. */
const COMPACT_AFTER_MS = 2 * 86_400_000;
const ZERO_ADDRESS = "0x0000000000000000000000000000000000000000";
/** Payments that never reached a seller: nothing can send them again or ask for their answer, so they are archived at once. */
const UNSENT_TERMINAL = ["failed", "expired", "cancelled"];
/** Outcomes a receipt settled: an earlier delivery error no longer describes them. */
const SETTLED_STATUSES = ["confirmed", "reverted", "superseded"];
/** An archived x402 payment as get_agent_operation and wallet operation resolve show it: it has ended, so nothing remains to do. */
function archivedResult(archived: z.infer<typeof archivedSchema>) {
  return {
    request_id: archived.requestId, intent: { kind: "x402_payment" }, status: archived.status,
    user_op_hash: archived.userOpHash,
    replacement_user_op_hash: archived.replacementUserOpHash ?? archived.priorNativeReplacementHashes?.[0] ?? archived.priorReplacementUserOpHash,
    prior_replacement_user_op_hash: archived.priorReplacementUserOpHash, prior_native_replacement_hashes: archived.priorNativeReplacementHashes, transaction_hash: archived.transactionHash,
    ...(archived.settledReplacementHash ? { settled_replacement_user_op_hash: archived.settledReplacementHash } : {}),
    last_error: archivedError(archived), archived: true,
  };
}
const archivedError = (archived: { status: string; lastError?: string }) => SETTLED_STATUSES.includes(archived.status) ? undefined : archived.lastError;
/** A refused unpaid request needs its binding only while a retry with its request ID is likely. */
const REFUSED_PROBE_MS = 86_400_000;
/** Bindings of unpaid POSTs that the resource may have acted on are kept for good, up to this many (about 2 MB). */
const MAX_PROBES = 10_000;
/**
 * Keeps x402 volume from filling the journal. A terminal payment is replaced by a small archive entry that keeps
 * what binds its request ID (the request digest), its outcome and its hashes: at once if it never reached a seller,
 * otherwise after two days, since a settled one may be asked for its answer again and its spend counts against the
 * daily limit for a day. Archive entries are kept, so a request ID never pays twice, until the user clears old ones
 * (wallet x402 clear-archive). A refused unpaid request's binding is dropped after a day: the resource did not act on it.
 */
async function compactX402(journal: Journal, now = Date.now()) {
  let changed = false;
  const inFlight = new Set(journal.data.x402Flights?.map(flight => flight.requestId));
  const probes = journal.data.probes?.filter(p => inFlight.has(p.requestId) || p.outcome !== "payment_required" || p.at > now - REFUSED_PROBE_MS);
  if (probes && probes.length !== journal.data.probes!.length) { journal.data.probes = probes; changed = true; }
  const archive = [...journal.data.archived ?? []];
  const records = journal.data.records.filter(r => {
    if (r.intent.kind !== "x402_payment" || !terminal(r.status) || inFlight.has(r.requestId)) return true;
    if (!UNSENT_TERMINAL.includes(r.status)) {
      if (r.updatedAt > now - COMPACT_AFTER_MS) return true;
      if (r.settledBlock !== undefined && !r.settlementFinal) return true;
    }
    // A settled outcome supersedes any earlier delivery error, as the live record shows it.
    const lastError = archivedError(r);
    archive.push({
      requestId: r.requestId, request: r.intent.x402!.request, status: r.status, at: r.updatedAt,
      ...(lastError ? { lastError: lastError.slice(0, 64) } : {}),
      ...(r.userOpHash ? { userOpHash: r.userOpHash } : {}),
      ...(r.replacement?.signed ? { replacementUserOpHash: r.replacement.userOpHash } : {}),
      ...(r.priorReplacement ? { priorReplacementUserOpHash: r.priorReplacement.userOpHash } : {}),
      ...(r.priorNativeReplacements ? { priorNativeReplacementHashes: r.priorNativeReplacements.map(candidate => candidate.userOpHash) } : {}),
      ...(r.settledReplacementHash ? { settledReplacementHash: r.settledReplacementHash } : {}),
      ...(r.transactionHash ? { transactionHash: r.transactionHash } : {}),
    });
    return false;
  });
  if (records.length !== journal.data.records.length) changed = true;
  if (changed) { journal.data.records = records; journal.data.archived = archive; journal.data.sequence++; await journal.save(); }
}

function reservedSpend(journal: Journal, skip: (o: OperationRecord) => boolean = () => false): Spend {
  const reserved: Spend = {};
  for (const o of journal.data.records) if (ownsNonce(o.status) && !skip(o)) for (const [token, amount] of Object.entries(pendingReservation(o))) addSpend(reserved, token, BigInt(amount));
  return reserved;
}

/**
 * Whether the balance covers `spend` once every other pending operation's reservation is set aside. x402 payments
 * hold their own nonce lanes, so several can be pending beside each other and beside one main-nonce operation.
 * A payment the seller settled is counted against both until its receipt confirms it, which errs on refusing.
 * A retry or replacement of a main-lane request, `beforeLater`, leaves out main-lane requests at later nonces: they
 * cannot run before it, and each is checked against the balance left then when this wallet retries it. Bytes already
 * relayed may land without that check: the chain limits them to the balance, though one that reverts may still pay
 * its gas. EntryPoint takes a bundle's CENT gas before running any of it, so a later request that pays in CENT can
 * make an earlier one in the same bundle revert too. The daily budget and the wallet status's pending reservations
 * still count later requests, and so does a new request through its first submission. x402 payments, on their own
 * lanes, are always counted.
 */
function covers(balances: Spend, journal: Journal, spend: Spend, except?: OperationRecord, beforeLater = false): boolean {
  const later = (o: OperationRecord) => beforeLater && !!except && holdsMainNonce(except) && holdsMainNonce(o) && BigInt(o.nonce!) > BigInt(except.nonce!);
  const reserved = reservedSpend(journal, o => o === except || later(o));
  return Object.entries(spend).every(([token, amount]) => BigInt(balances[token] ?? "0") - BigInt(reserved[token] ?? "0") >= BigInt(amount));
}

/** Whether x402 names the sites it may reach; only then does an answer that needed no payment reach the caller. */
const siteListed = (limits: Limits) => limits.x402?.origins.mode === "allowlist";
const originListed = (limits: Limits, origin: string) =>
  limits.x402?.origins.mode === "allowlist" && limits.x402.origins.origins.includes(origin);

// A lock-free disable may have timed out waiting for this very session. Persist
// the stop before returning a review or rejecting a concurrent activation.
async function reviewedDisableMarker(s: WalletSession) {
  const marker = await s.disableDigest();
  if (marker !== undefined) await recordStop(s, marker);
  return marker;
}

/**
 * Record each distinct stop even on an already disabled or unconfigured wallet.
 * An older activation review must stay invalid after the stop files disappear.
 */
async function latchDisabled(s: WalletSession): Promise<boolean> {
  const marker = await s.disableDigest();
  if (marker === undefined) return false;
  // A failed write still refuses this call. Retry on the next observation.
  await recordStop(s, marker).catch((error: unknown) => {
    if (error instanceof WalletError && error.code === "wallet_recovery_required") throw error;
  });
  return true;
}

/** An undeployed account is created by the first operation that lands; another signed to create it too would then fail. */
function assertDeploysOnce(deployed: boolean, journal: Journal, current?: OperationRecord) {
  if (deployed) return;
  const pending = journal.data.records.find(record => {
    if (record === current || !ownsNonce(record.status)) return false;
    // Later operations may still be pending after a reorg undoes deployment, and they cannot land before it.
    // Only a signed candidate carrying a factory can compete with the operation deploying it.
    return !!record.operation?.factory ||
      signedReplacements(record).some(candidate => !!candidate.operation.factory);
  });
  if (pending) throw new WalletError("operation_pending", `This account is not deployed yet and pending request ${pending.requestId} deploys it; retry once get_agent_operation shows it settled`);
}

/**
 * A Portal approval lasts AGENT_LINK_MIN_SECONDS from when the user signs it, and link_agent refuses one that outlasts
 * local policy. The user is allowed as long again to sign it.
 */
const PORTAL_APPROVAL_WINDOW_SECONDS = 2 * AGENT_LINK_MIN_SECONDS;
// Offline warnings and pruning allow for the lag accepted by fresh registry reads.
function consentRetentionCutoff(): bigint {
  return BigInt(Math.floor(Date.now() / 1000) - MAX_BLOCK_AGE_SECONDS);
}

function assertOutlastsApproval(limits: Limits) {
  if (limits.expiresAt && limits.expiresAt < Date.now() + PORTAL_APPROVAL_WINDOW_SECONDS * 1000) throw new WalletError("policy_expired", `Local wallet policy expires within ${PORTAL_APPROVAL_WINDOW_SECONDS / 60} minutes. A Portal approval lasts ${AGENT_LINK_MIN_SECONDS / 60} minutes from when it is signed, and link_agent refuses one that outlasts the policy. Renew it with incentiv-mcp setup in your local terminal`);
}

/** A reorg can reopen several records at once. Resolve them in account nonce order. */
function earliestMainNonce(journal: Journal, except?: OperationRecord): OperationRecord | undefined {
  let earliest: OperationRecord | undefined;
  for (const record of journal.data.records) {
    if (record !== except && holdsMainNonce(record) && (!earliest || BigInt(record.nonce!) < BigInt(earliest.nonce!))) earliest = record;
  }
  return earliest;
}

/**
 * The pending main-lane request a new request must wait for, given the account's main nonce. A reorg can reopen a
 * request above that nonce, when another copy of the account used the nonce below it; this wallet cannot send the
 * reopened request until that nonce is used, so a new request may fill it. Every pending reservation still counts.
 */
function mainNonceHolder(journal: Journal, state: Pick<ChainState, "nonce" | "block">): OperationRecord | undefined {
  const earliest = earliestMainNonce(journal);
  if (!earliest) return undefined;
  return BigInt(earliest.nonce!) <= state.nonce || anyLagging(journal, state) ? earliest : undefined;
}

/** Main-lane requests holding a nonce above `nonce`, which a revocation signed at `nonce` lets go through. */
const waitingAbove = (journal: Journal, nonce: bigint) => journal.data.records.filter(o => holdsMainNonce(o) && BigInt(o.nonce!) > nonce);

/** Whether a head is below where any pending main-lane request was signed, so it may lag: a gap below them is then not trusted. */
function anyLagging(journal: Journal, state: Pick<ChainState, "block">): boolean {
  return journal.data.records.some(record => holdsMainNonce(record) && lagging(record, state));
}

/**
 * Whether a head is below the latest block at which `record` or one of its signed replacements was signed. Each was
 * signed with its nonce current, so such a head may be a lagging read that has not seen the nonce below it used. A
 * request signed before v0.4.0 recorded no such block, so any head may be behind it.
 */
function lagging(record: OperationRecord, state: Pick<ChainState, "block">): boolean {
  const signedAt = [record.fromBlock, ...signedReplacements(record).map(candidate => candidate.fromBlock)].filter((block): block is string => block !== undefined).map(BigInt);
  return !signedAt.length || signedAt.some(block => state.block < block);
}

/**
 * Why a request above an unused account nonce waits: another request has to use that nonce, then the waiting ones go
 * in nonce order. Only an operation the user asked for may fill it, since every waiting request is still live and a
 * repeat of one under a new request ID would pay twice. A request built on the nonce another waiting request holds
 * can never be sent, so it is sent again under a new request ID instead, wherever that request sits in the queue.
 */
function nonceGap(journal: Journal, earliest: OperationRecord | undefined, record: OperationRecord, next: string) {
  const waiting = earliest && earliest !== record && BigInt(earliest.nonce!) <= BigInt(record.nonce!) ? earliest : undefined;
  const taken = nonceTaker(journal, record);
  const takes = "takes the nonce this request was built on, so send this operation under a new request ID";
  const then = !waiting ? (taken ? `request ${taken.requestId} ${takes}` : next)
    : taken === waiting
      ? `${resendStep(waiting)}, which ${takes}`
      : taken
        ? `${resendStep(waiting)}; request ${taken.requestId} then ${takes}`
        : `${resendStep(waiting)}, then ${next}`;
  return new WalletError("operation_pending", `An earlier nonce is still unused, so this request cannot be sent yet. Another request can use that nonce, but only one the user needs, never a repeat of a recorded request under a new request ID; once it settles, ${then}`);
}

/** The waiting main-lane request that holds the nonce `record` was built on, so `record` can never be sent at it. */
function nonceTaker(journal: Journal, record: OperationRecord): OperationRecord | undefined {
  if (record.nonce === undefined || record.intent.kind === "x402_payment") return undefined;
  const nonce = BigInt(record.nonce);
  return journal.data.records.find(o => o !== record && holdsMainNonce(o) && BigInt(o.nonce!) === nonce);
}

/**
 * Whether a main-lane settlement records the block it landed in, so a reorg that removes that block reopens it. One
 * recorded without it, as before v0.4.0 or from a receipt without a block hash, is never checked against the chain.
 */
const settlementTracked = (r: OperationRecord) => r.settledBlock !== undefined && r.settledBlockHash !== undefined;

/**
 * For the status of a request with an exact approval, whose bytes no retry rebuilds: the main-lane request that holds,
 * or has already used, the nonce they were built on. Without an approval the current policy still covers, a retry
 * builds again on the current nonce. Only a tracked settlement shows the nonce used, since a reorg may have freed it
 * under one that is not.
 */
function approvedNonceTaker(journal: Journal, record: OperationRecord, policyDigest: string): OperationRecord | undefined {
  if (!approvalCoveredByPolicy(record, policyDigest)) return undefined;
  const nonce = record.nonce === undefined || record.intent.kind === "x402_payment" ? undefined : BigInt(record.nonce);
  const same = (o: OperationRecord) => o !== record && o.intent.kind !== "x402_payment" && o.nonce !== undefined && BigInt(o.nonce) === nonce;
  return nonceTaker(journal, record) ?? journal.data.records.find(o => same(o) && ["confirmed", "reverted", "superseded"].includes(o.status) && settlementTracked(o));
}

/** Why a request whose exact approval was built on the nonce `taken` holds or used can never be sent under its own ID. */
const nonceTakenAction = (taken: OperationRecord) => `Request ${taken.requestId} ${holdsMainNonce(taken) ? "holds" : "used"} the nonce this request was built on, so this request can never be sent. Send this operation under a new request ID instead.`;
const nonceTakenError = (taken: OperationRecord) => new WalletError("operation_pending", nonceTakenAction(taken));
/** Why terminal approval keeps an approval whose nonce a request since gone from the live journal was signed on. */
const nonceUsedByAction = (requestId: string) => `Request ${requestId} was signed on the nonce this request was built on, so this request is not built again. Send this operation under a new request ID instead.`;

function assertRevocationNonce(journal: Journal, state: ChainState, next: string): void {
  const holder = mainNonceHolder(journal, state);
  if (holder) throw mainNoncePending(holder, next);
  assertNoPendingRegistry(journal, next);
}

/**
 * A new registry request waits while another holds a nonce: once one lands, the other can no longer be sent, and its
 * nonce would then be freed only by a replacement. A reorg can leave one waiting above an unused nonce, which a
 * non-registry request has to fill.
 */
function assertNoPendingRegistry(journal: Journal, next = "retry this request") {
  const pending = journal.data.records.find(o => isRegistryIntent(o.intent) && holdsMainNonce(o));
  if (pending) throw new WalletError("operation_pending", `Registry request ${pending.requestId} still holds a nonce, and a second registry request would leave it unsendable. If it waits above an unused nonce, fill that nonce with another request the user needs, such as a transfer, never a repeat of a recorded request under a new request ID, and once that settles ${resendStep(pending)}; otherwise check it with get_agent_operation until it settles. Then ${next}`);
}

/**
 * How a request waiting for its nonce is sent once it is current. An unlink an earlier build recorded is never sent
 * again, only replaced, and only the local terminal sends a consent revocation, as `mainNoncePending` also reports.
 */
const resendStep = (record: OperationRecord) => record.intent.kind === "unlink_agent"
  ? `clear request ${record.requestId} with wallet operation resolve ${record.requestId} --replace in your local terminal`
  : record.intent.kind === "revoke_agent_consent"
    ? `send request ${record.requestId} again with wallet operation resolve ${record.requestId} in your local terminal`
    : `retry request ${record.requestId}`;

function assertCurrentNonce(journal: Journal, record: OperationRecord, state: ChainState, next: string): void {
  const nonce = BigInt(record.nonce!);
  if (state.nonce === nonce) return;
  if (state.nonce > nonce) throw new WalletError("operation_pending", "The operation nonce has already moved; reconcile before retrying");
  // A payment's own lane is never filled by another request, so only a main-lane record reports a gap below it.
  const main = record.intent.kind !== "x402_payment";
  const earlier = main ? earliestMainNonce(journal) : undefined;
  // Every pending main-lane request also waits above the account nonce, unless the head only lags (as in
  // mainNonceHolder). No pending request holds the unused nonce either, so nothing settles until one uses it.
  const gap = main && !anyLagging(journal, state) && (!earlier || BigInt(earlier.nonce!) > state.nonce);
  if (gap) throw nonceGap(journal, earlier, record, next);
  if (earlier && BigInt(earlier.nonce!) < nonce) throw mainNoncePending(earlier, next);
  throw new WalletError("operation_pending", "An earlier nonce is still unused; wait for it to settle before retrying");
}

/** Why a new request cannot start while `holder` owns the account nonce, with the step that frees it. */
function mainNoncePending(holder: OperationRecord, next: string) {
  const id = holder.requestId;
  // An unlink an earlier build recorded is never sent again, so only a same-nonce replacement frees the nonce.
  if (holder.intent.kind === "unlink_agent" && holder.status === "signed") return new WalletError("operation_pending", `Request ${id} is an unlink signed by an earlier build, which this wallet no longer sends, and it holds the account nonce. Clear it with wallet operation resolve ${id} --replace in your local terminal, then ${next}`);
  if (holder.intent.kind === "unlink_agent") return new WalletError("operation_pending", `Request ${id} is an unlink from an earlier build that holds the account nonce. Check it with get_agent_operation; if it does not confirm, clear it with wallet operation resolve ${id} --replace in your local terminal, then ${next}`);
  // Only the terminal sends a consent revocation, so a stalled one needs the user to resend it there.
  if (holder.intent.kind === "revoke_agent_consent") return new WalletError("operation_pending", `Request ${id} is a consent revocation that holds the account nonce. ${holder.status === "signed" ? "It was signed but not sent" : "Check it with get_agent_operation; if it does not confirm"}, send it again with wallet operation resolve ${id} in your local terminal, then ${next}`);
  return new WalletError("operation_pending", `Request ${id} owns the account nonce; check it with get_agent_operation until it settles, then ${next}`);
}

/**
 * The seller's settlement report with only well-formed values. A network or payer other than this payment's own is
 * dropped, so the result and its x402 MCP metadata never name another chain or account. Its free text is cut short
 * here and screened by the tool.
 */
function sellerSettlement(settled: SettleResponse | undefined, account: string) {
  if (!settled) return;
  const match = (value: unknown, pattern: RegExp) => typeof value === "string" && pattern.test(value) ? value.toLowerCase() : undefined;
  const reason = typeof settled.errorReason === "string" ? settled.errorReason.slice(0, 300) || undefined : undefined;
  const payer = match(settled.payer, /^0x[0-9a-fA-F]{40}$/);
  // A settlement on another network is not this payment's, so none of it is reported as settled.
  const elsewhere = settled.network !== undefined && settled.network !== X402_NETWORK;
  const fields = { transaction: elsewhere ? undefined : match(settled.transaction, /^0x[0-9a-fA-F]{64}$/), network: settled.network === X402_NETWORK ? X402_NETWORK : undefined, payer: payer === account.toLowerCase() ? payer : undefined, error_reason: reason };
  // A successful SettleResponse names its transaction and network. Without both the report cannot be checked or passed
  // on as one, so the payment stays unconfirmed until reconciliation finds it on chain.
  return { success: settled.success === true && !!fields.transaction && fields.network === X402_NETWORK, ...Object.fromEntries(Object.entries(fields).filter(([, value]) => value !== undefined)) } as { success: boolean; transaction?: string; network?: string; payer?: string; error_reason?: string };
}

/**
 * Transport failures that can only happen before any request bytes are written: name resolution, a refused
 * connection and TLS verification. ENETUNREACH and EHOSTUNREACH are not here: an established connection can end
 * with them after the request went out, so only the transport's own connection state (sentNothing) counts them.
 */
const NEVER_SENT_CODES = ["ENOTFOUND", "EAI_AGAIN", "ECONNREFUSED", "ERR_TLS_CERT_ALTNAME_INVALID", "CERT_HAS_EXPIRED", "DEPTH_ZERO_SELF_SIGNED_CERT", "SELF_SIGNED_CERT_IN_CHAIN", "UNABLE_TO_VERIFY_LEAF_SIGNATURE", "UNABLE_TO_GET_ISSUER_CERT_LOCALLY"];
/** Wallet errors that mean its storage needs attention; a quote reports them rather than a busy wallet. */
const WALLET_DAMAGE_CODES: string[] = ["wallet_recovery_required", "keystore_authentication_failed", "wrapping_key_invalid", "wrapping_key_missing", "keystore_missing", "unsupported_wallet_version"];
/** Fixed descriptions of common connection failures, which carry no text from the site. */
const TRANSPORT_FAILURES: Record<string, string> = {
  ENOTFOUND: "the host name did not resolve", EAI_AGAIN: "the host name did not resolve", ECONNREFUSED: "the connection was refused",
  ECONNRESET: "the connection was reset", ETIMEDOUT: "the connection timed out",
};
/**
 * Why a request to an x402 site failed. A listed site's error text is shown; for any other site only a fixed
 * description is, since connection errors such as certificate name mismatches can carry text the site chose.
 */
function transportDiagnostic(error: unknown, siteListed: boolean): string {
  if (!(error instanceof Error)) return "";
  if (siteListed) return `: ${error.message.slice(0, 200)}`;
  const known = error.message === "The resource did not answer in time" ? "the resource did not answer in time" : TRANSPORT_FAILURES[(error as { code?: string }).code ?? ""];
  return known ? `: ${known}` : "";
}
function assertX402Active(signal?: AbortSignal) {
  if (signal?.aborted) throw new X402RequestCancelled();
}
function neverSent(error: unknown) {
  return error instanceof WalletError || sentNothing(error) || NEVER_SENT_CODES.includes((error as { code?: string } | undefined)?.code ?? "");
}

class SpendPolicyExpiredError extends WalletError {}

/** Whether the local policy has expired, which stops original wallet spends until the user renews it. */
export const spendPolicyExpired = (limits: Limits | undefined, now = Date.now()) => limits?.expiresAt !== undefined && now >= limits.expiresAt;

/** Expiry stops original wallet spends. Terminal same-nonce cancellation remains available. */
function assertSpendPolicyLive(limits: Limits, record?: OperationRecord, now = Date.now()) {
  if (!spendPolicyExpired(limits, now)) return;
  const recovery = record && ownsNonce(record.status)
    ? ` A signed operation still holds its nonce. Check its status or review a replacement with wallet operation resolve ${record.requestId} --replace.`
    : "";
  throw new SpendPolicyExpiredError("policy_expired", `Local wallet policy has expired. Renew it with incentiv-mcp setup in your local terminal.${recovery}`);
}

/** Permissions kept during setup can expire before the user confirms activation. */
function assertNewDeadlineLive(limits: Limits) {
  if (spendPolicyExpired(limits)) throw new SpendPolicyExpiredError("policy_expired", "The new policy's expiresAt has already passed, so it was not saved. In the policy JSON for wallet policy configure, set expiresAt to a future Unix timestamp in milliseconds or remove it. With setup, rebuild permissions without a deadline.");
}

/** Policy expiry is checked again at the last moment before a payment is signed or first leaves this computer. */
function assertPolicyLive(limits: Limits, consequence: string) {
  if (limits.expiresAt && Date.now() >= limits.expiresAt) throw new WalletError("policy_denied", `Local wallet policy expired; ${consequence}`);
}

const X402_UNKNOWN_ACTION = (id: string) => `Its amount stays reserved until the payment settles or is cancelled. Check get_agent_operation; to cancel it, the user runs incentiv-mcp wallet operation resolve ${id} --replace in their own terminal.`;

/**
 * An operation as the wallet tools show it: an x402 payment in USDC as pay_x402_resource shows it, anything else as
 * recorded. `taken` is the request that took the nonce its exact approval was built on, as approvedNonceTaker finds it,
 * and `expired` whether the local policy has expired now.
 */
const operationResult = (r: OperationRecord, taken?: OperationRecord, expired = false) => r.intent.kind === "x402_payment" ? x402Result(r) : result(r, taken, expired);
/** How the status reads show a record: with the request that took its approved nonce and the policy's expiry, as send sees them. */
const statusResult = (s: WalletSession, journal: Journal) => {
  const policy = s.envelope.policy, expired = spendPolicyExpired(policy.configured ? policy.limits : undefined);
  return (r: OperationRecord) => operationResult(r, approvedNonceTaker(journal, r, digest(policy)), expired);
};

/** An x402 record for the agent: the request and payment, without the seller's raw JSON. */
function x402Result(r: OperationRecord) {
  const { accepted, resource, request, ...x402 } = r.intent.x402!;
  return { ...result(r), intent: { kind: r.intent.kind, amount: formatUnits(BigInt(r.intent.amount), USDC_DECIMALS), asset: "USDC", pay_to: r.intent.to, gas_token: r.intent.gasToken, scheme: X402_SCHEME, ...x402, maxAmount: formatUnits(BigInt(x402.maxAmount), USDC_DECIMALS) } };
}

const STALE_REVIEW_ACTION = "The reviewed operation no longer matches the account, its fee or its deadline. Retry with the same request ID to review the current operation.";
const REGISTRY_EVENT_MISSING_ACTION = "The operation succeeded on-chain but its registry event was not found. Check get_agent_registry_status before relying on this change.";

function archivedMainResult(record: ArchivedMainOperation) {
  const { intent, status, lastError } = record;
  const registryError = lastError?.startsWith("registry_") ? lastError : undefined;
  const consumedNative = record.consumed?.native;
  // The same rule as result(): an own replacement's gas is reported for a superseded request, an external one's is not.
  const nativeGas = intent.gasToken === "native" && status !== "superseded" && consumedNative !== undefined
    ? (BigInt(consumedNative) - (status === "confirmed" && intent.token === "native" ? BigInt(intent.amount) : 0n)).toString()
    : status === "superseded" && !record.externalUserOpHash ? consumedNative : undefined;
  return {
    request_id: record.requestId, intent, status, archived: true, attempts: record.attempts,
    user_op_hash: record.userOpHash, transaction_hash: record.transactionHash,
    external_user_op_hash: record.externalUserOpHash,
    replacement_user_op_hash: record.replacementUserOpHash ?? record.priorNativeReplacementHashes?.[0] ?? record.priorReplacementUserOpHash,
    ...(record.settledReplacementHash ? { settled_replacement_user_op_hash: record.settledReplacementHash } : {}),
    prior_replacement_user_op_hash: record.priorReplacementUserOpHash, prior_native_replacement_hashes: record.priorNativeReplacementHashes,
    actual_native_gas_cost_wei: nativeGas, registry_error: registryError,
    next_action: registryError === "registry_event_missing" ? REGISTRY_EVENT_MISSING_ACTION : registryError ? registryNextAction(intent.kind, registryError) : undefined,
  };
}

function result(r: OperationRecord, taken?: OperationRecord, expired = false) {
  const [signedReplacement] = signedReplacements(r);
  const nativeGas = r.intent.gasToken === "native" && (r.status === "confirmed" || r.status === "reverted") && r.consumed?.native !== undefined
    ? (BigInt(r.consumed.native) - (r.status === "confirmed" && r.intent.token === "native" ? BigInt(r.intent.amount) : 0n)).toString() : r.status === "superseded" && !r.externalUserOpHash ? r.consumed?.native : undefined;
  const { registryApproval, x402, ...publicIntent } = r.intent;
  // The seller's raw terms are third-party text that no tool screens here, so only the payment's own fields are shown.
  const sellerFree = x402 ? (({ accepted: _accepted, resource: _resource, ...own }) => own)(x402) : undefined;
  const intent = { ...publicIntent, ...(sellerFree ? { x402: sellerFree } : {}), ...(registryApproval ? { registryApproval: { ...registryApproval, parent_signature: "[redacted]" } } : {}) };
  const eventMissing = r.status === "confirmed" && r.lastError === "registry_event_missing";
  const registryError = eventMissing || (r.status === "reverted" && isRegistryIntent(r.intent) && r.lastError?.startsWith("registry_")) ? r.lastError : undefined;
  // send refuses an expired policy before it touches the record, so the policy itself is read as well as the last error.
  const policyExpired = r.status === "approval_required" && (r.lastError === "policy_expired" || expired);
  const interrupted = r.status === "approval_required" && TEMPORARY_ERRORS.includes(r.lastError ?? "");
  // Another request holds or used the nonce this one's approved bytes were built on, so retrying this request ID can never
  // send it, whatever error the last attempt recorded: the refusal that says so comes before the record is touched.
  const nonceTaken = r.status === "approval_required" ? taken : undefined;
  // A review cleared because the account, fee or deadline changed keeps its bytes but no reasons; retrying reviews it again.
  // A review an earlier build saved without reviewPolicyDigest still has its reasons, so it is not read as cleared.
  const staleReview = r.status === "approval_required" && !r.approval && !r.nonceTakenBy && r.operation !== undefined
    && r.reviewPolicyDigest === undefined && r.reasons === undefined;
  const lapsed = unsignedReviewLapsed(r, Date.now());
  return { request_id: r.requestId, ...(r.externalUserOpHash ? { external_user_op_hash: r.externalUserOpHash } : {}), intent, registry_error: registryError, ...(policyExpired ? { next_action: `Have the user renew the local wallet policy with incentiv-mcp setup, then retry with the same request ID${r.intent.kind === "link_agent" ? " while the Portal approval is still valid" : ""}.` }
    : lapsed ? { next_action: LAPSED_REVIEW_ACTION } : eventMissing ? { next_action: REGISTRY_EVENT_MISSING_ACTION } : registryError ? { next_action: registryNextAction(r.intent.kind, registryError) } : nonceTaken ? { next_action: nonceTakenAction(nonceTaken) } : interrupted ? { next_action: `${r.lastError === "registry_factory_not_allowed" ? "The Agent Registry does not currently allow this account's factory. Retry with the same request ID once it does, while the Portal approval is still valid" : r.lastError === "registry_parent_not_eligible" ? "The Agent Registry does not currently accept this Portal account as a parent. Retry with the same request ID once it does, while the Portal approval is still valid"
      : r.lastError === "registry_limit_reached" ? "This Portal account has reached its agent limit. Retry with the same request ID if the limit changes, while the Portal approval is still valid"
      : r.lastError === "operation_pending" ? "Check the pending operation with get_agent_operation and retry with the same request ID once it settles. If an earlier account nonce is unused, nothing settles until a request the user needs uses that nonce"
      : r.lastError === "registry_approval_outlasts_policy" ? "The Portal approval lasts past the local wallet policy's expiry. Once the user renews the policy with incentiv-mcp setup, retry with the same request ID while the Portal approval is still valid" : "A temporary RPC failure interrupted this request. Retry with the same request ID"}${r.reasons?.length ? "." : "; terminal approval is not needed."}` } : staleReview ? { next_action: STALE_REVIEW_ACTION } : {}), status: r.status, user_op_hash: r.userOpHash, replacement_user_op_hash: signedReplacement?.userOpHash, ...(r.settledReplacementHash ? { settled_replacement_user_op_hash: r.settledReplacementHash } : {}), replacement_review_user_op_hash: ownsNonce(r.status) && !r.replacement?.signed ? r.replacement?.userOpHash : undefined, prior_replacement_user_op_hash: r.priorReplacement?.userOpHash, prior_native_replacement_hashes: r.priorNativeReplacements?.map(candidate => candidate.userOpHash), transaction_hash: r.transactionHash, actual_native_gas_cost_wei: nativeGas, reasons: r.status === "approval_required" ? r.reasons : undefined, attempts: r.attempts, last_error: ["confirmed", "reverted", "superseded"].includes(r.status) ? undefined : r.lastError };
}
