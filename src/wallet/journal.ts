import { MAX_RECORDED_X402_TERMS_CHARS } from "../x402/request.js";
import { registryApprovalSchema } from "../agent-registry.js";
import { createHmac, hkdfSync, timingSafeEqual } from "node:crypto";
import { join } from "node:path";
import { z } from "zod";
import { keccak256, toHex } from "viem";
import { canonicalJson } from "../config.js";
import { CURRENT_ACCOUNT_NETWORK_ID, PREVIOUS_ACCOUNT_NETWORK_ID } from "../account-upgrade.js";
import { WalletError } from "./keystore.js";
import { X402_EXTENSIONS_MAX_CHARS } from "../x402/protocol.js";
import { committedError, exists, isCommittedWriteError, readPrivate, replacePrivate } from "./files.js";
import { address, tokenId, uint, addSpend, type Spend } from "./policy.js";
import type { WalletSession } from "./store.js";

const hash = z.string().regex(/^0x[0-9a-f]{64}$/);
/**
 * What an x402 payment pays for and how it was signed. `accepted` and `resource` are the seller's JSON, kept
 * exactly so the payment payload repeats them; `request` binds the request UUID to the caller's request.
 */
export const x402IntentSchema = z.strictObject({
  url: z.string().max(2048), origin: z.string().max(256), method: z.enum(["GET", "POST"]), request: hash, maxAmount: uint,
  accepted: z.string().max(MAX_RECORDED_X402_TERMS_CHARS), resource: z.string().max(MAX_RECORDED_X402_TERMS_CHARS).optional(),
  paymentId: hash, validUntil: z.number().int().positive(),
});
export const intentSchema = z.strictObject({
  intentSchemaVersion: z.literal(1), kind: z.enum(["transfer", "swap", "link_agent", "unlink_agent", "revoke_agent_consent", "x402_payment"]),
  token: tokenId, amount: uint, gasToken: tokenId, to: address.optional(),
  tokenOut: tokenId.optional(), minimumOut: uint.optional(), slippageBps: z.number().int().min(0).max(1000),
  feeTier: z.number().int().min(1).max(1_000_000),
  registryParent: address.optional(), registryNonce: uint.optional(), registryApproval: registryApprovalSchema.optional(),
  x402: x402IntentSchema.optional(),
}).superRefine((intent, ctx) => {
  if (intent.kind === "x402_payment" ? (!intent.x402 || !intent.to || intent.token === "native" || intent.tokenOut !== undefined || intent.minimumOut !== undefined || BigInt(intent.amount) > BigInt(intent.x402.maxAmount)) : intent.x402 !== undefined) {
    ctx.addIssue({ code: "custom", message: "Invalid x402 intent" });
  }
  if (intent.kind === "revoke_agent_consent" ? intent.registryNonce === undefined || intent.token !== "native" || intent.gasToken !== "native" ||
    intent.amount !== "0" || intent.to !== undefined || intent.tokenOut !== undefined || intent.minimumOut !== undefined : intent.registryNonce !== undefined) {
    ctx.addIssue({ code: "custom", message: "Invalid consent revocation intent" });
  }
  const registry = intent.kind === "link_agent" || intent.kind === "unlink_agent";
  if (registry ? (!intent.registryParent || intent.amount !== "0" || intent.token !== intent.gasToken || intent.to !== undefined || intent.tokenOut !== undefined || intent.minimumOut !== undefined || (intent.kind === "link_agent" ? !intent.registryApproval : !!intent.registryApproval)) : (intent.registryParent !== undefined || intent.registryApproval !== undefined)) {
    ctx.addIssue({ code: "custom", message: "Invalid registry intent" });
  }
});
export type Intent = z.infer<typeof intentSchema>;
export const statuses = ["preparing", "approval_required", "signed", "submitting", "submitted", "submission_unknown", "superseding", "superseded", "confirmed", "reverted", "failed", "cancelled", "expired"] as const;
export const ownsNonce = (status: string) => ["signed", "submitting", "submitted", "submission_unknown", "superseding"].includes(status);
/** x402 payments use their own nonce lane, so only other operations hold the account's main nonce. */
export const holdsMainNonce = (r: { status: string; intent: { kind: string } }) => ownsNonce(r.status) && r.intent.kind !== "x402_payment";
export const terminal = (status: string) => ["confirmed", "reverted", "failed", "cancelled", "expired", "superseded"].includes(status);
/** EntryPoint logs a receipt search found but could not yet verify or rule out, retried on every pass. */
const retryLogsSchema = z.array(z.strictObject({ transactionHash: hash, blockNumber: uint.optional(), blockHash: hash.optional() })).max(16);
// fromBlock, searchedBlock, discoveredBlock and retryLogs are the replacement's own receipt search start and progress, as for the original.
const replacementSchema = z.strictObject({ operation: z.record(z.string(), z.string()), userOpHash: hash, maxGasCost: uint, gasToken: tokenId.optional(), gasCharge: uint.optional(), signed: z.boolean(), expiresAt: z.number().int(), fromBlock: uint.optional(), searchedBlock: uint.optional(), discoveredBlock: uint.optional(), retryLogs: retryLogsSchema.optional() }).superRefine((replacement, ctx) => {
  if ((replacement.gasToken === undefined) !== (replacement.gasCharge === undefined)) ctx.addIssue({ code: "custom", message: "Incomplete replacement gas payment" });
});
const recordSchema = z.strictObject({
  requestId: z.string().uuid(), intent: intentSchema, intentHash: hash,
  status: z.enum(statuses), createdAt: z.number().int(), updatedAt: z.number().int(),
  sequence: z.number().int().nonnegative(), attempts: z.number().int().nonnegative(),
  manifestId: hash.optional(),
  operation: z.record(z.string(), z.string()).optional(), userOpHash: hash.optional(), nonce: uint.optional(),
  /** Another of this wallet's requests was signed on this unsigned request's nonce, so a stale approval is never rebuilt. */
  nonceTakenBy: z.string().uuid().optional(),
  deadline: z.number().int().positive().optional(),
  // x402 only: the seller's Bazaar listing extensions as the signed payment repeats them, kept exactly so every send
  // carries the same payload. Chosen once the operation is built, so they never cost a payment that fits without them.
  x402Extensions: z.string().max(X402_EXTENSIONS_MAX_CHARS).optional(),
  reservation: z.record(tokenId, uint), consumed: z.record(tokenId, uint).optional(), consumedAt: z.number().int().optional(),
  reasons: z.array(z.string()).optional(), reviewDailyLimitAssets: z.array(tokenId).optional(),
  reviewPolicyDigest: hash.optional(), lastError: z.string().optional(),
  approval: z.strictObject({
    intentHash: hash, userOpHash: hash, expiresAt: z.number().int(), operationDigest: hash,
    policyDigest: hash.optional(),
    liveTest: z.strictObject({ requestId: z.string().uuid(), policyDigest: hash }).optional(),
  }).optional(),
  transactionHash: hash.optional(),
  // The block the operation was signed at, which bounds an on-chain search for it (older main-lane records lack
  // it), the last block that search has covered without finding it (discoveredBlock: the last block only some
  // RPCs could search, while another RPC's log queries failed), the block and hash it settled in, and whether the seller's answer for it was handed back.
  fromBlock: uint.optional(), searchedBlock: uint.optional(), discoveredBlock: uint.optional(), retryLogs: retryLogsSchema.optional(), settledBlock: uint.optional(), settledBlockHash: hash.optional(), delivered: z.boolean().optional(),
  // The settlement is past the reorg margin, so reconciliation no longer rechecks it.
  settlementFinal: z.literal(true).optional(),
  // A request another signer's operation superseded: that operation's hash, and how far the search for it has got
  // (own cursors, as for the request's own receipt search, since it looks for a different operation).
  externalUserOpHash: hash.optional(),
  externalSearch: z.strictObject({ searchedBlock: uint.optional(), discoveredBlock: uint.optional(), retryLogs: retryLogsSchema.optional() }).optional(),
  replacement: replacementSchema.optional(),
  // A signed token-paid replacement the bundler kept refusing, kept after a native replacement was reviewed over it:
  // it may still land, so its hash is still checked and its reservation is still held.
  priorReplacement: replacementSchema.refine(replacement => replacement.signed && replacement.gasToken !== undefined, "A prior replacement is a signed token-paid one").optional(),
  settledReplacementHash: hash.optional(),
  // Newest first. Keep the legacy token-paid candidate separately to preserve old journal records.
  priorNativeReplacements: z.array(replacementSchema.refine(replacement => replacement.signed && replacement.gasToken === undefined, "A prior native replacement is signed and uses native gas")).optional(),
});
/** Every signed replacement of an operation; any of them, or the original, may take its nonce. */
export const signedReplacements = (r: OperationRecord) => [...(r.replacement?.signed ? [r.replacement] : []), ...(r.priorNativeReplacements ?? []), ...(r.priorReplacement ? [r.priorReplacement] : [])];
export type OperationRecord = z.infer<typeof recordSchema>;
/**
 * At most one signed operation at this nonce can execute. Reserve the largest possible spend in each asset.
 * The journal retains the historical sum so settlement can recover the original operation's gas charge.
 */
export function pendingReservation(record: OperationRecord): Spend {
  const candidates = signedReplacements(record);
  if (!candidates.length) return record.reservation;
  const reservation = { ...record.reservation };
  const replacementMaximum: Spend = {};
  for (const candidate of candidates) {
    const token = (candidate.gasToken ?? "native").toLowerCase();
    const charge = BigInt(candidate.gasCharge ?? candidate.maxGasCost);
    addSpend(reservation, token, -charge);
    if (charge > BigInt(replacementMaximum[token] ?? "0")) replacementMaximum[token] = charge.toString();
  }
  for (const [token, amount] of Object.entries(replacementMaximum)) {
    if (BigInt(amount) > BigInt(reservation[token] ?? "0")) reservation[token] = amount;
  }
  return reservation;
}
/**
 * x402 only: an unpaid POST, journaled under its request ID before it is sent. The digest binds any seller-side
 * Idempotency-Key to the original request. A valid 402 allows the binding to change if no prior POST may have run.
 */
export const probeSchema = z.strictObject({ requestId: z.string().uuid(), request: hash, outcome: z.enum(["sending", "payment_required", "not_required"]), at: z.number().int() });
export type Probe = z.infer<typeof probeSchema>;
/** x402 only: what is left of an ended payment once its record is archived, so its request ID stays bound and its hashes findable. */
export const archivedSchema = z.strictObject({
  requestId: z.string().uuid(), request: hash, status: z.enum(statuses), lastError: z.string().max(64).optional(),
  userOpHash: hash.optional(), replacementUserOpHash: hash.optional(), priorReplacementUserOpHash: hash.optional(), priorNativeReplacementHashes: z.array(hash).optional(),
  settledReplacementHash: hash.optional(), transactionHash: hash.optional(), at: z.number().int(),
});
const { registryApproval: _approval, x402: _x402, kind, ...archivedIntentFields } = intentSchema.shape;
const mainArchiveSchema = z.strictObject({
  requestId: z.string().uuid(), intentHash: hash,
  intent: z.strictObject({ ...archivedIntentFields, kind: kind.exclude(["x402_payment"]) }),
  status: z.enum(["confirmed", "reverted", "superseded"]),
  userOpHash: hash, transactionHash: hash, externalUserOpHash: hash.optional(),
  replacementUserOpHash: hash.optional(), priorReplacementUserOpHash: hash.optional(),
  priorNativeReplacementHashes: z.array(hash).optional(), settledReplacementHash: hash.optional(),
  registryApprovalHash: hash.optional(), attempts: z.number().int().nonnegative(),
  consumed: z.record(tokenId, uint).optional(), consumedAt: z.number().int().optional(),
  lastError: z.string().optional(),
});
export type ArchivedMainOperation = z.infer<typeof mainArchiveSchema>;
const JOURNAL_MAX_BYTES = 16 * 1024 * 1024;
const JOURNAL_ADMISSION_BYTES = 12 * 1024 * 1024;
const JOURNAL_COMPACTION_BYTES = 8 * 1024 * 1024;
const SPEND_WINDOW_MS = 86_400_000;

function archiveMainOperation(record: OperationRecord, now: number): ArchivedMainOperation | undefined {
  const { status, userOpHash, transactionHash, intent: { registryApproval, x402, ...intent } } = record;
  if (intent.kind === "x402_payment" || x402 || !userOpHash || !transactionHash || !record.operation?.signature ||
    record.operation.signature === "0x" || (status !== "confirmed" && status !== "reverted" && status !== "superseded")) return;
  // Older releases did not record block identity. Keep their already-settled verdicts for at least the full spend window.
  const legacy = record.settledBlockHash === undefined && record.consumedAt !== undefined && record.consumedAt <= now - SPEND_WINDOW_MS;
  if (!record.settlementFinal && !legacy) return;
  return {
    requestId: record.requestId, intentHash: record.intentHash, intent: { ...intent, kind: intent.kind }, status,
    userOpHash, transactionHash, attempts: record.attempts,
    ...(record.replacement?.signed ? { replacementUserOpHash: record.replacement.userOpHash } : {}),
    ...(record.priorReplacement ? { priorReplacementUserOpHash: record.priorReplacement.userOpHash } : {}),
    ...(record.priorNativeReplacements ? { priorNativeReplacementHashes: record.priorNativeReplacements.map(candidate => candidate.userOpHash) } : {}),
    ...(record.settledReplacementHash ? { settledReplacementHash: record.settledReplacementHash } : {}),
    ...(registryApproval ? { registryApprovalHash: digest(registryApproval) } : {}),
    ...(record.externalUserOpHash ? { externalUserOpHash: record.externalUserOpHash } : {}),
    ...(record.consumed ? { consumed: record.consumed } : {}),
    ...(record.consumedAt !== undefined ? { consumedAt: record.consumedAt } : {}),
    ...(record.lastError ? { lastError: record.lastError } : {}),
  };
}
export const journalSchema = z.strictObject({
  schemaVersion: z.literal(1), walletId: z.string().uuid(), networkId: hash, manifestId: hash,
  agentConsents: z.array(z.strictObject({ registry: address, parent: address, nonce: uint, deadline: uint, digest: hash })).max(256).optional(),
  approvedManifestIds: z.array(hash).optional(),
  mainArchive: z.array(mainArchiveSchema).optional(),
  approvedNetworkIds: z.array(hash).optional(),
  implementationUpgrade: z.strictObject({ previousManifestId: hash, manifestId: hash }).optional(),
  x402Flights: z.array(z.strictObject({
    requestId: z.string().uuid(), token: z.string().uuid(), owner: z.string().uuid().optional(),
    pid: z.number().int().positive(), host: z.string().min(1), startedAt: z.number().int().positive().optional(),
  })).max(64).optional(),
  sequence: z.number().int().nonnegative(), records: z.array(recordSchema),
  probes: z.array(probeSchema).optional(),
  archived: z.array(archivedSchema).optional(),
});
export type JournalData = z.infer<typeof journalSchema>;
export const journalApprovesManifest = (data: JournalData, id: string) => data.manifestId === id || !!data.approvedManifestIds?.includes(id);
export const journalApprovesNetwork = (data: JournalData, id: string) => data.networkId === id ||
  (data.networkId === PREVIOUS_ACCOUNT_NETWORK_ID && id === CURRENT_ACCOUNT_NETWORK_ID && !!data.implementationUpgrade && !!data.approvedNetworkIds?.includes(id));
const signedSchema = z.strictObject({ data: journalSchema, mac: z.string().regex(/^[0-9a-f]{64}$/) });
export const digest = (value: unknown) => keccak256(toHex(canonicalJson(value)));
const transitions: Record<OperationRecord["status"], string[]> = {
  preparing: ["approval_required", "signed", "failed", "cancelled"],
  approval_required: ["preparing", "expired", "cancelled"],
  // Only an x402 payment that never left this computer expires from signed: nobody else holds its signature.
  // A nonce consumed externally may need reconciliation even if its local candidate was recorded as unsent.
  signed: ["submitting", "superseding", "expired", "submission_unknown", "superseded"],
  // Back to its earlier status only when the last check before the outbound request or broadcast refused it, so it never left.
  // An x402 cancellation can be signed, or a receipt can arrive, while the seller is responding.
  submitting: ["submitted", "submission_unknown", "signed", "superseding", "confirmed", "reverted"],
  submitted: ["confirmed", "reverted", "submission_unknown", "superseding", "superseded"],
  submission_unknown: ["submitting", "submitted", "confirmed", "reverted", "superseding", "superseded"],
  superseding: ["confirmed", "reverted", "superseded"],
  // A verified settlement can reopen if it is rolled back before finality.
  confirmed: ["submitted", "submission_unknown", "superseding"], reverted: ["submission_unknown", "superseding"],
  failed: [], cancelled: [], expired: [], superseded: ["superseding", "submission_unknown"],
};
/** The moves above that only an x402 payment may make. */
const X402_ONLY_TRANSITIONS = ["signed>expired", "submitting>superseding", "submitting>confirmed", "submitting>reverted", "confirmed>submitted"];

/** A review nobody approves is dropped a day after it was first recorded. Retries do not extend this. */
export const UNSIGNED_RETENTION_MS = 86_400_000;
/** A review that ended unsigned is kept this long after it ended, so its outcome can still be read. */
export const REFUSED_RETENTION_MS = 600_000;
const PRUNABLE_KINDS: string[] = ["transfer", "swap"];
/**
 * An unsigned transfer or swap that awaits review or ended after one. Nothing was signed, so nothing can spend for
 * it. A saved one still `preparing` was interrupted by a crash: preparation runs under the wallet lock.
 */
const unsignedReview = (r: OperationRecord) => PRUNABLE_KINDS.includes(r.intent.kind) && (r.operation?.signature ?? "0x") === "0x" &&
  r.consumedAt === undefined && ["approval_required", "preparing", "failed", "cancelled", "expired"].includes(r.status);
/**
 * When an unsigned review may be dropped: an unexpired local approval always keeps it. A review cancelled by a
 * capability approval, restore or upgrade stays readable as long as it would have awaited review.
 */
const lapsesAt = (r: OperationRecord) => r.status === "approval_required" || r.status === "preparing"
  ? Math.max(r.createdAt + UNSIGNED_RETENTION_MS, r.approval?.expiresAt ?? 0)
  : r.status === "cancelled" ? Math.max(r.createdAt + UNSIGNED_RETENTION_MS, r.updatedAt + REFUSED_RETENTION_MS)
  : r.updatedAt + REFUSED_RETENTION_MS;
export const unsignedReviewLapsed = (r: OperationRecord, now: number) => unsignedReview(r) && lapsesAt(r) <= now;

/** An authenticated snapshot retains request bindings and spend accounting after settled operations are compacted. */
export class Journal {
  /** The size of the journal as last read or written, in bytes. */
  bytes = 0;
  private constructor(readonly session: WalletSession, readonly data: JournalData) {}
  static async open(session: WalletSession, initialize = false): Promise<Journal> {
    const path = join(session.directory, "operations", "journal.json");
    let data: JournalData, size = 0;
    if (await exists(path)) {
      const bytes = await readPrivate(path, JOURNAL_MAX_BYTES);
      size = bytes.length;
      try {
        const parsed = signedSchema.parse(JSON.parse(bytes.toString("utf8")));
        const expected = Buffer.from(Journal.mac(session, parsed.data), "hex");
        if (!timingSafeEqual(expected, Buffer.from(parsed.mac, "hex"))) throw new Error();
        data = parsed.data;
      } catch { throw new WalletError("wallet_recovery_required", "Journal authentication or schema validation failed; history preserved"); }
      finally { bytes.fill(0); }
    } else {
      if (!initialize || session.envelope.policy.configured) throw new WalletError("wallet_recovery_required", "Authenticated operation history is missing");
      data = { schemaVersion: 1, walletId: session.envelope.walletId, networkId: session.envelope.networkIdentity.networkId, manifestId: session.envelope.approvedCapabilityManifestId, sequence: 0, records: [] };
    }
    const wallet = session.envelope;
    if (data.walletId !== wallet.walletId || !journalApprovesNetwork(data, wallet.networkIdentity.networkId) || !journalApprovesManifest(data, wallet.approvedCapabilityManifestId)) throw new WalletError("wallet_recovery_required", "Journal identity mismatch");
    const upgrade = data.implementationUpgrade;
    if (upgrade && (data.networkId !== PREVIOUS_ACCOUNT_NETWORK_ID || !data.approvedNetworkIds?.includes(CURRENT_ACCOUNT_NETWORK_ID) || !journalApprovesManifest(data, upgrade.previousManifestId) || !journalApprovesManifest(data, upgrade.manifestId))) throw new WalletError("wallet_recovery_required", "Invalid implementation upgrade history");
    const flights = data.x402Flights ?? [];
    if (new Set(flights.map(flight => flight.requestId)).size !== flights.length || new Set(flights.map(flight => flight.token)).size !== flights.length) {
      throw new WalletError("wallet_recovery_required", "Invalid x402 request ownership");
    }
    const ids = new Set();
    for (const record of data.records) {
      const manifest = record.manifestId ?? data.manifestId;
      // An x402 payment, or a main-lane request this build settled, can hold its nonce again after a capability approval:
      // a reorg can undo its settlement. Every send checks it against the current configuration, so an earlier approved
      // manifest is enough.
      const compatiblePending = (wallet.networkIdentity.networkId === CURRENT_ACCOUNT_NETWORK_ID && upgrade?.manifestId === wallet.approvedCapabilityManifestId && upgrade.previousManifestId === manifest) || record.intent.kind === "x402_payment" || record.settledBlockHash !== undefined;
      if (ids.has(record.requestId) || record.intentHash !== digest(record.intent) || record.sequence > data.sequence || !journalApprovesManifest(data, manifest) || (ownsNonce(record.status) && (!record.operation || !record.userOpHash || record.nonce === undefined || (manifest !== wallet.approvedCapabilityManifestId && !compatiblePending)))) throw new WalletError("wallet_recovery_required", "Invalid journal record");
      ids.add(record.requestId);
    }
    for (const a of [...(data.archived ?? []), ...(data.mainArchive ?? [])]) { if (ids.has(a.requestId)) throw new WalletError("wallet_recovery_required", "Invalid journal record"); ids.add(a.requestId); }
    const mainIds = new Set(data.mainArchive?.map(a => a.requestId));
    if (new Set(data.probes?.map(p => p.requestId)).size !== (data.probes?.length ?? 0) || data.probes?.some(p => mainIds.has(p.requestId))) throw new WalletError("wallet_recovery_required", "Invalid journal record");
    const journal = new Journal(session, data);
    journal.bytes = size;
    return journal;
  }
  static mac(session: WalletSession, data: JournalData): string {
    const key = Buffer.from(hkdfSync("sha256", session.wrappingKey, Buffer.from(session.envelope.walletId), "incentiv-mcp/journal/v1", 32));
    try { return createHmac("sha256", key).update(canonicalJson(data)).digest("hex"); }
    finally { key.fill(0); }
  }
  async save(): Promise<void> {
    await this.session.assertOwned();
    const { records, mainArchive, sequence } = this.data;
    let bytes = this.bytes;
    try {
      if (this.bytes >= JOURNAL_COMPACTION_BYTES) this.compactMainHistory();
      journalSchema.parse(this.data);
      const content = canonicalJson({ data: this.data, mac: Journal.mac(this.session, this.data) });
      bytes = Buffer.byteLength(content);
      if (bytes > JOURNAL_MAX_BYTES) throw new WalletError("wallet_recovery_required", "Operation journal is full; existing history was preserved");
      await replacePrivate(join(this.session.directory, "operations", "journal.json"), content, {
        beforeRetry: () => this.session.assertOwned(),
        checkpoint: point => this.session.checkpoint?.(`journal_${this.data.records.at(-1)?.status ?? "empty"}:${point}`) ?? Promise.resolve(),
      });
    } catch (error) {
      if (isCommittedWriteError(error)) this.bytes = bytes;
      else {
        // The journal does not hold the compaction above, so the session does not either.
        this.data.records = records;
        this.data.sequence = sequence;
        if (mainArchive) this.data.mainArchive = mainArchive;
        else delete this.data.mainArchive;
      }
      throw error;
    }
    this.bytes = bytes;
    // The journal already holds this content, so a failure from here on is marked as after the write.
    try { await this.session.checkpoint?.(`journal_${this.data.sequence}_${this.data.records.at(-1)?.status ?? "empty"}`); }
    catch (error) { throw committedError(error); }
  }
  private compactMainHistory(): boolean {
    const history: ArchivedMainOperation[] = [];
    const now = Date.now();
    const records = this.data.records.filter(record => {
      const archived = archiveMainOperation(record, now);
      if (!archived) return true;
      history.push(archived);
      return false;
    });
    if (!history.length) return false;
    this.data.records = records;
    this.data.mainArchive = [...(this.data.mainArchive ?? []), ...history];
    this.data.sequence++;
    return true;
  }
  /** `outcome` tells the caller what the refusal left undone; a caller that already sent something must not say "sent". */
  async reserveNewOperation(now = Date.now(), outcome = "Nothing was sent or paid"): Promise<void> {
    if (this.bytes < JOURNAL_ADMISSION_BYTES) return;
    const count = this.data.records.length;
    this.pruneUnsigned(now);
    if (this.compactMainHistory() || this.data.records.length !== count) await this.save();
    if (this.bytes >= JOURNAL_ADMISSION_BYTES) {
      throw new WalletError("policy_denied", `The wallet's operation history is nearly full. New operations are paused to keep room for settlement and recovery. ${outcome}. The user can free room by clearing old archived x402 payments with incentiv-mcp wallet x402 clear-archive in their own terminal`);
    }
  }
  archivedMainOperation(id: string): ArchivedMainOperation | undefined {
    return this.data.mainArchive?.find(record => record.requestId === id || record.userOpHash === id ||
      record.externalUserOpHash === id || record.replacementUserOpHash === id || record.priorReplacementUserOpHash === id ||
      record.priorNativeReplacementHashes?.includes(id));
  }
  async transition(record: OperationRecord, status: OperationRecord["status"]): Promise<void> {
    if (!transitions[record.status].includes(status) || (record.intent.kind !== "x402_payment" && X402_ONLY_TRANSITIONS.includes(`${record.status}>${status}`))) throw new WalletError("wallet_recovery_required", "Invalid operation transition");
    // A draft joins the journal with its first transition, so only a request that reached review or a signature is kept.
    if (!this.data.records.includes(record)) {
      if (record.status !== "preparing" || this.data.records.some(r => r.requestId === record.requestId) || this.data.mainArchive?.some(r => r.requestId === record.requestId)) throw new WalletError("wallet_recovery_required", "Invalid operation transition");
      this.data.records.push(record);
    }
    record.status = status; record.updatedAt = Date.now(); record.sequence = ++this.data.sequence;
    // Kept on the waiting approval, since the signed one may later be archived without its nonce or settle untracked. A retry
    // interrupted while preparing still holds its approved bytes. A review never approved may rebuild, so it gets no marker.
    if (status === "signed" && record.intent.kind !== "x402_payment" && record.nonce !== undefined) {
      for (const other of this.data.records) {
        const waiting = other.status === "approval_required" || (other.status === "preparing" && other.operation !== undefined);
        if (other !== record && waiting && other.approval && other.nonce === record.nonce) other.nonceTakenBy = record.requestId;
      }
    }
    await this.save();
  }
  async create(requestId: string, intent: Intent): Promise<OperationRecord> {
    await this.reserveNewOperation();
    const record = this.draft(requestId, intent);
    record.sequence = ++this.data.sequence;
    this.data.records.push(record); await this.save(); return record;
  }
  /**
   * A new request's record, held in memory until its first transition. A refusal before review or signing then
   * leaves the journal unchanged, so repeated refused requests cannot fill it.
   */
  draft(requestId: string, intent: Intent): OperationRecord {
    if (this.data.mainArchive?.some(r => r.requestId === requestId)) throw new WalletError("idempotency_conflict", "This request ID already has an archived operation");
    const record: OperationRecord = { requestId, intent, intentHash: digest(intent), manifestId: this.session.envelope.approvedCapabilityManifestId, status: "preparing", createdAt: Date.now(), updatedAt: Date.now(), sequence: 0, attempts: 0, reservation: {} };
    recordSchema.parse(record); return record;
  }
  /** Whether a record is part of the journal, rather than a draft that has not yet reached review or a signature. */
  saved(record: OperationRecord): boolean { return this.data.records.includes(record); }
  /**
   * Removes transfers and swaps that awaited review without a signature for UNSIGNED_RETENTION_MS since first
   * recorded, or ended unsigned over REFUSED_RETENTION_MS ago. Nothing was signed for them, so nothing can spend or settle for them, and a retry
   * of one of their request IDs is evaluated afresh, as retrying a request awaiting review already is.
   * Unsaved until the next save.
   */
  pruneUnsigned(now: number): void {
    this.data.records = this.data.records.filter(r => !unsignedReviewLapsed(r, now));
  }
  /**
   * Unsigned transfers and swaps still kept: those awaiting local review, and reviews that ended unsigned less
   * than REFUSED_RETENTION_MS ago. Both hold journal space, so both count against the cap on new reviews.
   * `nextLapse` is when the first of them may be dropped.
   */
  openReviews(now = Date.now()): { count: number; nextLapse?: number } {
    const kept = this.data.records.filter(r => unsignedReview(r) && lapsesAt(r) > now);
    return { count: kept.length, ...(kept.length ? { nextLapse: Math.min(...kept.map(lapsesAt)) } : {}) };
  }
  used(now = Date.now()): Spend {
    const used: Spend = {};
    for (const r of [...this.data.records, ...(this.data.mainArchive ?? [])]) {
      const spend = "reservation" in r && ownsNonce(r.status) ? pendingReservation(r) : r.consumedAt !== undefined && r.consumedAt > now - SPEND_WINDOW_MS ? r.consumed : undefined;
      for (const [token, amount] of Object.entries(spend ?? {})) addSpend(used, token, BigInt(amount));
    }
    return used;
  }
}
