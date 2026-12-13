import { readFile } from "node:fs/promises";
import { resolve } from "node:path";
import { createInterface } from "node:readline/promises";
import { fileURLToPath } from "node:url";
import { timingSafeEqual } from "node:crypto";
import { formatUnits } from "viem";
import { z } from "zod";
import { loadConfig, MAINNET, parseConfig, withoutAgentRegistry, type Config } from "../config.js";
import { Ctx } from "../context.js";
import { publicWallet, WalletError } from "./keystore.js";
import { spendPolicyExpired, WALLET_CANDIDATE_SIGNING_ENABLED, WalletService } from "./service.js";
import { NetworkError, verifyNetwork } from "../network.js";
import { bundlerRpc } from "../userop.js";
import { address, authorize, limitsSchema } from "./policy.js";
import { digest, terminal } from "./journal.js";
import { backupWallet, migrateWallet, restoreWallet, reviewImplementationBackup } from "./backup.js";
import { approveCapabilities, reviewCapabilities } from "./capabilities.js";
import { approveImplementation, reviewImplementation, type implementationReview } from "./implementation.js";
import { localWalletStore, type WalletStore } from "./store.js";
import { profileGuidance, walletProfile, walletResultJson } from "../wallet-profile.js";

/** What the wallet policy cannot stop, shown before signing is enabled. Terminal only: never part of MCP output. */
export const SAME_USER_LIMIT = "Keep in mind: this is a hot wallet on your computer. Policy limits apply to what AI apps ask it to do through MCP. Programs running as your OS user, including an AI app with shell access, can access the wallet's stored secret and sign anything the wallet can sign outside the MCP spending limits, including spending its full balance. Fund it with amounts you are comfortable keeping on this computer, and to keep the wallet out of reach of AI apps with shell access, run them as another OS user or in a sandbox.";

export function requireTerminal() {
  if (!process.stdin.isTTY || !process.stderr.isTTY) throw new WalletError("policy_denied", "Administration requires a local TTY; passphrases are never accepted through arguments, environment or piped stdin");
}
export async function secretPrompt(label: string): Promise<Buffer> {
  requireTerminal(); process.stderr.write(label);
  return new Promise((resolve, reject) => {
    const value = Buffer.alloc(1024); let length = 0;
    const wasRaw = process.stdin.isRaw;
    const cleanup = () => { process.stdin.off("data", onData); process.stdin.off("end", onEnd); process.stdin.setRawMode(wasRaw); process.stdin.pause(); process.stderr.write("\n"); value.fill(0); };
    const onEnd = () => { cleanup(); reject(new WalletError("policy_denied", "Passphrase prompt was interrupted")); };
    const onData = (bytes: Buffer) => {
      for (const byte of bytes) {
        if (byte === 3 || byte === 4) { onEnd(); return; }
        if (byte === 13 || byte === 10) { const result = Buffer.from(value.subarray(0, length)); cleanup(); resolve(result); return; }
        if (byte === 127 || byte === 8) { if (length) value[--length] = 0; continue; }
        if (byte < 32 || length >= value.length) { onEnd(); return; }
        value[length++] = byte;
      }
    };
    process.stdin.setRawMode(true); process.stdin.resume(); process.stdin.on("data", onData); process.stdin.once("end", onEnd);
  });
}
export async function textPrompt(question: string): Promise<string> {
  requireTerminal(); const input = createInterface({ input: process.stdin, output: process.stderr });
  try { return (await input.question(question)).trim(); } finally { input.close(); }
}
export async function confirmSingleInstance(ask = textPrompt): Promise<true> {
  if (await ask("Type SINGLE ACTIVE INSTANCE to confirm every source/restored copy is disabled or destroyed: ") !== "SINGLE ACTIVE INSTANCE") {
    throw new WalletError("policy_denied", "Activation cancelled. Confirm a single active wallet before enabling signing.");
  }
  return true;
}

export async function confirmedSecret(label: string): Promise<Buffer> {
  const first = await secretPrompt(label);
  try {
    const second = await secretPrompt("Confirm passphrase: ");
    try { if (first.length !== second.length || !timingSafeEqual(first, second)) throw new WalletError("policy_denied", "Passphrases do not match"); }
    finally { second.fill(0); }
    if (first.length < 12) throw new WalletError("policy_denied", "Use a passphrase of at least 12 bytes");
    return first;
  } catch (error) { first.fill(0); throw error; }
}
/** The example ships in the package next to dist/, so print where it is rather than a path relative to the package root. */
const EXAMPLE_POLICY = fileURLToPath(new URL("../../docs/wallet-policy.example.json", import.meta.url));
async function policyPrompt(configured = false) {
  console.error(configured
    ? "The file replaces all limits and permissions. To keep existing settings, copy the wallet.policy.limits object shown above and edit only the fields you want to change."
    : `For an initial policy, copy ${EXAMPLE_POLICY} and adjust the limits.`);
  const path = await textPrompt("Policy JSON path (amounts in raw token units): ");
  try { return limitsSchema.parse(JSON.parse(await readFile(resolve(path), "utf8"))); }
  catch { throw new WalletError("policy_denied", "Invalid policy JSON; no policy changed"); }
}

/** Upgrades keep capabilities unchanged, so review against the manifest without the registry. */
export async function reviewUpgrade(current: WalletStore, config: Config) {
  const target = withoutAgentRegistry(config), store = current.withConfig(target);
  try { return { target, store, review: await reviewImplementation(store, target), registryPending: !!config.manifest.agentRegistry }; }
  catch (error) {
    // Only a wallet already on the current implementation can have approved the registry.
    if ((error as { code?: string }).code !== "capability_manifest_unapproved") throw error;
    try { return { target, store, review: await reviewImplementation(current, config), registryPending: false }; }
    catch (pending) {
      // Registry pins approved before this release moved the registry: the wallet is already current, and only
      // that registry's approval is pending. It still opens normally, so read its identity to say so.
      if ((pending as { code?: string }).code !== "capability_manifest_unapproved") throw pending;
      const wallet = await current.session(async s => publicWallet(s.envelope));
      if (wallet.network_id !== config.identity.networkId) throw pending;
      return { target, store, review: undefined, registryPending: !!config.manifest.agentRegistry };
    }
  }
}

function displayImplementationReview(review: ReturnType<typeof implementationReview>) {
  console.error(JSON.stringify({ wallet: review.wallet, previous_implementation: review.previous_identity.accountImplementation,
    proposed_implementation: review.proposed_identity.accountImplementation, history_records: review.records.length }, null, 2));
  console.error("This local upgrade preserves the wallet address, keys, history and pending signed operations. It cancels unsigned approvals and disables sending until policy review. It sends no transaction.");
}

export async function testTransfer(service: WalletService, path: string, profile: string) {
  const request = z.strictObject({
    account: address, network_id: z.string().regex(/^0x[0-9a-f]{64}$/), request_id: z.string().uuid(),
    token: z.string().max(64), to: address, amount: z.string().max(100).regex(/^(?:0|[1-9][0-9]*)(?:\.[0-9]+)?$/),
    // Accept legacy request files, but only the installed wallet policy governs a test.
    policy: limitsSchema.optional(),
  }).parse(JSON.parse(await readFile(resolve(path), "utf8")));
  request.request_id = request.request_id.toLowerCase();
  const initial = await service.review();
  if (request.account.toLowerCase() !== initial.wallet.account.toLowerCase() || request.network_id !== initial.wallet.network_id) throw new WalletError("validation_failed", "Test request does not match this wallet and network");
  // A policy write here would enable unrelated MCP requests before SEND TEST, even on cancellation.
  if (!initial.wallet.policy.configured) {
    throw new WalletError("policy_not_configured", "A test transfer cannot activate this wallet. Review and enable a policy separately with incentiv-mcp setup or incentiv-mcp wallet policy configure. Enabling a policy permits automatic spending within its limits.");
  }
  // Refuse before the banner, which would otherwise claim that permissions are in effect.
  if (await service.signingDisabled()) {
    throw new WalletError("wallet_locked", "This wallet is disabled, and a test transfer cannot re-enable it. Review and re-enable it separately with incentiv-mcp setup or incentiv-mcp wallet policy configure. Re-enabling permits automatic spending within the policy limits.");
  }
  // Preparation never signs or rebroadcasts, even if a previous approval is still valid. It returns a finished
  // request even after the policy expired, and refuses a new review of an expired policy before any build.
  const input = { request_id: request.request_id, token: request.token, to: request.to, amount: request.amount, gas_token: "native" };
  const prepared = await service.send("transfer", input, true);
  if (terminal(prepared.status)) { console.error(walletResultJson(prepared, profile, 2)); return; }
  const review = await service.review(request.request_id), record = review.records[0];
  if (!record?.operation) throw new WalletError("approval_required", "No current operation is ready for review");
  // Approve can only retry a funded test it signed itself, not an operation the agent signed or is replacing.
  const retry = (record.status === "signed" || record.status === "submission_unknown") && !!record.approval?.liveTest;
  if (record.status !== "approval_required" && !retry && record.approval?.liveTest) {
    throw new WalletError("operation_pending", `This funded test was already sent and is ${record.status}. Check it with get_agent_operation, or settle it with incentiv-mcp wallet operation resolve ${record.requestId}.`);
  }
  if (record.status !== "approval_required" && !retry) {
    throw new WalletError("operation_pending", `This request ID already has an operation in status ${record.status} that a funded test cannot approve. Check it with get_agent_operation, or settle it with incentiv-mcp wallet operation resolve ${record.requestId}.`);
  }
  // Preparation drops an approval the current policy no longer covers; one still in effect is the agent's.
  if (record.approval && !record.approval.liveTest) {
    throw new WalletError("approval_required", "This request ID belongs to an agent request approved with incentiv-mcp wallet approve, so a funded test cannot use it. Use a new request_id in the request file.");
  }
  // A signed request is returned without a policy check, but approve would refuse its retry after the prompts.
  if ("limits" in review.wallet.policy && spendPolicyExpired(review.wallet.policy.limits)) {
    throw new WalletError("policy_expired", "Local wallet policy has expired, so a test transfer cannot run. Renew it with incentiv-mcp setup in your local terminal, then rerun this command.");
  }
  // Only a fresh review carries current reasons; approve checks a signed retry against the policy again.
  const blocking = record.status === "approval_required" ? (record.reasons ?? []).filter(reason => reason !== "release_test_approval_required") : [];
  if (blocking.length) {
    throw new WalletError("policy_denied", `This transfer is outside the wallet's policy (${blocking.join(", ")}), and a funded test cannot approve exceptions. Use a new request_id for a different transfer, or review the policy separately with incentiv-mcp setup or incentiv-mcp wallet policy configure.`);
  }
  console.error(`Review one funded transfer with native gas. The wallet's existing permissions stay in effect, including automatic spending.${request.policy ? " The policy in the request file is ignored." : ""}`);
  console.error(JSON.stringify(review.wallet, null, 2));
  const token = await service.chain.token(record.intent.token);
  const gas = BigInt(record.reservation.native ?? "0") - (record.intent.token === "native" ? BigInt(record.intent.amount) : 0n);
  console.error(JSON.stringify({
    network_id: review.wallet.network_id, from: review.wallet.account, to: record.intent.to,
    amount: formatUnits(BigInt(record.intent.amount), token.decimals), token: token.symbol, token_address: record.intent.token,
    maximum_gas_cent: formatUnits(gas, 18), deploys_account: !!record.operation.factory,
    request_id: record.requestId, user_op_hash: record.userOpHash, status: record.status,
    // A signed retry's saved reasons can predate its approval; approve checks the policy again.
    ...(record.status === "approval_required" ? { reasons: record.reasons } : {}),
  }, null, 2));
  console.error("The maximum includes deployment when needed. Actual gas may be lower. Approval expires in five minutes and cannot change the amount, recipient or gas fields.");
  if (await textPrompt("Type SEND TEST to authorize this exact transfer and maximum gas: ") !== "SEND TEST") throw new WalletError("policy_denied", "Action cancelled");
  const administration = await secretPrompt("Administration passphrase: ");
  try {
    await service.approve(record.requestId, administration, digest(record), true);
    console.error(walletResultJson(await service.send("transfer", { ...input, wait_for_confirmation: true }), profile, 2));
    console.error("Retain this request file and UUID. For pending/unknown results, reconcile with get_agent_operation; once recorded, rerunning this command can only retry this same intent.");
  } finally { administration.fill(0); }
}

/** Clears saved bindings of unpaid x402 POSTs older than the given number of days (30 by default) after review. */
async function clearX402Bindings(service: WalletService, days = "30") {
  if (!/^[0-9]{1,5}$/.test(days)) throw new WalletError("validation_failed", "--older-than-days takes a whole number of days");
  const cutoff = Date.now() - Number(days) * 86_400_000;
  const review = await service.x402Bindings(cutoff);
  const { request_ids: ids, ...shown } = review;
  console.error(JSON.stringify(shown, null, 2));
  if (!ids.length) { console.error("No saved bindings are that old; nothing to clear."); return; }
  console.error("Each binding stops a retry under its request ID from sending that POST again. Once cleared, an agent that retries one of these request IDs sends its POST once more, and the resource may act on it twice.");
  if (await textPrompt("Type CLEAR BINDINGS to clear these bindings: ") !== "CLEAR BINDINGS") throw new WalletError("policy_denied", "Action cancelled");
  const administration = await secretPrompt("Administration passphrase: ");
  try { console.error(JSON.stringify(await service.clearX402Bindings(cutoff, administration, digest(ids)), null, 2)); }
  finally { administration.fill(0); }
}

async function clearX402Archive(service: WalletService, days = "90") {
  if (!/^[0-9]{1,5}$/.test(days)) throw new WalletError("validation_failed", "--older-than-days takes a whole number of days");
  const cutoff = Date.now() - Number(days) * 86_400_000;
  const review = await service.x402Archive(cutoff);
  const { request_ids: ids, ...shown } = review;
  console.error(JSON.stringify(shown, null, 2));
  if (!ids.length) { console.error("No archived payments are that old; nothing to clear."); return; }
  console.error("Each archived payment keeps its request ID from paying again. Once cleared, an agent that retries one of these request IDs pays again, and get_agent_operation no longer finds them.");
  if (await textPrompt("Type CLEAR ARCHIVE to clear these archived payments: ") !== "CLEAR ARCHIVE") throw new WalletError("policy_denied", "Action cancelled");
  const administration = await secretPrompt("Administration passphrase: ");
  try { console.error(JSON.stringify(await service.clearX402Archive(cutoff, administration, ids), null, 2)); }
  finally { administration.fill(0); }
}

/**
 * Shown before approving a same-nonce replacement. Policy gas caps and daily budgets are not enforced on this locally
 * reviewed rescue path, so the user must see that and the most it can spend on gas.
 */
export function replacementNotice(record: { replacement?: { maxGasCost: string; gasToken?: string; gasCharge?: string } }): string {
  const candidate = record.replacement;
  const cost = candidate ? ` This replacement can spend up to ${candidate.maxGasCost} wei of gas${candidate.gasToken ? `, paid as at most ${candidate.gasCharge} base units of ${candidate.gasToken}` : ""}.` : "";
  return "The displayed replacement sends zero value to this account at the SAME nonce and uses the displayed gas token and payment (native gas up to maxGasCost, or gasToken/gasCharge for token gas). The original and every signed replacement can win. Until a receipt is verified, the wallet reserves, for each asset, the most any one candidate can spend."
    + " Policy gas caps (maxGasCostWei, maxFeePerGas, maxGasUnits, gasPayment) and daily budgets do not apply to a replacement: its fee is the current network fee or 120% of the highest fee already signed for this nonce, whichever is higher." + cost;
}

/**
 * Emergency disable. The marker needs only the wallet directory, so a network configuration that no longer loads
 * never blocks it. Recording it in the authenticated policy, which can need the lock and a network check, keeps a
 * deleted marker from re-enabling the wallet.
 */
async function disableWallet(profile: string): Promise<void> {
  let config: Config | undefined;
  try { config = loadConfig(); } catch { /* reported below, without echoing configuration contents */ }
  const store = localWalletStore(config ?? MAINNET, profile);
  // Printed before any outcome: without --wallet-profile this stops the default wallet, not the one a server may use.
  console.error(`Wallet profile: ${profile}; directory: ${walletProfile(profile).root}`);
  // A busy marker destination need not prevent a verified policy write.
  // Still report a failed publication: an in-flight signer may have missed it.
  let publicationFailure: { error: unknown } | undefined;
  try { await store.disable(); }
  catch (error) { publicationFailure = { error }; }
  if (!publicationFailure) console.error("Wallet disabled. Already-submitted signatures cannot be revoked.");
  if (!config && publicationFailure) throw publicationFailure.error;
  if (!config) { console.error("The network configuration did not load, so the disable is not yet recorded in the wallet policy. Keep both stop files. Fix the configuration and run this command again."); return; }
  let latched: boolean | undefined, code: string | undefined;
  try { latched = await new WalletService(new Ctx(config), store).latchDisable(); }
  catch (error) { code = error instanceof WalletError || error instanceof NetworkError ? error.code : undefined; }
  if (publicationFailure) {
    console.error(profileGuidance(latched !== undefined
      ? "Disable recorded in the wallet policy, but writing the stop files failed. An in-flight request may have missed the stop. Keep any stop files and retry wallet disable."
      : "Could not confirm the disable. Keep any stop files and retry wallet disable immediately.", profile));
    throw publicationFailure.error;
  }
  console.error(latched ? "Recorded in the wallet policy: re-enabling requires the administration passphrase."
    : latched === false ? "No wallet policy is configured, so nothing can be signed until setup."
    : code === "wallet_recovery_required" ? "The wallet needs recovery, so the disable could not be recorded in its policy. Keep both stop files during recovery."
    : `Could not record it in the wallet policy now (${code ?? "unexpected error"}). Keep both stop files. Run this command again when the wallet is available.`);
}

export async function runWalletCli(args: string[], profile = "default"): Promise<void> {
  if (args.length === 1 && args[0] === "disable") { await disableWallet(profile); return; }
  const config = loadConfig(), service = new WalletService(new Ctx(config), localWalletStore(config, profile));
  if (args.length === 1 && args[0] === "doctor") {
    const bundler = async () => { const entryPoints = await bundlerRpc(new Ctx(config), "eth_supportedEntryPoints", []) as string[]; if (!entryPoints.some(a => a.toLowerCase() === config.identity.entryPoint.address.toLowerCase())) throw new NetworkError("wallet_network_mismatch", "Bundler does not support the pinned EntryPoint"); };
    const checks = await Promise.allSettled([verifyNetwork(config, undefined, "local"), bundler()]);
    const result = (check: PromiseSettledResult<void>) => check.status === "fulfilled" ? { ok: true } : { ok: false, code: check.reason?.code ?? "verification_failed", message: check.reason instanceof NetworkError ? check.reason.message : "Verification failed" };
    console.error(JSON.stringify({ network: result(checks[0]), bundler: result(checks[1]), rpc_scope: "local", remote_bridge_checks: "on_bridge_use", candidate_signing_enabled: WALLET_CANDIDATE_SIGNING_ENABLED, wallet_storage_accessed: false }, null, 2));
    if (checks.some(check => check.status === "rejected")) process.exitCode = 1;
    return;
  }
  if (args.length === 3 && args[0] === "test-transfer" && args[1] === "--request") { requireTerminal(); await testTransfer(service, args[2], profile); return; }
  if (args[0] === "x402" && (args[1] === "clear-bindings" || args[1] === "clear-archive") && (args.length === 2 || (args.length === 4 && args[2] === "--older-than-days"))) {
    requireTerminal();
    await (args[1] === "clear-bindings" ? clearX402Bindings : clearX402Archive)(service, args[3]); return;
  }
  if (args.join(" ") === "agent-consent revoke") {
    requireTerminal();
    const review = await service.reviewAgentConsentRevocation();
    console.error("Revocation spends native gas and invalidates the registry nonce current at execution. If the nonce changes after submission, it can invalidate the newer nonce. Existing connections remain permanent.");
    console.error(JSON.stringify({ registry: review.registry, outstanding: review.outstanding, unblocks: review.unblocks, operation: review.record }, null, 2));
    if (review.unblocks.length) console.error(`This revocation uses the unused nonce below ${review.unblocks.map(o => `${o.kind} ${o.request_id} (${o.status})`).join(", ")}. Once every earlier nonce is used, a waiting request may go through, or the agent may retry it unless it is a swap past its deadline.`);
    if (await textPrompt("Type REVOKE to authorize this registry operation: ") !== "REVOKE") throw new WalletError("policy_denied", "Revocation cancelled");
    const administration = await secretPrompt("Existing wallet administration passphrase: ");
    try { console.error(walletResultJson(await service.revokeAgentConsent(review, administration), profile, 2)); }
    finally { administration.fill(0); }
    return;
  }
  if (args[0] === "migrate" && args.length <= 2) { console.error(JSON.stringify(await migrateWallet(service.store, Number(args[1] ?? 1)))); return; }
  const configure = args.join(" ") === "policy configure";
  const approve = args[0] === "approve" && args.length === 2;
  const replacing = args[3] === "--replace";
  const nativeGas = args[4] === "--native-gas";
  const resolveOperation = args[0] === "operation" && args[1] === "resolve" && (args.length === 3 || (args.length === 4 && replacing) || (args.length === 5 && replacing && nativeGas));
  const backup = args[0] === "backup" && args[1] === "--out" && args.length === 3;
  const restoreUpgrade = args.length === 4 && args[3] === "--upgrade-implementation";
  const restore = args[0] === "restore" && args[1] === "--in" && (args.length === 3 || restoreUpgrade);
  const initialize = args.length === 1 && args[0] === "init";
  const recover = args.length === 1 && args[0] === "recover";
  const capabilities = args[0] === "capabilities" && args[1] === "approve" && (args.length === 2 || (args.length === 4 && args[2] === "--previous"));
  const implementation = args.length === 1 && args[0] === "upgrade-implementation";
  if (!configure && !approve && !resolveOperation && !backup && !restore && !initialize && !recover && !capabilities && !implementation) throw new WalletError("validation_failed", "Commands: wallet doctor | init | policy configure | test-transfer --request <file> | capabilities approve [--previous <config.json>] | upgrade-implementation | recover | approve <uuid> | agent-consent revoke | disable | operation resolve <uuid> [--replace [--native-gas]] | backup --out <file> | restore --in <file> [--upgrade-implementation] | x402 clear-bindings [--older-than-days <n>] | x402 clear-archive [--older-than-days <n>] | migrate [1]");
  requireTerminal();
  if (initialize) {
    console.error(`Wallet profile: ${profile}; directory: ${walletProfile(profile).root}`);
    console.error("Choose and save an ADMINISTRATION password for policy changes and backups. The separate BACKUP RECOVERY password encrypts the backup; restore retains the administration password. Keep both outside chat.");
    const limits = await policyPrompt(); console.error(JSON.stringify(limits, null, 2));
    if (await textPrompt("Type CREATE to create this disabled wallet and set its ADMINISTRATION password: ") !== "CREATE") throw new WalletError("policy_denied", "Action cancelled");
    const administration = await confirmedSecret("Choose administration passphrase (at least 12 bytes): ");
    try { console.error(JSON.stringify(await service.store.initialize(limits, administration), null, 2)); }
    finally { administration.fill(0); }
    return;
  }
  if (recover) {
    const review = await service.store.reviewOrphan(); console.error(walletResultJson(review, profile, 2));
    if (await textPrompt("Type DISCARD UNCOMMITTED to discard this incomplete creation attempt: ") !== "DISCARD UNCOMMITTED") throw new WalletError("policy_denied", "Action cancelled");
    const administration = await secretPrompt("Creation administration passphrase: ");
    try { console.error(JSON.stringify(await service.store.recoverOrphan(administration, review.review_digest), null, 2)); }
    finally { administration.fill(0); }
    return;
  }
  if (capabilities) {
    let previous;
    if (args.length === 2) {
      // Without --previous, the only derivable transition is adding the registry capability.
      if (!config.manifest.agentRegistry) throw new WalletError("validation_failed", "This configuration adds no Agent Registry capability; use --previous <config.json>");
      previous = withoutAgentRegistry(config);
    } else {
      try { previous = parseConfig(JSON.parse(await readFile(resolve(args[3]), "utf8"))); }
      catch { throw new WalletError("validation_failed", "Previous configuration must be a complete valid configuration file"); }
    }
    const review = await reviewCapabilities(service.store, previous, config); console.error(walletResultJson(review, profile, 2));
    if (await textPrompt("Type APPROVE CAPABILITIES to preserve this account, approve the displayed manifest and disable signing until policy review: ") !== "APPROVE CAPABILITIES") throw new WalletError("policy_denied", "Action cancelled");
    const administration = await secretPrompt("Administration passphrase: ");
    try { console.error(JSON.stringify(await approveCapabilities(service.store, previous, config, administration, digest(review)), null, 2)); }
    finally { administration.fill(0); }
    return;
  }
  if (implementation) {
    const { target, store, review, registryPending } = await reviewUpgrade(service.store, config);
    if (!review || review.wallet.network_id === config.identity.networkId) {
      console.error(profileGuidance(`This wallet already uses the current implementation. Use incentiv-mcp setup to review its policy.${registryPending ? " To use the Agent Registry, run wallet capabilities approve first." : ""}`, profile));
      return;
    }
    displayImplementationReview(review);
    const initialLimits = review.wallet.policy.configured ? undefined : await policyPrompt();
    if (initialLimits) console.error(JSON.stringify(initialLimits, null, 2));
    if (await textPrompt("Type UPGRADE IMPLEMENTATION to approve this local wallet update: ") !== "UPGRADE IMPLEMENTATION") throw new WalletError("policy_denied", "Action cancelled");
    const administration = review.wallet.policy.configured ? await secretPrompt("Existing administration passphrase: ") : await confirmedSecret("Choose administration passphrase (at least 12 bytes): ");
    try { console.error(JSON.stringify(await approveImplementation(store, target, administration, digest(review), initialLimits), null, 2)); }
    finally { administration.fill(0); }
    if (config.manifest.agentRegistry) console.error(profileGuidance("To use the Agent Registry, run wallet capabilities approve next.", profile));
    console.error("Review wallet policy before enabling sending. Pending operations can be checked without enabling sending.");
    return;
  }
  if (restore) {
    console.error("Restore starts disabled. Running source and restored wallets concurrently can split spending limits and race nonces. Disable or destroy the source instance before re-enabling.");
    const recovery = await secretPrompt("Recovery passphrase: ");
    try {
      if (restoreUpgrade) {
        const target = withoutAgentRegistry(config);
        const review = await reviewImplementationBackup(target, resolve(args[2]), recovery); displayImplementationReview(review);
        if (await textPrompt("Type RESTORE AND UPGRADE to restore this old backup with the reviewed implementation: ") !== "RESTORE AND UPGRADE") throw new WalletError("policy_denied", "Action cancelled");
        const administration = await secretPrompt("Existing wallet administration passphrase: ");
        try { console.error(JSON.stringify(await restoreWallet(target, service.store.withConfig(target), resolve(args[2]), recovery, { administration, reviewedDigest: digest(review) }), null, 2)); }
        finally { administration.fill(0); }
      } else console.error(JSON.stringify(await restoreWallet(config, service.store, resolve(args[2]), recovery), null, 2));
    }
    finally { recovery.fill(0); }
    return;
  }
  const id = approve ? args[1].toLowerCase() : resolveOperation ? args[2].toLowerCase() : undefined;
  const review = resolveOperation && replacing ? await service.reviewReplacement(id!, nativeGas) : await service.review(id, { forApproval: approve });
  if (replacing) console.error(replacementNotice(review.records[0]));
  console.error(walletResultJson(review, profile, 2));
  if (configure) console.error(SAME_USER_LIMIT);
  let limits;
  let outstanding: string[] = [];
  if (configure) {
    limits = await policyPrompt(review.wallet.policy.configured);
    console.error(JSON.stringify(limits, null, 2));
    outstanding = await service.agentConsentsRemovedBy(limits);
    if (outstanding.length) console.error(profileGuidance(`Outstanding consent for ${outstanding.join(", ")} may remain usable until it expires or you run wallet agent-consent revoke.`, profile));
  }
  if (await textPrompt("Type APPROVE to authorize the displayed policy/operation or encrypted backup: ") !== "APPROVE") throw new WalletError("policy_denied", "Action cancelled");
  const administration = review.wallet.policy.configured ? await secretPrompt("Existing wallet administration passphrase: ") : await confirmedSecret("Choose administration passphrase (at least 12 bytes): ");
  try {
    if (configure) {
      const acknowledged = await confirmSingleInstance();
      await service.configure(limits!, administration, acknowledged, digest(review.records), true, outstanding, "activationDigest" in review && typeof review.activationDigest === "string" ? review.activationDigest : undefined);
      console.error(WALLET_CANDIDATE_SIGNING_ENABLED ? "Policy saved. Permitted MCP transfers and swaps execute automatically within these limits." : "Policy saved. Candidate signing is disabled in this build.");
    } else if (approve) { await service.approve(id!, administration, digest(review.records[0])); console.error("Exact operation approved for at most five minutes. Retry the same request ID."); }
    else if (resolveOperation) console.error(walletResultJson(replacing ? await service.replace(id!, administration, digest(review.records[0])) : await service.resolve(id!, administration), profile, 2));
    else if (backup) {
      // Fail before asking for a new recovery secret when administration does not
      // match. backupWallet repeats authorization under its own lock before writing.
      await service.store.session(s => authorize(s.envelope.policy, administration));
      const recovery = await confirmedSecret("Choose recovery passphrase (at least 12 bytes): ");
      try { await backupWallet(config, service.store, resolve(args[2]), administration, recovery); console.error("Encrypted backup written, reloaded and verified."); }
      finally { recovery.fill(0); }
    }
  } finally { administration.fill(0); }
}
