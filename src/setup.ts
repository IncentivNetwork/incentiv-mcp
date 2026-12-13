import { randomBytes, randomUUID } from "node:crypto";
import { homedir } from "node:os";
import { isAbsolute, join, resolve } from "node:path";
import { assertBridgeChainNames } from "./bridge.js";
import { loadConfig } from "./config.js";
import { Ctx } from "./context.js";
import { verifyNetwork } from "./network.js";
import { profileGuidance, walletProfile } from "./wallet-profile.js";
import { spendPolicyExpired, WalletService, WALLET_CANDIDATE_SIGNING_ENABLED } from "./wallet/service.js";
import { localWalletStore } from "./wallet/store.js";
import { nativeCredentials } from "./wallet/credentials.js";
import { exists } from "./wallet/files.js";
import { WalletError } from "./wallet/errors.js";
import { authorize, limitsSchema } from "./wallet/policy.js";
import { digest } from "./wallet/journal.js";
import { backupWallet } from "./wallet/backup.js";
import { confirmedSecret, requireTerminal, SAME_USER_LIMIT, secretPrompt, textPrompt } from "./wallet/cli.js";
import { answer, hasLinkPermission, linkGasWarning, policySummary, promptAgentRegistry, promptPolicy, promptX402, REGISTRY_APPROVAL_HINT, withLinkPermission, withoutUnlink, yesNo, type Ask, type Tell } from "./setup-policy.js";
import { connectClient, connectionFor, type SetupClient } from "./setup-client.js";

export interface SetupIO {
  ask: Ask;
  tell: Tell;
  secret: (label: string) => Promise<Buffer>;
  newSecret: (label: string) => Promise<Buffer>;
}

export function checkRuntime(version = process.versions.node): void {
  const [major, minor] = version.split(".").map(Number);
  if (major < 22 || (major === 22 && minor < 18)) throw new WalletError("validation_failed", "Install Node.js 22.18 or newer, reopen your terminal, and rerun setup");
}

async function checkCredentials() {
  const credentials = await nativeCredentials("io.incentiv.mcp.setup-check");
  const name = `probe-${randomUUID()}`, value = randomBytes(32);
  let created = false;
  try {
    // No wallet lock is held here, so wait for an unlock prompt as before. A timed-out probe write could still land
    // later and leave the probe credential behind.
    await credentials.create(name, value, { wait: true }); created = true;
  } finally {
    value.fill(0);
    if (created) await credentials.remove(name);
  }
}

/** Separated from preflight/client installation so real custody transitions can be tested offline. */
export async function setupWallet(service: WalletService, root: string, io: SetupIO, profile = "default") {
  // Every local instruction names the selected profile, including messages from shared policy helpers.
  const { ask } = io, tell = (message: string) => io.tell(profileGuidance(message, profile)), config = service.ctx.config;
  const existing = await exists(join(root, "wallet"));
  let review = existing ? await service.review() : undefined;
  let reviewedActivation = review?.activationDigest;
  if (review) {
    tell(`Existing wallet: ${review.wallet.account}. Setup will keep this account and its history.`);
    if (review.wallet.policy.configured) {
      const disabled = !review.wallet.policy.enabled || await service.signingDisabled();
      const expired = spendPolicyExpired(review.wallet.policy.limits);
      const defaultAction = disabled || expired ? "2" : "1";
      if (expired) tell("The wallet policy has expired. Choose 2 and rebuild permissions without a deadline, or use wallet policy configure to change only the deadline. Saving the renewed policy enables signing.");
      if (disabled) tell("Signing is disabled. Choose 2 to finish setup.");
      else if (!expired) tell("The existing wallet policy is active.");
      const action = await answer(ask, tell, `1: reconnect app only; 2: review permissions, back up and enable [${defaultAction}]: `, value => {
        const choice = value || defaultAction;
        if (choice === "1") return "connect";
        if (choice === "2") return "policy";
        throw new Error();
      });
      if (action === "connect") return { account: review.wallet.account, configured: true, activated: false };
    }
  }
  let limits, tokens;
  if (review?.wallet.policy.configured && await yesNo(ask, tell, "Keep the current permissions?", !spendPolicyExpired(review.wallet.policy.limits))) {
    if (spendPolicyExpired(review.wallet.policy.limits)) {
      throw new WalletError("policy_expired", "Keeping these permissions would keep the expired deadline. Use wallet policy configure to update it, or rerun setup and rebuild permissions.");
    }
    limits = withoutUnlink(config, review.wallet.policy.limits!);
    if (limits !== review.wallet.policy.limits) tell("Connections are now permanent, so the unlink permission an earlier version saved is left out below. It stays stored, and is never used, until you type ENABLE at the end of setup to save these permissions.");
    if (config.manifest.agentRegistry && !limits.agentRegistry) {
      if (review.wallet.manifest_id === config.manifest.manifestId) {
        const registry = await promptAgentRegistry(config, ask, tell, review.wallet.account);
        if (registry.agentRegistry) limits = withLinkPermission(config, limitsSchema.parse({ ...limits, agentRegistry: registry.agentRegistry }));
        const warning = registry.agentRegistry && linkGasWarning(limits);
        if (warning) tell(warning);
      } else tell(REGISTRY_APPROVAL_HINT);
    } else if (config.manifest.agentRegistry && limits.agentRegistry && !hasLinkPermission(config, limits)) {
      // The approved registry moved to a new proxy: the kept parents stay, but link() is allowed only on the old address.
      if (review.wallet.manifest_id !== config.manifest.manifestId) tell(REGISTRY_APPROVAL_HINT);
      else if (await yesNo(ask, tell, `The Agent Registry is now at ${config.manifest.agentRegistry.proxy.address.toLowerCase()}, and the kept permissions do not allow sending a link there. Add that link permission, keeping the allowed Portal accounts (${limits.agentRegistry.parents.join(", ")}) and every other limit? Connections are permanent.`, true)) {
        limits = withLinkPermission(config, limits);
        const warning = linkGasWarning(limits);
        if (warning) tell(warning);
      }
      else tell("Kept without the new registry's link permission: each link_agent request will need terminal approval.");
    }
    // x402 is asked about when it is off, and when it is on unless the user keeps it: answering no to
    // "Allow paying" there turns it off.
    if (!limits.x402 || !await yesNo(ask, tell, "Keep the current x402 payment permissions?", true)) {
      const x402 = await promptX402(config, limits, ask, tell);
      const { x402: _previous, ...rest } = limits;
      limits = limitsSchema.parse({ ...rest, ...(x402 ? { x402 } : {}) });
    }
    tokens = await Promise.all(Object.keys(limits.tokens).map(token => service.chain.token(token)));
  } else {
    ({ limits, tokens } = await promptPolicy(config, ref => service.chain.token(ref), ask, tell, !review || review.wallet.manifest_id === config.manifest.manifestId, review?.wallet.account));
  }
  const outstanding = review ? await service.agentConsentsRemovedBy(limits) : [];
  if (outstanding.length) tell(`Outstanding consent for ${outstanding.join(", ")} may remain usable until it expires or you run wallet agent-consent revoke.`);
  tell(policySummary(limits, tokens, config.identity.nativeSymbol));
  tell(SAME_USER_LIMIT);
  if (!await yesNo(ask, tell, review ? "Continue with these permissions and create an encrypted backup?" : "Create this wallet DISABLED and make an encrypted backup?")) {
    throw new WalletError("policy_denied", "Setup cancelled; no permissions changed.");
  }
  tell("Save two passwords: ADMINISTRATION authorizes changes; BACKUP RECOVERY decrypts your backup. There is no administration-password reset. Never enter either in chat.");
  const administration = review?.wallet.policy.configured
    ? await io.secret("Existing administration password: ")
    : await io.newSecret("Choose administration password (at least 12 bytes): ");
  try {
    if (!review) {
      await service.store.initialize(limits, administration, activation => { reviewedActivation = activation; });
      review = await service.review();
    } else if (!review.wallet.policy.configured) {
      reviewedActivation = await service.configure(limits, administration, false, digest(review.records), false, [], reviewedActivation);
      review = await service.review();
    } else {
      await service.store.session(s => authorize(s.envelope.policy, administration));
    }
    tell(`Wallet address on ${config.identity.name}: ${review.wallet.account}`);
    const defaultPath = join(homedir(), `incentiv-${profile}-backup-${new Date().toISOString().replace(/[:.]/g, "-")}.json`);
    const out = await answer(ask, tell, `Encrypted backup path [${defaultPath}]: `, value => {
      const chosen = value || defaultPath;
      if (!isAbsolute(chosen)) throw new WalletError("validation_failed", "Use an absolute backup path in an existing directory");
      return resolve(chosen);
    });
    if (await exists(out)) throw new WalletError("validation_failed", "Backup file already exists. Rerun setup with a new filename; existing backups are never overwritten.");
    const recovery = await io.newSecret("Choose a separate backup recovery password (at least 12 bytes): ");
    try {
      if (administration.equals(recovery)) throw new WalletError("policy_denied", "Choose a backup recovery password different from the administration password");
      await backupWallet(config, service.store, out, administration, recovery, limits);
    } finally { recovery.fill(0); }
    tell(`Encrypted backup written, reloaded and verified: ${out}. It contains the reviewed permissions even if you skip activation. Store a copy somewhere separate from this computer; keep both passwords separately.`);
    // Review again after backup. configure compares this journal digest under the wallet lock.
    review = await service.review();
    tell(policySummary(limits, tokens, config.identity.nativeSymbol));
    const single = await yesNo(ask, tell, "Is this the only active copy of this wallet? Disable any source/restored copies before continuing.");
    if (!single || (await ask("Type ENABLE to permit automatic requests within these limits (anything else leaves current permissions unchanged): ")).trim() !== "ENABLE") {
      tell("Activation skipped. New wallets remain disabled. Rerun setup to continue.");
      return { account: review.wallet.account, configured: true, activated: false };
    }
    await service.configure(limits, administration, true, digest(review.records), true, outstanding, reviewedActivation);
    tell(WALLET_CANDIDATE_SIGNING_ENABLED ? "Wallet enabled under the displayed policy. Your AI app may also request approval. No transaction was sent." : "Policy saved; this build's signing gate remains disabled.");
    return { account: review.wallet.account, configured: true, activated: true };
  } finally { administration.fill(0); }
}

export async function runSetup(args: string[], profile = "default") {
  if (args.length) throw new WalletError("validation_failed", "Use incentiv-mcp [--wallet-profile NAME] setup without additional arguments");
  // The server refuses this configuration too; refuse it before any prompt, wallet change or client update.
  const config = loadConfig();
  assertBridgeChainNames(config);
  requireTerminal(); checkRuntime();
  const io: SetupIO = { ask: textPrompt, tell: message => console.error(profileGuidance(message, profile)), secret: secretPrompt, newSecret: confirmedSecret };
  const { ask, tell } = io;
  tell("Incentiv setup — connect your AI app and keep wallet keys on this computer.\nType cancel at a choice or press Ctrl+C to stop. Setup never sends funds.");
  const client = await answer(ask, tell, "Choose app: 1 Codex, 2 Claude Desktop, 3 Cursor, 4 manual [1]: ", value => {
    const clients: Record<string, SetupClient> = { "1": "codex", "2": "claude", "3": "cursor", "4": "manual" };
    if (!clients[value || "1"]) throw new Error();
    return clients[value || "1"];
  });
  const location = walletProfile(profile);
  if (process.env.INCENTIV_ALLOW_FILE_KEY === "1") throw new WalletError("policy_denied", "Guided setup requires OS credential storage. Remove INCENTIV_ALLOW_FILE_KEY and rerun setup; existing wallets are preserved.");
  tell("Checking network identity and OS credential storage…");
  try { await verifyNetwork(config, undefined, "local"); }
  catch (error) { tell("Network check failed. Run incentiv-mcp wallet doctor; fix connectivity before retrying. Never bypass an identity mismatch."); throw error; }
  try { await checkCredentials(); }
  catch { throw new WalletError("wallet_locked", "Unlock your OS credential session and rerun setup. Linux requires an unlocked Secret Service session; see the troubleshooting guide."); }
  tell(`Checks passed. Profile: ${profile}; wallet directory: ${location.root}`);
  const service = new WalletService(new Ctx(config), localWalletStore(config, profile));
  const result = await setupWallet(service, location.root, io, profile);
  await connectClient(client, profile, connectionFor(profile), ask, tell);
  tell(setupNextSteps(result, config.identity.name, profile));
}

export function setupNextSteps(result: { account: string; activated: boolean }, network: string, profile: string) {
  const actions = result.activated && WALLET_CANDIDATE_SIGNING_ENABLED
    ? `3. After securing the backup, fund this address on ${network} within your maximum-holdings limits. Ask for a fresh transfer or swap estimate. The first operation includes deployment if needed.
4. Ask "Send AMOUNT TOKEN to RECIPIENT using a new request ID and check its status." Or ask "Quote a swap, show minimum output and gas, then swap AMOUNT TOKEN_IN to TOKEN_OUT within my policy." Add "pay gas in USDC" if your policy permits it.
5. For a pending result, check the same request ID. Never create a new ID to retry an uncertain send.`
    : `3. This session did not enable signing. Check get_agent_wallet for the current policy and signing status. If the wallet is disabled or the policy expired, run incentiv-mcp setup and choose 2 to review permissions and enable signing. Verify your backup before adding funds.`;
  return profileGuidance(`
Next steps
1. Restart your AI app and ask "Show the Incentiv network status, then my wallet balance."
2. Verify your wallet address is ${result.account}.
${actions}
To stop signing, run incentiv-mcp wallet disable.
Network and bundler checks passed. The connection inside your AI app still needs the first prompt above.
https://github.com/IncentivNetwork/incentiv-mcp#readme`, profile);
}
