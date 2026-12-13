import { randomBytes, randomUUID, timingSafeEqual } from "node:crypto";
import { lstat, readdir, rmdir } from "node:fs/promises";
import { join } from "node:path";
import { canonicalJson, parseConfig, type Config } from "../config.js";
import { assertWalletNetwork, NetworkError, verifyWalletSession, type NetworkScope } from "../network.js";
import { walletProfile } from "../wallet-profile.js";
import { assertImplementationUpgrade } from "../account-upgrade.js";
import { CredentialUnansweredError, nativeCredentials, type CredentialStore } from "./credentials.js";
import { MAX_WALLET_JSON_BYTES, exists, isExists, isMissing, prepareRoot, privateDirectory, readJson, readPrivate, renameWalletPath, replacePublic, syncDirectory, verifyPaths, verifyTree, writeNew } from "./files.js";
import { creationLock } from "./lock.js";
import { authenticateWallet, bindingSchema, generateOwnerKey, manifestApproval, parseEnvelope, publicWallet, sealWallet, unlockWallet, WalletError, type WalletBinding, type WalletEnvelope } from "./keystore.js";
import { replacePrivate, removeOwned } from "./files.js";
import { limitsSchema, newAdministration, type Limits, type Policy } from "./policy.js";
import { digest, Journal, type JournalData } from "./journal.js";
import { orphanRecovery } from "./recovery.js";
import { rpcOutage } from "./outage.js";

/**
 * How a failed wallet session is reported. An RPC outage reached from any wallet call says nothing about storage,
 * so it is rpc_unavailable; an error of any other kind may mean damaged storage, whose evidence is preserved. It is
 * kept as the cause, so a caller that already sent something can tell a failed system call from damaged storage.
 */
function sessionFailure(error: unknown, message: string): never {
  const outage = rpcOutage(error);
  if (outage !== error || error instanceof WalletError || error instanceof NetworkError) throw outage;
  throw new WalletError("wallet_recovery_required", message, { cause: error });
}

// Each policy save reseals the authenticated envelope with a fresh nonce.
export const activationDigest = (envelope: WalletEnvelope, marker?: string) =>
  digest({ nonce: envelope.cipher.nonce, marker: marker ?? null });

export interface WalletSession {
  directory: string;
  envelope: WalletEnvelope;
  wrappingKey: Buffer;
  assertOwned: () => Promise<void>;
  disabled: () => Promise<boolean>;
  savePolicy: (policy: Policy, transition?: { journal: Journal; checkpoint: string }) => Promise<void>;
  disableDigest: () => Promise<string | undefined>;
  clearDisabled: (reviewed: string) => Promise<void>;
  checkpoint?: (point: string) => Promise<void>;
}
export interface RestoreSnapshot { envelope: WalletEnvelope; wrappingKey: Buffer; initialize: (directory: string, key: Buffer, envelope: WalletEnvelope) => Promise<void> }

const ANCHOR = "wallet-binding-v1";
export const credentialNames = (binding: WalletBinding) => ({
  pending: `pending:${binding.walletId}:${binding.creationToken}`,
  committed: `wallet:${binding.walletId}:${binding.creationToken}`,
});

export interface StorageDependencies {
  // Internal dependency injection for isolated tests; not an environment/MCP option.
  root: string;
  credentials: () => Promise<CredentialStore>;
  verify: typeof verifyWalletSession;
  allowFileKey: boolean;
  lockTimeoutMs?: number;
  checkpoint?: (point: string) => Promise<void>;
}

export function localWalletStore(config: Config, profile = "default"): WalletStore {
  const location = walletProfile(profile);
  return new WalletStore(config, {
    root: location.root, credentials: () => nativeCredentials(location.credentialService),
    verify: verifyWalletSession, allowFileKey: process.env.INCENTIV_ALLOW_FILE_KEY === "1",
  });
}

/** Check the serialized envelope before committing any creation evidence or replacing a usable wallet. */
function walletJson(envelope: WalletEnvelope): string {
  const json = canonicalJson(envelope);
  if (Buffer.byteLength(json) > MAX_WALLET_JSON_BYTES) {
    throw new WalletError("validation_failed", "The wallet exceeds 64 KiB. Reduce the policy size and retry.");
  }
  return json;
}

/** Exercise the same parse and authentication path as a reload before publishing the bytes. */
function verifiedWalletJson(config: Config, envelope: WalletEnvelope, wrappingKey: Buffer) {
  const json = walletJson(envelope);
  authenticateWallet(config, parseEnvelope(JSON.parse(json)), wrappingKey);
  return json;
}

/** A portable policy must still fit after restore into either storage mode and subsequent disable.
 * Both boolean flags are longest when false. The UUID and resealed cipher fields have fixed lengths.
 * Keep the actual write check separate so legacy wallets can still be disabled or restored. */
export function assertPortablePolicy(envelope: WalletEnvelope) {
  const { policy } = envelope;
  walletJson({
    ...envelope,
    keyStorage: { ...envelope.keyStorage, kind: "credential-store" },
    policy: policy.configured ? { ...policy, enabled: false, restored: false } : policy,
  });
}

function equalKeys(a: Buffer, b: Buffer): boolean { return a.length === b.length && timingSafeEqual(a, b); }

// The original path remains readable by older clients. A second private copy
// keeps a completed offline stop enforceable if either file is lost before latch.
const stopPaths = (directory: string) => [join(directory, "disabled"), join(directory, "disabled.pending")];

async function publishStop(path: string, id: string) {
  try { await replacePrivate(path, id); }
  catch (error) {
    // A concurrent activation may claim the previous file during permission checks.
    const lostDuringAclCheck = process.platform === "win32" && error instanceof WalletError
      && error.code === "wallet_permissions_invalid" && !await exists(path);
    if (!isMissing(error) && !lostDuringAclCheck) throw error;
    await replacePrivate(path, id);
  }
}

// An open destination can block replacement on Windows. Give the other path
// its own chance to invalidate a prior review, but report partial failure.
async function publishStops(directory: string, id: string) {
  let failure: unknown;
  for (const path of stopPaths(directory)) {
    try { await publishStop(path, id); }
    catch (error) { failure ??= error; }
  }
  if (failure) throw failure;
}

// Each disable from this version writes a fresh UUID. Older clients and restore
// write fixed text, which can come back with the same identity after a loss.
const UNIQUE_STOP = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const markerIdentity = (content: Buffer) => digest(content.toString("hex"));

async function readMarker(path: string) {
  // A replacement between open and fstat leaves the old handle with zero links.
  // Reopen with all the same type, link, size and ACL checks. A burst of
  // disables can replace the file again, so allow a few attempts.
  for (let attempt = 1; ; attempt++) {
    try { return await readPrivate(path); }
    catch (error) {
      if (attempt >= 5 || !(error instanceof WalletError && error.code === "wallet_recovery_required")) throw error;
    }
  }
}

async function readStops(paths: string[]) {
  const contents = await Promise.all(paths.map(async path => await exists(path) ? readMarker(path) : null));
  const ids = contents.map(content => content === null ? null : markerIdentity(content));
  return {
    ids, identity: ids.some(id => id !== null) ? digest(ids) : undefined,
    fixed: contents.map(content => content !== null && !UNIQUE_STOP.test(content.toString())),
  };
}

// An interrupted claim must stay visible to automated clients that can
// enable a disabled policy only when there are no emergency stops.
const claimedStop = (directory: string) => join(directory, "disabled.claimed");

async function recoverClaim(s: WalletSession, path: string) {
  const claimed = claimedStop(s.directory);
  if (!await exists(claimed)) return false;
  await s.assertOwned();
  // Restore the primary marker for older clients without replacing a newer stop.
  await writeNew(path, randomUUID()).catch(error => { if (!isExists(error)) throw error; });
  await removeOwned(claimed);
  return true;
}

// Fixed text can recur after a loss. Reissue only those files, after saving
// a disabled policy so a crash while claiming the only marker is safe.
async function observeStops(s: WalletSession) {
  const paths = stopPaths(s.directory);
  const recovered = await recoverClaim(s, paths[0]);
  const stops = await readStops(paths);
  if (!stops.fixed.some(Boolean)) return stops.identity ?? (recovered ? digest({ unrecorded: randomUUID() }) : undefined);
  const id = randomUUID();
  try {
    await s.savePolicy({ ...s.envelope.policy, enabled: false });
    for (const [i, path] of paths.entries()) {
      const expected = stops.ids[i];
      if (expected !== null && stops.fixed[i]) {
        await claimStop(s.directory, path, expected, s.assertOwned, id);
        stops.ids[i] = markerIdentity(Buffer.from(id));
      }
    }
  } catch {
    // No activation can match an interrupted or superseded reissue.
    return digest({ unrecorded: randomUUID() });
  }
  // A subsequent loss must not erase this observation. Never adopt a new
  // disable that arrived during reissue into the pending review.
  return digest(stops.ids);
}

// If a marker cannot be read, invalidate outstanding reviews before reporting
// the error. Never treat damaged evidence as permission to continue.
async function readStopEvidence<T>(s: WalletSession, read: () => Promise<T>): Promise<T> {
  try { return await read(); }
  catch (error) {
    // Report the read error even if this write fails too. Both refuse the call.
    await s.savePolicy({ ...s.envelope.policy, enabled: false }).catch(() => undefined);
    throw error;
  }
}

// A disabled flag alone cannot distinguish two stops. Remember which exact
// marker set this disabled envelope has already recorded. Losing or damaging
// the receipt only forces another reseal, which then overwrites it. It never
// authorizes activation or marker removal.
export async function recordStop(s: WalletSession, marker: string) {
  const policy = s.envelope.policy;
  if (!policy.enabled) {
    const recorded = await readPrivate(join(s.directory, "disabled.observed"))
      .then(receipt => receipt.toString() === activationDigest(s.envelope, marker), () => false);
    if (recorded) return;
  }
  await s.savePolicy({ ...policy, enabled: false });
  await rememberStop(s, marker);
}

export async function rememberStop(s: WalletSession, marker: string) {
  if (s.envelope.policy.enabled) throw new WalletError("wallet_locked", "Cannot record a stop against an enabled policy");
  await s.assertOwned();
  await replacePrivate(join(s.directory, "disabled.observed"), activationDigest(s.envelope, marker), { beforeRetry: s.assertOwned });
}

const stopChanged = () => new WalletError("approval_required", "Wallet disabled again. Review permissions before re-enabling");

// Both clearing and upgrading a marker require a disabled policy. Claim the
// file first, then compare its contents. Create a replacement exclusively so
// a concurrent disable keeps ownership of the live path.
async function claimStop(directory: string, path: string, expected: string, assertOwned: () => Promise<void>, replacement?: string) {
  await assertOwned();
  const claimed = claimedStop(directory);
  await renameWalletPath(path, claimed, assertOwned);
  let matches = false;
  try { matches = markerIdentity(await readPrivate(claimed)) === expected; }
  finally {
    const id = matches ? replacement : randomUUID();
    if (id !== undefined) {
      // If creation fails, leave the claim for recovery. A fallback rename
      // onto the live path could overwrite a disable published in between.
      await writeNew(path, id).catch(error => {
        if (isExists(error)) throw stopChanged();
        throw error;
      });
    }
    await removeOwned(claimed);
  }
  if (!matches) throw stopChanged();
}

async function clearStops(directory: string, paths: string[], reviewed: string, assertOwned: () => Promise<void>) {
  const { ids, identity } = await readStops(paths);
  if (identity !== reviewed) throw stopChanged();
  for (const [i, path] of paths.entries()) {
    const expected = ids[i];
    if (expected !== null) await claimStop(directory, path, expected, assertOwned);
  }
}

/** No filesystem/credential access until explicitly called; never returns secret material. */
export class WalletStore {
  private readonly config: Config;
  constructor(config: Config, private readonly deps: StorageDependencies) { this.config = parseConfig(config); }

  async createOrLoad() {
    try { return await this.run(); } catch (error) {
      sessionFailure(error, "Wallet storage operation failed; existing evidence was preserved");
    }
  }

  async initialize(limits: Limits, passphrase: Buffer, onCreated?: (activation: ReturnType<typeof activationDigest>) => void) {
    const policy: Policy = { schemaVersion: 1, configured: true, enabled: false, limits: limitsSchema.parse(limits), administration: await newAdministration(passphrase) };
    try {
      return await this.run(async s => {
        // Setup has never reviewed a marker on a newly created wallet.
        onCreated?.(activationDigest(s.envelope));
        return publicWallet(s.envelope);
      }, undefined, undefined, policy);
    } catch (error) {
      sessionFailure(error, "Initialization failed; creation evidence was preserved");
    }
  }

  /** The same wallet storage under another configuration, for reviewed CLI transitions. */
  withConfig(config: Config) { return new WalletStore(config, this.deps); }

  reviewOrphan() { return orphanRecovery(this.deps); }
  recoverOrphan(passphrase: Buffer, reviewedDigest: string) { return orphanRecovery(this.deps, { passphrase, reviewedDigest }); }

  async session<T>(work: (session: WalletSession) => Promise<T>): Promise<T> {
    if (!await exists(join(this.deps.root, "wallet"))) throw new WalletError("keystore_missing", "Create or restore the wallet first");
    try { return await this.run(work) as T; } catch (error) {
      sessionFailure(error, "Wallet operation failed; existing evidence was preserved");
    }
  }

  /** CLI-only transition: verify the proposed network before unlocking under the old approved manifest. */
  async capabilitySession<T>(previous: Config, proposed: Config, work: (session: WalletSession) => Promise<T>): Promise<T> {
    const prior = parseConfig(previous);
    if (canonicalJson(parseConfig(proposed)) !== canonicalJson(this.config)) throw new WalletError("policy_denied", "Proposed configuration does not match the active configuration");
    if (canonicalJson(prior.identity) !== canonicalJson(this.config.identity)) throw new NetworkError("wallet_network_mismatch", "Capability approval cannot change the wallet network identity");
    if (!await exists(join(this.deps.root, "wallet"))) throw new WalletError("keystore_missing", "Create or restore the wallet first");
    try { return await this.run(work, undefined, prior) as T; } catch (error) {
      sessionFailure(error, "Capability approval failed; existing evidence was preserved");
    }
  }

  /** CLI-only, exact reviewed implementation transition; ordinary sessions remain strict. */
  async implementationSession<T>(previous: Config, proposed: Config, work: (session: WalletSession) => Promise<T>): Promise<T> {
    assertImplementationUpgrade(previous, proposed);
    if (canonicalJson(parseConfig(proposed)) !== canonicalJson(this.config)) throw new WalletError("policy_denied", "Proposed configuration does not match the active configuration");
    if (!await exists(join(this.deps.root, "wallet.binding.json"))) throw new WalletError("keystore_missing", "Create or restore the wallet first");
    try { return await this.run(work, undefined, parseConfig(previous), undefined, "local") as T; } catch (error) {
      sessionFailure(error, "Implementation upgrade failed; existing evidence was preserved");
    }
  }

  async disable(): Promise<void> {
    const directory = join(this.deps.root, "wallet");
    if (!await exists(directory)) throw new WalletError("keystore_missing", "No wallet exists");
    // Only inspect the directories we traverse and the destinations we replace.
    // A journal commit or lock release can remove unrelated entries during a tree walk.
    await verifyPaths([this.deps.root, directory]);
    await publishStops(directory, randomUUID());
  }

  async restore(snapshot: RestoreSnapshot) {
    authenticateWallet(this.config, snapshot.envelope, snapshot.wrappingKey);
    try { return await this.run(undefined, snapshot); } catch (error) {
      sessionFailure(error, "Restore failed; recovery evidence was preserved");
    }
  }

  private async run<T>(work?: (session: WalletSession) => Promise<T>, restoring?: RestoreSnapshot, previous?: Config, initialPolicy?: Extract<Policy, { configured: true }>, transitionScope: NetworkScope = "capability"): Promise<T | ReturnType<typeof publicWallet>> {
    const { root } = this.deps;
    await prepareRoot(root);
    const lock = await creationLock(root, this.deps.lockTimeoutMs);
    let credentials: CredentialStore | undefined;
    const getCredentials = async () => credentials ??= await this.deps.credentials();
    const checkpoint = async (point: string) => {
      await this.deps.checkpoint?.(point);
      await lock.assertOwned();
    };
    const target = join(root, "wallet");
    const bindingFile = join(root, "wallet.binding.json");
    try {
      await verifyTree(root);
      if (restoring) await this.discardInterruptedRestore(restoring.envelope.walletId, getCredentials, checkpoint);
      const names = await readdir(root);
      if ((restoring || initialPolicy) && names.some(name => name !== "wallet.create.lock")) throw new WalletError("wallet_recovery_required", "Initialization/restore refuses to overwrite existing wallet evidence");
      if (names.some((name) => !["wallet", "wallet.binding.json", "wallet.commit.json", "wallet.create.lock"].includes(name) && !/^wallet\.tmp-[0-9a-f-]{36}$/.test(name))) {
        throw new WalletError("wallet_recovery_required", "Unexpected wallet-root artifacts; refusing to create or overwrite a wallet");
      }
      let binding: WalletBinding;
      if (await exists(bindingFile)) {
        const parsed = bindingSchema.safeParse(await readJson(bindingFile, true));
        if (!parsed.success) throw new WalletError("wallet_recovery_required", "Wallet binding is incomplete or unsupported");
        binding = parsed.data;
      } else {
        if (previous) throw new WalletError("keystore_missing", "Configuration transitions require an existing wallet binding");
        if (names.some((name) => name !== "wallet.create.lock")) throw new WalletError("wallet_recovery_required", "Wallet artifacts exist without a creation binding");
        // An OS anchor survives loss of the entire filesystem tree. It is never
        // automatically deleted, so a missing keystore cannot become a new key.
        let anchor: Buffer | undefined;
        try { anchor = await (await getCredentials()).read(ANCHOR); }
        catch (error) {
          // Explicit file mode can run without an available credential service.
          // It must still honor an OS binding whenever that service is readable.
          // A prompt left unanswered means the service exists, so it is not a reason to skip the binding check.
          if (!this.deps.allowFileKey || !(error instanceof WalletError) || error.code !== "wallet_locked" || error instanceof CredentialUnansweredError) throw error;
        }
        if (anchor) { anchor.fill(0); throw new WalletError("wallet_recovery_required", "OS wallet binding exists without its filesystem artifacts"); }
        await this.deps.verify(this.config);
        await checkpoint("network_verified");
        binding = { schemaVersion: 1, walletId: restoring?.envelope.walletId ?? randomUUID(), creationToken: lock.token, storage: this.deps.allowFileKey ? "file" : "credential-store" };
        if (initialPolicy) binding.recovery = { protocol: 1, administration: initialPolicy.administration };
        const wrappingKey = randomBytes(32);
        try {
          const ownerKey = restoring ? unlockWallet(this.config, restoring.envelope, restoring.wrappingKey) : generateOwnerKey();
          const policy: Policy | undefined = restoring?.envelope.policy.configured ? { ...restoring.envelope.policy, enabled: false, restored: true } : initialPolicy;
          let envelope: WalletEnvelope;
          try {
            envelope = sealWallet(this.config, binding, ownerKey, wrappingKey, policy, restoring ? manifestApproval(restoring.envelope) : undefined);
          } finally { ownerKey.fill(0); }
          if (initialPolicy) assertPortablePolicy(envelope);
          const json = verifiedWalletJson(this.config, envelope, wrappingKey);
          await writeNew(bindingFile, canonicalJson(binding));
          await checkpoint("binding_written");
          if (binding.storage === "credential-store") {
            const bytes = Buffer.from(canonicalJson(binding));
            try { await (await getCredentials()).create(ANCHOR, bytes, { wait: true }); } finally { bytes.fill(0); }
            await checkpoint("credential_anchor_written");
          }
          const staging = join(root, `wallet.tmp-${binding.walletId}`);
          if (binding.storage === "credential-store") {
            await (await getCredentials()).create(credentialNames(binding).pending, wrappingKey, { wait: true });
            await checkpoint("pending_credential_written");
          }
          await privateDirectory(staging); await syncDirectory(root);
          await checkpoint("staging_created");
          if (binding.storage === "file") {
            await writeNew(join(staging, "master.key"), wrappingKey);
            await checkpoint("file_key_written");
          }
          // A staged keystore can be resumed without the backup. Persist its stop
          // and authenticated history first so a restart never loses that history.
          if (restoring) {
            await privateDirectory(join(staging, "operations")); await syncDirectory(staging);
            await checkpoint("restore_operations_created");
            await writeNew(join(staging, "disabled"), "Restored wallet: single-active-instance acknowledgement required\n");
            await checkpoint("restore_stop_written");
            await restoring.initialize(staging, wrappingKey, envelope);
            await checkpoint("restore_history_written");
          }
          await writeNew(join(staging, "wallet.json"), json);
          await checkpoint("keystore_written");
          if (!restoring) { await privateDirectory(join(staging, "operations")); await syncDirectory(staging); }
          await checkpoint("operations_created");
        } finally { wrappingKey.fill(0); }
      }
      if (binding.storage === "file" && !this.deps.allowFileKey) throw new WalletError("file_key_not_allowed", "File-key storage requires INCENTIV_ALLOW_FILE_KEY=1 on every load");
      if (!binding.recovery && await exists(join(root, "wallet.commit.json"))) throw new WalletError("wallet_recovery_required", "Unexpected creation commit evidence");
      const staging = join(root, `wallet.tmp-${binding.walletId}`);
      if ((await readdir(root)).some((name) => name.startsWith("wallet.tmp-") && name !== `wallet.tmp-${binding.walletId}`)) {
        throw new WalletError("wallet_recovery_required", "Multiple creation artifacts require explicit recovery");
      }
      const committed = await exists(target);
      if (committed && await exists(staging)) throw new WalletError("wallet_recovery_required", "Both staged and committed wallets exist");
      const directory = committed ? target : staging;
      if (!await exists(directory) || !await exists(join(directory, "wallet.json"))) {
        throw new WalletError("keystore_missing", `Wallet binding exists but its keystore is missing; refusing to regenerate it${binding.recovery ? "" : ". An interrupted restore can be retried with wallet restore"}`);
      }
      await verifyTree(directory);
      if (committed && !await exists(join(directory, "operations"))) throw new WalletError("wallet_recovery_required", "Committed wallet is incomplete");
      if (committed) await privateDirectory(join(directory, "operations"));
      const envelope = parseEnvelope(await readJson(join(directory, "wallet.json"), true));
      if (envelope.walletId !== binding.walletId || envelope.keyStorage.creationToken !== binding.creationToken || envelope.keyStorage.kind !== binding.storage) {
        throw new WalletError("wallet_recovery_required", "Wallet and creation binding do not match");
      }
      // Never obtain a wrapping key before network/manifest verification.
      let authenticationConfig = previous && envelope.approvedCapabilityManifestId === previous.manifest.manifestId ? previous : this.config;
      if (previous) {
        // A transition starts from the reviewed previous manifest, from the proposed one, or from older
        // registry pins over the reviewed registry-free manifest.
        if (authenticationConfig === this.config && envelope.approvedCapabilityManifestId !== this.config.manifest.manifestId && envelope.registryFreeManifestId !== previous.manifest.manifestId) throw new NetworkError("capability_manifest_unapproved", "The wallet's approved manifest is not the reviewed previous manifest. Review it with wallet capabilities approve in your local terminal");
        assertWalletNetwork(authenticationConfig, envelope);
        await this.deps.verify(this.config, undefined, transitionScope);
      } else await this.deps.verify(this.config, envelope);
      const key = await this.wrappingKey(binding, directory, committed, binding.storage === "credential-store" ? await getCredentials() : undefined);
      try {
        authenticateWallet(authenticationConfig, envelope, key);
        await checkpoint("wallet_authenticated");
        if (binding.recovery) {
          const commitFile = join(root, "wallet.commit.json"), content = canonicalJson(binding);
          // This immutable barrier is durable BEFORE the account can be committed or displayed.
          if (await exists(commitFile)) {
            if (canonicalJson(await readJson(commitFile)) !== content) throw new WalletError("wallet_recovery_required", "Creation commit barrier disagrees with binding");
          } else {
            if (committed) throw new WalletError("wallet_recovery_required", "Creation commit barrier is missing");
            await writeNew(commitFile, content);
          }
          if (binding.storage === "credential-store") {
            const store = await getCredentials(), name = `commit:${binding.walletId}:${binding.creationToken}`;
            const marker = await store.read(name);
            try {
              if (marker && marker.toString("utf8") !== content) throw new WalletError("wallet_recovery_required", "OS creation commit barrier disagrees with binding");
              if (!marker) {
                if (committed) throw new WalletError("wallet_recovery_required", "OS creation commit barrier is missing");
                await store.create(name, Buffer.from(content));
              }
            } finally { marker?.fill(0); }
          }
          await checkpoint("creation_commit_barrier_written");
          if (!committed && envelope.policy.configured) {
            await privateDirectory(join(directory, "operations"));
            const path = join(directory, "operations", "journal.json");
            if (!await exists(path)) {
              const data: JournalData = { schemaVersion: 1, walletId: envelope.walletId, networkId: envelope.networkIdentity.networkId, manifestId: envelope.approvedCapabilityManifestId, sequence: 0, records: [] };
              await writeNew(path, canonicalJson({ data, mac: Journal.mac({ envelope, wrappingKey: key } as WalletSession, data) }));
            }
          }
        }
        if (!committed) {
          // Older releases could leave a restored keystore without its journal.
          if (!restoring && envelope.policy.configured && !binding.recovery) {
            await Journal.open({ directory, envelope, wrappingKey: key } as WalletSession);
          }
          await privateDirectory(join(directory, "operations")); await syncDirectory(directory);
          const assertUncommitted = async () => {
            await lock.assertOwned();
            if (await exists(target)) throw new WalletError("wallet_recovery_required", "Refusing to overwrite an existing wallet");
          };
          await assertUncommitted();
          await renameWalletPath(staging, target, assertUncommitted); await syncDirectory(root);
          await checkpoint("wallet_committed");
        }
        if (binding.storage === "credential-store") {
          const store = await getCredentials();
          const name = credentialNames(binding);
          const existing = await store.read(name.committed);
          try {
            if (existing && !equalKeys(existing, key)) throw new WalletError("wallet_recovery_required", "Pending and committed credentials disagree");
            if (!existing) await store.create(name.committed, key);
          } finally { existing?.fill(0); }
          await checkpoint("credential_promoted");
          const reloaded = await store.read(name.committed);
          try {
            if (!reloaded || !equalKeys(reloaded, key)) throw new WalletError("wrapping_key_missing", "Committed credential could not be verified");
            authenticateWallet(authenticationConfig, parseEnvelope(await readJson(join(target, "wallet.json"), true)), reloaded);
          } finally { reloaded?.fill(0); }
          await checkpoint("committed_wallet_verified");
          await store.remove(name.pending);
          await checkpoint("pending_credential_removed");
        } else {
          const reloaded = await readPrivate(join(target, "master.key"), 32, true);
          try { authenticateWallet(authenticationConfig, parseEnvelope(await readJson(join(target, "wallet.json"), true)), reloaded); }
          finally { reloaded.fill(0); }
          await checkpoint("committed_wallet_verified");
        }
        const result = publicWallet(envelope);
        await replacePublic(join(target, "public.json"), canonicalJson(result), { beforeRetry: lock.assertOwned });
        await checkpoint("public_cache_written");
        if (work) {
          const stops = stopPaths(target);
          const session: WalletSession = {
            directory: target, envelope, wrappingKey: key, assertOwned: lock.assertOwned, checkpoint,
            disabled: async () => await exists(stops[0]) || await exists(stops[1]) || await exists(claimedStop(target)),
            savePolicy: async (policy, transition) => {
              await lock.assertOwned();
              // Older activations could fill all 64 KiB. Changing true to false needs
              // one more byte. Only the redundant false flag may be omitted, never
              // the acknowledgement requirement on a restored wallet.
              if (session.envelope.policy.enabled && policy.configured && !policy.enabled &&
                  policy.restored === false && Buffer.byteLength(canonicalJson(session.envelope)) === MAX_WALLET_JSON_BYTES) {
                const { restored: _restored, ...disabled } = policy;
                policy = disabled;
              }
              const owner = unlockWallet(authenticationConfig, session.envelope, key);
              let updated: WalletEnvelope;
              try {
                updated = sealWallet(this.config, binding, owner, key, policy, previous ? undefined : manifestApproval(session.envelope));
              } finally { owner.fill(0); }
              if (updated.account !== session.envelope.account || updated.owner !== session.envelope.owner || updated.walletId !== session.envelope.walletId) throw new WalletError("wallet_recovery_required", "Wallet update would change its owner or account");
              const json = verifiedWalletJson(this.config, updated, key);
              if (transition) {
                // The exact target was checked above, before committing lineage or cancelling any pending reviews.
                // A configured legacy wallet must still be able to approve a release before its limits can be edited,
                // so only a newly chosen policy must also be portable. configure and backup enforce portability later.
                if (!session.envelope.policy.configured) assertPortablePolicy(updated);
                await transition.journal.save();
                await checkpoint(transition.checkpoint);
                await lock.assertOwned();
              }
              await replacePrivate(join(target, "wallet.json"), json, { beforeRetry: lock.assertOwned });
              authenticateWallet(this.config, parseEnvelope(await readJson(join(target, "wallet.json"))), key);
              session.envelope = updated;
              authenticationConfig = this.config;
            },
            disableDigest: () => readStopEvidence(session, () => observeStops(session)),
            clearDisabled: async reviewed => {
              if (session.envelope.policy.enabled) throw new WalletError("wallet_locked", "Disable the policy before clearing its marker");
              await clearStops(target, stops, reviewed, lock.assertOwned);
            },
          };
          return await work(session);
        }
        return result;
      } finally { key.fill(0); }
    } finally { await lock.release(); }
  }

  /**
   * Only retry an interrupted restore for the wallet identified by its binding.
   * Discard its keyless staging under the creation lock. Anything committed, commit evidence, an
   * initialization with orphan recovery, any staged keystore or an unknown file leaves every artifact in place. Only
   * named files and empty directories are removed, and the emptied staging directory goes after the binding, so an
   * interruption here leaves a state the next retry discards again.
   */
  private async discardInterruptedRestore(walletId: string, getCredentials: () => Promise<CredentialStore>, checkpoint: (point: string) => Promise<void>) {
    const { root } = this.deps, bindingFile = join(root, "wallet.binding.json");
    if (!await exists(bindingFile)) {
      // The binding is written before the staging directory, so an empty staging directory without a binding is the
      // last step of an interrupted discard. It holds nothing.
      const names = (await readdir(root)).filter(name => name !== "wallet.create.lock");
      const staging = names.length === 1 && /^wallet\.tmp-[0-9a-f-]{36}$/.test(names[0]!) ? join(root, names[0]!) : undefined;
      if (staging && (await lstat(staging)).isDirectory() && !(await readdir(staging)).length) { await rmdir(staging); await syncDirectory(root); }
      return;
    }
    const parsed = bindingSchema.safeParse(await readJson(bindingFile, true));
    if (!parsed.success || parsed.data.recovery || parsed.data.walletId !== walletId) return;
    const binding = parsed.data, stagingName = `wallet.tmp-${binding.walletId}`, staging = join(root, stagingName);
    if ((await readdir(root)).some(name => !["wallet.binding.json", "wallet.create.lock", stagingName].includes(name))) return;
    if (binding.storage === "file" && !this.deps.allowFileKey) return;
    // A committed file-mode wallet leaves no other evidence, so a file binding without its staging may be a committed
    // wallet whose directory is missing. It is never discarded.
    if (binding.storage === "file" && !await exists(staging)) {
      throw new WalletError("wallet_recovery_required", "A file-mode wallet binding exists without its committed or staged wallet and is kept, since a committed wallet whose wallet subdirectory is missing looks the same. Put that subdirectory back or, if this profile never committed a wallet, move wallet.binding.json out of the profile's wallet folder and run wallet restore again");
    }
    // verifyTree accepts both regular files and directories. Check their roles before removing
    // any credential or file, including when an unexpected directory has a familiar name.
    const staged = await exists(staging) ? await readdir(staging, { withFileTypes: true }) : [];
    if (staged.some(entry => entry.name === "operations" ? !entry.isDirectory() : !entry.isFile())) return;
    const files = staged.map(entry => entry.name);
    // The keystore is staged after the stop and history, so a staged keystore is a complete restore. Its history may
    // be newer than the backup in hand, so finishing it is the only safe path.
    if (files.includes("wallet.json")) {
      if (!await exists(join(staging, "operations", "journal.json"))) return;
      // Only point at create_agent_wallet when it can commit this keystore, not a truncated or foreign one.
      try {
        const envelope = parseEnvelope(await readJson(join(staging, "wallet.json"), true));
        if (envelope.walletId !== binding.walletId || envelope.keyStorage.creationToken !== binding.creationToken || envelope.keyStorage.kind !== binding.storage) return;
      } catch { return; }
      throw new WalletError("wallet_recovery_required", "An interrupted restore already staged this wallet with its history; call create_agent_wallet to finish it instead of restoring again");
    }
    const allowed = ["disabled", "operations", ...binding.storage === "file" ? ["master.key"] : []];
    if (files.some(name => !allowed.includes(name))) return;
    const operations = files.includes("operations") ? await readdir(join(staging, "operations"), { withFileTypes: true }) : [];
    if (operations.some(entry => entry.name !== "journal.json" || !entry.isFile())) return;
    let credentials: CredentialStore | undefined, anchored = false;
    if (binding.storage === "credential-store") {
      credentials = await getCredentials();
      for (const name of [credentialNames(binding).committed, `commit:${binding.walletId}:${binding.creationToken}`]) {
        const marker = await credentials.read(name);
        if (marker) { marker.fill(0); return; }
      }
      const anchor = await credentials.read(ANCHOR);
      try { if (anchor && anchor.toString("utf8") !== canonicalJson(binding)) return; }
      finally { anchored = !!anchor; anchor?.fill(0); }
    }
    await checkpoint("interrupted_restore_found");
    if (credentials) {
      const pending = await credentials.read(credentialNames(binding).pending);
      if (pending) { pending.fill(0); await credentials.remove(credentialNames(binding).pending); }
    }
    await checkpoint("interrupted_restore_credential_removed");
    for (const name of ["disabled", "master.key"]) if (files.includes(name)) await removeOwned(join(staging, name));
    for (const entry of operations) await removeOwned(join(staging, "operations", entry.name));
    if (files.includes("operations")) { await rmdir(join(staging, "operations")); await syncDirectory(staging); }
    await checkpoint("interrupted_restore_staging_emptied");
    if (credentials && anchored) await credentials.remove(ANCHOR);
    await checkpoint("interrupted_restore_anchor_removed");
    // A file binding without its staging is kept, so the empty staging directory outlives the binding.
    await removeOwned(bindingFile); await syncDirectory(root);
    await checkpoint("interrupted_restore_binding_removed");
    if (await exists(staging)) { await rmdir(staging); await syncDirectory(root); }
  }

  private async wrappingKey(binding: WalletBinding, directory: string, committed: boolean, store?: CredentialStore): Promise<Buffer> {
    if (binding.storage === "file") {
      try {
        const bytes = await readPrivate(join(directory, "master.key"), 32, true);
        if (bytes.length !== 32) { bytes.fill(0); throw new WalletError("wrapping_key_invalid", "Invalid file wrapping key length"); }
        return bytes;
      } catch (error) {
        if (isMissing(error)) throw new WalletError("wrapping_key_missing", "File wrapping key is missing; refusing to replace it");
        throw error;
      }
    }
    if (await exists(join(directory, "master.key"))) throw new WalletError("wallet_recovery_required", "Unexpected file key in an OS-backed wallet");
    const anchor = await store!.read(ANCHOR);
    try {
      if (!anchor || anchor.toString("utf8") !== canonicalJson(binding)) throw new WalletError("wallet_recovery_required", "OS and filesystem wallet bindings disagree");
    } finally { anchor?.fill(0); }
    const names = credentialNames(binding);
    const pending = await store!.read(names.pending);
    let key: Buffer | undefined;
    try {
      key = await store!.read(names.committed);
      if (!committed && key) throw new WalletError("wallet_recovery_required", "Committed credential exists without its committed wallet");
      if (key && pending && !equalKeys(key, pending)) throw new WalletError("wallet_recovery_required", "Pending and committed credentials disagree");
      const selected = key ?? pending;
      if (!selected) throw new WalletError("wrapping_key_missing", "Wallet has no matching wrapping credential");
      if (selected.length !== 32) throw new WalletError("wrapping_key_invalid", "Invalid OS wrapping key length");
      return Buffer.from(selected);
    } finally { key?.fill(0); pending?.fill(0); }
  }
}
