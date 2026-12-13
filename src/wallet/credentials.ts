import { timingSafeEqual } from "node:crypto";
import { WalletError } from "./keystore.js";

export interface CredentialStore {
  read(name: string): Promise<Buffer | undefined>;
  /**
   * `wait` lifts the time limit. Wallet creation uses it once the binding file is written: a timeout there would
   * leave a binding without its keystore, which every retry must refuse, although the prompt may yet be answered.
   */
  create(name: string, value: Buffer, options?: { wait?: boolean }): Promise<void>;
  remove(name: string): Promise<void>;
}

/** The subset of `@napi-rs/keyring`'s AsyncEntry used here. */
export interface NativeEntry {
  // 2.1.0 returns Uint8Array or undefined, 2.1.2 declares number[] or null.
  getSecret(signal?: AbortSignal): Promise<Uint8Array | number[] | undefined | null>;
  setSecret(secret: Uint8Array, signal?: AbortSignal): Promise<void>;
  deleteCredential(signal?: AbortSignal): Promise<boolean>;
}

/** The credential service did not answer in time, or an earlier call still waits for it: it exists, but is not answering. */
export class CredentialUnansweredError extends WalletError {
  constructor(detail: string) { super("wallet_locked", detail); }
}

/** Like the Windows permission helper, an unanswered Keychain prompt or locked Secret Service must not hold the wallet lock forever. */
export const CREDENTIAL_TIMEOUT_MS = 20_000;

/** Loaded only by local wallet storage; no import-time native-store access. */
export async function nativeCredentials(service = "io.incentiv.mcp.wallet.v1"): Promise<CredentialStore> {
  try {
    if (!["win32", "darwin", "linux"].includes(process.platform)) throw new Error("Unsupported platform");
    const { AsyncEntry } = await import("@napi-rs/keyring");
    return boundedCredentials(name => new AsyncEntry(service, name, { linux: { store: "secret-service" } }));
  } catch {
    throw new WalletError("wallet_locked", "OS credential storage could not be initialized");
  }
}

// A native call cannot be cancelled once it runs. Until a timed-out call settles, refuse new calls in this
// process so a late write cannot interleave with a later read-check-write of the same credential.
let stalled: Promise<unknown> | undefined;

/** Exported for tests: bounds every native call and keeps a late completion from changing state we reported. */
export function boundedCredentials(entry: (name: string) => NativeEntry, timeoutMs = CREDENTIAL_TIMEOUT_MS): CredentialStore {
  const call = <T>(fn: (signal: AbortSignal) => Promise<T>, late: (value: T) => void = () => {}, wait = false): Promise<T> => {
    if (stalled) return Promise.reject(new CredentialUnansweredError("OS credential storage did not answer an earlier request; approve or dismiss its prompt, unlock it, then retry"));
    const abort = new AbortController();
    const pending = Promise.resolve().then(() => fn(abort.signal));
    if (wait) return pending;
    return new Promise<T>((resolve, reject) => {
      let settled = false;
      const timer = setTimeout(() => {
        settled = true; abort.abort();
        // Two calls started together can both time out; keep refusing until every one of them settles.
        const done = stalled = Promise.all([stalled, pending.then(late, () => {})]).finally(() => { if (stalled === done) stalled = undefined; });
        reject(new CredentialUnansweredError(`OS credential storage did not answer within ${Math.round(timeoutMs / 1000)} seconds; approve or dismiss its prompt, unlock it, then retry`));
      }, timeoutMs);
      pending.then(value => { if (!settled) { settled = true; clearTimeout(timer); resolve(value); } },
        error => { if (!settled) { settled = true; clearTimeout(timer); reject(error); } });
    });
  };
  const protect = async <T>(fn: () => Promise<T>): Promise<T> => {
    try { return await fn(); } catch (error) {
      if (error instanceof WalletError) throw error;
      throw new WalletError("wallet_locked", "OS credential storage is unavailable or locked");
    }
  };
  const readWith = (name: string, wait: boolean) => protect(async () => {
    const bytes = await call(signal => entry(name).getSecret(signal), late => late?.fill(0), wait);
    if (!bytes) return undefined;
    const buffer = Buffer.from(bytes); bytes.fill(0);
    return buffer;
  });
  const read = (name: string) => readWith(name, false);
  return {
    read,
    create: (name, value, { wait = false } = {}) => protect(async () => {
      const existing = await readWith(name, wait);
      if (existing) { existing.fill(0); throw new WalletError("wallet_recovery_required", "Credential already exists; refusing to overwrite it"); }
      // Callers zero `value` when this returns. A native write still running after a timeout must not store those zeros.
      await call(async signal => {
        const copy = Buffer.from(value);
        try { await entry(name).setSecret(copy, signal); } finally { copy.fill(0); }
      }, undefined, wait);
      const committed = await readWith(name, wait);
      try {
        if (!committed || committed.length !== value.length || !timingSafeEqual(committed, value)) throw new Error("Credential write verification failed");
      } finally { committed?.fill(0); }
    }),
    remove: (name) => protect(async () => { await call(signal => entry(name).deleteCredential(signal)); }),
  };
}
