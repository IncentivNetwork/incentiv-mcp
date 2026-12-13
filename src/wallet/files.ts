import { constants, type BigIntStats } from "node:fs";
import { lstat, mkdir, open, readdir, realpath, rename, stat, unlink } from "node:fs/promises";
import { spawn, execFile } from "node:child_process";
import { promisify } from "node:util";
import { basename, dirname, join, resolve } from "node:path";
import { randomUUID } from "node:crypto";
import { setTimeout as delay } from "node:timers/promises";
import { fileURLToPath } from "node:url";
import { WalletError } from "./keystore.js";
import type { Socket } from "node:net";

let windowsWorker: ReturnType<typeof startWindowsWorker> | undefined;

function startWindowsWorker() {
  // Reuse the process, never an ACL result. The script checks each request afresh.
  // Keep normal execution policy and antivirus checks; only public paths cross stdin.
  const child = spawn(join(process.env.SystemRoot ?? "C:\\Windows", "System32", "WindowsPowerShell", "v1.0", "powershell.exe"),
    ["-NoProfile", "-NonInteractive", "-File", fileURLToPath(new URL("./windows-permissions.ps1", import.meta.url))],
    { windowsHide: true, stdio: ["pipe", "pipe", "ignore"] });
  const pending: { resolve: (value: string) => void; reject: (error: Error) => void; timer: NodeJS.Timeout }[] = [];
  const failure = () => new WalletError("wallet_permissions_invalid", "Windows owner-only ACL or reparse-point verification failed");
  let buffer = "", closed = false, idle: NodeJS.Timeout | undefined;
  function stop() {
    if (closed) return;
    closed = true;
    if (windowsWorker === worker) windowsWorker = undefined;
    clearTimeout(idle);
    process.off("exit", stop);
    child.stdin.destroy(); child.stdout.destroy(); child.kill();
    for (const request of pending.splice(0)) { clearTimeout(request.timer); request.reject(failure()); }
  }
  const worker = {
    request(action: string, paths: string[]): Promise<string> {
      return new Promise((resolve, reject) => {
        if (closed) { reject(failure()); return; }
        clearTimeout(idle);
        // This referenced timer also keeps Node alive while a response is outstanding.
        pending.push({ resolve, reject, timer: setTimeout(stop, 20_000) });
        child.stdin.write(JSON.stringify({ action, paths }) + "\n");
      });
    },
  };
  child.stdout.setEncoding("utf8");
  child.stdout.on("data", (chunk: string) => {
    buffer += chunk;
    let end: number;
    while ((end = buffer.indexOf("\n")) >= 0) {
      if (end > 4096 || !pending.length) { stop(); return; }
      const line = buffer.slice(0, end); buffer = buffer.slice(end + 1);
      let response;
      try { response = JSON.parse(line); } catch { stop(); return; }
      if (!response || !(response.ok === false || (response.ok === true && typeof response.value === "string"))) { stop(); return; }
      const request = pending.shift()!;
      clearTimeout(request.timer);
      if (response.ok) request.resolve(response.value); else request.reject(failure());
      if (!pending.length) { idle = setTimeout(stop, 30_000); idle.unref(); }
    }
    if (buffer.length > 4096) stop();
  });
  child.on("error", stop); child.on("close", stop); child.stdin.on("error", stop);
  // Idle helpers must not keep a CLI/test process alive, or survive its normal exit.
  process.once("exit", stop);
  child.unref(); (child.stdin as Socket).unref(); (child.stdout as Socket).unref();
  return worker;
}

function windows(action: string, paths: string[] = []): Promise<string> {
  return (windowsWorker ??= startWindowsWorker()).request(action, paths);
}

export function isMissing(error: unknown): boolean { return (error as NodeJS.ErrnoException)?.code === "ENOENT"; }
export function isExists(error: unknown): boolean { return (error as NodeJS.ErrnoException)?.code === "EEXIST"; }

export async function exists(path: string): Promise<boolean> {
  try { await lstat(path); return true; } catch (error) { if (isMissing(error)) return false; throw error; }
}

async function inspect(path: string): Promise<boolean> {
  const stat = await lstat(path);
  if (stat.isSymbolicLink() || (!stat.isDirectory() && !stat.isFile()) || (stat.isFile() && stat.nlink !== 1)) {
    throw new WalletError("wallet_path_unsafe", "Wallet paths must be ordinary directories and unlinked regular files");
  }
  if (process.platform !== "win32" && (stat.uid !== process.getuid?.() || (stat.mode & 0o777) !== (stat.isDirectory() ? 0o700 : 0o600))) {
    throw new WalletError("wallet_permissions_invalid", "Wallet paths must be owner-only (0700 directories, 0600 files)");
  }
  return stat.isDirectory();
}

export async function verifyPaths(paths: string[]): Promise<void> {
  for (const path of paths) await inspect(path);
  if (process.platform === "win32" && paths.length) await windows("verify", paths);
}

export async function verifyTree(root: string): Promise<void> {
  const paths: string[] = [];
  const temporary = (path: string) => path !== root && /^\.commit-[0-9a-f-]{36}\.tmp$/.test(basename(path));
  async function visit(path: string): Promise<void> {
    let directory: boolean;
    // A lock-free emergency disable can rename its temporary file away after readdir lists it.
    try { directory = await inspect(path); } catch (error) { if (temporary(path) && isMissing(error)) return; throw error; }
    paths.push(path);
    if (directory) for (const name of await readdir(path)) await visit(join(path, name));
  }
  await visit(root);
  if (process.platform !== "win32") return;
  try { await windows("verify", paths); } catch (error) {
    const present = [];
    for (const path of paths) if (!temporary(path) || await exists(path)) present.push(path);
    if (present.length === paths.length) throw error;
    await windows("verify", present);
  }
}

export async function privateDirectory(path: string): Promise<void> {
  if (await exists(path)) {
    await verifyPaths([path]);
    if (!await inspect(path)) throw new WalletError("wallet_path_unsafe", "Expected an ordinary wallet directory");
    return;
  }
  if (process.platform === "win32") await windows("mkdir", [path]);
  else {
    try { await mkdir(path, { mode: 0o700 }); } catch (error) { if (!isExists(error)) throw error; }
    await verifyPaths([path]);
  }
}

export async function prepareRoot(root: string): Promise<void> {
  const parent = dirname(resolve(root));
  const actual = await realpath(parent);
  const normalize = (p: string) => process.platform === "win32" ? p.toLowerCase() : p;
  if (normalize(actual) !== normalize(parent)) throw new WalletError("wallet_path_unsafe", "Wallet parent must not traverse a symbolic link or junction");
  await privateDirectory(root);
}

export async function syncDirectory(path: string): Promise<void> {
  // Windows does not expose directory fsync through Node. File handles are still flushed.
  if (process.platform === "win32") return;
  const handle = await open(path, constants.O_RDONLY | constants.O_DIRECTORY | constants.O_NOFOLLOW);
  try { await handle.sync(); } catch (error) {
    if (!["EINVAL", "ENOTSUP"].includes((error as NodeJS.ErrnoException).code ?? "")) throw error;
  } finally { await handle.close(); }
}

export async function writeNew(path: string, bytes: Buffer | string, { discardOnError = false, verify }: { discardOnError?: boolean; verify?: () => Promise<void> } = {}): Promise<void> {
  const handle = await open(path, constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL | (process.platform === "win32" ? 0 : constants.O_NOFOLLOW), 0o600);
  let created: BigIntStats | undefined;
  try {
    try {
      if (discardOnError) created = await handle.stat({ bigint: true });
      if (process.platform === "win32") await windows("protect", [path]);
      await handle.writeFile(bytes); await handle.sync();
    } finally { await handle.close(); }
    await syncDirectory(dirname(path));
    await verify?.();
  } catch (error) {
    // A sync client may have replaced the destination while verification was in progress.
    if (created) {
      const current = await lstat(path, { bigint: true }).catch(() => undefined);
      if (current?.isFile() && current.dev === created.dev && current.ino === created.ino) {
        await unlink(path).catch(() => {});
      }
    }
    throw error;
  }
}

export async function readPrivate(path: string, maxBytes = 65_536, permissionsChecked = false): Promise<Buffer> {
  if (permissionsChecked) await inspect(path);
  else await verifyPaths([path]);
  const handle = await open(path, constants.O_RDONLY | (process.platform === "win32" ? 0 : constants.O_NOFOLLOW));
  try {
    const stat = await handle.stat();
    if (!stat.isFile() || stat.nlink !== 1 || stat.size > maxBytes) throw new WalletError("wallet_recovery_required", "Invalid wallet file type or size");
    return await handle.readFile();
  } finally { await handle.close(); }
}

/**
 * Reads an encrypted backup the user supplies. A backup is usually copied from another computer, so it
 * keeps whatever owner and permissions the copy gave it; its authenticated encryption, not the file's
 * permissions, protects it. Only a bounded regular file is accepted.
 */
export async function readBackupFile(path: string, maxBytes: number): Promise<Buffer> {
  const invalid = `Backup must be a regular file of at most ${Math.floor(maxBytes / 1_048_576)} MiB`;
  // Checked before opening, since opening a FIFO or device could block or read without end.
  try {
    const found = await stat(path);
    if (!found.isFile() || found.size > maxBytes) throw new WalletError("backup_authentication_failed", invalid);
    // A file can be replaced after stat. A FIFO must not block open on POSIX.
    const handle = await open(path, constants.O_RDONLY | (process.platform === "win32" ? 0 : constants.O_NONBLOCK));
    try {
      const opened = await handle.stat();
      if (!opened.isFile() || opened.size > maxBytes) throw new WalletError("backup_authentication_failed", invalid);
      // Read at most the observed size plus one byte to detect growth without an unbounded read.
      const bytes = Buffer.allocUnsafe(opened.size + 1);
      let offset = 0;
      while (offset < bytes.length) {
        const { bytesRead } = await handle.read(bytes, offset, bytes.length - offset, offset);
        if (bytesRead === 0) break;
        offset += bytesRead;
      }
      if (offset !== opened.size) {
        bytes.fill(0);
        throw new WalletError("backup_authentication_failed", "Backup file size changed while reading");
      }
      return bytes.subarray(0, offset);
    } finally { await handle.close(); }
  } catch (error) {
    const code = (error as NodeJS.ErrnoException).code;
    if (code === "ENOENT" || code === "ENOTDIR") throw new WalletError("backup_authentication_failed", "Backup file not found");
    if (code === "ELOOP") throw new WalletError("backup_authentication_failed", invalid);
    if (code === "EACCES" || code === "EPERM") {
      throw new WalletError("backup_authentication_failed", "Cannot read the backup file. Check that your user has read access");
    }
    throw error;
  }
}

export const MAX_WALLET_JSON_BYTES = 65_536;

export async function readJson(path: string, permissionsChecked = false): Promise<unknown> {
  const bytes = await readPrivate(path, MAX_WALLET_JSON_BYTES, permissionsChecked);
  try { return JSON.parse(bytes.toString("utf8")); } catch {
    throw new WalletError("wallet_recovery_required", "Invalid wallet JSON; original file preserved");
  } finally { bytes.fill(0); }
}

/** Windows file scanners can temporarily block a rename by opening a path without delete sharing. */
export async function renameWalletPath(source: string, destination: string, beforeRetry?: () => Promise<void>): Promise<void> {
  const initialBackoff = 20;
  let renameError: unknown;
  for (let backoff = initialBackoff; ; backoff *= 2) {
    let renaming = false;
    try {
      // The ownership check reads the lock file, which a scanner can hold too, so its sharing errors are retried like the rename's.
      if (backoff > initialBackoff) await beforeRetry?.();
      renaming = true;
      await rename(source, destination);
      return;
    } catch (error) {
      if (renaming) renameError = error;
      const code = (error as NodeJS.ErrnoException).code;
      if (process.platform !== "win32" || (code !== "EPERM" && code !== "EACCES" && code !== "EBUSY")) throw error;
      // Once the budget is spent, report the rename's own failure rather than a sharing error from the last ownership check.
      if (backoff > 320) throw renameError ?? error;
      await delay(backoff);
    }
  }
}

export async function replacePrivate(path: string, content: string | Buffer, {
  checkpoint, beforeRetry,
}: { checkpoint?: (point: string) => Promise<void>; beforeRetry?: () => Promise<void> } = {}): Promise<void> {
  if (await exists(path)) await verifyPaths([path]);
  const temporary = join(dirname(path), `.commit-${randomUUID()}.tmp`);
  await writeNew(temporary, content, { discardOnError: true });
  try {
    await checkpoint?.("temporary_flushed");
    await renameWalletPath(temporary, path, beforeRetry);
  } catch (error) {
    await unlink(temporary).catch(() => {});
    throw error;
  }
  // Until the directory is flushed a crash can bring back the old file, so a failure up to then is not a completed write.
  await checkpoint?.("renamed");
  await syncDirectory(dirname(path));
  try { await checkpoint?.("directory_flushed"); } catch (error) { throw committedError(error); }
}

const committedErrors = new WeakSet<object>();

/** Preserve an error's identity and type when it is raised after the replaced file is durable. */
export function committedError(error: unknown): object {
  const marked = error !== null && typeof error === "object"
    ? error : new Error("The write completed, then a later step failed", { cause: error });
  committedErrors.add(marked);
  return marked;
}

export function isCommittedWriteError(error: unknown): boolean {
  return error !== null && typeof error === "object" && committedErrors.has(error);
}

export const replacePublic = replacePrivate;

export async function removeOwned(path: string): Promise<void> {
  await verifyPaths([path]); await unlink(path); await syncDirectory(dirname(path));
}

let hostPromise: Promise<string> | undefined;
/**
 * Part of every lock and flight owner record, so the value for a machine must never change. Only a success is
 * cached: one slow or failed lookup must not keep every later session from taking the lock.
 */
export function hostIdentity(): Promise<string> {
  const unavailable = () => new WalletError("host_identity_unavailable", "Cannot read this computer's identity, which wallet locks use. No wallet data was changed; retry, and on Linux make sure /etc/machine-id exists");
  return hostPromise ??= (async () => {
    let id: string | undefined;
    try {
      if (process.platform === "win32") id = await windows("host");
      else if (process.platform === "linux") {
        const { readFile } = await import("node:fs/promises");
        // Slim containers often lack /etc/machine-id but keep the D-Bus copy; systemd links the two.
        for (const path of ["/etc/machine-id", "/var/lib/dbus/machine-id"]) {
          id = await readFile(path, "utf8").then(text => text.trim(), error => { if (isMissing(error)) return undefined; throw error; });
          if (id) break;
        }
      } else if (process.platform === "darwin") {
        const { stdout } = await promisify(execFile)("/usr/sbin/ioreg", ["-rd1", "-c", "IOPlatformExpertDevice"], { timeout: 10_000 });
        id = stdout.match(/"IOPlatformUUID"\s*=\s*"([^"]+)"/)?.[1];
      }
    } catch { throw unavailable(); }
    if (!id || id.length > 256) throw unavailable();
    return `${process.platform}:${id}`;
  })().catch(error => { hostPromise = undefined; throw error; });
}
