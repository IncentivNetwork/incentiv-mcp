import { lookup as dnsLookup, type LookupAddress } from "node:dns";
import { Agent, request as httpsRequest } from "node:https";
import { BlockList, isIP, type LookupFunction } from "node:net";
import { WalletError } from "../wallet/errors.js";

/**
 * Outbound HTTPS for x402. The URLs come from an agent or from a discovery listing, and the request runs on the
 * user's computer, so it must not reach the user's own network: only https, no credentials in the URL, no
 * redirects, and every address the name resolves to must be public. The check runs on the addresses the
 * connection actually uses, so a name cannot pass the check and then resolve somewhere private.
 */

export interface HttpRequest {
  url: string;
  method: "GET" | "POST";
  headers?: Record<string, string>;
  body?: string;
  /** Bytes kept from the response body; the rest is dropped and `truncated` is set. */
  maxBytes: number;
  timeoutMs?: number;
  /** When supplied, the transport must await this after TLS and before writing any bytes. */
  beforeWrite?: () => Promise<void>;
  /** Authorize and invoke the first write within the same caller-owned critical section. */
  authorizeWrite?: (write: () => void) => Promise<void>;
  signal?: AbortSignal;
}
export interface HttpResponse {
  status: number;
  /** Lowercase header names. */
  headers: Record<string, string>;
  body: Buffer;
  truncated: boolean;
  /** The connection ended before the complete response body arrived. */
  incomplete?: true;
}
/** Transports must use authorizeWrite when supplied, otherwise await beforeWrite when supplied. */
export type HttpTransport = (request: HttpRequest) => Promise<HttpResponse>;

/**
 * Marks a failure that happened before any request bytes reached the server.
 * Errors such as ENETUNREACH can also end an established connection, so only the connection state says this.
 */
export const NOT_SENT = Symbol("x402.notSent");
export class X402RequestCancelled extends WalletError {
  constructor() { super("x402_request_failed", "The caller cancelled before the request was sent"); }
}
// An authorization callback can reject with a frozen error. Preserve typed refusals without
// throwing from the request error handler when the error cannot carry a symbol.
const immutableUnsent = new WeakSet<object>();
export function unsentError(error: unknown) {
  const failure = typeof error === "object" && error !== null ? error : new Error("Request authorization failed");
  try { Object.defineProperty(failure, NOT_SENT, { value: true }); }
  catch { immutableUnsent.add(failure); }
  return failure;
}
export const sentNothing = (error: unknown) => typeof error === "object" && error !== null && (immutableUnsent.has(error) || (error as { [NOT_SENT]?: boolean })[NOT_SENT] === true);

const v4 = new BlockList();
for (const [net, prefix] of [["0.0.0.0", 8], ["10.0.0.0", 8], ["100.64.0.0", 10], ["127.0.0.0", 8], ["169.254.0.0", 16], ["172.16.0.0", 12], ["192.0.0.0", 24], ["192.0.2.0", 24], ["192.88.99.0", 24], ["192.168.0.0", 16], ["198.18.0.0", 15], ["198.51.100.0", 24], ["203.0.113.0", 24], ["224.0.0.0", 4], ["240.0.0.0", 4]] as const) v4.addSubnet(net, prefix, "ipv4");
// IPv6 is allowed only in global unicast (2000::/3), less documentation, 6to4 and Teredo, which embed other addresses.
const v6Global = new BlockList(); v6Global.addSubnet("2000::", 3, "ipv6");
const v6 = new BlockList();
for (const [net, prefix] of [["2001::", 32], ["2001:db8::", 32], ["2002::", 16], ["2001:10::", 28], ["2001:20::", 28], ["3fff::", 20]] as const) v6.addSubnet(net, prefix, "ipv6");

/** Whether an IP address is one this server may connect to on the user's behalf. */
export function isPublicAddress(address: string): boolean {
  const family = isIP(address);
  if (family === 4) return !v4.check(address, "ipv4");
  if (family !== 6) return false;
  // An IPv4-mapped address is judged as its IPv4 address, in whatever notation it is written (::ffff:8.8.8.8,
  // ::ffff:808:808 or fully expanded): the URL parser writes every form the same way.
  let canonical: string;
  try { canonical = new URL(`http://[${address}]`).hostname.slice(1, -1); } catch { return false; }
  const mapped = /^::ffff:([0-9a-f]{1,4}):([0-9a-f]{1,4})$/i.exec(canonical);
  if (mapped) {
    const [high, low] = [parseInt(mapped[1], 16), parseInt(mapped[2], 16)];
    return isPublicAddress([high >> 8, high & 255, low >> 8, low & 255].join("."));
  }
  return v6Global.check(address, "ipv6") && !v6.check(address, "ipv6");
}

/** The longest origin a payment record (`journal.ts`) and x402 policy (`policy.ts`) can hold. */
export const MAX_ORIGIN_CHARS = 256;
const PRIVATE_NAMES = /(^|\.)(localhost|local|internal|home\.arpa|lan|intranet|corp)$/i;

/** Parses and checks a resource URL before any network use; returns it normalised. */
export function checkResourceUrl(value: string): URL {
  let url: URL;
  try { url = new URL(value); } catch { throw new WalletError("validation_failed", "Enter a complete https URL"); }
  if (url.protocol !== "https:") throw new WalletError("validation_failed", "x402 resources must use https");
  if (url.username || url.password) throw new WalletError("validation_failed", "Credentials in the URL are not allowed");
  const host = url.hostname.replace(/^\[|\]$/g, "").replace(/\.$/, "");
  if (!host || PRIVATE_NAMES.test(host) || !host.includes(".") && !isIP(host)) throw new WalletError("validation_failed", "The resource host must be a public domain name or address");
  if (isIP(host) && !isPublicAddress(host)) throw new WalletError("validation_failed", "The resource address is not public");
  // A payment record and x402 policy keep the origin in at most 256 characters, so a longer one could be quoted but not paid.
  if (url.origin.length > MAX_ORIGIN_CHARS) throw new WalletError("validation_failed", `The resource origin is limited to ${MAX_ORIGIN_CHARS} characters`);
  url.hash = "";
  return url;
}

/** DNS lookup that fails unless every address for the name is public. */
export const publicLookup: LookupFunction = (hostname, options, callback) => {
  dnsLookup(hostname, { ...options, all: true }, (error, addresses) => {
    if (error) return callback(error, "", 0);
    const list = addresses as unknown as LookupAddress[];
    if (!list.length || list.some(a => !isPublicAddress(a.address))) {
      return callback(Object.assign(new Error(`${hostname} resolves to a non-public address`), { code: "EX402PRIVATE" }), "", 0);
    }
    if ((options as { all?: boolean }).all) return (callback as unknown as (e: null, a: LookupAddress[]) => void)(null, list);
    callback(null, list[0].address, list[0].family);
  });
};

/** Headers a caller may not set: they belong to the transport or to the payment itself. */
const RESERVED_HEADERS = new Set(["host", "content-length", "transfer-encoding", "connection", "keep-alive", "upgrade", "te", "trailer", "proxy-authorization", "proxy-connection", "expect", "payment-signature", "payment-required", "payment-response", "x-payment", "x-payment-response", "accept-encoding"]);
const TOKEN = /^[!#$%&'*+.^_`|~0-9A-Za-z-]{1,64}$/;

/** Validates caller headers: at most 20, printable values, none reserved. */
export function checkHeaders(headers: Record<string, string> | undefined): Record<string, string> {
  const out: Record<string, string> = {};
  for (const [name, value] of Object.entries(headers ?? {})) {
    if (!TOKEN.test(name) || RESERVED_HEADERS.has(name.toLowerCase())) throw new WalletError("validation_failed", `Header ${JSON.stringify(name.slice(0, 64))} is not allowed`);
    if (typeof value !== "string" || value.length > 2048 || /[^\t\x20-\x7e]/.test(value)) throw new WalletError("validation_failed", `Header ${name} must be printable ASCII of at most 2048 characters`);
    // A paid POST is resent only under an Idempotency-Key, so a blank one must not pass for a real one.
    if (name.toLowerCase() === "idempotency-key" && !value.trim()) throw new WalletError("validation_failed", "Idempotency-Key must not be blank");
    out[name.toLowerCase()] = value;
  }
  if (Object.keys(out).length > 20) throw new WalletError("validation_failed", "At most 20 headers");
  return out;
}

/**
 * The transport's own agent. Node's global agent follows HTTPS_PROXY when NODE_USE_ENV_PROXY is set, and a proxy
 * resolves the target itself, past publicLookup, and receives the payment header. An agent created without
 * `proxyEnv` always connects directly, so the guarded lookup checks the address actually used.
 */
export const directAgent = new Agent({ keepAlive: false });

const isJson = (text: string) => { try { JSON.parse(text); return true; } catch { return false; } };

/** The default transport: one HTTPS request, no redirects, public addresses only, bounded size and time. */
export const httpsTransport: HttpTransport = (req) => new Promise((resolve, reject) => {
  const url = checkResourceUrl(req.url);
  const body = req.body === undefined ? undefined : Buffer.from(req.body, "utf8");
  const headers: Record<string, string> = { "user-agent": "incentiv-mcp", accept: "application/json, text/*;q=0.9, */*;q=0.5", ...req.headers, "accept-encoding": "identity" };
  if (body) { headers["content-length"] = String(body.length); headers["content-type"] ??= isJson(req.body!) ? "application/json" : "text/plain; charset=utf-8"; }
  const timeout = req.timeoutMs ?? 60_000;
  let finishInterrupted: (() => void) | undefined;
  const call = httpsRequest(url, { method: req.method, headers, agent: directAgent, lookup: publicLookup, timeout }, res => {
    // Node parses a response as soon as the socket exists. One that comes before the write answers a request the
    // server never received, so its settlement claims are not evidence; the request counts as never sent.
    if (!writing) { res.destroy(); return failUnsent(new Error("The resource answered before the request was sent")); }
    const chunks: Buffer[] = [];
    let size = 0, truncated = false;
    res.on("data", (chunk: Buffer) => {
      if (truncated) return;
      const room = req.maxBytes - size;
      if (chunk.length > room) { chunks.push(chunk.subarray(0, room)); size = req.maxBytes; truncated = true; res.destroy(); return; }
      chunks.push(chunk); size += chunk.length;
    });
    let done = false;
    const finish = (incomplete = false) => {
      if (done) return; done = true;
      const out: Record<string, string> = {};
      for (const [name, value] of Object.entries(res.headers)) if (value !== undefined) out[name.toLowerCase()] = Array.isArray(value) ? value.join(", ") : value;
      resolve({ status: res.statusCode ?? 0, headers: out, body: Buffer.concat(chunks), truncated: truncated || incomplete, ...(incomplete ? { incomplete: true } : {}) });
    };
    // Settlement headers may already have arrived even if the handler's response body never finishes.
    finishInterrupted = () => finish(!truncated);
    res.on("end", () => finish());
    res.on("close", () => finish(!truncated && !res.complete));
    res.on("error", finishInterrupted);
  });
  let connected = false, writing = false;
  // The deadline closes the socket, but rejection can take longer. Wait for write-time authorization to finish
  // with the wallet session, including any wait to acquire the wallet lock.
  let authorizing: Promise<void> | undefined;
  const cancel = () => { if (!writing) call.destroy(new X402RequestCancelled()); };
  const begin = async () => {
    if (call.destroyed) return;
    const write = () => {
      if (req.signal?.aborted) throw new X402RequestCancelled();
      if (call.destroyed) return;
      // Let the response complete after transmission so settlement evidence can still be recorded.
      writing = true;
      req.signal?.removeEventListener("abort", cancel);
      call.end(body);
    };
    try {
      if (req.authorizeWrite) await req.authorizeWrite(write);
      else { await req.beforeWrite?.(); write(); }
    } catch (error) {
      if (writing) call.destroy(new Error("The request may have been sent before its wallet session ended"));
      else call.destroy(error instanceof Error ? error : new Error("Request authorization failed"));
    }
  };
  call.on("socket", socket => {
    const ready = () => { connected = true; if (req.authorizeWrite || req.beforeWrite || req.signal) authorizing = begin(); };
    if (call.reusedSocket) ready();
    else socket.once("secureConnect", ready);
  });
  const deadline = setTimeout(() => call.destroy(new Error("The resource did not answer in time")), timeout);
  call.on("close", () => { clearTimeout(deadline); req.signal?.removeEventListener("abort", cancel); });
  call.on("timeout", () => call.destroy(new Error("The resource did not answer in time")));
  // Stops a request that cannot be written any more, and rejects once write-time authorization has finished.
  const failUnsent = (error: Error) => {
    unsentError(error);
    call.destroy();
    if (authorizing) void authorizing.then(() => reject(error));
    else reject(error);
  };
  call.on("error", error => {
    if (finishInterrupted) return finishInterrupted();
    if ((error as { code?: string }).code === "EX402PRIVATE") return reject(new WalletError("validation_failed", error.message));
    if (!connected || !writing) return failUnsent(error);
    if (authorizing) void authorizing.then(() => reject(error));
    else reject(error);
  });
  if (req.signal?.aborted) cancel();
  else if (req.signal || req.beforeWrite || req.authorizeWrite) req.signal?.addEventListener("abort", cancel, { once: true });
  else { writing = true; call.end(body); }
});
