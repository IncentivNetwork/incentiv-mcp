import { MAX_RECORDED_X402_TERMS_CHARS, type X402Request } from "./request.js";
import { decodePaymentRequiredHeader, decodePaymentResponseHeader, encodePaymentSignatureHeader } from "@x402/core/http";
import { PaymentRequiredV2Schema } from "@x402/core/schemas";
import type { PaymentPayload, PaymentRequired, PaymentRequirements, SettleResponse } from "@x402/core/types";
import { encodeAbiParameters, keccak256, zeroAddress, type Address, type Hex } from "viem";
import type { Config } from "../config.js";
import { WalletError } from "../wallet/errors.js";
import type { HttpResponse } from "./http.js";

/** The Incentiv x402 network and the scheme an Incentiv smart account pays with (`@incentiv/x402` SPEC sections 1 and 4). */
export const X402_NETWORK = "eip155:24101";
export const X402_SCHEME = "incentiv-userop";
export const X402_CHAIN_ID = 24101;
/** The facilitator caps `maxTimeoutSeconds` at 300 (SPEC 2.1). */
export const X402_MAX_TIMEOUT_SECONDS = 300;
/** A shorter payment window could close while the payment is built, simulated and sent, after it was journaled. */
export const X402_MIN_TIMEOUT_SECONDS = 30;
export const DEFAULT_FACILITATOR_URL = "https://x402.incentiv.io";
/** The most UTF-16 code units of listing extensions a payment repeats and journals, as large as `accepted` may be. */
export const X402_EXTENSIONS_MAX_CHARS = 8192;
/** The facilitator's catalog refuses a `bazaar` declaration longer than this as JSON (`CATALOG_LIMITS.maxExtensionChars`). */
export const X402_BAZAAR_MAX_CHARS = 4096;
/**
 * The longest `PAYMENT-SIGNATURE` header line, name and CRLF included, that repeats listing extensions. Proxies
 * commonly refuse a single header line over 8 KiB (nginx's default buffer), so listing data never takes a payment
 * past it.
 */
export const X402_LISTING_HEADER_MAX_BYTES = 8192;
const PAYMENT_SIGNATURE_LINE_BYTES = Buffer.byteLength("payment-signature: \r\n");

/** A 402's extensions as a payment repeats them. */
export type PaymentExtensions = Record<string, unknown>;

/**
 * The Bazaar extensions of a 402, which a payment repeats so that the facilitator can list or rank the resource in
 * its catalog (`@incentiv/x402` SPEC 5.1): the seller's `bazaar` declaration and, with it, its signed
 * `incentiv-listing` proof. They are repeated exactly as given, since the seller compares the copy with what it
 * advertised. Other extensions are left out: one can ask the client to act (sign in, identify the payment), and a
 * copy the seller did not expect fails its check. Without `bazaar` there is nothing to list, so nothing is repeated.
 */
export function listingExtensions(required: Pick<PaymentRequired, "extensions">): PaymentExtensions | undefined {
  const all = required.extensions;
  const object = (value: unknown) => !!value && typeof value === "object" && !Array.isArray(value);
  if (!object(all) || !Object.hasOwn(all!, "bazaar") || !object(all!.bazaar)) return;
  const proof = Object.hasOwn(all!, "incentiv-listing") ? all!["incentiv-listing"] : undefined;
  return { bazaar: all!.bazaar, ...(object(proof) ? { "incentiv-listing": proof } : {}) };
}

/**
 * The listing extensions a payment carries, as the JSON it journals so that every send repeats them exactly, or
 * undefined to pay without them. They are the seller's own data and only help it be found, so they never cost a
 * payment: they are left out when they cannot be serialized, when the catalog would refuse the declaration, when
 * they are too large to journal, or when `header` (the payment header carrying them) would be a line a proxy may
 * refuse or would not fit beside the request's own headers.
 */
export function listingToSend(listing: PaymentExtensions | undefined, request: Pick<X402Request, "url" | "headers"> | undefined, header: (extensions: PaymentExtensions) => string): string | undefined {
  if (!listing) return;
  try {
    if (JSON.stringify(listing.bazaar).length > X402_BAZAAR_MAX_CHARS) return;
    const json = JSON.stringify(listing);
    if (json.length > X402_EXTENSIONS_MAX_CHARS) return;
    const bytes = Buffer.byteLength(header(JSON.parse(json)));
    return bytes + PAYMENT_SIGNATURE_LINE_BYTES <= X402_LISTING_HEADER_MAX_BYTES && paymentHeadersFit(request, bytes) ? json : undefined;
  } catch { return; /* Optional listing JSON can be too deeply nested to serialize in the payment header. */ }
}

/** The `@incentiv/x402` contract set for this network, built from the verified local configuration. */
export function x402Config(cfg: Config) {
  const usdc = cfg.manifest.canonicalTokens.USDC?.address;
  if (cfg.identity.chainId !== X402_CHAIN_ID || !usdc) throw new WalletError("validation_failed", "x402 payments are available only on Incentiv mainnet");
  const c = cfg.manifest.contracts;
  return {
    chainId: cfg.identity.chainId, rpcUrl: cfg.endpoints.rpcUrls[0], bundlerUrl: cfg.endpoints.bundlerUrl,
    entryPoint: cfg.identity.entryPoint.address, accountFactory: cfg.identity.accountFactory.address,
    paymaster: c.unifiedTokenPaymaster.address, transferGate: c.transferGate.address, quoter: c.quoter.address, wcent: c.wcent.address, usdc,
  };
}

/** The nonce lane of one payment: the top 192 bits of keccak256(abi.encode(paymentId, validUntil)) (SPEC 4.3 item 2). */
export function paymentNonceKey(paymentId: Hex, validUntil: number): bigint {
  return BigInt(keccak256(encodeAbiParameters([{ type: "bytes32" }, { type: "uint64" }], [paymentId, BigInt(validUntil)]))) >> 64n;
}

/**
 * Reads the 402: the v2 `PAYMENT-REQUIRED` header, or a v2 body that passes `@x402/core`'s v2 schema. Anything
 * else is not an x402 v2 answer. A valid one shows the resource asked for payment, whether or not this wallet can pay it.
 */
export function parsePaymentRequired(response: HttpResponse): PaymentRequired {
  const header = response.headers["payment-required"];
  // A body cut at the size limit can still parse as JSON, so only a complete body can carry the requirements.
  if (!header && (response.incomplete || response.truncated)) throw new WalletError("x402_invalid_response", response.incomplete ? "The payment requirements response was interrupted" : "The payment requirements response is larger than this wallet reads");
  let parsed: unknown;
  try {
    if (header) parsed = decodePaymentRequiredHeader(header);
    else parsed = JSON.parse(response.body.toString("utf8"));
  } catch { throw new WalletError("x402_invalid_response", "The 402 answer has no readable x402 payment requirements"); }
  const required = parsed as PaymentRequired;
  if (!required || typeof required !== "object" || required.x402Version !== 2 || !Array.isArray(required.accepts) || !required.accepts.length || !PaymentRequiredV2Schema.safeParse(required).success) {
    throw new WalletError("x402_invalid_response", "The 402 answer is not an x402 v2 payment request");
  }
  return required;
}

/** The cheapest option this wallet can pay, shared by catalog discovery and live quotes. */
export function findUsableRequirements(accepts: unknown[], network: Pick<ReturnType<typeof x402Config>, "usdc" | "entryPoint">) {
  return usableRequirements(accepts, network)[0];
}

/** Every option this wallet can pay, cheapest first; options at the same price keep the seller's order. */
export function usableRequirements(accepts: unknown[], { usdc, entryPoint }: Pick<ReturnType<typeof x402Config>, "usdc" | "entryPoint">): PaymentRequirements[] {
  const usable = accepts.filter((candidate): candidate is PaymentRequirements => {
    const r = candidate as Partial<PaymentRequirements> | null | undefined;
    return !!r && r.scheme === X402_SCHEME && r.network === X402_NETWORK
      && typeof r.asset === "string" && r.asset.toLowerCase() === usdc.toLowerCase()
      && typeof r.amount === "string" && /^[1-9][0-9]{0,30}$/.test(r.amount)
      && typeof r.payTo === "string" && /^0x[0-9a-fA-F]{40}$/.test(r.payTo) && r.payTo !== zeroAddress
      && typeof r.maxTimeoutSeconds === "number" && Number.isInteger(r.maxTimeoutSeconds)
      && r.maxTimeoutSeconds >= X402_MIN_TIMEOUT_SECONDS && r.maxTimeoutSeconds <= X402_MAX_TIMEOUT_SECONDS
      && typeof r.extra?.entryPoint === "string" && r.extra.entryPoint.toLowerCase() === entryPoint.toLowerCase();
  });
  // Every usable option is USDC on this network, so they differ in price and recipient. The sort is stable.
  return usable.sort((a, b) => BigInt(a.amount) < BigInt(b.amount) ? -1 : BigInt(a.amount) > BigInt(b.amount) ? 1 : 0);
}

/** Compatible offers whose terms fit on their own, with the quote estimate for the operation. */
export function sizeRequirements(required: PaymentRequired, cfg: Config, showOfferedLabels = false, request?: Pick<X402Request, "url" | "headers">) {
  const supported = usableRequirements(required.accepts, x402Config(cfg));
  if (!supported.length) {
    const short = required.accepts.find(r => r && r.scheme === X402_SCHEME && r.network === X402_NETWORK && Number.isInteger(r.maxTimeoutSeconds) && r.maxTimeoutSeconds < X402_MIN_TIMEOUT_SECONDS);
    if (short) throw new WalletError("x402_unsupported", `The resource allows only ${short.maxTimeoutSeconds} seconds to pay, too short to prepare and send a payment (this wallet needs at least ${X402_MIN_TIMEOUT_SECONDS}); nothing was paid`);
    const message = `The resource accepts no payment this wallet can make (it needs ${X402_SCHEME} in USDC on ${X402_NETWORK})`;
    if (!showOfferedLabels) throw new WalletError("x402_unsupported", message);
    const offered = [...new Set(required.accepts.map(r => `${String(r?.scheme).slice(0, 40)} on ${String(r?.network).slice(0, 40)}`))].slice(0, 8).join(", ");
    throw new WalletError("x402_unsupported", `${message}. Offered: ${offered}`);
  }
  // The encoder is padded base64 of UTF-8 JSON. Size the shared fields once and replace the four bytes of null
  // with each offer's own serialized length. The exact signed-operation template is checked before signing.
  const resource = required.resource && JSON.stringify(required.resource);
  if (resource && resource.length > MAX_RECORDED_X402_TERMS_CHARS) {
    throw new WalletError("x402_invalid_response", "The resource terms are too large to record");
  }
  const envelope = { ...paymentPayload(supported[0], undefined, {}, ZERO_HASH, ZERO_HASH, 9_999_999_999), accepted: null };
  const resourceBytes = resource ? Buffer.byteLength(`,"resource":${resource}`) : 0;
  const sharedBytes = Buffer.byteLength(JSON.stringify(envelope)) - 4 + resourceBytes;
  const available = paymentHeaderBudget(request);
  const signatureBytes = Buffer.byteLength(JSON.stringify({ signature: PAYMENT_SIGNATURE_TEMPLATE })) - 2;
  let recordable = false;
  const sized = supported.flatMap(option => {
    const terms = JSON.stringify(option);
    if (terms.length > MAX_RECORDED_X402_TERMS_CHARS) return [];
    recordable = true;
    const jsonBytes = sharedBytes + Buffer.byteLength(terms);
    if (4 * Math.ceil((jsonBytes + signatureBytes) / 3) > available) return [];
    return [{ option, estimatedFit: 4 * Math.ceil(jsonBytes / 3) + PAYMENT_OPERATION_HEADER_ROOM <= available }];
  });
  if (sized.length) return sized;
  if (!recordable) throw new WalletError("x402_invalid_response", "The payment offer terms are too large to record");
  throw new WalletError("x402_invalid_response", "The payment terms and request headers are too large to send");
}

// Leave space under a common 16 KiB server limit for transport-added headers.
const PAYMENT_HEADERS_MAX_BYTES = 15 * 1024;
const PAYMENT_OPERATION_HEADER_ROOM = 4 * 1024;
/** A 65-byte EIP-191 signature encoded in the wire operation. */
export const PAYMENT_SIGNATURE_TEMPLATE = `0x${"0".repeat(130)}`;
const ZERO_HASH = `0x${"0".repeat(64)}` as Hex;

export function paymentHeadersFit(request: Pick<X402Request, "url" | "headers"> | undefined, paymentHeaderBytes: number): boolean {
  return paymentHeaderBytes <= paymentHeaderBudget(request);
}

function paymentHeaderBudget(request: Pick<X402Request, "url" | "headers"> | undefined): number {
  const url = request && new URL(request.url);
  const targetBytes = url ? Buffer.byteLength(url.pathname + url.search) : 0;
  const bytes = Object.entries(request?.headers ?? {}).reduce((sum, [name, value]) => sum + Buffer.byteLength(name) + Buffer.byteLength(value) + 4, 0);
  return PAYMENT_HEADERS_MAX_BYTES - targetBytes - bytes - PAYMENT_SIGNATURE_LINE_BYTES;
}

function paymentPayload(accepted: PaymentRequirements, resource: PaymentRequired["resource"] | undefined, userOperation: Record<string, string>, userOpHash: Hex, paymentId: Hex, validUntil: number, extensions?: PaymentExtensions): PaymentPayload {
  return { x402Version: 2, ...(resource ? { resource } : {}), accepted, payload: { userOperation, userOpHash, paymentId, validUntil }, ...(extensions ? { extensions } : {}) };
}

/** The `PAYMENT-SIGNATURE` header for a signed `incentiv-userop` payment (SPEC 4.2), with any listing extensions it repeats. */
export function paymentHeader(accepted: PaymentRequirements, resource: PaymentRequired["resource"] | undefined, userOperation: Record<string, string>, userOpHash: Hex, paymentId: Hex, validUntil: number, extensions?: PaymentExtensions): string {
  return encodePaymentSignatureHeader(paymentPayload(accepted, resource, userOperation, userOpHash, paymentId, validUntil, extensions));
}

/** The settlement the seller reports in `PAYMENT-RESPONSE`, or undefined when it sent none or it is unreadable. */
export function settlement(response: HttpResponse): SettleResponse | undefined {
  const header = response.headers["payment-response"];
  if (!header) return;
  try { return decodePaymentResponseHeader(header); } catch { return; }
}

/** Lazily loads `@incentiv/x402`: its root module also carries the facilitator, so it is not loaded at startup. */
export async function incentivX402() {
  return import("@incentiv/x402");
}

export type { PaymentRequired, PaymentRequirements, SettleResponse };
export type X402Address = Address;
