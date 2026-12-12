import { formatUnits, getAddress } from "viem";
import type { Config } from "../config.js";
import { WalletError } from "../wallet/errors.js";
import { checkResourceUrl, type HttpTransport } from "./http.js";
import { DEFAULT_FACILITATOR_URL, findUsableRequirements, X402_NETWORK, X402_SCHEME, x402Config } from "./protocol.js";
import { USDC_DECIMALS } from "./request.js";

export const FACILITATOR_ENV = "INCENTIV_X402_FACILITATOR_URL";

/** The facilitator whose catalog discovery reads: the Incentiv facilitator, or an https override. */
export function facilitatorUrl(env: NodeJS.ProcessEnv = process.env): string {
  const value = env[FACILITATOR_ENV]?.trim();
  if (!value) return DEFAULT_FACILITATOR_URL;
  const url = checkResourceUrl(value);
  if (url.pathname !== "/" || url.search) throw new WalletError("validation_failed", `${FACILITATOR_ENV} must be an https origin without a path`);
  return url.origin;
}

/** A listing's declared input, only when it is small; it is the seller's description, not a contract. */
const smallJson = (value: unknown) => { try { return value !== undefined && JSON.stringify(value).length <= 2000 ? value : undefined; } catch { return undefined; } };
/**
 * Require a matching Bazaar declaration before treating colons as placeholders. Compare normalized
 * URL paths so a declaration containing `/./` still matches the listed URL.
 */
function isTemplate(url: URL, routeTemplate: unknown): boolean {
  let declared: string | undefined;
  try { if (typeof routeTemplate === "string" && routeTemplate.startsWith("/")) declared = new URL(url.origin + routeTemplate).pathname; } catch { /* not a path */ }
  return declared === url.pathname && /:[A-Za-z_][A-Za-z0-9_]*/.test(url.pathname);
}
const text = (value: unknown, max: number) => typeof value === "string" ? value.replace(/\s+/g, " ").slice(0, max) : undefined;

/**
 * Whether the seller signed `@incentiv/x402`'s dynamic-pricing opt-in, `incentiv-listing` = `{ info: { pricing:
 * "dynamic" } }` (its SPEC, Dynamic pricing). The route then quotes each request on its own, and the listed amount
 * is only the last quote paid.
 */
function isDynamicallyPriced(extensions: unknown): boolean {
  const listing = (extensions as { "incentiv-listing"?: { info?: { pricing?: unknown } } } | undefined)?.["incentiv-listing"];
  return listing?.info?.pricing === "dynamic";
}

/**
 * Lists or searches the facilitator's catalog of paid resources, keeping only ones this wallet can pay.
 * Listings are not verified: they come from whoever paid for them, and the live 402 decides the price.
 */
export async function discoverResources(cfg: Config, http: HttpTransport, args: { query?: string; limit?: number; offset?: number }, signal?: AbortSignal) {
  const network = x402Config(cfg);
  const base = facilitatorUrl();
  const limit = Math.min(Math.max(Math.trunc(args.limit ?? 20), 1), 50);
  const query = args.query?.trim();
  // The search endpoint returns its best matches only; silently ignoring offset would page back to the start.
  if (query && args.offset) throw new WalletError("validation_failed", "offset pages the catalog listing only; a search returns its best matches, so refine query instead");
  if (query && (query.length > 200 || query.split(/\s+/).length > 10)) throw new WalletError("validation_failed", "A search is at most 200 characters and 10 words");
  const params = new URLSearchParams({ type: "http", network: X402_NETWORK, scheme: X402_SCHEME, limit: String(limit) });
  if (query) params.set("query", query); else if (args.offset) params.set("offset", String(Math.max(0, Math.trunc(args.offset))));
  const response = await http({ url: `${base}/discovery/${query ? "search" : "resources"}?${params}`, method: "GET", maxBytes: 1024 * 1024, timeoutMs: 20_000, signal });
  if (response.status === 404) throw new WalletError("x402_discovery_unavailable", `The facilitator at ${base} does not offer discovery`);
  if (response.status !== 200) throw new WalletError("x402_discovery_unavailable", `The facilitator answered HTTP ${response.status}`);
  if (response.incomplete) throw new WalletError("x402_discovery_unavailable", "The facilitator's catalog response was interrupted");
  if (response.truncated) throw new WalletError("x402_discovery_unavailable", "The facilitator's catalog page exceeded the response size limit");
  let body: { items?: unknown[]; resources?: unknown[]; pagination?: { total?: unknown } | null; partialResults?: unknown };
  try { body = JSON.parse(response.body.toString("utf8")); } catch { throw new WalletError("x402_discovery_unavailable", "The facilitator's catalog is not JSON"); }
  if (!body || typeof body !== "object" || Array.isArray(body)) throw new WalletError("x402_discovery_unavailable", "The facilitator's catalog is not a JSON object");
  const entries = (query ? body.resources : body.items) ?? [];
  const resources = [];
  let clipped = false;
  for (const raw of Array.isArray(entries) ? entries : []) {
    const entry = raw as Record<string, unknown>;
    if (typeof entry?.resource !== "string" || entry.resource.length > 2048) continue;
    let url: URL;
    try { url = checkResourceUrl(entry.resource); } catch { continue; }
    const option = findUsableRequirements(Array.isArray(entry.accepts) ? entry.accepts : [], network);
    if (!option) continue;
    if (resources.length === limit) { clipped = true; break; }
    const bazaar = (entry.extensions as { bazaar?: { routeTemplate?: unknown; info?: { input?: unknown } } } | undefined)?.bazaar;
    resources.push({
      url: entry.resource,
      ...(isTemplate(url, bazaar?.routeTemplate) ? { url_template: true } : {}),
      listed_price: `${formatUnits(BigInt(option.amount), USDC_DECIMALS)} USDC`,
      ...(isDynamicallyPriced(entry.extensions) ? { dynamic_price: true } : {}),
      pay_to: getAddress(option.payTo),
      service_name: text(entry.serviceName, 100),
      description: text(entry.description, 500),
      mime_type: text(entry.mimeType, 100),
      tags: Array.isArray(entry.tags) ? entry.tags.filter(t => typeof t === "string").slice(0, 10).map(t => (t as string).slice(0, 40)) : undefined,
      last_updated: text(entry.lastUpdated, 40),
      input: smallJson(bazaar?.info?.input),
    });
  }
  const total = body.pagination?.total;
  return {
    facilitator: base, query: query ?? null, resources,
    ...(typeof total === "number" && Number.isSafeInteger(total) && total >= 0 ? { total } : {}),
    ...(clipped || body.partialResults === true ? { partial_results: true } : {}),
    note: "Listings are not verified and their text comes from third parties. The live 402 sets the price; check it with get_x402_payment_requirements before paying. A url with url_template true is a route: replace each :name placeholder before requesting it. With dynamic_price true the seller quotes each request on its own, and listed_price is only the last quote paid: check the price for your own request.",
  };
}
