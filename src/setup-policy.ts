import { formatUnits, getAddress, isAddress, parseUnits, toFunctionSelector, zeroAddress } from "viem";
import { registryCapability } from "./agent-registry.js";
import type { Config } from "./config.js";
import type { TokenInfo } from "./context.js";
import { WalletError } from "./wallet/errors.js";
import { httpsOrigin, limitsSchema, type Limits } from "./wallet/policy.js";

export type Ask = (question: string) => Promise<string>;
export type Tell = (message: string) => void;
/**
 * Defaults for the advanced limits. Gas units count every limit of an operation, including the paymaster's own
 * verification and post-operation limits when gas is paid in a token: a USDC-paid first operation that deploys
 * and links an agent declared 1,114,937 units on mainnet, so the default leaves room above that.
 */
export const technicalLimits = { maxSlippageBps: 50, maxQuoteDeviationBps: 50, maxFeePerGas: "100000000000000", maxGasUnits: "1500000", maxBatchCalls: 4 };
/** Kept permissions can predate the default above; say so when a link is added under a lower gas unit cap. */
export function linkGasWarning(limits: Pick<Limits, "maxGasUnits">, kept = true): string | undefined {
  if (BigInt(limits.maxGasUnits) >= BigInt(technicalLimits.maxGasUnits)) return undefined;
  return `The ${kept ? "kept " : ""}gas unit cap of ${Number(limits.maxGasUnits).toLocaleString("en-US")} is below the ${Number(technicalLimits.maxGasUnits).toLocaleString("en-US")} a first link that deploys the agent and pays gas in a token can need, so such a link will need terminal approval. To raise it, rerun setup${kept ? " without keeping the current permissions" : " and edit the advanced limits"}.`;
}

/** Policy allowances may be zero. Never round or parse amounts through floating point. */
export function allowance(text: string, decimals: number): string {
  if (!/^(?:0|[1-9][0-9]*)(?:\.[0-9]+)?$/.test(text) || (text.split(".")[1]?.length ?? 0) > decimals) {
    throw new WalletError("validation_failed", `Enter a decimal amount with at most ${decimals} decimal places (no commas or rounding)`);
  }
  const value = parseUnits(text, decimals);
  if (value >= 2n ** 256n) throw new WalletError("validation_failed", "Amount is too large");
  return value.toString();
}

/** The policy schema caps these lists; checking at the prompt asks again instead of failing setup after every answer. */
export const MAX_POLICY_LIST = 100;
function atMost<T>(list: T[], what: string): T[] {
  if (list.length > MAX_POLICY_LIST) throw new WalletError("validation_failed", `Enter at most ${MAX_POLICY_LIST} ${what}`);
  return list;
}

export async function answer<T>(ask: Ask, tell: Tell, label: string, parse: (text: string) => T): Promise<T> {
  for (;;) {
    const text = (await ask(label)).trim();
    if (text.toLowerCase() === "cancel") throw new WalletError("policy_denied", "Setup cancelled. Rerun setup to continue with the same wallet.");
    try { return parse(text); }
    catch (error) { tell(error instanceof WalletError ? error.message : "Enter one of the listed choices."); }
  }
}

export async function yesNo(ask: Ask, tell: Tell, label: string, defaultYes = false): Promise<boolean> {
  return answer(ask, tell, `${label} ${defaultYes ? "[Y/n]" : "[y/N]"}: `, value => {
    if (!value) return defaultYes;
    if (/^(y|yes)$/i.test(value)) return true;
    if (/^(n|no)$/i.test(value)) return false;
    throw new Error();
  });
}

export function setupTargets(config: Config, tokens: TokenInfo[], swaps: boolean): Limits["targets"] {
  const targets: Limits["targets"] = {};
  const add = (address: string, signatures: string[]) => {
    const key = address.toLowerCase();
    targets[key] = [...new Set([...(targets[key] ?? []), ...signatures.map(toFunctionSelector)])];
  };
  for (const token of tokens.filter(token => token.address !== "native")) {
    add(token.address, ["transfer(address,uint256)", ...(swaps ? ["approve(address,uint256)"] : [])]);
  }
  if (swaps) {
    add(config.manifest.contracts.wcent.address, ["deposit()", "withdraw(uint256)"]);
    add(config.manifest.contracts.swapRouter.address, [
      "exactInputSingle((address,address,uint24,address,uint256,uint256,uint256,uint160))",
      "exactInput((bytes,address,uint256,uint256,uint256))", "unwrapWETH9(uint256,address)",
    ]);
  }
  return targets;
}

export const REGISTRY_APPROVAL_HINT = "To connect this agent to Portal accounts, run wallet capabilities approve, then rerun setup.";
/** Asks which Portal accounts this agent may connect to and returns the policy additions; nothing when declined. */
/** `agent` is this wallet's own account when setup already knows it: the registry never links an agent to itself. */
export async function promptAgentRegistry(config: Config, ask: Ask, tell: Tell, agent?: string): Promise<{ agentRegistry?: Limits["agentRegistry"]; targets?: Limits["targets"] }> {
  if (!config.manifest.agentRegistry || !await yesNo(ask, tell, "Allow this agent to connect to Portal accounts? Connections are permanent: Portal and this wallet offer no way to disconnect them.")) return {};
  const parents = await answer(ask, tell, "Allowed Portal smart-account addresses, comma-separated: ", value => {
    const values = [...new Set(value.split(",").map(v => v.trim()))];
    if (!values.length || !values.every(v => isAddress(v) && !/^0x0{40}$/i.test(v))) throw new WalletError("validation_failed", "Enter Portal smart-account addresses");
    if (agent && values.some(v => v.toLowerCase() === agent.toLowerCase())) throw new WalletError("validation_failed", "That is this agent's own account, which cannot be its own parent; enter Portal smart-account addresses");
    return atMost([...new Set(values.map(value => getAddress(value)))], "Portal smart-account addresses");
  });
  const registry = config.manifest.agentRegistry.proxy.address.toLowerCase();
  tell(`Registry link permission will be added for ${registry}. Gas budgets still apply.`);
  return { agentRegistry: { parents, allowUnlink: false }, targets: { [registry]: [LINK_SELECTOR] } };
}

const LINK_SELECTOR = toFunctionSelector("link(address,address,uint256,bytes,uint256,bytes)");
/** Whether `limits` let this agent send link() to the manifest's current registry proxy. */
export function hasLinkPermission(config: Config, limits: Limits): boolean {
  const registry = config.manifest.agentRegistry?.proxy.address.toLowerCase();
  const key = registry && Object.keys(limits.targets).find(target => target.toLowerCase() === registry);
  return !!key && limits.targets[key].some(selector => selector.toLowerCase() === LINK_SELECTOR);
}
/** `limits` with link() allowed on the manifest's current registry proxy, keeping every other limit and selector. */
export function withLinkPermission(config: Config, limits: Limits): Limits {
  const registry = registryCapability(config).proxy.address.toLowerCase();
  const key = Object.keys(limits.targets).find(target => target.toLowerCase() === registry) ?? registry;
  const selectors = limits.targets[key] ?? [];
  if (selectors.some(selector => selector.toLowerCase() === LINK_SELECTOR)) return limits;
  return limitsSchema.parse({ ...limits, targets: { ...limits.targets, [key]: [...selectors, LINK_SELECTOR] } });
}

/**
 * Connections are permanent: removes the unlink permission an earlier build's policy may hold (allowUnlink and the
 * registry's unlink() selector), so setup reviews and saves a policy without it. Returns `limits` itself when there is none.
 */
export function withoutUnlink(_config: Config, limits: Limits): Limits {
  // Every target, not only the current proxy: a registry that has since moved may still hold an earlier unlink() grant.
  const unlink = toFunctionSelector("unlink()"), granted = (selectors: string[]) => selectors.some(selector => selector.toLowerCase() === unlink);
  if (!limits.agentRegistry?.allowUnlink && !Object.values(limits.targets).some(granted)) return limits;
  const targets = Object.fromEntries(Object.entries(limits.targets).map(([target, selectors]) => [target, selectors.filter(selector => selector.toLowerCase() !== unlink)]));
  return limitsSchema.parse({ ...limits, ...(limits.agentRegistry ? { agentRegistry: { ...limits.agentRegistry, allowUnlink: false } } : {}), targets });
}

/** The paymaster's smallest USDC gas charge for a payment, from its fee schedule (0.026 USDC). */
export const X402_MIN_USDC_GAS = 26_000n;

/**
 * Offers x402 payments when the policy covers Incentiv USDC. Payments still count against the USDC limits;
 * this adds the per-payment cap and which sellers may be paid.
 */
export async function promptX402(config: Config, limits: Pick<Limits, "tokens" | "maxBatchCalls">, ask: Ask, tell: Tell): Promise<Limits["x402"]> {
  const usdc = config.manifest.canonicalTokens.USDC?.address;
  if (config.identity.chainId !== 24101 || !usdc) { tell("x402 payments are available only on Incentiv Mainnet, so they stay off."); return undefined; }
  if (!Object.keys(limits.tokens).some(token => token.toLowerCase() === usdc.toLowerCase())) { tell("x402 payments need a USDC limit, so they stay off; add USDC to the token limits to allow them."); return undefined; }
  tell("x402 lets this agent pay websites and APIs per request in USDC. Each payment also counts against the USDC limits above, and gas (about 0.03 USDC) is paid on top.");
  // Every payment also has to pass the USDC input limit per operation, so a higher x402 maximum would never apply.
  const cap = BigInt(Object.entries(limits.tokens).find(([token]) => token.toLowerCase() === usdc.toLowerCase())![1].perTransaction);
  if (cap === 0n) { tell("USDC input per operation is 0, which refuses every x402 payment; raise it to allow x402."); return undefined; }
  // The paymaster charges at least X402_MIN_USDC_GAS, and with USDC gas the daily USDC limit also counts it.
  const usdcLimits = Object.entries(limits.tokens).find(([token]) => token.toLowerCase() === usdc.toLowerCase())![1];
  // A USDC-paid operation transfers both the gas charge and the price. Native gas needs
  // only the seller transfer, but its charge still counts toward the native daily budget.
  const minimum = formatUnits(X402_MIN_USDC_GAS, 6);
  const native = limits.tokens.native;
  const nativeGas = native && BigInt(native.gasPayment) > 0n && BigInt(native.daily) > 0n && BigInt(native.exposure) > 0n;
  const usdcGas = limits.maxBatchCalls >= 2 && BigInt(usdcLimits.gasPayment) >= X402_MIN_USDC_GAS
    && BigInt(usdcLimits.daily) > X402_MIN_USDC_GAS && BigInt(usdcLimits.exposure) > X402_MIN_USDC_GAS;
  if (BigInt(usdcLimits.exposure) === 0n) {
    tell("Every x402 payment would be refused because the wallet cannot hold any USDC. Raise the USDC holdings limit to allow payments.");
    return undefined;
  }
  if (!usdcGas) {
    tell(`Paying gas in USDC needs two batch calls, at least ${minimum} USDC for gas and daily and holdings limits above ${minimum} USDC to cover the price too.`);
    if (!nativeGas) {
      tell("Every x402 payment would be refused. Raise the USDC limits or allow native gas with positive gas, daily and holdings limits.");
      return undefined;
    }
    tell(`Payments must pay gas in native ${config.identity.nativeSymbol} (gas_token native).`);
  }
  if (!await yesNo(ask, tell, "Allow paying for x402 resources?")) return undefined;
  const fallback = formatUnits(cap < 100_000n ? cap : 100_000n, 6);
  const maxPerPayment = await answer(ask, tell, `USDC — maximum price per x402 payment, at most the USDC input limit of ${formatUnits(cap, 6)} [${fallback}]: `, value => {
    const amount = allowance(value || fallback, 6);
    if (amount === "0") throw new WalletError("validation_failed", "Set a positive maximum, or answer no to x402");
    if (BigInt(amount) > cap) throw new WalletError("validation_failed", `The USDC input limit per operation (${formatUnits(cap, 6)} USDC) refuses larger payments; enter at most that`);
    return amount;
  });
  const origins = await answer(ask, tell, "Sites the agent may pay, as https origins separated by commas (blank allows any site): ", value => {
    const list = value ? [...new Set(value.split(",").map(s => s.trim()))] : [];
    return atMost(list.map(item => {
      let url: URL;
      try { url = new URL(item); } catch { throw new WalletError("validation_failed", "Enter origins such as https://api.example.com"); }
      if (url.protocol !== "https:" || url.pathname !== "/" || url.search || url.hash || url.username || url.password || item.endsWith("?") || item.endsWith("#")) throw new WalletError("validation_failed", "Enter https origins without a path, such as https://api.example.com");
      if (!httpsOrigin.safeParse(url.origin).success) throw new WalletError("validation_failed", `Origin ${url.origin} is longer than the 256 characters a policy allows`);
      return url.origin;
    }), "origins");
  });
  if (!origins.length) tell("Any site: the agent can send requests, including POST bodies it chooses, to any public HTTPS site from this computer. Answers from sites that need no payment are withheld from it; list sites to receive them.");
  const payTo = await answer(ask, tell, "Seller payment addresses the agent may pay, separated by commas (blank allows any): ", value => {
    const addresses = value ? [...new Set(value.split(",").map(s => s.trim()))] : [];
    if (!addresses.every(a => isAddress(a) && a !== zeroAddress)) throw new WalletError("validation_failed", "Enter valid nonzero EVM addresses");
    return atMost(addresses.map(a => getAddress(a)), "seller payment addresses");
  });
  return {
    origins: origins.length ? { mode: "allowlist", origins } : { mode: "any" },
    payTo: payTo.length ? { mode: "allowlist", addresses: payTo } : { mode: "any" },
    maxPerPayment,
  };
}

/** `registryApproved` is false for an existing wallet that has not approved this release's capabilities: it cannot link until it does. */
export async function promptPolicy(config: Config, resolveToken: (ref: string) => Promise<TokenInfo>, ask: Ask, tell: Tell, registryApproved = true, agent?: string) {
  const available = [config.identity.nativeSymbol, ...Object.keys(config.manifest.canonicalTokens)];
  tell(`Choose assets: ${available.join(", ")}. Limits use normal token amounts; 0 blocks that use. Type cancel to stop.`);
  const defaults = [config.identity.nativeSymbol, ...(config.manifest.canonicalTokens.USDC ? ["USDC"] : [])];
  const symbols = await answer(ask, tell, `Assets, separated by commas [${defaults.join(", ")}]: `, value => {
    const selected = [...new Set((value || defaults.join(",")).split(",").map(s => s.trim().toUpperCase()))];
    if (selected.some(symbol => !available.includes(symbol))) throw new WalletError("validation_failed", "Choose only listed assets");
    // Native exposure and the underlying gas ceiling are always bounded, even with token gas.
    return [...new Set([config.identity.nativeSymbol, ...selected])];
  });
  const tokens = await Promise.all(symbols.map(resolveToken));
  const recipients = await answer(ask, tell, "Allowed recipient addresses, comma-separated (blank blocks transfers): ", value => {
    const addresses = value ? [...new Set(value.split(",").map(s => s.trim()))] : [];
    if (!addresses.every(a => isAddress(a) && a !== zeroAddress)) throw new WalletError("validation_failed", "Enter valid nonzero EVM recipient addresses");
    return addresses.map(a => getAddress(a));
  });
  const swaps = await yesNo(ask, tell, "Allow swaps between the selected assets?", true);
  const origins = [...new Set(config.endpoints.rpcUrls.map(url => new URL(url).origin))];
  if (swaps) {
    tell(`Swap verification will trust these RPC operators: ${origins.join(", ")}. This is not independent-provider verification.`);
    if (!await yesNo(ask, tell, "Do you explicitly trust these sources for swaps?")) {
      throw new WalletError("policy_denied", "Swap trust was not approved. Rerun setup without swaps, or use advanced policy configuration with independent RPC sources.");
    }
  }
  const amounts: Limits["tokens"] = {};
  for (const token of tokens) {
    const amount = (label: string) => answer(ask, tell, `${token.symbol} — ${label}: `, value => allowance(value, token.decimals));
    const perTransaction = await amount("maximum input per transfer/swap");
    const daily = await answer(ask, tell, `${token.symbol} — total daily budget INCLUDING gas: `, value => {
      const cap = allowance(value, token.decimals);
      if (BigInt(cap) < BigInt(perTransaction)) throw new WalletError("validation_failed", "Daily budget must cover the per-operation input limit");
      return cap;
    });
    const exposure = await amount("maximum balance the wallet may hold");
    const gasPayment = await amount("maximum gas payment per operation (0 disables this gas token)");
    amounts[token.address] = { perTransaction, daily, exposure, gasPayment };
  }
  const maxGasCostWei = await answer(ask, tell, `${config.identity.nativeSymbol} — underlying gas cost ceiling, also checked for token-paid gas: `, value => {
    const amount = allowance(value, 18);
    if (amount === "0") throw new WalletError("validation_failed", "Set a positive underlying gas ceiling");
    return amount;
  });
  const technical = { ...technicalLimits };
  tell(`Advanced defaults: ${technicalLimits.maxSlippageBps / 100}% swap slippage, ${technicalLimits.maxQuoteDeviationBps / 100}% quote deviation, ${Number(technicalLimits.maxGasUnits).toLocaleString("en-US")} gas units, ${Number(formatUnits(BigInt(technicalLimits.maxFeePerGas), 9)).toLocaleString("en-US")} gwei fee ceiling, ${technicalLimits.maxBatchCalls} calls. Your total gas budget still applies.`);
  if (await yesNo(ask, tell, "Edit these advanced limits?")) {
    const integer = (label: string, min: number, max: number, current: number) => answer(ask, tell, `${label} [${current}]: `, text => {
      const value = Number(text || current);
      if (!/^[0-9]+$/.test(text || String(current)) || !Number.isSafeInteger(value) || value < min || value > max) throw new WalletError("validation_failed", `Enter a whole number between ${min} and ${max}`);
      return value;
    });
    technical.maxSlippageBps = await integer("Maximum slippage in basis points (50 = 0.5%)", 0, 1000, technical.maxSlippageBps);
    technical.maxQuoteDeviationBps = await integer("Maximum quote deviation in basis points", 0, 1000, technical.maxQuoteDeviationBps);
    technical.maxGasUnits = String(await integer("Maximum gas units", 1, Number.MAX_SAFE_INTEGER, Number(technical.maxGasUnits)));
    technical.maxBatchCalls = await integer("Maximum batch calls", 1, 16, technical.maxBatchCalls);
    technical.maxFeePerGas = await answer(ask, tell, "Maximum fee per gas in gwei [100000]: ", value => allowance(value || "100000", 9));
  }
  if (config.manifest.agentRegistry && !registryApproved) tell(REGISTRY_APPROVAL_HINT);
  const { agentRegistry, targets: registryTargets } = registryApproved ? await promptAgentRegistry(config, ask, tell, agent) : {};
  const gasWarning = agentRegistry && linkGasWarning(technical, false);
  if (gasWarning) tell(gasWarning);
  const x402 = await promptX402(config, { tokens: amounts, maxBatchCalls: technical.maxBatchCalls }, ask, tell);
  const targets = { ...setupTargets(config, tokens, swaps), ...registryTargets };
  const limits = limitsSchema.parse({ ...(agentRegistry ? { agentRegistry } : {}), ...(x402 ? { x402 } : {}), tokens: amounts, recipients: { mode: "allowlist", addresses: recipients }, targets, swaps, ...technical, independentRpcOrigins: [], ...(swaps ? { trustedRpcOrigins: origins } : {}), maxGasCostWei });
  return { limits, tokens };
}

export function policySummary(limits: Limits, tokens: TokenInfo[], nativeSymbol = "CENT"): string {
  const lines = ["Permissions to review:"];
  for (const [address, caps] of Object.entries(limits.tokens)) {
    const token = tokens.find(token => token.address.toLowerCase() === address.toLowerCase());
    if (!token) throw new WalletError("validation_failed", "Cannot display an unresolved policy asset");
    const fmt = (value: string) => `${formatUnits(BigInt(value), token.decimals)} ${token.symbol}`;
    lines.push(`  ${token.symbol}: input per operation ${fmt(caps.perTransaction)}; daily INCLUDING gas ${fmt(caps.daily)}; maximum holdings ${fmt(caps.exposure)}; gas per operation ${fmt(caps.gasPayment)}`);
  }
  if (limits.agentRegistry) lines.push(`  Agent Registry parents: ${limits.agentRegistry.parents.join(", ") || "none"}; connections are permanent`);
  const x402 = limits.x402;
  // The USDC input limit per operation also bounds each payment, so the effective maximum is the lower of the two.
  const usdcCap = Object.entries(limits.tokens).find(([address]) => tokens.find(t => t.address.toLowerCase() === address.toLowerCase())?.symbol === "USDC")?.[1].perTransaction;
  const x402Max = x402 && usdcCap !== undefined && BigInt(usdcCap) < BigInt(x402.maxPerPayment) ? usdcCap : x402?.maxPerPayment;
  lines.push(`  x402 payments: ${!x402 ? "disabled" : `up to ${formatUnits(BigInt(x402Max!), 6)} USDC each, within the USDC limits; sites ${x402.origins.mode === "any" ? "ANY SITE" : x402.origins.origins.join(", ")}; sellers ${x402.payTo.mode === "any" ? "ANY ADDRESS" : x402.payTo.addresses.join(", ")}`}`);
  lines.push(`  Recipients: ${limits.recipients.mode === "any" ? "ANY ADDRESS" : limits.recipients.addresses.join(", ") || "none (transfers blocked)"}`,
    `  Swaps: ${limits.swaps ? `enabled; ${limits.maxSlippageBps / 100}% maximum slippage, ${limits.maxQuoteDeviationBps / 100}% quote deviation` : "disabled"}`,
    `  Trusted RPCs: ${limits.trustedRpcOrigins?.join(", ") || "none"}; independent RPCs: ${limits.independentRpcOrigins.join(", ") || "none"}`,
    `  Underlying gas ceiling: ${formatUnits(BigInt(limits.maxGasCostWei), 18)} ${nativeSymbol}; ${limits.maxGasUnits} gas units; ${formatUnits(BigInt(limits.maxFeePerGas), 9)} gwei; ${limits.maxBatchCalls} calls`,
    `  Contract permissions: ${JSON.stringify(limits.targets)}`,
    `  Expiry: ${limits.expiresAt ? new Date(limits.expiresAt).toISOString() : "none"}`,
    "Permitted requests can execute automatically. Requests outside these limits remain subject to wallet policy and exact-operation approval. Holdings above the exposure limit block spending.");
  return lines.join("\n");
}
