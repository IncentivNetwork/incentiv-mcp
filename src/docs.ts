import type { Config } from "./config.js";
import { publicServiceUrl } from "./public-output.js";
import type { ToolDoc } from "./tools.js";
import { getBridgeConfig } from "./bridge.js";
import { onboardingHtml, onboardingScript, troubleshootingHtml } from "./onboarding-docs.js";
import { brandLogo, brandFonts } from "./brand-assets.js";
import { docsStyles } from "./docs-styles.js";
import { WALLET_TOOL_NAMES as WALLET_TOOLS, X402_TOOL_NAMES as X402_TOOLS } from "./wallet/tool-names.js";

/**
 * Documentation rendered from the tool catalog, so it stays in step with the
 * registered tools. Served as an MCP resource and as a local HTML page.
 */

const walletStatus = "For an expired policy, get_agent_wallet reports policy_expired unless signing is disabled. In that case wallet_disabled takes priority. Check next_action for renewal instructions. Saving a renewed policy enables signing.";

/** Grouping follows the tool naming. */
const GROUPS: { title: string; blurb: string; match: (t: ToolDoc) => boolean }[] = [
  {
    title: "Local wallet",
    blurb: "Configure policy once; permitted transfers and swaps then execute automatically within those limits.",
    match: (t) => WALLET_TOOLS.includes(t.name),
  },
  {
    title: "x402 payments",
    blurb: "Find, price and pay for x402-protected HTTP resources in USDC from the local wallet, within its x402 policy.",
    match: (t) => X402_TOOLS.includes(t.name),
  },
  {
    title: "Accounts & balances",
    blurb: "For any EOA or smart account, get_portfolio reads balances and token decimals at the same block. If decimals are unavailable, use raw as an amount in base units. The USD subtotal excludes the native coin and tokens without a price.",
    match: (t) => ["get_account", "get_smart_account", "get_portfolio", "get_account_activity", "get_transactions", "get_transfers"].includes(t.name),
  },
  {
    title: "Market data",
    blurb: "The token registry, DEX quotes, and what it costs to transact. For wallet transfers, swaps and agent links, choose a get_gas_payment_options result with wallet_supported: true. Policy and balance checks still apply.",
    match: (t) => ["list_assets", "get_asset", "get_swap_quote", "get_gas_payment_options", "get_network_status"].includes(t.name),
  },
  {
    title: "Explorer",
    blurb: "Direct lookups by hash, number, or free-form query.",
    match: (t) => ["get_transaction", "get_user_operation", "get_block", "search"].includes(t.name),
  },
  {
    title: "Build — unsigned",
    blurb: "Returns a complete operation with an empty signature plus the hash to sign. Nothing is signed or sent.",
    match: (t) => t.name.startsWith("build_") && !t.name.startsWith("build_bridge"),
  },
  {
    title: "Bridge",
    blurb: "The official Incentiv Bridge, over Hyperlane warp routes.",
    match: (t) => t.name.includes("bridge"),
  },
  {
    title: "Broadcast — signed",
    blurb: "Relay operations you already signed.",
    match: (t) => t.name.startsWith("broadcast_"),
  },
];

function grouped(tools: ToolDoc[]): { title: string; blurb: string; tools: ToolDoc[] }[] {
  const seen = new Set<string>();
  const out = GROUPS.map((g) => {
    const list = tools.filter((t) => !seen.has(t.name) && g.match(t));
    list.forEach((t) => seen.add(t.name));
    return { title: g.title, blurb: g.blurb, tools: list };
  }).filter((g) => g.tools.length);
  const rest = tools.filter((t) => !seen.has(t.name));
  if (rest.length) out.push({ title: "Other", blurb: "", tools: rest });
  return out;
}

const esc = (s: string): string =>
  s.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;");

/** Markdown documentation, served as an MCP resource. */
export function renderMarkdown(cfg: Config, tools: ToolDoc[]): string {
  const { routes: ROUTES, remoteChains: REMOTE_CHAINS } = getBridgeConfig(cfg);
  const bridgeTokens = [...new Set(ROUTES.map((r) => r.token))];
  const lines: string[] = [
    `# Incentiv MCP Server`,
    ``,
    `A local MCP server for the Incentiv blockchain (chain ${cfg.identity.chainId}, native ${cfg.identity.nativeSymbol}).`,
    `It exposes chain tools plus a local wallet. Private key material stays inside this local process and is never returned through MCP.`,
    ``,
    `## Install`,
    ``,
    "```sh",
    "npm install --global --ignore-scripts incentiv-mcp",
    "incentiv-mcp setup",
    "```",
    ``,
    `Setup chooses your AI app, sets spending permissions, and verifies an encrypted backup. Save your administration and backup recovery passwords separately and enter them only in your own terminal. Setup never sends funds.`,
    ``,
    `For manual setup, copy the absolute command, arguments, and environment that setup prints. Keep any wallet profile option in the arguments and fill in endpoint URL placeholders directly in the app configuration.`,
    ``,
    `Restart your app and ask: "Show the Incentiv network status, then show my Incentiv wallet balance."`,
    ``,
    ...(cfg.manifest.agentRegistry ? [
      `## Agent connections`,
      ``,
      `For a deployed agent, call \`sign_agent_link\` with \`parent\` set to a Portal account allowed by local wallet policy. The agent signs its consent to that parent, and the user submits the connection in Portal after trusting the agent; do not call \`link_agent\`. Otherwise call \`prepare_agent_link\`, open the first-party Portal URL, and approve the displayed smart-account addresses. Pass Portal's approval JSON to \`link_agent\` with a new request UUID. Parent approvals expire after minutes and become invalid if the parent links another agent or cancels its outstanding approvals. Gas and local wallet policy still apply. Use \`incentiv-mcp wallet agent-consent revoke\` in your terminal to withdraw outstanding agent-signed consent. The parent can still submit until the revocation confirms. Connections are permanent: neither this wallet nor Portal offers a way to disconnect them. Use \`get_agent_registry_status\` for current state.`,
      ``,
    ] : []),
    `## How writing works`,
    ``,
    `Configure policy once in your own terminal. Permitted transfers and swaps then execute automatically within those limits. New and restored wallets start disabled. \`wallet disable\` stops new signing and rebroadcast.`,
    walletStatus,
    `Wallet sends require a stable request UUID. They enforce policy, validate locally, journal before submission, and retry identical signed bytes. Never ask the user for passwords in chat; the administration passphrase never enters MCP.`,
    ``,
    `For a smart-account UserOperation from \`build_transfer\`, \`build_swap\`${cfg.manifest.bridge.enabled ? " or `build_bridge_transfer_out`" : ""}, sign the 32 bytes of \`sign_hash\` as an EIP-191 personal message with the account owner key. Submit the operation and signature with \`broadcast_user_operation\`. If the bundler returns an unexpected hash or leaves submission uncertain, check the expected operation hash from the error before retrying. A bundler refusal covers only that attempt. An earlier send of the same signed operation may be pending or included, so check \`user_op_hash\` with \`get_user_operation\` before rebuilding with a new nonce. Broadcast a \`build_swap\` result before its \`swap_deadline\`. By default submission and canonical EntryPoint confirmation across the configured RPCs share a 45-second budget. Use \`wait: false\` to return after submission. \`get_user_operation\` looks up the hash in the explorer, which can lag the chain.`,
    ``,
    `For \`build_transaction\`${cfg.manifest.bridge.enabled ? " or `build_bridge_transfer`" : ""}, sign each returned EIP-1559 transaction with the source EOA key and send its raw bytes with \`broadcast_transaction\`. A node refusal covers only that attempt. If the signed transaction could be decoded, the result includes its hash. An earlier send of the same bytes may be mined, so check the hash before replacing and keep the same nonce. \`build_transaction\` takes the nonce after transactions pending at the RPC, so it queues behind a stuck transaction rather than replacing it.`,
    ``,
    `A smart-account address can receive funds before deployment. When building the account's first UserOperation, supply the owner so the operation can deploy the account.`,
    ``,
    `## x402 payments`,
    ``,
    `x402 requires Incentiv Mainnet and a configured USDC token. Enable it in \`incentiv-mcp setup\` through **review permissions**. When discovery shows \`dynamic_price: true\`, the listed price is only the last quote paid. Check your exact request with \`get_x402_payment_requirements\` before calling \`pay_x402_resource\`. An unpaid POST can still have side effects. Use \`get_agent_operation\` to check settlement before paying again. Cancelling before the request is written stops that attempt. A seller that already received a signed payment can still settle it after cancellation or wallet disable. See the [x402 guide](https://github.com/IncentivNetwork/incentiv-mcp/blob/main/docs/x402.md) for retry and cancellation.`,
    ``,
    ...(cfg.manifest.bridge.enabled ? [
      `## Bridge`,
      ``,
      `Tokens: ${bridgeTokens.join(", ")}. Chains: ${Object.values(REMOTE_CHAINS).map((c) => c.name).join(", ")}.`,
      `Use \`get_bridge_routes\` for configured routes or set \`include_gas: true\` for live interchain fees. Live estimates share an eight-second deadline. Inspect each direction for an unavailable quote and \`network_unverified\` for network or contract pin mismatches. Remote bridge checks run when a tool needs that chain. For inbound bridging, sign and broadcast each EIP-1559 transaction in order on the source chain. Before sending the next step, verify the intended transaction succeeded. If the result is \`replaced\`, check what the replacement executed. An insufficient positive Ethereum USDT allowance can add a reset before approval. Inbound bridging also requires source-chain gas. Bridging out attaches the interchain fee as value in ${cfg.identity.nativeSymbol}, which the account must hold even with a paymaster.`,
    ] : [`Bridge capability is disabled in this network configuration.`]),
    ``,
    `## Tools (${tools.length})`,
    ``,
  ];
  for (const g of grouped(tools)) {
    lines.push(`### ${g.title}`, ``);
    if (g.blurb) lines.push(g.blurb, ``);
    for (const t of g.tools) {
      const params = t.params.map((p) => (p.required ? p.name : `${p.name}?`)).join(", ") || "—";
      lines.push(`- **\`${t.name}\`** (${params})${t.readOnly ? "" : t.pays ? " — *signs a payment that a third party settles from the wallet*" : t.signs ? " — *signs, never submits*" : t.requests ? " — *sends your request to a third party*" : " — *changes chain state*"}`);
      if (t.description) lines.push(`  ${t.description}`);
    }
    lines.push(``);
  }
  lines.push(
    `## Endpoints this server reads`,
    ``,
    `- RPC \`${publicServiceUrl(cfg.endpoints.rpcUrls[0])}\` — live state and contract reads`,
    `- Bundler \`${publicServiceUrl(cfg.endpoints.bundlerUrl)}\` — ERC-4337 estimation and submission`,
    `- Explorer API \`${publicServiceUrl(cfg.endpoints.explorerApiUrl)}\` — token discovery, labels, USD prices and indexed history`,
    `- x402 discovery uses the facilitator (default \`x402.incentiv.io\`). The wallet sends quote requests and payments to the seller.`,
  );
  return lines.join("\n");
}

/**
 * The complete documentation as one self-contained HTML page. Everything is
 * inline: no external assets and no follow-up requests.
 */
export function renderHtml(cfg: Config, tools: ToolDoc[]): string {
  const { routes: ROUTES, remoteChains: REMOTE_CHAINS } = getBridgeConfig(cfg);
  const bridgeTokens = [...new Set(ROUTES.map((r) => r.token))];
  const chainNames = Object.values(REMOTE_CHAINS).map((c) => c.name);

  const walletNames = new Set([...WALLET_TOOLS, ...X402_TOOLS]);
  const chainTools = tools.filter(tool => !walletNames.has(tool.name));
  const toolHtml = grouped(chainTools)
    .map(
      (g) => `
      <div class="group">
        <div class="ghead"><h3>${esc(g.title)}</h3><span class="count">${g.tools.length} tool${g.tools.length === 1 ? "" : "s"}</span></div>
        ${g.blurb ? `<p class="gblurb">${esc(g.blurb)}</p>` : ""}
        <div class="cards">
          ${g.tools
            .map(
              (t) => `<details class="tool-entry">
            <summary>${esc(t.name)}<span class="tool-kind">${t.readOnly ? "Read / prepare" : t.pays ? "Pay" : t.requests ? "Request" : "Submit"}</span></summary>
            <p>${esc(t.description ?? "")}</p>
            <div class="params">${
              t.params.length
                ? t.params.map((p) => `<span class="p${p.required ? "" : " opt"}">${esc(p.name)}${p.required ? "" : " (optional)"}</span>`).join("")
                : `<span class="p opt">no arguments</span>`
            }</div>
          </details>`,
            )
            .join("")}
        </div>
      </div>`,
    )
    .join("");

  // Bridge routes, grouped by token.
  const routeRows = bridgeTokens
    .map((tok) => {
      const rs = ROUTES.filter((r) => r.token === tok);
      const chains = rs.map((r) => REMOTE_CHAINS[r.chain].name).join(", ");
      const approve = rs[0].remoteStandard === "collateral" ? "Yes" : "No";
      const note =
        tok === "CENT"
          ? "Incentiv's own coin. Burns on the source chain, so bringing it in is a single transaction — the way to obtain CENT before bridging anything out."
          : rs[0].remoteStandard === "collateral"
            ? "The source chain escrows the canonical asset, so an approval comes first."
            : "Burns on the source chain; no approval needed.";
      return `<tr><td class="mono">${esc(tok)}</td><td>${esc(chains)}</td><td class="mono">${approve}</td><td class="muted">${esc(note)}</td></tr>`;
    })
    .join("");

  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Incentiv MCP | Local server</title>
<meta name="description" content="Install the Incentiv MCP server on your computer, keep wallet keys local, and connect Codex, Claude Desktop or Cursor.">
<style>${brandFonts}
${docsStyles}</style>
</head>
<body>
<a class="skip-link" href="#main">Skip to setup</a>
<div class="wrap">
<header class="topbar"><a class="brand" href="https://incentiv.io/" aria-label="Incentiv home">${brandLogo}<span>MCP</span></a><nav aria-label="Main navigation"><a href="#setup">Install</a><a href="#tools">Tools</a><a href="#troubleshooting">Help</a></nav></header>
<main id="main">
<div class="hero"><div><p class="eyebrow">Incentiv for AI apps</p><h1>Run Incentiv<br>on <em>your computer.</em></h1></div><p class="lede">A local MCP server connects your AI app to Incentiv's onchain tools. Your local wallet keys stay on this computer. Automatic wallet spending follows the permissions you set.</p></div>
${onboardingHtml(chainTools.length + walletNames.size)}
${cfg.manifest.bridge.enabled ? `<section>
  <p class="kicker">Cold start</p>
  <h2>From funds on another chain to acting on Incentiv</h2>
  <p class="intro">An agent holding assets elsewhere can reach Incentiv without a person in the loop, and without holding ${esc(cfg.identity.nativeSymbol)} first. Every step is a build the agent signs itself.</p>
  <div class="seq">
    <div class="si"><div class="n">1</div><div>
      <h3>Find its account <span class="tag">server</span></h3>
      <p><span class="tool">get_smart_account</span> turns the agent's owner key into the account it controls. The address is deterministic and exists immediately — it can receive funds long before anything is deployed there.</p>
    </div></div>
    <div class="si"><div class="n">2</div><div>
      <h3>Bridge funds to that address <span class="tag">server</span></h3>
      <p><span class="tool">build_bridge_transfer</span> constructs the source-chain transactions. These include an allowance reset for Ethereum USDT when required, an approval where the route escrows collateral, and the transfer. The destination is the address from step 1, even though nothing is deployed there yet.</p>
    </div></div>
    <div class="si you"><div class="n">3</div><div>
      <h3>Sign and send on the source chain <span class="tag">you</span></h3>
      <p>The agent signs with its own key and submits each transaction through <span class="tool">broadcast_transaction</span> with that chain named. Verify that each intended transaction succeeded before submitting the next step. Delivery is visible through <span class="tool">get_bridge_status</span>.</p>
    </div></div>
    <div class="si"><div class="n">4</div><div>
      <h3>Act, deploying the account in the same breath <span class="tag">server</span></h3>
      <p><span class="tool">build_transfer</span> or <span class="tool">build_swap</span> with the <code>owner</code> argument builds an operation that creates the account and does the work atomically. Pass <code>gas_token</code> and the bridged token pays the fee, so no ${esc(cfg.identity.nativeSymbol)} is needed at any point.</p>
    </div></div>
  </div>
</section>

` : ""}<section>
  <p class="kicker">Example</p>
  <h2>Sending 10 USDC, fee paid in USDC</h2>
  <p class="intro">A transfer from an account holding no ${esc(cfg.identity.nativeSymbol)} — the paymaster covers the fee in USDC, and the whole thing is one atomic operation.</p>
<pre><code><span class="c">// 1 — ask the server to build it (nothing signed, nothing sent)</span>
<span class="k">build_transfer</span>({
  account:   <span class="k">"0x2b2d…c8d6"</span>,
  token:     <span class="k">"USDC"</span>,
  to:        <span class="k">"0xA399…b64e"</span>,
  amount:    <span class="k">"10"</span>,
  gas_token: <span class="k">"USDC"</span>            <span class="c">// pay the fee in USDC, not ${esc(cfg.identity.nativeSymbol)}</span>
})

<span class="c">// → returns</span>
{
  action:         <span class="k">"TRANSFER"</span>,
  transfer_gate:  [{ result: <span class="k">"APPROVED"</span>, ok: true }],
  gas_payment:    <span class="k">"0.026 USDC (via Unified Token Paymaster)"</span>,
  user_operation: { sender: …, nonce: …, signature: <span class="w">"0x"</span> },
  sign_hash:      <span class="w">"0xafa1…ec37"</span>,
  signing_scheme: <span class="k">"EIP-191 personal_sign over sign_hash by the account owner key"</span>
}

<span class="c">// 2 — sign it yourself. The server is not involved.</span>
<span class="w">const</span> signature = <span class="w">await</span> owner.signMessage({ message: { raw: sign_hash } })

<span class="c">// 3 — hand it back to be delivered</span>
<span class="k">broadcast_user_operation</span>({ user_operation, signature })
<span class="c">// → { user_op_hash: "0x9d1f…67ec", status: "confirmed" }</span>
</code></pre>
</section>

<section>
  <p class="kicker">Example</p>
  <h2>Sending 10 USDC, fee paid in USDC</h2>
  <p class="intro">A transfer from an account holding no ${esc(cfg.identity.nativeSymbol)} — the paymaster covers the fee in USDC, and the whole thing is one atomic operation.</p>
<pre><code><span class="c">// 1 — ask the server to build it (nothing signed, nothing sent)</span>
<span class="k">build_transfer</span>({
  account:   <span class="k">"0x2b2d…c8d6"</span>,
  token:     <span class="k">"USDC"</span>,
  to:        <span class="k">"0xA399…b64e"</span>,
  amount:    <span class="k">"10"</span>,
  gas_token: <span class="k">"USDC"</span>            <span class="c">// pay the fee in USDC, not ${esc(cfg.identity.nativeSymbol)}</span>
})

<span class="c">// → returns</span>
{
  action:         <span class="k">"TRANSFER"</span>,
  transfer_gate:  [{ result: <span class="k">"APPROVED"</span>, ok: true }],
  gas_payment:    <span class="k">"0.026 USDC (via Unified Token Paymaster)"</span>,
  user_operation: { sender: …, nonce: …, signature: <span class="w">"0x"</span> },
  sign_hash:      <span class="w">"0xafa1…ec37"</span>,
  signing_scheme: <span class="k">"EIP-191 personal_sign over sign_hash by the account owner key"</span>
}

<span class="c">// 2 — sign it with the owner key. The server is not involved.</span>
<span class="w">const</span> signature = <span class="w">await</span> owner.signMessage({ message: { raw: sign_hash } })

<span class="c">// 3 — hand it back to be delivered</span>
<span class="k">broadcast_user_operation</span>({ user_operation, signature })
<span class="c">// → { user_op_hash: "0x9d1f…67ec", status: "confirmed" }</span>
</code></pre>
</section>

<section id="tools" class="reference">
  <p class="kicker">Tool reference</p>
  <h2>${chainTools.length} chain tools.</h2>
  <p class="intro">Expand a tool to see its description and arguments. Optional arguments are labeled. Token arguments accept a symbol (<code>USDC</code>), a contract address, or <code>${esc(cfg.identity.nativeSymbol)}</code> for the native coin.</p>
  ${toolHtml}
  <aside class="local-tools"><h3>${WALLET_TOOLS.length + X402_TOOLS.length} wallet tools.</h3><p>These tools operate on the wallet on this computer, including paying for x402 resources, and are available only in the local server.</p><p>${esc(walletStatus)}</p><p>${[...WALLET_TOOLS, ...X402_TOOLS].map(name => `<code>${name}</code>`).join(" · ")}</p><a href="#setup">Install and set up →</a></aside>
</section>

${cfg.manifest.bridge.enabled ? `<section>
  <p class="kicker">Bridge</p>
  <h2>What moves, and where</h2>
  <p class="intro">The official Incentiv Bridge, over Hyperlane warp routes, connecting ${esc(chainNames.join(", "))}. Use <code>get_bridge_routes</code> with <code>include_gas: true</code> for live interchain fees.</p>
  <div class="tscroll"><table>
    <thead><tr><th>Token</th><th>Chains</th><th class="mono">Approval to bridge in?</th><th>Notes</th></tr></thead>
    <tbody>${routeRows}
    </tbody>
  </table></div>
  ${cfg.manifest.bridge.note ? `<p class="muted">${esc(cfg.manifest.bridge.note)}</p>` : ""}
  <div class="note warm"><b>Bridging in costs source-chain gas; bridging out costs ${esc(cfg.identity.nativeSymbol)}.</b> Sending assets to Incentiv needs a fraction of a cent of ETH or BNB. Sending them back attaches the interchain fee as value on the call — which a paymaster cannot sponsor, only the transaction fee — so the account must hold that ${esc(cfg.identity.nativeSymbol)} outright.</div>
</section>

` : ""}<section>
  <p class="kicker">Behaviour</p>
  <h2>Details the tools handle for you</h2>
  <div class="two">
    <div class="panel"><h3>Accounts appear before they exist</h3><p>An account is created by its first signed operation. Until then the address is real and can hold funds while showing no code — which is what makes funding it ahead of deployment work.</p></div>
    <div class="panel"><h3>The signer is an ordinary key</h3><p>Accounts are controlled by a standard EOA key, so an agent can hold and use it like any other Ethereum key. Passkeys are not used.</p></div>
    <div class="panel"><h3>Fees payable in any supported token</h3><p>Pass <code>gas_token</code> and the operation is built the way the Unified Token Paymaster requires, priced through the on-chain quoter with the paymaster's own validation maths.</p></div>
    <div class="panel"><h3>Compliance is surfaced before signing</h3><p>Every call in a built batch runs through the on-chain TransferGate, so a transfer that would be escrowed or blocked is reported while it is still free to abandon.</p></div>
    <div class="panel"><h3>Balances are read on-chain</h3><p>Portfolio balances and token decimals come from the same block. If explorer discovery fails, the server still checks canonical tokens and WCENT. Other holdings may be missing.</p></div>
    <div class="panel"><h3>Swaps route themselves</h3><p>All pools pair against wrapped ${esc(cfg.identity.nativeSymbol)}, so swaps route through it automatically, wrap and unwrap the native coin on either side, and enforce your slippage.</p></div>
  </div>
</section>

<section>
  <p class="kicker">Sources &amp; limits</p>
  <h2>Where the data comes from</h2>
  <p class="intro">The server uses these endpoints for chain data. For x402, it searches the facilitator’s catalog (default <code>x402.incentiv.io</code>) and sends quote requests and payments to the seller.</p>
<pre><code>RPC        ${esc(publicServiceUrl(cfg.endpoints.rpcUrls[0]))}        <span class="c">live state, contract reads, gas</span>
bundler    ${esc(publicServiceUrl(cfg.endpoints.bundlerUrl))}    <span class="c">ERC-4337 estimation and submission</span>
explorer   ${esc(publicServiceUrl(cfg.endpoints.explorerApiUrl))} <span class="c">token discovery, labels, USD prices and indexed history</span></code></pre>
  <h3 style="margin-top:26px">What it deliberately does not do</h3>
  <ul>
    <li><b>Chain builders return unsigned transactions.</b> Local wallet signing happens on this computer under the authenticated policy or with explicit terminal authorization.</li>
    <li><b>Building for an undeployed account needs its owner.</b> Pass <code>owner</code> and the operation deploys the account as it runs; without it the tools will not guess who controls an address.</li>
    <li><b>No NFT tools.</b> Portfolio discovery covers ERC-20 holdings. There are no dedicated NFT read or transfer tools.</li>
    ${cfg.manifest.bridge.enabled && cfg.manifest.bridge.note ? `<li>${esc(cfg.manifest.bridge.note)}</li>` : ""}
    <li><b>USD values cover priced tokens only.</b> The subtotal is omitted when no holdings can be valued or the sum exceeds the supported numeric range.</li>
  </ul>
</section>

${troubleshootingHtml()}
</main>
<footer><p>Incentiv MCP · Chain ${cfg.identity.chainId}</p><p><a href="https://incentiv.io/">Incentiv ↗</a> &nbsp; <a href="https://github.com/IncentivNetwork/incentiv-mcp">GitHub ↗</a></p></footer>
<div id="copy-status" class="copy-status" role="status" aria-live="polite"></div>

</div>
<script>${onboardingScript}</script>
</body>
</html>`;
}
