# Incentiv MCP Server

A local [Model Context Protocol](https://modelcontextprotocol.io) server for the [Incentiv](https://incentiv.io) blockchain. It runs on your computer over stdio and includes an encrypted, policy-constrained wallet. Keys stay on your computer and never enter MCP inputs or outputs.

Version 0.5.0. Authenticated spending policy and all transaction checks stay mandatory.

## Install

Requires Node.js 22.18 or newer.

```sh
npm install --global --ignore-scripts incentiv-mcp
incentiv-mcp setup
```

Setup chooses your app, sets spending permissions, asks you to save two passwords (administration and backup recovery) and verifies your backup. Restart the app and ask: **“Show the Incentiv network status, then my wallet balance.”** Setup never sends funds.

If you are upgrading, keep a verified encrypted backup. To reopen a wallet or restore its backup, use the build that last wrote it or a newer compatible build. See the [wallet upgrade guide](docs/wallet-usage.md#upgrade-an-existing-wallet).

Rerun `incentiv-mcp setup` to finish an interrupted setup or reconnect an existing wallet. Use `incentiv-mcp --wallet-profile second setup` only to create a separate wallet. Stop new signing at any time with `incentiv-mcp wallet disable`.

To run from a source checkout instead:

```sh
npm ci --ignore-scripts
npm run build
node --use-system-ca dist/index.js setup
```

See the [setup walkthrough](https://github.com/IncentivNetwork/incentiv-mcp/blob/main/docs/wallet-usage.md) for Codex, Claude Desktop, Cursor and other MCP clients, funding, a first transfer or swap, and recovery.

## Build, sign, broadcast

Chain builders never hold keys. Choose the signing flow for the object the builder returns.

- **Smart-account UserOperations.** Use `build_transfer`, `build_swap`, or `build_bridge_transfer_out`. Sign the 32 bytes of `sign_hash` as an EIP-191 personal message with the account owner key, then submit the operation and signature with `broadcast_user_operation`. If the bundler returns an unexpected hash or leaves submission uncertain, check the expected hash from the error before retrying. A bundler refusal covers only that attempt: an earlier send of the same signed operation may already be pending or included, which is why a retry can be refused with AA25 (invalid account nonce) or as an underpriced replacement. The result includes `user_op_hash`, so check it with `get_user_operation` before rebuilding, since a rebuilt operation takes a new nonce and would also execute. By default submission and canonical EntryPoint confirmation across the configured RPCs share a 45-second budget. A pending result includes the hash to track with `get_user_operation`. That lookup reads the explorer, which can lag the chain. It returns `transfers` only when EntryPoint receipt logs and explorer log indexes identify the operation. Check `transfer_scope` for `operation`, `bundle` (transaction-wide `bundle_transfers`), or `unavailable`. The explorer result is capped at 100 transfers per transaction before filtering. Check `transfers_truncated` for incomplete results. Use `wait: false` to return after submission.
- **Ordinary EIP-1559 transactions.** Use `build_transaction` or `build_bridge_transfer`. Sign each unsigned transaction with the source EOA key and submit the signed raw transaction with `broadcast_transaction`. Network verification, submission and the receipt wait share a 45-second budget. A node refusal covers only that attempt: an earlier send of the same bytes may still be mined, so the result includes the transaction hash to check. `build_transaction` takes the nonce after transactions pending at the RPC, so it queues behind a stuck transaction rather than replacing it. Never sign a replacement with a different nonce. For bridge-in, pass the same source `chain` for every step. Before sending the next step, verify that the intended transaction succeeded. If the result is `replaced`, check which transaction used the nonce and whether it performed the intended step. An insufficient positive Ethereum USDT allowance may require a reset, then approval, then transfer.

Local wallet transfers and swaps build, sign and submit automatically within your policy. Local wallet tools do not submit bridge operations.

## Tools

| Group | Tools |
| --- | --- |
| Read — account | `get_account`, `get_smart_account`, `get_portfolio`, `get_account_activity`, `get_transactions`, `get_transfers` |
| Read — market | `list_assets`, `get_asset`, `get_swap_quote`, `get_gas_payment_options`, `get_network_status` |
| Read — explorer | `get_transaction`, `get_user_operation`, `get_block`, `search` |
| Build (unsigned) | `build_transfer`, `build_swap`, `build_transaction` |
| Bridge | `get_bridge_routes`, `build_bridge_transfer`, `build_bridge_transfer_out`, `get_bridge_status` |
| Broadcast (signed) | `broadcast_user_operation`, `broadcast_transaction` |
| Local wallet (stdio only) | `create_agent_wallet`, `get_agent_wallet`, `send_transfer`, `send_swap`, `get_agent_operation`, `get_agent_registry_status`, `prepare_agent_link`, `sign_agent_link`, `link_agent` |
| x402 payments (stdio only) | `discover_x402_resources`, `get_x402_payment_requirements`, `pay_x402_resource` |

Notable behaviors:

- Token arguments accept a symbol (`USDC`), an address, or `CENT` for native. Canonical symbols and WCENT resolve to pinned addresses. Other symbols require a unique explorer match whose on-chain symbol agrees. Ambiguous symbols return candidate addresses, and unavailable or incomplete searches require a confirmed address.
- `build_transfer` and `build_swap` run Incentiv's on-chain **TransferGate** check as the smart account on each call in the final batch, including any gas-token payment. They warn if a transfer would be escrowed (`PENDING`) or rejected, and return the gas quote before anything is signed.
- Swaps route through WCENT automatically, handle native CENT on either side (wrap and unwrap), and enforce `slippage_bps` (default 1%). A `build_swap` result through the router reports `swap_deadline` (Unix seconds) and `swap_deadline_utc`, 15 minutes after the build. Broadcast before then: a later swap reverts and still pays gas, so build it again.
- `gas_token` pays gas through the Unified Token Paymaster. `get_gas_payment_options` estimates a typical transfer and returns the options it can price within 45 seconds. It checks USDC and WCENT independently of the explorer, and samples additional ERC-20 tokens from one explorer page. When `discovery_truncated` is true, the sample may omit eligible tokens. The `discovery_available`, `native_pricing_available`, and `token_pricing_available` flags show which sources responded. `temporarily_unavailable` lists individual tokens that could not be priced. If an account balance read fails, the estimate can still be returned with `balance_available: false` and no `sufficient` result.
- For `send_transfer`, `send_swap` and `link_agent`, choose an option with `wallet_supported: true`. Policy and balance checks still apply. Unsigned builders can also use other priced tokens with paymaster approval and a usable pool quote. Use the actual operation's quote for budgeting. Plain EVM transactions pay gas in the source chain's native token.
- Gas is estimated without a key. The server signs the estimation call with a throwaway ephemeral key that is never returned. The real owner signature is produced only on the client.
- `get_bridge_routes` lists configured routes offline. Set `include_gas: true` for live interchain fee quotes.

`get_transaction` returns up to 100 user operations and 100 transfers. Check `user_operations_available` and `transfers_available` before interpreting an empty list. For available lists, `user_operations_truncated` and `transfers_truncated` indicate whether more results exist.

EOAs appear only where raw EVM data does (balances, and the plain-transaction history behind `get_transactions`). `get_account_activity` lists user operations the account sent and is empty for EOAs. Use `get_transfers` for tokens received.

## Connect an agent to Portal

If the agent account is already deployed, call `sign_agent_link` with `parent` set to a Portal smart account that local policy allows. The agent signs its consent to that one parent and returns a Portal URL. The user trusts the agent in Portal and submits the connection from their own account, paying its fee. Do not call `link_agent` for this request. The consent expires after 24 hours, or earlier when local policy expires. Changing local policy afterwards does not withdraw it. To revoke outstanding consent, run `incentiv-mcp wallet agent-consent revoke` in your local terminal; see [expiry and cancellation](docs/agent-registry.md#expiry-and-cancellation).

Otherwise, call `prepare_agent_link` and open its Portal URL. Check the agent and parent smart-account addresses, approve the connection in Portal, and pass the returned approval JSON to `link_agent` with a fresh `request_id` UUID. Reuse that UUID for identical retries and check `get_agent_operation` for confirmation. The agent pays gas and can deploy in its first linking operation.

Existing wallets must approve the new capability manifest and review their policy before using the registry. Connections are permanent: neither this wallet nor Portal offers a way to disconnect them. See [agent connection and migration](https://github.com/IncentivNetwork/incentiv-mcp/blob/main/docs/agent-registry.md) for permissions, gas and stale approvals. `get_agent_registry_status` shows the current relationship. A connection does not authorize spending from the parent.

## Pay for x402 resources

The wallet can pay websites and APIs that charge per request with [x402](https://x402.org), in USDC from its smart account, using the `incentiv-userop` scheme of [`@incentiv/x402`](https://github.com/IncentivNetwork/incentiv-x402-public). It is off by default. In `incentiv-mcp setup`, choose to review permissions and set a maximum price and the sites and sellers the wallet may pay.

Use `discover_x402_resources` to search the facilitator's catalog. When `dynamic_price: true`, the seller prices each request separately and `listed_price` is only the last quote paid. Check the live price for your exact request with `get_x402_payment_requirements` before choosing `max_amount`. An unpaid POST can still act on the resource. Use `pay_x402_resource` with `max_amount` and a fresh `request_id` for a new purchase. The wallet checks the price against your cap and policy before signing. Gas is paid on top, either in USDC through the paymaster (about 0.03 USDC) or in CENT with `gas_token: "native"`. If delivery is uncertain, check the original request with `get_agent_operation` before buying again. A payment the seller may hold stays reserved until its nonce is resolved. See the [x402 guide](docs/x402.md#after-the-payment-is-sent) for retry and cancellation.

## Optional text screening with Agent Wormhole

Token names, revert reasons and decoded call data come from third parties, so an agent can be handed hostile text through them. You can screen that text with [Agent Wormhole](https://www.agentwormhole.com)'s `wormhole-x402`. It is off by default. The scanner is Wormhole's code, not Incentiv's, and it is not a dependency of this package: you install it, choose its version and upgrade it.

To enable it, run the server with the scanner installed and set `INCENTIV_WORMHOLE_SCREENING=on` in the MCP client's environment:

```bash
npx -y -p incentiv-mcp -p wormhole-x402@0.11.0 incentiv-mcp
```

Incentiv tests against `0.11.x`. Wormhole's rules change between versions, so read its release notes before upgrading.

Screening runs offline inside the local process and sends nothing to Wormhole. It covers token symbols and names (including their use in summaries), explorer method names, revert reasons, decoded call data and error text. Text with a critical or high finding, or too long to scan, is replaced with a marker such as `[withheld: Wormhole X402-202]` or `[withheld: Wormhole abstain]`. Addresses, amounts, balances, hashes and raw calldata are never touched.

Results report `wormhole: { decision, codes, severity, withheld, version }`. Tool errors keep their plain-text format and carry the verdict in `_meta.wormhole`; wallet errors include it next to the error code. `allow` only means no critical or high finding: medium findings stay visible in `codes`. The rules are English-only and miss reworded instructions, so treat third-party text as untrusted either way.

If the scanner is missing, throws, or fails its startup self-test (`wormhole canary failed` on stderr), the affected text is withheld and marked `unchecked`. The server keeps serving structured data.

## Configuration

The server registers nine wallet tools and three x402 tools without touching storage until one is called. `wallet doctor` checks the network and bundler without opening a wallet. `wallet init` creates a disabled wallet, and `wallet policy configure` sets the administration password through a no-echo terminal prompt. `wallet backup --out <file>` writes an encrypted backup, and `wallet restore --in <file>` restores into an empty namespace. `wallet capabilities approve` approves new capabilities, such as the Agent Registry, and keeps the account; a configuration that changes anything else also needs `--previous <config.json>`. See [wallet storage and CLI](https://github.com/IncentivNetwork/incentiv-mcp/blob/main/docs/wallet-storage.md).

Runtime dependencies are exact, and the full dependency graph is published in `npm-shrinkwrap.json`. Installation never runs a wallet migration.

The built-in network is defined in [src/mainnet.json](https://github.com/IncentivNetwork/incentiv-mcp/blob/main/src/mainnet.json): an immutable network identity, a versioned capability manifest, hash-pinned account creation bytecode, and independently replaceable endpoints. Local stdio startup verifies the Incentiv RPC chain ID, genesis, contract code hashes, factory beacon, account implementation and account derivation. A failed local check prevents startup. Live bridge tools verify the chains they use, and a remote broadcast verifies its selected chain. Registry checks run before registry operations and capability approval.

Endpoint overrides keep that identity:

| Env var | Default | Purpose |
| --- | --- | --- |
| `INCENTIV_RPC_URL` | `https://rpc.incentiv.io` | JSON-RPC node. |
| `INCENTIV_BUNDLER_URL` | `https://bundler.incentiv.io` | ERC-4337 bundler. |
| `INCENTIV_EXPLORER_API_URL` | `https://explorer.incentiv.io/api/v2` | Blockscout v2 REST API. |
| `INCENTIV_EXPLORER_URL` | `https://explorer.incentiv.io` | Explorer for links. |
| `INCENTIV_PORTAL_URL` | `https://portal.incentiv.io/agents` | Portal page that agent connection links open. Must be an `https://` URL on `incentiv.io` or one of its subdomains. |
| `INCENTIV_X402_FACILITATOR_URL` | `https://x402.incentiv.io` | Facilitator whose catalog `discover_x402_resources` reads. Must be an `https` origin. Payments go to each seller, not here. |
| `INCENTIV_NETWORK_CONFIG` | Built-in mainnet configuration | Absolute path to one complete network JSON file. |

Individual overrides such as `INCENTIV_CHAIN_ID`, `INCENTIV_ENTRY_POINT` or `INCENTIV_ACCOUNT_FACTORY` are rejected. Custom networks need a complete configuration with valid content-derived IDs; see [network configuration](https://github.com/IncentivNetwork/incentiv-mcp/blob/main/docs/network-configuration.md). Setting `manifest.bridge.enabled=false` removes the four bridge tools (20 public tools instead of 24).

## Data sources

The default network uses these services for chain data and x402 discovery.

- **RPC** (`rpc.incentiv.io`): live state, native balances, `code`, nonces, contract reads (paymaster config, quotes, TransferGate, `BulkBalanceReader`) and gas estimation.
- **Bundler** (`bundler.incentiv.io`): ERC-4337 user-operation submission and gas estimation.
- **Explorer** (`explorer.incentiv.io/api/v2`, Blockscout v2 with its Account-Abstraction service): token discovery, labels, USD prices, transfers, transactions, blocks and user operations.
- **x402 facilitator** (`x402.incentiv.io`): catalog listings and search. The wallet sends quote requests and signed payments directly to the seller.

### Reading a portfolio

`get_portfolio` reads the native balance, token balances and token decimals at the same block and checks that block's hash again before returning. It always checks canonical tokens and WCENT, even when the explorer is unavailable. A lagging explorer can omit holdings. The balances themselves come from the chain.

Account discovery has 10 seconds. If it fails or returns an incomplete list, the tool keeps the holdings it found and waits up to 5 seconds for the explorer's token catalog to find additional tokens. The whole call has a 45-second deadline.

| Result | How to interpret it |
|---|---|
| `discovery_available: false` | Account discovery failed. Other holdings may be missing. |
| `discovery_truncated: true` | Discovery returned a partial list. Other holdings may be missing. |
| `unreadable_tokens` | The listed balances are unknown. Never count them as zero. |
| `raw` without `balance` | Token decimals were unavailable. The amount is in base units. |
| `total_value_usd_excl_native` | A subtotal for priced tokens only. It excludes native CENT and is absent when no holdings could be valued. |
| `valuation_warning` | A USD value or the subtotal exceeded the supported numeric range and was omitted. |

### Reading the local wallet

For a configured wallet, `get_agent_wallet` reports `reason: "policy_expired"` when signing is enabled but the deadline has passed. If signing is disabled, `wallet_disabled` takes priority even when the policy has expired. Check `next_action` for [renewal instructions](docs/wallet-usage.md#expired-policy). Saving a renewed policy enables signing.

`get_agent_wallet` fails if it cannot read the native balance or a policy-listed token. If a read of any other pinned token fails, that token is missing from `balances` and `spendable_before_new_gas`, and its address is listed in `unavailable_balance_assets`. Treat that balance as unknown, not zero.

## Development

```bash
npm install
npm run ci          # offline tests + typecheck
npm run build       # tsc -> dist/
node test-live.mjs  # live checks: keyless build yields a correct userOpHash; signing scheme
node test-mcp.mjs   # stdio smoke test, including bundler rejection of a wrong-owner signature
```

Built on `@modelcontextprotocol/sdk` and `viem`. The ERC-4337 v0.7 build path (packing, hashing, paymaster math, keyless gas estimation) is implemented against Incentiv's deployed contracts. The user-op hash and EIP-191 signature scheme are verified against the on-chain EntryPoint and SignatureVerifier in `test-live.mjs`.

See [contributor validation](https://github.com/IncentivNetwork/incentiv-mcp/blob/main/.github/contributor-validation.md) for the local Agent Registry fork test and the opt-in x402 mainnet suite.

## Automated local wallet

Configure the wallet policy once. Transfers and swaps within that policy then execute automatically through the local MCP, using the configured-RPC trust model.

Keep in mind that this is a hot wallet on your computer. The policy applies to what AI apps ask it to do through this MCP server. Programs running as your OS user, including an AI app with shell access, can access the wallet's stored secret and sign anything the wallet can sign outside the MCP spending limits, including spending its full balance. Fund it with amounts you are comfortable keeping on this computer, and to keep the wallet out of reach of AI apps with shell access, run them as another OS user or in a sandbox. See [wallet storage](https://github.com/IncentivNetwork/incentiv-mcp/blob/main/docs/wallet-storage.md). To use only the public Incentiv RPC for swaps, include `"trustedRpcOrigins": ["https://rpc.incentiv.io"]` in the policy you authenticate locally. Without it, independent-source verification is required. Private keys stay in local custody.
