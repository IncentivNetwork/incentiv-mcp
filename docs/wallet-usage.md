# Set up Incentiv in your AI app

## Local MCP: a wallet on your computer

### 1. Install

Install [Node.js](https://nodejs.org/) 22.18 or newer and reopen your terminal. These commands work in PowerShell on Windows and a terminal on macOS or Linux.

```sh
npm install --global --ignore-scripts incentiv-mcp
incentiv-mcp setup
```

The wizard registers the absolute Node and package paths; users do not need to calculate installation paths. Setup and wallet commands use the system certificate store on supported Node versions, with certificate verification enabled.

To run from a source checkout instead, use `npm ci --ignore-scripts`, `npm run build`, then `node --use-system-ca dist/index.js setup`, and replace `incentiv-mcp` in the commands below with `node --use-system-ca dist/index.js`.

### Upgrade an existing wallet

Keep a verified encrypted backup. Use the build that last wrote the wallet or backup, or a newer compatible build. Version 0.5.0 writes journal fields that 0.4.0 and earlier reject. This includes native replacement history, main-lane settlement and compaction records, operations another signer used the nonce for, unsigned approval reviews and the nonce markers on approved requests, x402 seller listing extensions, and issued registry consent metadata and revocations. After using a wallet with 0.5.0, don't go back to 0.4.0. If a downgrade reports `wallet_recovery_required`, or refuses a backup with `backup_authentication_failed` although the recovery passphrase is right, reinstall a compatible build before attempting recovery. An earlier build can also reject a live journal while it contains x402 request ownership. Portable backups omit that ownership. A transfer or swap that 0.4.0 left waiting for review, or approved but did not sign, must be reviewed again after the upgrade: retry it with the same request ID and approve the new review. Signed requests are not affected.

#### Existing wallets from the previous implementation

The package pins IncentivAccount 2.1.0, already active on mainnet. Check the upgrade state with:

```sh
incentiv-mcp wallet doctor
incentiv-mcp wallet upgrade-implementation
```

Use the same `--wallet-profile NAME` if your wallet is in a named profile. The
upgrade displays the old/new implementation and requires your existing
administration password in your terminal. An unconfigured wallet instead asks
you to choose a policy and administration password. Your account address, keys,
history and pending signed operations are preserved. The command sends no funds
and leaves sending disabled; check pending operations and review policy using
`setup` or `wallet policy configure` before enabling it again. Do not delete the
wallet or create a replacement to work around a mismatch. New wallets use the
current implementation directly. To use the Agent Registry afterward, run
`wallet capabilities approve`; see [Agent Registry](agent-registry.md).

For an old encrypted backup, restore into an empty profile with:

```sh
incentiv-mcp wallet restore --in PATH --upgrade-implementation
```

This requires both the backup recovery password and the existing administration
password. The original backup is preserved. Current backups use ordinary restore.
Keep every other copy of the same account disabled before enabling a restored copy.
An identity mismatch still blocks wallet access; do not bypass that check.

### 2. Follow setup in your own terminal

1. Choose **Codex**, **Claude Desktop**, **Cursor**, or manual configuration.
2. Wait for network identity and OS credential checks. Windows uses Credential Manager, macOS Keychain, and Linux an unlocked Secret Service session.
3. Create a wallet, or continue with the existing account. Rerunning setup preserves your account and operation history. A configured active wallet defaults to reconnecting the app; a disabled wallet defaults to finishing setup.
4. Choose assets and allowed recipients. CENT and USDC are the starter selection. An empty recipient list blocks transfers.
5. Enter your limits in ordinary amounts: `10` means ten tokens. Choose per-transfer/swap input, total daily budget **including gas**, maximum holdings, and maximum gas payment for each asset. Zero blocks that use; setup never chooses a spending allowance for you.
6. Choose whether to enable swaps and explicitly approve the displayed RPC sources. Review the gas ceiling and optional advanced settings. Default slippage and quote-deviation limits are 0.5%.
7. Choose and save an **administration password**, then a different **backup recovery password**. Each must be at least 12 bytes. The prompts show no characters while you type. Keep both passwords outside chat; there is no administration-password reset.
8. Choose a new backup filename in an existing directory. Setup encrypts, reloads and verifies the backup. It contains the permissions you just reviewed, even if you skip activation. Restoring it starts with signing disabled. Keep a copy away from this computer and store the passwords separately.
9. Review the permissions and confirm this is the only active wallet copy. Type `ENABLE` to allow requests within the policy. New wallets stay disabled if backup or activation is interrupted. Setup itself never sends funds.
10. Review the app connection and allow setup to save it. Conflicting entries require confirmation; other servers and settings are preserved. A protected configuration backup is created before changes to an existing file.

Your daily budget must cover both the transfer/swap input and gas in that asset. The underlying gas ceiling still applies when another token pays gas. Maximum holdings are checked separately: funding above that cap can block spending until you authenticate a policy change. Only assets listed in the policy have a holdings cap, so unlisted balances do not count toward exposure checks. The wallet accepts only tokens pinned in its manifest. Transfers and swaps that use an unlisted pinned token for the trade or gas require exact-operation approval. x402 payments require both USDC and the selected gas asset to be listed in the policy.

If setup cannot update an app automatically, it prints the configuration to copy. Replace any `<YOUR_…>` endpoint placeholders with your own URLs in the app configuration. Provider URLs can contain credentials, so keep their values out of chat and shared logs. Automatic setup carries configured overrides, including the Portal URL and the x402 facilitator origin, into the app configuration. For Codex, setup adds these values in a protected staging directory and verifies the command, arguments, and environment before saving the app configuration. Claude Desktop local wallet setup supports Windows and macOS. Codex and Cursor can use the local server on Windows, macOS and Linux. Cloud sessions cannot access this computer's local wallet.

### 3. Confirm the connection

Restart your app, or reconnect its MCP server. Ask:

> Show the Incentiv network status, then show my Incentiv wallet balance.

Expected: the network is Incentiv Mainnet, and the wallet address matches the address shown by setup. The local server exposes 36 tools with the default mainnet configuration. App configuration being saved does not establish that the app connected; this first prompt verifies it.

### 4. Fund the wallet

Copy the **smart-account address shown by setup**, check the Incentiv Mainnet network, and fund it within the holdings limits you chose. Keep sufficient permitted gas tokens available. The first transaction also deploys the account; ask for a fresh unsigned estimate before funding for a particular operation. A quote is not permission to spend, and setup does not transfer or bridge funds for you.

The wallet can receive funds before deployment. Any EntryPoint gas deposit is reported separately from transferable CENT. Do not count that deposit as ordinary wallet balance.

### 5. Try a transfer or swap

Replace the capitalized placeholders with your own choices. These prompts authorize real operations when your policy permits them.

**Transfer**

> Send AMOUNT USDC to RECIPIENT from my Incentiv wallet, using a new request ID. Check its status and show the transaction link.

**Swap**

> Quote a swap of AMOUNT USDC to CENT. Show the minimum output and gas. Then swap within my configured limits using a new request ID and check its status.

**Pay gas in a token**

> Send AMOUNT USDC to RECIPIENT and pay gas in USDC. Use a new request ID and check its status.

Token-paid gas needs a nonzero gas allowance and sufficient daily budget in that token. Ask for `get_gas_payment_options` for a typical transfer estimate. For wallet transfers, swaps and agent links, choose an option with `wallet_supported: true`. Check your policy, balance and the live operation quote before proceeding. For `gas_token_unavailable`, choose a different gas token for a fresh operation. To replace a signed operation that still holds a nonce, follow [same-nonce recovery](wallet-storage.md#policy-and-recovery-commands) with the original request ID. Policy gas caps and daily budgets do not apply to a replacement you approve locally, so check the maximum gas cost it shows. Swaps need approved RPC trust, and both assets in your policy to run without exact-operation approval. Your AI app may ask for its own confirmation in addition to the wallet policy.

#### Expired policy

Check `reason` and `next_action` in `get_agent_wallet`. An enabled wallet with an expired policy reports `policy_expired`. If signing is also disabled, `wallet_disabled` takes priority. `next_action` then says that signing is stopped and that renewing the policy re-enables signing.

If a transfer or swap returns `policy_expired`, the wallet stops approval, signing and submission of the original operation. `wallet approve` cannot override expiry. For x402 payments, policy expiry is reported as `policy_denied`.

If the operation was signed or you are unsure, check `get_agent_operation` with the original ID first. An operation already sent can still settle. Never start a new request to retry an uncertain send.

**Saving the renewed policy enables signing, even if you previously disabled the wallet.** If you need to keep signing disabled, stop before approving the change. For a named profile, put `--wallet-profile NAME` immediately after `incentiv-mcp` in either command below. Verify the wallet address and pending operations before approving.

To **change only the deadline**, or if a pending operation blocks the backup required by setup, run [`incentiv-mcp wallet policy configure`](wallet-storage.md#policy-and-recovery-commands) in your local terminal.

1. Copy only the `wallet.policy.limits` object from the printed review into a local JSON file. The file replaces all limits and permissions. Omitting `x402` or `agentRegistry` removes that permission.
2. Set `expiresAt` to a future Unix timestamp in **milliseconds**, or remove that field to keep the other settings without a deadline.
3. Enter the file path at the prompt. Compare the proposed limits with the original before approving.

To **rebuild permissions without a deadline**, run `incentiv-mcp setup`. For an expired policy, press Enter at both prompts to accept the defaults of **2** (review permissions) and **no** to “Keep the current permissions?” Answering **yes** stops setup with `policy_expired` before it asks for a password or backup. Review all permissions and limits in the summary, including the expiry.

After renewal, retry an unsigned transfer or swap with the same request ID and arguments. Review any new approval request. A signed but unsent operation can be retried only if it needed no exception approval and the renewed policy permits it. Otherwise, review [same-nonce cancellation](wallet-storage.md#policy-and-recovery-commands), which is also available before renewal.

#### Pending operation

> Check Incentiv request REQUEST_ID. If it is still pending, keep the same request ID and arguments.

A timeout does not mean a transfer failed. Never use a new request ID to retry an uncertain operation. A reorg can leave a request waiting above an account nonce nothing has used; the refusal then asks for a request on that nonce, which must be one the user asked for and never a repeat of this one, after which the waiting request is sent again with its own ID. Confirmed requests cannot execute again with the same ID. An `approval_required` result can be reviewed locally with `incentiv-mcp wallet approve REQUEST_ID`; that approval cannot override the maximum-holdings limit. A new review request is refused, without being recorded, while 32 unsigned transfers and swaps await review or were refused after review in the last ten minutes; the refusal says when the first of them lapses. A review nobody approves is removed a day after it was first recorded, and one refused after review ten minutes after it ended; a retry after the review lapses is evaluated as a new request. Lapsed records are removed when a new transfer or swap writes to the journal. Approving a review before it lapses keeps it for the approval window of up to five minutes, so the agent must retry that request within it. If the account's nonce or deployment changes after approval, for example because another operation used the nonce, a retry rebuilds the operation under the same request ID and asks for a fresh review if it still needs a policy exception, unless another of this wallet's requests held or used that nonce, in which case the operation has to be sent under a new request ID; the same happens when the approval expires while the wallet is preparing the retry. An approval that expired before the retry, on an operation that still matches the account, ends the request as `expired`. A transfer or swap refused before it awaits review or is signed, for example by a failed simulation or an insufficient balance, is not recorded, so its request ID is not bound and retrying it evaluates it again. A request ID is bound to its intent once it is recorded, and a signed one for the wallet's lifetime.

### Connect an agent or pay for a resource

For Portal connections, see [Agent Registry](agent-registry.md) for the two linking flows, existing-wallet capability approval, and withdrawing outstanding consent in your terminal. For paid websites and APIs, see [x402 setup and first purchase](x402.md#enable-x402-and-make-a-first-purchase).

### Stop, back up, restore or change permissions

If a seller already received a signed x402 payment, disabling the wallet cannot recall it. See [x402 cancellation](x402.md#after-the-payment-is-sent) for how to replace it, including when setup cannot re-enable a wallet with a pending payment.

```sh
incentiv-mcp wallet disable
incentiv-mcp setup
incentiv-mcp wallet backup --out /absolute/path/to/new-backup.json
incentiv-mcp wallet restore --in /absolute/path/to/backup.json
```

On Windows, use an absolute path such as `C:\Users\YOU\Documents\incentiv-backup.json`. Quote any path containing spaces. Disable works without network access or the administration password; it stops new signing and rebroadcast, but cannot revoke a transaction already submitted.

Backup checks the written bytes and reads them back as restore would, including on USB drives or network shares that ignore file permissions on macOS and Linux. If verification fails, cleanup checks the file identity before attempting removal. A different file found at that path is left in place. On Windows, writing the backup still sets an owner-only ACL, which such drives can refuse; write it to an NTFS folder, then copy it. Restore requires an empty wallet profile and starts disabled. The backup file itself needs no particular owner or permissions, so a copy from another computer, a USB drive or a sync folder restores as it is; its encryption and the recovery password protect it. Re-enable through setup only after disabling source copies. Never delete wallet files or credentials to force a restore or a new account. For a deliberately separate wallet, use the same profile on every command:

```sh
incentiv-mcp --wallet-profile second setup
incentiv-mcp --wallet-profile second wallet disable
```

The separate profile gets its own app connection. Default setup retains the original wallet. Advanced JSON administration, capability changes and recovery are documented in [wallet storage](wallet-storage.md).

## Troubleshooting

| What happened | Next step |
| --- | --- |
| `incentiv-mcp` is not found | Reopen the terminal after installation. Check `node --version` and your npm global executable path. |
| Node certificate error | Use `node --use-system-ca /absolute/path/to/dist/index.js setup`. Never disable certificate verification. |
| OS credentials unavailable | Unlock Keychain/Credential Manager or start an unlocked Linux Secret Service session, then rerun setup. A prompt left unanswered for 20 seconds also returns `wallet_locked`; answer it and retry. |
| `host_identity_unavailable` | Retry. In a Linux container, provide `/etc/machine-id` (or `/var/lib/dbus/machine-id`). Wallet files are unchanged. |
| Network or bundler check failed | Run `incentiv-mcp wallet doctor`. Fix connectivity; never bypass an identity mismatch. |
| Backup failed or setup stopped | Keep all wallet files. Rerun setup, choose to finish permissions/backup, and use a new backup filename. |
| App cannot see the server | Restart it, check its MCP logs and generated absolute paths, then rerun setup to reconnect. |
| Invalid app configuration | Repair the reported JSON/TOML file or use the manual configuration. Setup preserves malformed files. |
| `wallet_permissions_invalid` | Use your own terminal and inspect directory permissions. Setup does not silently weaken or repair wallet ACLs. |
| Policy or gas limit blocks an operation | Review the quote and balances; authenticate a deliberate policy change through setup. |
| `operation_pending` | Check the existing request ID; do not start a second intent as a retry. |
| `rpc_unavailable` | A temporary RPC or bundler failure interrupted the request. Follow its retry message. For x402, a payment recorded as failed during preparation can require a new ID. Check the original request before starting another purchase. |
| `wallet_recovery_required` | Preserve files and follow [authenticated recovery](wallet-storage.md); never delete the wallet to restart. |

Client references: [Codex](https://learn.chatgpt.com/docs/extend/mcp?surface=cli), [Claude Desktop](https://modelcontextprotocol.io/docs/2026-07-28/develop/connect-local-servers), [Cursor](https://cursor.com/docs/mcp).
