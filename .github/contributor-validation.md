# Contributor validation

These scripts require a repository checkout. Run the registry test on a local fork. The funded x402 suite submits a real mainnet payment.

## Agent Registry fork test

Offline suites cover approval parsing, EIP-191 bytes, ERC-1271 preflight, identity/domain pins, first-operation eligibility, intent tampering, local authorization, nonce races, retries, gas accounting, migration and event correlation. Public deployment bytecode vectors were read from the proxy and implementation on 2026-11-02.

For a real-contract test without public transactions:

```sh
anvil --fork-url https://rpc.incentiv.io --chain-id 24101 --port 18545
node --import tsx scripts/test-agent-registry-fork.mjs
```

The script verifies loopback and Anvil before sending, and tests through the real EntryPoint on the local fork: deployment/link, after which MCP refuses to unlink and the link stays; a stale parent approval for a second agent after the first link consumed the parent's nonce; `sign_agent_link` consent with the link sent by the parent account, as Portal does, which MCP's status then shows and cannot unlink; a USDC-paid first operation that deploys and links the agent through the real token paymaster, priced at a quarter of mainnet's base fee to show that the paymaster's USDC schedule, not the base fee, sets the charge; and a WCENT-paid first operation that deploys and links another agent through the paymaster's live USDC-to-WCENT quote. On the fork only, it impersonates a USDC holder and the paymaster owner, to fund the agent and trust the test's submitter as a bundler. The stale-consent case bypasses preflight deliberately and checks the canonical failed-operation receipt decoder; unit tests also verify the exposed `registry_error` and fresh-approval guidance. The script also tests both revocation orders. When revocation lands first, the issued consent fails. When linking lands first, the connection stays and the late revocation cannot confirm against the reviewed nonce. An Anvil fork does not reproduce Incentiv's passkey precompile, so passkey-signed Portal transactions are checked on mainnet.

## x402 mainnet acceptance suite

From a repository checkout, the opt-in suite uses the built stdio server, the live Incentiv facilitator and a temporary HTTPS seller over [localhost.run](https://localhost.run/docs/http-tunnels). It needs Node 22.18 or newer, an OpenSSH client on `PATH`, and an available OS credential store. Each run rebuilds `dist/` first. If that changed anything, it stops before testing, so that the tarball and its recorded commit match; run the same command again. The temporary tunnel uses a pinned host key and an account that requires no SSH credentials. The pinned key protects only the SSH channel: localhost.run terminates TLS, so its operator can see the signed payment in the `payment-signature` header and the seller's answer. It cannot redirect the payment, which pays only the quoted amount to the seller's `payTo`, but it could submit it to the facilitator itself. Fund the buyer with the test amount below and nothing more.

```sh
npm ci --ignore-scripts
npm run build
npm run e2e:x402 -- prepare
npm run e2e:x402 -- preflight
npm run e2e:x402 -- status
```

`prepare` preflights the public seller and creates separate buyer and seller profiles. It prints the buyer smart-account address and the exact funding amount. The suite stores the test administration credential in the OS credential store. `preflight` installs the built npm tarball in a temporary directory and checks the payable quote and policy refusals through MCP stdio. It requires no funds, and the seller blocks any signed request from reaching the facilitator.

Send **0.05 USDC on Incentiv Mainnet** to the buyer address for the funded run. Only the buyer needs funding.

```sh
npm run e2e:x402 -- run --approve-mainnet-spend
```

This authorizes one **0.01 USDC** purchase plus at most **0.04 USDC** of paymaster gas. The run repeats the free checks on the installed tarball, pays once, restarts MCP, and verifies the canonical receipt, gas charge, seller credit, buyer debit, reservation release, and same-ID replay. Add `--drop-response` to have the seller drop its first response after settlement and verify that the restarted MCP process recovers the payment. The runner supplies the public HTTPS URL and closes the tunnel on exit. A funded run requires a clean checkout, since the evidence names the commit and the tarball is packed from the working tree. It writes the funded UUID and tarball SHA-256 to `.x402-mainnet-e2e/attempt.json` before requesting payment and saves successful evidence in `.x402-mainnet-e2e/result.json` only after the buyer is disabled and cleanup has finished. Use `status` to reconcile that UUID after a timeout or interruption. The runner disables the buyer on completion, on a handled failure, and on Ctrl-C or SIGTERM. Keep the wallet and run records for reconciliation. A new test run requires a separate directory selected through `X402_E2E_DIR`.

To retry a failed preparation after fixing the build, run `npm run e2e:x402 -- run --approve-mainnet-spend --retry-failed`. The runner verifies that the wallet archived the original attempt as failed without recording a user operation or transaction, or recorded nothing for it at all (a purchase refused before the wallet journaled it), and that the buyer still holds the exact original funding. It retains the earlier attempt alongside the new one.

Only one run may use a directory at a time; it holds `.x402-mainnet-e2e/running`, which records its process and host. If a run was killed, `npm run e2e:x402 -- unlock` removes that marker once its process has exited on this host, and refuses while it may still be active. It leaves any funded attempt recorded, so run `status` before running again.

If cleanup could not save the disabled policy, it writes an emergency stop instead and the run fails. A buyer last cleaned up by an older version also has one. The runner never clears an emergency stop, so the next run fails with `approval_required`. After checking the wallet, run `npm run e2e:x402 -- reenable` yourself in a terminal. It holds the run marker, shows the buyer review, asks you to type `CLEAR STOP`, removes the reviewed stops and leaves the buyer disabled. The command saves a disabled policy before removing either stop file. It never enables signing. If interrupted, check the buyer with `status` before retrying.
