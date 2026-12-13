# Network identity and capability configuration

The built-in network configuration in `src/mainnet.json` has four parts:

- `identity`: chain ID, genesis, EntryPoint, account factory, beacon and implementation pins, account version, derivation and signing schemes.
- `manifest`: the approved token, paymaster, router, bridge and optional Agent Registry capabilities, including their contract code hashes.
- `accountCreationCode`: the unparameterized BeaconProxy creation bytecode, authenticated by the identity's `accountInitCodeHash`.
- `endpoints`: RPC arrays, bundler and explorer URLs, and the Portal URL that agent links open (`portalUrl`, required when the manifest enables the Agent Registry; it must be an `https://` URL on `incentiv.io` or one of its subdomains). Endpoint changes do not change either ID. RPC, bundler and explorer URLs must use `https://`; plain `http://` is accepted only for loopback hosts (`localhost`, `127.0.0.0/8`, `[::1]`) for local development. This applies to configuration files and to the `INCENTIV_*_URL` environment overrides. A configuration that names a plain-HTTP remote endpoint now fails to load with a validation error; switch it to HTTPS. A saved policy that trusts such an origin still opens, and that origin simply never matches a configured RPC.

RPC, bundler and explorer API requests reject redirects. Configure the final endpoint URL, including its path. Endpoint URLs cannot contain user information or fragments. For a provider key in an RPC, bundler or explorer API URL path or query, fill in the endpoint placeholder locally if setup prints a manual connection.

Explorer website URLs (including remote chains) and the Portal URL become public links in tool results. Use public paths without credentials. The server strips configured query strings from those links and adds the parameters needed for agent linking itself.

All objects are validated strictly. Unknown fields, missing pins, inconsistent bridge routes/endpoints, conflicting hashes for the same contract, unsupported algorithms, and stale IDs are rejected. The MCP server also refuses to start when an enabled bridge names a remote chain `incentiv`, because that name selects the local chain in the bridge and broadcast tools, and setup refuses such a configuration before it changes the wallet or the app connection. Wallet CLI commands still load such a configuration, so a wallet approved under it can settle pending operations and then approve the renamed configuration. All core capabilities are required in schema v1; bridge support can be disabled. Disabled bridge configuration is never used for remote reads or broadcasts.

## Custom configuration

Copy the complete built-in JSON and edit it locally. Never generate trusted pins from a remote response. Verify contract addresses, code and the account derivation from independent deployment records before approving a new identity or manifest.

After intentional changes, calculate IDs in this order using the exported helper:

```js
import { configurationId, parseConfig } from './dist/config.js';

config.identity.networkId = configurationId(config.identity, 'networkId');
config.manifest.networkId = config.identity.networkId;
config.manifest.manifestId = configurationId(config.manifest, 'manifestId');
parseConfig(config); // validate before saving
```

IDs are `keccak256(UTF8(JCS(object without its own ID)))`, using RFC 8785 serialization. Address casing is part of the serialized content; the built-in file uses checksummed addresses. Keep amounts and salts out of numeric JSON fields when they exceed the safe integer range.

Set `INCENTIV_NETWORK_CONFIG` to the absolute file path. `INCENTIV_RPC_URL` replaces the local RPC array with one endpoint; use the JSON array to configure multiple sources. The other endpoint variables override their corresponding URL only. Individual chain and contract environment overrides are rejected, even when equal to the built-in value.

Startup verifies every configured Incentiv RPC chain ID, the local genesis hash, every enabled Incentiv code pin at a fixed block per endpoint (including local bridge contracts), the factory's beacon, the beacon's implementation, and an offline CREATE2 result against the factory. An unavailable local RPC or changed local contract fails startup. Bridge builds verify Incentiv and the selected remote chain. Delivery lookups and remote broadcasts verify only the chain queried. Incentiv-only wallet transfers and swaps use the local network. Capability review/approval still verifies all local and remote pins. Ordinary startup never writes configuration or accepts new pins automatically. Capability code hashes pin runtime bytecode; they do not prove all mutable contract storage or all proxy implementations. The account beacon's implementation is checked explicitly. The optional Agent Registry's code, proxy implementation slot and signing domain do not gate startup; they are checked before every registry operation and during capability approval.

`get_bridge_routes` lists configured routes offline by default. With `include_gas: true`, it attempts quotes for supported directions from their verified source networks, within an eight-second budget for verification and pricing. A quote that fails has the value `"unavailable"` in its `interchain_gas_into_incentiv` or `interchain_gas_out_of_incentiv` field. An unsupported inbound direction omits `interchain_gas_into_incentiv` and explains the restriction in the route's `unavailable` field. The response lists network or contract pin mismatches by chain in `network_unverified`. Quotes from healthy chains can still be returned.

Local stdio loads wallet tools. `verifyWalletSession` gates each wallet session: compare the existing wallet identity and approved manifest, then verify Incentiv RPCs before obtaining a wrapping key. Wallet intents support strictly decoded local transfers, swaps and Agent Registry link calls; unlink requests are refused, since connections are permanent, and they cannot submit bridge calls. Mismatches yield `wallet_network_mismatch`, `capability_manifest_unapproved`, or `network_verification_failed`. A manifest that differs only by adding the optional Agent Registry is not a mismatch; registry operations require approval themselves. The default wallet is at `~/.incentiv-mcp/wallet`. See [wallet storage and CLI](wallet-storage.md) for named profiles, authorization and recovery.

To approve changed capabilities, keep the previous complete configuration, set
`INCENTIV_NETWORK_CONFIG` to the proposal, and run `wallet capabilities approve
--previous <previous-config.json>`. The CLI verifies the proposed network, compares
both manifests and requires administration authentication. Approval fails if the
immutable identity changes or an operation still holds the main account nonce.
Pending x402 payments use separate nonce lanes and keep their reservations across
approval. Approval preserves the account and history and disables policy until
reviewed again. Ordinary startup never approves
a manifest. The previous file only authenticates the earlier approval, so it may
still name a remote chain `incentiv`, which earlier releases accepted.
## Account derivation clarification

The verified factory uses:

```text
initializer = ABI(IncentivAccount.initialize(owner, [0, 0]))
initCode = BeaconProxy.creationCode || ABI(accountBeacon, initializer)
account = CREATE2(factory, bytes32(salt), keccak256(initCode))
```

The full init-code hash varies with the owner. Consequently `accountInitCodeHash` pins the **unparameterized proxy creation bytecode**, and the immutable identity additionally pins the beacon and account implementation. Runtime derivation appends constructor arguments locally. An implementation change remains an incompatible identity for ordinary sessions.

The CLI's `wallet upgrade-implementation` supports exactly the reviewed mainnet
transition from `0x43fb62a71d0Ce27FD6AB70347A438d67eC2DFC6C` to
`0x7F9Ff738B524a6A053Eb7bA1b89B37aF1CFE74c7` (IncentivAccount 2.1.0).
Its source/target network IDs are fixed in `src/account-upgrade.ts`; derivation,
factory, beacon, EntryPoint, signing and capability contents cannot change.
Only the implementation/version and the resulting network/manifest IDs change.
The proposed Incentiv network and its identity/manifest are verified before
accessing the wrapping credential. Implementation-only transitions retain all
remote capabilities unchanged, so remote bridge availability does not gate them;
capability approvals and bridge operations still verify remote networks.
No environment option can authorize another implementation. Existing wallets require explicit local administration approval;
the [wallet guide](wallet-usage.md#existing-wallets-from-the-previous-implementation)
also covers old backups.

Verified derivation vector: owner `0xb6204d2a6f872e96ed273fefbe9b3190099fa4f9`, salt `0`, account `0x2b2D67F51C5AE1e00eAeb1EA3C8A984a3bC9c8D6`.
