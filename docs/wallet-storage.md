# Local wallet storage and CLI

The local wallet is available through stdio and the interactive CLI. Routine
wallet signing follows the authenticated policy. Terminal administration covers
policy changes, backup and restore, exact-operation review, and recovery.

`localWalletStore(config).createOrLoad()` creates or authenticates the one wallet
at `~/.incentiv-mcp/wallet`. It returns verified public metadata with
`status: "locked"`, `reason: "policy_not_configured"`, and a disabled, unconfigured
policy for a new wallet. Constructing the store or importing its modules does not access storage.
The production factory fixes the path within an explicit local startup profile and uses the live network verifier;
the injectable constructor is for isolated tests, not an MCP configuration option.

`--wallet-profile NAME` selects a separate wallet at
`~/.incentiv-mcp-profile-NAME/wallet` with credential service
`io.incentiv.mcp.wallet.v1.profile.NAME`. The default profile retains the original
path and `io.incentiv.mcp.wallet.v1` service. Profile names cannot be paths, are
case-sensitive lowercase identifiers, and are fixed before CLI/MCP startup.
Selecting a profile never moves keys, copies policy, transfers funds, or removes
the original wallet. Each profile keeps its own immutable creation anchor and
operation journal. A restore into another profile still requires disabling every
other copy of that same account before enabling it.

## Custody and permissions

The default wrapping-key backend is the native OS credential store through the
exact dependency `@napi-rs/keyring@2.1.0`: Windows Credential Manager, macOS
Keychain, or Linux Secret Service. Linux explicitly requests Secret Service;
there is no implicit fallback to the transient kernel keyring or a file.
An unavailable or locked service returns `wallet_locked`. Each credential
request times out after 20 seconds, for example when a Keychain prompt goes
unanswered, so it cannot hold the wallet lock indefinitely. The exception is
the first credential writes while a new or restored wallet is created: they
wait for the prompt to be answered, since a timeout after the binding file is
written would leave a binding without its keystore, which every retry refuses.
Setup's own credential check waits as well, since it holds no wallet lock.
In file-key mode, an unanswered prompt does not count as an unavailable
service: creation stops with `wallet_locked` instead of skipping the OS
binding check.

Setting `INCENTIV_ALLOW_FILE_KEY=1` explicitly selects file-key mode for a new
wallet. An existing wallet keeps its recorded backend; this flag never migrates
it. Every load of a file-key wallet requires the flag. Its `master.key` is a
random 32-byte wrapping key, not the owner key. The public result warns that a
copy of the wallet directory contains everything needed to unlock it and that
file-key mode cannot protect against a shell-capable agent using the same OS user.

Like any local hot wallet, neither storage mode separates the wallet from programs
running as the same OS user. Linux Secret Service and Windows Credential Manager release the wrapping
secret to any process in the user's session without a prompt, and the macOS
Keychain item trusts the Node.js binary that created it. An agent that can run
shell commands as that user can unlock the owner key and sign anything the
wallet can sign outside the MCP spending limits, including spending its full
balance. Fund the wallet with amounts you are comfortable keeping on this
computer, and to keep the wallet
out of reach of AI apps with shell access, run them as another OS user or in a
sandbox. Setup and `wallet policy configure` mention this before signing
is enabled.

Every load checks the wallet tree's permissions. POSIX paths must belong to the
current user and have mode `0700` for directories or `0600` for files. Windows
requires protected owner-only DACLs. Symlinks, junctions/reparse points, hard-linked
files, unexpected root artifacts, and unsafe parent aliases are rejected. Existing
permissions are never silently repaired. New secret files are protected before
secret bytes are written.

Windows ACL operations are in the inspectable
[`windows-permissions.ps1`](https://github.com/IncentivNetwork/incentiv-mcp/blob/main/src/wallet/windows-permissions.ps1) asset, copied
alongside compiled code by `npm run build`. It receives only public paths/actions
on stdin and runs with `-File` under the normal execution policy. It does not use
encoded commands, execution-policy bypasses, or antivirus exclusions. A blocked
script or failed ACL check produces `wallet_permissions_invalid`.

Each Node process reuses one PowerShell helper over private stdin/stdout pipes;
every request reads the current ACLs and reparse-point attributes again. Permission
results are never cached. A malformed response, pipe failure, helper exit or
20-second request timeout rejects outstanding operations. The helper closes after
30 seconds idle or when its parent exits; it never keeps an idle CLI alive. No
wallet keys, passwords, file contents or network requests enter this helper.

## Keystore v1 and test vector

`wallet upgrade-implementation` is a local, password-confirmed transition for the
single reviewed IncentivAccount upgrade. It retains wallet ID, owner/account,
storage binding, wrapping key and all request IDs. An authenticated journal update
records the new network/manifest and the compatible pending-operation manifest
pair before the envelope is resealed. The journal retains its original network ID
and historical manifests, so an interruption between the two writes can be retried
with the same command. Pending signatures, replacement bytes and spending
reservations survive; all exception approvals are cleared and unsigned requests
are cancelled. Policy ends disabled. Ordinary loading and capability approval
still reject unrelated identity changes. The historical v1 cryptographic vector
is intentionally unchanged and authenticates against the previous configuration.

Old backups require `wallet restore --in FILE --upgrade-implementation`, recovery
and administration authentication, and an empty destination. The source backup is
never rewritten. New backups retain the authenticated network/manifest lineage.

The strict envelope schema is in [`keystore.ts`](https://github.com/IncentivNetwork/incentiv-mcp/blob/main/src/wallet/keystore.ts).
It accepts only schema version 1, HKDF-SHA256, AES-256-GCM, salt `"0"`, and a strict
disabled or configured policy. Configured policies include a separate scrypt
administration verifier authenticated by the envelope. Extra fields, unknown algorithms, and noncanonical
base64 or incorrect field lengths are rejected.

- Generate the 32-byte secp256k1 owner key and 32-byte wrapping key in memory.
- Derive a 32-byte AES key with HKDF-SHA256, a fresh 16-byte salt, and UTF-8 info
  `incentiv-mcp/wallet/v1`.
- Encrypt the owner key with AES-256-GCM, a fresh 12-byte nonce, and a 16-byte tag.
- Additional authenticated data is the UTF-8 RFC 8785 canonical serialization
  of the entire envelope with `cipher` replaced by `{"name":"AES-256-GCM"}`.
  This binds the full network identity, approved manifest ID, wallet ID, owner,
  account, account salt, policy, key-storage kind/creation token, and KDF metadata.
  The GCM operation authenticates the nonce and ciphertext separately.
- Before reading the wrapping key, verify network pins, approved capabilities,
  and the network identity. After decryption, recompute the owner and smart-account
  address locally, then compare them with the authenticated metadata.

[`test/fixtures/wallet-v1.json`](https://github.com/IncentivNetwork/incentiv-mcp/blob/main/test/fixtures/wallet-v1.json) publishes the
exact AAD, public test keys, derived AES key, nonce, ciphertext, and tag for
interoperability. **Those test keys are public; never fund their account.**
Regenerate the fixture with
`node --import tsx scripts/generate-wallet-vector.mjs`.

Secret buffers are cleared after use and private keys never enter storage
results, journals, subprocess arguments, or network requests. Node/V8, OpenSSL,
and native credential APIs do not guarantee complete memory zeroization.

## Creation, locking, and recovery

```text
~/.incentiv-mcp/
  wallet.create.lock             # exclusive process lock with heartbeat
  wallet.binding.json            # durable creation identity; retained
  wallet.commit.json             # permanent commit barrier for CLI-initialized wallets
  wallet.tmp-<wallet-id>/        # only during incomplete creation
  wallet/
    wallet.json                 # authenticated encrypted envelope
    public.json                 # replaceable display cache
    master.key                  # explicit file-key mode only
    disabled                    # emergency-stop marker, when present
    disabled.pending            # second stop file until reviewed reactivation
    disabled.observed           # optional receipt for the last recorded stop
    disabled.claimed            # interrupted stop removal or upgrade
    operations/
      journal.json              # authenticated atomic history and spend ledger
```

Creation first verifies the network, writes the immutable filesystem binding,
and, in OS-backed mode, writes a public `wallet-binding-v1` anchor under service
`io.incentiv.mcp.wallet.v1`. The anchor detects a lost filesystem tree without
enumerating or exposing other credentials. Then creation writes the wrapping key
under `pending:<wallet-id>:<creation-lock-token>` and builds the encrypted wallet
in a private staging directory. File-key mode puts `master.key` inside that same
directory. Files are flushed before the directory is renamed to `wallet`;
directory metadata is flushed where supported.

OS-backed creation then copies the key to
`wallet:<wallet-id>:<creation-lock-token>`, reloads and authenticates the committed
wallet, and only then removes the pending credential. File-key creation also
reloads and authenticates the committed files. Only after this succeeds is public
metadata returned. Repeated calls preserve the encrypted wallet and its addresses;
`public.json` is regenerated from authenticated data and never selects an address.

A valid staged or committed wallet with its matching pending credential resumes
without generating new keys. Incomplete/corrupt artifacts, conflicting credentials,
and orphan bindings remain intact for explicit recovery. The implementation never
automatically deletes an orphan key, repairs a keystore, or creates a replacement.
A readable OS anchor also prevents enabling file-key mode from bypassing a lost
OS-backed wallet. If all filesystem evidence is deleted and the OS store is
unavailable, explicit file-key mode cannot establish whether an old wallet existed;
this is not a backup or recovery mechanism.

The creation lock has a random token, host identity, PID, start timestamp, and
heartbeat. A timestamp older than 60 seconds permits recovery only if the lock
belongs to this host and the PID is provably absent. A live/reused PID is never
evicted. Recovery is serialized by an exclusive `wallet.create.recover.lock`.
Unverifiable ownership or an abandoned recovery lock requires inspection, not
automatic deletion. Contention is bounded and can return `wallet_locked`; retrying
uses the same wallet. The same root lock now serializes wallet sessions, policy
updates, backup snapshots and transaction/nonce handling. Sends reconcile pending
records before allocating a nonce. Emergency disable writes two private files
without waiting for this lock. Either file blocks signing and relay. This also
supports older wallets and restored copies that have only `disabled`. The
command checks the destination paths without walking the changing journal.
It attempts both writes even if one fails. If the network configuration loads,
the CLI also tries to record the stop in the wallet policy even when both
writes fail. Any marker failure still reports an error because an in-flight
request may have missed the stop. Keep any stop files and retry the command.

Keep encrypted backups outside the wallet directory. The backup command
reserves `disabled`, `disabled.pending`, `disabled.observed` and `disabled.claimed`
there because stop handling can replace or remove those files.

**Keep both stop files.** If the CLI cannot open a verified session, losing both files
before the policy is saved can undo the stop. The same applies if a later
session sees the stop but cannot write the policy. A later status check, policy
review, activation check, x402 check or signing attempt that sees a new stop
tries to record it, even before first setup or when signing is already disabled.

Recording a stop reseals the wallet with a fresh nonce. This invalidates earlier
activation reviews even if both stop files later disappear. After that write,
`disabled.observed` caches a digest of the nonce and the stop files so repeated
checks of the same stop can preserve a fresh review. The receipt may remain
after reactivation. It cannot enable or disable signing on its own. If it is
missing or damaged while a stop is present, the next check records the stop
again and replaces it, and the user may need to repeat the review. If a
verified session cannot read a stop file, it tries to save a disabled policy
and invalidate prior reviews before reporting the read error.

Each disable writes a random identifier. Older clients and restore write fixed
text, so a stop they write after a loss would look like one already recorded.
A session that sees fixed text saves a disabled policy before moving the file,
checks that it still contains the observed text and creates a fresh identifier
only if the original path is free. It leaves other stop files alone, so an older
client can still clear a stop that an older client wrote. If interrupted, leave
`disabled.claimed` in place. The next stop check restores the primary marker
without overwriting a newer stop. If the replacement
fails, the session still refuses, and activation stays refused until the
replacement succeeds and the wallet is reviewed again. An older client still
skips its disable when `disabled` already exists.

Re-enable with this version after it writes a stop. An older client sees only
`disabled`. Its re-enable leaves `disabled.pending`, so an older MCP server may
sign while a newer session disables the wallet again.

To re-enable, review the wallet again and supply the administration passphrase.
The review identifies the encrypted policy version and the exact set of stop
files. Activation saves a disabled policy before removing those files, so an
interruption during removal leaves signing blocked. A new disable invalidates
the earlier review, including a pending first setup.

## Error codes

| Code | Meaning |
| --- | --- |
| `wallet_locked` | Credential service unavailable or another creator/recovery lock owns the wallet. |
| `wallet_permissions_invalid` | Permission/ACL verification or Windows helper execution failed. |
| `host_identity_unavailable` | The computer identity that wallet locks record could not be read (Linux: `/etc/machine-id` or `/var/lib/dbus/machine-id`). No wallet data changed; retry. |
| `wallet_path_unsafe` | Symlink, reparse point, hard link, or wrong filesystem object type. |
| `file_key_not_allowed` | Existing file-key wallet lacks explicit opt-in. |
| `keystore_missing` | Creation evidence exists but the encrypted wallet is missing. |
| `wrapping_key_missing` / `wrapping_key_invalid` | No matching key, or an invalid key length. |
| `unsupported_wallet_version` | An explicit format migration is required. |
| `keystore_authentication_failed` | Authentication tag or locally rederived addresses disagree. |
| `wallet_network_mismatch` | Wallet identity differs from configured/pinned identity. |
| `capability_manifest_unapproved` | Capabilities differ from the wallet's approved manifest. A wallet that only lacks approval of the current Agent Registry pins opens normally and gets this error from registry tools only. The authenticated `registryFreeManifestId` records what an approval covers apart from the registry. |
| `wallet_recovery_required` | Other malformed, conflicting, incomplete, or inaccessible evidence. |

Storage errors do not include raw credential-provider or filesystem error payloads.

## Policy and recovery commands

For terminal withdrawal of issued Portal consent, see
[Agent Registry](agent-registry.md#expiry-and-cancellation).

```text
incentiv-mcp wallet policy configure
incentiv-mcp wallet test-transfer --request <file>
incentiv-mcp wallet doctor
incentiv-mcp wallet init
incentiv-mcp wallet capabilities approve [--previous <config.json>]
incentiv-mcp wallet agent-consent revoke
incentiv-mcp wallet upgrade-implementation
incentiv-mcp wallet recover
incentiv-mcp wallet approve <request-id>
incentiv-mcp wallet disable
incentiv-mcp wallet operation resolve <request-id>
incentiv-mcp wallet operation resolve <request-id> --replace [--native-gas]
incentiv-mcp wallet backup --out <file>
incentiv-mcp wallet restore --in <file> [--upgrade-implementation]
incentiv-mcp wallet x402 clear-bindings [--older-than-days <n>]
incentiv-mcp wallet x402 clear-archive [--older-than-days <n>]
incentiv-mcp wallet migrate [1]
```

`wallet test-transfer` sends a real transfer with native gas after local review.
It requires an already enabled wallet and refuses an unconfigured, disabled,
stopped or expired wallet before showing the transfer. On an enabled wallet,
rerunning it for a finished request only shows the result. It ignores the
optional `policy` field in older request files. The installed policy must
already allow the transfer, since a funded test cannot approve exceptions. A new
transfer outside it is refused before you are asked to type SEND TEST; use a new
`request_id` for a changed transfer. A request ID that the agent already signed,
or whose `wallet approve` approval still matches the policy, is refused. A funded
test from this command whose submission was not confirmed can be retried; one
already submitted is reported as pending.
Existing automatic spending permissions remain active even if you cancel the
test. To change those permissions, review them separately with
`incentiv-mcp setup` or `incentiv-mcp wallet policy configure`.

`wallet policy configure` displays the wallet and pending operations before
asking for a JSON file path. **The file replaces all limits and permissions.**

- For an existing policy, copy only the displayed `wallet.policy.limits` object
  and edit the fields you want to change. Omitting `x402` or `agentRegistry`
  removes that permission. See [renewing an expired policy](wallet-usage.md#expired-policy).
- For a first policy, copy [wallet-policy.example.json](wallet-policy.example.json)
  and set your own limits. Its empty recipient allowlist permits no autonomous transfers.

The command displays the proposed limits for confirmation and requires the
administration passphrase (or establishes one on first setup). Type `SINGLE ACTIVE INSTANCE`
only after disabling any other copies. Any other reply cancels activation.
The wallet file, including policy and account metadata, must fit within 64 KiB.
Setup, policy changes and backups reserve space for the restored wallet’s disabled
state and OS credential storage, even when the source uses a file key. If the policy
is too large, shorten the allowlists and try again.
All amounts are integer raw token units: `1000000` is one unit of a 6-decimal token.
Token keys are `native` or pinned contract addresses. ERC-20 transfers need selector
`0xa9059cbb` under the token's `targets` entry; swaps additionally need the exact
router/token selectors and either explicit `trustedRpcOrigins` or two
administrator-attested independently operated RPC origins. Add the gas token to
the token limits too.

Saving with `wallet policy configure` enables signing even if the wallet was
disabled. Use this path when a pending operation blocks the backup that
guided setup requires. Review the exact limits and pending records before
authorizing the change. To re-enable solely for recovery, use a policy that
grants only the intended ongoing permissions; terminal replacement is reviewed
separately. See [x402 cancellation](x402.md#after-the-payment-is-sent).

For automated use of the public RPC, add
`"trustedRpcOrigins": ["https://rpc.incentiv.io"]` during authenticated policy
configuration. This trusts that source; it does not claim operator independence.
Missing or empty trust preserves the original independent-source rule. Existing
v1 envelopes and backups are not rewritten on load. Permitted operations need no
per-operation terminal prompt once policy signing is enabled.

`wallet init` reads and displays the policy and establishes its administration
factor before creating keys. It starts disabled and creates an empty authenticated
journal. The binding includes a recovery verifier; a permanent filesystem and OS
credential commit barrier is written before the directory is committed. Recovery
authenticates that verifier and only discards incomplete creation attempts with no
commit evidence or complete staged keystore. Legacy/MCP-created orphan bindings
have no such proof and remain preserved. Complete staged keystores resume with
their original keys through `create_agent_wallet`.

Capability approval compares the previous complete configuration to the currently
configured proposal. When the only change is the Agent Registry, it derives the
previous one by removing the registry; otherwise pass it with `--previous`. It verifies all proposed pins/handshake before
unlocking, requires the administration factor and unchanged displayed review,
rejects operations holding the main account nonce and any immutable identity change,
and preserves all history and consumed spend. Unresolved x402 payments use separate
nonce lanes. They remain reserved and can still settle after approval. The journal records an approved manifest before the
envelope activates it; interrupted updates remain retryable. Unsigned approvals
are cancelled and policy is disabled until reviewed again.

Under journal pressure, the wallet compacts final main-lane operations into
authenticated summaries with their request IDs, hashes, and daily spend. Records
from older releases without a receipt block are eligible once outside the 24-hour
spend window. Compacted request IDs remain bound and status can still be looked up
by operation hash. New operations pause at 12 MiB so pending settlement and
recovery can write within the 16 MiB journal limit. Clearing archived x402
payments can free space when they contribute to the limit. Compacted main-lane
records are retained and can eventually reach the admission limit on their own.
Use a build that supports compacted main-lane history to open journals or
backups containing it.

`wallet doctor` checks the network and the bundler without reading credentials
or wallet storage.

Passphrases must be at least 12 bytes and are entered through a no-echo TTY.
Arguments, environment variables and piped stdin are never accepted for them.
The administration factor is required to loosen policy, re-enable, approve exact
exceptions, export an encrypted backup or resolve/rebroadcast a stuck operation.
`disable` can write the emergency marker without a TTY, network access or a
passphrase. Saving the authenticated policy also requires network verification.

Exception approval displays and binds the canonical intent, exact unsigned
operation/hash, gas/payment limits, and swap minimum/deadline for at most five
minutes. Wallet policy expiry ends any remaining approval window. After expiry,
the wallet refuses new approvals, signatures, and relay of original operations.
Previously transmitted signatures can still settle. Status checks and locally
reviewed same-nonce cancellation remain available. An enabled wallet can also
[revoke outstanding agent consent](agent-registry.md#expiry-and-cancellation)
after expiry. Approval covers the displayed
policy exceptions, including the specific assets over their daily limits.
The wallet checks for new exceptions before signing and relaying. If one
appears, retrying an unsigned request with the same ID returns
it for review. A signed request keeps its reservation and relay is refused.
`wallet approve` also refuses unsigned reviews made under a different policy,
saved without a policy digest, or missing the assets for a daily-limit exception.
Retry with the same request ID to review the operation under the current policy,
including after renewal. A signed operation with an older, unscoped daily-limit
approval can be retried once it fits each daily budget, provided the exact
approval is still unexpired and matches the current policy. If the approval
expires or the policy changes, clear the operation with a same-nonce
replacement. A signed request that was never sent is relayed after renewal only
if it needed no exception approval and the renewed policy permits it. Otherwise,
cancel it with a same-nonce replacement. The journal keeps every signed request
for the wallet's lifetime, except archived x402 payments you clear. Transfers
and swaps are recorded only once they await review or are
signed. New review requests are refused while 32 unsigned ones await review or were
refused after it. A review nobody approves is removed a day after it was first
recorded (retries do not extend this), one refused after review ten minutes after it
ended. A review cancelled by a capability approval, restore or upgrade is kept
until a day after it was first recorded or ten minutes after it was cancelled,
whichever is later. A lapsed request is evaluated afresh on retry. Replacement
review builds a zero-value self-transfer at the original nonce using the original operation’s gas token,
or native gas with `--native-gas` when the token balance or paymaster cannot cover it;
either original or replacement may win. Because you review it locally, a replacement is
exempt from the policy gas caps (`maxGasCostWei`, `maxFeePerGas`, `maxGasUnits`,
`gasPayment`) and daily budgets. Its fee is the current network fee or 120% of the
highest fee already signed for that nonce, whichever is higher. The review prompt
shows its maximum gas cost before you approve. For each asset, the wallet reserves the
largest amount one candidate can spend until a verified receipt resolves the nonce. When the bundler no longer reports a receipt and the nonce
has been used, the wallet searches EntryPoint events starting up to 128 blocks
before the signing block. Disabling prevents either from being rebroadcast by this wallet; an x402 payment the seller holds can still settle after its seller deadline if its nonce has yet to be consumed.
For new settlements the wallet rechecks the receipt block and nonce until the
settlement is 128 blocks deep. A reorg can reopen the request and restore its
reservations. A reopened request can sit above the account's nonce, when another
copy of the account used the nonce below it; a new request then signs at that
nonce, with the reopened request's reservation still counted, and the reopened
request can be retried with its request ID once the new one settles. Every
reopened request is still live, so the request that fills the nonce must be one
the user asked for, never a repeat of a recorded request under a new request ID.
A request already built on the nonce the reopened one holds can never be sent at
it, so its refusal asks for a new request ID. While the chain head is below the
block any reopened main-lane request, or one of its signed replacements, was
signed at, the read may simply be behind, so the gap is not used and the refusal
names the earliest reopened request instead. A request signed before v0.4.0
recorded no signing block, so a gap below it is never used. If the reorg also left the account
undeployed, the new request deploys it: a reopened operation that carries no
factory cannot land before the account exists, so only one that does still
blocks a second deployment. If a different canonical EntryPoint operation
consumed the account's exact main nonce, the request becomes superseded and
reports that operation's hash as `external_user_op_hash`. The most one of its signed candidates
could have spent counts against the daily budget for 24 hours, because the wallet
cannot account for what an outside signer authorized. A settlement or other
change of a pending request's status is reported only once the journal holds it,
with its directory flushed so a crash cannot bring back the old journal.
If that write fails, as on a full disk, the request is shown as journaled, a
retry sends nothing, a replacement is refused, and a later call records it. While a settlement from the
last hour is still being rechecked and an RPC cannot be read, reading or retrying
a request fails with `rpc_unavailable`, as for x402 payments; older settlements
still read from the journal. When a reorg leaves several main-lane requests
pending, retrying or replacing the earliest checks the balance without the
reservations of the later ones, since those requests cannot run before it. The
reservations still count against the daily budget, and against a new request
through its first submission. A later request this wallet retries is checked
against the balance left then, but bytes already relayed before the reorg may
land without that check, right after the earlier one or in the same bundle. The
chain still limits them to the balance, so one the balance no longer covers
fails, though it may still pay its gas. A bundle takes the gas paid in CENT
before it runs any of its operations, so a later request that pays in CENT can
also leave an earlier one in the same bundle short of CENT. The earlier one then
fails too, and may still pay its gas.

A signed token-paid replacement can become unsendable when the paymaster's terms
move, since the bundler then refuses the same bytes. Use `--native-gas` to review
a replacement. If a signed native replacement also becomes unrelayable, review
another native fee bump at the same nonce. Every signed candidate may still win,
so the wallet checks each hash until it verifies a receipt.
Once a replacement settles, `settled_replacement_user_op_hash` identifies the
confirmed candidate. `replacement_user_op_hash` shows the latest signed candidate.
Once the journal stores earlier signed native candidates, records settlement of
any replacement, including a token-paid replacement or an x402 cancellation, or
records a search for, or the hash of, an operation another signer used the nonce
for (`external_user_op_hash`), opening the journal or its backup requires a build
that supports those records.
Saving an unsigned approval review can write `reviewPolicyDigest` or
`reviewDailyLimitAssets` before anything is signed or approved. Reopening that
journal or restoring a backup containing either field requires a build that
supports those fields. Older builds with strict schemas refuse the journal or
backup.
Signing a request on the nonce of an approved request awaiting review or retry
writes `nonceTakenBy` on that approved request, as does approving a request
whose nonce another request was already signed on. Builds that predate the
field refuse the journal or backup in the same way.
The same applies once the journal records issued agent consent metadata or
a consent revocation. Version 0.4.0 and earlier refuse such a journal with
`Journal authentication or schema validation failed` and such a backup with
`Backup, recovery passphrase, network identity or history is invalid`, even
when the data and the recovery passphrase are intact.

Backup refuses while any operation owns a nonce. The portable bundle encrypts
the envelope, wrapping key and complete authenticated journal using scrypt
`N=131072,r=8,p=1,dkLen=32` and AES-256-GCM with fresh salt/nonce. It is reloaded,
decrypted and rederived before success is reported. It never overwrites an output
file. Restore reads the backup as any regular file of at most 24 MiB, whatever
its owner or permissions, since a copy from another computer rarely keeps them;
its encryption protects it. Restore refuses any existing wallet evidence, rechecks the network, uses
new local wrapping custody and the atomic creation protocol, and starts disabled.
Restore writes the stop marker and authenticated history before the staged keystore,
so a staged restore without its history is never committed. If a restore was
interrupted before the keystore was staged, loading reports `keystore_missing`;
run the same `wallet restore` again. Under the creation lock, the retry discards
the uncommitted staging only if the backup matches the bound wallet ID and
there is no recovery protocol or staged keystore. A backup for another wallet
leaves the interrupted restore intact. It removes the pending credential, the staged
files, the matching `wallet-binding-v1` anchor, the binding and then the empty
staging directory, in that order. A
file-mode binding without its staging directory is kept, since a committed file-mode
wallet whose `wallet` directory is missing looks the same. The retry then refuses and
says so: put the missing `wallet` directory back or, if this profile never committed a
wallet, move `wallet.binding.json` out of the profile's wallet folder and restore again.
If a valid keystore was already staged, the restore is complete but uncommitted:
`wallet restore` refuses and leaves it in place, since its history may be newer
than the backup in hand, and the `create_agent_wallet` tool commits it with its
stop marker and history. Committed wallets, commit evidence, initializations with
orphan recovery, staged keystores and unknown files are never discarded.
Unsigned approvals are cancelled while preserving request IDs. Re-enable requires
acknowledging that source copies are disabled or destroyed and reconciling history
and the on-chain nonce. Cross-machine duplicate use cannot be prevented.

Migration to the already-current v1 format verifies it without changing the key
or account; unsupported targets fail without a keystore rewrite. Actual future
format migrations must retain a recoverable encrypted backup through verification.
