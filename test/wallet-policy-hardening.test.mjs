import assert from "node:assert/strict";
import test from "node:test";
import { randomUUID } from "node:crypto";
import { constants } from "node:fs";
import fs, { rm } from "node:fs/promises";
import { syncBuiltinESMExports } from "node:module";
import { join } from "node:path";
import { digest } from "../src/wallet/journal.ts";
import { MAX_WALLET_JSON_BYTES, writeNew } from "../src/wallet/files.ts";
import { fixture, args, password, limits } from "../scripts/wallet-pipeline-fixture.mjs";
import { walletProfile } from "../src/wallet-profile.ts";
import { canonicalJson, loadConfig, MAINNET, parseConfig } from "../src/config.ts";
import { Ctx } from "../src/context.ts";
import { verifyNetwork } from "../src/network.ts";
import { broadcastRpcClient, bundlerRpc } from "../src/userop.ts";
import { broadcastRawTx } from "../src/eoa.ts";
import { WalletChain } from "../src/wallet/chain.ts";
import { remoteClient } from "../src/bridge.ts";

// Exercise the authenticated latch independently of either on-disk stop.
async function removeStops(root) {
  for (const name of ["disabled", "disabled.pending"]) await rm(join(root, "wallet", name));
}

test("deleting the emergency-disable marker does not resume signing", async t => {
  const f = await fixture(t);
  assert.equal((await f.service.send("transfer", args(randomUUID()))).status, "submitted");
  await f.store.disable();
  await assert.rejects(f.service.send("transfer", args(randomUUID())), { code: "wallet_locked" });
  assert.equal(await f.store.session(async s => s.envelope.policy.enabled), false);
  await removeStops(f.root);
  await assert.rejects(f.service.send("transfer", args(randomUUID())), { code: "wallet_locked" });
  assert.equal(f.submissions.length, 1);
});

test("the disable command records the disable in the policy when it can", async t => {
  const f = await fixture(t);
  await f.store.disable();
  assert.equal(await f.service.latchDisable(), true);
  await removeStops(f.root);
  await assert.rejects(f.service.send("transfer", args(randomUUID())), { code: "wallet_locked" });
});

test("the disable command records the disable even when the marker is already gone", async t => {
  const f = await fixture(t);
  assert.equal(await f.service.latchDisable(), true);
  await assert.rejects(f.service.send("transfer", args(randomUUID())), { code: "wallet_locked" });
});

test("a disable that cannot be recorded still refuses with wallet_locked", async t => {
  const f = await fixture(t);
  await f.store.disable();
  const session = f.store.session.bind(f.store);
  f.store.session = fn => session(s => { s.savePolicy = async () => { throw new Error("disk full"); }; return fn(s); });
  await assert.rejects(f.service.send("transfer", args(randomUUID())), { code: "wallet_locked" });
  f.store.session = session;
  assert.equal(await f.store.session(async s => s.envelope.policy.enabled), true);
  await assert.rejects(f.service.send("transfer", args(randomUUID())), { code: "wallet_locked" });
  assert.equal(await f.store.session(async s => s.envelope.policy.enabled), false);
});

test("a wallet status check that sees the marker records the disable", async t => {
  const f = await fixture(t);
  await f.store.disable();
  assert.equal((await f.service.get()).reason, "wallet_disabled");
  await removeStops(f.root);
  assert.equal(await f.store.session(async s => s.envelope.policy.enabled), false);
});

test("a status check records the disable even when the network is down", async t => {
  const f = await fixture(t);
  await f.store.disable();
  f.chain.state = async () => { throw new Error("rpc down"); };
  await assert.rejects(f.service.get());
  assert.equal(await f.store.session(async s => s.envelope.policy.enabled), false);
});

test("a status check records a disable started during its RPC reads", async t => {
  const f = await fixture(t);
  const gasDeposit = f.chain.gasDeposit.bind(f.chain);
  f.chain.gasDeposit = async (...args) => {
    await f.store.disable();
    return gasDeposit(...args);
  };
  assert.equal((await f.service.get()).reason, "wallet_disabled");
  await removeStops(f.root);
  assert.equal(await f.store.session(async s => s.envelope.policy.enabled), false);
});

test("remote endpoints require HTTPS; plain HTTP is accepted only for loopback", () => {
  const withEndpoints = endpoints => ({ ...MAINNET, endpoints: { ...MAINNET.endpoints, ...endpoints } });
  for (const url of ["http://rpc.example.com", "http://10.0.0.5:8545", "http://192.168.1.2", "http://node.localhost:3000"]) {
    assert.throws(() => parseConfig(withEndpoints({ rpcUrls: [url] })), /Invalid network configuration: endpoints/, url);
    assert.throws(() => parseConfig(withEndpoints({ bundlerUrl: url })), /Invalid network configuration: endpoints/, url);
    assert.throws(() => loadConfig({ INCENTIV_RPC_URL: url }), /Invalid network configuration: endpoints/, url);
    assert.throws(() => loadConfig({ INCENTIV_BUNDLER_URL: url }), /Invalid network configuration: endpoints/, url);
    assert.throws(() => loadConfig({ INCENTIV_EXPLORER_API_URL: url }), /Invalid network configuration: endpoints/, url);
  }
  for (const url of ["http://localhost:8545", "http://127.0.0.1:8545", "http://[::1]:8545", "https://rpc.example.com"]) {
    assert.equal(loadConfig({ INCENTIV_RPC_URL: url }).endpoints.rpcUrls[0], new URL(url).href, url);
  }
});

test("verification, chain reads, broadcasts, bundler and explorer requests reject redirects", async t => {
  const requestModes = [];
  t.mock.method(globalThis, "fetch", async (_url, options) => {
    requestModes.push(options.redirect);
    throw new TypeError("redirect rejected");
  });
  const ctx = new Ctx(MAINNET);
  const rejectsRedirect = async request => {
    requestModes.length = 0;
    await assert.rejects(request);
    assert.ok(requestModes.length > 0);
    assert.ok(requestModes.every(mode => mode === "error"), JSON.stringify(requestModes));
  };
  await rejectsRedirect(() => verifyNetwork(MAINNET, undefined, "local"));
  await rejectsRedirect(() => ctx.client.getChainId());
  await rejectsRedirect(() => new WalletChain(ctx).clients[0].getChainId());
  await rejectsRedirect(() => bundlerRpc(ctx, "eth_supportedEntryPoints", []));
  await rejectsRedirect(() => ctx.indexer.listBlocks({ max: 1 }));
  await rejectsRedirect(() => remoteClient(MAINNET, "base").getChainId());
  const deadline = new AbortController().signal;
  await rejectsRedirect(() => broadcastRpcClient(MAINNET.endpoints.rpcUrls[0], deadline).getChainId());
  // A failed send is reported as unacknowledged, so check the request mode directly.
  requestModes.length = 0;
  assert.equal(await broadcastRawTx(MAINNET.endpoints.rpcUrls[0], "0x01", deadline), undefined);
  assert.deepEqual(requestModes, ["error"]);
});

test("a disable that cannot take the policy lock survives concurrent activation", async t => {
  for (const repeated of [false, true]) {
    const f = await fixture(t);
    if (repeated) await f.store.disable();
    const review = await f.service.review();
    const activate = review => f.service.configure(limits, password, false, digest(review.records), true, [], review.activationDigest);
    const state = f.chain.state;
    f.chain.state = async () => {
      await f.store.disable();
      await assert.rejects(f.service.latchDisable(), { code: "wallet_locked" });
      return state();
    };
    await assert.rejects(activate(review), { code: "approval_required" });
    f.chain.state = state;
    assert.equal(await f.store.session(s => s.disabled()), true);
    if (!repeated) await removeStops(f.root);
    await assert.rejects(f.service.send("transfer", args(randomUUID())), { code: "wallet_locked" });
    assert.equal(f.submissions.length, 0);
    await activate(await f.service.review());
    assert.equal(await f.store.session(s => s.disabled()), false);
  }
});

test("a newer disable between the final check and marker removal leaves the policy disabled", async t => {
  const f = await fixture(t);
  await f.store.disable();
  const review = await f.service.review();
  const session = f.store.session.bind(f.store);
  f.store.session = work => session(s => {
    const clear = s.clearDisabled;
    s.clearDisabled = async reviewed => { await f.store.disable(); await clear(reviewed); };
    return work(s);
  });
  await assert.rejects(f.service.configure(limits, password, false, digest(review.records), true, [], review.activationDigest), { code: "approval_required" });
  assert.equal(await session(async s => s.envelope.policy.enabled), false);
  assert.equal(await session(s => s.disabled()), true);
});

test("a review from before a latched disable cannot enable signing after marker removal", async t => {
  const f = await fixture(t);
  const stale = await f.service.review();
  await f.store.disable();
  await f.service.latchDisable();
  await removeStops(f.root);
  const activate = review => f.service.configure(limits, password, false, digest(review.records), true, [], review.activationDigest);
  await assert.rejects(activate(stale), { code: "approval_required" });
  await assert.rejects(f.service.send("transfer", args(randomUUID())), { code: "wallet_locked" });
  await activate(await f.service.review());
  assert.equal((await f.service.review()).wallet.policy.enabled, true);
});

test("repeating a latched disable invalidates an already-disabled review even after marker removal", async t => {
  const f = await fixture(t);
  await f.service.latchDisable();
  const stale = await f.service.review();
  await f.store.disable();
  await f.service.latchDisable();
  await removeStops(f.root);
  const activate = review => f.service.configure(limits, password, false, digest(review.records), true, [], review.activationDigest);
  await assert.rejects(f.service.configure(limits, password, false, digest(stale.records)), { code: "approval_required" });
  await assert.rejects(activate(stale), { code: "approval_required" });
  await assert.rejects(f.service.send("transfer", args(randomUUID())), { code: "wallet_locked" });
  await activate(await f.service.review());
  assert.equal((await f.service.review()).wallet.policy.enabled, true);
});

test("review records a marker left by a disable that could not take the lock", async t => {
  const f = await fixture(t);
  await f.store.disable();
  const review = await f.service.review();
  await removeStops(f.root);
  await assert.rejects(f.service.send("transfer", args(randomUUID())), { code: "wallet_locked" });
  assert.equal(review.wallet.policy.enabled, false);
  assert.equal(f.submissions.length, 0);
});

test("a disable before first configuration invalidates the initial policy review", async t => {
  const f = await fixture(t, { existing: true });
  await f.store.createOrLoad();
  const stale = await f.service.review();
  await f.store.disable();
  assert.equal(await f.service.latchDisable(), false);
  await removeStops(f.root);
  const activate = review => f.service.configure(limits, password, false, digest(review.records), true, [], review.activationDigest);
  await assert.rejects(activate(stale), { code: "approval_required" });
  assert.equal((await f.service.review()).wallet.policy.configured, false);
  await activate(await f.service.review());
  assert.equal((await f.service.review()).wallet.policy.enabled, true);
});

// Model a completed marker write with no verified session (lock timeout or offline CLI).
// Reopen the wallet after marker loss, then try both a stale and a fresh authorization.
for (const initial of ["enabled", "disabled", "unconfigured"]) for (const lost of ["disabled", "disabled.pending"]) {
  test(`an offline disable survives loss of ${lost} from an initially ${initial} wallet`, async t => {
    const f = await fixture(t, { existing: initial === "unconfigured" });
    if (initial === "unconfigured") await f.store.createOrLoad();
    if (initial === "disabled") await f.service.latchDisable();
    const stale = await f.service.review();
    await f.store.disable();
    await rm(join(f.root, "wallet", lost));
    const reopened = await fixture(t, { root: f.root, existing: true });
    const activate = review => reopened.service.configure(limits, password, false, digest(review.records), true, [], review.activationDigest);
    if (initial === "enabled") {
      await assert.rejects(reopened.service.send("transfer", args(randomUUID())), { code: "wallet_locked" });
      assert.equal(reopened.submissions.length, 0);
    }
    await assert.rejects(activate(stale), { code: "approval_required" });
    await activate(await reopened.service.review());
    assert.equal(await reopened.store.session(s => s.disabled()), false);
    assert.equal((await reopened.service.review()).wallet.policy.enabled, true);
  });
}

for (const fault of ["replace first", "replace second", "interrupt second"]) {
  test(`marker claim fails closed on ${fault}`, async t => {
    const f = await fixture(t);
    await f.store.disable();
    const review = await f.service.review();
    const activate = snapshot => f.service.configure(limits, password, false, digest(snapshot.records), true, [], snapshot.activationDigest);
    const target = join(f.root, "wallet", fault === "replace first" ? "disabled" : "disabled.pending");
    const rename = fs.rename;
    let injected = false;
    const mock = t.mock.method(fs, "rename", async (from, to) => {
      if (from === target && !injected) {
        injected = true;
        if (fault === "interrupt second") throw Object.assign(new Error("interrupted claim"), { code: "EIO" });
        await f.store.disable();
      }
      return rename(from, to);
    });
    syncBuiltinESMExports();
    try {
      await assert.rejects(activate(review), { code: fault === "interrupt second" ? "wallet_recovery_required" : "approval_required" });
    } finally {
      mock.mock.restore();
      syncBuiltinESMExports();
    }
    assert.equal(injected, true);
    await f.store.session(async s => {
      assert.equal(s.envelope.policy.enabled, false);
      assert.equal(await s.disabled(), true);
    });
    await assert.rejects(activate(review), { code: "approval_required" });
    await activate(await f.service.review());
    assert.equal(await f.store.session(s => s.disabled()), false);
  });
}

test("disable during the final activation write survives a restart without either marker", async t => {
  const f = await fixture(t);
  await f.store.disable();
  const review = await f.service.review();
  const session = f.store.session.bind(f.store);
  let injected = false;
  f.store.session = work => session(s => {
    const save = s.savePolicy;
    s.savePolicy = async policy => {
      if (policy.enabled) {
        injected = true;
        await f.store.disable();
      }
      await save(policy);
    };
    return work(s);
  });
  await assert.rejects(f.service.configure(limits, password, false, digest(review.records), true, [], review.activationDigest), { code: "wallet_locked" });
  assert.equal(injected, true);
  await removeStops(f.root);
  const reopened = await fixture(t, { root: f.root, existing: true });
  await assert.rejects(reopened.service.send("transfer", args(randomUUID())), { code: "wallet_locked" });
  assert.equal(reopened.submissions.length, 0);
});

// Windows refuses to replace an open file, so only POSIX reaches the second reopen.
for (const replacements of [1, 2]) test(`review tolerates ${replacements === 1 ? "a repeated disable" : "two repeated disables"} replacing an open marker before stat`, {
  skip: replacements === 2 && process.platform === "win32" && "Windows does not replace an open file",
}, async t => {
  const f = await fixture(t);
  await f.store.disable();
  const target = join(f.root, "wallet", "disabled");
  const { open, rename } = fs;
  const publishing = [];
  let attempted;
  const move = t.mock.method(fs, "rename", async (from, to) => {
    try { return await rename(from, to); }
    finally { if (to === target) attempted?.resolve(); }
  });
  const mock = t.mock.method(fs, "open", async (path, ...options) => {
    const handle = await open(path, ...options);
    if (path === target && publishing.length < replacements) {
      // POSIX replaces the open file. Windows may need the reader to close
      // before its retry can succeed, so wait only for the first rename attempt.
      attempted = Promise.withResolvers();
      const disable = f.store.disable();
      publishing.push(disable);
      disable.catch(attempted.reject);
      try { await attempted.promise; }
      catch (error) { await handle.close(); throw error; }
    }
    return handle;
  });
  syncBuiltinESMExports();
  try {
    const review = await f.service.review();
    assert.equal(publishing.length, replacements);
    assert.equal(review.wallet.policy.enabled, false);
  } finally {
    mock.mock.restore();
    move.mock.restore();
    syncBuiltinESMExports();
    await Promise.all(publishing);
  }
  await removeStops(f.root);
  assert.equal((await f.service.review()).wallet.policy.enabled, false);
});

test("review still rejects an oversized emergency marker after retry", async t => {
  const f = await fixture(t);
  await f.store.disable();
  await fs.writeFile(join(f.root, "wallet", "disabled"), Buffer.alloc(65_537));
  await assert.rejects(f.service.review(), { code: "wallet_recovery_required" });
  assert.equal(await f.store.session(s => s.disabled()), true);
});

for (const initial of ["enabled", "disabled", "unconfigured"]) {
  for (const observer of ["status", "review", "activation", "changed journal", "send", "quote"]) {
    test(`${observer} invalidates a pre-stop ${initial} review even after restart and loss of both files`, async t => {
      const f = await fixture(t, { existing: initial === "unconfigured" });
      if (initial === "unconfigured") await f.store.createOrLoad();
      if (initial === "disabled") await f.service.latchDisable();
      const stale = await f.service.review();
      const activate = (service, snapshot) => service.configure(limits, password, false, digest(snapshot.records), true, [], snapshot.activationDigest);
      await f.store.disable(); // No CLI session to persist this stop.
      if (observer === "status") await f.service.get();
      if (observer === "review") await f.service.review();
      if (observer === "activation") await assert.rejects(activate(f.service, stale), { code: "approval_required" });
      if (observer === "changed journal") await assert.rejects(
        f.service.configure(limits, password, false, digest(["stale"]), true, [], stale.activationDigest), { code: "approval_required" });
      if (observer === "send" || observer === "quote") await assert.rejects(observer === "send"
        ? f.service.send("transfer", args(randomUUID()))
        : f.service.x402Requirements({ url: "https://api.example.com/weather" }), {
        code: initial === "unconfigured" ? "policy_not_configured" : "wallet_locked",
      });
      await removeStops(f.root);
      const { service } = await fixture(t, { root: f.root, existing: true });
      await assert.rejects(activate(service, stale), { code: "approval_required" });
      const fresh = await service.review();
      assert.equal(fresh.wallet.policy.enabled, false);
      await activate(service, fresh);
      assert.equal((await service.review()).wallet.policy.enabled, true);
    });
  }
}

test("a disable during replacement signing leaves the reviewed draft unsigned on disk", async t => {
  const f = await fixture(t), id = randomUUID();
  await f.service.send("transfer", args(id));
  const [draft] = (await f.service.reviewReplacement(id)).records;
  const sign = f.service.signRaw.bind(f.service);
  f.service.signRaw = async (...params) => {
    const signature = await sign(...params);
    await f.store.disable();
    return signature;
  };
  await assert.rejects(f.service.replace(id, password, digest(draft)), { code: "wallet_locked" });
  assert.equal(f.submissions.length, 1);
  const { service } = await fixture(t, { root: f.root, existing: true });
  const [record] = (await service.review(id)).records;
  assert.deepEqual(record, draft);
});

test("repeat observations preserve a fresh review and a lost receipt only forces another review", async t => {
  const f = await fixture(t);
  await f.store.disable();
  const first = await f.service.review();
  await f.service.get();
  assert.equal((await f.service.review()).activationDigest, first.activationDigest);
  await rm(join(f.root, "wallet", "disabled.observed"));
  const activate = review => f.service.configure(limits, password, false, digest(review.records), true, [], review.activationDigest);
  await assert.rejects(activate(first), { code: "approval_required" });
  const fresh = await f.service.review();
  await f.service.get();
  await activate(fresh);
  assert.equal((await f.service.review()).wallet.policy.enabled, true);
});

for (const damaged of ["disabled", "disabled.pending", "disabled.observed"]) {
  test(`${damaged === "disabled.observed" ? "a damaged" : "a failed read of"} ${damaged} still invalidates the previous review`, async t => {
    const f = await fixture(t);
    if (damaged === "disabled.observed") {
      await f.store.disable();
      await f.service.review();
      await removeStops(f.root);
    }
    const stale = await f.service.review();
    await f.store.disable();
    const path = join(f.root, "wallet", damaged);
    await fs.writeFile(path, Buffer.alloc(65_537), { mode: 0o600 });
    // The receipt is only a cache: a damaged one is resealed over, not reported.
    if (damaged === "disabled.observed") assert.equal((await f.service.review()).wallet.policy.enabled, false);
    else await assert.rejects(f.service.review(), { code: "wallet_recovery_required" });
    await removeStops(f.root);
    const { service } = await fixture(t, { existing: true, root: f.root });
    await assert.rejects(service.configure(limits, password, false, digest(stale.records), true, [], stale.activationDigest),
      { code: "approval_required" });
    assert.equal((await service.review()).wallet.policy.enabled, false);
  });
}

test("a blocked first marker cannot leave an earlier activation valid", async t => {
  const f = await fixture(t);
  await f.store.disable();
  const stale = await f.service.review();
  const target = join(f.root, "wallet", "disabled");
  const { rename } = fs;
  const mock = t.mock.method(fs, "rename", async (from, to) => {
    if (to === target) throw Object.assign(new Error("destination unavailable"), { code: "EBUSY" });
    return rename(from, to);
  });
  syncBuiltinESMExports();
  try {
    await assert.rejects(f.store.disable(), { code: "EBUSY" });
  } finally {
    mock.mock.restore();
    syncBuiltinESMExports();
  }
  await assert.rejects(f.service.configure(limits, password, false, digest(stale.records), true, [], stale.activationDigest),
    { code: "approval_required" });
  assert.equal((await f.service.review()).wallet.policy.enabled, false);
});

// An older client writes the same text each time, and only when `disabled` is absent.
// Like the older client, use the private writer so Windows gets an owner-only ACL.
async function olderClientDisable(root) {
  await writeNew(join(root, "wallet", "disabled"), "disabled\n")
    .catch(error => { if (error.code !== "EEXIST") throw error; });
}
const activate = (service, review) =>
  service.configure(limits, password, false, digest(review.records), true, [], review.activationDigest);

test("a recreated older-client stop invalidates a review taken during the previous stop", async t => {
  const f = await fixture(t);
  await olderClientDisable(f.root);
  const stale = await f.service.review();
  await rm(join(f.root, "wallet", "disabled"));
  await olderClientDisable(f.root);
  await assert.rejects(f.service.send("transfer", args(randomUUID())), { code: "wallet_locked" });
  await assert.rejects(activate(f.service, stale), { code: "approval_required" });
  assert.equal(await f.store.session(s => s.disabled()), true);
  await activate(f.service, await f.service.review());
  assert.equal((await f.service.send("transfer", args(randomUUID()))).status, "submitted");
});

test("an observed older-client stop invalidates a review taken after the previous stop was lost", async t => {
  const f = await fixture(t);
  await olderClientDisable(f.root);
  assert.equal((await f.service.get()).reason, "wallet_disabled");
  await rm(join(f.root, "wallet", "disabled"));
  const stale = await f.service.review();
  await olderClientDisable(f.root);
  await assert.rejects(f.service.send("transfer", args(randomUUID())), { code: "wallet_locked" });
  // Observation reissued the fixed text as a unique stop without adding a second file.
  assert.match(await fs.readFile(join(f.root, "wallet", "disabled"), "utf8"), /^[0-9a-f-]{36}$/);
  await assert.rejects(fs.lstat(join(f.root, "wallet", "disabled.pending")), { code: "ENOENT" });
  await rm(join(f.root, "wallet", "disabled"));
  await assert.rejects(activate(f.service, stale), { code: "approval_required" });
  assert.equal((await f.service.review()).wallet.policy.enabled, false);
});

test("a damaged stop receipt is replaced instead of blocking review", async t => {
  const f = await fixture(t);
  await f.store.disable();
  assert.equal((await f.service.get()).reason, "wallet_disabled");
  const receipt = join(f.root, "wallet", "disabled.observed");
  await fs.writeFile(receipt, Buffer.alloc(70_000));
  const review = await f.service.review();
  assert.ok((await fs.stat(receipt)).size < 100);
  await activate(f.service, review);
  assert.equal((await f.service.send("transfer", args(randomUUID()))).status, "submitted");
});

test("activation puts a stop back when it cannot read a claimed marker", async t => {
  const f = await fixture(t);
  await f.store.disable();
  const review = await f.service.review();
  const { open } = fs;
  const mock = t.mock.method(fs, "open", async (path, flags, ...rest) => {
    const reading = typeof flags === "number" && (flags & (constants.O_WRONLY | constants.O_RDWR)) === 0;
    if (path.endsWith("disabled.claimed") && reading) throw Object.assign(new Error("read failed"), { code: "EIO" });
    return open(path, flags, ...rest);
  });
  syncBuiltinESMExports();
  try { await assert.rejects(activate(f.service, review), { code: "wallet_recovery_required" }); }
  finally { mock.mock.restore(); syncBuiltinESMExports(); }
  for (const name of ["disabled", "disabled.pending"]) assert.equal(await fs.stat(join(f.root, "wallet", name)).then(() => true), true);
  await assert.rejects(f.service.send("transfer", args(randomUUID())), { code: "wallet_locked" });
  await activate(f.service, await f.service.review());
  assert.equal((await f.service.send("transfer", args(randomUUID()))).status, "submitted");
});

test("reissuing an older-client stop leaves reactivation by that client possible", async t => {
  const f = await fixture(t);
  await olderClientDisable(f.root);
  assert.equal((await f.service.get()).reason, "wallet_disabled");
  // The older client removes only `disabled`, then saves an enabled policy.
  await f.store.session(async s => {
    await rm(join(s.directory, "disabled"));
    await s.savePolicy({ ...s.envelope.policy, enabled: true });
  });
  assert.equal((await f.service.send("transfer", args(randomUUID()))).status, "submitted");
});

test("a blocked reissue of an older-client stop still refuses with wallet_locked", async t => {
  const f = await fixture(t);
  const stale = await f.service.review();
  await olderClientDisable(f.root);
  const target = join(f.root, "wallet", "disabled");
  const { rename } = fs;
  const mock = t.mock.method(fs, "rename", async (from, to) => {
    if (from === target || to === target) throw Object.assign(new Error("destination unavailable"), { code: "EBUSY" });
    return rename(from, to);
  });
  syncBuiltinESMExports();
  try {
    await assert.rejects(f.service.send("transfer", args(randomUUID())), { code: "wallet_locked" });
    assert.equal(await f.service.signingDisabled(), true);
    const blocked = await f.service.review();
    await assert.rejects(activate(f.service, blocked), { code: "approval_required" });
  } finally {
    mock.mock.restore();
    syncBuiltinESMExports();
  }
  assert.equal(await fs.readFile(target, "utf8"), "disabled\n");
  await rm(target);
  await assert.rejects(activate(f.service, stale), { code: "approval_required" });
  await activate(f.service, await f.service.review());
  assert.equal((await f.service.send("transfer", args(randomUUID()))).status, "submitted");
});

test("activation retains a recoverable claim when it cannot write a replacement", async t => {
  const f = await fixture(t);
  await f.store.disable();
  const review = await f.service.review();
  const target = join(f.root, "wallet", "disabled");
  const original = await fs.readFile(target, "utf8");
  const { open } = fs;
  const mock = t.mock.method(fs, "open", async (path, flags, ...rest) => {
    const writing = typeof flags === "number" && (flags & (constants.O_WRONLY | constants.O_RDWR)) !== 0;
    if (path.endsWith("disabled.claimed") && !writing) throw Object.assign(new Error("read failed"), { code: "EIO" });
    if (path === target && writing) throw Object.assign(new Error("write failed"), { code: "EIO" });
    return open(path, flags, ...rest);
  });
  syncBuiltinESMExports();
  try { await assert.rejects(activate(f.service, review), { code: "wallet_recovery_required" }); }
  finally { mock.mock.restore(); syncBuiltinESMExports(); }
  assert.equal(await fs.readFile(join(f.root, "wallet", "disabled.claimed"), "utf8"), original);
  assert.equal(await f.store.session(s => s.disabled()), true);
  await assert.rejects(f.service.send("transfer", args(randomUUID())), { code: "wallet_locked" });
  assert.match(await fs.readFile(target, "utf8"), /^[0-9a-f-]{36}$/);
  await activate(f.service, await f.service.review());
  assert.equal((await f.service.send("transfer", args(randomUUID()))).status, "submitted");
});

test("losing a legacy marker during reissue cannot let the observing transfer sign", async t => {
  const f = await fixture(t);
  const stale = await f.service.review();
  await olderClientDisable(f.root);
  const target = join(f.root, "wallet", "disabled");
  const { unlink } = fs;
  let lost = false;
  const mock = t.mock.method(fs, "unlink", async path => {
    await unlink(path);
    if (path.endsWith("disabled.claimed") && !lost) {
      lost = true;
      await rm(target);
    }
  });
  syncBuiltinESMExports();
  try {
    await assert.rejects(f.service.send("transfer", args(randomUUID())), { code: "wallet_locked" });
  } finally {
    mock.mock.restore();
    syncBuiltinESMExports();
  }
  assert.equal(lost, true);
  assert.equal(f.submissions.length, 0);
  const reopened = await fixture(t, { root: f.root, existing: true });
  assert.equal((await reopened.service.review()).wallet.policy.enabled, false);
  await assert.rejects(activate(reopened.service, stale), { code: "approval_required" });
  await activate(reopened.service, await reopened.service.review());
});

test("a legacy review does not absorb a newer disable published immediately after reissue", async t => {
  const f = await fixture(t);
  await olderClientDisable(f.root);
  const { unlink } = fs;
  let replaced = false;
  const mock = t.mock.method(fs, "unlink", async path => {
    await unlink(path);
    if (path.endsWith("disabled.claimed") && !replaced) {
      replaced = true;
      await f.store.disable();
    }
  });
  syncBuiltinESMExports();
  let review;
  try { review = await f.service.review(); }
  finally { mock.mock.restore(); syncBuiltinESMExports(); }
  assert.equal(replaced, true);
  await assert.rejects(activate(f.service, review), { code: "approval_required" });
  assert.equal(await f.store.session(s => s.disabled()), true);
  await activate(f.service, await f.service.review());
});

test("legacy reissue cannot overwrite both copies of a concurrent emergency stop", async t => {
  const f = await fixture(t);
  await f.store.disable();
  const target = join(f.root, "wallet", "disabled");
  await rm(target);
  await olderClientDisable(f.root);
  const { rename } = fs;
  let newer;
  const mock = t.mock.method(fs, "rename", async (from, to) => {
    if ((from === target || to === target) && !newer) {
      newer = "publishing";
      await f.store.disable();
      newer = await fs.readFile(target, "utf8");
    }
    await rename(from, to);
  });
  syncBuiltinESMExports();
  let review;
  try { review = await f.service.review(); }
  finally { mock.mock.restore(); syncBuiltinESMExports(); }
  assert.ok(newer);
  assert.equal(await fs.readFile(join(f.root, "wallet", "disabled.pending"), "utf8"), newer);
  await assert.rejects(activate(f.service, review), { code: "approval_required" });
  await activate(f.service, await f.service.review());
});

test("failure to restore an unreadable claim cannot overwrite a newer stop", async t => {
  const f = await fixture(t);
  await f.store.disable();
  const review = await f.service.review();
  const target = join(f.root, "wallet", "disabled");
  const { open, rename } = fs;
  let claimed, newer;
  const moving = t.mock.method(fs, "rename", async (from, to) => {
    if (from === target) claimed = to;
    if (claimed && from === claimed && to === target) {
      await f.store.disable();
      newer = await fs.readFile(target, "utf8");
    }
    return rename(from, to);
  });
  const opening = t.mock.method(fs, "open", async (path, flags, ...args) => {
    const writing = typeof flags === "number" && (flags & (constants.O_WRONLY | constants.O_RDWR)) !== 0;
    if (claimed && (path === claimed || (path === target && writing))) throw Object.assign(new Error("unavailable"), { code: "EIO" });
    return open(path, flags, ...args);
  });
  syncBuiltinESMExports();
  try { await assert.rejects(activate(f.service, review), { code: "wallet_recovery_required" }); }
  finally { moving.mock.restore(); opening.mock.restore(); syncBuiltinESMExports(); }
  assert.ok(claimed);
  if (!newer) {
    await f.store.disable();
    newer = await fs.readFile(target, "utf8");
  }
  await f.service.review();
  assert.equal(await fs.readFile(target, "utf8"), newer);
  assert.equal(await fs.readFile(join(f.root, "wallet", "disabled.pending"), "utf8"), newer);
});

for (const written of [0, 1]) {
  test(`CLI still attempts the policy disable after publishing ${written} of two stop files`, async t => {
    const { runWalletCli } = await import("../src/wallet/cli.ts");
    const { WalletStore } = await import("../src/wallet/store.ts");
    const f = await fixture(t);
    const stale = await f.service.review();
    const session = f.store.session.bind(f.store);
    const failure = Object.assign(new Error("stop file busy"), { code: "EBUSY" });
    // Route both CLI storage calls to the fixture. No user profile or RPC is accessed.
    t.mock.method(WalletStore.prototype, "session", session);
    t.mock.method(WalletStore.prototype, "disable", async () => {
      if (written) await writeNew(join(f.root, "wallet", "disabled"), randomUUID());
      throw failure;
    });
    const output = t.mock.method(console, "error", () => {});
    await assert.rejects(runWalletCli(["disable"], "disable-test"), failure);
    if (written) await rm(join(f.root, "wallet", "disabled"));
    assert.equal(await session(async s => s.envelope.policy.enabled), false);
    await assert.rejects(activate(f.service, stale), { code: "approval_required" });
    const shown = output.mock.calls.flatMap(call => call.arguments).join(" ");
    assert.match(shown, /recorded in the wallet policy/i);
    assert.ok(shown.includes(`Wallet profile: disable-test; directory: ${walletProfile("disable-test").root}`));
  });
}

test("CLI disable names the profile and wallet directory it stopped", async t => {
  const { runWalletCli } = await import("../src/wallet/cli.ts");
  const { WalletStore } = await import("../src/wallet/store.ts");
  const f = await fixture(t);
  // Route both CLI storage calls to the fixture. No user profile or RPC is accessed.
  const session = f.store.session.bind(f.store), disable = f.store.disable.bind(f.store);
  t.mock.method(WalletStore.prototype, "session", session);
  t.mock.method(WalletStore.prototype, "disable", disable);
  const output = t.mock.method(console, "error", () => {});
  await runWalletCli(["disable"], "work");
  const shown = output.mock.calls.flatMap(call => call.arguments).join(" ");
  assert.ok(shown.includes(`Wallet profile: work; directory: ${walletProfile("work").root}`));
  assert.match(shown, /Wallet disabled/);
  assert.equal((await f.service.get()).reason, "wallet_disabled");
});

test("configuration uses the parsed policy snapshot through reconciliation and reload", async t => {
  const f = await fixture(t);
  const input = { ...limits, independentRpcOrigins: [" https://rpc.example.org "] };
  const state = f.chain.state;
  f.chain.state = async (...args) => {
    input.recipients = { mode: "any" };
    return state(...args);
  };
  await f.service.configure(input, password, true, digest([]));
  const saved = await f.store.createOrLoad();
  assert.deepEqual(saved.policy.limits.independentRpcOrigins, ["https://rpc.example.org"]);
  assert.deepEqual(saved.policy.limits.recipients, limits.recipients);
});

test("direct policy writes authenticate the normalized metadata that readers load", async t => {
  const f = await fixture(t);
  const before = await f.store.createOrLoad();
  await f.store.session(s => s.savePolicy({
    ...s.envelope.policy,
    limits: { ...limits, independentRpcOrigins: [" https://rpc.example.org "] },
  }));
  const saved = await f.store.createOrLoad();
  assert.equal(saved.account, before.account);
  assert.deepEqual(saved.policy.limits.independentRpcOrigins, ["https://rpc.example.org"]);
});

test("a legacy enabled wallet at the byte limit can latch a stop and review a smaller policy", async t => {
  const f = await fixture(t);
  const large = await f.store.session(async s => {
    // Older versions wrote restored: false on activation without reserving room for enabled: false.
    const policy = { ...s.envelope.policy, enabled: true, restored: false,
      limits: { ...limits, independentRpcOrigins: ["https://example.org/"] } };
    const size = Buffer.byteLength(canonicalJson({ ...s.envelope, policy }));
    policy.limits.independentRpcOrigins[0] += "a".repeat(MAX_WALLET_JSON_BYTES - size);
    await s.savePolicy(policy);
    return policy.limits;
  });
  await f.store.disable();
  assert.equal(await f.service.latchDisable(), true);
  const stopped = await f.service.review();
  assert.equal(stopped.wallet.policy.enabled, false);
  assert.deepEqual(stopped.wallet.policy.limits, large);
  await removeStops(f.root);
  assert.equal(await f.service.signingDisabled(), true);
  const review = await f.service.review();
  await f.service.configure(limits, password, true, digest(review.records), true, [], review.activationDigest);
  assert.equal(await f.service.signingDisabled(), false);
});
