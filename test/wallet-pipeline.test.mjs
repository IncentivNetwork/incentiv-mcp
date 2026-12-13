import assert from "node:assert/strict";
import test from "node:test";
import { randomUUID } from "node:crypto";
import fsp, { appendFile, chmod, copyFile, mkdir, open, readFile, stat, truncate, writeFile } from "node:fs/promises";
import { execFileSync } from "node:child_process";
import { syncBuiltinESMExports } from "node:module";
import { join } from "node:path";
import { fixture, args, limits, password, unsigned } from "../scripts/wallet-pipeline-fixture.mjs";
import { readBackupFile } from "../src/wallet/files.ts";
import { Journal, digest } from "../src/wallet/journal.ts";
import { backupWallet, restoreWallet, migrateWallet } from "../src/wallet/backup.ts";
import { WalletStore } from "../src/wallet/store.ts";
import { replacementNotice } from "../src/wallet/cli.ts";
import { MAINNET } from "../src/config.ts";
import { unlockWallet } from "../src/wallet/keystore.ts";
import { RpcDisagreementError, WalletError } from "../src/wallet/errors.ts";
import { encodeFunctionData, erc20Abi, HttpRequestError } from "viem";
import { computeUserOpHash, encodeExecuteBatch } from "../src/userop.ts";

test("ambiguous broadcast retries identical signed bytes, preserves reservations and lifetime idempotency", async t => {
  const f = await fixture(t), id = randomUUID();
  const relay = f.chain.relay;
  f.chain.relay = async operation => { await relay(operation); throw new Error("SECRET_CANARY lost response"); };
  const first = await f.service.send("transfer", args(id));
  assert.equal(first.status, "submission_unknown");
  f.chain.relay = relay;
  assert.equal((await f.service.send("transfer", args(id))).status, "submitted");
  assert.equal(f.builds(), 1); assert.deepEqual(f.submissions[0], f.submissions[1]);
  await assert.rejects(f.service.send("transfer", { ...args(id), amount: "0.1" }), { code: "idempotency_conflict" });
  await assert.rejects(f.service.send("transfer", args(randomUUID())), { code: "operation_pending" });
  f.setReceipt({ success: true, actualGasCost: 200n, transactionHash: `0x${"11".repeat(32)}` });
  const confirmed = await f.service.operation(id);
  assert.equal(confirmed.status, "confirmed");
  assert.equal(confirmed.actual_native_gas_cost_wei, "200");
  assert.equal(confirmed.last_error, undefined);
  assert.equal((await f.service.send("transfer", args(id))).status, "confirmed");
  assert.equal(f.builds(), 1);
  await f.store.session(async s => assert.deepEqual((await Journal.open(s)).used(), { native: "1200" }));
  const journal = await readFile(join(f.root, "wallet", "operations", "journal.json"), "utf8");
  const key = await readFile(join(f.root, "wallet", "master.key"));
  assert.ok(!journal.includes(key.toString("base64"))); assert.ok(!journal.includes(password.toString()));
  assert.ok(!JSON.stringify(first).includes("SECRET_CANARY"));
  await f.store.session(async s => {
    const ownerKey = unlockWallet(MAINNET, s.envelope, s.wrappingKey);
    try {
      const visible = journal + JSON.stringify(first) + JSON.stringify(f.submissions);
      for (const secret of [ownerKey, s.wrappingKey, password]) for (const encoding of ["hex", "base64", "utf8"]) assert.ok(!visible.includes(secret.toString(encoding)));
    } finally { ownerKey.fill(0); }
  });
});

test("changing policy requires reviewing the same request under the new limits before approving", async t => {
  const f = await fixture(t), id = randomUUID();
  const transfer = { ...args(id), to: "0x0000000000000000000000000000000000000003" };
  const currentRecord = async () => (await f.service.review(id)).records[0];
  let signatures = 0;
  const sign = f.service.signRaw.bind(f.service);
  f.service.signRaw = (...params) => { signatures++; return sign(...params); };

  const first = await f.service.send("transfer", transfer);
  assert.deepEqual(first.reasons, ["recipient_not_allowed"]);
  const oldReview = (await f.service.review(id, { forApproval: true })).records[0];
  const tightened = { ...limits, tokens: { native: { ...limits.tokens.native, perTransaction: "999" } } };
  await f.service.configure(tightened, password, false, digest([oldReview]));
  await assert.rejects(f.service.review(id, { forApproval: true }),
    { code: "approval_required", message: /current wallet policy.*same request ID/ });
  await assert.rejects(f.service.approve(id, password, digest(await currentRecord())),
    { code: "approval_required", message: /current wallet policy.*same request ID/ });

  const retry = await f.service.send("transfer", transfer);
  assert.equal(retry.status, "approval_required");
  assert.deepEqual(new Set(retry.reasons), new Set(["recipient_not_allowed", "per_transaction_limit"]));
  assert.equal(signatures, 0);
  assert.equal(f.submissions.length, 0);

  await f.service.approve(id, password, digest(await currentRecord()));
  // An earlier release could persist approval without knowing which policy was reviewed.
  await f.store.session(async s => {
    const journal = await Journal.open(s);
    delete journal.data.records.find(record => record.requestId === id).reviewPolicyDigest;
    await journal.save();
  });
  await assert.rejects(f.service.approve(id, password, digest(await currentRecord())),
    { code: "approval_required", message: /same request ID/ });
  assert.equal((await f.service.send("transfer", transfer)).status, "approval_required");
  assert.equal(signatures, 0);

  await f.service.approve(id, password, digest(await currentRecord()));
  assert.equal((await f.service.send("transfer", transfer)).status, "submitted");
  assert.equal(signatures, 1);
});

test("terminal approval refuses policy exceptions that appeared after review", async t => {
  const f = await fixture(t), id = randomUUID();
  const transfer = { ...args(id), amount: "0.00000000000002" };
  assert.deepEqual((await f.service.send("transfer", transfer)).reasons, ["per_transaction_limit"]);
  const reviewed = (await f.service.review(id, { forApproval: true })).records[0];

  const used = Journal.prototype.used;
  t.mock.method(Journal.prototype, "used", function (...params) {
    return { ...used.apply(this, params), native: limits.tokens.native.daily };
  });
  await assert.rejects(f.service.approve(id, password, digest(reviewed)),
    { code: "approval_required", message: /New policy exceptions.*same request ID/ });
  assert.equal((await f.service.review(id)).records[0].approval, undefined);
  const retry = await f.service.send("transfer", transfer);
  assert.deepEqual(new Set(retry.reasons), new Set(["per_transaction_limit", "daily_limit"]));
  const refreshed = (await f.service.review(id, { forApproval: true })).records[0];
  await f.service.approve(id, password, digest(refreshed));
  assert.equal((await f.service.send("transfer", transfer)).status, "submitted");
});

test("terminal approval rechecks exceptions after simulation", async t => {
  const f = await fixture(t), id = randomUUID();
  const transfer = { ...args(id), amount: "0.00000000000002" };
  assert.deepEqual((await f.service.send("transfer", transfer)).reasons, ["per_transaction_limit"]);
  const [reviewed] = (await f.service.review(id, { forApproval: true })).records;

  const used = Journal.prototype.used;
  let spent = false;
  t.mock.method(Journal.prototype, "used", function (...params) {
    return spent ? { ...used.apply(this, params), native: limits.tokens.native.daily } : used.apply(this, params);
  });
  f.chain.simulate = async () => { spent = true; };

  await assert.rejects(f.service.approve(id, password, digest(reviewed)),
    { code: "approval_required", message: /New policy exceptions.*same request ID/ });
  const [current] = (await f.service.review(id)).records;
  assert.equal(current.approval, undefined);
  assert.equal(f.submissions.length, 0);
});

test("daily-limit approval is scoped to the asset shown in review", async t => {
  for (const phase of ["approval", "signing", "relay", "legacy review"]) await t.test(phase, async t => {
    const f = await fixture(t), id = randomUUID();
    const usdc = MAINNET.manifest.canonicalTokens.USDC.address.toLowerCase();
    const transfer = { ...args(id), token: "USDC", amount: "0.05" };
    const data = encodeFunctionData({ abi: erc20Abi, functionName: "transfer", args: [transfer.to, 50_000n] });
    const nativeToken = f.chain.token;
    f.chain.token = async ref => ref === "USDC" ? { address: usdc, decimals: 6 } : nativeToken(ref);
    const balances = f.chain.balances;
    f.chain.balances = async (...params) => ({ ...await balances(...params), [usdc]: "500000" });
    f.chain.build = async (wallet, intent, state) => {
      const built = unsigned(wallet, intent, state);
      built.op.callData = encodeExecuteBatch([{ to: usdc, value: 0n, data }]);
      built.userOpHash = computeUserOpHash(built.op, MAINNET.identity.entryPoint.address, MAINNET.identity.chainId);
      return built;
    };
    await f.store.session(s => s.savePolicy({ ...s.envelope.policy, limits: {
      ...limits, tokens: { ...limits.tokens, [usdc]: { ...limits.tokens.native, perTransaction: "100000", daily: "100000" } },
      targets: { [usdc]: [data.slice(0, 10)] },
    } }));
    const used = Journal.prototype.used;
    let nativeOverBudget = false;
    t.mock.method(Journal.prototype, "used", function (...params) {
      const spend = used.apply(this, params);
      spend[usdc] = (BigInt(spend[usdc] ?? "0") + 60_000n).toString();
      if (nativeOverBudget) spend.native = (BigInt(spend.native ?? "0") + 1_000_000n).toString();
      return spend;
    });

    const first = await f.service.send("transfer", transfer);
    assert.deepEqual(first.reasons, ["daily_limit"]);
    const [reviewed] = (await f.service.review(id, { forApproval: true })).records;
    assert.deepEqual(reviewed.reviewDailyLimitAssets, [usdc]);
    if (phase === "legacy review") {
      await f.service.approve(id, password, digest(reviewed));
      await f.store.session(async s => {
        const journal = await Journal.open(s);
        delete journal.data.records[0].reviewDailyLimitAssets;
        await journal.save();
      });
      await assert.rejects(f.service.review(id, { forApproval: true }), { code: "approval_required", message: /which assets.*same request ID/ });
      assert.equal((await f.service.send("transfer", transfer)).status, "approval_required");
      assert.deepEqual((await f.service.review(id)).records[0].reviewDailyLimitAssets, [usdc]);
      assert.equal(f.submissions.length, 0);
      return;
    }
    if (phase === "approval") {
      nativeOverBudget = true;
      await assert.rejects(f.service.approve(id, password, digest(reviewed)), { code: "approval_required", message: /New policy exceptions/ });
      assert.equal(f.submissions.length, 0);
      assert.equal((await f.service.send("transfer", transfer)).status, "approval_required");
    } else {
      await f.service.approve(id, password, digest(reviewed));
      if (phase === "signing") {
        f.chain.simulate = async () => { nativeOverBudget = true; };
        assert.equal((await f.service.send("transfer", transfer)).status, "approval_required");
      } else {
        const relay = f.chain.relay;
        f.chain.relay = async (...params) => { await relay(...params); throw new Error("lost response"); };
        assert.equal((await f.service.send("transfer", transfer)).status, "submission_unknown");
        f.chain.relay = async (...params) => { nativeOverBudget = true; return relay(...params); };
        await assert.rejects(f.service.send("transfer", transfer), { code: "policy_denied", message: /reservation preserved/ });
        const [signed] = (await f.service.review(id)).records;
        assert.equal(signed.status, "submission_unknown");
        assert.deepEqual(signed.reviewDailyLimitAssets, [usdc]);
        assert.equal(f.submissions.length, 1);
        return;
      }
    }
    const [refreshed] = (await f.service.review(id, { forApproval: true })).records;
    assert.deepEqual(refreshed.reasons, ["daily_limit"]);
    assert.deepEqual(refreshed.reviewDailyLimitAssets, [usdc, "native"]);
    assert.equal(refreshed.userOpHash, reviewed.userOpHash);
    assert.equal(refreshed.operation.signature, "0x");
    assert.equal(refreshed.approval, undefined);
    assert.equal(f.submissions.length, 0);
    await f.service.approve(id, password, digest(refreshed));
    assert.equal((await f.service.send("transfer", transfer)).status, "submitted");
  });
});

test("a refused re-approval clears the expired unsigned approval before a same-ID retry", async t => {
  const f = await fixture(t), id = randomUUID();
  const transfer = { ...args(id), amount: "0.00000000000002" };
  let now = Date.now(), moreSpend = false;
  t.mock.method(Date, "now", () => now);
  const used = Journal.prototype.used;
  t.mock.method(Journal.prototype, "used", function (...params) {
    const amounts = used.apply(this, params);
    if (moreSpend) amounts.native = limits.tokens.native.daily;
    return amounts;
  });

  assert.deepEqual((await f.service.send("transfer", transfer)).reasons, ["per_transaction_limit"]);
  const [reviewed] = (await f.service.review(id, { forApproval: true })).records;
  await f.service.approve(id, password, digest(reviewed));
  const [approved] = (await f.service.review(id, { forApproval: true })).records;
  now = approved.approval.expiresAt;
  moreSpend = true;
  await assert.rejects(f.service.approve(id, password, digest(approved)),
    { code: "approval_required", message: /New policy exceptions.*same request ID/ });
  assert.equal((await f.service.review(id)).records[0].approval, undefined);
  const refreshed = await f.service.send("transfer", transfer);
  assert.equal(refreshed.status, "approval_required");
  assert.deepEqual(refreshed.reasons, ["per_transaction_limit", "daily_limit"]);
  assert.equal(f.submissions.length, 0);
});

test("a changed account invalidates an unsigned exact approval and allows a fresh same-ID review", async t => {
  for (const change of [
    "nonce before direct retry",
    "deployment before direct retry",
    "nonce before re-approval",
    "deployment during successful re-approval simulation",
    "nonce during failed re-approval simulation",
    "nonce during successful direct-retry simulation",
    "deployment during failed direct-retry simulation",
  ]) await t.test(change, async t => {
    const f = await fixture(t), id = randomUUID();
    const request = { ...args(id), amount: "0.00000000000002" };
    const state = f.chain.state;
    let nonce = 0n, deployed = true;
    f.chain.state = async () => ({ ...await state(), nonce, deployed });
    assert.deepEqual((await f.service.send("transfer", request)).reasons, ["per_transaction_limit"]);
    const [review] = (await f.service.review(id, { forApproval: true })).records;
    await f.service.approve(id, password, digest(review));
    const [approved] = (await f.service.review(id, { forApproval: true })).records;
    assert.ok(approved.approval);

    const simulate = f.chain.simulate;
    if (change === "deployment before direct retry") deployed = false;
    if (change === "nonce before direct retry" || change === "nonce before re-approval") nonce = 1n;
    if (change === "deployment during successful re-approval simulation") {
      f.chain.simulate = async () => { deployed = false; };
    }
    if (change === "nonce during failed re-approval simulation") {
      f.chain.simulate = async () => {
        nonce = 1n;
        throw new WalletError("simulation_failed", "Reviewed nonce changed");
      };
    }
    if (change.includes("re-approval")) {
      await assert.rejects(f.service.approve(id, password, digest(approved)),
        { code: "approval_required", message: /Account state changed.*same request ID/ });
      const [stale] = (await f.service.review(id)).records;
      assert.equal(stale.approval, undefined);
      assert.equal(stale.status, "approval_required");
      assert.equal(stale.reviewPolicyDigest, undefined);
      await assert.rejects(f.service.review(id, { forApproval: true }), /retry it with the same request ID/);
    }
    if (change.includes("direct-retry simulation")) {
      f.chain.simulate = async () => {
        if (change === "nonce during successful direct-retry simulation") nonce = 1n;
        else {
          deployed = false;
          throw new WalletError("simulation_failed", "Reviewed deployment changed");
        }
      };
      await assert.rejects(f.service.send("transfer", request),
        { code: "approval_required", message: /Account state changed.*same request ID/ });
      const [stale] = (await f.service.review(id)).records;
      assert.equal(stale.status, "approval_required");
      assert.equal(stale.approval, undefined);
      assert.equal(stale.reviewPolicyDigest, undefined);
      assert.equal(f.submissions.length, 0);
    }
    f.chain.simulate = simulate;

    assert.equal((await f.service.send("transfer", request)).status, "approval_required");
    const [refreshed] = (await f.service.review(id, { forApproval: true })).records;
    assert.equal(refreshed.intentHash, approved.intentHash);
    assert.notEqual(refreshed.userOpHash, approved.userOpHash);
    assert.equal(refreshed.nonce, nonce.toString());
    assert.equal(Boolean(refreshed.operation.factory), !deployed);
    assert.equal(refreshed.approval, undefined);
    assert.equal(refreshed.operation.signature, "0x");
    assert.equal(f.submissions.length, 0);
    await f.service.approve(id, password, digest(refreshed));
    assert.equal((await f.service.send("transfer", request)).status, "submitted");
    assert.equal(f.submissions.length, 1);
  });
});

test("a nonce change during first approval or approval expiry leaves the same request retryable", async t => {
  for (const stage of ["first approval", "approval expiry during retry"]) await t.test(stage, async t => {
    const f = await fixture(t), id = randomUUID();
    const request = { ...args(id), amount: "0.00000000000002" };
    const state = f.chain.state, simulate = f.chain.simulate;
    let nonce = 0n, now = Date.now();
    t.mock.method(Date, "now", () => now);
    f.chain.state = async () => ({ ...await state(), nonce, deployed: true });

    assert.equal((await f.service.send("transfer", request)).status, "approval_required");
    const [review] = (await f.service.review(id, { forApproval: true })).records;
    if (stage === "first approval") {
      f.chain.simulate = async () => {
        nonce = 1n;
        throw new WalletError("simulation_failed", "Reviewed nonce changed");
      };
      await assert.rejects(f.service.approve(id, password, digest(review)), {
        code: "approval_required", message: /Account state changed.*same request ID/,
      });
    } else {
      await f.service.approve(id, password, digest(review));
      const [approved] = (await f.service.review(id, { forApproval: true })).records;
      f.chain.simulate = async () => { nonce = 1n; now = approved.approval.expiresAt; };
      await assert.rejects(f.service.send("transfer", request), {
        code: "approval_required", message: /Account state changed.*same request ID/,
      });
    }

    const [stale] = (await f.service.review(id)).records;
    assert.equal(stale.status, "approval_required");
    assert.equal(stale.approval, undefined);
    await assert.rejects(f.service.review(id, { forApproval: true }), /retry it with the same request ID/);
    assert.equal(f.submissions.length, 0);

    f.chain.simulate = simulate;
    assert.equal((await f.service.send("transfer", request)).status, "approval_required");
    const [fresh] = (await f.service.review(id, { forApproval: true })).records;
    assert.equal(fresh.nonce, "1");
    await f.service.approve(id, password, digest(fresh));
    assert.equal((await f.service.send("transfer", request)).status, "submitted");
    assert.equal(f.submissions.length, 1);
  });
});

test("an approved retry checks the account after expiry or a late balance read", async t => {
  for (const stage of ["expired approval with unchanged nonce", "expired approval with changed nonce", "nonce changed during final balance read"]) await t.test(stage, async t => {
    const f = await fixture(t), id = randomUUID();
    const request = { ...args(id), amount: "0.00000000000002" };
    const state = f.chain.state, balances = f.chain.balances, sign = f.service.signRaw.bind(f.service);
    let nonce = 0n, now = Date.now(), balanceReads = 0, signatures = 0;
    t.mock.method(Date, "now", () => now);
    f.chain.state = async () => ({ ...await state(), nonce, deployed: true });
    f.service.signRaw = (...args) => { signatures++; return sign(...args); };

    assert.equal((await f.service.send("transfer", request)).status, "approval_required");
    const [review] = (await f.service.review(id, { forApproval: true })).records;
    await f.service.approve(id, password, digest(review));
    const [approved] = (await f.service.review(id, { forApproval: true })).records;

    if (stage === "nonce changed during final balance read") {
      f.chain.balances = async (...args) => {
        const value = await balances(...args);
        if (++balanceReads === 2) nonce = 1n;
        return value;
      };
      await assert.rejects(f.service.send("transfer", request), {
        code: "approval_required", message: /Account state changed.*same request ID/,
      });
    } else {
      now = approved.approval.expiresAt;
      if (stage === "expired approval with unchanged nonce") {
        assert.equal((await f.service.send("transfer", request)).status, "expired");
        assert.equal(signatures, 0);
        return;
      }
      nonce = 1n;
      assert.equal((await f.service.send("transfer", request)).status, "approval_required");
    }

    assert.equal(signatures, 0);
    assert.equal(f.submissions.length, 0);
    f.chain.balances = balances;
    assert.equal((await f.service.send("transfer", request)).status, "approval_required");
    const [fresh] = (await f.service.review(id, { forApproval: true })).records;
    assert.equal(fresh.nonce, "1");
    assert.equal(fresh.approval, undefined);
    await f.service.approve(id, password, digest(fresh));
    assert.equal((await f.service.send("transfer", request)).status, "submitted");
    assert.equal(signatures, 1);
  });
});

test("a new request signs nothing if the nonce moves during the final balance read", async t => {
  const f = await fixture(t), id = randomUUID();
  const state = f.chain.state, balances = f.chain.balances, sign = f.service.signRaw.bind(f.service);
  let nonce = 0n, balanceReads = 0, signatures = 0;
  f.chain.state = async () => ({ ...await state(), nonce, deployed: true });
  f.chain.balances = async (...args) => {
    const value = await balances(...args);
    if (++balanceReads === 2) nonce = 1n;
    return value;
  };
  f.service.signRaw = (...args) => { signatures++; return sign(...args); };

  await assert.rejects(f.service.send("transfer", args(id)), { code: "validation_failed", message: /Account state changed/ });
  assert.equal(signatures, 0);
  assert.equal(f.submissions.length, 0);

  f.chain.balances = balances;
  assert.equal((await f.service.send("transfer", args(id))).status, "submitted");
  assert.equal(BigInt(f.submissions[0].nonce), 1n);
});

test("a late base fee increase leaves a new transfer or approved retry unsigned", async t => {
  for (const approvedRetry of [false, true]) await t.test(approvedRetry ? "approved retry" : "new transfer", async t => {
    const f = await fixture(t), id = randomUUID();
    const request = approvedRetry ? { ...args(id), amount: "0.00000000000002" } : args(id);
    const state = f.chain.state, balances = f.chain.balances, sign = f.service.signRaw.bind(f.service), build = f.chain.build;
    let baseFee = 1n, reads = 0, signatures = 0;
    f.chain.state = async () => {
      const current = await state();
      if (baseFee === current.fees.baseFeePerGas) return current;
      return { ...current, block: current.block + 10n, blockHash: `0x${"01".repeat(32)}`, fees: { ...current.fees, baseFeePerGas: baseFee } };
    };
    if (approvedRetry) {
      assert.equal((await f.service.send("transfer", request)).status, "approval_required");
      const [review] = (await f.service.review(id, { forApproval: true })).records;
      await f.service.approve(id, password, digest(review));
    }

    f.chain.balances = async (...params) => {
      const result = await balances(...params);
      if (++reads === 2) baseFee = 3n;
      return result;
    };
    f.service.signRaw = (...params) => { signatures++; return sign(...params); };
    await assert.rejects(f.service.send("transfer", request), {
      code: approvedRetry ? "approval_required" : "validation_failed",
      message: /Gas fee no longer covers the current base fee/,
    });
    assert.equal(signatures, 0);
    assert.equal(f.submissions.length, 0);
    const [interrupted] = (await f.service.review(id)).records;
    if (approvedRetry) {
      assert.equal(interrupted.status, "approval_required");
      assert.equal(interrupted.approval, undefined);
      assert.equal(interrupted.operation.signature, "0x");
    } else assert.equal(interrupted, undefined);

    f.chain.build = async (wallet, intent, snapshot, deadline) => {
      const { op } = await build(wallet, intent, snapshot, deadline);
      op.maxFeePerGas = snapshot.fees.baseFeePerGas;
      return { op, userOpHash: computeUserOpHash(op, MAINNET.identity.entryPoint.address, MAINNET.identity.chainId) };
    };
    if (approvedRetry) {
      assert.equal((await f.service.send("transfer", request)).status, "approval_required");
      const [review] = (await f.service.review(id, { forApproval: true })).records;
      await f.service.approve(id, password, digest(review));
    }
    assert.equal((await f.service.send("transfer", request)).status, "submitted");
    assert.equal(signatures, 1);
  });
});

test("approval expiry during retry leaves the unsigned request available for fresh review", async t => {
  for (const stage of ["simulation", "balance read", "signing", "funded signing"]) await t.test(stage, async t => {
    const funded = stage === "funded signing";
    const f = await fixture(t, { releaseApproved: !funded }), id = randomUUID();
    const request = funded ? args(id) : { ...args(id), amount: "0.00000000000002" };
    const simulate = f.chain.simulate, balances = f.chain.balances, sign = f.service.signRaw.bind(f.service);
    let now = Date.now(), reads = 0;
    t.mock.method(Date, "now", () => now);

    assert.equal((await f.service.send("transfer", request)).status, "approval_required");
    const [review] = (await f.service.review(id, { forApproval: true })).records;
    await f.service.approve(id, password, digest(review), funded);
    const [approved] = (await f.service.review(id, { forApproval: true })).records;
    const expire = () => { now = approved.approval.expiresAt; };
    if (stage === "simulation") f.chain.simulate = async () => { expire(); };
    if (stage === "balance read") f.chain.balances = async (...args) => {
      const value = await balances(...args);
      if (++reads === 2) expire();
      return value;
    };
    if (stage.endsWith("signing")) f.service.signRaw = async (...args) => {
      const signature = await sign(...args);
      expire();
      return signature;
    };

    await assert.rejects(f.service.send("transfer", request), {
      code: "approval_required", message: /approval expired.*same request ID/i,
    });
    const [interrupted] = (await f.service.review(id)).records;
    assert.equal(interrupted.status, "approval_required");
    assert.equal(interrupted.approval, undefined);
    assert.equal(interrupted.operation.signature, "0x");
    assert.equal(f.submissions.length, 0);

    f.chain.simulate = simulate;
    f.chain.balances = balances;
    f.service.signRaw = sign;
    assert.equal((await f.service.send("transfer", request)).status, "approval_required");
    const [fresh] = (await f.service.review(id, { forApproval: true })).records;
    await f.service.approve(id, password, digest(fresh), funded);
    assert.equal((await f.service.send("transfer", request)).status, "submitted");
  });
});

test("a final read from a lagging RPC that still shows the previous nonce is not an account change", async t => {
  for (const request of ["approved retry", "new transfer"]) await t.test(request, async t => {
    const f = await fixture(t), id = randomUUID();
    const send = request === "approved retry" ? { ...args(id), amount: "0.00000000000002" } : args(id);
    const baseState = f.chain.state, balances = f.chain.balances, sign = f.service.signRaw.bind(f.service);
    let lag = false, triggerLag = false, reads = 0, signatures = 0;
    f.chain.state = async () => {
      if (triggerLag && reads === 2) lag = true;
      // The lagging head is one block before the wallet's previous operation used nonce 0.
      return { ...await baseState(), block: lag ? 9n : 10n, nonce: lag ? 0n : 1n, deployed: true };
    };
    f.chain.balances = async (...args) => {
      if (triggerLag) reads++;
      return balances(...args);
    };
    f.service.signRaw = (...args) => { signatures++; return sign(...args); };

    let approved;
    if (request === "approved retry") {
      assert.equal((await f.service.send("transfer", send)).status, "approval_required");
      const [review] = (await f.service.review(id, { forApproval: true })).records;
      await f.service.approve(id, password, digest(review));
      [approved] = (await f.service.review(id, { forApproval: true })).records;
    }
    triggerLag = true;
    await assert.rejects(f.service.send("transfer", send), { code: "rpc_unavailable" });
    assert.equal(signatures, 0);
    assert.equal(f.submissions.length, 0);
    if (approved) {
      const [kept] = (await f.service.review(id)).records;
      assert.equal(kept.status, "approval_required");
      assert.deepEqual(kept.approval, approved.approval);
    }

    triggerLag = lag = false;
    assert.equal((await f.service.send("transfer", send)).status, "submitted");
    assert.equal(BigInt(f.submissions[0].nonce), 1n);
  });
});

test("a simulation rejection beside a lagging read that shows the previous nonce keeps the review", async t => {
  for (const stage of ["first approval", "approved retry"]) await t.test(stage, async t => {
    const f = await fixture(t), id = randomUUID();
    const request = { ...args(id), amount: "0.00000000000002" };
    const baseState = f.chain.state, simulate = f.chain.simulate;
    let lag = false;
    // The lagging head is one block before the wallet's previous operation used nonce 0.
    f.chain.state = async () => ({ ...await baseState(), block: lag ? 9n : 10n, nonce: lag ? 0n : 1n, deployed: true });
    const rejectWhileLagging = async () => { lag = true; throw new WalletError("simulation_failed", "AA25 invalid account nonce"); };

    assert.equal((await f.service.send("transfer", request)).status, "approval_required");
    const [review] = (await f.service.review(id, { forApproval: true })).records;
    if (stage === "first approval") {
      f.chain.simulate = rejectWhileLagging;
      await assert.rejects(f.service.approve(id, password, digest(review)), { code: "rpc_unavailable" });
      const [kept] = (await f.service.review(id, { forApproval: true })).records;
      assert.deepEqual(kept.reasons, review.reasons);
      lag = false; f.chain.simulate = simulate;
      await f.service.approve(id, password, digest(kept));
    } else {
      await f.service.approve(id, password, digest(review));
      const [approved] = (await f.service.review(id, { forApproval: true })).records;
      f.chain.simulate = rejectWhileLagging;
      await assert.rejects(f.service.send("transfer", request), { code: "rpc_unavailable" });
      const [kept] = (await f.service.review(id)).records;
      assert.equal(kept.status, "approval_required");
      assert.deepEqual(kept.approval, approved.approval);
      lag = false; f.chain.simulate = simulate;
    }
    assert.equal(f.submissions.length, 0);
    assert.equal((await f.service.send("transfer", request)).status, "submitted");
    assert.equal(BigInt(f.submissions[0].nonce), 1n);
  });
});

test("a base fee increase during simulation keeps an unsigned request reviewable", async t => {
  for (const stage of ["approved send retry", "terminal approval with rejected simulation", "terminal approval with successful simulation"]) await t.test(stage, async t => {
    const f = await fixture(t), id = randomUUID();
    const request = { ...args(id), amount: "0.00000000000002" };
    const state = f.chain.state, simulate = f.chain.simulate;
    let feeRose = false;
    f.chain.state = async () => {
      const current = await state();
      if (!feeRose) return current;
      return { ...current, block: current.block + 10n, blockHash: `0x${"01".repeat(32)}`, fees: { ...current.fees, baseFeePerGas: 3n } };
    };
    assert.equal((await f.service.send("transfer", request)).status, "approval_required");
    const [review] = (await f.service.review(id, { forApproval: true })).records;
    const retry = stage === "approved send retry";
    if (retry) await f.service.approve(id, password, digest(review));

    f.chain.simulate = async () => {
      feeRose = true;
      if (stage !== "terminal approval with successful simulation") throw new WalletError("simulation_failed", "The operation failed simulation");
    };
    await assert.rejects(retry ? f.service.send("transfer", request) : f.service.approve(id, password, digest(review)),
      { code: "approval_required", message: /Gas fee no longer covers the current base fee.*same request ID/ });
    const [interrupted] = (await f.service.review(id)).records;
    assert.equal(interrupted.status, "approval_required");
    assert.equal(interrupted.approval, undefined);
    assert.equal(interrupted.reviewPolicyDigest, undefined);
    assert.equal(interrupted.operation.signature, "0x");
    assert.equal(f.submissions.length, 0);

    feeRose = false;
    f.chain.simulate = simulate;
    assert.equal((await f.service.send("transfer", request)).status, "approval_required");
    const [refreshed] = (await f.service.review(id, { forApproval: true })).records;
    await f.service.approve(id, password, digest(refreshed));
    assert.equal((await f.service.send("transfer", request)).status, "submitted");
  });
});

test("an approved retry waits if the final account read no longer supports the balance snapshot", async t => {
  for (const finalRead of ["same-height reorg", "next block after reorg", "lagging head", "next canonical block"]) await t.test(finalRead, async t => {
    const f = await fixture(t), id = randomUUID();
    const request = { ...args(id), amount: "0.00000000000002" };
    const baseState = f.chain.state, balances = f.chain.balances, sign = f.service.signRaw.bind(f.service);
    const original = `0x${"ab".repeat(32)}`, replacement = `0x${"cd".repeat(32)}`;
    let moved = false, triggerMove = false, reads = 0, signatures = 0;
    f.chain.state = async () => {
      if (triggerMove && reads === 2) moved = true;
      return {
        ...await baseState(),
        block: !moved || finalRead === "same-height reorg" ? 10n : finalRead === "lagging head" ? 9n : 11n,
        blockHash: moved ? replacement : original,
      };
    };
    f.chain.canonicalBlockHash = async block => moved && (finalRead.includes("reorg") || block !== 10n) ? replacement : original;
    f.chain.assertCanonicalSnapshot = async snapshot => {
      if (snapshot.blockHash !== await f.chain.canonicalBlockHash(snapshot.block)) {
        throw new RpcDisagreementError("Chain snapshot changed during wallet authorization");
      }
    };
    f.chain.balances = async (...args) => {
      if (triggerMove) reads++;
      return balances(...args);
    };
    f.service.signRaw = (...args) => { signatures++; return sign(...args); };

    assert.equal((await f.service.send("transfer", request)).status, "approval_required");
    const [review] = (await f.service.review(id, { forApproval: true })).records;
    await f.service.approve(id, password, digest(review));
    const [approved] = (await f.service.review(id, { forApproval: true })).records;
    triggerMove = true;
    if (finalRead === "next canonical block") {
      assert.equal((await f.service.send("transfer", request)).status, "submitted");
      assert.equal(signatures, 1);
      assert.equal(f.submissions.length, 1);
      return;
    }
    await assert.rejects(f.service.send("transfer", request), { code: "rpc_unavailable" });
    const [interrupted] = (await f.service.review(id)).records;
    assert.equal(interrupted.status, "approval_required");
    assert.deepEqual(interrupted.approval, approved.approval);
    assert.equal(signatures, 0);
    assert.equal(f.submissions.length, 0);

    triggerMove = moved = false;
    assert.equal((await f.service.send("transfer", request)).status, "submitted");
    assert.equal(signatures, 1);
  });
});

test("an unavailable account recheck after simulation failure keeps the approved request retryable", async t => {
  const f = await fixture(t), id = randomUUID();
  const request = { ...args(id), amount: "0.00000000000002" };
  const state = f.chain.state, simulate = f.chain.simulate;
  let nonce = 0n, unavailable = false;
  f.chain.state = async () => {
    if (unavailable) throw new RpcDisagreementError("RPCs disagree about the current account state");
    return { ...await state(), nonce, deployed: true };
  };
  assert.equal((await f.service.send("transfer", request)).status, "approval_required");
  const [review] = (await f.service.review(id, { forApproval: true })).records;
  await f.service.approve(id, password, digest(review));
  const [approved] = (await f.service.review(id, { forApproval: true })).records;

  f.chain.simulate = async () => {
    nonce = 1n;
    unavailable = true;
    throw new WalletError("simulation_failed", "Reviewed nonce changed");
  };
  await assert.rejects(f.service.send("transfer", request), { code: "rpc_unavailable" });
  const [interrupted] = (await f.service.review(id)).records;
  assert.equal(interrupted.status, "approval_required");
  assert.equal(interrupted.approval.operationDigest, approved.approval.operationDigest);
  assert.equal(f.submissions.length, 0);

  unavailable = false;
  f.chain.simulate = simulate;
  assert.equal((await f.service.send("transfer", request)).status, "approval_required");
  const [fresh] = (await f.service.review(id, { forApproval: true })).records;
  assert.equal(fresh.nonce, "1");
  assert.equal(fresh.approval, undefined);
  await f.service.approve(id, password, digest(fresh));
  assert.equal((await f.service.send("transfer", request)).status, "submitted");
  assert.equal(f.submissions.length, 1);
});

test("repeated account changes keep an interrupted unsigned review retryable", async t => {
  const f = await fixture(t), id = randomUUID();
  const request = { ...args(id), amount: "0.00000000000002" };
  const state = f.chain.state;
  let nonce = 0n;
  f.chain.state = async () => ({ ...await state(), nonce, deployed: true });

  assert.equal((await f.service.send("transfer", request)).status, "approval_required");
  const [review] = (await f.service.review(id, { forApproval: true })).records;
  await f.service.approve(id, password, digest(review));

  const simulate = f.chain.simulate;
  f.chain.simulate = async () => { nonce++; };
  for (const expected of [1n, 2n]) {
    await assert.rejects(f.service.send("transfer", request), {
      code: "approval_required", message: /Account state changed.*same request ID/,
    });
    assert.equal(nonce, expected);
    const [interrupted] = (await f.service.review(id)).records;
    assert.equal(interrupted.status, "approval_required");
    assert.equal(interrupted.approval, undefined);
    assert.equal(interrupted.operation.signature, "0x");
  }
  assert.equal(f.submissions.length, 0);
  f.chain.simulate = simulate;
  assert.equal((await f.service.send("transfer", request)).status, "approval_required");
  const [refreshed] = (await f.service.review(id, { forApproval: true })).records;
  assert.equal(refreshed.nonce, "2");
  await f.service.approve(id, password, digest(refreshed));
  assert.equal((await f.service.send("transfer", request)).status, "submitted");
  assert.equal(f.submissions.length, 1);
});

test("a nonce change during the final balance read invalidates the unsigned review", async t => {
  for (const stage of ["terminal approval", "send retry with a new daily limit exception"]) await t.test(stage, async t => {
    const f = await fixture(t), id = randomUUID();
    const request = { ...args(id), amount: "0.00000000000002" };
    const state = f.chain.state, balances = f.chain.balances, used = Journal.prototype.used;
    let nonce = 0n, reads = 0, spent = false;
    f.chain.state = async () => ({ ...await state(), nonce, deployed: true });
    assert.equal((await f.service.send("transfer", request)).status, "approval_required");
    const [review] = (await f.service.review(id, { forApproval: true })).records;

    const retry = stage !== "terminal approval";
    if (retry) await f.service.approve(id, password, digest(review));
    t.mock.method(Journal.prototype, "used", function (...params) {
      return spent ? { ...used.apply(this, params), native: limits.tokens.native.daily } : used.apply(this, params);
    });
    f.chain.balances = async (...params) => {
      const result = await balances(...params);
      if (++reads === (retry ? 2 : 1)) { nonce = 1n; spent = retry; }
      return result;
    };
    await assert.rejects(retry ? f.service.send("transfer", request) : f.service.approve(id, password, digest(review)),
      { code: "approval_required", message: /Account state changed.*same request ID/ });
    const [interrupted] = (await f.service.review(id)).records;
    assert.equal(interrupted.status, "approval_required");
    assert.equal(interrupted.approval, undefined);
    assert.equal(interrupted.reviewPolicyDigest, undefined);
    assert.equal(f.submissions.length, 0);

    assert.equal((await f.service.send("transfer", request)).status, "approval_required");
    const [refreshed] = (await f.service.review(id, { forApproval: true })).records;
    assert.equal(refreshed.nonce, "1");
    await f.service.approve(id, password, digest(refreshed));
    assert.equal((await f.service.send("transfer", request)).status, "submitted");
  });
});

test("an approved retry that needs a new exception does not return a review the base fee has passed", async t => {
  const f = await fixture(t), id = randomUUID();
  const request = { ...args(id), amount: "0.00000000000002" };
  const state = f.chain.state, used = Journal.prototype.used;
  let reads = 0, counting = false;
  f.chain.state = async () => {
    const current = await state();
    if (!counting || ++reads < 2) return current;
    return { ...current, block: current.block + 1n, blockHash: `0x${"01".repeat(32)}`, fees: { ...current.fees, baseFeePerGas: 10n ** 30n } };
  };
  assert.equal((await f.service.send("transfer", request)).status, "approval_required");
  const [review] = (await f.service.review(id, { forApproval: true })).records;
  await f.service.approve(id, password, digest(review));

  const spent = t.mock.method(Journal.prototype, "used", function (...params) {
    return { ...used.apply(this, params), native: limits.tokens.native.daily };
  });
  counting = true;
  await assert.rejects(f.service.send("transfer", request), { code: "approval_required", message: /base fee.*same request ID/ });
  const [stale] = (await f.service.review(id)).records;
  assert.equal(stale.status, "approval_required");
  assert.equal(stale.approval, undefined);
  assert.equal(stale.reasons, undefined);
  assert.equal(f.submissions.length, 0);

  spent.mock.restore();
  counting = false;
  assert.equal((await f.service.send("transfer", request)).status, "approval_required");
  const [refreshed] = (await f.service.review(id, { forApproval: true })).records;
  await f.service.approve(id, password, digest(refreshed));
  assert.equal((await f.service.send("transfer", request)).status, "submitted");
});

test("a new daily limit violation under the same policy needs review before signing", async t => {
  const f = await fixture(t), id = randomUUID();
  const transfer = { ...args(id), amount: "0.00000000000002" };
  assert.deepEqual((await f.service.send("transfer", transfer)).reasons, ["per_transaction_limit"]);
  const review = (await f.service.review(id, { forApproval: true })).records[0];
  await f.service.approve(id, password, digest(review));

  // Other settled spending can consume the daily allowance between review and signing.
  const used = Journal.prototype.used;
  let spent = false, signatures = 0;
  const simulate = f.chain.simulate.bind(f.chain), sign = f.service.signRaw.bind(f.service);
  t.mock.method(Journal.prototype, "used", function (...params) {
    return spent ? { ...used.apply(this, params), native: limits.tokens.native.daily } : used.apply(this, params);
  });
  f.chain.simulate = async (...params) => { await simulate(...params); spent = true; };
  f.service.signRaw = (...params) => { signatures++; return sign(...params); };
  const retry = await f.service.send("transfer", transfer);
  assert.equal(retry.status, "approval_required");
  assert.deepEqual(new Set(retry.reasons), new Set(["per_transaction_limit", "daily_limit"]));
  assert.equal(signatures, 0);
  assert.equal(f.submissions.length, 0);
  const refreshed = (await f.service.review(id, { forApproval: true })).records[0];
  assert.equal(refreshed.reviewPolicyDigest, review.reviewPolicyDigest);
  assert.equal(refreshed.userOpHash, review.userOpHash);
  assert.equal(refreshed.approval, undefined);

  await f.service.approve(id, password, digest(refreshed));
  assert.equal((await f.service.send("transfer", transfer)).status, "submitted");
  assert.equal(signatures, 1);
});

test("the resend relay check refuses a daily-limit exception outside the signed approval", async t => {
  const f = await fixture(t), id = randomUUID();
  const transfer = { ...args(id), amount: "0.00000000000002" };
  assert.deepEqual((await f.service.send("transfer", transfer)).reasons, ["per_transaction_limit"]);
  const [review] = (await f.service.review(id, { forApproval: true })).records;
  await f.service.approve(id, password, digest(review));

  const relay = f.chain.relay;
  f.chain.relay = async (...params) => { await relay(...params); throw new Error("lost response"); };
  assert.equal((await f.service.send("transfer", transfer)).status, "submission_unknown");
  const [signed] = (await f.service.review(id)).records;

  let spent = false;
  const used = Journal.prototype.used;
  t.mock.method(Journal.prototype, "used", function (...params) {
    const amounts = used.apply(this, params);
    if (spent) amounts.native = (BigInt(amounts.native ?? "0") + BigInt(limits.tokens.native.daily)).toString();
    return amounts;
  });
  // Other spending appears after the resend's preflight and before the relay's final check.
  f.chain.relay = async (...params) => { spent = true; return relay(...params); };
  await assert.rejects(f.service.send("transfer", transfer), { code: "policy_denied", message: /reservation preserved/ });
  const [refused] = (await f.service.review(id)).records;
  assert.equal(refused.status, "submission_unknown");
  assert.equal(refused.attempts, signed.attempts);
  assert.deepEqual(refused.reservation, signed.reservation);
  assert.deepEqual(refused.approval, signed.approval);
  assert.equal(f.submissions.length, 1);

  spent = false;
  f.chain.relay = relay;
  assert.equal((await f.service.send("transfer", transfer)).status, "submitted");
  assert.deepEqual(f.submissions[1], f.submissions[0]);
});

test("disable prevents new signatures and exact rebroadcast while allowing read-only reconciliation", async t => {
  const f = await fixture(t), id = randomUUID();
  await f.service.send("transfer", args(id)); await f.store.disable();
  await assert.rejects(f.service.send("transfer", args(id)), { code: "wallet_locked" });
  await assert.rejects(f.service.resolve(id, password), { code: "wallet_locked" });
  assert.equal(f.submissions.length, 1);
  f.setReceipt({ success: false, actualGasCost: 150n, transactionHash: `0x${"22".repeat(32)}` });
  const reverted = await f.service.operation(id);
  assert.equal(reverted.status, "reverted");
  assert.equal(reverted.actual_native_gas_cost_wei, "150");
  await f.store.session(async s => assert.deepEqual((await Journal.open(s)).used(), { native: "150" }));
});

test("wallet status exposes reusable EntryPoint gas deposits separately from transferable balance", async t => {
  const f = await fixture(t);
  f.chain.gasDeposit = async () => "123456";
  const status = await f.service.get();
  assert.equal(status.entrypoint_gas_deposit_wei, "123456");
  assert.equal(status.balances.native, "1000000");
  assert.equal(status.spendable_before_new_gas.native, "1000000");
});

test("an RPC outage reached from any wallet call is rpc_unavailable, not wallet_recovery_required", async t => {
  const outage = () => { throw new HttpRequestError({ url: "https://rpc.example.test", status: 503 }); };
  const disagreement = () => { throw new RpcDisagreementError("Configured RPCs disagree"); };
  for (const fail of [outage, disagreement]) {
    const f = await fixture(t), id = randomUUID(), state = f.chain.state, normalize = f.chain.normalize;
    assert.equal((await f.service.send("transfer", { ...args(id), amount: "0.00000000000002" })).status, "approval_required");
    const review = await f.service.review(id), before = JSON.stringify(review.records);
    // get_agent_wallet's gas deposit read, setup's enable step, a local approval and a new request's normalization.
    f.chain.gasDeposit = async () => fail();
    await assert.rejects(f.service.get(), { code: "rpc_unavailable" }, fail.name);
    f.chain.state = async () => fail();
    await assert.rejects(f.service.configure(limits, password, false, digest([review.records[0]])), { code: "rpc_unavailable" }, fail.name);
    await assert.rejects(f.service.approve(id, password, digest(review.records[0])), { code: "rpc_unavailable" }, fail.name);
    f.chain.state = state;
    f.chain.normalize = async () => fail();
    await assert.rejects(f.service.send("transfer", args(randomUUID())), { code: "rpc_unavailable" }, fail.name);
    f.chain.normalize = normalize;
    assert.equal(JSON.stringify((await f.service.review(id)).records), before);
    assert.equal(f.submissions.length, 0);
  }
});

test("an expired signed deadline requires explicit same-nonce resolution without a fresh signature", async t => {
  const f = await fixture(t), id = randomUUID();
  await f.service.send("transfer", args(id));
  await f.store.session(async s => { const journal = await Journal.open(s); journal.data.records[0].deadline = 1; await journal.save(); });
  await assert.rejects(f.service.send("transfer", args(id)), { code: "operation_pending" });
  assert.equal(f.submissions.length, 1); assert.equal(f.builds(), 1);
});

test("policy exceptions bind to the exact reviewed operation and require the separate administration factor", async t => {
  const f = await fixture(t), id = randomUUID();
  const input = { ...args(id), amount: "0.00000000000002" };
  assert.equal((await f.service.send("transfer", input)).status, "approval_required");
  assert.equal(f.submissions.length, 0);
  const review = await f.service.review(id);
  await assert.rejects(f.service.approve(id, Buffer.from("wrong password"), digest(review.records[0])), { code: "policy_denied" });
  await f.service.approve(id, password, digest(review.records[0]));
  assert.equal((await f.service.send("transfer", input)).status, "submitted");
  assert.equal(f.builds(), 1);
});

test("release gate, failed simulation, changed nonce and inadequate gas balance never submit", async t => {
  for (const scenario of ["release", "simulation", "nonce", "balance"]) await t.test(scenario, async t => {
    const f = await fixture(t, { releaseApproved: scenario !== "release" });
    if (scenario === "simulation") f.chain.simulate = async () => { throw new Error("SECRET_CANARY"); };
    if (scenario === "balance") f.chain.balances = async () => ({ native: "1100" });
    if (scenario === "nonce") { const state = f.chain.state; let count = 0; f.chain.state = async () => ({ ...await state(), nonce: count++ ? 1n : 0n }); }
    if (scenario === "release") {
      const prepared = await f.service.send("transfer", args(randomUUID()));
      assert.equal(prepared.status, "approval_required");
      assert.deepEqual(prepared.reasons, ["release_test_approval_required"]);
    } else await assert.rejects(f.service.send("transfer", args(randomUUID())), error => !error.message.includes("SECRET_CANARY"));
    assert.equal(f.submissions.length, 0);
  });
});

test("disable during simulation prevents signing and concurrent sends cannot allocate another nonce", async t => {
  const f = await fixture(t);
  f.chain.simulate = () => f.store.disable();
  await assert.rejects(f.service.send("transfer", args(randomUUID())), { code: "wallet_locked" });
  assert.equal(f.submissions.length, 0);
  const g = await fixture(t);
  const results = await Promise.allSettled([g.service.send("transfer", args(randomUUID())), g.service.send("transfer", args(randomUUID()))]);
  assert.equal(results.filter(r => r.status === "fulfilled").length, 1); assert.equal(g.submissions.length, 1);
});

test("journal tampering and missing history fail closed without overwriting evidence", async t => {
  const f = await fixture(t); await f.service.send("transfer", args(randomUUID()));
  const path = join(f.root, "wallet", "operations", "journal.json");
  const data = JSON.parse(await readFile(path, "utf8")); data.data.records[0].status = "confirmed";
  const corrupt = JSON.stringify(data); await writeFile(path, corrupt);
  await assert.rejects(f.service.send("transfer", args(randomUUID())), { code: "wallet_recovery_required" });
  assert.equal(await readFile(path, "utf8"), corrupt);
});

// Documented exemption: a locally reviewed replacement is a rescue path, so policy gas caps and daily budgets do not
// block it, and the review prompt says so and shows its maximum gas cost.
test("a reviewed replacement is exempt from policy gas caps and daily budgets and the prompt says so", async t => {
  const f = await fixture(t), id = randomUUID();
  await f.service.send("transfer", args(id));
  const tight = { ...structuredClone(limits), maxGasCostWei: "1", maxFeePerGas: "1",
    tokens: { native: { perTransaction: "1", daily: "1", exposure: "10000000", gasPayment: "1" } } };
  delete tight.gasPayment;
  await f.store.session(async s => { await s.savePolicy({ ...s.envelope.policy, limits: tight }); });
  const record = (await f.service.reviewReplacement(id)).records[0];
  assert.ok(BigInt(record.replacement.maxGasCost) > 1n);
  const notice = replacementNotice(record);
  assert.match(notice, /maxGasCostWei, maxFeePerGas, maxGasUnits, gasPayment\) and daily budgets do not apply/);
  assert.ok(notice.includes(`up to ${record.replacement.maxGasCost} wei of gas`));
  assert.equal((await f.service.replace(id, password, digest(record))).status, "superseding");
  assert.equal(f.submissions.length, 2);
});

test("reviewed same-nonce replacement retains reservations until its receipt and cannot resend the original", async t => {
  const f = await fixture(t), id = randomUUID();
  await f.service.send("transfer", args(id));
  const review = await f.service.reviewReplacement(id);
  const record = review.records[0];
  assert.equal(record.replacement.operation.nonce, record.operation.nonce);
  await assert.rejects(f.service.replace(id, Buffer.from("incorrect admin"), digest(record)), { code: "policy_denied" });
  const replaced = await f.service.replace(id, password, digest(record));
  assert.equal(replaced.status, "superseding");
  assert.equal(f.submissions.length, 2);
  assert.notEqual(f.submissions[0].callData, f.submissions[1].callData);
  await f.service.send("transfer", args(id));
  assert.deepEqual(f.submissions[1], f.submissions[2]);
  await f.store.session(async s => assert.deepEqual((await Journal.open(s)).used(), { native: "1300" }));
  f.chain.receipt = async r => r.userOpHash === record.replacement.userOpHash ? { success: true, actualGasCost: 400n, transactionHash: `0x${"44".repeat(32)}` } : undefined;
  assert.equal((await f.service.operation(id)).status, "superseded");
  await f.store.session(async s => assert.deepEqual((await Journal.open(s)).used(), { native: "400" }));
  assert.equal((await f.service.send("transfer", args(id))).status, "superseded");
  assert.equal(f.submissions.length, 3);
});

test("a backup copied with ordinary permissions restores, and a non-file input is refused", async t => {
  const f = await fixture(t), id = randomUUID(), recovery = Buffer.from("PUBLIC_RECOVERY_CANARY_2026");
  await f.service.send("transfer", args(id));
  f.setReceipt({ success: true, actualGasCost: 200n, transactionHash: `0x${"33".repeat(32)}` }); await f.service.operation(id);
  const out = join(f.parent, "backup.json");
  await backupWallet(MAINNET, f.store, out, password, recovery);
  // A copy from a USB drive, download or sync folder arrives readable by others, not owner-only.
  const copies = join(f.parent, "copies"); await mkdir(copies);
  const copy = join(copies, "backup.json"); await copyFile(out, copy); await chmod(copy, 0o644);
  const restored = new WalletStore(MAINNET, { ...f.deps, root: join(f.parent, "restored") });
  await assert.rejects(restoreWallet(MAINNET, restored, copies, recovery), { code: "backup_authentication_failed" });
  await assert.rejects(restoreWallet(MAINNET, restored, join(copies, "missing.json"), recovery), { code: "backup_authentication_failed" });
  await assert.rejects(restoreWallet(MAINNET, restored, join(copy, "missing.json"), recovery), { code: "backup_authentication_failed" });
  const oversized = join(copies, "oversized.json");
  await writeFile(oversized, "");
  await truncate(oversized, 24 * 1024 * 1024 + 1);
  await assert.rejects(restoreWallet(MAINNET, restored, oversized, recovery), { code: "backup_authentication_failed", message: /at most 24 MiB/ });
  assert.equal((await restoreWallet(MAINNET, restored, copy, recovery)).account, (await f.service.get()).account);
});

test("backup reading rejects a file that grows after the handle size check", async t => {
  const f = await fixture(t), path = join(f.parent, "growing.json");
  await writeFile(path, "{}");
  const handle = await open(path, "r");
  const prototype = Object.getPrototypeOf(handle);
  const stat = prototype.stat;
  const original = await handle.stat();
  await handle.close();
  t.mock.method(prototype, "stat", async function (...args) {
    const info = await stat.apply(this, args);
    if (info.ino === original.ino && info.dev === original.dev) await appendFile(path, " ");
    return info;
  });
  await assert.rejects(readBackupFile(path, 2), {
    code: "backup_authentication_failed",
    message: /size changed while reading/,
  });
});

test("backup reading refuses a FIFO that replaces the file after the first check", { skip: process.platform === "win32", timeout: 10_000 }, async t => {
  const f = await fixture(t), regular = join(f.parent, "regular.json"), path = join(f.parent, "fifo.json");
  await writeFile(regular, "{}");
  execFileSync("mkfifo", [path]);
  const before = await stat(regular), mocked = t.mock.method(fsp, "stat", async () => before);
  syncBuiltinESMExports();
  t.after(() => { mocked.mock.restore(); syncBuiltinESMExports(); });
  // Without O_NONBLOCK the open would wait for a writer, so one arrives late to unblock it and fail the test.
  let writer;
  const unblock = setTimeout(() => { writer = open(path, "r+"); }, 2_000);
  const started = Date.now();
  try {
    await assert.rejects(readBackupFile(path, 1024), { code: "backup_authentication_failed", message: /must be a regular file/ });
    assert.ok(Date.now() - started < 1_500, "opening a FIFO must not block");
  } finally {
    clearTimeout(unblock);
    await (await writer)?.close();
  }
  assert.equal(mocked.mock.callCount(), 1);
});

test("encrypted backup restores identity, spend history and request IDs, starts disabled and refuses overwrite", async t => {
  const f = await fixture(t), id = randomUUID(), recovery = Buffer.from("PUBLIC_RECOVERY_CANARY_2026");
  await f.service.send("transfer", args(id));
  const out = join(f.parent, "backup.json");
  await assert.rejects(backupWallet(MAINNET, f.store, out, password, recovery), { code: "operation_pending" });
  f.setReceipt({ success: true, actualGasCost: 200n, transactionHash: `0x${"33".repeat(32)}` }); await f.service.operation(id);
  await backupWallet(MAINNET, f.store, out, password, recovery);
  const encrypted = await readFile(out, "utf8"); assert.ok(!encrypted.includes(recovery.toString())); assert.ok(!encrypted.includes(password.toString())); assert.ok(!encrypted.includes(id));
  const restored = new WalletStore(MAINNET, { ...f.deps, root: join(f.parent, "restored") });
  await assert.rejects(restoreWallet(MAINNET, restored, out, Buffer.from("incorrect recovery")), { code: "backup_authentication_failed" });
  const result = await restoreWallet(MAINNET, restored, out, recovery);
  assert.equal(result.account, (await f.service.get()).account);
  await restored.session(async s => {
    assert.equal(s.envelope.policy.enabled, false); assert.equal(s.envelope.policy.restored, true); assert.equal(await s.disabled(), true);
    const journal = await Journal.open(s); assert.equal(journal.data.records[0].requestId, id); assert.deepEqual(journal.used(), { native: "1200" });
  });
  await assert.rejects(restoreWallet(MAINNET, restored, out, recovery), { code: "wallet_recovery_required" });
  const restoredService = new (await import("../src/wallet/service.ts")).WalletService(f.service.ctx, restored, f.chain, true);
  const review = await restoredService.review();
  await assert.rejects(restoredService.configure(limits, password, false, digest(review.records)), { code: "policy_denied" });
  await restoredService.configure(limits, password, true, digest(review.records), true, [], review.activationDigest);
  assert.equal((await restoredService.get()).policy.enabled, true);
  const original = await readFile(join(f.root, "wallet", "wallet.json"));
  await assert.rejects(migrateWallet(f.store, 2), { code: "unsupported_wallet_version" });
  assert.deepEqual(await readFile(join(f.root, "wallet", "wallet.json")), original);
  assert.equal((await migrateWallet(f.store, 1)).status, "already_current");
});
