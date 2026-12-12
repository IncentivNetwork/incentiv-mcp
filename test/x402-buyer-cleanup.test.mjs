import assert from "node:assert/strict";
import test from "node:test";
import { join } from "node:path";
import fs from "node:fs/promises";
import { syncBuiltinESMExports } from "node:module";
import { clearBuyerStops, disableBuyer, finishBuyerRun } from "../scripts/x402-buyer-cleanup.mjs";
import { fixture, limits, password } from "../scripts/wallet-pipeline-fixture.mjs";
import { digest } from "../src/wallet/journal.ts";
import { activationDigest } from "../src/wallet/store.ts";
import { writeNew } from "../src/wallet/files.ts";

// Like configureBuyer, never authorize removal of an emergency stop.
async function configure(service, enabled) {
  const activation = await service.store.session(async s => activationDigest(s.envelope));
  await service.configure(limits, password, false, digest([]), enabled, [], activation);
}

test("x402 preflight leaves the buyer disabled and ready for the next suite", async t => {
  const { service, store } = await fixture(t);
  await disableBuyer(service);
  assert.equal((await service.review()).wallet.policy.enabled, false);
  await configure(service, false);
  await configure(service, true);
  assert.equal(await store.session(async s => s.envelope.policy.enabled), true);
});

test("x402 cleanup preserves a separate emergency stop", async t => {
  const { service, store } = await fixture(t);
  await store.disable();
  const marker = await store.session(s => s.disableDigest());
  await disableBuyer(service);
  assert.equal(await store.session(s => s.disableDigest()), marker);
  await assert.rejects(configure(service, true), { code: "approval_required" });
});

test("x402 cleanup publishes an emergency stop if policy persistence fails", async t => {
  const { service, store } = await fixture(t);
  service.latchDisable = async () => { throw new Error("session unavailable"); };
  await assert.rejects(disableBuyer(service), /session unavailable.*emergency stop was written.*reenable/);
  assert.equal(await store.session(s => s.disabled()), true);
});

for (const origin of ["a cleanup fallback", "an older version's cleanup"]) {
  test(`a person can clear the buyer stop left by ${origin} and the next suite runs`, async t => {
    const { service, store, root } = await fixture(t);
    if (origin === "a cleanup fallback") {
      service.latchDisable = async () => { throw new Error("session unavailable"); };
      await assert.rejects(disableBuyer(service), /session unavailable/);
      delete service.latchDisable;
    } else await writeNew(join(root, "wallet", "disabled"), "disabled\n");
    await assert.rejects(configure(service, true), { code: "approval_required" });
    const review = await service.review();
    await clearBuyerStops(service, { recordsDigest: digest(review.records), activationDigest: review.activationDigest }, password, limits);
    assert.equal(await store.session(s => s.disabled()), false);
    assert.equal(await store.session(async s => s.envelope.policy.enabled), false);
    await configure(service, false);
    await configure(service, true);
    assert.equal(await store.session(async s => s.envelope.policy.enabled), true);
  });
}

test("clearing buyer stops refuses a stop newer than the review and leaves the buyer disabled", async t => {
  const { service, store } = await fixture(t);
  await store.disable();
  const review = await service.review();
  await store.disable();
  await assert.rejects(clearBuyerStops(service, { recordsDigest: digest(review.records), activationDigest: review.activationDigest }, password, limits),
    { code: "approval_required" });
  assert.equal(await store.session(s => s.disabled()), true);
  assert.equal(await store.session(async s => s.envelope.policy.enabled), false);
});

test("recovery without a stop cannot replace the buyer policy", async t => {
  const { service } = await fixture(t);
  const review = await service.review();
  await assert.rejects(clearBuyerStops(service, { recordsDigest: digest(review.records), activationDigest: review.activationDigest }, password, limits),
    { code: "approval_required" });
  assert.equal((await service.review()).activationDigest, review.activationDigest);
});

test("a failed disabled policy save leaves buyer stops intact", async t => {
  const { service, store } = await fixture(t);
  await store.disable();
  const review = await service.review();
  const session = store.session.bind(store);
  const before = await session(s => s.disableDigest());
  store.session = work => session(s => {
    s.savePolicy = async () => { throw new Error("disk full"); };
    return work(s);
  });
  await assert.rejects(clearBuyerStops(service, { recordsDigest: digest(review.records), activationDigest: review.activationDigest }, password, limits),
    { code: "wallet_recovery_required" });
  assert.equal(await session(s => s.disableDigest()), before);
  assert.equal(await session(async s => s.envelope.policy.enabled), false);
});

test("clearing a buyer stop never persists an enabled policy, even between sessions", async t => {
  const { service, store } = await fixture(t);
  await store.disable();
  const review = await service.review();
  const session = store.session.bind(store);
  const writes = [];
  store.session = work => session(s => {
    const save = s.savePolicy;
    s.savePolicy = async policy => {
      await save(policy);
      writes.push(policy.enabled);
    };
    return work(s);
  });
  await clearBuyerStops(service, { recordsDigest: digest(review.records), activationDigest: review.activationDigest }, password, limits);
  assert.ok(writes.length > 0);
  assert.equal(writes.includes(true), false);
});

test("buyer recovery requires the administration password and unchanged reviewed records", async t => {
  const { service, store } = await fixture(t);
  await store.disable();
  const { records, activationDigest } = await service.review();
  const before = await store.session(s => s.disableDigest());
  await assert.rejects(clearBuyerStops(service, { recordsDigest: digest(records), activationDigest }, Buffer.from("wrong password"), limits),
    { code: "policy_denied" });
  await assert.rejects(clearBuyerStops(service, { recordsDigest: digest(["changed"]), activationDigest }, password, limits),
    { code: "approval_required" });
  assert.equal(await store.session(s => s.disableDigest()), before);
});

test("an interrupted legacy reissue cannot let an automated buyer run clear the stop", async t => {
  const { service, store, root } = await fixture(t);
  const target = join(root, "wallet", "disabled");
  await writeNew(target, "disabled\n");
  const { rename } = fs;
  let interrupted = false;
  const mock = t.mock.method(fs, "rename", async (from, to) => {
    await rename(from, to);
    if (from === target && !interrupted) {
      interrupted = true;
      throw Object.assign(new Error("interrupted after rename"), { code: "EIO" });
    }
  });
  syncBuiltinESMExports();
  try { assert.equal(await service.signingDisabled(), true); }
  finally { mock.mock.restore(); syncBuiltinESMExports(); }
  assert.ok(interrupted);
  const reopened = await fixture(t, { root, existing: true });
  await assert.rejects(configure(reopened.service, true), { code: "approval_required" });
  assert.equal(await store.session(s => s.disabled()), true);
  const review = await reopened.service.review();
  await clearBuyerStops(reopened.service, { recordsDigest: digest(review.records), activationDigest: review.activationDigest }, password, limits);
  await configure(reopened.service, true);
});

test("fallback cleanup releases the run lock so interactive recovery can start", async t => {
  const { service, store, parent } = await fixture(t);
  const lock = join(parent, "running"), temp = join(parent, "package");
  await fs.mkdir(temp);
  await writeNew(lock, "current run");
  service.latchDisable = async () => { throw new Error("session unavailable"); };
  await assert.rejects(finishBuyerRun(service, temp, lock), /emergency stop was written.*reenable/);
  assert.equal(await store.session(s => s.disabled()), true);
  await assert.rejects(fs.stat(temp), { code: "ENOENT" });
  await writeNew(lock, "recovery run");
});
