import assert from "node:assert/strict";
import test from "node:test";
import { join } from "node:path";
import { clearBuyerStops, disableBuyer } from "../scripts/x402-buyer-cleanup.mjs";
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

test("a latch failure after clearing buyer stops says the buyer is enabled under a policy that cannot pay", async t => {
  const { service, store } = await fixture(t);
  await store.disable();
  const review = await service.review();
  service.latchDisable = async () => { throw new Error("session unavailable"); };
  await assert.rejects(clearBuyerStops(service, { recordsDigest: digest(review.records), activationDigest: review.activationDigest }, password, limits),
    /session unavailable.*enabled under a policy that cannot pay/);
});

test("a latch failure does not hide why clearing buyer stops was refused", async t => {
  const { service, store } = await fixture(t);
  await store.disable();
  const review = await service.review();
  await store.disable();
  service.latchDisable = async () => { throw new Error("session unavailable"); };
  await assert.rejects(clearBuyerStops(service, { recordsDigest: digest(review.records), activationDigest: review.activationDigest }, password, limits),
    { code: "approval_required" });
});
