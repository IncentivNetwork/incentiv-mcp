import assert from "node:assert/strict";
import test from "node:test";
import { disableBuyer } from "../scripts/x402-buyer-cleanup.mjs";
import { fixture, limits, password } from "../scripts/wallet-pipeline-fixture.mjs";
import { digest } from "../src/wallet/journal.ts";
import { activationDigest } from "../src/wallet/store.ts";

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
  await assert.rejects(disableBuyer(service), /session unavailable/);
  assert.equal(await store.session(s => s.disabled()), true);
});
