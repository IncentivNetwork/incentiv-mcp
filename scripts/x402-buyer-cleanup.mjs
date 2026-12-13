import { rm, unlink } from "node:fs/promises";

// Routine cleanup must leave the next run possible without granting the
// runner permission to clear emergency stops.
export const REENABLE_HINT = "If the buyer has an emergency stop, check the wallet and run npm run e2e:x402 -- reenable yourself";

export async function disableBuyer(service) {
  try {
    await service.latchDisable();
  } catch (error) {
    // The lock or network may be unavailable. Stop locally and fail the run.
    await service.store.disable();
    if (error instanceof Error) error.message += `. An emergency stop was written instead. ${REENABLE_HINT}`;
    throw error;
  }
}

// Called only after the interactive buyer review and confirmation.
export async function clearBuyerStops(service, { recordsDigest, activationDigest }, passphrase, policy) {
  await service.clearReviewedStops(policy, passphrase, recordsDigest, activationDigest);
}

export async function finishBuyerRun(service, temp, lock) {
  // A fallback stop fails the run, but recovery needs this same lock.
  try {
    try { if (service) await disableBuyer(service); }
    finally { if (temp) await rm(temp, { recursive: true, force: true }); }
  } finally { await unlink(lock); }
}
