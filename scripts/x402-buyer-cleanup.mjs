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

/**
 * Human-only recovery after the person has seen the review. Only enabling removes
 * the reviewed stops, so enable under a policy that cannot pay, then disable.
 */
export async function clearBuyerStops(service, { recordsDigest, activationDigest }, passphrase, policy) {
  let enabled = false, refusal;
  try { await service.configure(policy, passphrase, false, recordsDigest, true, [], activationDigest); enabled = true; }
  catch (error) { refusal = error; }
  try { await service.latchDisable(); }
  catch (error) {
    // Report why configure refused first. Otherwise say what state the buyer is in.
    if (refusal) throw refusal;
    if (enabled && error instanceof Error) error.message += ". The stops are cleared, but the buyer is enabled under a policy that cannot pay. Run preflight to disable it";
    throw error;
  }
  if (refusal) throw refusal;
}
