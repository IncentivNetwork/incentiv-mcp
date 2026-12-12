// Routine cleanup must leave the next run possible without granting the
// runner permission to clear emergency stops.
export async function disableBuyer(service) {
  try {
    await service.latchDisable();
  } catch (error) {
    // The lock or network may be unavailable. Stop locally and fail the run.
    await service.store.disable();
    throw error;
  }
}
