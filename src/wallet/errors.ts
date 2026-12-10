export class WalletError extends Error {
  /** `detail` is the message without its code, for an error that adds a next step to another one. */
  constructor(readonly code: string, readonly detail: string, options?: ErrorOptions) { super(`${code}: ${detail}`, options); }
}

/**
 * Timed out waiting to acquire the wallet lock because another operation or recovery held it.
 * Distinct from other `wallet_locked` errors such as OS credential storage failures.
 */
export class WalletLockBusyError extends WalletError {
  constructor(detail: string) { super("wallet_locked", detail); }
}

/**
 * The configured RPCs answered differently, for example one lags behind the others. It refuses a spend like any
 * validation failure, but it says nothing about the wallet, so a recheck can treat it as an RPC outage.
 */
export class RpcDisagreementError extends WalletError {
  constructor(detail: string) { super("validation_failed", detail); }
}
