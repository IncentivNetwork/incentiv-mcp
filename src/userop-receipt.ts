import { decodeEventLog, parseAbiItem, toEventSelector, type TransactionReceipt, zeroAddress, type Address, type Hex, type PublicClient } from "viem";

export const operationEvent = parseAbiItem("event UserOperationEvent(bytes32 indexed userOpHash, address indexed sender, address indexed paymaster, uint256 nonce, bool success, uint256 actualGasCost, uint256 actualGasUsed)");

interface OperationIdentity {
  userOpHash?: string;
  excludedHashes?: ReadonlySet<string>;
  sender: string;
  nonce: bigint;
  paymaster?: string | null;
}

/** Verify the operation's own EntryPoint event in a canonical bundle on every configured RPC. */
export async function verifiedUserOperationReceipt(clients: readonly PublicClient[], entryPoint: Address, transactionHash: Hex, expected: OperationIdentity, signal?: AbortSignal) {
  const receipts = await Promise.all(clients.map(c => c.getTransactionReceipt({ hash: transactionHash })));
  signal?.throwIfAborted();
  const [first] = receipts;
  if (!first || receipts.some(r => r.transactionHash.toLowerCase() !== transactionHash.toLowerCase() ||
    r.blockHash.toLowerCase() !== first.blockHash.toLowerCase() || r.blockNumber !== first.blockNumber || r.status !== "success")) {
    throw new Error("Receipt disagreement");
  }
  const heads = await Promise.all(clients.map(c => c.getBlockNumber({ cacheTime: 0 })));
  signal?.throwIfAborted();
  if (heads.some(head => head < first.blockNumber + 2n)) return;
  const blocks = await Promise.all(clients.map(c => c.getBlock({ blockNumber: first.blockNumber })));
  signal?.throwIfAborted();
  if (blocks.some(block => block.hash?.toLowerCase() !== first.blockHash.toLowerCase())) {
    throw new Error("Receipt is not in the canonical chain");
  }
  const matches = receipts.map(receipt => receipt.logs.flatMap(log => {
    if (log.address.toLowerCase() !== entryPoint.toLowerCase()) return [];
    try {
      const { args } = decodeEventLog({ abi: [operationEvent], ...log });
      if ((expected.userOpHash && args.userOpHash.toLowerCase() !== expected.userOpHash.toLowerCase()) ||
        expected.excludedHashes?.has(args.userOpHash.toLowerCase()) ||
        args.sender.toLowerCase() !== expected.sender.toLowerCase() ||
        args.nonce !== expected.nonce ||
        (expected.paymaster !== null && args.paymaster.toLowerCase() !== (expected.paymaster ?? zeroAddress).toLowerCase())) return [];
      return [{ userOpHash: args.userOpHash, success: args.success, actualGasCost: args.actualGasCost }];
    } catch { return []; }
  }));
  const [event] = matches[0];
  if (!event || matches.some(events => events.length !== 1 || events[0].userOpHash !== event.userOpHash || events[0].success !== event.success || events[0].actualGasCost !== event.actualGasCost)) {
    throw new Error("Receipt event mismatch");
  }
  return { ...event, transactionHash: first.transactionHash, blockNumber: first.blockNumber, blockHash: first.blockHash, receipts };
}

const beforeExecution = toEventSelector("BeforeExecution()");
const operationEnd = toEventSelector(operationEvent);

/** Bound the execution by EntryPoint events. Validation logs precede BeforeExecution. */
export function operationLogRange(receipt: TransactionReceipt, entryPoint: Address, hash: string) {
  let start: number | undefined;
  for (const log of receipt.logs) {
    if (log.address.toLowerCase() !== entryPoint.toLowerCase()) continue;
    const topic = log.topics[0]?.toLowerCase();
    if (topic !== beforeExecution && topic !== operationEnd) continue;
    if (!Number.isSafeInteger(log.logIndex) || log.logIndex < 0 || log.removed) return;
    if (topic === operationEnd) {
      if (start === undefined || log.logIndex <= start) return;
      if (log.topics[1]?.toLowerCase() === hash.toLowerCase()) return { start, end: log.logIndex };
    }
    start = log.logIndex;
  }
}
