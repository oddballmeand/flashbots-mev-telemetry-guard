/**
 * Core Type Definitions for flashbots-mev-telemetry-guard
 * Compatible with KiteAI x402 Protocol Specifications (eip155:2368)
 */

/**
 * Payment requirement issued to an agent before it may submit a private
 * transaction through the guard relay.
 *
 * The relay validates the requirement's `nonce` and `expiry` window before
 * forwarding the transaction to the private mempool, preventing replay and
 * stale-authorization abuse.
 */
export interface X402PaymentRequirement {
  /** Payment scheme identifier; always `"x402"` for this protocol. */
  scheme: "x402";
  /** Target Kite network the requirement is valid on. */
  network: "kite-testnet" | "kite-mainnet";
  /** EIP-155 chain id; `2368` for Kite Testnet. */
  chainId: number; // 2368 for Kite Testnet
  /** Address that receives the settlement payment. */
  payee: string;
  /** Payment amount in the smallest unit of `tokenAddress` (e.g. wei). */
  amount: bigint;
  /** ERC-20 contract address of the settlement token. */
  tokenAddress: string;
  /** Unique anti-replay nonce scoped to this requirement. */
  nonce: string;
  /** Unix timestamp (seconds) after which the requirement is no longer valid. */
  expiry: number;
}

/**
 * Signed proof that an x402 payment requirement was settled on-chain.
 * Attached to an {@link ExecutionRecord} once verification succeeds.
 */
export interface X402Receipt {
  /** Unique identifier of the receipt, used for idempotent lookups. */
  receiptId: string;
  /** Address that funded the payment. */
  payer: string;
  /** Address that received the payment. */
  payee: string;
  /** Settled amount in the smallest unit of the settlement token. */
  amount: bigint;
  /** Signature over the receipt payload, produced by the payer. */
  signature: string;
  /** Unix timestamp (milliseconds) when the receipt was created. */
  timestamp: number;
  /** Block in which the settlement was included, if already mined. */
  blockNumber?: number;
}

/**
 * Per-agent configuration consumed by the guard relay.
 */
export interface AgentConfig {
  /** Stable identifier for the agent. */
  agentId: string;
  /** On-chain account address the agent signs transactions with. */
  accountAddress: string;
  /** JSON-RPC endpoint used to read chain state and submit bundles. */
  rpcEndpoint: string;
  /** Minimum accumulated amount (smallest unit) before settlement is attempted. */
  settlementThreshold: bigint;
  /** Maximum time (milliseconds) to wait for verification before failing. */
  timeoutMs: number;
}

/**
 * Audit record for a single guarded transaction execution.
 */
export interface ExecutionRecord {
  /** Unique identifier of the execution record. */
  id: string;
  /** Lifecycle state: `PENDING` while awaiting verification, `VERIFIED` on success, `FAILED` otherwise. */
  status: "PENDING" | "VERIFIED" | "FAILED";
  /** Unix timestamp (milliseconds) when the record was created. */
  timestamp: number;
  /** Digest of the submitted payload, used for integrity checks and deduplication. */
  payloadDigest: string;
  /** Settlement receipt, present once the execution has been verified. */
  receipt?: X402Receipt;
}
