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

/**
 * Result of validating an {@link X402PaymentRequirement}.
 */
export interface RequirementValidationResult {
  /** Whether the requirement passed all boundary checks. */
  valid: boolean;
  /** Human-readable reasons for each failed check; empty when `valid` is true. */
  errors: string[];
}

/**
 * Result of validating an {@link X402Receipt}.
 */
export interface ReceiptValidationResult {
  /** Whether the receipt passed all boundary checks. */
  valid: boolean;
  /** Human-readable reasons for each failed check; empty when `valid` is true. */
  errors: string[];
}

/**
 * Validate an x402 payment requirement before it is used to authorize a
 * private transaction. Performs defensive boundary checks only; it does not
 * verify on-chain settlement.
 *
 * @param requirement Requirement to validate.
 * @param nowUnixSeconds Current time in seconds; defaults to `Date.now() / 1000`.
 */
export function validatePaymentRequirement(
  requirement: X402PaymentRequirement,
  nowUnixSeconds: number = Math.floor(Date.now() / 1000),
): RequirementValidationResult {
  const errors: string[] = [];

  if (!requirement || typeof requirement !== "object") {
    return { valid: false, errors: ["requirement must be an object"] };
  }

  if (requirement.scheme !== "x402") {
    errors.push(`unsupported scheme: ${String(requirement.scheme)}`);
  }

  if (requirement.network !== "kite-testnet" && requirement.network !== "kite-mainnet") {
    errors.push(`unsupported network: ${String(requirement.network)}`);
  }

  if (!Number.isInteger(requirement.chainId) || requirement.chainId <= 0) {
    errors.push("chainId must be a positive integer");
  }

  if (typeof requirement.payee !== "string" || requirement.payee.trim().length === 0) {
    errors.push("payee must be a non-empty string");
  }

  if (typeof requirement.tokenAddress !== "string" || requirement.tokenAddress.trim().length === 0) {
    errors.push("tokenAddress must be a non-empty string");
  }

  if (typeof requirement.amount !== "bigint" || requirement.amount <= 0n) {
    errors.push("amount must be a positive bigint");
  }

  if (typeof requirement.nonce !== "string" || requirement.nonce.trim().length === 0) {
    errors.push("nonce must be a non-empty string");
  }

  if (!Number.isFinite(requirement.expiry) || requirement.expiry <= 0) {
    errors.push("expiry must be a positive finite timestamp");
  } else if (requirement.expiry <= nowUnixSeconds) {
    errors.push("requirement has expired");
  }

  return { valid: errors.length === 0, errors };
}

/**
 * Validate an x402 receipt before attaching it to an execution record.
 *
 * @param receipt Receipt to validate.
 */
export function validateReceipt(receipt: X402Receipt): ReceiptValidationResult {
  const errors: string[] = [];

  if (!receipt || typeof receipt !== "object") {
    return { valid: false, errors: ["receipt must be an object"] };
  }

  if (typeof receipt.receiptId !== "string" || receipt.receiptId.trim().length === 0) {
    errors.push("receiptId must be a non-empty string");
  }

  if (typeof receipt.payer !== "string" || receipt.payer.trim().length === 0) {
    errors.push("payer must be a non-empty string");
  }

  if (typeof receipt.payee !== "string" || receipt.payee.trim().length === 0) {
    errors.push("payee must be a non-empty string");
  }

  if (typeof receipt.amount !== "bigint" || receipt.amount <= 0n) {
    errors.push("amount must be a positive bigint");
  }

  if (typeof receipt.signature !== "string" || receipt.signature.trim().length === 0) {
    errors.push("signature must be a non-empty string");
  }

  if (!Number.isFinite(receipt.timestamp) || receipt.timestamp <= 0) {
    errors.push("timestamp must be a positive finite number");
  }

  if (
    receipt.blockNumber !== undefined &&
    (!Number.isInteger(receipt.blockNumber) || receipt.blockNumber < 0)
  ) {
    errors.push("blockNumber must be a non-negative integer when provided");
  }

  return { valid: errors.length === 0, errors };
}
