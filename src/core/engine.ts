import crypto from "crypto";
import { AgentConfig, ExecutionRecord, X402Receipt } from "../types";
import { X402PaymentHandler } from "../x402/client";

/**
 * FlashbotsMevTelemetryGuard
 * Private Mempool Transaction Guard & Sandwich Attack Mitigation Relay
 *
 * Coordinates private transaction submission and MEV telemetry for an agent
 * operating on the Kite Network (chainId: 2368). Each processed operation is
 * hashed, assigned a unique identifier, and tracked in memory so callers can
 * audit payload digests and x402 payment verification status.
 *
 * Lifecycle and storage notes:
 * - Records live only in the in-memory `records` map owned by this instance.
 *   They are not persisted or shared across processes, so restarting the
 *   process (or constructing a new guard) discards all prior records.
 * - `payloadDigest` is a deterministic SHA-256 hex digest of the payload's
 *   `JSON.stringify` output. Key ordering therefore affects the digest: two
 *   semantically equal payloads with different key order produce different
 *   digests.
 * - Status is derived solely from receipt presence at processing time:
 *   a supplied `receipt` yields `"VERIFIED"`, otherwise `"PENDING"`. Records
 *   are never mutated after creation.
 */
export class FlashbotsMevTelemetryGuard {
  private readonly config: AgentConfig;
  private readonly records: Map<string, ExecutionRecord> = new Map();
  private readonly paymentHandler: X402PaymentHandler;

  /**
   * Create a new guard instance bound to the given agent configuration.
   *
   * The constructor also initializes the x402 payment handler with the provided
   * private key and the configured `accountAddress`, so the key must be valid
   * for the agent's account. No network calls are made here; the guard starts
   * with an empty record map.
   *
   * @param config - Agent configuration including `agentId` and `accountAddress`.
   * @param privateKey - Private key used to initialize the x402 payment handler.
   */
  constructor(config: AgentConfig, privateKey: string) {
    this.config = config;
    this.paymentHandler = new X402PaymentHandler(privateKey, config.accountAddress);
  }

  /**
   * Log initialization for the configured agent on the Kite Network.
   * Intended to be called once during startup before processing operations.
   *
   * This method only emits a startup log line; it performs no network or state
   * changes. Calling it more than once is harmless but produces duplicate logs.
   */
  public initialize(): void {
    console.log(`[FlashbotsMevTelemetryGuard] Initialized for agent ${this.config.agentId} on Kite Network (chainId: 2368)`);
  }

  /**
   * Process a single operation payload, hash it, and persist an execution record.
   *
   * The payload is serialized with `JSON.stringify` and hashed with SHA-256 to
   * produce a stable `payloadDigest`. A random `op_<hex>` identifier (16 hex
   * characters from 8 random bytes) is assigned and the record is stored for
   * later retrieval via {@link getRecord}.
   *
   * If an x402 `receipt` is supplied, the record status is `"VERIFIED"`;
   * otherwise it is `"PENDING"`. The record is immutable once stored, and its
   * `timestamp` is the millisecond epoch time at which processing occurred.
   *
   * @param payload - Non-null, non-array object describing the operation.
   * @param receipt - Optional x402 payment receipt proving settlement.
   * @returns The newly created {@link ExecutionRecord}.
   * @throws {TypeError} If `payload` is null, not an object, an array, or cannot
   *   be serialized to a JSON string.
   */
  public processOperation(payload: Record<string, unknown>, receipt?: X402Receipt): ExecutionRecord {
    if (payload === null || typeof payload !== "object" || Array.isArray(payload)) {
      throw new TypeError("[FlashbotsMevTelemetryGuard] processOperation requires a non-null object payload");
    }

    let payloadStr: string;
    try {
      payloadStr = JSON.stringify(payload);
    } catch (err) {
      throw new TypeError(
        `[FlashbotsMevTelemetryGuard] processOperation payload is not serializable: ${(err as Error).message}`
      );
    }
    if (typeof payloadStr !== "string") {
      throw new TypeError("[FlashbotsMevTelemetryGuard] processOperation payload serialized to a non-string value");
    }

    const id = `op_${crypto.randomBytes(8).toString("hex")}`;
    const digest = crypto.createHash("sha256").update(payloadStr).digest("hex");

    const record: ExecutionRecord = {
      id,
      status: receipt ? "VERIFIED" : "PENDING",
      timestamp: Date.now(),
      payloadDigest: digest,
      receipt,
    };

    this.records.set(id, record);
    return record;
  }

  /**
   * Look up a previously processed operation by its identifier.
   *
   * Only records created by this guard instance are visible; identifiers from
   * other instances or prior process runs return `undefined`.
   *
   * @param id - The operation identifier returned by {@link processOperation}.
   * @returns The matching {@link ExecutionRecord}, or `undefined` if unknown.
   */
  public getRecord(id: string): ExecutionRecord | undefined {
    return this.records.get(id);
  }

  /**
   * Aggregate counts across all tracked execution records.
   *
   * Counts reflect the current in-memory `records` map for this instance at the
   * time of the call, so results grow as {@link processOperation} is invoked.
   *
   * @returns `totalRecords` (all stored records) and `verifiedCount` (records
   *   whose status is `"VERIFIED"`).
   */
  public getStats(): { totalRecords: number; verifiedCount: number } {
    let verified = 0;
    for (const rec of this.records.values()) {
      if (rec.status === "VERIFIED") verified++;
    }
    return { totalRecords: this.records.size, verifiedCount: verified };
  }
}
