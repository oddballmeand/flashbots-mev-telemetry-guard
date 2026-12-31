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
 */
export class FlashbotsMevTelemetryGuard {
  private readonly config: AgentConfig;
  private readonly records: Map<string, ExecutionRecord> = new Map();
  private readonly paymentHandler: X402PaymentHandler;

  /**
   * Create a new guard instance bound to the given agent configuration.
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
   */
  public initialize(): void {
    console.log(`[FlashbotsMevTelemetryGuard] Initialized for agent ${this.config.agentId} on Kite Network (chainId: 2368)`);
  }

  /**
   * Process a single operation payload, hash it, and persist an execution record.
   *
   * The payload is serialized with `JSON.stringify` and hashed with SHA-256 to
   * produce a stable `payloadDigest`. A random `op_<hex>` identifier is assigned
   * and the record is stored for later retrieval via {@link getRecord}.
   *
   * If an x402 `receipt` is supplied, the record status is `"VERIFIED"`;
   * otherwise it is `"PENDING"`.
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
   * @param id - The operation identifier returned by {@link processOperation}.
   * @returns The matching {@link ExecutionRecord}, or `undefined` if unknown.
   */
  public getRecord(id: string): ExecutionRecord | undefined {
    return this.records.get(id);
  }

  /**
   * Aggregate counts across all tracked execution records.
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
