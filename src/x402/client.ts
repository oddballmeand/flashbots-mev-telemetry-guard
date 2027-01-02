import crypto from "crypto";
import { X402PaymentRequirement, X402Receipt } from "../types";

/**
 * Handles x402 payment challenges and receipts for private mempool requests.
 *
 * The handler parses `WWW-Authenticate` challenge headers, creates HMAC-signed
 * receipts for a configured payer account, and performs payee-side receipt
 * validation.
 *
 * Typical flow:
 * 1. Relay receives an HTTP 402 response and calls {@link parseChallenge} with
 *    the raw `WWW-Authenticate` header.
 * 2. Payer calls {@link generateReceipt} to produce a signed receipt for the
 *    parsed requirement.
 * 3. Payee calls {@link verifyReceipt} to check payee, amount, and expiry, and
 *    is responsible for any cryptographic signature verification.
 */
export class X402PaymentHandler {
  private readonly privateKey: string;
  public readonly accountAddress: string;

  /**
   * @param privateKey Secret used as the HMAC key when signing receipts.
   * @param accountAddress Payer address embedded in generated receipts.
   */
  constructor(privateKey: string, accountAddress: string) {
    this.privateKey = privateKey;
    this.accountAddress = accountAddress;
  }

  /**
   * Parse an `amount` challenge field into a BigInt.
   *
   * @param value Raw amount value from the challenge header.
   * @returns Parsed amount as a BigInt.
   * @throws Error when the value is empty or not a valid integer string (the
   *   underlying `BigInt` conversion throws on malformed input).
   */
  private parseAmount(value: string): bigint {
    if (value.length === 0) {
      throw new Error("x402 challenge amount is empty");
    }

    return BigInt(value);
  }

  /**
   * Parse a `WWW-Authenticate` header from an HTTP 402 Payment Required response.
   *
   * Expected header fields are comma-separated `key=value` pairs, e.g.
   * `x402 payee=0xabc, amount=1000, token=0xdef, nonce=n1, expiry=1700000000000`.
   * Supported keys are `payee`, `amount`, `token`, `nonce`, and `expiry`; unknown
   * keys are ignored. Defaults are applied for `scheme` (`x402`), `chainId`
   * (`2368`), and `network` (`kite-testnet`).
   *
   * Note: this method does not validate that required fields are present. The
   * returned object is cast to {@link X402PaymentRequirement}, so callers must
   * confirm `payee`, `amount`, `nonce`, and `expiry` are set before use.
   *
   * @param headerValue Raw `WWW-Authenticate` header value.
   * @returns Parsed payment requirement. Callers should validate required fields
   *   before using the result.
   * @throws Error when the `amount` field is empty or not a valid integer string.
   */
  public parseChallenge(headerValue: string): X402PaymentRequirement {
    const parts = headerValue.split(",").map((s) => s.trim());
    const result: Partial<X402PaymentRequirement> = {
      scheme: "x402",
      chainId: 2368,
      network: "kite-testnet",
    };

    for (const part of parts) {
      const [key, val] = part.split("=").map((v) => v.trim().replace(/^"|"$/g, ""));
      if (key === "payee") result.payee = val;
      if (key === "amount") result.amount = this.parseAmount(val);
      if (key === "token") result.tokenAddress = val;
      if (key === "nonce") result.nonce = val;
      if (key === "expiry") result.expiry = parseInt(val, 10);
    }

    return result as X402PaymentRequirement;
  }

  /**
   * Generate a signed cryptographic receipt satisfying an x402 challenge.
   *
   * The receipt ID and timestamp are generated fresh for each call. The HMAC
   * signature (SHA-256, keyed with the configured private key) covers the
   * colon-joined payload `receiptId:payer:payee:amount:nonce:timestamp`.
   *
   * @param req Payment requirement previously parsed from a challenge.
   * @returns Receipt containing the payer address, payment terms, timestamp, and
   *   HMAC signature.
   */
  public generateReceipt(req: X402PaymentRequirement): X402Receipt {
    const receiptId = `rcpt_${crypto.randomBytes(12).toString("hex")}`;
    const timestamp = Date.now();
    const digestPayload = `${receiptId}:${this.accountAddress}:${req.payee}:${req.amount}:${req.nonce}:${timestamp}`;
    const signature = crypto.createHmac("sha256", this.privateKey).update(digestPayload).digest("hex");

    return {
      receiptId,
      payer: this.accountAddress,
      payee: req.payee,
      amount: req.amount,
      signature,
      timestamp,
    };
  }

  /**
   * Verify receipt authenticity on the payee side.
   *
   * Checks that the receipt payee matches the requirement (case-insensitive),
   * that the receipt amount covers the required amount (`receipt.amount >=
   * req.amount`), that the requirement has not expired
   * (`Date.now() <= req.expiry`), and that a non-empty signature is present.
   *
   * Note: this method performs structural and expiry checks only; it does not
   * recompute the HMAC signature. Callers requiring cryptographic verification
   * must validate the signature separately (e.g. by recomputing the HMAC over
   * the same payload used in {@link generateReceipt}).
   *
   * @param receipt Receipt produced by the payer.
   * @param req Payment requirement the receipt should satisfy.
   * @returns `true` when the receipt passes the checks above; otherwise `false`.
   */
  public verifyReceipt(receipt: X402Receipt, req: X402PaymentRequirement): boolean {
    if (receipt.payee.toLowerCase() !== req.payee.toLowerCase()) return false;
    if (receipt.amount < req.amount) return false;
    if (Date.now() > req.expiry) return false;
    return Boolean(receipt.signature && receipt.signature.length > 0);
  }
}
