/**
 * OpenFeature Server SDK Hook (`PaymosEntitlementHook`) implementing the exact
 * OpenFeature `Hook` specification (`before`, `after`, `error`, `finally`).
 *
 * Security invariants:
 * - Immutably enriches `EvaluationContext` in `before()` with safe, verified Paymos
 *   entitlement attributes (`paymosPaid`, `paymosInvoiceStatus`, `paymosCurrency`,
 *   `paymosEnvironment`) without EVER mutating the caller's input context object.
 * - Always overwrites Paymos entitlement attributes from verified store state so
 *   untrusted callers cannot spoof `paymosPaid: true` in incoming evaluation context.
 * - Enforces strict `isTest` sandbox/live isolation: a sandbox (`is_test: true`)
 *   payment can NEVER produce `paymosPaid: true` in `"live"` mode.
 * - Never attaches raw secrets, raw webhook payloads, wallet addresses, or unredacted PII.
 * - Scrubs EVERY string field in structured audit telemetry callbacks (`onAuditEvent`)
 *   through the Wave 52 linear-time `O(N)` redactor and ANSI/C1 control scrubber.
 * - Strict exception isolation: telemetry callback errors NEVER break flag evaluation
 *   unless `failClosedOnTelemetryError: true` is explicitly configured.
 */

import {
  isPaymosDepositNetwork,
  isPaymosInvoiceStatus,
  isPaymosSettledInvoiceStatus,
} from "./catalog.js";
import {
  isEntitlementRecordExpired,
  isValidEntitlementIdentifier,
  type PaymosEntitlementRecord,
  type PaymosEntitlementStore,
} from "./entitlement-store.js";
import {
  PAYMOS_CONTEXT_KEYS,
  type OpenFeatureBeforeHookContext,
  type OpenFeatureEvaluationContext,
  type OpenFeatureEvaluationContextValue,
  type OpenFeatureEvaluationDetails,
  type OpenFeatureFlagValue,
  type OpenFeatureHook,
  type OpenFeatureHookContext,
  type OpenFeatureHookHints,
  type PaymosAuditEvent,
  type PaymosAuditStage,
  type PaymosEnvironment,
  type PaymosResolvedEnvironment,
} from "./openfeature-types.js";
import { redactAndTruncate, sanitizeForDisplay } from "./redactor.js";

const FORBIDDEN_CONTEXT_KEYS: ReadonlySet<string> = new Set([
  "__proto__",
  "constructor",
  "prototype",
]);

export interface PaymosHookData extends Record<string, unknown> {
  startedAtMs?: number;
  subjectId?: string;
  paymosPaid?: boolean;
  paymosInvoiceStatus?: string;
  paymosCurrency?: string;
  paymosEnvironment?: PaymosResolvedEnvironment;
}

export interface PaymosEntitlementHookOptions {
  /** Verified Paymos payment entitlement store. */
  readonly store: PaymosEntitlementStore;
  /**
   * Required Paymos environment for granting `paymosPaid: true`.
   * Defaults to `"live"` (strict fail-closed: sandbox `is_test: true` never unlocks live flags).
   */
  readonly environment?: PaymosEnvironment | undefined;
  /** Optional clock override returning Unix seconds (defaults to `Math.floor(Date.now() / 1000)`). */
  readonly nowSeconds?: (() => number) | undefined;
  /** Optional high-resolution clock override in milliseconds for `durationMs` audit telemetry. */
  readonly nowMs?: (() => number) | undefined;
  /** Optional structured audit telemetry callback receiving redacted {@link PaymosAuditEvent}s. */
  readonly onAuditEvent?: ((event: PaymosAuditEvent) => void | Promise<void>) | undefined;
  /** Emit audit telemetry during the `before` stage in addition to `after`/`error`/`finally`. */
  readonly emitBeforeAudit?: boolean | undefined;
  /** Additional explicit secrets to redact from all telemetry fields. */
  readonly redactionSecrets?: readonly (string | null | undefined)[] | undefined;
  /**
   * When `false` (default), errors thrown by `onAuditEvent` are caught and isolated so
   * telemetry failures never break flag evaluation. Set `true` to fail closed.
   */
  readonly failClosedOnTelemetryError?: boolean | undefined;
  /**
   * When `false` (default), store lookup failures fall back to unentitled safe defaults
   * (`paymosPaid: false`, `paymosInvoiceStatus: "none"`, `paymosEnvironment: "none"`).
   * Set `true` to rethrow sanitized errors during `before()`.
   */
  readonly failClosedOnStoreError?: boolean | undefined;
}

interface ResolvedEntitlementState {
  readonly subjectId: string | undefined;
  readonly paymosPaid: boolean;
  readonly paymosInvoiceStatus: string;
  readonly paymosCurrency: string;
  readonly paymosEnvironment: PaymosResolvedEnvironment;
  readonly paymosTier: string | undefined;
  readonly paymosNetwork: string | undefined;
}

function readSafeContextIdentifier(
  ctx: Readonly<OpenFeatureEvaluationContext> | undefined,
  key: string,
): string | undefined {
  if (!ctx || typeof ctx !== "object") return undefined;
  if (!Object.prototype.hasOwnProperty.call(ctx, key)) return undefined;
  const raw = (ctx as Record<string, unknown>)[key];
  return isValidEntitlementIdentifier(raw) ? raw : undefined;
}

function cloneSafeEvaluationContext(
  source: Readonly<OpenFeatureEvaluationContext> | undefined,
): Record<string, OpenFeatureEvaluationContextValue> {
  const copy: Record<string, OpenFeatureEvaluationContextValue> = {};
  if (!source || typeof source !== "object") return copy;
  for (const key of Object.keys(source)) {
    if (FORBIDDEN_CONTEXT_KEYS.has(key)) continue;
    // Strip any caller-supplied Paymos entitlement claims; only verified store values are attached.
    if (
      key === PAYMOS_CONTEXT_KEYS.paid ||
      key === PAYMOS_CONTEXT_KEYS.invoiceStatus ||
      key === PAYMOS_CONTEXT_KEYS.currency ||
      key === PAYMOS_CONTEXT_KEYS.environment ||
      key === PAYMOS_CONTEXT_KEYS.tier ||
      key === PAYMOS_CONTEXT_KEYS.network
    ) {
      continue;
    }
    const val = (source as Record<string, OpenFeatureEvaluationContextValue | undefined>)[key];
    if (val !== undefined) {
      copy[key] = val;
    }
  }
  return copy;
}

function extractErrorCodeAndMessage(
  err: unknown,
  secrets?: readonly (string | null | undefined)[],
): { readonly errorCode: string; readonly errorMessage: string } {
  let rawCode = "GENERAL";
  let rawMessage = "Flag evaluation error.";

  if (err && typeof err === "object") {
    const rec = err as Record<string, unknown>;
    if (typeof rec.code === "string" && rec.code.length > 0) {
      rawCode = rec.code;
    }
    if (typeof rec.message === "string" && rec.message.length > 0) {
      rawMessage = rec.message;
    }
  } else if (typeof err === "string" && err.length > 0) {
    rawMessage = err;
  }

  return {
    errorCode: redactAndTruncate(rawCode, 64, secrets) || "GENERAL",
    errorMessage: redactAndTruncate(rawMessage, 256, secrets) || "Flag evaluation error.",
  };
}

/**
 * OpenFeature `Hook` that enriches `EvaluationContext` immutably with verified Paymos
 * payment entitlement attributes and emits linear-time redacted structured audit telemetry.
 */
export class PaymosEntitlementHook implements OpenFeatureHook {
  private readonly store: PaymosEntitlementStore;
  private readonly environment: PaymosEnvironment;
  private readonly nowSecondsFn: () => number;
  private readonly nowMsFn: () => number;
  private readonly onAuditEvent:
    | ((event: PaymosAuditEvent) => void | Promise<void>)
    | undefined;
  private readonly emitBeforeAudit: boolean;
  private readonly redactionSecrets: readonly (string | null | undefined)[] | undefined;
  private readonly failClosedOnTelemetryError: boolean;
  private readonly failClosedOnStoreError: boolean;

  constructor(options: PaymosEntitlementHookOptions) {
    if (!options || typeof options !== "object" || !options.store) {
      throw new TypeError("PaymosEntitlementHook requires a store option.");
    }
    if (
      options.environment !== undefined &&
      options.environment !== "live" &&
      options.environment !== "test"
    ) {
      throw new RangeError('PaymosEntitlementHook environment must be "live" or "test".');
    }
    this.store = options.store;
    this.environment = options.environment ?? "live";
    this.nowSecondsFn = options.nowSeconds ?? (() => Math.floor(Date.now() / 1000));
    this.nowMsFn = options.nowMs ?? (() => Date.now());
    this.onAuditEvent = options.onAuditEvent;
    this.emitBeforeAudit = options.emitBeforeAudit === true;
    this.redactionSecrets = options.redactionSecrets;
    this.failClosedOnTelemetryError = options.failClosedOnTelemetryError === true;
    this.failClosedOnStoreError = options.failClosedOnStoreError === true;
  }

  private evaluateRecord(
    record: PaymosEntitlementRecord | null,
    subjectId: string | undefined,
    nowSec: number,
  ): ResolvedEntitlementState {
    if (record === null) {
      return {
        subjectId,
        paymosPaid: false,
        paymosInvoiceStatus: "none",
        paymosCurrency: "none",
        paymosEnvironment: "none",
        paymosTier: undefined,
        paymosNetwork: undefined,
      };
    }

    // Defensive environment & status validation: even if a custom store violates partitioning
    // or returns a malformed status, fail closed and never grant entitlement across environments.
    const expectedIsTest = this.environment === "test";
    if (
      record.isTest !== expectedIsTest ||
      record.environment !== this.environment ||
      !isPaymosInvoiceStatus(record.status)
    ) {
      return {
        subjectId,
        paymosPaid: false,
        paymosInvoiceStatus: "none",
        paymosCurrency: "none",
        paymosEnvironment: "none",
        paymosTier: undefined,
        paymosNetwork: undefined,
      };
    }

    const isExpired = isEntitlementRecordExpired(record.expiresAt, nowSec);
    const settled = isPaymosSettledInvoiceStatus(record.status) && !isExpired;
    const cleanCurrency =
      record.currency !== undefined
        ? sanitizeForDisplay(record.currency, this.redactionSecrets) || "none"
        : "none";
    const cleanTier =
      settled && record.tier !== undefined
        ? redactAndTruncate(record.tier, 64, this.redactionSecrets) || undefined
        : undefined;
    const cleanNetwork =
      settled && record.network !== undefined && isPaymosDepositNetwork(record.network)
        ? record.network
        : undefined;

    return {
      subjectId,
      paymosPaid: settled,
      paymosInvoiceStatus: isExpired ? "expired" : record.status,
      paymosCurrency: cleanCurrency,
      paymosEnvironment: record.environment,
      paymosTier: cleanTier,
      paymosNetwork: cleanNetwork,
    };
  }

  private async emitTelemetry(
    stage: PaymosAuditStage,
    hookContext: Readonly<OpenFeatureHookContext<OpenFeatureFlagValue>>,
    details?: OpenFeatureEvaluationDetails<OpenFeatureFlagValue>,
    err?: unknown,
    stateOverride?: ResolvedEntitlementState,
  ): Promise<void> {
    if (!this.onAuditEvent) return;

    const hookData = hookContext.hookData;
    const startedAtMs = hookData?.get("startedAtMs");
    const durationMs =
      stage === "finally" && typeof startedAtMs === "number"
        ? Math.max(0, this.nowMsFn() - startedAtMs)
        : undefined;

    const rawSubject =
      stateOverride?.subjectId ??
      (typeof hookData?.get("subjectId") === "string"
        ? (hookData.get("subjectId") as string)
        : readSafeContextIdentifier(hookContext.context, PAYMOS_CONTEXT_KEYS.targetingKey));

    const paymosPaid =
      stateOverride?.paymosPaid ??
      (typeof hookData?.get("paymosPaid") === "boolean"
        ? (hookData.get("paymosPaid") as boolean)
        : false);

    const paymosInvoiceStatus =
      stateOverride?.paymosInvoiceStatus ??
      (typeof hookData?.get("paymosInvoiceStatus") === "string"
        ? (hookData.get("paymosInvoiceStatus") as string)
        : "none");

    const paymosCurrency =
      stateOverride?.paymosCurrency ??
      (typeof hookData?.get("paymosCurrency") === "string"
        ? (hookData.get("paymosCurrency") as string)
        : "none");

    const paymosEnvironment: PaymosResolvedEnvironment =
      stateOverride?.paymosEnvironment ??
      (hookData?.get("paymosEnvironment") === "live" ||
      hookData?.get("paymosEnvironment") === "test" ||
      hookData?.get("paymosEnvironment") === "none"
        ? (hookData.get("paymosEnvironment") as PaymosResolvedEnvironment)
        : "none");

    const clientDomain = hookContext.clientMetadata?.domain ?? hookContext.clientMetadata?.name;
    const providerName = hookContext.providerMetadata?.name ?? "unknown";

    const errInfo =
      err !== undefined
        ? extractErrorCodeAndMessage(err, this.redactionSecrets)
        : details?.errorCode !== undefined
          ? {
              errorCode: redactAndTruncate(String(details.errorCode), 64, this.redactionSecrets),
              errorMessage:
                details.errorMessage !== undefined
                  ? redactAndTruncate(details.errorMessage, 256, this.redactionSecrets)
                  : undefined,
            }
          : undefined;

    const event: PaymosAuditEvent = Object.freeze({
      stage,
      timestamp: this.nowSecondsFn(),
      flagKey: redactAndTruncate(hookContext.flagKey, 256, this.redactionSecrets),
      flagValueType: hookContext.flagValueType,
      providerName: redactAndTruncate(providerName, 128, this.redactionSecrets) || "unknown",
      ...(typeof clientDomain === "string" && clientDomain.length > 0
        ? { clientDomain: redactAndTruncate(clientDomain, 128, this.redactionSecrets) }
        : {}),
      ...(rawSubject !== undefined
        ? { subjectId: redactAndTruncate(rawSubject, 256, this.redactionSecrets) }
        : {}),
      paymosPaid,
      paymosInvoiceStatus: sanitizeForDisplay(paymosInvoiceStatus, this.redactionSecrets) || "none",
      paymosCurrency: sanitizeForDisplay(paymosCurrency, this.redactionSecrets) || "none",
      paymosEnvironment,
      ...(details?.variant !== undefined
        ? { variant: redactAndTruncate(details.variant, 128, this.redactionSecrets) }
        : {}),
      ...(details?.reason !== undefined
        ? { reason: redactAndTruncate(String(details.reason), 64, this.redactionSecrets) }
        : {}),
      ...(errInfo?.errorCode !== undefined ? { errorCode: errInfo.errorCode } : {}),
      ...(errInfo?.errorMessage !== undefined ? { errorMessage: errInfo.errorMessage } : {}),
      ...(durationMs !== undefined ? { durationMs } : {}),
    });

    try {
      await this.onAuditEvent(event);
    } catch (telemetryErr) {
      if (this.failClosedOnTelemetryError) {
        throw telemetryErr;
      }
    }
  }

  async before(
    hookContext: OpenFeatureBeforeHookContext<OpenFeatureFlagValue>,
    _hookHints?: OpenFeatureHookHints,
  ): Promise<OpenFeatureEvaluationContext> {
    const startedAtMs = this.nowMsFn();
    const nowSec = this.nowSecondsFn();
    const ctx = hookContext.context;

    const invoiceId = readSafeContextIdentifier(ctx, PAYMOS_CONTEXT_KEYS.invoiceId);
    const orderId = readSafeContextIdentifier(ctx, PAYMOS_CONTEXT_KEYS.orderId);
    const clientId = readSafeContextIdentifier(ctx, PAYMOS_CONTEXT_KEYS.clientId);
    const targetingKey = readSafeContextIdentifier(ctx, PAYMOS_CONTEXT_KEYS.targetingKey);
    const subjectId = invoiceId ?? orderId ?? clientId ?? targetingKey;

    let record: PaymosEntitlementRecord | null = null;
    if (
      invoiceId !== undefined ||
      orderId !== undefined ||
      clientId !== undefined ||
      targetingKey !== undefined
    ) {
      try {
        record = await this.store.lookup({
          invoiceId,
          orderId,
          clientId,
          subjectId: targetingKey,
          environment: this.environment,
          nowSeconds: nowSec,
        });
      } catch {
        if (this.failClosedOnStoreError) {
          throw new Error("Paymos entitlement lookup failed.");
        }
        record = null;
      }
    }

    const state = this.evaluateRecord(record, subjectId, nowSec);

    if (hookContext.hookData) {
      hookContext.hookData.set("startedAtMs", startedAtMs);
      if (state.subjectId !== undefined) {
        hookContext.hookData.set("subjectId", state.subjectId);
      }
      hookContext.hookData.set("paymosPaid", state.paymosPaid);
      hookContext.hookData.set("paymosInvoiceStatus", state.paymosInvoiceStatus);
      hookContext.hookData.set("paymosCurrency", state.paymosCurrency);
      hookContext.hookData.set("paymosEnvironment", state.paymosEnvironment);
    }

    if (this.emitBeforeAudit) {
      await this.emitTelemetry("before", hookContext, undefined, undefined, state);
    }

    // Build a brand-new immutable EvaluationContext object without mutating hookContext.context.
    // Explicitly overwrite ALL 6 Paymos entitlement keys so OpenFeature context merging
    // (`{ ...evalContext, ...beforeReturn }`) can NEVER preserve caller-spoofed claims.
    const enriched = cloneSafeEvaluationContext(ctx);
    enriched[PAYMOS_CONTEXT_KEYS.paid] = state.paymosPaid;
    enriched[PAYMOS_CONTEXT_KEYS.invoiceStatus] = state.paymosInvoiceStatus;
    enriched[PAYMOS_CONTEXT_KEYS.currency] = state.paymosCurrency;
    enriched[PAYMOS_CONTEXT_KEYS.environment] = state.paymosEnvironment;
    enriched[PAYMOS_CONTEXT_KEYS.tier] = state.paymosTier ?? "none";
    enriched[PAYMOS_CONTEXT_KEYS.network] = state.paymosNetwork ?? "none";

    return enriched as OpenFeatureEvaluationContext;
  }

  async after(
    hookContext: Readonly<OpenFeatureHookContext<OpenFeatureFlagValue>>,
    evaluationDetails: OpenFeatureEvaluationDetails<OpenFeatureFlagValue>,
    _hookHints?: OpenFeatureHookHints,
  ): Promise<void> {
    await this.emitTelemetry("after", hookContext, evaluationDetails);
  }

  async error(
    hookContext: Readonly<OpenFeatureHookContext<OpenFeatureFlagValue>>,
    err: unknown,
    _hookHints?: OpenFeatureHookHints,
  ): Promise<void> {
    await this.emitTelemetry("error", hookContext, undefined, err);
  }

  async finally(
    hookContext: Readonly<OpenFeatureHookContext<OpenFeatureFlagValue>>,
    evaluationDetails: OpenFeatureEvaluationDetails<OpenFeatureFlagValue>,
    _hookHints?: OpenFeatureHookHints,
  ): Promise<void> {
    await this.emitTelemetry("finally", hookContext, evaluationDetails);
  }
}
