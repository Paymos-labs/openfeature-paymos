/**
 * OpenFeature Server SDK Provider (`PaymosEntitlementProvider`) implementing the
 * exact OpenFeature `Provider` specification (`metadata`, `runsOn: "server"`,
 * `initialize`, `onClose`, `resolveBooleanEvaluation`, `resolveStringEvaluation`,
 * `resolveNumberEvaluation`, `resolveObjectEvaluation`).
 *
 * Security invariants:
 * - Evaluates payment-gated boolean/string/number/object flags strictly against
 *   verified Paymos invoice/webhook settlement records in `PaymosEntitlementStore`.
 * - ONLY `paid` and `paid_over` grant entitlement; all other 7 canonical statuses
 *   (`awaiting_client`, `awaiting_payment`, `confirming`, `underpaid_waiting`,
 *   `underpaid`, `expired`, `cancelled`) resolve to `unpaidValue`.
 * - Strict live vs sandbox (`is_test`) enforcement: a sandbox (`is_test: true`)
 *   payment can NEVER unlock a live (`is_test: false`) feature flag.
 * - Strict `defaultValue` fallback and canonical OpenFeature `ErrorCode` reporting:
 *   `"TARGETING_KEY_MISSING"`, `"INVALID_CONTEXT"`, `"TYPE_MISMATCH"`,
 *   `"FLAG_NOT_FOUND"`, and `"PROVIDER_NOT_READY"`.
 * - Zero third-party imports in emitted JS and `.d.ts` files.
 */

import { isPaymosInvoiceStatus, isPaymosSettledInvoiceStatus } from "./catalog.js";
import {
  isEntitlementRecordExpired,
  isValidEntitlementIdentifier,
  type PaymosEntitlementRecord,
  type PaymosEntitlementStore,
} from "./entitlement-store.js";
import {
  OPENFEATURE_ERROR_CODES,
  OPENFEATURE_RESOLUTION_REASONS,
  PAYMOS_CONTEXT_KEYS,
  type OpenFeatureErrorCode,
  type OpenFeatureEvaluationContext,
  type OpenFeatureFlagMetadata,
  type OpenFeatureFlagValueType,
  type OpenFeatureHook,
  type OpenFeatureJsonValue,
  type OpenFeatureLogger,
  type OpenFeatureProvider,
  type OpenFeatureProviderMetadata,
  type OpenFeatureResolutionDetails,
  type PaymosEnvironment,
  type PaymosOpenFeatureErrorCode,
} from "./openfeature-types.js";
import { redactAndTruncate, sanitizeForDisplay } from "./redactor.js";

const FORBIDDEN_KEYS: ReadonlySet<string> = new Set(["__proto__", "constructor", "prototype"]);
const MAX_OBJECT_FLAG_DEPTH = 32;

export interface PaymosFlagDefinitionBase<T> {
  readonly paidValue: T;
  readonly unpaidValue: T;
  /** Optional map of `record.tier -> value` applied when entitlement is active and settled. */
  readonly tierValues?: Readonly<Record<string, T>> | undefined;
  /** Override required Paymos environment for this flag (defaults to provider's `environment`). */
  readonly environment?: PaymosEnvironment | undefined;
  /** Optional allowlist of tiers required to unlock this flag. */
  readonly requiredTiers?: readonly string[] | undefined;
  /** Optional allowlist of Paymos currencies required to unlock this flag. */
  readonly requiredCurrencies?: readonly string[] | undefined;
  /** When `true`, requires `flagKey` to be explicitly listed in `record.flags`. */
  readonly requireExplicitFlagGrant?: boolean | undefined;
  /** When `true`, returns `defaultValue` with OpenFeature reason `"DISABLED"`. */
  readonly disabled?: boolean | undefined;
}

export interface PaymosBooleanFlagDefinition extends PaymosFlagDefinitionBase<boolean> {
  readonly type: "boolean";
}

export interface PaymosStringFlagDefinition extends PaymosFlagDefinitionBase<string> {
  readonly type: "string";
}

export interface PaymosNumberFlagDefinition extends PaymosFlagDefinitionBase<number> {
  readonly type: "number";
}

export interface PaymosObjectFlagDefinition<
  T extends OpenFeatureJsonValue = OpenFeatureJsonValue,
> extends PaymosFlagDefinitionBase<T> {
  readonly type: "object";
}

export type PaymosFlagDefinition =
  | PaymosBooleanFlagDefinition
  | PaymosStringFlagDefinition
  | PaymosNumberFlagDefinition
  | PaymosObjectFlagDefinition;

export interface PaymosEntitlementProviderOptions {
  /** Verified Paymos payment entitlement store. */
  readonly store: PaymosEntitlementStore;
  /** Payment-gated feature flag definitions keyed by flag key. */
  readonly flags?: Readonly<Record<string, PaymosFlagDefinition>> | undefined;
  /**
   * Default required Paymos environment (`"live"` by default — sandbox `is_test: true`
   * payments can NEVER unlock live flags).
   */
  readonly environment?: PaymosEnvironment | undefined;
  /**
   * Controls behavior when `flagKey` is not present in `flags`:
   * - `"flag_not_found"` (default): returns `defaultValue` with `ErrorCode.FLAG_NOT_FOUND`.
   * - `"entitlement_boolean"`: evaluates unknown boolean flags directly as `isEntitled`
   *   (returning `TYPE_MISMATCH` for non-boolean calls).
   */
  readonly unknownFlagBehavior?: "flag_not_found" | "entitlement_boolean" | undefined;
  /** Optional provider metadata display name (default `"Paymos Entitlement Provider"`). */
  readonly metadataName?: string | undefined;
  /** Optional OpenFeature provider-level hooks (for example, `new PaymosEntitlementHook(...)`). */
  readonly hooks?: readonly OpenFeatureHook[] | undefined;
  /** Optional clock override returning Unix seconds. */
  readonly nowSeconds?: (() => number) | undefined;
  /**
   * When `true`, flag resolution returns `PROVIDER_NOT_READY` until `initialize()` succeeds.
   * Defaults to `false`.
   */
  readonly requireInitialize?: boolean | undefined;
  /** Additional explicit secrets to redact from error messages and metadata. */
  readonly redactionSecrets?: readonly (string | null | undefined)[] | undefined;
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  if (value === null || typeof value !== "object" || Array.isArray(value)) return false;
  const proto = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
}

function validateAndFreezeJsonValue(
  value: unknown,
  label: string,
  depth = 0,
  seen: WeakSet<object> = new WeakSet(),
): OpenFeatureJsonValue {
  if (depth > MAX_OBJECT_FLAG_DEPTH) {
    throw new RangeError(`${label} exceeds maximum JSON nesting depth (${MAX_OBJECT_FLAG_DEPTH}).`);
  }
  if (value === null || typeof value === "boolean" || typeof value === "string") {
    return value;
  }
  if (typeof value === "number") {
    if (!Number.isFinite(value)) {
      throw new TypeError(`${label} must not contain non-finite numbers.`);
    }
    return value;
  }
  if (typeof value !== "object") {
    throw new TypeError(`${label} must be a JSON-compatible value.`);
  }
  if (seen.has(value)) {
    throw new TypeError(`${label} must not contain circular references.`);
  }
  if (Array.isArray(value)) {
    seen.add(value);
    const out: OpenFeatureJsonValue[] = new Array(value.length);
    for (let i = 0; i < value.length; i += 1) {
      if (!Object.prototype.hasOwnProperty.call(value, i)) {
        seen.delete(value);
        throw new TypeError(`${label} must not contain sparse array holes.`);
      }
      out[i] = validateAndFreezeJsonValue(value[i], `${label}[${i}]`, depth + 1, seen);
    }
    seen.delete(value);
    return Object.freeze(out) as unknown as OpenFeatureJsonValue;
  }
  if (!isPlainObject(value)) {
    throw new TypeError(`${label} must be a plain JSON object.`);
  }
  for (const ownKey of Object.getOwnPropertyNames(value)) {
    if (FORBIDDEN_KEYS.has(ownKey)) {
      throw new RangeError(`${label} contains forbidden prototype key "${ownKey}".`);
    }
  }
  seen.add(value);
  const out: Record<string, OpenFeatureJsonValue> = {};
  for (const key of Object.keys(value)) {
    if (FORBIDDEN_KEYS.has(key)) {
      seen.delete(value);
      throw new RangeError(`${label} contains forbidden prototype key "${key}".`);
    }
    out[key] = validateAndFreezeJsonValue(value[key], `${label}.${key}`, depth + 1, seen);
  }
  seen.delete(value);
  return Object.freeze(out);
}

function deepCloneJsonValue<T extends OpenFeatureJsonValue>(value: T, depth = 0): T {
  if (depth > MAX_OBJECT_FLAG_DEPTH) {
    throw new RangeError(`Object flag value exceeds maximum JSON nesting depth (${MAX_OBJECT_FLAG_DEPTH}).`);
  }
  if (value === null || typeof value !== "object") return value;
  if (Array.isArray(value)) {
    return value.map((item) => deepCloneJsonValue(item, depth + 1)) as unknown as T;
  }
  const out: Record<string, OpenFeatureJsonValue> = {};
  for (const key of Object.keys(value)) {
    if (FORBIDDEN_KEYS.has(key)) continue;
    out[key] = deepCloneJsonValue((value as Record<string, OpenFeatureJsonValue>)[key]!, depth + 1);
  }
  return out as T;
}

function makeErrorResult<T>(
  defaultValue: T,
  code: PaymosOpenFeatureErrorCode,
  message: string,
  secrets?: readonly (string | null | undefined)[],
): OpenFeatureResolutionDetails<T> {
  return {
    value: defaultValue,
    reason: OPENFEATURE_RESOLUTION_REASONS.ERROR,
    errorCode: code as OpenFeatureErrorCode,
    errorMessage: redactAndTruncate(message, 256, secrets) || "Flag evaluation failed.",
  };
}

interface ValidatedContextKeys {
  readonly ok: true;
  readonly targetingKey?: string | undefined;
  readonly invoiceId?: string | undefined;
  readonly orderId?: string | undefined;
  readonly clientId?: string | undefined;
}

interface InvalidContextKeys {
  readonly ok: false;
  readonly code: "TARGETING_KEY_MISSING" | "INVALID_CONTEXT";
  readonly message: string;
}

function extractContextSubject(
  context: OpenFeatureEvaluationContext | undefined,
): ValidatedContextKeys | InvalidContextKeys {
  if (context === undefined) {
    return {
      ok: false,
      code: OPENFEATURE_ERROR_CODES.TARGETING_KEY_MISSING,
      message: "EvaluationContext must include targetingKey or a Paymos subject identifier.",
    };
  }
  if (context === null || typeof context !== "object" || Array.isArray(context)) {
    return {
      ok: false,
      code: OPENFEATURE_ERROR_CODES.INVALID_CONTEXT,
      message: "EvaluationContext must be a plain object.",
    };
  }

  const readValidated = (
    key: string,
  ): { readonly present: false } | { readonly present: true; readonly valid: true; readonly value: string } | { readonly present: true; readonly valid: false } => {
    if (!Object.prototype.hasOwnProperty.call(context, key)) {
      return { present: false };
    }
    const raw = (context as Record<string, unknown>)[key];
    if (raw === undefined) {
      return { present: false };
    }
    if (!isValidEntitlementIdentifier(raw)) {
      return { present: true, valid: false };
    }
    return { present: true, valid: true, value: raw };
  };

  const tk = readValidated(PAYMOS_CONTEXT_KEYS.targetingKey);
  if (tk.present && !tk.valid) {
    return {
      ok: false,
      code: OPENFEATURE_ERROR_CODES.INVALID_CONTEXT,
      message: "EvaluationContext targetingKey is invalid.",
    };
  }
  const inv = readValidated(PAYMOS_CONTEXT_KEYS.invoiceId);
  if (inv.present && !inv.valid) {
    return {
      ok: false,
      code: OPENFEATURE_ERROR_CODES.INVALID_CONTEXT,
      message: "EvaluationContext paymosInvoiceId is invalid.",
    };
  }
  const ord = readValidated(PAYMOS_CONTEXT_KEYS.orderId);
  if (ord.present && !ord.valid) {
    return {
      ok: false,
      code: OPENFEATURE_ERROR_CODES.INVALID_CONTEXT,
      message: "EvaluationContext paymosOrderId is invalid.",
    };
  }
  const cli = readValidated(PAYMOS_CONTEXT_KEYS.clientId);
  if (cli.present && !cli.valid) {
    return {
      ok: false,
      code: OPENFEATURE_ERROR_CODES.INVALID_CONTEXT,
      message: "EvaluationContext paymosClientId is invalid.",
    };
  }

  if (!tk.present && !inv.present && !ord.present && !cli.present) {
    return {
      ok: false,
      code: OPENFEATURE_ERROR_CODES.TARGETING_KEY_MISSING,
      message:
        "EvaluationContext must provide targetingKey, paymosInvoiceId, paymosOrderId, or paymosClientId.",
    };
  }

  return {
    ok: true,
    ...(tk.present ? { targetingKey: tk.value } : {}),
    ...(inv.present ? { invoiceId: inv.value } : {}),
    ...(ord.present ? { orderId: ord.value } : {}),
    ...(cli.present ? { clientId: cli.value } : {}),
  };
}

function validateAndCloneFlagValue(
  type: OpenFeatureFlagValueType,
  value: unknown,
  label: string,
): boolean | string | number | OpenFeatureJsonValue {
  switch (type) {
    case "boolean":
      if (typeof value !== "boolean") {
        throw new TypeError(`${label} must be a boolean.`);
      }
      return value;
    case "string":
      if (typeof value !== "string") {
        throw new TypeError(`${label} must be a string.`);
      }
      return value;
    case "number":
      if (typeof value !== "number" || !Number.isFinite(value)) {
        throw new TypeError(`${label} must be a finite number.`);
      }
      return value;
    case "object":
      return validateAndFreezeJsonValue(value, label);
    default:
      throw new TypeError(`Unsupported flag type for ${label}.`);
  }
}

function validateAndFreezeStringList(
  value: unknown,
  label: string,
): readonly string[] | undefined {
  if (value === undefined) return undefined;
  if (!Array.isArray(value)) {
    throw new TypeError(`${label} must be an array of strings.`);
  }
  const out: string[] = [];
  for (const item of value) {
    if (typeof item !== "string" || item.length === 0 || FORBIDDEN_KEYS.has(item)) {
      throw new RangeError(`${label} contains an invalid entry.`);
    }
    out.push(item);
  }
  return Object.freeze(out);
}

function validateFlagDefinition(flagKey: string, def: PaymosFlagDefinition): PaymosFlagDefinition {
  if (!isValidEntitlementIdentifier(flagKey)) {
    throw new RangeError("Invalid flag key in PaymosEntitlementProvider configuration.");
  }
  if (!def || typeof def !== "object" || Array.isArray(def)) {
    throw new TypeError(`Invalid flag definition for "${flagKey}".`);
  }
  if (def.environment !== undefined && def.environment !== "live" && def.environment !== "test") {
    throw new RangeError(`Flag "${flagKey}" environment must be "live" or "test".`);
  }
  if (
    def.type !== "boolean" &&
    def.type !== "string" &&
    def.type !== "number" &&
    def.type !== "object"
  ) {
    throw new TypeError(`Unsupported flag type for "${flagKey}".`);
  }
  if (def.requireExplicitFlagGrant !== undefined && typeof def.requireExplicitFlagGrant !== "boolean") {
    throw new TypeError(`Flag "${flagKey}" requireExplicitFlagGrant must be a boolean.`);
  }
  if (def.disabled !== undefined && typeof def.disabled !== "boolean") {
    throw new TypeError(`Flag "${flagKey}" disabled must be a boolean.`);
  }

  const paidValue = validateAndCloneFlagValue(def.type, def.paidValue, `Flag "${flagKey}" paidValue`);
  const unpaidValue = validateAndCloneFlagValue(
    def.type,
    def.unpaidValue,
    `Flag "${flagKey}" unpaidValue`,
  );

  let tierValues: Readonly<Record<string, boolean | string | number | OpenFeatureJsonValue>> | undefined;
  if (def.tierValues !== undefined) {
    if (!isPlainObject(def.tierValues)) {
      throw new TypeError(`Flag "${flagKey}" tierValues must be a plain object.`);
    }
    for (const ownKey of Object.getOwnPropertyNames(def.tierValues)) {
      if (FORBIDDEN_KEYS.has(ownKey)) {
        throw new RangeError(`Flag "${flagKey}" tierValues contains forbidden key "${ownKey}".`);
      }
    }
    const clonedTiers: Record<string, boolean | string | number | OpenFeatureJsonValue> =
      Object.create(null) as Record<string, boolean | string | number | OpenFeatureJsonValue>;
    for (const tierKey of Object.keys(def.tierValues)) {
      if (tierKey.length === 0 || FORBIDDEN_KEYS.has(tierKey)) {
        throw new RangeError(`Flag "${flagKey}" tierValues contains invalid tier key.`);
      }
      clonedTiers[tierKey] = validateAndCloneFlagValue(
        def.type,
        (def.tierValues as Record<string, unknown>)[tierKey],
        `Flag "${flagKey}" tierValues.${tierKey}`,
      );
    }
    tierValues = Object.freeze(clonedTiers);
  }

  const requiredTiers = validateAndFreezeStringList(
    def.requiredTiers,
    `Flag "${flagKey}" requiredTiers`,
  );
  const requiredCurrencies = validateAndFreezeStringList(
    def.requiredCurrencies,
    `Flag "${flagKey}" requiredCurrencies`,
  );

  return Object.freeze({
    type: def.type,
    paidValue,
    unpaidValue,
    ...(tierValues !== undefined ? { tierValues } : {}),
    ...(def.environment !== undefined ? { environment: def.environment } : {}),
    ...(requiredTiers !== undefined ? { requiredTiers } : {}),
    ...(requiredCurrencies !== undefined ? { requiredCurrencies } : {}),
    ...(def.requireExplicitFlagGrant !== undefined
      ? { requireExplicitFlagGrant: def.requireExplicitFlagGrant }
      : {}),
    ...(def.disabled !== undefined ? { disabled: def.disabled } : {}),
  }) as PaymosFlagDefinition;
}

/**
 * OpenFeature Server SDK `Provider` backed by verified Paymos invoice/webhook
 * payment entitlements in {@link PaymosEntitlementStore}.
 */
export class PaymosEntitlementProvider implements OpenFeatureProvider {
  readonly runsOn = "server" as const;
  readonly metadata: OpenFeatureProviderMetadata;
  readonly hooks?: OpenFeatureHook[];

  private readonly store: PaymosEntitlementStore;
  private readonly flags = new Map<string, PaymosFlagDefinition>();
  private readonly environment: PaymosEnvironment;
  private readonly unknownFlagBehavior: "flag_not_found" | "entitlement_boolean";
  private readonly nowSecondsFn: () => number;
  private readonly requireInitialize: boolean;
  private readonly redactionSecrets: readonly (string | null | undefined)[] | undefined;

  private initialized = false;
  private closed = false;

  constructor(options: PaymosEntitlementProviderOptions) {
    if (!options || typeof options !== "object" || !options.store) {
      throw new TypeError("PaymosEntitlementProvider requires a store option.");
    }
    if (
      options.environment !== undefined &&
      options.environment !== "live" &&
      options.environment !== "test"
    ) {
      throw new RangeError('PaymosEntitlementProvider environment must be "live" or "test".');
    }

    const cleanName =
      options.metadataName !== undefined
        ? redactAndTruncate(options.metadataName, 128, options.redactionSecrets)
        : "Paymos Entitlement Provider";

    this.metadata = Object.freeze({
      name: cleanName || "Paymos Entitlement Provider",
    });
    if (options.hooks !== undefined) {
      this.hooks = [...options.hooks];
    }

    this.store = options.store;
    this.environment = options.environment ?? "live";
    this.unknownFlagBehavior = options.unknownFlagBehavior ?? "flag_not_found";
    this.nowSecondsFn = options.nowSeconds ?? (() => Math.floor(Date.now() / 1000));
    this.requireInitialize = options.requireInitialize === true;
    this.redactionSecrets = options.redactionSecrets;

    if (options.flags !== undefined) {
      if (!isPlainObject(options.flags)) {
        throw new TypeError("PaymosEntitlementProvider flags option must be a plain object.");
      }
      for (const ownKey of Object.getOwnPropertyNames(options.flags)) {
        if (FORBIDDEN_KEYS.has(ownKey)) {
          throw new RangeError(`Forbidden prototype flag key "${ownKey}" in PaymosEntitlementProvider.`);
        }
      }
      for (const key of Object.keys(options.flags)) {
        const def = options.flags[key];
        if (def !== undefined) {
          this.flags.set(key, validateFlagDefinition(key, def));
        }
      }
    }
  }

  async initialize(_context?: OpenFeatureEvaluationContext, _domain?: string): Promise<void> {
    this.closed = false;
    this.initialized = true;
  }

  async onClose(): Promise<void> {
    this.closed = true;
    this.initialized = false;
  }

  private async resolveTyped<T>(
    expectedType: OpenFeatureFlagValueType,
    flagKey: string,
    defaultValue: T,
    context?: OpenFeatureEvaluationContext,
    _logger?: OpenFeatureLogger,
  ): Promise<OpenFeatureResolutionDetails<T>> {
    if (this.closed || (this.requireInitialize && !this.initialized)) {
      return makeErrorResult(
        defaultValue,
        OPENFEATURE_ERROR_CODES.PROVIDER_NOT_READY,
        "Paymos Entitlement Provider is not ready.",
        this.redactionSecrets,
      );
    }

    if (!isValidEntitlementIdentifier(flagKey)) {
      return makeErrorResult(
        defaultValue,
        OPENFEATURE_ERROR_CODES.FLAG_NOT_FOUND,
        "Flag key is invalid or not found.",
        this.redactionSecrets,
      );
    }

    let flagDef = this.flags.get(flagKey);
    if (flagDef === undefined) {
      if (this.unknownFlagBehavior === "entitlement_boolean") {
        if (expectedType !== "boolean") {
          return makeErrorResult(
            defaultValue,
            OPENFEATURE_ERROR_CODES.TYPE_MISMATCH,
            `Flag "${flagKey}" is a boolean entitlement flag and cannot be resolved as ${expectedType}.`,
            this.redactionSecrets,
          );
        }
        flagDef = {
          type: "boolean",
          paidValue: true,
          unpaidValue: false,
        };
      } else {
        return makeErrorResult(
          defaultValue,
          OPENFEATURE_ERROR_CODES.FLAG_NOT_FOUND,
          `Flag "${flagKey}" is not configured in Paymos Entitlement Provider.`,
          this.redactionSecrets,
        );
      }
    }

    if (flagDef.type !== expectedType) {
      return makeErrorResult(
        defaultValue,
        OPENFEATURE_ERROR_CODES.TYPE_MISMATCH,
        `Flag "${flagKey}" has type "${flagDef.type}", expected "${expectedType}".`,
        this.redactionSecrets,
      );
    }

    if (flagDef.disabled === true) {
      return {
        value: defaultValue,
        variant: "disabled",
        reason: OPENFEATURE_RESOLUTION_REASONS.DISABLED,
        flagMetadata: { paymosFlagDisabled: true },
      };
    }

    const subject = extractContextSubject(context);
    if (!subject.ok) {
      return makeErrorResult(defaultValue, subject.code, subject.message, this.redactionSecrets);
    }

    const requiredEnv: PaymosEnvironment = flagDef.environment ?? this.environment;
    const nowSec = this.nowSecondsFn();

    let record: PaymosEntitlementRecord | null;
    try {
      record = await this.store.lookup({
        invoiceId: subject.invoiceId,
        orderId: subject.orderId,
        clientId: subject.clientId,
        subjectId: subject.targetingKey,
        environment: requiredEnv,
        nowSeconds: nowSec,
      });
    } catch {
      return makeErrorResult(
        defaultValue,
        OPENFEATURE_ERROR_CODES.GENERAL,
        "Failed to query Paymos entitlement store.",
        this.redactionSecrets,
      );
    }

    // Defensive environment & status check: sandbox (is_test: true) can NEVER unlock live flags,
    // and malformed custom-store statuses fail closed to unentitled "none".
    const expectedIsTest = requiredEnv === "test";
    const envMatches =
      record !== null &&
      isPaymosInvoiceStatus(record.status) &&
      record.isTest === expectedIsTest &&
      record.environment === requiredEnv;
    const validRecord = envMatches ? record : null;

    const isExpired =
      validRecord !== null && isEntitlementRecordExpired(validRecord.expiresAt, nowSec);
    const isSettled =
      validRecord !== null && isPaymosSettledInvoiceStatus(validRecord.status) && !isExpired;
    const tierMatches =
      flagDef.requiredTiers === undefined ||
      (validRecord?.tier !== undefined && flagDef.requiredTiers.includes(validRecord.tier));
    const currencyMatches =
      flagDef.requiredCurrencies === undefined ||
      (validRecord?.currency !== undefined &&
        flagDef.requiredCurrencies.includes(validRecord.currency));
    const explicitFlagMatches =
      flagDef.requireExplicitFlagGrant !== true ||
      (validRecord?.flags !== undefined && validRecord.flags.includes(flagKey));

    const granted = isSettled && tierMatches && currencyMatches && explicitFlagMatches;

    const flagMetadata: OpenFeatureFlagMetadata = {
      paymosPaid: granted,
      paymosInvoiceStatus:
        validRecord !== null ? (isExpired ? "expired" : validRecord.status) : "none",
      paymosEnvironment: validRecord !== null ? validRecord.environment : "none",
      paymosRequiredEnvironment: requiredEnv,
    };
    if (validRecord?.currency !== undefined) {
      const cleanCurrency = sanitizeForDisplay(validRecord.currency, this.redactionSecrets);
      if (cleanCurrency !== "") {
        flagMetadata.paymosCurrency = cleanCurrency;
      }
    }
    if (granted && validRecord?.tier !== undefined) {
      const cleanTier = redactAndTruncate(validRecord.tier, 64, this.redactionSecrets);
      if (cleanTier !== "") {
        flagMetadata.paymosTier = cleanTier;
      }
    }

    if (granted) {
      const tierMap = flagDef.tierValues as Readonly<Record<string, T>> | undefined;
      const tierKey = validRecord?.tier;
      let resolvedValue = flagDef.paidValue as T;
      let variant = "paid";
      if (
        tierMap !== undefined &&
        tierKey !== undefined &&
        Object.prototype.hasOwnProperty.call(tierMap, tierKey)
      ) {
        resolvedValue = tierMap[tierKey]!;
        variant = `tier:${sanitizeForDisplay(tierKey, this.redactionSecrets)}`;
      }
      const safeValue =
        expectedType === "object"
          ? (deepCloneJsonValue(resolvedValue as OpenFeatureJsonValue) as T)
          : resolvedValue;
      return {
        value: safeValue,
        variant,
        reason: OPENFEATURE_RESOLUTION_REASONS.TARGETING_MATCH,
        flagMetadata,
      };
    }

    const unpaidValue =
      expectedType === "object"
        ? (deepCloneJsonValue(flagDef.unpaidValue as OpenFeatureJsonValue) as T)
        : (flagDef.unpaidValue as T);

    return {
      value: unpaidValue,
      variant: "unpaid",
      reason: OPENFEATURE_RESOLUTION_REASONS.DEFAULT,
      flagMetadata,
    };
  }

  resolveBooleanEvaluation(
    flagKey: string,
    defaultValue: boolean,
    context?: OpenFeatureEvaluationContext,
    logger?: OpenFeatureLogger,
  ): Promise<OpenFeatureResolutionDetails<boolean>> {
    return this.resolveTyped("boolean", flagKey, defaultValue, context, logger);
  }

  resolveStringEvaluation(
    flagKey: string,
    defaultValue: string,
    context?: OpenFeatureEvaluationContext,
    logger?: OpenFeatureLogger,
  ): Promise<OpenFeatureResolutionDetails<string>> {
    return this.resolveTyped("string", flagKey, defaultValue, context, logger);
  }

  resolveNumberEvaluation(
    flagKey: string,
    defaultValue: number,
    context?: OpenFeatureEvaluationContext,
    logger?: OpenFeatureLogger,
  ): Promise<OpenFeatureResolutionDetails<number>> {
    return this.resolveTyped("number", flagKey, defaultValue, context, logger);
  }

  resolveObjectEvaluation<T extends OpenFeatureJsonValue>(
    flagKey: string,
    defaultValue: T,
    context?: OpenFeatureEvaluationContext,
    logger?: OpenFeatureLogger,
  ): Promise<OpenFeatureResolutionDetails<T>> {
    return this.resolveTyped("object", flagKey, defaultValue, context, logger);
  }
}
