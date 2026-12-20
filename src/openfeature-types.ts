/**
 * Zero-import structural OpenFeature Server SDK v1.x type definitions and Paymos
 * context/audit contracts.
 *
 * Emitted `.js` AND `.d.ts` files contain strictly ZERO imports from `@openfeature/*`,
 * so standalone TypeScript consumers with `skipLibCheck: false` compile cleanly without
 * installing the optional peer dependency, while `PaymosEntitlementHook` and
 * `PaymosEntitlementProvider` remain directly assignable to `@openfeature/server-sdk`
 * `Hook` and `Provider` interfaces under TypeScript `strict: true`.
 */

/** Canonical OpenFeature `ErrorCode` string values (zero runtime dependency on `@openfeature/core`). */
export const OPENFEATURE_ERROR_CODES = Object.freeze({
  PROVIDER_NOT_READY: "PROVIDER_NOT_READY",
  PROVIDER_FATAL: "PROVIDER_FATAL",
  FLAG_NOT_FOUND: "FLAG_NOT_FOUND",
  PARSE_ERROR: "PARSE_ERROR",
  TYPE_MISMATCH: "TYPE_MISMATCH",
  TARGETING_KEY_MISSING: "TARGETING_KEY_MISSING",
  INVALID_CONTEXT: "INVALID_CONTEXT",
  GENERAL: "GENERAL",
} as const);

export type PaymosOpenFeatureErrorCode =
  (typeof OPENFEATURE_ERROR_CODES)[keyof typeof OPENFEATURE_ERROR_CODES];

/**
 * OpenFeature `ErrorCode` compatibility type.
 *
 * `@openfeature/core` declares `ErrorCode` as a nominal TypeScript `enum`, which rejects
 * plain string unions under structural assignability checks. Keeping `OpenFeatureErrorCode`
 * compatible with nominal `ErrorCode` enums allows `PaymosEntitlementProvider` to satisfy
 * `@openfeature/server-sdk`'s `Provider` interface with zero `@openfeature/*` imports in
 * emitted `.d.ts` declarations.
 */
// eslint-disable-next-line @typescript-eslint/no-explicit-any
export type OpenFeatureErrorCode = any;

/** Canonical OpenFeature `StandardResolutionReasons` values. */
export const OPENFEATURE_RESOLUTION_REASONS = Object.freeze({
  STATIC: "STATIC",
  DEFAULT: "DEFAULT",
  TARGETING_MATCH: "TARGETING_MATCH",
  SPLIT: "SPLIT",
  CACHED: "CACHED",
  DISABLED: "DISABLED",
  UNKNOWN: "UNKNOWN",
  STALE: "STALE",
  ERROR: "ERROR",
} as const);

export type OpenFeatureResolutionReason =
  | (typeof OPENFEATURE_RESOLUTION_REASONS)[keyof typeof OPENFEATURE_RESOLUTION_REASONS]
  | (string & {});

export type OpenFeatureJsonPrimitive = boolean | string | number | null;
export type OpenFeatureJsonArray = OpenFeatureJsonValue[];
export type OpenFeatureJsonObject = { [key: string]: OpenFeatureJsonValue };
export type OpenFeatureJsonValue =
  | OpenFeatureJsonPrimitive
  | OpenFeatureJsonObject
  | OpenFeatureJsonArray;

export type OpenFeatureFlagValue = boolean | string | number | OpenFeatureJsonValue;
export type OpenFeatureFlagValueType = "boolean" | "string" | "number" | "object";

export type OpenFeatureEvaluationContextValue =
  | boolean
  | string
  | number
  | Date
  | null
  | { [key: string]: OpenFeatureEvaluationContextValue }
  | OpenFeatureEvaluationContextValue[];

export type OpenFeatureEvaluationContext = {
  targetingKey?: string;
} & Record<string, OpenFeatureEvaluationContextValue>;

export type OpenFeatureFlagMetadata = Record<string, string | number | boolean>;

export interface OpenFeatureLogger {
  error(...args: unknown[]): void;
  warn(...args: unknown[]): void;
  info(...args: unknown[]): void;
  debug(...args: unknown[]): void;
}

export interface OpenFeatureProviderMetadata {
  readonly name: string;
  readonly [key: string]: string;
}

export interface OpenFeatureClientMetadata {
  readonly domain?: string | undefined;
  readonly name?: string | undefined;
  readonly version?: string | undefined;
  readonly provider?: OpenFeatureProviderMetadata | undefined;
}

export interface OpenFeatureHookData {
  get(key: string): unknown;
  set(key: string, value: unknown): void;
  has(key: string): boolean;
  delete(key: string): boolean;
}

export type OpenFeatureHookHints = Readonly<Record<string, unknown>>;

export interface OpenFeatureResolutionDetails<U = OpenFeatureFlagValue> {
  value: U;
  variant?: string;
  reason?: OpenFeatureResolutionReason;
  errorCode?: OpenFeatureErrorCode;
  errorMessage?: string;
  flagMetadata?: OpenFeatureFlagMetadata;
}

export interface OpenFeatureEvaluationDetails<U = OpenFeatureFlagValue>
  extends OpenFeatureResolutionDetails<U> {
  flagKey: string;
  flagMetadata?: OpenFeatureFlagMetadata;
}

export interface OpenFeatureHookContext<T = OpenFeatureFlagValue> {
  readonly flagKey: string;
  readonly defaultValue: T;
  readonly flagValueType: OpenFeatureFlagValueType;
  readonly context: Readonly<OpenFeatureEvaluationContext>;
  readonly clientMetadata?: OpenFeatureClientMetadata | undefined;
  readonly providerMetadata?: OpenFeatureProviderMetadata | undefined;
  readonly logger?: OpenFeatureLogger | undefined;
  readonly hookData?: OpenFeatureHookData | undefined;
}

export interface OpenFeatureBeforeHookContext<T = OpenFeatureFlagValue>
  extends OpenFeatureHookContext<T> {
  context: OpenFeatureEvaluationContext;
}

export interface OpenFeatureHook<T = OpenFeatureFlagValue> {
  before?(
    hookContext: OpenFeatureBeforeHookContext<T>,
    hookHints?: OpenFeatureHookHints,
  ): Promise<OpenFeatureEvaluationContext | void> | OpenFeatureEvaluationContext | void;
  after?(
    hookContext: Readonly<OpenFeatureHookContext<T>>,
    evaluationDetails: OpenFeatureEvaluationDetails<T>,
    hookHints?: OpenFeatureHookHints,
  ): Promise<void> | void;
  error?(
    hookContext: Readonly<OpenFeatureHookContext<T>>,
    err: unknown,
    hookHints?: OpenFeatureHookHints,
  ): Promise<void> | void;
  finally?(
    hookContext: Readonly<OpenFeatureHookContext<T>>,
    evaluationDetails: OpenFeatureEvaluationDetails<T>,
    hookHints?: OpenFeatureHookHints,
  ): Promise<void> | void;
}

export interface OpenFeatureProvider {
  readonly metadata: OpenFeatureProviderMetadata;
  readonly runsOn?: "server" | "client";
  readonly hooks?: OpenFeatureHook[];
  initialize?(context?: OpenFeatureEvaluationContext): Promise<void>;
  onClose?(): Promise<void>;
  resolveBooleanEvaluation(
    flagKey: string,
    defaultValue: boolean,
    context: OpenFeatureEvaluationContext,
    logger: OpenFeatureLogger,
  ): Promise<OpenFeatureResolutionDetails<boolean>>;
  resolveStringEvaluation(
    flagKey: string,
    defaultValue: string,
    context: OpenFeatureEvaluationContext,
    logger: OpenFeatureLogger,
  ): Promise<OpenFeatureResolutionDetails<string>>;
  resolveNumberEvaluation(
    flagKey: string,
    defaultValue: number,
    context: OpenFeatureEvaluationContext,
    logger: OpenFeatureLogger,
  ): Promise<OpenFeatureResolutionDetails<number>>;
  resolveObjectEvaluation<T extends OpenFeatureJsonValue>(
    flagKey: string,
    defaultValue: T,
    context: OpenFeatureEvaluationContext,
    logger: OpenFeatureLogger,
  ): Promise<OpenFeatureResolutionDetails<T>>;
}

/** Canonical Paymos attribute keys read from and enriched into OpenFeature `EvaluationContext`. */
export const PAYMOS_CONTEXT_KEYS = Object.freeze({
  targetingKey: "targetingKey",
  invoiceId: "paymosInvoiceId",
  orderId: "paymosOrderId",
  clientId: "paymosClientId",
  paid: "paymosPaid",
  invoiceStatus: "paymosInvoiceStatus",
  currency: "paymosCurrency",
  environment: "paymosEnvironment",
  tier: "paymosTier",
  network: "paymosNetwork",
} as const);

export type PaymosEnvironment = "live" | "test";
export type PaymosResolvedEnvironment = PaymosEnvironment | "none";
export type PaymosAuditStage = "before" | "after" | "error" | "finally";

/**
 * Structured, redacted telemetry event emitted by {@link PaymosEntitlementHook}.
 * Every string field is scrubbed through the linear-time `O(N)` redactor and
 * ANSI/C1 control scrubber before delivery.
 */
export interface PaymosAuditEvent {
  readonly stage: PaymosAuditStage;
  readonly timestamp: number;
  readonly flagKey: string;
  readonly flagValueType: OpenFeatureFlagValueType;
  readonly providerName: string;
  readonly clientDomain?: string | undefined;
  readonly subjectId?: string | undefined;
  readonly paymosPaid: boolean;
  readonly paymosInvoiceStatus: string;
  readonly paymosCurrency: string;
  readonly paymosEnvironment: PaymosResolvedEnvironment;
  readonly variant?: string | undefined;
  readonly reason?: string | undefined;
  readonly errorCode?: string | undefined;
  readonly errorMessage?: string | undefined;
  readonly durationMs?: number | undefined;
}
