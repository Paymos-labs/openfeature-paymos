/**
 * Bounded payment entitlement store and ownership-leased webhook deduplication
 * store for `@paymos/openfeature-hook`.
 *
 * Security invariants:
 * - Strict monotonic 9-state Paymos `InvoiceStatus` transitions (`canTransitionInvoiceStatus`):
 *   terminal statuses (`paid`, `paid_over`, `underpaid`, `expired`, `cancelled`) never regress.
 * - Immutable `isTest` sandbox/live isolation:
 *   - Once an `invoiceId` is recorded as live (`isTest: false`) or sandbox (`isTest: true`),
 *     any conflicting `isTest` update is rejected (`reason: "environment_mismatch"`).
 *   - Entitlement records and all secondary indices (`subjectId`, `orderId`, `clientId`) are
 *     strictly partitioned by environment so a sandbox (`is_test: true`) payment can NEVER
 *     unlock a live (`is_test: false`) flag or overwrite a live entitlement.
 * - Ownership-leased deduplication prevents concurrent duplicate processing and prevents a
 *   stalled worker whose lease expired from committing or releasing a newer worker's lease.
 * - Strictly bounded capacity prevents unbounded memory growth under webhook floods.
 */

import { randomBytes, timingSafeEqual } from "node:crypto";
import {
  canTransitionInvoiceStatus,
  isPaymosCurrency,
  isPaymosDepositNetwork,
  isPaymosInvoiceStatus,
  isPaymosSettledInvoiceStatus,
  isPaymosTerminalInvoiceStatus,
  MAX_UNIX_TIMESTAMP_SECONDS,
  parseDecimalAmount,
  type PaymosInvoiceStatus,
} from "./catalog.js";
import type { PaymosEnvironment } from "./openfeature-types.js";
import {
  containsAnchoredSecretPrefix,
  containsControlChar,
  isWellFormedUtf8String,
  sanitizeForDisplay,
} from "./redactor.js";

export const DEFAULT_MAX_ENTITLEMENT_ENTRIES = 10_000;
export const MAX_ENTITLEMENT_STORE_CAPACITY = 1_000_000;
export const DEFAULT_MAX_DEDUP_ENTRIES = 50_000;
export const DEFAULT_DEDUP_LEASE_TTL_SECONDS = 60;
export const DEFAULT_DEDUP_RETENTION_SECONDS = 86_400;

const MAX_IDENTIFIER_BYTES = 256;
const MAX_TIER_LENGTH = 64;
const MAX_FLAGS_PER_RECORD = 64;
const LOWER_HEX_64_RE = /^[0-9a-f]{64}$/;
const UNICODE_FORMAT_OR_SPACE_RE = /[\s\p{Cf}]/u;
const FORBIDDEN_KEYS: ReadonlySet<string> = new Set(["__proto__", "constructor", "prototype"]);

export interface PaymosEntitlementRecord {
  readonly subjectId: string;
  readonly invoiceId: string;
  readonly orderId?: string | undefined;
  readonly clientId?: string | undefined;
  readonly projectId?: string | undefined;
  readonly status: PaymosInvoiceStatus;
  readonly isTest: boolean;
  readonly environment: PaymosEnvironment;
  readonly settled: boolean;
  readonly currency?: string | undefined;
  readonly amount?: string | undefined;
  readonly network?: string | undefined;
  readonly tier?: string | undefined;
  readonly flags?: readonly string[] | undefined;
  readonly lastEventId?: string | undefined;
  readonly updatedAt: number;
  readonly expiresAt?: number | undefined;
}

export interface UpsertPaymosEntitlementInput {
  readonly subjectId: string;
  readonly invoiceId: string;
  readonly orderId?: string | undefined;
  readonly clientId?: string | undefined;
  readonly projectId?: string | undefined;
  readonly status: PaymosInvoiceStatus;
  readonly isTest: boolean;
  readonly currency?: string | undefined;
  readonly amount?: string | undefined;
  readonly network?: string | undefined;
  readonly tier?: string | undefined;
  readonly flags?: readonly string[] | undefined;
  readonly lastEventId?: string | undefined;
  readonly updatedAt?: number | undefined;
  readonly expiresAt?: number | undefined;
  /**
   * Explicitly permits an `"expired"` -> `"paid"` | `"paid_over"` transition when
   * ingesting an opted-in `invoice.paid_late` webhook. Never relaxes `isTest`
   * immutability or other terminal statuses (`cancelled`, `underpaid`, `paid`, `paid_over`).
   */
  readonly allowLateSettlementOverride?: boolean | undefined;
}

export type UpsertEntitlementFailureReason =
  | "environment_mismatch"
  | "non_monotonic_transition";

export type UpsertEntitlementResult =
  | {
      readonly applied: true;
      readonly reason: "inserted" | "updated";
      readonly record: PaymosEntitlementRecord;
    }
  | {
      readonly applied: false;
      readonly reason: UpsertEntitlementFailureReason;
      readonly record: PaymosEntitlementRecord;
    };

export interface PaymosEntitlementLookupQuery {
  readonly subjectId?: string | undefined;
  readonly invoiceId?: string | undefined;
  readonly orderId?: string | undefined;
  readonly clientId?: string | undefined;
  readonly environment: PaymosEnvironment;
  readonly nowSeconds?: number | undefined;
}

/**
 * Pluggable storage contract for Paymos payment entitlements.
 * Implementations may be synchronous or asynchronous (e.g. Redis, PostgreSQL, DynamoDB).
 */
export interface PaymosEntitlementStore {
  lookup(
    query: PaymosEntitlementLookupQuery,
  ): PaymosEntitlementRecord | null | Promise<PaymosEntitlementRecord | null>;
  upsert(
    input: UpsertPaymosEntitlementInput,
  ): UpsertEntitlementResult | Promise<UpsertEntitlementResult>;
  getByInvoiceId?(
    invoiceId: string,
    environment?: PaymosEnvironment,
  ): PaymosEntitlementRecord | null | Promise<PaymosEntitlementRecord | null>;
}

export interface InMemoryPaymosEntitlementStoreOptions {
  readonly maxEntries?: number | undefined;
  readonly nowSeconds?: (() => number) | undefined;
}

export function isValidEntitlementIdentifier(value: unknown): value is string {
  if (typeof value !== "string" || value.length === 0 || value.length > MAX_IDENTIFIER_BYTES) {
    return false;
  }
  if (Buffer.byteLength(value, "utf8") > MAX_IDENTIFIER_BYTES) return false;
  if (!isWellFormedUtf8String(value) || containsControlChar(value)) return false;
  if (value.trim() !== value || UNICODE_FORMAT_OR_SPACE_RE.test(value)) return false;
  if (FORBIDDEN_KEYS.has(value)) return false;
  if (containsAnchoredSecretPrefix(value)) return false;
  return true;
}

function validateOptionalIdentifier(value: unknown, label: string): string | undefined {
  if (value === undefined) return undefined;
  if (!isValidEntitlementIdentifier(value)) {
    throw new RangeError(`Invalid entitlement ${label}.`);
  }
  return value;
}

function validateOptionalTier(value: unknown): string | undefined {
  if (value === undefined) return undefined;
  if (
    typeof value !== "string" ||
    value.length === 0 ||
    value.length > MAX_TIER_LENGTH ||
    !isWellFormedUtf8String(value) ||
    containsControlChar(value) ||
    containsAnchoredSecretPrefix(value) ||
    FORBIDDEN_KEYS.has(value)
  ) {
    throw new RangeError("Invalid entitlement tier.");
  }
  const clean = sanitizeForDisplay(value);
  if (clean === "" || clean !== value.trim()) {
    throw new RangeError("Invalid entitlement tier.");
  }
  return clean;
}

function validateOptionalFlags(value: unknown): readonly string[] | undefined {
  if (value === undefined) return undefined;
  if (!Array.isArray(value) || value.length > MAX_FLAGS_PER_RECORD) {
    throw new RangeError(`Entitlement flags must be an array of at most ${MAX_FLAGS_PER_RECORD} keys.`);
  }
  const unique: string[] = [];
  const seen = new Set<string>();
  for (const item of value) {
    if (!isValidEntitlementIdentifier(item)) {
      throw new RangeError("Invalid flag key in entitlement record.");
    }
    if (!seen.has(item)) {
      seen.add(item);
      unique.push(item);
    }
  }
  return Object.freeze(unique);
}

function validateTimestamp(value: unknown, label: string): number {
  if (
    typeof value !== "number" ||
    !Number.isSafeInteger(value) ||
    value <= 0 ||
    value > MAX_UNIX_TIMESTAMP_SECONDS
  ) {
    throw new RangeError(`${label} must be a positive Unix timestamp in seconds.`);
  }
  return value;
}

function cloneRecord(rec: PaymosEntitlementRecord): PaymosEntitlementRecord {
  return Object.freeze({
    subjectId: rec.subjectId,
    invoiceId: rec.invoiceId,
    ...(rec.orderId !== undefined ? { orderId: rec.orderId } : {}),
    ...(rec.clientId !== undefined ? { clientId: rec.clientId } : {}),
    ...(rec.projectId !== undefined ? { projectId: rec.projectId } : {}),
    status: rec.status,
    isTest: rec.isTest,
    environment: rec.environment,
    settled: rec.settled,
    ...(rec.currency !== undefined ? { currency: rec.currency } : {}),
    ...(rec.amount !== undefined ? { amount: rec.amount } : {}),
    ...(rec.network !== undefined ? { network: rec.network } : {}),
    ...(rec.tier !== undefined ? { tier: rec.tier } : {}),
    ...(rec.flags !== undefined ? { flags: Object.freeze([...rec.flags]) } : {}),
    ...(rec.lastEventId !== undefined ? { lastEventId: rec.lastEventId } : {}),
    updatedAt: rec.updatedAt,
    ...(rec.expiresAt !== undefined ? { expiresAt: rec.expiresAt } : {}),
  });
}

interface PartitionTables {
  readonly byInvoiceId: Map<string, PaymosEntitlementRecord>;
  readonly bySubjectId: Map<string, Set<string>>;
  readonly byOrderId: Map<string, Set<string>>;
  readonly byClientId: Map<string, Set<string>>;
}

function createPartitionTables(): PartitionTables {
  return {
    byInvoiceId: new Map(),
    bySubjectId: new Map(),
    byOrderId: new Map(),
    byClientId: new Map(),
  };
}

function addSecondaryIndex(map: Map<string, Set<string>>, key: string, invoiceId: string): void {
  let set = map.get(key);
  if (set === undefined) {
    set = new Set();
    map.set(key, set);
  }
  set.add(invoiceId);
}

function removeSecondaryIndex(map: Map<string, Set<string>>, key: string, invoiceId: string): void {
  const set = map.get(key);
  if (set === undefined) return;
  set.delete(invoiceId);
  if (set.size === 0) {
    map.delete(key);
  }
}

/**
 * Fail-closed expiration check for entitlement records.
 * Returns `false` only when `expiresAt === undefined` or when both `expiresAt` and
 * `nowSec` are valid positive safe integers with `nowSec < expiresAt`.
 * Malformed `expiresAt` (`NaN`, `Infinity`, non-integer, `<= 0`, non-number) fails closed (`true`).
 */
export function isEntitlementRecordExpired(expiresAt: unknown, nowSec: number): boolean {
  if (expiresAt === undefined) return false;
  if (
    typeof expiresAt !== "number" ||
    !Number.isSafeInteger(expiresAt) ||
    expiresAt <= 0 ||
    typeof nowSec !== "number" ||
    !Number.isSafeInteger(nowSec) ||
    nowSec <= 0
  ) {
    return true;
  }
  return nowSec >= expiresAt;
}

function selectBestRecord(
  records: readonly PaymosEntitlementRecord[],
  nowSec: number,
): PaymosEntitlementRecord | null {
  if (records.length === 0) return null;
  let best: PaymosEntitlementRecord | null = null;
  let bestActiveSettled = false;

  for (const rec of records) {
    const isExpired = isEntitlementRecordExpired(rec.expiresAt, nowSec);
    const activeSettled = rec.settled && !isExpired;
    if (best === null) {
      best = rec;
      bestActiveSettled = activeSettled;
      continue;
    }
    if (activeSettled && !bestActiveSettled) {
      best = rec;
      bestActiveSettled = true;
      continue;
    }
    if (activeSettled === bestActiveSettled && rec.updatedAt >= best.updatedAt) {
      best = rec;
    }
  }
  return best;
}

/**
 * Bounded, production-ready in-memory implementation of {@link PaymosEntitlementStore}.
 *
 * Enforces:
 * - Monotonic 9-state `PaymosInvoiceStatus` transitions
 * - Immutable `isTest` sandbox/live isolation with independently bounded live/test partitions
 * - Priority LRU eviction per partition (expired -> non-settled -> oldest active settled)
 * - Defensive frozen snapshots on every read and write
 */
export class InMemoryPaymosEntitlementStore implements PaymosEntitlementStore {
  private readonly maxEntries: number;
  private readonly nowSecondsFn: () => number;
  private readonly live: PartitionTables = createPartitionTables();
  private readonly test: PartitionTables = createPartitionTables();
  private readonly invoiceEnvRegistry = new Map<string, PaymosEnvironment>();

  constructor(options?: InMemoryPaymosEntitlementStoreOptions | null) {
    const opts = options && typeof options === "object" ? options : {};
    const maxEntries = opts.maxEntries ?? DEFAULT_MAX_ENTITLEMENT_ENTRIES;
    if (
      !Number.isSafeInteger(maxEntries) ||
      maxEntries < 1 ||
      maxEntries > MAX_ENTITLEMENT_STORE_CAPACITY
    ) {
      throw new RangeError(
        `maxEntries must be an integer between 1 and ${MAX_ENTITLEMENT_STORE_CAPACITY}.`,
      );
    }
    this.maxEntries = maxEntries;
    this.nowSecondsFn = opts.nowSeconds ?? (() => Math.floor(Date.now() / 1000));
  }

  get size(): number {
    return this.live.byInvoiceId.size + this.test.byInvoiceId.size;
  }

  private getPartition(env: PaymosEnvironment): PartitionTables {
    return env === "test" ? this.test : this.live;
  }

  private touchLru(part: PartitionTables, rec: PaymosEntitlementRecord): void {
    part.byInvoiceId.delete(rec.invoiceId);
    part.byInvoiceId.set(rec.invoiceId, rec);
  }

  private indexRecord(part: PartitionTables, rec: PaymosEntitlementRecord): void {
    part.byInvoiceId.set(rec.invoiceId, rec);
    addSecondaryIndex(part.bySubjectId, rec.subjectId, rec.invoiceId);
    if (rec.orderId !== undefined) {
      addSecondaryIndex(part.byOrderId, rec.orderId, rec.invoiceId);
    }
    if (rec.clientId !== undefined) {
      addSecondaryIndex(part.byClientId, rec.clientId, rec.invoiceId);
    }
  }

  private unindexRecord(part: PartitionTables, rec: PaymosEntitlementRecord): void {
    part.byInvoiceId.delete(rec.invoiceId);
    removeSecondaryIndex(part.bySubjectId, rec.subjectId, rec.invoiceId);
    if (rec.orderId !== undefined) {
      removeSecondaryIndex(part.byOrderId, rec.orderId, rec.invoiceId);
    }
    if (rec.clientId !== undefined) {
      removeSecondaryIndex(part.byClientId, rec.clientId, rec.invoiceId);
    }
  }

  private evictPartitionIfFull(part: PartitionTables, env: PaymosEnvironment, nowSec: number): void {
    while (part.byInvoiceId.size >= this.maxEntries) {
      let expiredVictim: PaymosEntitlementRecord | undefined;
      let nonSettledVictim: PaymosEntitlementRecord | undefined;
      let oldestVictim: PaymosEntitlementRecord | undefined;

      for (const rec of part.byInvoiceId.values()) {
        if (oldestVictim === undefined) oldestVictim = rec;
        if (isEntitlementRecordExpired(rec.expiresAt, nowSec)) {
          expiredVictim = rec;
          break;
        }
        if (nonSettledVictim === undefined && !rec.settled) {
          nonSettledVictim = rec;
        }
      }

      const victim = expiredVictim ?? nonSettledVictim ?? oldestVictim;
      if (victim === undefined) break;

      this.unindexRecord(part, victim);
      if (this.invoiceEnvRegistry.get(victim.invoiceId) === env) {
        this.invoiceEnvRegistry.delete(victim.invoiceId);
      }
    }
  }

  upsert(input: UpsertPaymosEntitlementInput): UpsertEntitlementResult {
    if (!input || typeof input !== "object" || Array.isArray(input)) {
      throw new TypeError("Entitlement upsert input must be an object.");
    }
    if (typeof input.isTest !== "boolean") {
      throw new RangeError("Entitlement isTest must be a strict boolean.");
    }
    if (!isPaymosInvoiceStatus(input.status)) {
      throw new RangeError("Entitlement status must be a canonical 9-state Paymos invoice status.");
    }
    if (!isValidEntitlementIdentifier(input.invoiceId)) {
      throw new RangeError("Invalid entitlement invoiceId.");
    }
    if (!isValidEntitlementIdentifier(input.subjectId)) {
      throw new RangeError("Invalid entitlement subjectId.");
    }

    const orderId = validateOptionalIdentifier(input.orderId, "orderId");
    const clientId = validateOptionalIdentifier(input.clientId, "clientId");
    const projectId = validateOptionalIdentifier(input.projectId, "projectId");
    const lastEventId = validateOptionalIdentifier(input.lastEventId, "lastEventId");
    const tier = validateOptionalTier(input.tier);
    const flags = validateOptionalFlags(input.flags);
    const updatedAt = validateTimestamp(input.updatedAt ?? this.nowSecondsFn(), "updatedAt");
    const expiresAt =
      input.expiresAt !== undefined ? validateTimestamp(input.expiresAt, "expiresAt") : undefined;

    let currency: string | undefined;
    if (input.currency !== undefined) {
      if (typeof input.currency !== "string") {
        throw new RangeError("Entitlement currency must be a string.");
      }
      const upper = input.currency.trim().toUpperCase();
      if (!isPaymosCurrency(upper)) {
        throw new RangeError("Unsupported Paymos currency in entitlement record.");
      }
      currency = upper;
    }

    let amount: string | undefined;
    if (input.amount !== undefined) {
      if (currency !== undefined) {
        const parsed = parseDecimalAmount(input.amount, currency);
        if (!parsed.valid) {
          throw new RangeError(parsed.message);
        }
        amount = parsed.amount;
      } else {
        if (typeof input.amount !== "string" || !/^(?:0|[1-9]\d{0,19})(?:\.\d{1,18})?$/.test(input.amount)) {
          throw new RangeError("Entitlement amount must be a canonical positive decimal string.");
        }
        amount = input.amount;
      }
    }

    let network: string | undefined;
    if (input.network !== undefined) {
      if (typeof input.network !== "string") {
        throw new RangeError("Entitlement network must be a string.");
      }
      const upper = input.network.trim().toUpperCase();
      if (!isPaymosDepositNetwork(upper)) {
        throw new RangeError("Unsupported Paymos deposit network in entitlement record.");
      }
      network = upper;
    }

    const env: PaymosEnvironment = input.isTest ? "test" : "live";
    const existingEnv = this.invoiceEnvRegistry.get(input.invoiceId);
    if (existingEnv !== undefined) {
      const existingPart = this.getPartition(existingEnv);
      const existing = existingPart.byInvoiceId.get(input.invoiceId)!;

      // Immutable isTest enforcement: sandbox and live records can NEVER flip environments.
      if (existing.isTest !== input.isTest) {
        return Object.freeze({
          applied: false,
          reason: "environment_mismatch",
          record: cloneRecord(existing),
        });
      }

      const isAllowedLateOverride =
        input.allowLateSettlementOverride === true &&
        existing.status === "expired" &&
        isPaymosSettledInvoiceStatus(input.status);

      // Monotonic 9-state transition enforcement (with explicit opt-in override only for expired -> paid/paid_over).
      if (!canTransitionInvoiceStatus(existing.status, input.status) && !isAllowedLateOverride) {
        return Object.freeze({
          applied: false,
          reason: "non_monotonic_transition",
          record: cloneRecord(existing),
        });
      }

      const isTerminalIdempotent =
        isPaymosTerminalInvoiceStatus(existing.status) && input.status === existing.status;
      const mergedSubjectId =
        isTerminalIdempotent ||
        (input.subjectId === existing.invoiceId && existing.subjectId !== existing.invoiceId)
          ? existing.subjectId
          : input.subjectId;
      const mergedTier = isTerminalIdempotent
        ? (existing.tier ?? tier)
        : (tier ?? existing.tier);
      const mergedFlags = isTerminalIdempotent
        ? (existing.flags ?? flags)
        : (flags ?? existing.flags);
      const mergedExpiresAt = isTerminalIdempotent
        ? (existing.expiresAt ?? expiresAt)
        : (expiresAt ?? existing.expiresAt);

      const merged: PaymosEntitlementRecord = Object.freeze({
        subjectId: mergedSubjectId,
        invoiceId: existing.invoiceId,
        ...(orderId !== undefined
          ? { orderId }
          : existing.orderId !== undefined
            ? { orderId: existing.orderId }
            : {}),
        ...(clientId !== undefined
          ? { clientId }
          : existing.clientId !== undefined
            ? { clientId: existing.clientId }
            : {}),
        ...(projectId !== undefined
          ? { projectId }
          : existing.projectId !== undefined
            ? { projectId: existing.projectId }
            : {}),
        status: input.status,
        isTest: existing.isTest,
        environment: existing.environment,
        settled: isPaymosSettledInvoiceStatus(input.status),
        ...(currency !== undefined
          ? { currency }
          : existing.currency !== undefined
            ? { currency: existing.currency }
            : {}),
        ...(amount !== undefined
          ? { amount }
          : existing.amount !== undefined
            ? { amount: existing.amount }
            : {}),
        ...(network !== undefined
          ? { network }
          : existing.network !== undefined
            ? { network: existing.network }
            : {}),
        ...(mergedTier !== undefined ? { tier: mergedTier } : {}),
        ...(mergedFlags !== undefined ? { flags: mergedFlags } : {}),
        ...(lastEventId !== undefined
          ? { lastEventId }
          : existing.lastEventId !== undefined
            ? { lastEventId: existing.lastEventId }
            : {}),
        updatedAt: Math.max(existing.updatedAt, updatedAt),
        ...(mergedExpiresAt !== undefined ? { expiresAt: mergedExpiresAt } : {}),
      });

      this.unindexRecord(existingPart, existing);
      this.indexRecord(existingPart, merged);

      return Object.freeze({
        applied: true,
        reason: "updated",
        record: cloneRecord(merged),
      });
    }

    const part = this.getPartition(env);
    this.evictPartitionIfFull(part, env, this.nowSecondsFn());

    const created: PaymosEntitlementRecord = Object.freeze({
      subjectId: input.subjectId,
      invoiceId: input.invoiceId,
      ...(orderId !== undefined ? { orderId } : {}),
      ...(clientId !== undefined ? { clientId } : {}),
      ...(projectId !== undefined ? { projectId } : {}),
      status: input.status,
      isTest: input.isTest,
      environment: env,
      settled: isPaymosSettledInvoiceStatus(input.status),
      ...(currency !== undefined ? { currency } : {}),
      ...(amount !== undefined ? { amount } : {}),
      ...(network !== undefined ? { network } : {}),
      ...(tier !== undefined ? { tier } : {}),
      ...(flags !== undefined ? { flags } : {}),
      ...(lastEventId !== undefined ? { lastEventId } : {}),
      updatedAt,
      ...(expiresAt !== undefined ? { expiresAt } : {}),
    });

    this.indexRecord(part, created);
    this.invoiceEnvRegistry.set(created.invoiceId, env);

    return Object.freeze({
      applied: true,
      reason: "inserted",
      record: cloneRecord(created),
    });
  }

  getByInvoiceId(
    invoiceId: string,
    environment?: PaymosEnvironment,
  ): PaymosEntitlementRecord | null {
    if (!isValidEntitlementIdentifier(invoiceId)) return null;
    if (environment === "live" || environment === "test") {
      const rec = this.getPartition(environment).byInvoiceId.get(invoiceId);
      return rec !== undefined ? cloneRecord(rec) : null;
    }
    const env = this.invoiceEnvRegistry.get(invoiceId);
    if (env === undefined) return null;
    const rec = this.getPartition(env).byInvoiceId.get(invoiceId);
    return rec !== undefined ? cloneRecord(rec) : null;
  }

  lookup(query: PaymosEntitlementLookupQuery): PaymosEntitlementRecord | null {
    if (!query || typeof query !== "object") return null;
    if (query.environment !== "live" && query.environment !== "test") return null;

    const part = this.getPartition(query.environment);
    const nowSec =
      typeof query.nowSeconds === "number" && Number.isSafeInteger(query.nowSeconds) && query.nowSeconds > 0
        ? query.nowSeconds
        : this.nowSecondsFn();

    // 1. Direct invoiceId lookup (highest specificity within the required environment).
    if (query.invoiceId !== undefined && isValidEntitlementIdentifier(query.invoiceId)) {
      const direct = part.byInvoiceId.get(query.invoiceId);
      if (direct !== undefined) {
        this.touchLru(part, direct);
        return cloneRecord(direct);
      }
    }

    // 2. Collect candidate records across orderId, clientId, and subjectId within the required environment ONLY.
    const candidateIds = new Set<string>();
    const collectFrom = (map: Map<string, Set<string>>, key: string | undefined): void => {
      if (key === undefined || !isValidEntitlementIdentifier(key)) return;
      const set = map.get(key);
      if (set === undefined) return;
      for (const id of set) candidateIds.add(id);
    };

    collectFrom(part.byOrderId, query.orderId);
    collectFrom(part.byClientId, query.clientId);
    collectFrom(part.bySubjectId, query.subjectId);
    // Also allow targetingKey (`subjectId`) to match records indexed under orderId, clientId, or invoiceId.
    if (query.subjectId !== undefined && isValidEntitlementIdentifier(query.subjectId)) {
      if (part.byInvoiceId.has(query.subjectId)) {
        candidateIds.add(query.subjectId);
      }
      collectFrom(part.byOrderId, query.subjectId);
      collectFrom(part.byClientId, query.subjectId);
    }

    if (candidateIds.size === 0) return null;

    const candidates: PaymosEntitlementRecord[] = [];
    for (const id of candidateIds) {
      const rec = part.byInvoiceId.get(id);
      if (rec !== undefined) candidates.push(rec);
    }
    const best = selectBestRecord(candidates, nowSec);
    if (best !== null) {
      this.touchLru(part, best);
      return cloneRecord(best);
    }
    return null;
  }

  clear(): void {
    this.live.byInvoiceId.clear();
    this.live.bySubjectId.clear();
    this.live.byOrderId.clear();
    this.live.byClientId.clear();
    this.test.byInvoiceId.clear();
    this.test.bySubjectId.clear();
    this.test.byOrderId.clear();
    this.test.byClientId.clear();
    this.invoiceEnvRegistry.clear();
  }
}

// ---------------------------------------------------------------------------
// Ownership-leased webhook deduplication store
// ---------------------------------------------------------------------------

export type DeduplicationAcquireResult =
  | { readonly status: "acquired"; readonly leaseToken: string }
  | { readonly status: "duplicate" }
  | { readonly status: "in_flight" }
  | { readonly status: "conflict" };

export interface PaymosDeduplicationStore {
  acquire(
    eventId: string,
    payloadSha256: string,
    nowSeconds: number,
    leaseTtlSeconds?: number,
  ): DeduplicationAcquireResult | Promise<DeduplicationAcquireResult>;
  commit(
    eventId: string,
    leaseToken: string,
    nowSeconds: number,
    retentionSeconds?: number,
  ): boolean | Promise<boolean>;
  release(eventId: string, leaseToken: string): boolean | Promise<boolean>;
}

export interface InMemoryPaymosDeduplicationStoreOptions {
  readonly maxEntries?: number | undefined;
  readonly defaultLeaseTtlSeconds?: number | undefined;
  readonly defaultRetentionSeconds?: number | undefined;
}

type DedupEntry =
  | {
      readonly state: "in_flight";
      readonly payloadSha256: string;
      readonly ownerToken: string;
      readonly leaseExpiresAt: number;
    }
  | {
      readonly state: "completed";
      readonly payloadSha256: string;
      readonly completedAt: number;
      readonly expiresAt: number;
    };

function constantTimeStringEqual(a: string, b: string): boolean {
  const bufA = Buffer.from(a, "utf8");
  const bufB = Buffer.from(b, "utf8");
  if (bufA.byteLength !== bufB.byteLength) return false;
  return timingSafeEqual(bufA, bufB);
}

/**
 * Thrown by {@link InMemoryPaymosDeduplicationStore.acquire} when all `maxEntries`
 * slots are occupied by active `in_flight` leases so the store fails closed rather
 * than evicting an active lease and allowing concurrent double-processing.
 */
export class PaymosDeduplicationCapacityError extends RangeError {
  readonly code = "deduplication_capacity_exceeded" as const;

  constructor(
    message = "Webhook deduplication store capacity exhausted by active in-flight leases.",
  ) {
    super(message);
    this.name = "PaymosDeduplicationCapacityError";
  }
}

/**
 * Bounded, ownership-leased in-memory webhook deduplication store.
 *
 * Prevents double-processing of concurrent webhook deliveries, detects payload
 * tampering on replayed `event_id`s (`status: "conflict"`), and uses cryptographic
 * random lease tokens so a stalled worker whose lease expired can NEVER commit or
 * release a newer worker's active lease.
 */
export class InMemoryPaymosDeduplicationStore implements PaymosDeduplicationStore {
  private readonly maxEntries: number;
  private readonly defaultLeaseTtlSeconds: number;
  private readonly defaultRetentionSeconds: number;
  private readonly entries = new Map<string, DedupEntry>();

  constructor(options?: InMemoryPaymosDeduplicationStoreOptions | null) {
    const opts = options && typeof options === "object" ? options : {};
    const maxEntries = opts.maxEntries ?? DEFAULT_MAX_DEDUP_ENTRIES;
    const leaseTtl = opts.defaultLeaseTtlSeconds ?? DEFAULT_DEDUP_LEASE_TTL_SECONDS;
    const retention = opts.defaultRetentionSeconds ?? DEFAULT_DEDUP_RETENTION_SECONDS;

    if (
      !Number.isSafeInteger(maxEntries) ||
      maxEntries < 1 ||
      maxEntries > MAX_ENTITLEMENT_STORE_CAPACITY
    ) {
      throw new RangeError(
        `maxEntries must be an integer between 1 and ${MAX_ENTITLEMENT_STORE_CAPACITY}.`,
      );
    }
    if (!Number.isSafeInteger(leaseTtl) || leaseTtl < 1 || leaseTtl > 3_600) {
      throw new RangeError("defaultLeaseTtlSeconds must be an integer between 1 and 3600.");
    }
    if (!Number.isSafeInteger(retention) || retention < 60 || retention > 31_536_000) {
      throw new RangeError("defaultRetentionSeconds must be an integer between 60 and 31536000.");
    }

    this.maxEntries = maxEntries;
    this.defaultLeaseTtlSeconds = leaseTtl;
    this.defaultRetentionSeconds = retention;
  }

  get size(): number {
    return this.entries.size;
  }

  private sweepExpired(nowSeconds: number): void {
    for (const [id, entry] of this.entries) {
      if (
        (entry.state === "completed" && nowSeconds >= entry.expiresAt) ||
        (entry.state === "in_flight" && nowSeconds >= entry.leaseExpiresAt)
      ) {
        this.entries.delete(id);
      }
    }
  }

  acquire(
    eventId: string,
    payloadSha256: string,
    nowSeconds: number,
    leaseTtlSeconds: number = this.defaultLeaseTtlSeconds,
  ): DeduplicationAcquireResult {
    if (!isValidEntitlementIdentifier(eventId)) {
      throw new RangeError("Invalid webhook eventId for deduplication.");
    }
    if (typeof payloadSha256 !== "string" || !LOWER_HEX_64_RE.test(payloadSha256)) {
      throw new RangeError("payloadSha256 must be a 64-char lowercase hex SHA-256 digest.");
    }
    validateTimestamp(nowSeconds, "nowSeconds");
    if (!Number.isSafeInteger(leaseTtlSeconds) || leaseTtlSeconds < 1 || leaseTtlSeconds > 3_600) {
      throw new RangeError("leaseTtlSeconds must be an integer between 1 and 3600.");
    }

    const existing = this.entries.get(eventId);
    if (existing !== undefined) {
      if (existing.state === "completed") {
        if (nowSeconds < existing.expiresAt) {
          return constantTimeStringEqual(existing.payloadSha256, payloadSha256)
            ? Object.freeze({ status: "duplicate" })
            : Object.freeze({ status: "conflict" });
        }
        this.entries.delete(eventId);
      } else {
        if (nowSeconds < existing.leaseExpiresAt) {
          return constantTimeStringEqual(existing.payloadSha256, payloadSha256)
            ? Object.freeze({ status: "in_flight" })
            : Object.freeze({ status: "conflict" });
        }
        // Lease expired — eligible for re-acquisition with a fresh owner token.
        this.entries.delete(eventId);
      }
    }

    if (this.entries.size >= this.maxEntries) {
      this.sweepExpired(nowSeconds);
      if (this.entries.size >= this.maxEntries) {
        for (const [id, entry] of this.entries) {
          if (entry.state === "completed") {
            this.entries.delete(id);
            if (this.entries.size < this.maxEntries) break;
          }
        }
      }
      if (this.entries.size >= this.maxEntries) {
        throw new PaymosDeduplicationCapacityError();
      }
    }

    const leaseToken = randomBytes(16).toString("hex");
    this.entries.set(eventId, {
      state: "in_flight",
      payloadSha256,
      ownerToken: leaseToken,
      leaseExpiresAt: nowSeconds + leaseTtlSeconds,
    });
    return Object.freeze({ status: "acquired", leaseToken });
  }

  commit(
    eventId: string,
    leaseToken: string,
    nowSeconds: number,
    retentionSeconds: number = this.defaultRetentionSeconds,
  ): boolean {
    if (typeof eventId !== "string" || typeof leaseToken !== "string" || leaseToken.length === 0) {
      return false;
    }
    validateTimestamp(nowSeconds, "nowSeconds");
    if (
      !Number.isSafeInteger(retentionSeconds) ||
      retentionSeconds < 60 ||
      retentionSeconds > 31_536_000
    ) {
      throw new RangeError("retentionSeconds must be an integer between 60 and 31536000.");
    }
    const existing = this.entries.get(eventId);
    if (existing === undefined || existing.state !== "in_flight") {
      return false;
    }
    if (nowSeconds >= existing.leaseExpiresAt) {
      return false;
    }
    if (!constantTimeStringEqual(existing.ownerToken, leaseToken)) {
      return false;
    }
    // Re-insert at tail so completed entries evict in oldest-completed FIFO order.
    this.entries.delete(eventId);
    this.entries.set(eventId, {
      state: "completed",
      payloadSha256: existing.payloadSha256,
      completedAt: nowSeconds,
      expiresAt: nowSeconds + retentionSeconds,
    });
    return true;
  }

  release(eventId: string, leaseToken: string): boolean {
    if (typeof eventId !== "string" || typeof leaseToken !== "string" || leaseToken.length === 0) {
      return false;
    }
    const existing = this.entries.get(eventId);
    if (existing === undefined || existing.state !== "in_flight") {
      return false;
    }
    if (!constantTimeStringEqual(existing.ownerToken, leaseToken)) {
      return false;
    }
    this.entries.delete(eventId);
    return true;
  }

  clear(): void {
    this.entries.clear();
  }
}
