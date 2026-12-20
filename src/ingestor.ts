/**
 * Paymos webhook-to-entitlement ingestor combining:
 * 1. Strict HTTP framing & branchless constant-time `X-Webhook-Signature` verification
 *    (`405` -> `413` -> `415 CE` -> `400` -> `415 CT` -> `401` -> `400` strict RFC 8259 JSON),
 * 2. Ownership-leased webhook deduplication (`PaymosDeduplicationStore`),
 * 3. Atomic monotonic 9-state & immutable `is_test` updates into `PaymosEntitlementStore`,
 * 4. RFC 9457 `ProblemDetails` error responses with zero internal exception leakage.
 */

import {
  isPaymosCurrency,
  isPaymosDepositNetwork,
  isPaymosInvoiceStatus,
  isPaymosInvoiceWebhookEventType,
  parseDecimalAmount,
  type PaymosInvoiceStatus,
  type PaymosInvoiceWebhookEventType,
} from "./catalog.js";
import {
  DEFAULT_DEDUP_LEASE_TTL_SECONDS,
  DEFAULT_DEDUP_RETENTION_SECONDS,
  InMemoryPaymosDeduplicationStore,
  isValidEntitlementIdentifier,
  PaymosDeduplicationCapacityError,
  type PaymosDeduplicationStore,
  type PaymosEntitlementRecord,
  type PaymosEntitlementStore,
} from "./entitlement-store.js";
import {
  buildProblemDetailsHttpResponse,
  HARDENED_JSON_HEADERS,
  type ProblemDetailsHttpResponse,
} from "./json.js";
import {
  verifyWebhookHttpRequest,
  type PaymosWebhookEvent,
  type WebhookHeadersInput,
} from "./webhook.js";

export interface PaymosWebhookEntitlementIngestorOptions {
  readonly secret: string | readonly string[] | null | undefined;
  readonly previousSecret?: string | null | undefined;
  readonly store: PaymosEntitlementStore;
  readonly deduplicationStore?: PaymosDeduplicationStore | undefined;
  readonly toleranceSeconds?: number | undefined;
  readonly maxBodyBytes?: number | undefined;
  readonly leaseTtlSeconds?: number | undefined;
  readonly retentionSeconds?: number | undefined;
  readonly strictEventType?: boolean | undefined;
  readonly requireJsonContentType?: boolean | undefined;
  readonly allowLatePaymentGrant?: boolean | undefined;
  readonly instance?: string | undefined;
  readonly nowSeconds?: (() => number) | undefined;
  readonly resolveSubject?: ((event: PaymosWebhookEvent) => string | undefined) | undefined;
  readonly resolveTier?: ((event: PaymosWebhookEvent) => string | undefined) | undefined;
  readonly resolveFlags?: ((event: PaymosWebhookEvent) => readonly string[] | undefined) | undefined;
  readonly resolveExpiresAt?: ((event: PaymosWebhookEvent) => number | undefined) | undefined;
}

export interface IngestWebhookHttpRequestInput {
  readonly method?: string | undefined;
  readonly url?: string | undefined;
  readonly headers: WebhookHeadersInput | null;
  readonly rawBody: string | Uint8Array;
  readonly nowSeconds?: number | undefined;
  readonly instance?: string | undefined;
}

export type IngestWebhookAction =
  | "applied"
  | "duplicate"
  | "ignored_non_invoice_event"
  | "ignored_non_monotonic"
  | "ignored_late_payment";

export interface IngestSuccessHttpResponse {
  readonly status: 200;
  readonly headers: Readonly<Record<string, string>>;
  readonly body: string;
}

export type IngestWebhookHttpResult =
  | {
      readonly ok: true;
      readonly action: IngestWebhookAction;
      readonly eventId: string;
      readonly eventType: string;
      readonly record?: PaymosEntitlementRecord | undefined;
      readonly response: IngestSuccessHttpResponse;
    }
  | {
      readonly ok: false;
      readonly response: ProblemDetailsHttpResponse;
    };

const EVENT_TYPE_EXPECTED_STATUS: Readonly<
  Partial<Record<PaymosInvoiceWebhookEventType, PaymosInvoiceStatus>>
> = Object.freeze({
  "invoice.awaiting_payment": "awaiting_payment",
  "invoice.confirming": "confirming",
  "invoice.underpaid_waiting": "underpaid_waiting",
  "invoice.paid": "paid",
  "invoice.paid_over": "paid_over",
  "invoice.underpaid": "underpaid",
  "invoice.expired": "expired",
  "invoice.cancelled": "cancelled",
});

function isPlainRecord(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function getOwn(obj: Record<string, unknown>, key: string): unknown {
  return Object.prototype.hasOwnProperty.call(obj, key) ? obj[key] : undefined;
}

function pickValidId(...candidates: unknown[]): string | undefined {
  for (const candidate of candidates) {
    if (isValidEntitlementIdentifier(candidate)) return candidate;
  }
  return undefined;
}

function pickValidCurrency(...candidates: unknown[]): string | undefined {
  for (const candidate of candidates) {
    if (typeof candidate !== "string") continue;
    const upper = candidate.trim().toUpperCase();
    if (isPaymosCurrency(upper)) return upper;
  }
  return undefined;
}

function pickValidNetwork(...candidates: unknown[]): string | undefined {
  for (const candidate of candidates) {
    if (typeof candidate !== "string") continue;
    const upper = candidate.trim().toUpperCase();
    if (isPaymosDepositNetwork(upper)) return upper;
  }
  return undefined;
}

function pickValidAmount(currency: string | undefined, ...candidates: unknown[]): string | undefined {
  for (const candidate of candidates) {
    if (typeof candidate !== "string") continue;
    if (currency !== undefined) {
      const parsed = parseDecimalAmount(candidate, currency);
      if (parsed.valid) return parsed.amount;
    } else if (/^(?:0|[1-9]\d{0,19})(?:\.\d{1,18})?$/.test(candidate)) {
      return candidate;
    }
  }
  return undefined;
}

function buildOkResponse(payload: Record<string, unknown>): IngestSuccessHttpResponse {
  return Object.freeze({
    status: 200 as const,
    headers: HARDENED_JSON_HEADERS,
    body: JSON.stringify(payload),
  });
}

/**
 * Verifies incoming Paymos webhooks and atomically updates a {@link PaymosEntitlementStore}
 * with ownership-leased deduplication, monotonic 9-state invoice transitions, and immutable
 * `is_test` live/sandbox isolation.
 */
export class PaymosWebhookEntitlementIngestor {
  private readonly secret: string | readonly string[] | null | undefined;
  private readonly previousSecret: string | null | undefined;
  private readonly store: PaymosEntitlementStore;
  private readonly dedup: PaymosDeduplicationStore;
  private readonly toleranceSeconds: number | undefined;
  private readonly maxBodyBytes: number | undefined;
  private readonly leaseTtlSeconds: number;
  private readonly retentionSeconds: number;
  private readonly strictEventType: boolean | undefined;
  private readonly requireJsonContentType: boolean | undefined;
  private readonly allowLatePaymentGrant: boolean;
  private readonly defaultInstance: string | undefined;
  private readonly nowSecondsFn: () => number;
  private readonly resolveSubject: ((event: PaymosWebhookEvent) => string | undefined) | undefined;
  private readonly resolveTier: ((event: PaymosWebhookEvent) => string | undefined) | undefined;
  private readonly resolveFlags:
    | ((event: PaymosWebhookEvent) => readonly string[] | undefined)
    | undefined;
  private readonly resolveExpiresAt: ((event: PaymosWebhookEvent) => number | undefined) | undefined;

  constructor(options: PaymosWebhookEntitlementIngestorOptions) {
    if (!options || typeof options !== "object" || !options.store) {
      throw new TypeError("PaymosWebhookEntitlementIngestor requires a store option.");
    }
    this.secret = options.secret;
    this.previousSecret = options.previousSecret;
    this.store = options.store;
    this.dedup = options.deduplicationStore ?? new InMemoryPaymosDeduplicationStore();
    this.toleranceSeconds = options.toleranceSeconds;
    this.maxBodyBytes = options.maxBodyBytes;
    this.leaseTtlSeconds = options.leaseTtlSeconds ?? DEFAULT_DEDUP_LEASE_TTL_SECONDS;
    this.retentionSeconds = options.retentionSeconds ?? DEFAULT_DEDUP_RETENTION_SECONDS;
    this.strictEventType = options.strictEventType;
    this.requireJsonContentType = options.requireJsonContentType;
    this.allowLatePaymentGrant = options.allowLatePaymentGrant === true;
    this.defaultInstance = options.instance;
    this.nowSecondsFn = options.nowSeconds ?? (() => Math.floor(Date.now() / 1000));
    this.resolveSubject = options.resolveSubject;
    this.resolveTier = options.resolveTier;
    this.resolveFlags = options.resolveFlags;
    this.resolveExpiresAt = options.resolveExpiresAt;
  }

  async ingestHttpRequest(req: IngestWebhookHttpRequestInput): Promise<IngestWebhookHttpResult> {
    const instance = req?.instance ?? this.defaultInstance;
    const nowSec = req?.nowSeconds ?? this.nowSecondsFn();

    // 1. Strict HTTP framing + dual-secret constant-time HMAC verification + strict RFC 8259 JSON.
    const verified = verifyWebhookHttpRequest({
      method: req?.method,
      url: req?.url,
      headers: req?.headers,
      rawBody: req?.rawBody,
      secret: this.secret,
      previousSecret: this.previousSecret,
      nowSeconds: nowSec,
      toleranceSeconds: this.toleranceSeconds,
      maxBodyBytes: this.maxBodyBytes,
      strictEventType: this.strictEventType,
      requireJsonContentType: this.requireJsonContentType,
      instance,
    });

    if (!verified.ok) {
      return Object.freeze({ ok: false, response: verified.response });
    }

    const { event, payloadSha256 } = verified;

    // Validate event_id against entitlement/dedup identifier rules before acquiring a lease
    // so invalid or secret-prefixed event_ids always return 400 (never 500 deduplication_error).
    if (!isValidEntitlementIdentifier(event.event_id)) {
      return Object.freeze({
        ok: false,
        response: buildProblemDetailsHttpResponse({
          status: 400,
          code: "invalid_webhook_event",
          title: "Bad Request",
          detail: "Webhook payload contains an invalid event_id.",
          instance,
        }),
      });
    }

    // 2. Ownership-leased deduplication.
    let leaseToken: string;
    try {
      const lease = await this.dedup.acquire(
        event.event_id,
        payloadSha256,
        nowSec,
        this.leaseTtlSeconds,
      );
      if (lease.status === "duplicate") {
        return Object.freeze({
          ok: true,
          action: "duplicate",
          eventId: event.event_id,
          eventType: event.event_type,
          response: buildOkResponse({
            ok: true,
            action: "duplicate",
            event_id: event.event_id,
          }),
        });
      }
      if (lease.status === "conflict") {
        return Object.freeze({
          ok: false,
          response: buildProblemDetailsHttpResponse({
            status: 409,
            code: "event_payload_conflict",
            title: "Conflict",
            detail: "Webhook event_id was already seen with a different payload digest.",
            instance,
          }),
        });
      }
      if (lease.status === "in_flight") {
        return Object.freeze({
          ok: false,
          response: buildProblemDetailsHttpResponse({
            status: 409,
            code: "event_in_flight",
            title: "Conflict",
            detail: "Webhook event_id is currently being processed by another worker.",
            instance,
          }),
        });
      }
      leaseToken = lease.leaseToken;
    } catch (err) {
      if (err instanceof PaymosDeduplicationCapacityError) {
        return Object.freeze({
          ok: false,
          response: buildProblemDetailsHttpResponse({
            status: 503,
            code: "service_unavailable",
            title: "Service Unavailable",
            detail: "Webhook deduplication capacity is temporarily exhausted by active in-flight events.",
            instance,
          }),
        });
      }
      return Object.freeze({
        ok: false,
        response: buildProblemDetailsHttpResponse({
          status: 500,
          code: "deduplication_error",
          title: "Internal Server Error",
          detail: "Webhook deduplication store failed.",
          instance,
        }),
      });
    }

    // 3. Process verified event under ownership lease.
    try {
      if (!isPaymosInvoiceWebhookEventType(event.event_type)) {
        const committed = await this.dedup.commit(
          event.event_id,
          leaseToken,
          nowSec,
          this.retentionSeconds,
        );
        if (!committed) {
          return Object.freeze({
            ok: false,
            response: buildProblemDetailsHttpResponse({
              status: 409,
              code: "lease_lost",
              title: "Conflict",
              detail: "Webhook deduplication lease expired before completion.",
              instance,
            }),
          });
        }
        return Object.freeze({
          ok: true,
          action: "ignored_non_invoice_event",
          eventId: event.event_id,
          eventType: event.event_type,
          response: buildOkResponse({
            ok: true,
            action: "ignored_non_invoice_event",
            event_id: event.event_id,
            event_type: event.event_type,
          }),
        });
      }

      const data = event.data;
      if (!isPlainRecord(data)) {
        await this.dedup.release(event.event_id, leaseToken);
        return Object.freeze({
          ok: false,
          response: buildProblemDetailsHttpResponse({
            status: 400,
            code: "invalid_invoice_payload",
            title: "Bad Request",
            detail: "Invoice webhook data must be a JSON object.",
            instance,
          }),
        });
      }

      const invoiceId = getOwn(data, "invoice_id");
      const isTest = getOwn(data, "is_test");
      const rawStatus = getOwn(data, "status");

      if (!isValidEntitlementIdentifier(invoiceId)) {
        await this.dedup.release(event.event_id, leaseToken);
        return Object.freeze({
          ok: false,
          response: buildProblemDetailsHttpResponse({
            status: 400,
            code: "invalid_invoice_payload",
            title: "Bad Request",
            detail: "Invoice webhook data is missing a valid invoice_id.",
            instance,
          }),
        });
      }

      // Fail closed if is_test is missing or non-boolean — NEVER default ambiguous events to live!
      if (typeof isTest !== "boolean") {
        await this.dedup.release(event.event_id, leaseToken);
        return Object.freeze({
          ok: false,
          response: buildProblemDetailsHttpResponse({
            status: 400,
            code: "invalid_invoice_payload",
            title: "Bad Request",
            detail: "Invoice webhook data must specify a strict boolean is_test field.",
            instance,
          }),
        });
      }

      if (!isPaymosInvoiceStatus(rawStatus)) {
        await this.dedup.release(event.event_id, leaseToken);
        return Object.freeze({
          ok: false,
          response: buildProblemDetailsHttpResponse({
            status: 400,
            code: "invalid_invoice_payload",
            title: "Bad Request",
            detail: "Invoice webhook data contains an unrecognized invoice status.",
            instance,
          }),
        });
      }

      const expectedStatus = EVENT_TYPE_EXPECTED_STATUS[event.event_type];
      if (expectedStatus !== undefined && rawStatus !== expectedStatus) {
        await this.dedup.release(event.event_id, leaseToken);
        return Object.freeze({
          ok: false,
          response: buildProblemDetailsHttpResponse({
            status: 400,
            code: "status_event_mismatch",
            title: "Bad Request",
            detail: "Invoice webhook data.status does not match event_type.",
            instance,
          }),
        });
      }

      // Fail-closed handling for invoice.paid_late unless explicitly opted in.
      if (event.event_type === "invoice.paid_late") {
        if (!this.allowLatePaymentGrant) {
          const committed = await this.dedup.commit(
            event.event_id,
            leaseToken,
            nowSec,
            this.retentionSeconds,
          );
          if (!committed) {
            return Object.freeze({
              ok: false,
              response: buildProblemDetailsHttpResponse({
                status: 409,
                code: "lease_lost",
                title: "Conflict",
                detail: "Webhook deduplication lease expired before completion.",
                instance,
              }),
            });
          }
          return Object.freeze({
            ok: true,
            action: "ignored_late_payment",
            eventId: event.event_id,
            eventType: event.event_type,
            response: buildOkResponse({
              ok: true,
              action: "ignored_late_payment",
              event_id: event.event_id,
              invoice_id: invoiceId,
            }),
          });
        }
        if (rawStatus !== "paid" && rawStatus !== "paid_over") {
          await this.dedup.release(event.event_id, leaseToken);
          return Object.freeze({
            ok: false,
            response: buildProblemDetailsHttpResponse({
              status: 400,
              code: "status_event_mismatch",
              title: "Bad Request",
              detail: 'invoice.paid_late webhook data.status must be "paid" or "paid_over".',
              instance,
            }),
          });
        }
      }

      const orderObj = getOwn(data, "order");
      const paymentObj = getOwn(data, "payment");
      const orderRec = isPlainRecord(orderObj) ? orderObj : undefined;
      const paymentRec = isPlainRecord(paymentObj) ? paymentObj : undefined;

      const orderId = pickValidId(
        orderRec ? getOwn(orderRec, "external_id") : undefined,
        getOwn(data, "external_order_id"),
        getOwn(data, "order_id"),
      );
      const clientId = pickValidId(getOwn(data, "client_id"), getOwn(data, "customer_id"));
      const projectId = pickValidId(getOwn(data, "project_id"));
      const currency = pickValidCurrency(
        paymentRec ? getOwn(paymentRec, "currency") : undefined,
        orderRec ? getOwn(orderRec, "currency") : undefined,
        getOwn(data, "currency"),
      );
      const network = pickValidNetwork(
        paymentRec ? getOwn(paymentRec, "network") : undefined,
        getOwn(data, "network"),
      );
      const amount = pickValidAmount(
        currency,
        paymentRec ? getOwn(paymentRec, "expected") : undefined,
        orderRec ? getOwn(orderRec, "amount") : undefined,
        getOwn(data, "amount"),
      );

      const customSubject = this.resolveSubject?.(event);
      const subjectId = pickValidId(customSubject, orderId, clientId, invoiceId) ?? invoiceId;
      const tier = this.resolveTier?.(event);
      const flags = this.resolveFlags?.(event);
      const expiresAt = this.resolveExpiresAt?.(event);

      const upsertRes = await this.store.upsert({
        subjectId,
        invoiceId,
        orderId,
        clientId,
        projectId,
        status: rawStatus,
        isTest,
        currency,
        amount,
        network,
        tier,
        flags,
        lastEventId: event.event_id,
        updatedAt: event.occurred_at,
        expiresAt,
        ...(event.event_type === "invoice.paid_late" && this.allowLatePaymentGrant
          ? { allowLateSettlementOverride: true }
          : {}),
      });

      if (!upsertRes.applied) {
        if (upsertRes.reason === "environment_mismatch") {
          await this.dedup.release(event.event_id, leaseToken);
          return Object.freeze({
            ok: false,
            response: buildProblemDetailsHttpResponse({
              status: 409,
              code: "environment_mismatch",
              title: "Conflict",
              detail: "Invoice is_test environment cannot change after initial ingestion.",
              instance,
            }),
          });
        }

        // Non-monotonic out-of-order transition: commit dedup so stale event is not retried endlessly.
        const committed = await this.dedup.commit(
          event.event_id,
          leaseToken,
          nowSec,
          this.retentionSeconds,
        );
        if (!committed) {
          return Object.freeze({
            ok: false,
            response: buildProblemDetailsHttpResponse({
              status: 409,
              code: "lease_lost",
              title: "Conflict",
              detail: "Webhook deduplication lease expired before completion.",
              instance,
            }),
          });
        }
        return Object.freeze({
          ok: true,
          action: "ignored_non_monotonic",
          eventId: event.event_id,
          eventType: event.event_type,
          record: upsertRes.record,
          response: buildOkResponse({
            ok: true,
            action: "ignored_non_monotonic",
            event_id: event.event_id,
            invoice_id: upsertRes.record.invoiceId,
            status: upsertRes.record.status,
            environment: upsertRes.record.environment,
          }),
        });
      }

      const committed = await this.dedup.commit(
        event.event_id,
        leaseToken,
        nowSec,
        this.retentionSeconds,
      );
      if (!committed) {
        return Object.freeze({
          ok: false,
          response: buildProblemDetailsHttpResponse({
            status: 409,
            code: "lease_lost",
            title: "Conflict",
            detail: "Webhook deduplication lease expired before completion.",
            instance,
          }),
        });
      }

      return Object.freeze({
        ok: true,
        action: "applied",
        eventId: event.event_id,
        eventType: event.event_type,
        record: upsertRes.record,
        response: buildOkResponse({
          ok: true,
          action: "applied",
          event_id: event.event_id,
          invoice_id: upsertRes.record.invoiceId,
          status: upsertRes.record.status,
          settled: upsertRes.record.settled,
          environment: upsertRes.record.environment,
        }),
      });
    } catch {
      try {
        await this.dedup.release(event.event_id, leaseToken);
      } catch {
        // Best-effort lease release; never mask RFC 9457 error response.
      }
      return Object.freeze({
        ok: false,
        response: buildProblemDetailsHttpResponse({
          status: 500,
          code: "entitlement_ingestion_failed",
          title: "Internal Server Error",
          detail: "Failed to persist Paymos webhook entitlement update.",
          instance,
        }),
      });
    }
  }
}
