# @paymos/openfeature-hook

Zero-runtime-dependency TypeScript (dual ESM + CJS) **OpenFeature Hook** and **Payment-Entitlement Provider** for [Paymos](https://paymos.io/) crypto payments — gating server-side feature flags directly on cryptographically verified Paymos invoice settlement webhooks with monotonic 9-state transitions and immutable live/sandbox (`is_test`) isolation.

> Compatible with `@openfeature/server-sdk` v1.x (`^1.13.0`) on Node.js `>= 20.0.0`. Zero third-party runtime dependencies (`dependencies: {}`).

## What's Included

- **`PaymosEntitlementHook`**: Implements the OpenFeature Server SDK `Hook` interface (`before`, `after`, `error`, `finally`).
  - `before()` reads `paymosInvoiceId` / `paymosOrderId` / `paymosClientId` / `targetingKey` from `EvaluationContext`, queries your `PaymosEntitlementStore`, and immutably returns an enriched `EvaluationContext` containing safe, verified Paymos attributes (`paymosPaid`, `paymosInvoiceStatus`, `paymosCurrency`, `paymosEnvironment`) without mutating the caller's object or attaching raw secrets, webhook payloads, or unredacted PII.
  - Neutralizes untrusted client-supplied `paymosPaid` claims by always overwriting Paymos entitlement attributes from verified store state.
  - `after()`, `error()`, and `finally()` emit structured `PaymosAuditEvent` telemetry scrubbed through the linear-time `O(N)` secret redactor and ECMA-48 ANSI/C1 control scrubber, with strict exception isolation so telemetry failures never break flag evaluation unless `failClosedOnTelemetryError: true` is opted in.
- **`PaymosEntitlementProvider`**: Implements the OpenFeature Server SDK `Provider` interface (`metadata`, `runsOn: "server"`, `initialize`, `onClose`, `resolveBooleanEvaluation`, `resolveStringEvaluation`, `resolveNumberEvaluation`, `resolveObjectEvaluation`).
  - Evaluates payment-gated boolean, string, number, and object feature flags directly against verified Paymos invoice settlements (`paid` / `paid_over` grant entitlement; `awaiting_client`, `awaiting_payment`, `confirming`, `underpaid_waiting`, `underpaid`, `expired`, and `cancelled` do not).
  - Enforces strict live vs sandbox (`is_test`) isolation: a sandbox (`is_test: true`) payment can never unlock a live (`is_test: false`) feature flag.
  - Returns standard OpenFeature `ErrorCode` values (`TARGETING_KEY_MISSING`, `INVALID_CONTEXT`, `TYPE_MISMATCH`, `FLAG_NOT_FOUND`, `PROVIDER_NOT_READY`) with safe `defaultValue` fallback.
- **`PaymosWebhookEntitlementIngestor`**: Verifies incoming Paymos webhooks (`X-Webhook-Signature` dual-secret branchless `crypto.timingSafeEqual`, strict HTTP framing precedence `405` -> `413` -> `415 Content-Encoding` -> `400` -> `415 Content-Type` -> `401` -> `400` strict RFC 8259 JSON, RFC 9457 `ProblemDetails`, and ownership-leased deduplication) and atomically updates `PaymosEntitlementStore`.
- **`InMemoryPaymosEntitlementStore` & `InMemoryPaymosDeduplicationStore`**: Bounded-capacity, environment-partitioned reference stores enforcing monotonic 9-state invoice status transitions and immutable `is_test` isolation.
- **Canonical Paymos API v1 Helpers**: `signPaymosRequest`, `verifyWebhookHttpRequest`, `verifyPaymosWebhook`, `parseStrictJsonObject`, `createProblemDetails`, `redactSecrets`, `sanitizeForDisplay`, and the canonical Paymos asset/network/currency catalog.
- **Ecosystem Asset**: Monochrome `currentColor` brand mark at `assets/paymos-monochrome.svg`.

## Installation

```bash
npm install @paymos/openfeature-hook @openfeature/server-sdk
```

`@openfeature/server-sdk` is an optional peer dependency (`^1.13.0`). You can also use the webhook verifier, request signer, entitlement store, and redactor standalone with zero runtime dependencies.

## Quick Start

### 1. Ingest Verified Paymos Webhooks & Evaluate Payment-Gated Flags

```ts
import { OpenFeature } from "@openfeature/server-sdk";
import {
  InMemoryPaymosEntitlementStore,
  PaymosEntitlementHook,
  PaymosEntitlementProvider,
  PaymosWebhookEntitlementIngestor,
} from "@paymos/openfeature-hook";

const store = new InMemoryPaymosEntitlementStore({ maxEntries: 50_000 });

// 1. Wire incoming Paymos webhook POST requests to the entitlement ingestor.
const ingestor = new PaymosWebhookEntitlementIngestor({
  secret: process.env.PAYMOS_WEBHOOK_SECRET,
  previousSecret: process.env.PAYMOS_WEBHOOK_PREVIOUS_SECRET,
  store,
});

// Inside your HTTP route handler (for example Express, Fastify, Hono, or node:http):
async function handlePaymosWebhook(req: {
  method: string;
  url: string;
  headers: Record<string, string | string[] | undefined>;
  rawBody: Uint8Array;
}) {
  const result = await ingestor.ingestHttpRequest(req);
  return result.response; // 200 OK JSON or RFC 9457 ProblemDetails
}

// 2. Register PaymosEntitlementProvider with OpenFeature Server SDK.
const provider = new PaymosEntitlementProvider({
  store,
  environment: "live", // Strict default: sandbox (is_test: true) never unlocks live flags
  flags: {
    "pro-analytics": {
      type: "boolean",
      paidValue: true,
      unpaidValue: false,
    },
    "workspace-plan": {
      type: "string",
      paidValue: "pro",
      unpaidValue: "free",
    },
    "api-rate-limit": {
      type: "number",
      paidValue: 1000,
      unpaidValue: 60,
    },
    "export-config": {
      type: "object",
      paidValue: { maxRows: 100_000, formats: ["csv", "parquet"] },
      unpaidValue: { maxRows: 500, formats: ["csv"] },
    },
  },
});

await OpenFeature.setProviderAndWait(provider);

// 3. Attach PaymosEntitlementHook for immutable context enrichment + redacted audit telemetry.
const client = OpenFeature.getClient("billing");
client.addHooks(
  new PaymosEntitlementHook({
    store,
    environment: "live",
    onAuditEvent(event) {
      console.info(JSON.stringify(event));
    },
  }),
);

// 4. Evaluate payment-gated flags per customer/order/invoice.
const hasPro = await client.getBooleanValue("pro-analytics", false, {
  targetingKey: "order-42",
});
```

### 2. Use `PaymosEntitlementHook` with Any Existing OpenFeature Provider

Already running `flagd`, LaunchDarkly, Split, or another OpenFeature provider? Attach `PaymosEntitlementHook` to enrich every evaluation context with verified `paymosPaid`, `paymosInvoiceStatus`, `paymosCurrency`, and `paymosEnvironment` targeting attributes before your provider evaluates rules:

```ts
import { OpenFeature } from "@openfeature/server-sdk";
import { PaymosEntitlementHook } from "@paymos/openfeature-hook";

OpenFeature.addHooks(
  new PaymosEntitlementHook({
    store,
    environment: "live",
  }),
);
```

Your existing provider rules can target `paymosPaid == true` and `paymosEnvironment == "live"` without coupling your flag engine to Paymos webhook cryptography.

## Paymos Protocol & Product Reference

- **Model:** Custodial crypto payment processor with unified double-entry merchant balances per asset and self-serve onboarding with no KYC/KYB gating Sandbox or Production at sign-up.
- **Single API Host:** `https://api.paymos.io` for both Production (`pk_live_*` / `rk_live_*`) and Sandbox (`pk_test_*` / `rk_test_*` + `/v1/sandbox/...` simulation routes).
- **Supported Assets:** 4 stablecoins (`USDT`, `USDC`, `USD1`, `DAI`, 2 invoice decimal places) and gold-backed `XAUT` (6 invoice decimal places).
- **Networks:** 13 mainnet deposit networks (`TRC20`, `ERC20`, `BEP20`, `POLYGON`, `ARBITRUM`, `OPTIMISM`, `BASE`, `TON`, `AVAX`, `SOL`, `NEAR`, `SUI`, `PLASMA`); 11 withdrawal and Payment Channel networks (`NEAR` and `SUI` are deposit-only).
- **Pricing Currencies:** 45 ISO 4217 fiat currencies (`0` decimals: `JPY`, `KRW`, `VND`, `CLP`; `3` decimals: `BHD`, `KWD`; `2` decimals: remaining 39) plus all 5 crypto assets.
- **Fees:** 1.0% standard incoming processing fee (configurable 0-100% payer pass-through; reduced down to 0.3% on request for high-volume merchants) and 0% Paymos withdrawal commission (disclosed subsidised network fee only).

## Documentation Links

- [Paymos Homepage](https://paymos.io/)
- [API Overview](https://paymos.io/docs/overview)
- [Server SDKs](https://paymos.io/docs/server-sdks)
- [Webhooks Guide](https://paymos.io/docs/webhooks)
- [Webhook Signature Verification](https://paymos.io/docs/webhooks/verify)
- [Sandbox Testing](https://paymos.io/docs/testing)
- [Error Codes (RFC 9457)](https://paymos.io/docs/errors/codes)

## License

MIT — Copyright (c) 2026 Paymos Labs. See [LICENSE](./LICENSE).
