# Security Policy

## Supported Versions

| Version | Supported |
| --- | --- |
| `1.x` | Yes |

## Security Architecture

`@paymos/openfeature-hook` is built with zero third-party runtime dependencies and strict fail-closed invariants:

- **Immutable sandbox/live entitlement isolation:** `InMemoryPaymosEntitlementStore`, `PaymosEntitlementHook`, and `PaymosEntitlementProvider` partition and enforce the Paymos `is_test` flag strictly. A sandbox (`is_test: true`) payment can never unlock a live (`is_test: false`) feature flag or overwrite a live entitlement record.
- **Monotonic 9-state invoice transitions:** Terminal invoice statuses (`paid`, `paid_over`, `underpaid`, `expired`, `cancelled`) never regress to open statuses (`awaiting_client`, `awaiting_payment`, `confirming`, `underpaid_waiting`), preventing out-of-order or replayed webhook downgrades.
- **Constant-time webhook verification & strict HTTP framing:** `verifyWebhookHttpRequest` enforces exact HTTP framing precedence (`405` -> `413` -> `415 Content-Encoding` -> `400` -> `415 Content-Type` -> `401` -> `400` strict RFC 8259 JSON), branchless `crypto.timingSafeEqual` across all `(secret, v1)` pairs with dual-secret rotation and a non-prefixed constant-work dummy HMAC key, RFC 9457 `ProblemDetails` error envelopes, and ownership-leased deduplication.
- **Immutable context enrichment & `O(N)` telemetry redaction:** `PaymosEntitlementHook` never mutates caller evaluation contexts, never attaches secrets, raw webhook payloads, or unredacted PII to `EvaluationContext`, and scrubs every audit telemetry field through the linear-time `O(N)` secret redactor and ANSI/C1 control scrubber.

## Reporting a Vulnerability

Please report suspected security vulnerabilities privately to **security@paymos.io** (do not open public GitHub issues for undisclosed vulnerabilities). Include reproduction steps, affected version, and impact details.

For official Paymos integration documentation, see [https://paymos.io/docs/webhooks/verify](https://paymos.io/docs/webhooks/verify) and [https://paymos.io/docs/server-sdks](https://paymos.io/docs/server-sdks).
