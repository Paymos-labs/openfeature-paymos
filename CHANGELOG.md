# Changelog

All notable changes to `@paymos/openfeature-hook` will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [1.0.1] - 2027-01-01

- fix(plugins): add missing CIs, restore 4 PyPI auto-triggers, harden 21 lockfile-less JS/TS workflows

## [1.0.0] - 2026-12-20

### Added
- `PaymosEntitlementHook`: OpenFeature Server SDK `Hook` (`before`, `after`, `error`, `finally`) that immutably enriches `EvaluationContext` with verified Paymos entitlement attributes (`paymosPaid`, `paymosInvoiceStatus`, `paymosCurrency`, `paymosEnvironment`) and emits linear-time redacted structured audit telemetry with exception isolation.
- `PaymosEntitlementProvider`: OpenFeature Server SDK `Provider` (`metadata`, `runsOn: "server"`, `initialize`, `onClose`, `resolveBooleanEvaluation`, `resolveStringEvaluation`, `resolveNumberEvaluation`, `resolveObjectEvaluation`) supporting boolean, string, number, and object payment-gated flags with strict `is_test` live/sandbox isolation and standard OpenFeature error codes (`TARGETING_KEY_MISSING`, `INVALID_CONTEXT`, `TYPE_MISMATCH`, `FLAG_NOT_FOUND`, `PROVIDER_NOT_READY`).
- `InMemoryPaymosEntitlementStore` & `InMemoryPaymosDeduplicationStore`: bounded-memory stores enforcing monotonic 9-state Paymos invoice status transitions, immutable `is_test` partitioning, and ownership-leased webhook deduplication.
- `PaymosWebhookEntitlementIngestor`: verifies incoming Paymos webhooks (`X-Webhook-Signature` dual-secret branchless `timingSafeEqual`, strict HTTP framing precedence, RFC 9457 `ProblemDetails`) and atomically updates entitlement state.
- Hardened core modules (`catalog`, `json`, `redactor`, `signer`, `webhook`) with full 20/20 `sdk-conformance` contract verification, dual ESM + CJS builds, and zero third-party runtime dependencies.
- Monochrome `currentColor` SVG brand mark (`assets/paymos-monochrome.svg`) for OpenFeature ecosystem listings.
