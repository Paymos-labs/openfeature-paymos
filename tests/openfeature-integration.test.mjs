import assert from "node:assert/strict";
import test from "node:test";

import { ErrorCode, InMemoryProvider, OpenFeature } from "@openfeature/server-sdk";

import {
  buildPaymosWebhookSignatureHeader,
  InMemoryPaymosDeduplicationStore,
  InMemoryPaymosEntitlementStore,
  PaymosDeduplicationCapacityError,
  PaymosEntitlementHook,
  PaymosEntitlementProvider,
  PaymosWebhookEntitlementIngestor,
} from "../dist/esm/index.js";

const WEBHOOK_SECRET = "whsec_openfeature_live_primary_1";
const NOW = 1_700_000_000;

function makeSignedWebhookRequest(payload, { secret = WEBHOOK_SECRET, timestamp = NOW } = {}) {
  const rawBody = JSON.stringify(payload);
  const sigHeader = buildPaymosWebhookSignatureHeader({
    secret,
    timestamp,
    rawBody,
  });
  return {
    method: "POST",
    url: "/webhooks/paymos",
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "X-Webhook-Signature": sigHeader,
    },
    rawBody,
    nowSeconds: timestamp,
  };
}

test("OpenFeature real server-sdk end-to-end: webhook -> store -> PaymosEntitlementProvider + PaymosEntitlementHook", async () => {
  const store = new InMemoryPaymosEntitlementStore({ nowSeconds: () => NOW });
  const ingestor = new PaymosWebhookEntitlementIngestor({
    secret: WEBHOOK_SECRET,
    store,
    nowSeconds: () => NOW,
  });

  const auditEvents = [];
  const provider = new PaymosEntitlementProvider({
    store,
    environment: "live",
    nowSeconds: () => NOW,
    flags: {
      "pro-feature": { type: "boolean", paidValue: true, unpaidValue: false },
      "plan-name": { type: "string", paidValue: "pro", unpaidValue: "free" },
      "rate-limit": { type: "number", paidValue: 5000, unpaidValue: 60 },
      "export-limits": {
        type: "object",
        paidValue: { maxRows: 100000, parquet: true },
        unpaidValue: { maxRows: 500, parquet: false },
      },
      "disabled-flag": {
        type: "boolean",
        paidValue: true,
        unpaidValue: false,
        disabled: true,
      },
    },
  });

  const domain = "paymos-e2e-live";
  await OpenFeature.setProviderAndWait(domain, provider);
  const client = OpenFeature.getClient(domain);
  client.addHooks(
    new PaymosEntitlementHook({
      store,
      environment: "live",
      nowSeconds: () => NOW,
      onAuditEvent: (evt) => {
        auditEvents.push(evt);
      },
    }),
  );

  // 1. Before payment: unpaid defaults
  assert.equal(await client.getBooleanValue("pro-feature", false, { targetingKey: "order-100" }), false);
  assert.equal(await client.getStringValue("plan-name", "fallback", { targetingKey: "order-100" }), "free");
  assert.equal(await client.getNumberValue("rate-limit", 10, { targetingKey: "order-100" }), 60);
  assert.deepEqual(
    await client.getObjectValue("export-limits", { maxRows: 1, parquet: false }, { targetingKey: "order-100" }),
    { maxRows: 500, parquet: false },
  );

  // 2. Confirming webhook MUST NOT grant entitlement
  const confirmingRes = await ingestor.ingestHttpRequest(
    makeSignedWebhookRequest({
      event_id: "evt_order_100_confirming",
      event_type: "invoice.confirming",
      version: 1,
      occurred_at: NOW,
      data: {
        invoice_id: "inv_order_100",
        status: "confirming",
        is_test: false,
        order: { external_id: "order-100", amount: "49.00", currency: "USD" },
        payment: { network: "TON", currency: "USDT", expected: "49.00" },
      },
    }),
  );
  assert.equal(confirmingRes.ok, true);
  assert.equal(
    await client.getBooleanValue("pro-feature", false, { targetingKey: "order-100" }),
    false,
  );

  // 3. Settled live invoice.paid webhook unlocks all 4 flag types!
  const paidRes = await ingestor.ingestHttpRequest(
    makeSignedWebhookRequest({
      event_id: "evt_order_100_paid",
      event_type: "invoice.paid",
      version: 1,
      occurred_at: NOW + 5,
      data: {
        invoice_id: "inv_order_100",
        status: "paid",
        is_test: false,
        order: { external_id: "order-100", amount: "49.00", currency: "USD" },
        payment: { network: "TON", currency: "USDT", expected: "49.00" },
      },
    }),
  );
  assert.equal(paidRes.ok, true);
  if (paidRes.ok) {
    assert.equal(paidRes.action, "applied");
    assert.equal(paidRes.record?.settled, true);
  }

  const boolDetails = await client.getBooleanDetails("pro-feature", false, {
    targetingKey: "order-100",
  });
  assert.equal(boolDetails.value, true);
  assert.equal(boolDetails.variant, "paid");
  assert.equal(boolDetails.reason, "TARGETING_MATCH");
  assert.equal(boolDetails.flagMetadata.paymosPaid, true);
  assert.equal(boolDetails.flagMetadata.paymosInvoiceStatus, "paid");
  assert.equal(boolDetails.flagMetadata.paymosEnvironment, "live");

  assert.equal(await client.getStringValue("plan-name", "fallback", { targetingKey: "order-100" }), "pro");
  assert.equal(await client.getNumberValue("rate-limit", 10, { targetingKey: "order-100" }), 5000);
  assert.deepEqual(
    await client.getObjectValue("export-limits", { maxRows: 1, parquet: false }, { targetingKey: "order-100" }),
    { maxRows: 100000, parquet: true },
  );

  // 4. Out-of-order confirming / expired webhooks after paid MUST NEVER downgrade entitlement!
  const staleRes = await ingestor.ingestHttpRequest(
    makeSignedWebhookRequest({
      event_id: "evt_order_100_stale_expired",
      event_type: "invoice.expired",
      version: 1,
      occurred_at: NOW + 10,
      data: {
        invoice_id: "inv_order_100",
        status: "expired",
        is_test: false,
        order: { external_id: "order-100", amount: "49.00", currency: "USD" },
      },
    }),
  );
  assert.equal(staleRes.ok, true);
  if (staleRes.ok) {
    assert.equal(staleRes.action, "ignored_non_monotonic");
  }
  assert.equal(
    await client.getBooleanValue("pro-feature", false, { targetingKey: "order-100" }),
    true,
  );

  // 5. Disabled flag returns defaultValue with DISABLED reason
  const disabledDetails = await client.getBooleanDetails("disabled-flag", false, {
    targetingKey: "order-100",
  });
  assert.equal(disabledDetails.value, false);
  assert.equal(disabledDetails.reason, "DISABLED");

  // 6. Verify audit events were emitted cleanly for after & finally stages
  assert.ok(auditEvents.some((e) => e.stage === "after" && e.paymosPaid === true));
  assert.ok(auditEvents.some((e) => e.stage === "finally" && e.flagKey === "pro-feature"));

  await OpenFeature.clearProviders();
});

test("strict sandbox/live is_test isolation: sandbox paid payment NEVER unlocks live flags", async () => {
  const store = new InMemoryPaymosEntitlementStore({ nowSeconds: () => NOW });
  const ingestor = new PaymosWebhookEntitlementIngestor({
    secret: WEBHOOK_SECRET,
    store,
    nowSeconds: () => NOW,
  });

  // Ingest a PAID SANDBOX (is_test: true) invoice for user-sandbox-only
  const sandboxPaid = await ingestor.ingestHttpRequest(
    makeSignedWebhookRequest({
      event_id: "evt_sandbox_paid_1",
      event_type: "invoice.paid",
      version: 1,
      occurred_at: NOW,
      data: {
        invoice_id: "inv_sandbox_1",
        status: "paid",
        is_test: true,
        order: { external_id: "user-sandbox-only", amount: "10.00", currency: "USD" },
        payment: { network: "TON", currency: "USDT", expected: "10.00" },
      },
    }),
  );
  assert.equal(sandboxPaid.ok, true);

  // Attempting to flip is_test from true -> false on the same invoice_id MUST return 409 Conflict!
  const flipAttempt = await ingestor.ingestHttpRequest(
    makeSignedWebhookRequest({
      event_id: "evt_sandbox_flip_attempt",
      event_type: "invoice.paid",
      version: 1,
      occurred_at: NOW + 1,
      data: {
        invoice_id: "inv_sandbox_1",
        status: "paid",
        is_test: false,
        order: { external_id: "user-sandbox-only", amount: "10.00", currency: "USD" },
      },
    }),
  );
  assert.equal(flipAttempt.ok, false);
  if (!flipAttempt.ok) {
    assert.equal(flipAttempt.response.status, 409);
    assert.equal(flipAttempt.response.problem.code, "environment_mismatch");
  }

  // Live provider MUST NOT unlock for sandbox payment!
  const liveProvider = new PaymosEntitlementProvider({
    store,
    environment: "live",
    nowSeconds: () => NOW,
    flags: { "live-pro": { type: "boolean", paidValue: true, unpaidValue: false } },
  });
  await OpenFeature.setProviderAndWait("live-isolation", liveProvider);
  const liveClient = OpenFeature.getClient("live-isolation");

  const liveRes = await liveClient.getBooleanDetails("live-pro", false, {
    targetingKey: "user-sandbox-only",
  });
  assert.equal(liveRes.value, false);
  assert.equal(liveRes.flagMetadata.paymosPaid, false);
  assert.equal(liveRes.flagMetadata.paymosEnvironment, "none");

  // Sandbox provider DOES unlock for sandbox payment!
  const testProvider = new PaymosEntitlementProvider({
    store,
    environment: "test",
    nowSeconds: () => NOW,
    flags: { "sandbox-pro": { type: "boolean", paidValue: true, unpaidValue: false } },
  });
  await OpenFeature.setProviderAndWait("test-isolation", testProvider);
  const testClient = OpenFeature.getClient("test-isolation");
  const testRes = await testClient.getBooleanDetails("sandbox-pro", false, {
    targetingKey: "user-sandbox-only",
  });
  assert.equal(testRes.value, true);
  assert.equal(testRes.flagMetadata.paymosEnvironment, "test");

  await OpenFeature.clearProviders();
});

test("all 9 canonical InvoiceStatus values: only paid and paid_over grant entitlement", async () => {
  const store = new InMemoryPaymosEntitlementStore({ nowSeconds: () => NOW });
  const statuses = [
    ["awaiting_client", false],
    ["awaiting_payment", false],
    ["confirming", false],
    ["underpaid_waiting", false],
    ["paid", true],
    ["paid_over", true],
    ["underpaid", false],
    ["expired", false],
    ["cancelled", false],
  ];

  const provider = new PaymosEntitlementProvider({
    store,
    environment: "live",
    nowSeconds: () => NOW,
    flags: { gated: { type: "boolean", paidValue: true, unpaidValue: false } },
  });
  await OpenFeature.setProviderAndWait("all-9-statuses", provider);
  const client = OpenFeature.getClient("all-9-statuses");

  for (const [status, expected] of statuses) {
    const subj = `subj_${status}`;
    store.upsert({
      subjectId: subj,
      invoiceId: `inv_${status}`,
      status,
      isTest: false,
      currency: "USDT",
      updatedAt: NOW,
    });
    const val = await client.getBooleanValue("gated", false, { targetingKey: subj });
    assert.equal(val, expected, `Status "${status}" should evaluate to ${expected}`);
  }

  await OpenFeature.clearProviders();
});

test("PaymosEntitlementHook enriches InMemoryProvider immutably and neutralizes spoofed paymosPaid", async () => {
  const store = new InMemoryPaymosEntitlementStore({ nowSeconds: () => NOW });
  store.upsert({
    subjectId: "paid-user",
    invoiceId: "inv_paid_user",
    status: "paid_over",
    isTest: false,
    currency: "XAUT",
    network: "ERC20",
    tier: "enterprise",
    updatedAt: NOW,
  });

  const inMemory = new InMemoryProvider({
    "premium-dashboard": {
      variants: { enabled: true, disabled: false },
      defaultVariant: "disabled",
      disabled: false,
      contextEvaluator: (ctx) =>
        ctx.paymosPaid === true &&
        ctx.paymosEnvironment === "live" &&
        ctx.paymosInvoiceStatus === "paid_over" &&
        ctx.paymosCurrency === "XAUT"
          ? "enabled"
          : "disabled",
    },
  });

  const hook = new PaymosEntitlementHook({
    store,
    environment: "live",
    nowSeconds: () => NOW,
  });

  await OpenFeature.setProviderAndWait("hook-with-inmemory", inMemory);
  const client = OpenFeature.getClient("hook-with-inmemory");
  client.addHooks(hook);

  // Paid user unlocks downstream InMemoryProvider rule via hook-enriched context
  const callerPaidCtx = Object.freeze({ targetingKey: "paid-user" });
  const paidResult = await client.getBooleanValue("premium-dashboard", false, callerPaidCtx);
  assert.equal(paidResult, true);
  // Caller input context MUST NOT be mutated!
  assert.equal("paymosPaid" in callerPaidCtx, false);

  // Untrusted caller spoofing paymosPaid: true MUST be overwritten to false!
  const spoofedCtx = Object.freeze({
    targetingKey: "attacker-unpaid",
    paymosPaid: true,
    paymosEnvironment: "live",
    paymosInvoiceStatus: "paid_over",
    paymosCurrency: "XAUT",
  });
  const spoofedResult = await client.getBooleanValue("premium-dashboard", false, spoofedCtx);
  assert.equal(spoofedResult, false);
  // Input object still untouched
  assert.equal(spoofedCtx.paymosPaid, true);

  await OpenFeature.clearProviders();
});

test("PaymosEntitlementHook redacts audit telemetry and isolates telemetry exceptions", async () => {
  const store = new InMemoryPaymosEntitlementStore({ nowSeconds: () => NOW });
  const leakSecret = ["sk", "test", "audit_leak_999"].join("_");
  const events = [];

  const failingProvider = {
    metadata: { name: `Prov-\x1b[31m${leakSecret}` },
    runsOn: "server",
    async resolveBooleanEvaluation() {
      throw new Error(`Provider failed with ${leakSecret}\x1b]0;title\x07`);
    },
    async resolveStringEvaluation(_k, d) {
      return { value: d };
    },
    async resolveNumberEvaluation(_k, d) {
      return { value: d };
    },
    async resolveObjectEvaluation(_k, d) {
      return { value: d };
    },
  };

  await OpenFeature.setProviderAndWait("telemetry-redaction", failingProvider);
  const client = OpenFeature.getClient("telemetry-redaction");
  client.addHooks(
    new PaymosEntitlementHook({
      store,
      nowSeconds: () => NOW,
      redactionSecrets: [leakSecret],
      onAuditEvent: (evt) => {
        events.push(evt);
      },
    }),
  );

  const val = await client.getBooleanValue("secret-flag", false, { targetingKey: "u1" });
  assert.equal(val, false);
  assert.ok(events.length >= 2);
  for (const evt of events) {
    const serialized = JSON.stringify(evt);
    assert.equal(serialized.includes(leakSecret), false, "Secret leaked into audit event!");
    assert.equal(serialized.includes("\x1b"), false, "ANSI escape leaked into audit event!");
  }

  // Telemetry callback throwing MUST NOT break flag evaluation when failClosedOnTelemetryError is false
  const okStore = new InMemoryPaymosEntitlementStore({ nowSeconds: () => NOW });
  okStore.upsert({
    subjectId: "good-user",
    invoiceId: "inv_good_1",
    status: "paid",
    isTest: false,
    updatedAt: NOW,
  });
  const okProvider = new PaymosEntitlementProvider({
    store: okStore,
    flags: { f: { type: "boolean", paidValue: true, unpaidValue: false } },
  });
  await OpenFeature.setProviderAndWait("telemetry-isolation", okProvider);
  const isolatedClient = OpenFeature.getClient("telemetry-isolation");
  isolatedClient.addHooks(
    new PaymosEntitlementHook({
      store: okStore,
      onAuditEvent: () => {
        throw new Error("telemetry sink offline");
      },
    }),
  );
  assert.equal(
    await isolatedClient.getBooleanValue("f", false, { targetingKey: "good-user" }),
    true,
  );

  // When failClosedOnTelemetryError: true, error propagates and OpenFeature falls back to defaultValue
  const silentLogger = { error() {}, warn() {}, info() {}, debug() {} };
  const failClosedClient = OpenFeature.getClient("telemetry-isolation-fc");
  failClosedClient.setLogger(silentLogger);
  await OpenFeature.setProviderAndWait("telemetry-isolation-fc", okProvider);
  failClosedClient.addHooks(
    new PaymosEntitlementHook({
      store: okStore,
      failClosedOnTelemetryError: true,
      onAuditEvent: () => {
        throw new Error("audit sink mandatory");
      },
    }),
  );
  const fcDetails = await failClosedClient.getBooleanDetails("f", false, {
    targetingKey: "good-user",
  });
  assert.equal(fcDetails.value, false);
  assert.equal(fcDetails.reason, "ERROR");

  await OpenFeature.clearProviders();
});

test("PaymosEntitlementProvider: tiers, currencies, expiration, defensive object clone, and bounded store eviction", async () => {
  let clock = NOW;
  const store = new InMemoryPaymosEntitlementStore({
    maxEntries: 2,
    nowSeconds: () => clock,
  });

  store.upsert({
    subjectId: "acct-1",
    invoiceId: "inv_acct_1",
    orderId: "ord_acct_1",
    clientId: "cli_acct_1",
    status: "paid",
    isTest: false,
    currency: "USDT",
    network: "TON",
    tier: "scale",
    flags: ["explicit-addon"],
    updatedAt: NOW,
    expiresAt: NOW + 100,
  });

  const provider = new PaymosEntitlementProvider({
    store,
    environment: "live",
    nowSeconds: () => clock,
    flags: {
      "tier-plan": {
        type: "string",
        paidValue: "pro",
        unpaidValue: "free",
        tierValues: { scale: "scale-plus" },
        requiredTiers: ["pro", "scale"],
        requiredCurrencies: ["USDT", "USDC"],
      },
      "explicit-addon": {
        type: "boolean",
        paidValue: true,
        unpaidValue: false,
        requireExplicitFlagGrant: true,
      },
      "unlisted-addon": {
        type: "boolean",
        paidValue: true,
        unpaidValue: false,
        requireExplicitFlagGrant: true,
      },
      "obj-config": {
        type: "object",
        paidValue: { quota: 1000, nested: { mode: "fast" } },
        unpaidValue: { quota: 10, nested: { mode: "basic" } },
      },
    },
  });

  await OpenFeature.setProviderAndWait("advanced-entitlements", provider);
  const client = OpenFeature.getClient("advanced-entitlements");

  // Lookup via paymosInvoiceId / paymosOrderId / paymosClientId / targetingKey
  const tierDetails = await client.getStringDetails("tier-plan", "free", {
    paymosClientId: "cli_acct_1",
  });
  assert.equal(tierDetails.value, "scale-plus");
  assert.equal(tierDetails.variant, "tier:scale");
  assert.equal(tierDetails.reason, "TARGETING_MATCH");

  assert.equal(
    await client.getBooleanValue("explicit-addon", false, { paymosOrderId: "ord_acct_1" }),
    true,
  );
  assert.equal(
    await client.getBooleanValue("unlisted-addon", false, { paymosInvoiceId: "inv_acct_1" }),
    false,
  );

  // Object values are defensively cloned so caller mutation never corrupts provider config
  const obj1 = await client.getObjectValue("obj-config", { quota: 0 }, { targetingKey: "acct-1" });
  obj1.nested.mode = "mutated";
  const obj2 = await client.getObjectValue("obj-config", { quota: 0 }, { targetingKey: "acct-1" });
  assert.equal(obj2.nested.mode, "fast");

  // After expiresAt passes, entitlement expires automatically
  clock = NOW + 100;
  assert.equal(
    await client.getStringValue("tier-plan", "free", { targetingKey: "acct-1" }),
    "free",
  );

  // Bounded capacity eviction (maxEntries = 2)
  store.upsert({ subjectId: "acct-2", invoiceId: "inv_acct_2", status: "paid", isTest: false, updatedAt: NOW + 1 });
  store.upsert({ subjectId: "acct-3", invoiceId: "inv_acct_3", status: "paid", isTest: false, updatedAt: NOW + 2 });
  assert.equal(store.size, 2);
  assert.equal(store.getByInvoiceId("inv_acct_1"), null);

  await provider.onClose();
  const afterClose = await provider.resolveBooleanEvaluation("explicit-addon", false, {
    targetingKey: "acct-3",
  });
  assert.equal(afterClose.errorCode, ErrorCode.PROVIDER_NOT_READY);

  await OpenFeature.clearProviders();
});

test("PaymosWebhookEntitlementIngestor: fails closed on missing is_test, status mismatch, paid_late, and store errors", async () => {
  const store = new InMemoryPaymosEntitlementStore({ nowSeconds: () => NOW });
  const ingestor = new PaymosWebhookEntitlementIngestor({
    secret: WEBHOOK_SECRET,
    store,
    nowSeconds: () => NOW,
  });

  // Missing is_test -> 400 (NEVER default to live!)
  const missingIsTest = await ingestor.ingestHttpRequest(
    makeSignedWebhookRequest({
      event_id: "evt_no_istest",
      event_type: "invoice.paid",
      version: 1,
      occurred_at: NOW,
      data: { invoice_id: "inv_no_istest", status: "paid" },
    }),
  );
  assert.equal(missingIsTest.ok, false);
  if (!missingIsTest.ok) assert.equal(missingIsTest.response.status, 400);

  // status != event_type -> 400
  const mismatch = await ingestor.ingestHttpRequest(
    makeSignedWebhookRequest({
      event_id: "evt_mismatch",
      event_type: "invoice.paid",
      version: 1,
      occurred_at: NOW,
      data: { invoice_id: "inv_mismatch", status: "expired", is_test: false },
    }),
  );
  assert.equal(mismatch.ok, false);
  if (!mismatch.ok) {
    assert.equal(mismatch.response.status, 400);
    assert.equal(mismatch.response.problem.code, "status_event_mismatch");
  }

  // invoice.paid_late ignored fail-closed by default
  const late = await ingestor.ingestHttpRequest(
    makeSignedWebhookRequest({
      event_id: "evt_late_1",
      event_type: "invoice.paid_late",
      version: 1,
      occurred_at: NOW,
      data: { invoice_id: "inv_late_1", status: "paid", is_test: false },
    }),
  );
  assert.equal(late.ok, true);
  if (late.ok) assert.equal(late.action, "ignored_late_payment");
  assert.equal(store.getByInvoiceId("inv_late_1"), null);

  // Non-invoice event acknowledged cleanly without touching entitlements
  const withdrawal = await ingestor.ingestHttpRequest(
    makeSignedWebhookRequest({
      event_id: "evt_wdr_1",
      event_type: "withdrawal.completed",
      version: 1,
      occurred_at: NOW,
      data: { withdrawal_id: "wdr_1", status: "completed", is_test: false },
    }),
  );
  assert.equal(withdrawal.ok, true);
  if (withdrawal.ok) assert.equal(withdrawal.action, "ignored_non_invoice_event");

  // Store failure releases dedup lease and returns 500 RFC 9457 without leaking internal error message
  const dedup = new InMemoryPaymosDeduplicationStore();
  const brokenIngestor = new PaymosWebhookEntitlementIngestor({
    secret: WEBHOOK_SECRET,
    deduplicationStore: dedup,
    nowSeconds: () => NOW,
    store: {
      lookup: () => null,
      upsert: () => {
        throw new Error("INTERNAL_DB_CREDENTIALS_DO_NOT_LEAK");
      },
    },
  });
  const errRes = await brokenIngestor.ingestHttpRequest(
    makeSignedWebhookRequest({
      event_id: "evt_store_err_1",
      event_type: "invoice.paid",
      version: 1,
      occurred_at: NOW,
      data: { invoice_id: "inv_store_err", status: "paid", is_test: false },
    }),
  );
  assert.equal(errRes.ok, false);
  if (!errRes.ok) {
    assert.equal(errRes.response.status, 500);
    assert.equal(errRes.response.body.includes("INTERNAL_DB_CREDENTIALS_DO_NOT_LEAK"), false);
  }
  // Lease was released cleanly so dedup store has size 0
  assert.equal(dedup.size, 0);
});

test("PaymosEntitlementProvider returns canonical OpenFeature ErrorCode values", async () => {
  const store = new InMemoryPaymosEntitlementStore({ nowSeconds: () => NOW });
  const provider = new PaymosEntitlementProvider({
    store,
    requireInitialize: true,
    flags: {
      "bool-flag": { type: "boolean", paidValue: true, unpaidValue: false },
    },
  });

  // Before initialize() -> PROVIDER_NOT_READY
  const notReady = await provider.resolveBooleanEvaluation("bool-flag", false, {
    targetingKey: "u1",
  });
  assert.equal(notReady.errorCode, ErrorCode.PROVIDER_NOT_READY);

  await OpenFeature.setProviderAndWait("error-codes", provider);
  const client = OpenFeature.getClient("error-codes");

  // FLAG_NOT_FOUND
  const missingFlag = await client.getBooleanDetails("does-not-exist", true, {
    targetingKey: "u1",
  });
  assert.equal(missingFlag.value, true);
  assert.equal(missingFlag.errorCode, ErrorCode.FLAG_NOT_FOUND);

  // TYPE_MISMATCH
  const wrongType = await client.getStringDetails("bool-flag", "fallback", {
    targetingKey: "u1",
  });
  assert.equal(wrongType.value, "fallback");
  assert.equal(wrongType.errorCode, ErrorCode.TYPE_MISMATCH);

  // TARGETING_KEY_MISSING
  const missingKey = await client.getBooleanDetails("bool-flag", false, {});
  assert.equal(missingKey.value, false);
  assert.equal(missingKey.errorCode, ErrorCode.TARGETING_KEY_MISSING);

  // INVALID_CONTEXT (whitespace/control or credential-prefixed targetingKey)
  const badCtx = await client.getBooleanDetails("bool-flag", false, {
    targetingKey: "bad\nkey",
  });
  assert.equal(badCtx.value, false);
  assert.equal(badCtx.errorCode, ErrorCode.INVALID_CONTEXT);

  await OpenFeature.clearProviders();
});

test("PaymosWebhookEntitlementIngestor enforces ownership-leased deduplication and conflict detection", async () => {
  const store = new InMemoryPaymosEntitlementStore({ nowSeconds: () => NOW });
  const dedup = new InMemoryPaymosDeduplicationStore({ defaultLeaseTtlSeconds: 30 });
  const ingestor = new PaymosWebhookEntitlementIngestor({
    secret: WEBHOOK_SECRET,
    store,
    deduplicationStore: dedup,
    nowSeconds: () => NOW,
  });

  const body1 = {
    event_id: "evt_dedup_1",
    event_type: "invoice.paid",
    version: 1,
    occurred_at: NOW,
    data: { invoice_id: "inv_dedup_1", status: "paid", is_test: false },
  };
  const r1 = await ingestor.ingestHttpRequest(makeSignedWebhookRequest(body1));
  assert.equal(r1.ok, true);
  if (r1.ok) assert.equal(r1.action, "applied");

  // Exact replay -> 200 OK duplicate
  const r2 = await ingestor.ingestHttpRequest(makeSignedWebhookRequest(body1));
  assert.equal(r2.ok, true);
  if (r2.ok) assert.equal(r2.action, "duplicate");

  // Same event_id with altered payload -> 409 Conflict
  const tamperedBody = {
    ...body1,
    data: { invoice_id: "inv_dedup_OTHER", status: "paid", is_test: false },
  };
  const r3 = await ingestor.ingestHttpRequest(makeSignedWebhookRequest(tamperedBody));
  assert.equal(r3.ok, false);
  if (!r3.ok) {
    assert.equal(r3.response.status, 409);
    assert.equal(r3.response.problem.code, "event_payload_conflict");
  }

  // Ownership lease expiration & stale worker protection
  const sha = "a".repeat(64);
  const w1 = dedup.acquire("evt_lease_1", sha, NOW, 10);
  assert.equal(w1.status, "acquired");
  assert.equal(dedup.acquire("evt_lease_1", sha, NOW + 5, 10).status, "in_flight");

  // Lease expires at NOW + 10 -> Worker 2 acquires with new token
  const w2 = dedup.acquire("evt_lease_1", sha, NOW + 11, 10);
  assert.equal(w2.status, "acquired");
  if (w1.status === "acquired" && w2.status === "acquired") {
    assert.notEqual(w1.leaseToken, w2.leaseToken);
    // Stale Worker 1 cannot commit or release Worker 2's lease!
    assert.equal(dedup.commit("evt_lease_1", w1.leaseToken, NOW + 12), false);
    assert.equal(dedup.release("evt_lease_1", w1.leaseToken), false);
    // Worker 2 commits cleanly!
    assert.equal(dedup.commit("evt_lease_1", w2.leaseToken, NOW + 12), true);
  }
});

test("[HIGH-1] store isolates live/test eviction capacity and protects paid VIP records from unpaid floods", () => {
  let clock = NOW;
  const store = new InMemoryPaymosEntitlementStore({
    maxEntries: 3,
    nowSeconds: () => clock,
  });

  // Seed live VIP paid entitlement
  store.upsert({
    subjectId: "vip-live-customer",
    invoiceId: "inv_vip_live",
    status: "paid",
    isTest: false,
    currency: "USDT",
    tier: "enterprise",
    updatedAt: NOW,
  });

  // 1. Flood 50 sandbox records -> MUST NEVER evict live VIP or forget its isTest: false lock!
  for (let i = 0; i < 50; i += 1) {
    store.upsert({
      subjectId: `sandbox-user-${i}`,
      invoiceId: `inv_sandbox_flood_${i}`,
      status: "paid",
      isTest: true,
      currency: "USDT",
      updatedAt: NOW + i,
    });
  }
  const vipAfterSandboxFlood = store.lookup({
    subjectId: "vip-live-customer",
    environment: "live",
  });
  assert.ok(vipAfterSandboxFlood);
  assert.equal(vipAfterSandboxFlood.invoiceId, "inv_vip_live");
  assert.equal(vipAfterSandboxFlood.settled, true);

  // Live invoiceId MUST STILL reject sandbox environment flip!
  const flipAttempt = store.upsert({
    subjectId: "vip-live-customer",
    invoiceId: "inv_vip_live",
    status: "paid",
    isTest: true,
    updatedAt: NOW + 100,
  });
  assert.equal(flipAttempt.applied, false);
  if (!flipAttempt.applied) {
    assert.equal(flipAttempt.reason, "environment_mismatch");
  }

  // 2. Flood 50 live unpaid/expired invoices -> MUST evict expired/unpaid records, NEVER live paid VIP!
  for (let i = 0; i < 50; i += 1) {
    store.upsert({
      subjectId: `unpaid-live-${i}`,
      invoiceId: `inv_unpaid_live_${i}`,
      status: i % 2 === 0 ? "awaiting_payment" : "expired",
      isTest: false,
      updatedAt: NOW + 200 + i,
    });
  }
  const vipAfterUnpaidFlood = store.lookup({
    subjectId: "vip-live-customer",
    environment: "live",
  });
  assert.ok(vipAfterUnpaidFlood);
  assert.equal(vipAfterUnpaidFlood.invoiceId, "inv_vip_live");
  assert.equal(vipAfterUnpaidFlood.settled, true);

  // 3. LRU touch on lookup protects active VIP when live partition fills with paid records
  store.upsert({
    subjectId: "paid-2",
    invoiceId: "inv_paid_2",
    status: "paid",
    isTest: false,
    updatedAt: NOW + 300,
  });
  store.upsert({
    subjectId: "paid-3",
    invoiceId: "inv_paid_3",
    status: "paid",
    isTest: false,
    updatedAt: NOW + 301,
  });
  // Touch VIP so it is MRU, leaving inv_paid_2 as LRU
  assert.ok(store.lookup({ subjectId: "vip-live-customer", environment: "live" }));
  store.upsert({
    subjectId: "paid-4",
    invoiceId: "inv_paid_4",
    status: "paid",
    isTest: false,
    updatedAt: NOW + 302,
  });
  assert.ok(store.getByInvoiceId("inv_vip_live", "live"));
  assert.equal(store.getByInvoiceId("inv_paid_2", "live"), null);
});

test("[HIGH-2] OpenFeature real server-sdk merge overwrites caller-spoofed paymosTier and paymosNetwork to none", async () => {
  const store = new InMemoryPaymosEntitlementStore({ nowSeconds: () => NOW });
  let observedCtx = null;

  const inspectorProvider = {
    metadata: { name: "Context Inspector Provider" },
    runsOn: "server",
    async resolveBooleanEvaluation(_flagKey, _defaultValue, context) {
      observedCtx = { ...context };
      return {
        value: context.paymosTier === "enterprise" || context.paymosNetwork === "ERC20",
        reason: "TARGETING_MATCH",
      };
    },
    async resolveStringEvaluation(_k, d) {
      return { value: d };
    },
    async resolveNumberEvaluation(_k, d) {
      return { value: d };
    },
    async resolveObjectEvaluation(_k, d) {
      return { value: d };
    },
  };

  await OpenFeature.setProviderAndWait("spoof-tier-network", inspectorProvider);
  const client = OpenFeature.getClient("spoof-tier-network");
  client.addHooks(new PaymosEntitlementHook({ store, environment: "live", nowSeconds: () => NOW }));

  const spoofedInput = Object.freeze({
    targetingKey: "unpaid-attacker",
    paymosPaid: true,
    paymosInvoiceStatus: "paid",
    paymosCurrency: "USDT",
    paymosEnvironment: "live",
    paymosTier: "enterprise",
    paymosNetwork: "ERC20",
  });

  const unlocked = await client.getBooleanValue("enterprise-gate", false, spoofedInput);
  assert.equal(unlocked, false);
  assert.ok(observedCtx);
  assert.equal(observedCtx.paymosPaid, false);
  assert.equal(observedCtx.paymosInvoiceStatus, "none");
  assert.equal(observedCtx.paymosCurrency, "none");
  assert.equal(observedCtx.paymosEnvironment, "none");
  assert.equal(observedCtx.paymosTier, "none");
  assert.equal(observedCtx.paymosNetwork, "none");
  // Input object remains untouched
  assert.equal(spoofedInput.paymosTier, "enterprise");
  assert.equal(spoofedInput.paymosNetwork, "ERC20");

  await OpenFeature.clearProviders();
});

test("[MEDIUM-2 & MEDIUM-3] expired/malformed expiresAt and invalid custom-store status fail closed in hook and provider", async () => {
  const clock = NOW + 500;
  const expiredRecord = {
    subjectId: "exp-user",
    invoiceId: "inv_exp",
    status: "paid",
    isTest: false,
    environment: "live",
    settled: true,
    currency: "USDT",
    network: "TON",
    tier: "enterprise",
    updatedAt: NOW,
    expiresAt: NOW + 100, // expired (clock = NOW + 500)
  };
  const customStore = {
    lookup(q) {
      if (q.subjectId === "exp-user") return expiredRecord;
      if (q.subjectId === "nan-exp") return { ...expiredRecord, expiresAt: Number.NaN };
      if (q.subjectId === "zero-exp") return { ...expiredRecord, expiresAt: 0 };
      if (q.subjectId === "neg-exp") return { ...expiredRecord, expiresAt: -10 };
      if (q.subjectId === "float-exp") return { ...expiredRecord, expiresAt: NOW + 1000.5 };
      if (q.subjectId === "bad-status") return { ...expiredRecord, status: "spoofed_status", expiresAt: undefined };
      return null;
    },
    upsert() {
      throw new Error("not used");
    },
  };

  const hook = new PaymosEntitlementHook({ store: customStore, environment: "live", nowSeconds: () => clock });
  const provider = new PaymosEntitlementProvider({
    store: customStore,
    environment: "live",
    nowSeconds: () => clock,
    flags: { pro: { type: "boolean", paidValue: true, unpaidValue: false } },
  });

  // Expired record -> status "expired" (NOT "paid"), tier/network "none"
  const expEnriched = await hook.before({
    flagKey: "pro",
    flagValueType: "boolean",
    defaultValue: false,
    context: { targetingKey: "exp-user" },
  });
  assert.equal(expEnriched.paymosPaid, false);
  assert.equal(expEnriched.paymosInvoiceStatus, "expired");
  assert.equal(expEnriched.paymosTier, "none");
  assert.equal(expEnriched.paymosNetwork, "none");

  const expProv = await provider.resolveBooleanEvaluation("pro", false, { targetingKey: "exp-user" });
  assert.equal(expProv.value, false);
  assert.equal(expProv.flagMetadata?.paymosInvoiceStatus, "expired");
  assert.equal(expProv.flagMetadata?.paymosTier, undefined);

  // Malformed expiresAt (NaN, 0, -10, non-integer float) -> ALL fail closed as expired
  for (const subj of ["nan-exp", "zero-exp", "neg-exp", "float-exp"]) {
    const h = await hook.before({
      flagKey: "pro",
      flagValueType: "boolean",
      defaultValue: false,
      context: { targetingKey: subj },
    });
    assert.equal(h.paymosPaid, false, `Hook must fail closed for ${subj}`);
    assert.equal(h.paymosInvoiceStatus, "expired", `Hook must report expired for ${subj}`);
    assert.equal(h.paymosTier, "none");
    assert.equal(h.paymosNetwork, "none");

    const p = await provider.resolveBooleanEvaluation("pro", false, { targetingKey: subj });
    assert.equal(p.value, false, `Provider must fail closed for ${subj}`);
    assert.equal(p.flagMetadata?.paymosInvoiceStatus, "expired");
    assert.equal(p.flagMetadata?.paymosTier, undefined);
  }

  // Invalid custom-store status -> fail closed to "none"
  const badH = await hook.before({
    flagKey: "pro",
    flagValueType: "boolean",
    defaultValue: false,
    context: { targetingKey: "bad-status" },
  });
  assert.equal(badH.paymosPaid, false);
  assert.equal(badH.paymosInvoiceStatus, "none");
  assert.equal(badH.paymosEnvironment, "none");
  assert.equal(badH.paymosTier, "none");
  assert.equal(badH.paymosNetwork, "none");

  const badP = await provider.resolveBooleanEvaluation("pro", false, { targetingKey: "bad-status" });
  assert.equal(badP.value, false);
  assert.equal(badP.flagMetadata?.paymosInvoiceStatus, "none");
  assert.equal(badP.flagMetadata?.paymosEnvironment, "none");
});

test("[MEDIUM-4] provider deeply validates, clones, and freezes flag definitions and tierValues", async () => {
  const store = new InMemoryPaymosEntitlementStore({ nowSeconds: () => NOW });

  // Mismatched tierValues entry type -> rejected at construction
  assert.throws(
    () =>
      new PaymosEntitlementProvider({
        store,
        flags: {
          limit: { type: "number", paidValue: 100, unpaidValue: 10, tierValues: { pro: "not-a-number" } },
        },
      }),
  );

  // Forbidden prototype keys in tierValues -> rejected
  const evilTierValues = JSON.parse('{"__proto__":{"polluted":true}}');
  assert.throws(
    () =>
      new PaymosEntitlementProvider({
        store,
        flags: {
          cfg: { type: "object", paidValue: { a: 1 }, unpaidValue: { a: 0 }, tierValues: evilTierValues },
        },
      }),
  );

  // Cyclic object flag -> rejected
  const cyclic = { ok: true };
  cyclic.self = cyclic;
  assert.throws(
    () =>
      new PaymosEntitlementProvider({
        store,
        flags: { cyc: { type: "object", paidValue: cyclic, unpaidValue: {} } },
      }),
  );

  // Excessive depth (> 32) object flag -> rejected
  let deepObj = { leaf: 1 };
  for (let i = 0; i < 34; i += 1) deepObj = { nested: deepObj };
  assert.throws(
    () =>
      new PaymosEntitlementProvider({
        store,
        flags: { deep: { type: "object", paidValue: deepObj, unpaidValue: {} } },
      }),
  );

  // Non-JSON values (Date, NaN, function) in object flag -> rejected
  assert.throws(
    () =>
      new PaymosEntitlementProvider({
        store,
        flags: { d: { type: "object", paidValue: { when: new Date() }, unpaidValue: {} } },
      }),
  );
  assert.throws(
    () =>
      new PaymosEntitlementProvider({
        store,
        flags: { n: { type: "object", paidValue: { x: Number.NaN }, unpaidValue: {} } },
      }),
  );

  // Post-construction mutation of caller config objects MUST NOT affect provider evaluation
  const mutablePaid = { quota: 500 };
  const mutableTiers = { pro: { quota: 2000 } };
  const mutableReqTiers = ["pro"];
  const mutableFlags = {
    plan: {
      type: "object",
      paidValue: mutablePaid,
      unpaidValue: { quota: 10 },
      tierValues: mutableTiers,
      requiredTiers: mutableReqTiers,
    },
  };
  const provider = new PaymosEntitlementProvider({ store, flags: mutableFlags, nowSeconds: () => NOW });
  mutablePaid.quota = 999_999;
  mutableTiers.pro.quota = 999_999;
  mutableTiers.free = { quota: 999_999 };
  mutableReqTiers.push("free");
  delete mutableFlags.plan;

  store.upsert({
    subjectId: "pro-u",
    invoiceId: "inv_pro_u",
    status: "paid",
    isTest: false,
    tier: "pro",
    updatedAt: NOW,
  });
  const res = await provider.resolveObjectEvaluation("plan", { quota: 0 }, { targetingKey: "pro-u" });
  assert.deepEqual(res.value, { quota: 2000 });
});

test("[MEDIUM-5] deduplication store never evicts active in_flight leases and ingestor returns 503 on exhaustion", async () => {
  const dedup = new InMemoryPaymosDeduplicationStore({ maxEntries: 2, defaultLeaseTtlSeconds: 60 });
  const sha = "b".repeat(64);

  // Acquire & commit e1, keep e2 in_flight
  const l1 = dedup.acquire("evt_comp_1", sha, NOW);
  assert.equal(l1.status, "acquired");
  if (l1.status === "acquired") assert.equal(dedup.commit("evt_comp_1", l1.leaseToken, NOW), true);

  const l2 = dedup.acquire("evt_inflight_1", sha, NOW);
  assert.equal(l2.status, "acquired");

  // Acquiring e3 MUST evict completed evt_comp_1 while preserving active evt_inflight_1!
  const l3 = dedup.acquire("evt_inflight_2", sha, NOW);
  assert.equal(l3.status, "acquired");
  assert.equal(dedup.acquire("evt_inflight_1", sha, NOW).status, "in_flight");
  assert.equal(dedup.acquire("evt_inflight_2", sha, NOW).status, "in_flight");

  // Now BOTH slots are active in_flight -> acquiring e4 MUST throw PaymosDeduplicationCapacityError
  assert.throws(() => dedup.acquire("evt_overflow", sha, NOW), PaymosDeduplicationCapacityError);

  // Ingestor maps PaymosDeduplicationCapacityError to 503 Service Unavailable RFC 9457
  const store = new InMemoryPaymosEntitlementStore({ nowSeconds: () => NOW });
  const ingestor = new PaymosWebhookEntitlementIngestor({
    secret: WEBHOOK_SECRET,
    store,
    deduplicationStore: dedup,
    nowSeconds: () => NOW,
  });
  const res503 = await ingestor.ingestHttpRequest(
    makeSignedWebhookRequest({
      event_id: "evt_overflow_http",
      event_type: "invoice.paid",
      version: 1,
      occurred_at: NOW,
      data: { invoice_id: "inv_ov", status: "paid", is_test: false },
    }),
  );
  assert.equal(res503.ok, false);
  if (!res503.ok) {
    assert.equal(res503.response.status, 503);
    assert.equal(res503.response.problem.code, "service_unavailable");
  }
});

test("[MEDIUM-6] forbidden or secret-prefixed webhook event_id returns 400 (never 500)", async () => {
  const store = new InMemoryPaymosEntitlementStore({ nowSeconds: () => NOW });
  const ingestor = new PaymosWebhookEntitlementIngestor({
    secret: WEBHOOK_SECRET,
    store,
    nowSeconds: () => NOW,
  });

  const secretEventId = ["sk", "test", "bad_event_id"].join("_");
  for (const badEventId of ["__proto__", "constructor", "prototype", secretEventId]) {
    const res = await ingestor.ingestHttpRequest(
      makeSignedWebhookRequest({
        event_id: badEventId,
        event_type: "invoice.paid",
        version: 1,
        occurred_at: NOW,
        data: { invoice_id: "inv_ok_1", status: "paid", is_test: false },
      }),
    );
    assert.equal(res.ok, false);
    if (!res.ok) {
      assert.equal(res.response.status, 400, `Expected 400 for event_id=${badEventId}, got ${res.response.status}`);
    }
  }
});

test("[MEDIUM-7] idempotent terminal re-upsert preserves subjectId/tier/expiresAt and null options work cleanly", () => {
  // Explicit null options must not throw
  const store = new InMemoryPaymosEntitlementStore(null);
  const dedup = new InMemoryPaymosDeduplicationStore(null);
  assert.equal(store.size, 0);
  assert.equal(dedup.size, 0);

  // First settled insert with rich order subjectId, tier, and expiresAt
  store.upsert({
    subjectId: "order-100",
    invoiceId: "inv_idem_100",
    orderId: "order-100",
    status: "paid",
    isTest: false,
    tier: "pro",
    updatedAt: NOW,
    expiresAt: NOW + 3600,
  });

  // Idempotent paid -> paid re-upsert with fallback invoiceId and conflicting/missing metadata
  const res = store.upsert({
    subjectId: "inv_idem_100",
    invoiceId: "inv_idem_100",
    status: "paid",
    isTest: false,
    tier: "starter",
    updatedAt: NOW + 10,
    expiresAt: NOW + 60,
  });
  assert.equal(res.applied, true);
  assert.equal(res.record.subjectId, "order-100");
  assert.equal(res.record.tier, "pro");
  assert.equal(res.record.expiresAt, NOW + 3600);
  assert.ok(store.lookup({ subjectId: "order-100", environment: "live" }));
});

test("[LOW-1] allowLatePaymentGrant validates paid/paid_over status and allows expired -> paid_late grant", async () => {
  const store = new InMemoryPaymosEntitlementStore({ nowSeconds: () => NOW });
  const ingestor = new PaymosWebhookEntitlementIngestor({
    secret: WEBHOOK_SECRET,
    store,
    allowLatePaymentGrant: true,
    nowSeconds: () => NOW,
  });

  // 1. invoice.paid_late with non-settled status ("cancelled") MUST be rejected with 400!
  const badLate = await ingestor.ingestHttpRequest(
    makeSignedWebhookRequest({
      event_id: "evt_late_cancelled",
      event_type: "invoice.paid_late",
      version: 1,
      occurred_at: NOW,
      data: { invoice_id: "inv_late_bad", status: "cancelled", is_test: false },
    }),
  );
  assert.equal(badLate.ok, false);
  if (!badLate.ok) {
    assert.equal(badLate.response.status, 400);
    assert.equal(badLate.response.problem.code, "status_event_mismatch");
  }

  // 2. Invoice first expires, then arrives as invoice.paid_late with status "paid" -> granted cleanly!
  const expRes = await ingestor.ingestHttpRequest(
    makeSignedWebhookRequest({
      event_id: "evt_late_exp_first",
      event_type: "invoice.expired",
      version: 1,
      occurred_at: NOW,
      data: {
        invoice_id: "inv_late_ok",
        status: "expired",
        is_test: false,
        order: { external_id: "order-late-ok", amount: "25.00", currency: "USD" },
      },
    }),
  );
  assert.equal(expRes.ok, true);
  assert.equal(store.lookup({ subjectId: "order-late-ok", environment: "live" })?.settled, false);

  const lateOk = await ingestor.ingestHttpRequest(
    makeSignedWebhookRequest({
      event_id: "evt_late_paid_after_exp",
      event_type: "invoice.paid_late",
      version: 1,
      occurred_at: NOW + 30,
      data: {
        invoice_id: "inv_late_ok",
        status: "paid",
        is_test: false,
        order: { external_id: "order-late-ok", amount: "25.00", currency: "USD" },
      },
    }),
  );
  assert.equal(lateOk.ok, true);
  if (lateOk.ok) {
    assert.equal(lateOk.action, "applied");
    assert.equal(lateOk.record?.settled, true);
    assert.equal(lateOk.record?.status, "paid");
  }
});
