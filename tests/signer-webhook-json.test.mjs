import assert from "node:assert/strict";
import test from "node:test";

import {
  buildPaymosWebhookSignatureHeader,
  buildProblemDetailsHttpResponse,
  createProblemDetails,
  isSafeProblemCode,
  normalizeApiBaseUrl,
  parsePaymosWebhookEvent,
  parseProblemDetails,
  parseStrictJsonObject,
  signPaymosRequest,
  validateProblemTypeUri,
  verifyPaymosWebhookSignature,
  verifyWebhookHttpRequest,
} from "../dist/esm/index.js";

const TEST_SECRET = "whsec_openfeature_unit_primary";
const TEST_PREV_SECRET = "whsec_openfeature_unit_prev";
const NOW = 1_700_000_000;
const SAMPLE_BODY = JSON.stringify({
  event_id: "evt_http_1",
  event_type: "invoice.paid",
  version: 1,
  occurred_at: NOW,
  data: { invoice_id: "inv_http_1", status: "paid", is_test: false },
});

test("signer: normalizeApiBaseUrl locks to https://api.paymos.io with strict boolean loopback opt-in", () => {
  assert.equal(normalizeApiBaseUrl(), "https://api.paymos.io");
  assert.equal(normalizeApiBaseUrl("https://api.paymos.io/"), "https://api.paymos.io");
  assert.throws(() => normalizeApiBaseUrl("https://evil.example"));
  assert.throws(() => normalizeApiBaseUrl("http://127.0.0.1:8080"));
  assert.throws(() =>
    normalizeApiBaseUrl("http://127.0.0.1:8080", { allowLoopbackHttp: "true" }),
  );
  assert.equal(
    normalizeApiBaseUrl("http://127.0.0.1:8080", { allowLoopbackHttp: true }),
    "http://127.0.0.1:8080",
  );
  assert.equal(
    normalizeApiBaseUrl("http://[::1]:9000", { allowLoopbackHttp: true }),
    "http://[::1]:9000",
  );
  assert.throws(() =>
    normalizeApiBaseUrl("http://0177.0.0.1:8080", { allowLoopbackHttp: true }),
  );
  assert.throws(() =>
    normalizeApiBaseUrl("http://[::ffff:127.0.0.1]:8080", { allowLoopbackHttp: true }),
  );
});

test("signer: enforces 6-pass path validation, route scopes, and rejects /v1/time* & wgt_*", () => {
  // Unsigned time routes must never be signed (raw or percent-encoded)
  assert.throws(() =>
    signPaymosRequest({
      apiKey: "pk_test_1",
      apiSecret: "sk_test_1",
      timestamp: NOW,
      method: "GET",
      path: "/v1/time",
    }),
  );
  assert.throws(() =>
    signPaymosRequest({
      apiKey: "pk_test_1",
      apiSecret: "sk_test_1",
      timestamp: NOW,
      method: "GET",
      path: "/v1/sandbox/time",
    }),
  );
  assert.throws(() =>
    signPaymosRequest({
      apiKey: "pk_test_1",
      apiSecret: "sk_test_1",
      timestamp: NOW,
      method: "GET",
      path: "/v1/%74ime",
    }),
  );

  // /v1/sandbox/balances requires rk_test_*
  assert.throws(() =>
    signPaymosRequest({
      apiKey: "pk_test_1",
      apiSecret: "sk_test_1",
      timestamp: NOW,
      method: "GET",
      path: "/v1/sandbox/balances",
    }),
  );
  const sandboxBal = signPaymosRequest({
    apiKey: "rk_test_1",
    apiSecret: "rs_test_1",
    timestamp: NOW,
    method: "GET",
    path: "/v1/sandbox/balances",
  });
  assert.equal(sandboxBal.scope, "payout");
  assert.equal(sandboxBal.environment, "test");

  // Rejects wgt_*, live/test mismatch, ';', '//', and bare 3-char credential prefixes
  assert.throws(() =>
    signPaymosRequest({
      apiKey: "wgt_public",
      apiSecret: "sk_test_1",
      timestamp: NOW,
      method: "GET",
      path: "/v1/invoices",
    }),
  );
  assert.throws(() =>
    signPaymosRequest({
      apiKey: "pk_live_1",
      apiSecret: "sk_test_1",
      timestamp: NOW,
      method: "GET",
      path: "/v1/invoices",
    }),
  );
  assert.throws(() =>
    signPaymosRequest({
      apiKey: "pk_test_1",
      apiSecret: "sk_test_1",
      timestamp: NOW,
      method: "GET",
      path: "/v1/invoices;jsessionid=1",
    }),
  );
  assert.throws(() =>
    signPaymosRequest({
      apiKey: "pk_test_1",
      apiSecret: "sk_test_1",
      timestamp: NOW,
      method: "GET",
      path: "/v1//invoices",
    }),
  );
  assert.throws(() =>
    signPaymosRequest({
      apiKey: "pk_test_1",
      apiSecret: "sk_test_1",
      timestamp: NOW,
      method: "GET",
      path: "/v1/invoices/pk_",
    }),
  );
});

test("webhook: strict HTTP framing precedence 405 -> 413 -> 415 CE -> 400 -> 415 CT -> 401 -> 400 JSON", () => {
  const sig = buildPaymosWebhookSignatureHeader({
    secret: TEST_SECRET,
    timestamp: NOW,
    rawBody: SAMPLE_BODY,
  });

  // 1. 405 strictly case-sensitive "POST" + Allow: POST (even before 413)
  const r405Lower = verifyWebhookHttpRequest({
    method: "post",
    headers: { "content-type": "application/json", "x-webhook-signature": sig },
    rawBody: "x".repeat(2_000_000),
    secret: TEST_SECRET,
    nowSeconds: NOW,
  });
  assert.equal(r405Lower.ok, false);
  if (!r405Lower.ok) {
    assert.equal(r405Lower.response.status, 405);
    assert.equal(r405Lower.response.headers.Allow, "POST");
  }

  // UTF-8-aware _method check: benign UTF-8 query keys MUST NOT false-positive 405!
  for (const benignUrl of [
    "/webhook?café%201=hello",
    "/webhook?caf%C3%A9%25201=hello",
  ]) {
    const okUtf8 = verifyWebhookHttpRequest({
      method: "POST",
      url: benignUrl,
      headers: { "content-type": "application/json", "x-webhook-signature": sig },
      rawBody: SAMPLE_BODY,
      secret: TEST_SECRET,
      nowSeconds: NOW,
    });
    assert.equal(okUtf8.ok, true, `Benign UTF-8 query ${benignUrl} should not trigger 405`);
  }

  // Actual _method override query param triggers 405
  const badOverride = verifyWebhookHttpRequest({
    method: "POST",
    url: "/webhook?%5fmethod=DELETE",
    headers: { "content-type": "application/json", "x-webhook-signature": sig },
    rawBody: SAMPLE_BODY,
    secret: TEST_SECRET,
    nowSeconds: NOW,
  });
  assert.equal(badOverride.ok, false);
  if (!badOverride.ok) assert.equal(badOverride.response.status, 405);

  // 2. 413 beats 415 Content-Encoding
  const r413 = verifyWebhookHttpRequest({
    method: "POST",
    headers: {
      "content-encoding": "gzip",
      "content-type": "text/plain",
      "x-webhook-signature": sig,
    },
    rawBody: "a".repeat(1_048_577),
    secret: TEST_SECRET,
    nowSeconds: NOW,
  });
  assert.equal(r413.ok, false);
  if (!r413.ok) assert.equal(r413.response.status, 413);

  // 3. 415 Content-Encoding beats 400 framing checks
  const r415Ce = verifyWebhookHttpRequest({
    method: "POST",
    headers: {
      "content-encoding": "br",
      "content-length": "999",
      "transfer-encoding": "chunked",
      "content-type": "text/plain",
    },
    rawBody: SAMPLE_BODY,
    secret: TEST_SECRET,
    nowSeconds: NOW,
  });
  assert.equal(r415Ce.ok, false);
  if (!r415Ce.ok) assert.equal(r415Ce.response.status, 415);

  // 4. headers: null -> 400
  const rNullHeaders = verifyWebhookHttpRequest({
    method: "POST",
    headers: null,
    rawBody: SAMPLE_BODY,
    secret: TEST_SECRET,
    nowSeconds: NOW,
  });
  assert.equal(rNullHeaders.ok, false);
  if (!rNullHeaders.ok) assert.equal(rNullHeaders.response.status, 400);

  // 5. 415 Content-Type beats 401
  const r415Ct = verifyWebhookHttpRequest({
    method: "POST",
    headers: { "content-type": "text/plain" },
    rawBody: SAMPLE_BODY,
    secret: TEST_SECRET,
    nowSeconds: NOW,
  });
  assert.equal(r415Ct.ok, false);
  if (!r415Ct.ok) assert.equal(r415Ct.response.status, 415);

  // 6. Primary missing/empty/invalid fails closed with uniform 401 EVEN IF previousSecret matches!
  const prevOnlySig = buildPaymosWebhookSignatureHeader({
    secret: TEST_PREV_SECRET,
    timestamp: NOW,
    rawBody: SAMPLE_BODY,
  });
  const rPrimaryMissing = verifyWebhookHttpRequest({
    method: "POST",
    headers: { "content-type": "application/json", "x-webhook-signature": prevOnlySig },
    rawBody: SAMPLE_BODY,
    secret: "",
    previousSecret: TEST_PREV_SECRET,
    nowSeconds: NOW,
  });
  assert.equal(rPrimaryMissing.ok, false);
  if (!rPrimaryMissing.ok) assert.equal(rPrimaryMissing.response.status, 401);

  // Valid primary + previousSecret rotation succeeds
  const rDual = verifyWebhookHttpRequest({
    method: "POST",
    headers: { "content-type": "application/json", "x-webhook-signature": prevOnlySig },
    rawBody: SAMPLE_BODY,
    secret: TEST_SECRET,
    previousSecret: TEST_PREV_SECRET,
    nowSeconds: NOW,
  });
  assert.equal(rDual.ok, true);

  // Tolerance 0 is explicitly permitted
  const tolZeroOk = verifyPaymosWebhookSignature({
    secret: TEST_SECRET,
    signatureHeader: sig,
    rawBody: SAMPLE_BODY,
    nowSeconds: NOW,
    toleranceSeconds: 0,
  });
  assert.equal(tolZeroOk.valid, true);
  const tolZeroFail = verifyPaymosWebhookSignature({
    secret: TEST_SECRET,
    signatureHeader: sig,
    rawBody: SAMPLE_BODY,
    nowSeconds: NOW + 1,
    toleranceSeconds: 0,
  });
  assert.equal(tolZeroFail.valid, false);
});

test("json & RFC 9457 ProblemDetails: strict RFC 8259, URI validation, and header collision prevention", () => {
  // Duplicate keys incl. \uXXXX escape
  assert.equal(parseStrictJsonObject('{"a":1,"\\u0061":2}').ok, false);
  // Prototype-polluting keys
  assert.equal(parseStrictJsonObject('{"__proto__":{}}').ok, false);
  assert.equal(parseStrictJsonObject('{"constructor":{}}').ok, false);
  assert.equal(parseStrictJsonObject('{"prototype":{}}').ok, false);
  // Depth > 32
  const deep = '{"a":'.repeat(33) + "1" + "}".repeat(33);
  assert.equal(parseStrictJsonObject(deep).ok, false);
  // Numeric > 64 / exponent DoS / lone surrogate
  assert.equal(parseStrictJsonObject(`{"n":${"9".repeat(65)}}`).ok, false);
  assert.equal(parseStrictJsonObject('{"n":1e9999}').ok, false);
  assert.equal(parseStrictJsonObject('{"s":"\\uD800"}').ok, false);
  // Preserves explicit null
  const withNull = parseStrictJsonObject('{"data":{"note":null}}');
  assert.equal(withNull.ok, true);
  if (withNull.ok) {
    assert.equal(withNull.value.data.note, null);
  }

  // validateProblemTypeUri edge cases
  assert.equal(validateProblemTypeUri("about:blank"), "about:blank");
  assert.equal(
    validateProblemTypeUri("https://paymos.io/docs/errors/codes#invalid_request"),
    "https://paymos.io/docs/errors/codes#invalid_request",
  );
  assert.equal(validateProblemTypeUri("https://[::1]:8443/err"), "https://[::1]:8443/err");
  assert.equal(validateProblemTypeUri("https://user@example.com/err"), null);
  assert.equal(validateProblemTypeUri("https://example.com:/err"), null);
  assert.equal(validateProblemTypeUri("https://example.com:0/err"), null);
  assert.equal(validateProblemTypeUri("https://example.com:00443/err"), null);
  assert.equal(validateProblemTypeUri("https://example.com:65536/err"), null);
  assert.equal(validateProblemTypeUri("https://example.com/err[1]"), null);
  assert.equal(validateProblemTypeUri("https://example.com/%00bad"), null);
  assert.equal(validateProblemTypeUri("https://example.com/%7fbad"), null);
  assert.equal(validateProblemTypeUri("https://example.com/<script>"), null);
  // [MEDIUM-1] Reject multiple '#' fragments per RFC 3986
  assert.equal(validateProblemTypeUri("https://example.com/err#first#second"), null);
  assert.equal(
    validateProblemTypeUri("https://paymos.io/docs/errors/codes" + "#a#b"),
    null,
  );

  // isSafeProblemCode blocks credential prefixes & secrets
  assert.equal(isSafeProblemCode("validation_failed"), true);
  assert.equal(isSafeProblemCode("pk_test_bad"), false);
  assert.equal(isSafeProblemCode("whsec_leak"), false);
  assert.equal(isSafeProblemCode("customsecret123", ["customsecret123"]), false);

  // Null/non-object guards on input & errors items
  const fallbackProblem = createProblemDetails(null);
  assert.equal(fallbackProblem.status, 500);
  assert.equal(fallbackProblem.code, "internal_error");

  const sanitizedProblem = createProblemDetails({
    status: 400,
    code: "validation_failed",
    title: "Bad Request",
    detail: "Invalid field",
    errors: [null, "not-an-object", { code: "whsec_secret", message: "Bad value" }],
  });
  const firstErrItem = sanitizedProblem.errors?.at(0);
  assert.ok(firstErrItem);
  assert.equal(firstErrItem.code, "invalid");

  // Case-insensitive security header collision prevention!
  const httpRes = buildProblemDetailsHttpResponse({
    status: 405,
    code: "method_not_allowed",
    title: "Method Not Allowed",
    detail: "POST only.",
    extraHeaders: {
      Allow: "POST",
      "content-type": "text/html; charset=utf-8",
      "CACHE-CONTROL": "public, max-age=3600",
      "x-content-type-options": "disabled",
      "X-Request-Id": "req-123",
      "x-request-id": "req-duplicate-ignored",
    },
  });
  assert.equal(httpRes.headers["Content-Type"], "application/problem+json; charset=utf-8");
  assert.equal(httpRes.headers["X-Content-Type-Options"], "nosniff");
  assert.equal(httpRes.headers["Cache-Control"], "no-store");
  assert.equal(httpRes.headers.Allow, "POST");
  assert.equal(httpRes.headers["X-Request-Id"], "req-123");
  assert.equal("content-type" in httpRes.headers, false);
  assert.equal("CACHE-CONTROL" in httpRes.headers, false);
  assert.equal("x-content-type-options" in httpRes.headers, false);

  const reparsed = parseProblemDetails(httpRes.body);
  assert.ok(reparsed);
  assert.equal(reparsed.status, 405);

  // [MEDIUM-7] Explicit null options must not throw on parseProblemDetails or parsePaymosWebhookEvent
  const reparsedNullOpts = parseProblemDetails(httpRes.body, undefined, null);
  assert.ok(reparsedNullOpts);
  assert.equal(reparsedNullOpts.status, 405);

  const parsedEventNullOpts = parsePaymosWebhookEvent(SAMPLE_BODY, null);
  assert.equal(parsedEventNullOpts.ok, true);

  // [MEDIUM-6] Prototype-polluting webhook event_id / event_type must fail validation cleanly (400)
  for (const forbidden of ["__proto__", "constructor", "prototype"]) {
    const badIdBody = JSON.stringify({
      event_id: forbidden,
      event_type: "invoice.paid",
      version: 1,
      occurred_at: NOW,
      data: { invoice_id: "inv_1", status: "paid", is_test: false },
    });
    const parsedBad = parsePaymosWebhookEvent(badIdBody);
    assert.equal(parsedBad.ok, false);
    if (!parsedBad.ok) assert.equal(parsedBad.reason, "validation_error");
  }
});
