import assert from "node:assert/strict";
import { performance } from "node:perf_hooks";
import test from "node:test";

import {
  containsAnchoredSecretPrefix,
  maskKey,
  REDACTED,
  redactAndTruncate,
  redactSecrets,
  sanitizeForDisplay,
  scrubControlChars,
} from "../dist/esm/index.js";

test("redactor: Esc2Mode.All catches 2-byte alpha/underscore ESC inside control strings", () => {
  const dcsWithEscM = "\x1bPsk\x1bM_test_SECRET99\x1b\\";
  const r1 = redactSecrets(dcsWithEscM);
  assert.equal(r1.includes("SECRET99"), false);
  assert.equal(sanitizeForDisplay(dcsWithEscM).includes("SECRET99"), false);

  const apcWithEscD = "\x1b_sk\x1bD_test_SECRET88\x1b\\";
  assert.equal(redactSecrets(apcWithEscD).includes("SECRET88"), false);
});

test("redactor: Esc2Mode VT100/NonIdent/NonAlpha catches v1= and HMAC-SHA256 splits", () => {
  const sig = "a".repeat(64);
  const v1Split = `v\x1b7\x1b1=${sig}`;
  assert.equal(redactSecrets(v1Split).includes(sig), false);

  const hmacSplit = "HMAC-SHA\x1b7\x1b256 pk_test_key:AbCdEfGhIjKlMnOpQrStUvWxYz012345";
  assert.equal(redactSecrets(hmacSplit).includes("AbCdEfGhIjKlMnOpQrStUvWxYz012345"), false);
});

test("redactor: 5-bit selective control-string unwrap handles all 5 kinds + ident introducers", () => {
  const oscAndDcs = "\x1b]0;noise\x07\x1bPsk_test_SEL111\x1b\\";
  assert.equal(redactSecrets(oscAndDcs).includes("SEL111"), false);

  const oscAndApcBareUnderscore = "\x1b]0;noise\x07sk\x1b_test_SEL222\x1b\\";
  assert.equal(redactSecrets(oscAndApcBareUnderscore).includes("SEL222"), false);

  const pmAndSos = "\x1b^noise\x1b\\\x1bXpk_test_SEL333\x1b\\";
  assert.equal(redactSecrets(pmAndSos).includes("SEL333"), false);

  const dcsAndOsc = "\x1bPnoise\x1b\\\x1b]0;whsec_SEL444\x07";
  assert.equal(redactSecrets(dcsAndOsc).includes("SEL444"), false);
});

test("redactor: no intermediate-pass skipping catches multi-layer percent + OSC evasions", () => {
  // Pass 2 exposes sk\x1b]0;hi\x07_test_%2520SECRET99 before Pass 4 turns %20 into space.
  const vecA = "%2573k%1b]0;hi%07_test_%25252520SECRET99";
  assert.equal(redactSecrets(vecA).includes("SECRET99"), false);
  assert.equal(sanitizeForDisplay(vecA).includes("SECRET99"), false);

  // Pass 1 exposes valid OSC before Pass 2 decodes %0a into newline aborting OSC.
  const vecB = "sk%1b]%250afoo%07_test_SECRET99";
  assert.equal(redactSecrets(vecB).includes("SECRET99"), false);
  assert.equal(sanitizeForDisplay(vecB).includes("SECRET99"), false);

  // OSC containing %0a at pass 0 stripped before %2573 decodes to 's'.
  const vecC = "%2573k\x1b]%0afoo\x07_test_SECRET99";
  assert.equal(redactSecrets(vecC).includes("SECRET99"), false);
});

test("redactor: bounded follow-up control-strip queue catches post-strip decoded ANSI", () => {
  const payload = ["s\x1b[31m%1\x1b[31mb[31mk", "live", "REALSECRET999"].join("_");
  assert.equal(redactSecrets(payload).includes("REALSECRET999"), false);
  assert.equal(sanitizeForDisplay(payload).includes("REALSECRET999"), false);
});

test("redactor: cumulative decodePass + seenRemPasses fails closed on 7..12-pass ANSI-split", () => {
  const split7 = "%252525252525\x1b[31m61";
  assert.equal(redactSecrets(split7), REDACTED);

  const split8 = "%2525252525\x1b[31m2561";
  assert.equal(redactSecrets(split8), REDACTED);

  const split9 = "%\x1b[31m25252525252561";
  assert.equal(redactSecrets(split9), REDACTED);

  const split12 = "%252525252525\x1b[31m252525252561";
  assert.equal(redactSecrets(split12), REDACTED);
});

test("redactor: zero \\x1b[R CSI fusion preserves [REDACTED] marker intact", () => {
  assert.equal(scrubControlChars("\x1b[REDACTED]"), REDACTED);
  const dynSecret = ["sk", "test", "fusion123456"].join("_");
  const out = sanitizeForDisplay(`\x1b${dynSecret}`);
  assert.equal(out, REDACTED);
  assert.equal(out.includes("EDACTED]"), true);
  assert.equal(out.startsWith("[REDACTED]"), true);
});

test("redactor: UTF-8/Unicode strings (Ü, ß, 😀, Привет, 支付) preserved safely", () => {
  const sample = "Über Straße 😀 Привет 支付 order-123";
  assert.equal(redactSecrets(sample), sample);
  assert.equal(sanitizeForDisplay(sample), sample);

  const truncated = redactAndTruncate("😀😀😀😀😀", 6);
  // Must never emit unpaired UTF-16 surrogates.
  assert.equal(truncated.isWellFormed(), true);
  assert.ok(truncated.length <= 6);

  const withSecret = "Привет " + ["pk", "test", "abc12345"].join("_") + " 支付";
  const cleaned = sanitizeForDisplay(withSecret);
  assert.equal(cleaned, `Привет ${REDACTED} 支付`);
});

test("redactor: anchored secret prefix check allows benign IDs and catches bare prefixes", () => {
  assert.equal(containsAnchoredSecretPrefix("inv_orders_live_1"), false);
  assert.equal(containsAnchoredSecretPrefix("orders_live_1"), false);
  assert.equal(containsAnchoredSecretPrefix("task_live_1"), false);
  assert.equal(containsAnchoredSecretPrefix("pk_"), true);
  assert.equal(containsAnchoredSecretPrefix("sk_"), true);
  assert.equal(containsAnchoredSecretPrefix("rk_"), true);
  assert.equal(containsAnchoredSecretPrefix("rs_"), true);
  assert.equal(containsAnchoredSecretPrefix("whsec_"), true);
  assert.equal(containsAnchoredSecretPrefix("wgt_"), true);

  assert.equal(maskKey("pk_test_1234567890"), "pk_test_****");
  assert.equal(maskKey("bad\nkey"), "(invalid)");
});

test("redactor: RFC 9110 challenge params vs real auth headers + quote nesting", () => {
  const challenge = 'WWW-Authenticate: Bearer realm="paymos", error="invalid_token"';
  assert.equal(redactSecrets(challenge), challenge);

  const authPrefix = ["Authorization", "Bearer"].join(": ");
  const realTokenHeader = `${authPrefix} eyJhbGciOiJIUzI1NiJ9.payload.sig`;
  assert.equal(redactSecrets(realTokenHeader), `${authPrefix} ${REDACTED}`);

  const contraction = "don't expose users' Bearer eyJhbGciOiJIUzI1NiJ9.abc.def at 5 o'clock";
  const redactedContraction = redactSecrets(contraction);
  assert.equal(redactedContraction.includes("eyJhbGciOiJIUzI1NiJ9"), false);
  assert.equal(redactedContraction.includes("don't"), true);
});

test("redactor: [CRITICAL-1] nF ESC & 0-param CSI preserve ident final and never truncate [REDACTED]", () => {
  const secretDyn = ["sk", "test", "SECRET99"].join("_");
  const whsecDyn = ["whsec", "MYWEBHOOK99"].join("_");

  // 5 split-secret PoCs across nF ESC, 7-bit 0-param CSI, 8-bit 0x9b CSI, and multi-intermediate nF ESC
  const splitPocs = [
    `\x1b sk\x1b[31m_test_SECRET99`,
    `\x1b[sk\x1b[31m_test_SECRET99`,
    `\x1b whsec\x1b[31m_MYWEBHOOK99`,
    `\u009bsk\x1b[31m_test_SECRET99`,
    `\x1b !"#sk\x1b[31m_test_SECRET99`,
  ];
  for (const poc of splitPocs) {
    const r = redactSecrets(poc);
    assert.equal(r.includes("SECRET99"), false, `redactSecrets leaked on ${JSON.stringify(poc)}: ${JSON.stringify(r)}`);
    assert.equal(r.includes("MYWEBHOOK99"), false, `redactSecrets leaked whsec on ${JSON.stringify(poc)}: ${JSON.stringify(r)}`);
    const d = sanitizeForDisplay(poc);
    assert.equal(d, REDACTED, `sanitizeForDisplay must yield exact [REDACTED] for ${JSON.stringify(poc)}, got ${JSON.stringify(d)}`);
  }

  // 6 [REDACTED] preservation PoCs (must NEVER truncate "[REDACTED]" to "REDACTED]")
  const directPocs = [
    `\x1b ${secretDyn}`,
    `\x1b[${secretDyn}`,
    `\u009b${secretDyn}`,
    `\x1b !"#${secretDyn}`,
    `\x1b ${whsecDyn}`,
    `\x1b[31${REDACTED}`,
  ];
  for (const poc of directPocs) {
    const d = sanitizeForDisplay(poc);
    assert.equal(d, REDACTED, `Expected exact [REDACTED] for ${JSON.stringify(poc)}, got ${JSON.stringify(d)}`);
  }
  assert.equal(scrubControlChars(`\x1b ${REDACTED}`), REDACTED);
  assert.equal(scrubControlChars(`\x1b[${REDACTED}`), REDACTED);
  assert.equal(scrubControlChars(`\u009b${REDACTED}`), REDACTED);
  assert.equal(scrubControlChars(`\x1b !"#${REDACTED}`), REDACTED);
});

test("redactor: [CRITICAL-2] braced Unicode escapes with 12+ leading zeros fail closed and redact", () => {
  // 7-pass evasion via 12+ leading zeros + embedded ANSI must fail closed to [REDACTED]
  const depthPoc = "%252525252525\\u{000000000000\x1b[31m61}";
  assert.equal(redactSecrets(depthPoc), REDACTED);
  assert.equal(sanitizeForDisplay(depthPoc), REDACTED);

  // Braced Unicode single- and double-escaped splits
  const bracedSingle = "s\\u{000000000000\x1b[31m6b}_test_SECRET99";
  assert.equal(redactSecrets(bracedSingle).includes("SECRET99"), false);
  assert.equal(sanitizeForDisplay(bracedSingle).includes("SECRET99"), false);

  const bracedDouble = "s\\\\u{000000000000\x1b[31m6b}_test_SECRET99";
  assert.equal(redactSecrets(bracedDouble).includes("SECRET99"), false);
  assert.equal(sanitizeForDisplay(bracedDouble).includes("SECRET99"), false);

  // Follow-up control-strip queue triggered via braced Unicode \u{0000000000001b}
  const bracedFollowUp = [
    "s\x1b[31m\\u{000000000000\x1b[31m1b}[31mk",
    "live",
    "REALSECRET999",
  ].join("_");
  assert.equal(redactSecrets(bracedFollowUp).includes("REALSECRET999"), false);
  assert.equal(sanitizeForDisplay(bracedFollowUp).includes("REALSECRET999"), false);
});

test("redactor: [CRITICAL-3] Basic auth credentials redacted cleanly before @, %40, %25252540, ?, ! with zero FPs", () => {
  const basicPocs = [
    "%2542asic%1b[31m dXNlcjpwYXNz%25252540",
    "Basic dXNlcjpwYXNz@",
    "Basic dXNlcjpwYXNz%40",
    "Basic dXNlcjpwYXNz?x=1",
    "Basic dXNlcjpwYXNz!",
    'Basic "dXNlcjpwYXNz@"',
  ];
  for (const poc of basicPocs) {
    const r = redactSecrets(poc);
    assert.equal(r.includes("dXNlcjpwYXNz"), false, `redactSecrets leaked Basic token on ${JSON.stringify(poc)}: ${JSON.stringify(r)}`);
    assert.equal(r.includes(REDACTED), true, `redactSecrets missed [REDACTED] on ${JSON.stringify(poc)}`);
    const d = sanitizeForDisplay(poc);
    assert.equal(d.includes("dXNlcjpwYXNz"), false, `sanitizeForDisplay leaked Basic token on ${JSON.stringify(poc)}: ${JSON.stringify(d)}`);
    assert.equal(d.includes("\x1b"), false);
  }

  // Non-FP guarantees: RFC 9110 challenge params & benign prose/percent values preserved untouched
  assert.equal(redactSecrets("Basic realm=Paymos"), "Basic realm=Paymos");
  assert.equal(redactSecrets("Basic 100%valid"), "Basic 100%valid");
});

test("redactor: [R2-CRITICAL-1] CSI intermediate/non-digit params, inner 0-param resets, and explicit CSI secrets", () => {
  // Class A: CSI with intermediate byte (' ', '"', '!') or non-digit param (=, :, ;, ?) before credential
  const classAPocs = [
    "\x1b[ sk\x1b[31m_test_SECRET99",
    '\x1b["sk\x1b[31m_test_SECRET99',
    "\x1b[!sk\x1b[31m_test_SECRET99",
    "\x1b[=sk\x1b[31m_test_SECRET99",
    "\x1b[:sk\x1b[31m_test_SECRET99",
    "\x1b[;sk\x1b[31m_test_SECRET99",
    "\x1b[?sk\x1b[31m_test_SECRET99",
    "\u009b sk\x1b[31m_test_SECRET99",
    "\u009b=sk\x1b[31m_test_SECRET99",
    "\x1b[31 sk\x1b[31m_test_SECRET99",
  ];
  for (const poc of classAPocs) {
    const r = redactSecrets(poc);
    assert.equal(r.includes("SECRET99"), false, `Class A redactSecrets leaked on ${JSON.stringify(poc)}: ${JSON.stringify(r)}`);
    const d = sanitizeForDisplay(poc);
    assert.equal(d, REDACTED, `Class A sanitizeForDisplay mismatch on ${JSON.stringify(poc)}: ${JSON.stringify(d)}`);
  }

  // Class B: Leading nF/CSI combined with inner 0-param CSI reset (\x1b[m, \x1b[K, \u009bm)
  const classBPocs = [
    "\x1b sk\x1b[m_test_SECRET99",
    "\x1b[sk\x1b[m_test_SECRET99",
    "\x1b[sk\x1b[K_test_SECRET99",
    "\x1b sk\x1b[K_test_SECRET99",
    "\x1b[sk\u009bm_test_SECRET99",
    "\x1b[=sk\x1b[m_test_SECRET99",
    "\x1b[s\x1b[mk_test_SECRET99",
  ];
  for (const poc of classBPocs) {
    const r = redactSecrets(poc);
    assert.equal(r.includes("SECRET99"), false, `Class B redactSecrets leaked on ${JSON.stringify(poc)}: ${JSON.stringify(r)}`);
    const d = sanitizeForDisplay(poc);
    assert.equal(d, REDACTED, `Class B sanitizeForDisplay mismatch on ${JSON.stringify(poc)}: ${JSON.stringify(d)}`);
  }

  // Explicit caller secret split by CSI + digit SGR or 0-param reset
  for (const expPoc of ["\x1b[mysecret\x1b[31m123", "\x1b[mysecret\x1b[m123"]) {
    const r = redactSecrets(expPoc, ["mysecret123"]);
    assert.equal(r.includes("mysecret"), false, `Explicit secret leaked on ${JSON.stringify(expPoc)}: ${JSON.stringify(r)}`);
    assert.equal(r.includes("123"), false, `Explicit secret tail leaked on ${JSON.stringify(expPoc)}: ${JSON.stringify(r)}`);
    assert.equal(sanitizeForDisplay(expPoc, ["mysecret123"]), REDACTED);
  }
});

test("redactor: [R3-CRITICAL-1] TokenLead catches inner nF ESC (1A), C0/C1/control-string after lead (1B), cross-prefix CSI (1C), and stays O(N)", () => {
  // Sub-class 1A: Inner nF ESC splice across all built-in schemes + explicit secrets
  const sub1A = [
    ["\x1b[sk\x1b m_test_SECRET99", "SECRET99"],
    ["\x1b sk\x1b m_test_SECRET99", "SECRET99"],
    ["\x1b sk_l\x1b aive_SECRET99", "SECRET99"],
    ["\x1b[whs\x1b aec_MYWEBHOOK99", "MYWEBHOOK99"],
    ["\x1b[wg\x1b at_TOKEN99", "TOKEN99"],
    ["\x1b[Bas\x1b aic dXNlcjpwYXNz", "dXNlcjpwYXNz"],
    ["\x1b[Tok\x1b aen SECRETTOKEN99", "SECRETTOKEN99"],
    ["\x1b[HMAC\x1b a-SHA256 mykey:SIG123456", "SIG123456"],
    ["\x1b[v\x1b a1=0123456789abcdef0123456789abcdef", "0123456789abcdef0123456789abcdef"],
  ];
  for (const [poc, leak] of sub1A) {
    assert.equal(redactSecrets(poc).includes(leak), false, `1A redactSecrets leaked on ${JSON.stringify(poc)}`);
    assert.equal(sanitizeForDisplay(poc).includes(leak), false, `1A sanitizeForDisplay leaked on ${JSON.stringify(poc)}`);
  }
  const exp1A = "\x1b[mysecret\x1b a123";
  assert.equal(redactSecrets(exp1A, ["mysecret123"]).includes("mysecret"), false);
  assert.equal(sanitizeForDisplay(exp1A, ["mysecret123"]), REDACTED);

  // Sub-class 1B: C0/DEL/C1 controls, percent/hex-decoded NUL, or control strings after CSI lead
  const sub1B = [
    ["\x1b[s\x00k\x1b[m_test_SECRET99", "SECRET99"],
    ["\x1b[s\x7fk\x1b[m_test_SECRET99", "SECRET99"],
    ["\x1b[s\x07k\x1b[m_test_SECRET99", "SECRET99"],
    ["\x1b[s\u0090noise\u009ck\x1b[m_test_SECRET99", "SECRET99"],
    ["\x1b[s\u009d0;hi\x07k\x1b[K_test_SECRET99", "SECRET99"],
    ["\x1b[s%00k\x1b[m_test_SECRET99", "SECRET99"],
    ["\x1b[s\\x00k\x1b[m_test_SECRET99", "SECRET99"],
    ["\x1b[w\x00hsec\x1b[m_MYWEBHOOK99", "MYWEBHOOK99"],
    ["\x1b[B\x00earer\x1b[m SECRETTOKEN99", "SECRETTOKEN99"],
    ["\x1b[B\x00asic\x1b[m dXNlcjpwYXNz", "dXNlcjpwYXNz"],
    ["\x1b[v\x001=\x1b[m0123456789abcdef0123456789abcdef", "0123456789abcdef0123456789abcdef"],
  ];
  for (const [poc, leak] of sub1B) {
    assert.equal(redactSecrets(poc).includes(leak), false, `1B redactSecrets leaked on ${JSON.stringify(poc)}`);
    assert.equal(sanitizeForDisplay(poc).includes(leak), false, `1B sanitizeForDisplay leaked on ${JSON.stringify(poc)}`);
  }
  const exp1B = "\x1b[m\x00ysecret\x1b[m123";
  assert.equal(redactSecrets(exp1B, ["mysecret123"]).includes("ysecret"), false);
  assert.equal(sanitizeForDisplay(exp1B, ["mysecret123"]), REDACTED);

  // Sub-class 1C: Cross-prefix CSI collisions
  const sub1C = [
    ["\x1b[sk_t\x1b[best_SECRET99", "SECRET99"],
    ["\x1b sk_t\x1b[best_SECRET99", "SECRET99"],
    ["\x1b[sk_liv\x1b[be_SECRET99", "SECRET99"],
    ["\x1b[whs\x1b[bec_MYWEBHOOK99", "MYWEBHOOK99"],
    ["\x1b[pk_t\x1b[best_PUBKEY999", "PUBKEY999"],
    ["\x1b[Be\x1b[barer SECRETTOKEN99", "SECRETTOKEN99"],
    ["\x1b Be\x1b[barer SECRETTOKEN99", "SECRETTOKEN99"],
    ["\x1b[HMAC-SH\x1b[bA256 mykey:SIG123456", "SIG123456"],
    ["\x1b[v1=\x1b[v10123456789abcdef0123456789abcdef", "0123456789abcdef0123456789abcdef"],
  ];
  for (const [poc, leak] of sub1C) {
    assert.equal(redactSecrets(poc).includes(leak), false, `1C redactSecrets leaked on ${JSON.stringify(poc)}`);
    assert.equal(sanitizeForDisplay(poc).includes(leak), false, `1C sanitizeForDisplay leaked on ${JSON.stringify(poc)}`);
  }
  const exp1C1 = "\x1b[mysecret\x1b[my123";
  assert.equal(redactSecrets(exp1C1, ["mysecrety123"]).includes("mysecret"), false);
  assert.equal(sanitizeForDisplay(exp1C1, ["mysecrety123"]), REDACTED);

  const exp1C2 = "\x1b mysecr\x1b[bet123";
  assert.equal(redactSecrets(exp1C2, ["mysecret123"]).includes("mysecr"), false);
  assert.equal(sanitizeForDisplay(exp1C2, ["mysecret123"]), REDACTED);

  // O(N) adversarial lookahead stress: contiguous skip cache prevents quadratic blowup
  const adv1 = "\x1b[s".repeat(10_000) + "\x00".repeat(10_000);
  const adv2 = "\x1b[s".repeat(5_000) + "a" + "\x00".repeat(5_000);
  const t0 = performance.now();
  assert.equal(redactSecrets(adv1), adv1);
  assert.equal(redactSecrets(adv2), adv2);
  const dt = performance.now() - t0;
  assert.ok(dt < 300, `Expected O(N) TokenLead lookahead stress < 300 ms, got ${dt.toFixed(1)} ms`);
});

test("redactor: [R3-HIGH-1] JSON-escaped quoted auth credentials redacted cleanly with zero FPs", () => {
  const authBearerPrefix = ["Authorization", "Bearer"].join(": ");
  const jsonQuotedPocs = [
    ['{"h":"Bearer \\"REALTOKEN99\\""}', "REALTOKEN99"],
    [`{"auth":"${authBearerPrefix} \\"eyJhbGciOiJIUzI1NiJ9.payload.sig\\""}`, "eyJhbGciOiJIUzI1NiJ9"],
    ['{"h":"Basic \\"dXNlcjpwYXNz\\""}', "dXNlcjpwYXNz"],
    ['{"h":"Token \\"MYSECRET99\\""}', "MYSECRET99"],
    ['{"h":"HMAC-SHA256 \\"mykey:SIG123456\\""}', "SIG123456"],
    ['{"h":"Bearer \\\'REALTOKEN99\\\'"}', "REALTOKEN99"],
    ['{"h":"Bearer \\\\\\"REALTOKEN99\\\\\\""}', "REALTOKEN99"],
  ];
  for (const [poc, leak] of jsonQuotedPocs) {
    const r = redactSecrets(poc);
    assert.equal(r.includes(leak), false, `R3-HIGH-1 redactSecrets leaked on ${poc}: ${r}`);
    assert.equal(r.includes(REDACTED), true, `R3-HIGH-1 missed [REDACTED] on ${poc}`);
    assert.equal(sanitizeForDisplay(poc).includes(leak), false);
  }

  // Non-FP guarantees: closing quotes, RFC 9110 challenges, prose words, and error messages untouched
  const nonFps = [
    '{"a":"\\"Bearer \\"foo12345"}',
    '{"h":"Bearer realm=\\"paymos\\""}',
    '{"error":"missing Bearer ","code":"ERR_401"}',
    '{"msg":"expected Bearer \\"token\\" header"}',
  ];
  for (const benign of nonFps) {
    assert.equal(redactSecrets(benign), benign, `Unexpected false positive on ${benign}`);
  }
});

test("redactor: [R4-CRITICAL-1, R4-HIGH-1, R4-LOW-1] watermark scanStart, adjacent prefix alnum/underscore, and v1 long whitespace", () => {
  // R4-CRITICAL-1: Non-monotonic lookahead watermark must never poison earlier control strings
  const r4CritPocs = [
    ["\x1b[w\x1b[sk\u0090x\u009c_\x1b[mtest_SE\u0090CRET9999999999", "9999999999"],
    ["\x1b[w\x1b[sk\u009dx\x07_\x1b[mtest_SE\u009dCRET9999999999", "9999999999"],
    ["\x1b[s\x1b[wh\u009dx\x07s\x1b[mec_MYWEB\u009dHOOK999999999", "999999999"],
    ["\x1b[s\x1b[Be\u0090x\u009ca\x1b[mrer MY\u0090SUPERSECRETTOKEN99", "SUPERSECRETTOKEN99"],
  ];
  for (const [poc, leak] of r4CritPocs) {
    assert.equal(redactSecrets(poc).includes(leak), false, `R4-CRITICAL-1 redactSecrets leaked on ${JSON.stringify(poc)}`);
    assert.equal(sanitizeForDisplay(poc).includes(leak), false, `R4-CRITICAL-1 sanitizeForDisplay leaked on ${JSON.stringify(poc)}`);
  }
  const r4Exp = "\x1b[w\x1b[my\u0090x\u009cs\x1b[mecret12\u00903456789";
  assert.equal(redactSecrets(r4Exp, ["mysecret123456789"]).includes("3456789"), false);
  assert.equal(sanitizeForDisplay(r4Exp, ["mysecret123456789"]).includes("3456789"), false);

  // Interleaved short + giant unterminated OSC must stay strictly O(N) (< 60 ms)
  const giantOsc = "\x1b[s\u009dx\x07".repeat(2_000) + "\x1b]0;" + "a".repeat(20_000);
  const tOsc = performance.now();
  assert.equal(redactSecrets(giantOsc), giantOsc);
  const dtOsc = performance.now() - tOsc;
  assert.ok(dtOsc < 100, `Expected O(N) interleaved short+giant OSC < 100 ms, got ${dtOsc.toFixed(1)} ms`);

  // R4-HIGH-1: CSI/nF introducers preceded by alnum/underscore still create a strip gap -> must redact
  const r4HighPocs = [
    ["prefix\x1b[sk\x1b[m_test_SECRET99", "SECRET99"],
    ["log1\x1b[sk\x1b[m_test_SECRET99", "SECRET99"],
    ["foo\x1b sk\x1b[m_test_SECRET99", "SECRET99"],
    ["key1\x1b[sk\x1b a_test_SECRET99", "SECRET99"],
    ["a\x1b[whsec\x1b[m_MYWEBHOOK99", "MYWEBHOOK99"],
    ["a\x1b[Bearer\x1b[m SECRETTOKEN99", "SECRETTOKEN99"],
    ["a\x1b[Basic\x1b[m dXNlcjpwYXNz", "dXNlcjpwYXNz"],
    ["a\x1b[v1\x1b[m=0123456789abcdef0123456789abcdef", "0123456789abcdef0123456789abcdef"],
    ["x_\x1b[Bearer\x1b[m SECRETTOKEN99", "SECRETTOKEN99"],
    ["foo%1b[sk%1b[m_test_SECRET99", "SECRET99"],
  ];
  for (const [poc, leak] of r4HighPocs) {
    assert.equal(redactSecrets(poc).includes(leak), false, `R4-HIGH-1 redactSecrets leaked on ${JSON.stringify(poc)}`);
    assert.equal(sanitizeForDisplay(poc).includes(leak), false, `R4-HIGH-1 sanitizeForDisplay leaked on ${JSON.stringify(poc)}`);
  }

  // R4-LOW-1: v1 with >= 11 whitespace chars before '=' + O(N) 20 KB whitespace stress
  const v1LongWs = "\x1b[v1" + " ".repeat(11) + "\x1b[m=0123456789abcdef0123456789abcdef";
  assert.equal(redactSecrets(v1LongWs).includes("0123456789abcdef0123456789abcdef"), false);
  assert.equal(
    redactSecrets(v1LongWs, ["verysecret123"]).includes("0123456789abcdef0123456789abcdef"),
    false,
  );
  assert.equal(sanitizeForDisplay(v1LongWs).includes("0123456789abcdef0123456789abcdef"), false);

  const v1SplitWs = "\x1b[v1   \x1b[m    \x1b[K     =0123456789abcdef0123456789abcdef";
  assert.equal(redactSecrets(v1SplitWs).includes("0123456789abcdef0123456789abcdef"), false);

  const v1WsStress = "\x1b[v1" + " ".repeat(20_000);
  const tWs = performance.now();
  assert.equal(redactSecrets(v1WsStress), v1WsStress);
  const dtWs = performance.now() - tWs;
  assert.ok(dtWs < 50, `Expected O(N) v1 20 KB whitespace < 50 ms, got ${dtWs.toFixed(1)} ms`);

  const v1InterleavedWsStress = "\x1b[v".repeat(2000) + "1" + (" \x1b[m").repeat(2000);
  const tWsInterleaved = performance.now();
  assert.equal(redactSecrets(v1InterleavedWsStress), v1InterleavedWsStress);
  const dtWsInterleaved = performance.now() - tWsInterleaved;
  assert.ok(
    dtWsInterleaved < 100,
    `Expected O(N) interleaved v1+space+CSI stress < 100 ms, got ${dtWsInterleaved.toFixed(1)} ms`,
  );
});

test("redactor: [R2-HIGH-1] 26 KB and 100 KB all_5_plus_vt + CSI + decoy WWW-Authenticate stay fast and fail closed at 1 MiB budget", () => {
  const p6 = "%252525252561";
  const block =
    '\x1b]0;osc\x07\x1bPdcs\x1b\\\x1bXsos\x1b\\\x1b^pm\x1b\\\x1b_apc\x1b\\\x1b7\x1b8\x1bM\x1b1\x1b[aWWW-Authenticate: Bearer realm="paymos", Basic realm="paymos" ';
  const stress26k = p6 + block.repeat(Math.ceil(26_000 / block.length));
  const stress100k = p6 + block.repeat(Math.ceil(100_000 / block.length));

  // Warm up JIT
  for (let w = 0; w < 3; w += 1) {
    redactSecrets(p6 + block.repeat(20));
  }

  const t26 = performance.now();
  assert.equal(redactSecrets(stress26k), stress26k);
  const dt26 = performance.now() - t26;
  assert.ok(dt26 < 800, `Expected 26 KB decoy stress < 800 ms, got ${dt26.toFixed(1)} ms`);

  const t100 = performance.now();
  assert.equal(redactSecrets(stress100k), stress100k);
  const dt100 = performance.now() - t100;
  assert.ok(dt100 < 2500, `Expected 100 KB decoy stress < 2500 ms, got ${dt100.toFixed(1)} ms`);

  // 1 MiB adversarial multi-mode input trips MAX_DERIVED_VIEW_CHARS and fails closed fast
  const stress1mb = p6 + block.repeat(Math.ceil(1_048_576 / block.length));
  assert.equal(redactSecrets(stress1mb), REDACTED);

  // Plain 1 MiB benign text (zero escapes/controls) passes through untouched with zero FPs
  const plain1mb = "normal_invoice_log_entry_123456 ".repeat(32_768);
  assert.equal(redactSecrets(plain1mb), plain1mb);
});

test("redactor: [LOW-2] 26 KB p6 + all_5_plus_vt completes fast with linear O(N) scaling and bounded heap", () => {
  const p6 = "%252525252561";
  const block =
    "\x1b]0;osc\x07\x1bPdcs\x1b\\\x1bXsos\x1b\\\x1b^pm\x1b\\\x1b_apc\x1b\\\x1b7\x1b8\x1bM\x1b1hello_world_0123456789";
  const repeats26k = Math.ceil(26_000 / block.length);
  const stress26k = p6 + block.repeat(repeats26k);
  assert.ok(stress26k.length >= 26_000);

  // Warm up V8 JIT thoroughly before measuring so shared CI runners stay deterministic.
  for (let w = 0; w < 3; w += 1) {
    redactSecrets(p6 + block.repeat(30));
  }

  const heapBefore = process.memoryUsage().heapUsed;
  const t0 = performance.now();
  const out26k = redactSecrets(stress26k);
  const elapsed26kMs = performance.now() - t0;
  const heapDeltaMb = (process.memoryUsage().heapUsed - heapBefore) / (1024 * 1024);

  assert.equal(out26k, stress26k);
  assert.ok(
    elapsed26kMs < 800,
    `Expected fast O(N) execution on 26 KB stress input, got ${elapsed26kMs.toFixed(1)} ms`,
  );
  assert.ok(
    heapDeltaMb < 16,
    `Expected bounded heap delta, got ${heapDeltaMb.toFixed(2)} MB (elapsed ${elapsed26kMs.toFixed(1)} ms)`,
  );

  // Linear scaling check: 81 KB (~3x input size) must scale linearly vs 27 KB.
  // Take the minimum of 3 samples each to filter out single-run GC/OS preemption jitter on shared CI runners.
  const stress27k = p6 + block.repeat(Math.ceil(27_000 / block.length));
  const stress81k = p6 + block.repeat(Math.ceil(81_000 / block.length));
  const measureMin = (input) => {
    let best = Infinity;
    for (let s = 0; s < 3; s += 1) {
      const start = performance.now();
      assert.equal(redactSecrets(input), input);
      const elapsed = performance.now() - start;
      if (elapsed < best) best = elapsed;
    }
    return best;
  };
  const dur27 = Math.max(1, measureMin(stress27k));
  const dur81 = measureMin(stress81k);

  const ratio = dur81 / dur27;
  assert.ok(
    ratio < 5.5,
    `Expected linear O(N) scaling (81 KB / 27 KB < 5.5x), got ${ratio.toFixed(2)}x (${dur27.toFixed(1)} ms vs ${dur81.toFixed(1)} ms)`,
  );
});
