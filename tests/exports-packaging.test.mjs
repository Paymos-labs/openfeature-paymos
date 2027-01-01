import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import {
  cpSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { createRequire } from "node:module";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import * as esmExports from "../dist/esm/index.js";

const require = createRequire(import.meta.url);
const cjsExports = require("../dist/cjs/index.js");

const __dirname = dirname(fileURLToPath(import.meta.url));
const ROOT = resolve(__dirname, "..");

function walkFiles(dir) {
  const files = [];
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    const full = join(dir, entry.name);
    if (entry.isDirectory()) files.push(...walkFiles(full));
    else files.push(full);
  }
  return files;
}

test("packaging: ESM and CJS exports are identical and expose core OpenFeature APIs", () => {
  const esmKeys = Object.keys(esmExports).sort();
  const cjsKeys = Object.keys(cjsExports).sort();
  assert.deepEqual(esmKeys, cjsKeys);

  for (const name of [
    "PaymosEntitlementHook",
    "PaymosEntitlementProvider",
    "PaymosWebhookEntitlementIngestor",
    "InMemoryPaymosEntitlementStore",
    "InMemoryPaymosDeduplicationStore",
    "signPaymosRequest",
    "verifyWebhookHttpRequest",
    "verifyPaymosWebhook",
    "redactSecrets",
    "sanitizeForDisplay",
    "createProblemDetails",
    "parseStrictJsonObject",
  ]) {
    assert.ok(name in esmExports, `Missing export ${name}`);
  }
});

test("packaging: package.json enforces zero runtime dependencies and OpenFeature peerDep", () => {
  const pkg = JSON.parse(readFileSync(resolve(ROOT, "package.json"), "utf8"));
  assert.equal(pkg.name, "@paymos/openfeature-hook");
  assert.match(pkg.version, /^\d+\.\d+\.\d+$/);
  assert.equal(pkg.license, "MIT");
  assert.equal(pkg.author, "Paymos Labs <support@paymos.io>");
  assert.equal(pkg.homepage, "https://paymos.io/docs/server-sdks");
  assert.equal(pkg.repository.url, "git+https://github.com/Paymos-labs/openfeature-paymos.git");
  assert.equal(pkg.sideEffects, false);
  assert.equal(pkg.scripts.test, "node --test");
  assert.deepEqual(pkg.dependencies, {});
  assert.equal(pkg.peerDependencies["@openfeature/server-sdk"], "^1.13.0");
  assert.equal(pkg.peerDependenciesMeta["@openfeature/server-sdk"].optional, true);
  assert.equal(pkg.engines.node, ">=20.0.0");
});

test("packaging: dist/ contains zero source maps and zero @openfeature imports in JS and .d.ts", () => {
  const distFiles = walkFiles(resolve(ROOT, "dist"));
  assert.ok(distFiles.length > 0);
  const maps = distFiles.filter((f) => f.endsWith(".map"));
  assert.deepEqual(maps, []);

  const openFeatureImportRe = /\b(?:require\s*\(|from\s+|import\s*\(?)\s*["']@openfeature\//;
  for (const file of distFiles.filter((f) => f.endsWith(".js") || f.endsWith(".d.ts"))) {
    const content = readFileSync(file, "utf8");
    assert.equal(
      openFeatureImportRe.test(content),
      false,
      `Emitted artifact must not import @openfeature: ${file}`,
    );
  }
});

test("[LOW-3] TypeScript assignability: standalone skipLibCheck=false AND real @openfeature/server-sdk compile cleanly", () => {
  const tscBin = require.resolve("typescript/bin/tsc");

  // 1. Standalone consumer WITHOUT @openfeature/server-sdk installed, under --skipLibCheck false
  const standaloneDir = mkdtempSync(join(tmpdir(), "paymos-of-standalone-"));
  try {
    const pkgDest = join(standaloneDir, "node_modules", "@paymos", "openfeature-hook");
    mkdirSync(pkgDest, { recursive: true });
    cpSync(resolve(ROOT, "package.json"), join(pkgDest, "package.json"));
    cpSync(resolve(ROOT, "dist"), join(pkgDest, "dist"), { recursive: true });
    // Provide @types/node only (zero @openfeature packages!) so Node built-in globals resolve under skipLibCheck: false
    const typesNodeSrc = resolve(ROOT, "node_modules", "@types", "node");
    const typesDest = join(standaloneDir, "node_modules", "@types");
    mkdirSync(typesDest, { recursive: true });
    symlinkSync(typesNodeSrc, join(typesDest, "node"), "junction");

    writeFileSync(join(standaloneDir, "package.json"), '{"type":"module"}\n', "utf8");
    writeFileSync(
      join(standaloneDir, "tsconfig.json"),
      JSON.stringify({
        compilerOptions: {
          target: "ES2022",
          module: "NodeNext",
          moduleResolution: "NodeNext",
          strict: true,
          exactOptionalPropertyTypes: true,
          skipLibCheck: false,
          noEmit: true,
        },
        include: ["consumer.ts"],
      }),
    );
    writeFileSync(
      join(standaloneDir, "consumer.ts"),
      [
        'import {',
        '  InMemoryPaymosEntitlementStore,',
        '  OPENFEATURE_ERROR_CODES,',
        '  PaymosEntitlementHook,',
        '  PaymosEntitlementProvider,',
        '  type OpenFeatureHook,',
        '  type OpenFeatureProvider,',
        '} from "@paymos/openfeature-hook";',
        'const store = new InMemoryPaymosEntitlementStore();',
        'const hook: OpenFeatureHook = new PaymosEntitlementHook({ store });',
        'const provider: OpenFeatureProvider = new PaymosEntitlementProvider({ store });',
        'export async function check() {',
        '  const res = await provider.resolveBooleanEvaluation("pro", false, { targetingKey: "u1" }, { error() {}, warn() {}, info() {}, debug() {} });',
        '  return res.errorCode === OPENFEATURE_ERROR_CODES.FLAG_NOT_FOUND && Boolean(hook);',
        '}',
      ].join("\n"),
    );

    execFileSync(process.execPath, [tscBin, "-p", join(standaloneDir, "tsconfig.json")], {
      cwd: standaloneDir,
      stdio: "pipe",
    });
  } finally {
    rmSync(standaloneDir, { recursive: true, force: true });
  }

  // 2. Real @openfeature/server-sdk consumer assignability under --strict --exactOptionalPropertyTypes
  const sdkCheckDir = mkdtempSync(join(tmpdir(), "paymos-of-sdkcheck-"));
  try {
    symlinkSync(resolve(ROOT, "node_modules"), join(sdkCheckDir, "node_modules"), "junction");
    writeFileSync(join(sdkCheckDir, "package.json"), '{"type":"module"}\n', "utf8");
    writeFileSync(
      join(sdkCheckDir, "tsconfig.json"),
      JSON.stringify({
        compilerOptions: {
          target: "ES2022",
          module: "NodeNext",
          moduleResolution: "NodeNext",
          strict: true,
          exactOptionalPropertyTypes: true,
          skipLibCheck: true,
          noEmit: true,
        },
        include: ["sdk-assign.ts"],
      }),
    );
    writeFileSync(
      join(sdkCheckDir, "sdk-assign.ts"),
      [
        'import { OpenFeature, ErrorCode, type Hook, type Provider } from "@openfeature/server-sdk";',
        'import {',
        '  InMemoryPaymosEntitlementStore,',
        '  PaymosEntitlementHook,',
        '  PaymosEntitlementProvider,',
        `} from ${JSON.stringify(resolve(ROOT, "dist", "esm", "index.js").replaceAll("\\", "/"))};`,
        'const store = new InMemoryPaymosEntitlementStore();',
        'const hook: Hook = new PaymosEntitlementHook({ store });',
        'const provider: Provider = new PaymosEntitlementProvider({ store, hooks: [hook] });',
        'export async function verifySdkTypes() {',
        '  await OpenFeature.setProviderAndWait("ts-check", provider);',
        '  const client = OpenFeature.getClient("ts-check");',
        '  client.addHooks(hook);',
        '  const details = await client.getBooleanDetails("pro", false, { targetingKey: "u1" });',
        '  return details.errorCode === ErrorCode.FLAG_NOT_FOUND;',
        '}',
      ].join("\n"),
    );
    execFileSync(process.execPath, [tscBin, "-p", join(sdkCheckDir, "tsconfig.json")], {
      cwd: sdkCheckDir,
      stdio: "pipe",
    });
  } finally {
    rmSync(sdkCheckDir, { recursive: true, force: true });
  }
});

test("assets: paymos-monochrome.svg is pure currentColor with zero scripts/handlers/colors", () => {
  const svg = readFileSync(resolve(ROOT, "assets", "paymos-monochrome.svg"), "utf8");
  assert.ok(svg.includes('xmlns="http://www.w3.org/2000/svg"'));
  assert.ok(svg.includes('fill="currentColor"'));
  assert.equal(/<script/i.test(svg), false);
  assert.equal(/\b(?:xlink:)?href\s*=/i.test(svg), false);
  assert.equal(/\bon[a-z]+\s*=/i.test(svg), false);
  assert.equal(/#[0-9a-f]{3,8}\b/i.test(svg), false);
  assert.equal(/\b(?:rgb|hsl)a?\s*\(/i.test(svg), false);
  assert.equal(/<style/i.test(svg), false);
});
