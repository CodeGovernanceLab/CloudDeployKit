import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import assert from "node:assert/strict";

import {
  buildSummaryPayload,
  isUnexpectedLoginRedirect,
  loadPlaywright,
  resolveWaitUntil,
  sanitizePathName,
} from "../scripts/playwright_readonly_verify.mjs";

test("isUnexpectedLoginRedirect flags /login and /auth redirects on non-login paths", () => {
  assert.equal(isUnexpectedLoginRedirect("/v2/", "https://example.workers.dev/login"), true);
  assert.equal(isUnexpectedLoginRedirect("/desk/overview", "https://example.workers.dev/auth/github"), true);
  assert.equal(isUnexpectedLoginRedirect("/v2/", "https://example.workers.dev/v2/"), false);
  assert.equal(isUnexpectedLoginRedirect("/login", "https://example.workers.dev/login"), false);
});

test("sanitizePathName produces clean filename fragments", () => {
  assert.equal(sanitizePathName("/"), "home");
  assert.equal(sanitizePathName("/v2/desk?tab=overview"), "v2_desk_tab_overview");
});

test("buildSummaryPayload emits sanitized fields without cookies or body text", () => {
  const payload = buildSummaryPayload({
    baseUrl: "https://example.workers.dev",
    writeGuard: { path: "/api/admin/kv-directory", status: 403, expected: 403, ok: true },
    results: [
      {
        path: "/v2/",
        final_path: "/",
        status: 200,
        selector: "#root",
        selector_ok: true,
        load_ms: 120,
        console_errors_count: 0,
        page_errors_count: 0,
      },
    ],
    passed: true,
  });
  const text = JSON.stringify(payload);
  assert.equal(payload.passed, true);
  assert.equal(payload.write_guard.ok, true);
  assert.equal(payload.pages.length, 1);
  assert.equal(text.includes("__readonly_verify"), false);
});

test("loadPlaywright resolves playwright from NODE_PATH directories", () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "cdk-pw-"));
  try {
    const pkgDir = path.join(tmp, "playwright");
    fs.mkdirSync(pkgDir, { recursive: true });
    fs.writeFileSync(path.join(pkgDir, "package.json"), JSON.stringify({ name: "playwright", main: "index.cjs" }));
    fs.writeFileSync(path.join(pkgDir, "index.cjs"), "module.exports = { chromium: { marker: 'ok' } };\n");
    const mod = loadPlaywright(tmp);
    assert.equal(mod.chromium.marker, "ok");
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test("resolveWaitUntil defaults to domcontentloaded and validates explicit overrides", () => {
  assert.equal(resolveWaitUntil({ path: "/v2/" }), "domcontentloaded");
  assert.equal(resolveWaitUntil({ path: "/v2/", wait_until: "load" }), "load");
  assert.equal(resolveWaitUntil({ path: "/v2/", waitUntil: "networkidle" }), "networkidle");
  assert.throws(() => resolveWaitUntil({ path: "/v2/", wait_until: "invalid" }), /Invalid wait_until/);
});
