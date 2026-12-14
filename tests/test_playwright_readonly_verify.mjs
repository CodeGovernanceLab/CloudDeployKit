import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import assert from "node:assert/strict";

import {
  DESKTOP_VIEWPORT,
  MOBILE_VIEWPORT,
  buildSummaryPayload,
  detectEmptyOrPlaceholderSections,
  evaluateFreshness,
  extractNewestDataTimestamp,
  formatRedactedCountsLine,
  isUnexpectedLoginRedirect,
  loadPlaywright,
  redactText,
  resolveViewports,
  resolveWaitUntil,
  sanitizePathName,
  sanitizeUrlPath,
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

test("redactText and sanitizeUrlPath strip account ids, amounts, tokens, emails, and query params", () => {
  const dirty = "Account DU1234567 balance $45,123.89 for alice@example.com Bearer tok_secret_12345";
  const clean = redactText(dirty);
  assert.equal(clean.includes("DU1234567"), false);
  assert.equal(clean.includes("45,123.89"), false);
  assert.equal(clean.includes("alice@example.com"), false);
  assert.equal(clean.includes("tok_secret_12345"), false);
  assert.equal(sanitizeUrlPath("https://console.example.com/api/accounts/DU1234567?token=abc&acct=U9999999"), "/api/accounts/[REDACTED_ACCOUNT]");
});

test("extractNewestDataTimestamp and evaluateFreshness enforce caller freshness limit", () => {
  const nowMs = Date.parse("2026-12-14T18:00:00Z");
  const found = extractNewestDataTimestamp(
    ["Updated 2026-12-10", "2026-12-14T15:00:00Z", "2099-01-01T00:00:00Z"],
    nowMs,
  );
  assert.equal(found.newest_data_timestamp, "2026-12-14T15:00:00.000Z");
  assert.equal(found.data_age_hours, 3);

  const okFresh = evaluateFreshness(found.newest_data_timestamp, 24, nowMs);
  assert.equal(okFresh.enforced, true);
  assert.equal(okFresh.ok, true);

  const stale = evaluateFreshness(found.newest_data_timestamp, 1, nowMs);
  assert.equal(stale.enforced, true);
  assert.equal(stale.ok, false);
  assert.match(stale.reason, /^stale_data_/);

  const missing = evaluateFreshness(null, 24, nowMs);
  assert.equal(missing.ok, false);
  assert.equal(missing.reason, "missing_data_timestamp");
});

test("detectEmptyOrPlaceholderSections flags empty, stuck loading, and placeholder sections", () => {
  const findings = detectEmptyOrPlaceholderSections([
    { tag: "section", label: "Overview", text: "Portfolio up to date 2026-12-14" },
    { tag: "section", label: "Positions", text: "   " },
    { tag: "aside", label: "Risk", text: "Loading..." },
    { tag: "section", label: "Notes", text: "TODO: wire backend" },
  ]);
  assert.equal(findings.length, 3);
  assert.deepEqual(findings.map((f) => f.reason), ["empty_section", "stuck_loading", "placeholder:todo_tbd"]);
});

test("resolveViewports and formatRedactedCountsLine emit desktop+mobile and redacted counts", () => {
  assert.deepEqual(resolveViewports(true), [DESKTOP_VIEWPORT, MOBILE_VIEWPORT]);
  assert.deepEqual(resolveViewports(false), [DESKTOP_VIEWPORT]);
  const payload = buildSummaryPayload({
    baseUrl: "https://console.example.com",
    writeGuard: { path: "/api/ux1/draft", status: 403, expected: 403, ok: true },
    results: [
      {
        path: "/v2/",
        status: 200,
        console_errors_count: 0,
        page_errors_count: 0,
        failed_requests_count: 1,
        empty_or_placeholder_count: 0,
        freshness: { enforced: true, ok: false },
        screenshots: ["1-v2-desktop.png", "1-v2-mobile.png"],
      },
    ],
    passed: false,
    isPrivateRepo: false,
  });
  assert.equal(payload.private_artifacts_enabled, false);
  assert.equal(payload.totals.failed_requests, 1);
  assert.equal(payload.totals.stale_pages, 1);
  const line = formatRedactedCountsLine(payload);
  assert.match(line, /result=FAIL/);
  assert.match(line, /failed_requests=1/);
  assert.match(line, /stale_pages=1/);
});
