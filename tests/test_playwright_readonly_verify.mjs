import test from "node:test";
import assert from "node:assert/strict";

import {
  buildSummaryPayload,
  isUnexpectedLoginRedirect,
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
