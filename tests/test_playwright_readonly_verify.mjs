import { spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import assert from "node:assert/strict";

import {
  buildSummaryPayload,
  isUnexpectedLoginRedirect,
  loadPlaywright,
  assertSameOrigin,
} from "../scripts/playwright_readonly_verify.mjs";

test("isUnexpectedLoginRedirect flags /login and /auth redirects on non-login paths", () => {
  assert.equal(isUnexpectedLoginRedirect("/v2/", "https://example.workers.dev/login"), true);
  assert.equal(isUnexpectedLoginRedirect("/desk/overview", "https://example.workers.dev/auth/github"), true);
  assert.equal(isUnexpectedLoginRedirect("/v2/", "https://example.workers.dev/v2/"), false);
  assert.equal(isUnexpectedLoginRedirect("/login", "https://example.workers.dev/login"), false);
});

test("rejects a login bounce to another origin before accepting a page", () => {
  const origin = new URL("https://example.test");
  assert.doesNotThrow(() => assertSameOrigin(origin, "https://example.test/home"));
  assert.throws(() => assertSameOrigin(origin, "https://login.example.test/home"));
  assert.throws(() => assertSameOrigin(origin, "http://example.test/"));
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
        selector: "#root", error: "sensitive-path",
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
  assert.deepEqual(payload.write_guard, { status: 403, expected: 403, ok: true });
  assert.deepEqual(payload.pages, [{
    case_id: 1, status: 200, selector_ok: true, load_ms: 120,
    console_errors_count: 0, page_errors_count: 0,
  }]);
  assert.equal("base_url" in payload, false);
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

test("navigation and selector timeouts report a case without exposing the request", () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "cdk-navigation-"));
  try {
    const summary = path.join(tmp, "summary.json");
    fs.mkdirSync(path.join(tmp, "playwright"));
    fs.writeFileSync(path.join(tmp, "playwright", "index.js"), `
      const page = { on() {}, off() {}, async goto(url) {
        if (process.env.MODE === "selector") return { status: () => 200 };
        throw Object.assign(new Error(url), { name: "TimeoutError" });
      }, url: () => "https://example.test/",
        async waitForSelector(selector) { throw Object.assign(new Error(selector), { name: "TimeoutError" }); }
      };
      const context = { addCookies() {}, newPage: async () => page };
      const browser = { newContext: async () => context, close() {} };
      module.exports = { chromium: { launch: async () => browser } };
    `);
    const runCase = mode => spawnSync(process.execPath, ["scripts/playwright_readonly_verify.mjs"], {
      encoding: "utf8",
      env: { MODE: mode, NODE_PATH: tmp, VERIFY_SUMMARY_PATH: summary, VERIFY_BASE_URL: "https://example.test",
        VERIFY_PAGES_JSON: '[{"path":"/sensitive-path","selector":"#private-selector"}]', VERIFY_SESSION_TOKEN: "fixture" },
    });
    const run = runCase("navigation");
    assert.equal(run.status, 1);
    const report = fs.readFileSync(summary, "utf8");
    assert.doesNotMatch(run.stderr + run.stdout + report, /sensitive-path|example\.test|fixture/);
    assert.match(run.stderr, /case 1.*navigation_timeout/);
    assert.deepEqual(JSON.parse(report).pages, [{ case_id: 1, error: "navigation_timeout" }]);
    const selector = runCase("selector");
    assert.equal(selector.status, 1);
    const failure = fs.readFileSync(summary, "utf8");
    assert.doesNotMatch(selector.stderr + selector.stdout + failure, /private-selector|sensitive-path|example\.test|fixture/);
    assert.match(selector.stderr, /case 1.*selector_timeout/);
    assert.deepEqual(JSON.parse(failure).pages, [{ case_id: 1, status: 200, error: "selector_timeout" }]);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});
