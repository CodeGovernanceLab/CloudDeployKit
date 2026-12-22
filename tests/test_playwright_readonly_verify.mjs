import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import assert from "node:assert/strict";

import {
  DESKTOP_VIEWPORT,
  MOBILE_VIEWPORT,
  buildSummaryPayload,
  collectVisibleTimeAttributes,
  detectEmptyOrPlaceholderSections,
  evaluateFreshness,
  extractNewestDataTimestamp,
  formatFailureMessage,
  formatRedactedCountsLine,
  isUnexpectedLoginRedirect,
  loadPlaywright,
  redactPublicError,
  redactReport,
  redactText,
  resolveViewports,
  resolveWaitUntil,
  runLiveVerify,
  sanitizePathName,
  sanitizeUrlPath,
  verifyWriteGuardResponse,
} from "../scripts/playwright_readonly_verify.mjs";
import { MAX_SELECTOR_RELOADS, waitForSelectorWithReload } from "../scripts/selector_reload.mjs";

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
    isPrivateRepo: true,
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

test("redactReport recursively scrubs entire JSON payload while preserving ISO timestamps", () => {
  const payload = buildSummaryPayload({
    baseUrl: "https://console.example.com/v2/?token=secret123",
    writeGuard: verifyWriteGuardResponse("/api/ux1/draft?acct=DU9876543", 403, "2026-12-14T18:00:00.000Z"),
    results: [
      {
        path: "/v2/?acct=DU9876543",
        final_path: "/v2/",
        status: 200,
        route_error: "Bad token eyJhbGciOiJIUzI1NiJ9.signaturePart12345 for alice@example.com $99,100.00",
        console_errors_count: 1,
        console_errors: ["Account DU9876543 failed"],
        page_errors_count: 0,
        failed_requests_count: 0,
        empty_or_placeholder_count: 0,
        newest_data_timestamp: "2026-12-14T17:30:00.000Z",
      },
    ],
    passed: false,
    isPrivateRepo: true,
  });
  const serialized = JSON.stringify(payload);
  assert.equal(payload.base_url, "https://console.example.com");
  assert.equal(payload.write_guard.checked_at, "2026-12-14T18:00:00.000Z");
  assert.equal(payload.pages[0].newest_data_timestamp, "2026-12-14T17:30:00.000Z");
  assert.equal(serialized.includes("DU9876543"), false);
  assert.equal(serialized.includes("signaturePart12345"), false);
  assert.equal(serialized.includes("alice@example.com"), false);
  assert.equal(serialized.includes("99,100.00"), false);
  assert.equal(serialized.includes("secret123"), false);
  assert.equal(redactReport({ nested: [{ msg: "Bearer superSecret999" }] }).nested[0].msg, "Bearer [REDACTED]");
});

test("public caller hides page details and logs redacted counts only", () => {
  const payload = buildSummaryPayload({
    baseUrl: "https://private-console.example.com",
    writeGuard: verifyWriteGuardResponse("/api/internal/mutate", 200, "2026-12-14T18:00:00.000Z"),
    results: [{ path: "/v2/?drawer=acct", status: 200 }],
    passed: false,
    isPrivateRepo: false,
  });
  assert.equal(payload.base_url, "");
  assert.deepEqual(payload.pages, []);
  const msg = formatFailureMessage({
    payload,
    failures: ["/v2/?drawer=acct: Account DU1234567 error"],
    isPrivateRepo: false,
  });
  assert.match(msg, /result=FAIL/);
  assert.equal(msg.includes("/v2/"), false);
  assert.equal(msg.includes("DU1234567"), false);
});

test("collectVisibleTimeAttributes ignores hidden timestamps so stale visible data is not masked", () => {
  const visibleOnly = collectVisibleTimeAttributes([
    { visible: false, datetime: "2026-12-14T17:59:00Z" },
    { visible: false, dataUpdatedAt: "2026-12-14T17:58:00Z" },
    { visible: true, datetime: "2026-12-10T12:00:00Z" },
  ]);
  assert.deepEqual(visibleOnly, ["2026-12-10T12:00:00Z"]);
  const nowMs = Date.parse("2026-12-14T18:00:00Z");
  const ts = extractNewestDataTimestamp(visibleOnly, nowMs);
  assert.equal(evaluateFreshness(ts.newest_data_timestamp, 24, nowMs).ok, false);
});

test("runLiveVerify requires write_guard_path and aborts before page visits on non-403", async () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "cdk-wg-"));
  const oldEnv = { ...process.env };
  try {
    const pkgDir = path.join(tmp, "playwright");
    fs.mkdirSync(pkgDir, { recursive: true });
    fs.writeFileSync(path.join(pkgDir, "package.json"), JSON.stringify({ name: "playwright", main: "index.cjs" }));
    fs.writeFileSync(
      path.join(pkgDir, "index.cjs"),
      `let pageVisited = false;
      module.exports = {
        __state: { get pageVisited() { return pageVisited; } },
        chromium: {
          async launch() {
            return {
              async newContext() {
                return {
                  async addCookies() {},
                  request: { async post() { return { status: () => 200 }; } },
                  async newPage() {
                    pageVisited = true;
                    throw new Error("should not open page after write-guard failure");
                  },
                };
              },
              async close() {},
            };
          },
        },
      };`,
    );

    process.env.NODE_PATH = tmp;
    process.env.VERIFY_BASE_URL = "https://example.workers.dev";
    process.env.VERIFY_SESSION_TOKEN = "eyJ0ZXN0IjoxfQ.dGVzdHNpZ25hdHVyZQ";
    process.env.VERIFY_PAGES_JSON = '[{"path":"/v2/"}]';
    process.env.VERIFY_WRITE_GUARD_PATH = "";
    process.env.VERIFY_IS_PRIVATE_REPO = "false";

    await assert.rejects(() => runLiveVerify(), /VERIFY_WRITE_GUARD_PATH is required/);

    process.env.VERIFY_WRITE_GUARD_PATH = "/api/ux1/draft";
    await assert.rejects(() => runLiveVerify(), /result=FAIL.*write_guard=200\(ok=false\)/);
    assert.equal(loadPlaywright(tmp).__state.pageVisited, false);
  } finally {
    for (const k of Object.keys(process.env)) {
      if (!(k in oldEnv)) delete process.env[k];
    }
    Object.assign(process.env, oldEnv);
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test("write-guard disables redirects (maxRedirects: 0) and rejects 3xx responses", async () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "cdk-wg-redir-"));
  const oldEnv = { ...process.env };
  try {
    const pkgDir = path.join(tmp, "playwright");
    fs.mkdirSync(pkgDir, { recursive: true });
    fs.writeFileSync(path.join(pkgDir, "package.json"), JSON.stringify({ name: "playwright", main: "index.cjs" }));
    fs.writeFileSync(
      path.join(pkgDir, "index.cjs"),
      `let lastPostOpts = null;
      let pageVisited = false;
      module.exports = {
        __state: {
          get lastPostOpts() { return lastPostOpts; },
          get pageVisited() { return pageVisited; },
        },
        chromium: {
          async launch() {
            return {
              async newContext() {
                return {
                  async addCookies() {},
                  request: {
                    async post(_url, opts) {
                      lastPostOpts = opts;
                      return { status: () => 302 };
                    },
                  },
                  async newPage() {
                    pageVisited = true;
                    throw new Error("should not visit page on 302 write-guard");
                  },
                };
              },
              async close() {},
            };
          },
        },
      };`,
    );

    process.env.NODE_PATH = tmp;
    process.env.VERIFY_BASE_URL = "https://example.workers.dev";
    process.env.VERIFY_SESSION_TOKEN = "eyJ0ZXN0IjoxfQ.dGVzdHNpZ25hdHVyZQ";
    process.env.VERIFY_PAGES_JSON = '[{"path":"/v2/"}]';
    process.env.VERIFY_WRITE_GUARD_PATH = "/api/ux1/draft";
    process.env.VERIFY_IS_PRIVATE_REPO = "false";

    await assert.rejects(() => runLiveVerify(), /write_guard=302\(ok=false\)/);
    const st = loadPlaywright(tmp).__state;
    assert.equal(st.lastPostOpts.maxRedirects, 0);
    assert.equal(st.pageVisited, false);
  } finally {
    for (const k of Object.keys(process.env)) {
      if (!(k in oldEnv)) delete process.env[k];
    }
    Object.assign(process.env, oldEnv);
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test("public caller navigation and exception messages never leak URLs or paths", async () => {
  const scrubbed = redactPublicError(
    "page.goto: net::ERR_FAILED at https://secret-console.example.com/v2/admin/positions from /internal/api/v1",
  );
  assert.equal(scrubbed.includes("secret-console.example.com"), false);
  assert.equal(scrubbed.includes("/v2/admin"), false);
  assert.equal(scrubbed.includes("/internal/api"), false);

  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "cdk-pub-err-"));
  const oldEnv = { ...process.env };
  try {
    const pkgDir = path.join(tmp, "playwright");
    fs.mkdirSync(pkgDir, { recursive: true });
    fs.writeFileSync(path.join(pkgDir, "package.json"), JSON.stringify({ name: "playwright", main: "index.cjs" }));
    fs.writeFileSync(
      path.join(pkgDir, "index.cjs"),
      `module.exports = {
        chromium: {
          async launch() {
            return {
              async newContext() {
                return {
                  async addCookies() {},
                  request: { async post() { return { status: () => 403 }; } },
                  async newPage() {
                    return {
                      on() {},
                      off() {},
                      async setViewportSize() {},
                      async goto() {
                        throw new Error("page.goto: net::ERR_ABORTED at https://hidden.example.com/secret/route");
                      },
                    };
                  },
                };
              },
              async close() {},
            };
          },
        },
      };`,
    );

    process.env.NODE_PATH = tmp;
    process.env.VERIFY_BASE_URL = "https://hidden.example.com";
    process.env.VERIFY_SESSION_TOKEN = "eyJ0ZXN0IjoxfQ.dGVzdHNpZ25hdHVyZQ";
    process.env.VERIFY_PAGES_JSON = '[{"path":"/secret/route"}]';
    process.env.VERIFY_WRITE_GUARD_PATH = "/api/ux1/draft";
    process.env.VERIFY_IS_PRIVATE_REPO = "false";

    let caught = null;
    try {
      await runLiveVerify();
    } catch (err) {
      caught = err;
    }
    assert.ok(caught, "expected navigation failure to reject");
    assert.equal(String(caught.message).includes("hidden.example.com"), false);
    assert.equal(String(caught.message).includes("/secret/route"), false);
    assert.equal(String(caught.message).includes("/api/ux1/draft"), false);
  } finally {
    for (const k of Object.keys(process.env)) {
      if (!(k in oldEnv)) delete process.env[k];
    }
    Object.assign(process.env, oldEnv);
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

/** A page whose selector appears on the given load number (1 is the first load). */
function fakePage({ appearsOnLoad = Infinity, reloadStatus = 200 } = {}) {
  const page = {
    load: 1,
    async waitForSelector() {
      if (page.load < appearsOnLoad) throw new Error("Timeout");
    },
    async waitForTimeout() {},
    async reload() {
      page.load += 1;
      return { status: () => reloadStatus };
    },
  };
  return page;
}
const run = (page, onReload) => waitForSelectorWithReload(page, "#root", { waitUntil: "load", status: 200, onReload });

test("a selector on the first load needs no reload", async () => {
  assert.deepEqual(await run(fakePage({ appearsOnLoad: 1 })), { selectorOk: true, reloads: 0, status: 200 });
});

test("a stale first load recovers and drops the abandoned load's errors", async () => {
  const errors = ["module script MIME type"];
  const result = await run(fakePage({ appearsOnLoad: 2 }), () => errors.splice(0));
  assert.deepEqual(result, { selectorOk: true, reloads: 1, status: 200 });
  assert.deepEqual(errors, []);
});

test("a page that is always blank still fails after the bounded reloads", async () => {
  const page = fakePage();
  assert.deepEqual(await run(page), { selectorOk: false, reloads: MAX_SELECTOR_RELOADS, status: 200 });
  assert.equal(page.load, 1 + MAX_SELECTOR_RELOADS);
});

test("an HTTP error on reload stops at once and is reported", async () => {
  assert.deepEqual(await run(fakePage({ reloadStatus: 503 })), { selectorOk: false, reloads: 1, status: 503 });
});
