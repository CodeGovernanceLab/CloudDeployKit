#!/usr/bin/env node
/**
 * Headless Playwright verifier for live sites using an ephemeral read-only session cookie.
 * Never logs the cookie value; fails on HTTP >= 400, unexpected login redirects, console errors,
 * uncaught page errors, or missing required selectors.
 */
import fs from "node:fs";
import { createRequire } from "node:module";
import path from "node:path";
import { pathToFileURL } from "node:url";

export function loadPlaywright(nodePath = process.env.NODE_PATH || "") {
  const req = createRequire(import.meta.url);
  for (const dir of String(nodePath).split(path.delimiter).filter(Boolean)) {
    const candidate = path.join(dir, "playwright");
    if (fs.existsSync(candidate)) {
      return req(candidate);
    }
  }
  return req("playwright");
}

export function isUnexpectedLoginRedirect(requestedPath, finalUrl) {
  let finalPath;
  try {
    finalPath = new URL(finalUrl).pathname;
  } catch {
    return false;
  }
  const reqNorm = String(requestedPath || "/").split("?")[0];
  const reqIsLogin = reqNorm === "/login" || reqNorm.startsWith("/auth/");
  if (reqIsLogin) return false;
  return finalPath === "/login" || finalPath.startsWith("/auth/");
}

export function assertSameOrigin(origin, finalUrl) {
  if (new URL(finalUrl).origin !== origin.origin) {
    throw new Error("Unexpected cross-origin navigation");
  }
}

const caseErrors = new Set([
  "navigation_timeout", "navigation_failed", "origin_failed", "http_status", "login_redirect",
  "selector_failed", "selector_timeout", "screenshot_failed", "page_errors",
]);

export function buildSummaryPayload({ writeGuard, results, passed }) {
  return {
    write_guard: writeGuard && {
      status: writeGuard.status, expected: writeGuard.expected, ok: writeGuard.ok,
    },
    pages: results.map((result, index) => ({
      case_id: index + 1,
      ...(caseErrors.has(result.error) ? { error: result.error } : {}),
      status: result.status,
      selector_ok: result.selector_ok,
      load_ms: result.load_ms,
      console_errors_count: result.console_errors_count,
      page_errors_count: result.page_errors_count,
    })),
    passed: Boolean(passed),
  };
}

export async function runLiveVerify() {
  const baseUrl = (process.env.VERIFY_BASE_URL || "").trim().replace(/\/+$/, "");
  const cookieName = (process.env.VERIFY_COOKIE_NAME || "__readonly_verify").trim();
  const cookieValue = (process.env.VERIFY_SESSION_TOKEN || "").trim();
  delete process.env.VERIFY_SESSION_TOKEN;
  const pagesJson = process.env.VERIFY_PAGES_JSON || '[{"path":"/"}]';
  const writeGuardPath = (process.env.VERIFY_WRITE_GUARD_PATH || "").trim();
  const screenshotDir = (process.env.VERIFY_SCREENSHOT_DIR || "").trim();
  const summaryPath = (process.env.VERIFY_SUMMARY_PATH || "").trim();
  const rejectLoginRedirect = (process.env.VERIFY_REJECT_LOGIN_REDIRECT || "true").trim().toLowerCase() !== "false";

  if (!baseUrl.startsWith("https://")) {
    throw new Error("VERIFY_BASE_URL must be an HTTPS URL");
  }
  if (!cookieValue) {
    throw new Error("Missing VERIFY_SESSION_TOKEN");
  }

  const origin = new URL(baseUrl);
  const pages = JSON.parse(pagesJson);
  if (!Array.isArray(pages) || !pages.length) {
    throw new Error("VERIFY_PAGES_JSON must be a non-empty JSON array");
  }

  const { chromium } = loadPlaywright();
  const browser = await chromium.launch({ headless: true });
  const results = [];
  let writeGuard = null;
  let passed = false;
  try {
    const context = await browser.newContext({ viewport: { width: 1280, height: 800 } });
    await context.addCookies([
      {
        name: cookieName,
        value: cookieValue,
        domain: origin.hostname,
        path: "/",
        httpOnly: true,
        secure: true,
        sameSite: "Lax",
      },
    ]);

    if (writeGuardPath) {
      const target = `${baseUrl}${writeGuardPath.startsWith("/") ? writeGuardPath : "/" + writeGuardPath}`;
      const res = await context.request.post(target, { data: {}, maxRedirects: 0 });
      writeGuard = { status: res.status(), expected: 403, ok: res.status() === 403 };
      console.log(`Write-guard POST -> ${res.status()} (expected 403)`);
      if (res.status() !== 403) {
        throw new Error(`Read-only write guard failed, got ${res.status()}, expected 403`);
      }
    }

    if (screenshotDir) {
      fs.mkdirSync(screenshotDir, { recursive: true });
    }

    const page = await context.newPage();
    for (let i = 0; i < pages.length; i += 1) {
      const spec = pages[i];
      const rel = String(spec.path || "/");
      const url = `${baseUrl}${rel.startsWith("/") ? rel : "/" + rel}`;
      let pageErrors = 0;
      let consoleErrors = 0;
      const onPageError = () => { pageErrors += 1; };
      const onConsole = (msg) => {
        if (msg.type() === "error") consoleErrors += 1;
      };
      page.on("pageerror", onPageError);
      page.on("console", onConsole);

      const started = Date.now();
      const result = {};
      results.push(result);
      let error = "navigation_failed";
      try {
        const response = await page.goto(url, { waitUntil: "networkidle", timeout: 30000 });
        result.status = response ? response.status() : 0;
        error = "origin_failed";
        const finalUrl = page.url();
        assertSameOrigin(origin, finalUrl);
        console.log(`Live UI case ${i + 1} -> HTTP ${result.status}`);
        if (result.status < 200 || result.status >= 400) {
          error = "http_status";
          throw new Error(error);
        }
        if (rejectLoginRedirect && isUnexpectedLoginRedirect(rel, finalUrl)) {
          error = "login_redirect";
          throw new Error(error);
        }
        if (spec.selector) {
          error = "selector_failed";
          await page.waitForSelector(String(spec.selector), { timeout: 15000 });
        }
        result.selector_ok = true;
        error = "origin_failed";
        assertSameOrigin(origin, page.url());
        if (screenshotDir) {
          error = "screenshot_failed";
          await page.screenshot({ path: path.join(screenshotDir, `case-${i + 1}.png`) });
        }
        result.load_ms = Date.now() - started;
        result.console_errors_count = consoleErrors;
        result.page_errors_count = pageErrors;
        if (pageErrors || consoleErrors) {
          error = "page_errors";
          throw new Error(error);
        }
      } catch (err) {
        if (err?.name === "TimeoutError" && error === "navigation_failed") error = "navigation_timeout";
        if (err?.name === "TimeoutError" && error === "selector_failed") error = "selector_timeout";
        result.error = error;
        console.error(`Live UI case ${i + 1} -> ${error}`);
        throw new Error(error);
      } finally {
        page.off("pageerror", onPageError);
        page.off("console", onConsole);
      }
    }
    passed = true;
    console.log(`Live read-only verification passed (${pages.length} page(s)).`);
  } finally {
    if (summaryPath) {
      fs.mkdirSync(path.dirname(summaryPath), { recursive: true });
      fs.writeFileSync(
        summaryPath,
        JSON.stringify(buildSummaryPayload({ writeGuard, results, passed }), null, 2) + "\n",
      );
    }
    await browser.close();
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href) {
  runLiveVerify().catch(() => {
    console.error("Live read-only verification failed.");
    process.exit(1);
  });
}
