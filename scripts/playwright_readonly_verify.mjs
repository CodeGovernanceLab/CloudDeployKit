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

export function buildSummaryPayload({ writeGuard, results, passed }) {
  return {
    write_guard: writeGuard && {
      status: writeGuard.status, expected: writeGuard.expected, ok: writeGuard.ok,
    },
    pages: results.map((result, index) => ({
      case_id: index + 1,
      ...(result.error === "navigation_timeout" || result.error === "navigation_failed"
        ? { error: result.error } : {}),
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
      let response;
      try {
        response = await page.goto(url, { waitUntil: "networkidle", timeout: 30000 });
      } catch (err) {
        const error = err?.name === "TimeoutError" ? "navigation_timeout" : "navigation_failed";
        results.push({ error });
        console.error(`Live UI case ${i + 1} -> ${error}`);
        throw new Error(error);
      }
      const status = response ? response.status() : 0;
      const finalUrl = page.url();
      assertSameOrigin(origin, finalUrl);
      console.log(`Live UI case ${i + 1} -> HTTP ${status}`);
      if (status < 200 || status >= 400) {
        throw new Error("Unexpected HTTP status");
      }
      if (rejectLoginRedirect && isUnexpectedLoginRedirect(rel, finalUrl)) {
        throw new Error("Unexpected login redirect");
      }
      if (spec.selector) {
        await page.waitForSelector(String(spec.selector), { timeout: 15000 });
      }
      assertSameOrigin(origin, page.url());
      if (screenshotDir) {
        await page.screenshot({ path: path.join(screenshotDir, `case-${i + 1}.png`) });
      }
      page.off("pageerror", onPageError);
      page.off("console", onConsole);

      results.push({
        status,
        selector_ok: true,
        load_ms: Date.now() - started,
        console_errors_count: consoleErrors,
        page_errors_count: pageErrors,
      });

      if (pageErrors || consoleErrors) {
        throw new Error("Page or console error");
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
