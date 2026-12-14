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

export function sanitizePathName(relPath) {
  return String(relPath || "")
    .replace(/[^a-zA-Z0-9_-]+/g, "_")
    .replace(/^_+|_+$/g, "") || "home";
}

const ALLOWED_WAIT_UNTIL = new Set(["load", "domcontentloaded", "networkidle", "commit"]);

export function resolveWaitUntil(spec = {}) {
  const raw = spec && typeof spec === "object" ? (spec.wait_until ?? spec.waitUntil) : undefined;
  if (raw === undefined || raw === null || String(raw).trim() === "") {
    return "domcontentloaded";
  }
  const value = String(raw).trim();
  if (!ALLOWED_WAIT_UNTIL.has(value)) {
    throw new Error(`Invalid wait_until value: ${value}`);
  }
  return value;
}

export function buildSummaryPayload({ baseUrl, writeGuard, results, passed }) {
  return {
    base_url: String(baseUrl || ""),
    write_guard: writeGuard || null,
    pages: Array.isArray(results) ? results : [],
    passed: Boolean(passed),
  };
}

export async function runLiveVerify() {
  const { chromium } = loadPlaywright();
  const baseUrl = (process.env.VERIFY_BASE_URL || "").trim().replace(/\/+$/, "");
  const cookieName = (process.env.VERIFY_COOKIE_NAME || "__readonly_verify").trim();
  const cookieValue = (process.env.VERIFY_SESSION_TOKEN || "").trim();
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
      const res = await context.request.post(target, { data: {} });
      writeGuard = { path: writeGuardPath, status: res.status(), expected: 403, ok: res.status() === 403 };
      console.log(`Write-guard POST ${writeGuardPath} -> ${res.status()} (expected 403)`);
      if (res.status() !== 403) {
        throw new Error(`Read-only write guard failed on ${writeGuardPath}: got ${res.status()}, expected 403`);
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
      const pageErrors = [];
      const consoleErrors = [];
      const onPageError = (err) => pageErrors.push(`pageerror: ${err.message}`);
      const onConsole = (msg) => {
        if (msg.type() === "error") consoleErrors.push(`console.error: ${msg.text()}`);
      };
      page.on("pageerror", onPageError);
      page.on("console", onConsole);

      const started = Date.now();
      const waitUntil = resolveWaitUntil(spec);
      const response = await page.goto(url, { waitUntil, timeout: 30000 });
      const status = response ? response.status() : 0;
      const finalUrl = page.url();
      let finalPath = "";
      try {
        finalPath = new URL(finalUrl).pathname;
      } catch {
        finalPath = "";
      }
      console.log(`Live UI ${rel} -> HTTP ${status} (${finalPath})`);
      if (status < 200 || status >= 400) {
        throw new Error(`Unexpected HTTP status ${status} for ${rel}`);
      }
      if (rejectLoginRedirect && isUnexpectedLoginRedirect(rel, finalUrl)) {
        throw new Error(`Unexpected login redirect for ${rel} -> ${finalPath}`);
      }
      let selectorOk = true;
      if (spec.selector) {
        await page.waitForSelector(String(spec.selector), { timeout: 15000 });
        console.log(`  selector ok: ${spec.selector}`);
      }
      if (waitUntil !== "networkidle") {
        await page.waitForLoadState("networkidle", { timeout: 3000 }).catch(() => {});
      }
      if (screenshotDir) {
        const safeName = sanitizePathName(rel);
        await page.screenshot({ path: path.join(screenshotDir, `${i + 1}-${safeName}.png`), fullPage: true });
      }
      page.off("pageerror", onPageError);
      page.off("console", onConsole);

      results.push({
        path: rel,
        final_path: finalPath,
        status,
        selector: spec.selector ? String(spec.selector) : null,
        selector_ok: selectorOk,
        load_ms: Date.now() - started,
        console_errors_count: consoleErrors.length,
        page_errors_count: pageErrors.length,
      });

      const errors = [...pageErrors, ...consoleErrors];
      if (errors.length) {
        throw new Error(`Runtime errors on ${rel}:\n${errors.join("\n")}`);
      }
    }
    passed = true;
    console.log(`Live read-only verification passed (${pages.length} page(s)).`);
  } finally {
    if (summaryPath) {
      fs.mkdirSync(path.dirname(summaryPath), { recursive: true });
      fs.writeFileSync(
        summaryPath,
        JSON.stringify(buildSummaryPayload({ baseUrl, writeGuard, results, passed }), null, 2) + "\n",
      );
    }
    await browser.close();
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href) {
  runLiveVerify().catch((err) => {
    console.error(err?.stack || String(err));
    process.exit(1);
  });
}
