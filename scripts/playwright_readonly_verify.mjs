#!/usr/bin/env node
/**
 * Headless Playwright verifier for live sites using an ephemeral read-only session cookie.
 * Never logs the cookie value; fails on HTTP >= 400, console errors, uncaught page errors,
 * or missing required selectors.
 */
import fs from "node:fs";
import path from "node:path";
import { chromium } from "playwright";

const baseUrl = (process.env.VERIFY_BASE_URL || "").trim().replace(/\/+$/, "");
const cookieName = (process.env.VERIFY_COOKIE_NAME || "__readonly_verify").trim();
const cookieValue = (process.env.VERIFY_SESSION_TOKEN || "").trim();
const pagesJson = process.env.VERIFY_PAGES_JSON || '[{"path":"/"}]';
const writeGuardPath = (process.env.VERIFY_WRITE_GUARD_PATH || "").trim();
const screenshotDir = (process.env.VERIFY_SCREENSHOT_DIR || "").trim();

if (!baseUrl.startsWith("https://")) {
  console.error("VERIFY_BASE_URL must be an HTTPS URL");
  process.exit(1);
}
if (!cookieValue) {
  console.error("Missing VERIFY_SESSION_TOKEN");
  process.exit(1);
}

const origin = new URL(baseUrl);
const pages = JSON.parse(pagesJson);
if (!Array.isArray(pages) || !pages.length) {
  console.error("VERIFY_PAGES_JSON must be a non-empty JSON array");
  process.exit(1);
}

const browser = await chromium.launch({ headless: true });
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
    const errors = [];
    const onPageError = (err) => errors.push(`pageerror: ${err.message}`);
    const onConsole = (msg) => {
      if (msg.type() === "error") errors.push(`console.error: ${msg.text()}`);
    };
    page.on("pageerror", onPageError);
    page.on("console", onConsole);

    const response = await page.goto(url, { waitUntil: "networkidle", timeout: 30000 });
    const status = response ? response.status() : 0;
    console.log(`Live UI ${rel} -> HTTP ${status}`);
    if (status < 200 || status >= 400) {
      throw new Error(`Unexpected HTTP status ${status} for ${rel}`);
    }
    if (spec.selector) {
      await page.waitForSelector(String(spec.selector), { timeout: 15000 });
      console.log(`  selector ok: ${spec.selector}`);
    }
    if (screenshotDir) {
      const safeName = rel.replace(/[^a-zA-Z0-9_-]+/g, "_").replace(/^_+|_+$/g, "") || "home";
      await page.screenshot({ path: path.join(screenshotDir, `${i + 1}-${safeName}.png`), fullPage: true });
    }
    page.off("pageerror", onPageError);
    page.off("console", onConsole);

    if (errors.length) {
      throw new Error(`Runtime errors on ${rel}:\n${errors.join("\n")}`);
    }
  }
  console.log(`Live read-only verification passed (${pages.length} page(s)).`);
} finally {
  await browser.close();
}
