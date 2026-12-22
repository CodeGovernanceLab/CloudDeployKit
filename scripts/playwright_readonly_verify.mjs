#!/usr/bin/env node
/**
 * Headless Playwright verifier and read-only UI auditor for live sites using an
 * ephemeral HMAC-signed read-only session cookie (<= 300s TTL).
 *
 * Security & privacy invariants:
 *   - Never logs the cookie/session value, account IDs, emails, tokens, or dollar amounts.
 *   - Screenshots and the full redacted JSON report are emitted ONLY when the calling
 *     repository is private (VERIFY_IS_PRIVATE_REPO=true). Public callers receive only
 *     pass/fail and redacted aggregate counts.
 *   - Audits every listed page before returning a final exit code so one failing route
 *     does not blind the rest of the run.
 */
import fs from "node:fs";
import { createRequire } from "node:module";
import path from "node:path";
import { pathToFileURL } from "node:url";
import { waitForSelectorWithReload } from "./selector_reload.mjs";

export const DESKTOP_VIEWPORT = { name: "desktop", width: 1280, height: 800 };
export const MOBILE_VIEWPORT = { name: "mobile", width: 390, height: 844 };

const ALLOWED_WAIT_UNTIL = new Set(["load", "domcontentloaded", "networkidle", "commit"]);

const PLACEHOLDER_PATTERNS = [
  { name: "todo_tbd", re: /\b(?:TODO|TBD|FIXME)\b/i },
  { name: "lorem_ipsum", re: /\blorem\s+ipsum\b/i },
  { name: "placeholder", re: /\b(?:placeholder|coming\s+soon)\b/i },
  { name: "broken_render", re: /\b(?:NaN|undefined)\b|\[object Object\]/ },
];
const STUCK_LOADING_RE = /^(?:loading\.{0,3}|加载中\.{0,3}|please\s+wait\.{0,3})$/i;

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

const PRESERVED_ISO_KEYS = new Set(["newest_data_timestamp", "checked_at"]);
const ISO_TIMESTAMP_RE = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z$/;

export function redactText(raw) {
  let text = String(raw || "");
  text = text.replace(/https?:\/\/[^/\s@]+@/gi, "https://[REDACTED_CREDS]@");
  text = text.replace(/Bearer\s+[A-Za-z0-9._~+/-]+=*/gi, "Bearer [REDACTED]");
  text = text.replace(/\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}(?:\.[A-Za-z0-9_-]{8,})?\b/g, "[REDACTED_TOKEN]");
  text = text.replace(/\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g, "[REDACTED_EMAIL]");
  text = text.replace(/([?&](?:token|key|secret|sig|auth|session|account|acct|acctd)=)[^&\s]+/gi, "$1[REDACTED]");
  text = text.replace(/(?:[$¥€£]|(?:USD|HKD|CNY|RMB|EUR|GBP)\s*)-?\d[\d,]*(?:\.\d+)?/gi, "[REDACTED_AMOUNT]");
  text = text.replace(/\b(?:DU|DF|U|F|ACCT[-_]?)\d{5,}\b/gi, "[REDACTED_ACCOUNT]");
  text = text.replace(/\b\d{7,}\b/g, "[REDACTED_ID]");
  return text.replace(/\s+/g, " ").trim().slice(0, 240);
}

export function redactPublicError(raw) {
  let text = redactText(raw);
  text = text.replace(/https?:\/\/[^\s"'<>)]+/gi, "[REDACTED_URL]");
  text = text.replace(/(^|[\s(:="'`])\/[^\s"'<>),;:`]+/g, "$1[REDACTED_PATH]");
  return text.replace(/\s+/g, " ").trim().slice(0, 240);
}

export function redactReport(value, keyHint = "") {
  if (value === null || value === undefined) return value;
  if (typeof value === "number" || typeof value === "boolean") return value;
  if (typeof value === "string") {
    if (PRESERVED_ISO_KEYS.has(keyHint) && ISO_TIMESTAMP_RE.test(value)) {
      return value;
    }
    return redactText(value);
  }
  if (Array.isArray(value)) {
    return value.map((item) => redactReport(item, keyHint));
  }
  if (typeof value === "object") {
    const out = {};
    for (const [key, item] of Object.entries(value)) {
      out[key] = redactReport(item, key);
    }
    return out;
  }
  return redactText(String(value));
}

export function collectVisibleTimeAttributes(elements = []) {
  const values = [];
  for (const el of elements || []) {
    if (!el || !el.visible) continue;
    const val = el.datetime || el.dataUpdatedAt || el.dataTimestamp || el.dataAsOf || "";
    if (val) values.push(String(val));
  }
  return values;
}

export function formatFailureMessage({ payload, failures, isPrivateRepo }) {
  const countsLine = formatRedactedCountsLine(payload);
  if (!isPrivateRepo) {
    return `Live read-only UI audit failed: ${countsLine}`;
  }
  const safeFailures = (Array.isArray(failures) ? failures : []).map((line) => redactText(line));
  return `Live read-only UI audit failed (${countsLine}):\n- ${safeFailures.join("\n- ")}`;
}

export function verifyWriteGuardResponse(writeGuardPath, status, checkedAt = new Date().toISOString()) {
  const cleanPath = sanitizeUrlPath(writeGuardPath);
  const code = Number(status || 0);
  const ok = code === 403;
  return {
    path: cleanPath,
    method: "POST",
    status: code,
    expected: 403,
    ok,
    checked_at: checkedAt,
  };
}

export function sanitizeUrlPath(rawUrl) {
  try {
    const parsed = new URL(String(rawUrl || ""));
    return redactText(parsed.pathname || "/");
  } catch {
    return redactText(String(rawUrl || "").split("?")[0]);
  }
}

export function resolveViewports(captureMobile = true) {
  return captureMobile ? [DESKTOP_VIEWPORT, MOBILE_VIEWPORT] : [DESKTOP_VIEWPORT];
}

export function extractNewestDataTimestamp(candidates = [], nowMs = Date.now()) {
  const maxFutureMs = nowMs + 10 * 60 * 1000;
  const minValidMs = Date.UTC(2020, 0, 1);
  let newestMs = null;

  const consider = (rawStr) => {
    if (!rawStr) return;
    const s = String(rawStr).trim();
    if (!s) return;
    let parsedMs = NaN;
    if (/^\d{4}-\d{2}-\d{2}$/.test(s)) {
      parsedMs = Date.parse(`${s}T00:00:00Z`);
    } else if (/^\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}(?::\d{2})?(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?$/i.test(s)) {
      const normalized = s.includes("T") ? s : s.replace(" ", "T");
      const withTz = /(?:Z|[+-]\d{2}:?\d{2})$/i.test(normalized) ? normalized : `${normalized}Z`;
      parsedMs = Date.parse(withTz);
    } else {
      parsedMs = Date.parse(s);
    }
    if (!Number.isFinite(parsedMs) || parsedMs < minValidMs || parsedMs > maxFutureMs) return;
    if (newestMs === null || parsedMs > newestMs) {
      newestMs = parsedMs;
    }
  };

  const isoRe = /\b\d{4}-\d{2}-\d{2}(?:[T ]\d{2}:\d{2}(?::\d{2})?(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?)?\b/g;
  for (const item of candidates || []) {
    if (!item) continue;
    const str = String(item);
    if (str.length <= 40 && /^\d{4}-\d{2}-\d{2}/.test(str.trim())) {
      consider(str.trim());
    }
    const matches = str.match(isoRe) || [];
    for (const m of matches) {
      consider(m);
    }
  }

  if (newestMs === null) {
    return { newest_data_timestamp: null, data_age_hours: null };
  }
  const ageHours = Math.max(0, Number(((nowMs - newestMs) / 3_600_000).toFixed(2)));
  return {
    newest_data_timestamp: new Date(newestMs).toISOString(),
    data_age_hours: ageHours,
  };
}

export function evaluateFreshness(newestIso, maxAgeHours, nowMs = Date.now()) {
  const limit = Number(maxAgeHours || 0);
  if (!Number.isFinite(limit) || limit <= 0) {
    return { enforced: false, ok: true, max_age_hours: null, age_hours: null, reason: null };
  }
  if (!newestIso) {
    return {
      enforced: true,
      ok: false,
      max_age_hours: limit,
      age_hours: null,
      reason: "missing_data_timestamp",
    };
  }
  const tsMs = Date.parse(newestIso);
  if (!Number.isFinite(tsMs)) {
    return {
      enforced: true,
      ok: false,
      max_age_hours: limit,
      age_hours: null,
      reason: "unparsable_data_timestamp",
    };
  }
  const ageHours = Math.max(0, Number(((nowMs - tsMs) / 3_600_000).toFixed(2)));
  const ok = ageHours <= limit;
  return {
    enforced: true,
    ok,
    max_age_hours: limit,
    age_hours: ageHours,
    reason: ok ? null : `stale_data_${ageHours}h_gt_${limit}h`,
  };
}

export function detectEmptyOrPlaceholderSections(sections = []) {
  const findings = [];
  for (const sec of sections || []) {
    if (!sec || typeof sec !== "object") continue;
    const tag = String(sec.tag || "section").toLowerCase();
    const label = redactText(sec.label || "");
    const text = String(sec.text || "").replace(/\s+/g, " ").trim();
    if (!text) {
      findings.push({ tag, label, reason: "empty_section" });
      continue;
    }
    if (STUCK_LOADING_RE.test(text)) {
      findings.push({ tag, label, reason: "stuck_loading" });
      continue;
    }
    for (const pat of PLACEHOLDER_PATTERNS) {
      if (pat.re.test(text)) {
        findings.push({ tag, label, reason: `placeholder:${pat.name}` });
        break;
      }
    }
  }
  return findings;
}

export function buildSummaryPayload({ baseUrl, writeGuard, results, passed, isPrivateRepo = false }) {
  const pages = Array.isArray(results) ? results : [];
  const totals = {
    pages: pages.length,
    console_errors: pages.reduce((acc, p) => acc + Number(p.console_errors_count || 0), 0),
    page_errors: pages.reduce((acc, p) => acc + Number(p.page_errors_count || 0), 0),
    failed_requests: pages.reduce((acc, p) => acc + Number(p.failed_requests_count || 0), 0),
    empty_or_placeholder_sections: pages.reduce((acc, p) => acc + Number(p.empty_or_placeholder_count || 0), 0),
    reloads: pages.reduce((acc, p) => acc + Number(p.reloads || 0), 0),
    stale_pages: pages.filter((p) => p.freshness && p.freshness.enforced && !p.freshness.ok).length,
    screenshots: pages.reduce((acc, p) => acc + (Array.isArray(p.screenshots) ? p.screenshots.length : 0), 0),
  };
  let safeOrigin = "";
  try {
    safeOrigin = isPrivateRepo ? new URL(String(baseUrl || "")).origin : "";
  } catch {
    safeOrigin = "";
  }
  const rawPayload = {
    schema_version: 2,
    base_url: safeOrigin,
    private_artifacts_enabled: Boolean(isPrivateRepo),
    write_guard: writeGuard || null,
    totals,
    pages: isPrivateRepo ? pages : [],
    passed: Boolean(passed),
  };
  return redactReport(rawPayload);
}

export function formatRedactedCountsLine(payload) {
  const t = payload.totals || {};
  const wg = payload.write_guard ? `${payload.write_guard.status}(ok=${payload.write_guard.ok})` : "skipped";
  return [
    `result=${payload.passed ? "PASS" : "FAIL"}`,
    `pages=${t.pages ?? 0}`,
    `write_guard=${wg}`,
    `console_errors=${t.console_errors ?? 0}`,
    `page_errors=${t.page_errors ?? 0}`,
    `failed_requests=${t.failed_requests ?? 0}`,
    `empty_placeholder_sections=${t.empty_or_placeholder_sections ?? 0}`,
    `stale_pages=${t.stale_pages ?? 0}`,
    `reloads=${t.reloads ?? 0}`,
  ].join(" ");
}

async function auditSinglePage(page, spec, {
  baseUrl,
  index,
  screenshotDir,
  rejectLoginRedirect,
  defaultMaxDataAgeHours,
  viewports,
  isPrivateRepo = false,
}) {
  const rel = String(spec.path || "/");
  const url = `${baseUrl}${rel.startsWith("/") ? rel : "/" + rel}`;
  const pageErrors = [];
  const consoleErrors = [];
  const failedRequests = [];

  const onPageError = (err) => pageErrors.push(redactText(`pageerror: ${err?.message || err}`));
  const onConsole = (msg) => {
    if (msg.type() === "error") consoleErrors.push(redactText(`console.error: ${msg.text()}`));
  };
  const onRequestFailed = (req) => {
    const reqPath = sanitizeUrlPath(req.url());
    const failure = redactText(req.failure()?.errorText || "requestfailed");
    failedRequests.push({ method: req.method(), path: reqPath, status: 0, error: failure });
  };
  const onResponse = (res) => {
    const status = res.status();
    if (status >= 400) {
      const reqPath = sanitizeUrlPath(res.url());
      failedRequests.push({ method: res.request().method(), path: reqPath, status, error: `HTTP ${status}` });
    }
  };

  page.on("pageerror", onPageError);
  page.on("console", onConsole);
  page.on("requestfailed", onRequestFailed);
  page.on("response", onResponse);

  const started = Date.now();
  const waitUntil = resolveWaitUntil(spec);
  let status = 0;
  let finalUrl = url;
  let finalPath = "";
  let selectorOk = true;
  let reloads = 0;
  let routeError = null;
  let freshness = evaluateFreshness(null, 0);
  let newestDataTimestamp = null;
  let dataAgeHours = null;
  let emptySections = [];
  const screenshots = [];

  try {
    await page.setViewportSize({ width: DESKTOP_VIEWPORT.width, height: DESKTOP_VIEWPORT.height });
    const response = await page.goto(url, { waitUntil, timeout: 30000 });
    status = response ? response.status() : 0;
    if (spec.selector && status >= 200 && status < 400) {
      const onReload = () => [pageErrors, consoleErrors, failedRequests].forEach((list) => list.splice(0));
      ({ selectorOk, reloads, status } = await waitForSelectorWithReload(page, String(spec.selector), { waitUntil, status, onReload }));
    }
    finalUrl = page.url();
    finalPath = URL.canParse(finalUrl) ? new URL(finalUrl).pathname : "";
    if (status < 200 || status >= 400) {
      routeError = `Unexpected HTTP status ${status}`;
    } else if (rejectLoginRedirect && isUnexpectedLoginRedirect(rel, finalUrl)) {
      routeError = `Unexpected login redirect -> ${finalPath}`;
    } else if (!selectorOk) {
      routeError = `Selector not found after ${reloads} reload(s): ${spec.selector}`;
    }

    if (waitUntil !== "networkidle") {
      await page.waitForLoadState("networkidle", { timeout: 4000 }).catch(() => {});
    }

    const domAudit = await page.evaluate(() => {
      const isVisible = (el) => {
        if (!el) return false;
        const style = window.getComputedStyle(el);
        if (style.display === "none" || style.visibility === "hidden" || style.opacity === "0") return false;
        const rect = el.getBoundingClientRect();
        return rect.width > 0 && rect.height > 0;
      };
      const timeElements = [];
      for (const el of document.querySelectorAll("time[datetime], [data-updated-at], [data-timestamp], [data-as-of]")) {
        timeElements.push({
          visible: isVisible(el),
          datetime: el.getAttribute("datetime") || "",
          dataUpdatedAt: el.getAttribute("data-updated-at") || "",
          dataTimestamp: el.getAttribute("data-timestamp") || "",
          dataAsOf: el.getAttribute("data-as-of") || "",
        });
      }
      const bodyText = document.body ? document.body.innerText || "" : "";

      const sections = [];
      const seen = new Set();
      for (const el of document.querySelectorAll("main, section, [role='region'], [role='dialog'], aside")) {
        if (seen.has(el) || !isVisible(el)) continue;
        seen.add(el);
        const heading = el.querySelector("h1, h2, h3, [role='heading']");
        const label = (el.getAttribute("aria-label") || heading?.textContent || el.id || "").slice(0, 80);
        const text = (el.innerText || "").slice(0, 400);
        sections.push({ tag: el.tagName.toLowerCase(), label, text });
        if (sections.length >= 40) break;
      }
      return { timeElements, bodyText: bodyText.slice(0, 60000), sections };
    });

    const timeCandidates = collectVisibleTimeAttributes(domAudit.timeElements);
    if (domAudit.bodyText) timeCandidates.push(domAudit.bodyText);
    const tsInfo = extractNewestDataTimestamp(timeCandidates);
    newestDataTimestamp = tsInfo.newest_data_timestamp;
    dataAgeHours = tsInfo.data_age_hours;
    const maxAge = spec.max_data_age_hours ?? spec.maxDataAgeHours ?? defaultMaxDataAgeHours;
    freshness = evaluateFreshness(newestDataTimestamp, maxAge);
    emptySections = detectEmptyOrPlaceholderSections(domAudit.sections);

    if (screenshotDir) {
      const safeName = sanitizePathName(rel);
      for (const vp of viewports) {
        await page.setViewportSize({ width: vp.width, height: vp.height });
        await page.waitForTimeout(250);
        const filename = `${index + 1}-${safeName}-${vp.name}.png`;
        await page.screenshot({ path: path.join(screenshotDir, filename), fullPage: true });
        screenshots.push(filename);
      }
    }
  } catch (err) {
    routeError = isPrivateRepo
      ? `Navigation error: ${redactText(err?.message || String(err))}`
      : `Navigation error: ${redactPublicError(err?.message || String(err))}`;
  } finally {
    page.off("pageerror", onPageError);
    page.off("console", onConsole);
    page.off("requestfailed", onRequestFailed);
    page.off("response", onResponse);
  }

  return {
    path: rel,
    final_path: finalPath,
    status,
    selector: spec.selector ? String(spec.selector) : null,
    selector_ok: selectorOk,
    reloads,
    route_error: routeError,
    load_ms: Date.now() - started,
    console_errors_count: consoleErrors.length,
    console_errors: consoleErrors.slice(0, 10),
    page_errors_count: pageErrors.length,
    page_errors: pageErrors.slice(0, 10),
    failed_requests_count: failedRequests.length,
    failed_requests: failedRequests.slice(0, 15),
    empty_or_placeholder_count: emptySections.length,
    empty_or_placeholder_sections: emptySections.slice(0, 10),
    newest_data_timestamp: newestDataTimestamp,
    data_age_hours: dataAgeHours,
    freshness,
    screenshots,
  };
}

export async function runLiveVerify() {
  const { chromium } = loadPlaywright();
  const baseUrl = (process.env.VERIFY_BASE_URL || "").trim().replace(/\/+$/, "");
  const cookieName = (process.env.VERIFY_COOKIE_NAME || "__readonly_verify").trim();
  const cookieValue = (process.env.VERIFY_SESSION_TOKEN || "").trim();
  const pagesJson = process.env.VERIFY_PAGES_JSON || '[{"path":"/"}]';
  const writeGuardPath = (process.env.VERIFY_WRITE_GUARD_PATH || "").trim();
  const isPrivateRepo = (process.env.VERIFY_IS_PRIVATE_REPO || "false").trim().toLowerCase() === "true";
  const screenshotDir = isPrivateRepo ? (process.env.VERIFY_SCREENSHOT_DIR || "").trim() : "";
  const summaryPath = isPrivateRepo ? (process.env.VERIFY_SUMMARY_PATH || "").trim() : "";
  const rejectLoginRedirect = (process.env.VERIFY_REJECT_LOGIN_REDIRECT || "true").trim().toLowerCase() !== "false";
  const captureMobile = (process.env.VERIFY_CAPTURE_MOBILE || "true").trim().toLowerCase() !== "false";
  const defaultMaxDataAgeHours = Number(process.env.VERIFY_MAX_DATA_AGE_HOURS || "0");
  const failOnFailedRequests = (process.env.VERIFY_FAIL_ON_FAILED_REQUESTS || "true").trim().toLowerCase() !== "false";
  const failOnEmptySections = (process.env.VERIFY_FAIL_ON_EMPTY_SECTIONS || "false").trim().toLowerCase() === "true";

  if (!baseUrl.startsWith("https://")) {
    throw new Error("VERIFY_BASE_URL must be an HTTPS URL");
  }
  if (!cookieValue) {
    throw new Error("Missing VERIFY_SESSION_TOKEN");
  }
  if (!writeGuardPath || !writeGuardPath.startsWith("/")) {
    throw new Error("VERIFY_WRITE_GUARD_PATH is required and must start with '/'");
  }

  let origin;
  let pages;
  try {
    origin = new URL(baseUrl);
    pages = JSON.parse(pagesJson);
  } catch (err) {
    const rawMsg = err?.message || String(err);
    throw new Error(isPrivateRepo ? redactText(rawMsg) : redactPublicError(rawMsg));
  }
  if (!Array.isArray(pages) || !pages.length) {
    throw new Error("VERIFY_PAGES_JSON must be a non-empty JSON array");
  }

  const browser = await chromium.launch({ headless: true });
  const results = [];
  let writeGuard = null;
  let passed = false;
  let finalPayload = null;
  const failures = [];
  try {
    const context = await browser.newContext({ viewport: { width: DESKTOP_VIEWPORT.width, height: DESKTOP_VIEWPORT.height } });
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

    const guardTarget = `${baseUrl}${writeGuardPath}`;
    let guardStatus = 0;
    try {
      const res = await context.request.post(guardTarget, { data: {}, maxRedirects: 0 });
      guardStatus = res.status();
    } catch {
      guardStatus = 0;
    }
    writeGuard = verifyWriteGuardResponse(writeGuardPath, guardStatus);
    if (isPrivateRepo) {
      console.log(`Write-guard POST ${writeGuard.path} -> ${writeGuard.status} (expected 403)`);
    }
    if (!writeGuard.ok) {
      failures.push(`Write guard failed on ${writeGuard.path}: HTTP ${writeGuard.status} != 403`);
      passed = false;
    } else {
      if (screenshotDir) {
        fs.mkdirSync(screenshotDir, { recursive: true });
      }

      const viewports = resolveViewports(captureMobile);
      const page = await context.newPage();
      for (let i = 0; i < pages.length; i += 1) {
        const spec = pages[i];
        const item = await auditSinglePage(page, spec, {
          baseUrl,
          index: i,
          screenshotDir,
          rejectLoginRedirect,
          defaultMaxDataAgeHours,
          viewports,
          isPrivateRepo,
        });
        results.push(item);
        if (isPrivateRepo) {
          console.log(
            `Live UI ${sanitizeUrlPath(item.path)} -> HTTP ${item.status} (console_err=${item.console_errors_count}, ` +
            `page_err=${item.page_errors_count}, failed_req=${item.failed_requests_count}, ` +
            `empty_placeholder=${item.empty_or_placeholder_count}, newest_ts=${item.newest_data_timestamp || "none"})`,
          );
        }
        const safePath = sanitizeUrlPath(item.path);
        if (item.route_error) failures.push(`${safePath}: ${redactText(item.route_error)}`);
        if (item.console_errors_count > 0 || item.page_errors_count > 0) {
          failures.push(`${safePath}: ${item.console_errors_count} console error(s), ${item.page_errors_count} page error(s)`);
        }
        if (failOnFailedRequests && item.failed_requests_count > 0) {
          failures.push(`${safePath}: ${item.failed_requests_count} failed request(s)`);
        }
        if (failOnEmptySections && item.empty_or_placeholder_count > 0) {
          failures.push(`${safePath}: ${item.empty_or_placeholder_count} empty/placeholder section(s)`);
        }
        if (item.freshness && item.freshness.enforced && !item.freshness.ok) {
          failures.push(`${safePath}: freshness check failed (${item.freshness.reason})`);
        }
      }

      passed = failures.length === 0;
    }
  } catch (err) {
    const rawMsg = err?.message || String(err);
    throw new Error(isPrivateRepo ? redactText(rawMsg) : redactPublicError(rawMsg));
  } finally {
    finalPayload = buildSummaryPayload({ baseUrl, writeGuard, results, passed, isPrivateRepo });
    const countsLine = formatRedactedCountsLine(finalPayload);
    console.log(`Audit summary: ${countsLine}`);
    const stepSummary = process.env.GITHUB_STEP_SUMMARY;
    if (stepSummary) {
      fs.appendFileSync(stepSummary, `### Live Read-Only UI Audit\n- ${countsLine}\n`);
    }
    if (summaryPath) {
      fs.mkdirSync(path.dirname(summaryPath), { recursive: true });
      fs.writeFileSync(summaryPath, JSON.stringify(finalPayload, null, 2) + "\n");
    }
    await browser.close();
  }

  if (!passed) {
    throw new Error(formatFailureMessage({ payload: finalPayload, failures, isPrivateRepo }));
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href) {
  const isPrivateRepo = (process.env.VERIFY_IS_PRIVATE_REPO || "false").trim().toLowerCase() === "true";
  runLiveVerify().catch((err) => {
    const msg = err?.message || String(err);
    console.error(isPrivateRepo ? redactText(msg) : redactPublicError(msg));
    process.exit(1);
  });
}
