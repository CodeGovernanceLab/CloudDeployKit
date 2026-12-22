/**
 * Wait for a selector, reloading a bounded number of times if it never shows.
 *
 * Right after a deploy an edge can still answer a new asset URL with the old
 * version's fallback page, which leaves the app root empty. A reload clears that.
 * A real crash repeats on every load, so it still fails.
 */
export const MAX_SELECTOR_RELOADS = 2;
export const SELECTOR_RELOAD_DELAY_MS = 5000;
const SELECTOR_TIMEOUT_MS = 15000;

/** `onReload` runs before each reload so the caller can drop errors from the abandoned load. */
export async function waitForSelectorWithReload(page, selector, { waitUntil, status, onReload = () => {} }) {
  const wait = () => page.waitForSelector(selector, { timeout: SELECTOR_TIMEOUT_MS }).then(() => true, () => false);
  let reloads = 0;
  let selectorOk = await wait();
  while (!selectorOk && reloads < MAX_SELECTOR_RELOADS) {
    reloads += 1;
    await page.waitForTimeout(SELECTOR_RELOAD_DELAY_MS);
    onReload();
    const response = await page.reload({ waitUntil, timeout: 30000 });
    status = response ? response.status() : 0;
    if (status < 200 || status >= 400) break;
    selectorOk = await wait();
  }
  return { selectorOk, reloads, status };
}
