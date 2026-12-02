/**
 * Browserless remote browser helper - Playwright over CDP.
 *
 *   https://docs.browserless.io/baas/quick-start
 *
 * The API token is read from the BROWSERLESS_TOKEN environment variable only:
 * it is never hard-coded, logged or written back to disk.
 */

import { chromium } from "playwright-core";

// Browserless managed browsers (US West). Use production-lon for Europe.
export const BROWSERLESS_ENDPOINT = "wss://production-sfo.browserless.io";

/** BROWSERLESS_TOKEN, or an actionable setup error. */
export function browserlessToken() {
  const token = (process.env.BROWSERLESS_TOKEN ?? "").trim();
  if (!token) {
    throw new Error(
      "BROWSERLESS_TOKEN is not set. Copy .env.example to .env.local, paste your " +
        "token, then run: node --env-file=.env.local scripts/smoke-browserless.mjs",
    );
  }
  return token;
}

/** CDP websocket URL for the managed browser (contains the token - do not log). */
export function browserlessEndpoint() {
  return `${BROWSERLESS_ENDPOINT}?token=${encodeURIComponent(browserlessToken())}`;
}

/** Connect Playwright to a Browserless-managed Chromium. */
export function connectBrowserless({ timeout = 60_000 } = {}) {
  return chromium.connectOverCDP(browserlessEndpoint(), { timeout });
}
