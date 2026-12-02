/**
 * Minimal Browserless run: open a public page in a managed browser and print its title.
 *
 *   $env:BROWSERLESS_TOKEN = "<your token>"      # PowerShell
 *   npm run smoke:browserless
 *
 *   # or with the git-ignored env file from .env.example:
 *   node --env-file=.env.local scripts/smoke-browserless.mjs
 *
 * Set BROWSERLESS_SMOKE_URL to check a different public page.
 */

import { browserlessToken, connectBrowserless } from "./browserless.mjs";

const TARGET = process.env.BROWSERLESS_SMOKE_URL ?? "https://example.com/";

// Never echo the token itself - only whether it was supplied.
const out = {
  target: TARGET,
  token: (process.env.BROWSERLESS_TOKEN ?? "").trim() ? "present" : "missing",
};

try {
  browserlessToken(); // fail with setup instructions before opening a socket
  const browser = await connectBrowserless();
  try {
    const context = browser.contexts()[0] ?? (await browser.newContext());
    const page = await context.newPage();
    try {
      const response = await page.goto(TARGET, { waitUntil: "domcontentloaded", timeout: 60_000 });
      out.status = response?.status() ?? null;
      out.title = await page.title();
      out.url = page.url();
      out.browser = browser.version();
    } finally {
      await page.close();
    }
  } finally {
    await browser.close();
  }
  console.log(JSON.stringify(out, null, 2));
} catch (err) {
  out.error = err.message.replace(/\u001b\[[0-9;]*m/g, "");
  console.error(JSON.stringify(out, null, 2));
  process.exitCode = 1;
}