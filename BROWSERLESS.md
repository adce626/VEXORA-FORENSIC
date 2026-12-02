# Browserless smoke run

Runs one page load in a Browserless-managed Chromium through Playwright over CDP,
instead of a locally installed browser. Docs: <https://docs.browserless.io/baas/quick-start>

Files: `scripts/browserless.mjs` (connection helper), `scripts/smoke-browserless.mjs`
(runnable example), `.env.example` (empty `BROWSERLESS_TOKEN`).

## Setup

1. Create an API token at <https://browserless.io/account/> (the free tier is enough).
2. Make a local env file and paste the token after `=`:

   ```powershell
   Copy-Item .env.example .env.local
   ```

   `.env.local` is git-ignored; do not commit it.
3. Run from `forensic-studio/`:

   ```powershell
   node --env-file=.env.local scripts/smoke-browserless.mjs
   # or export the variable for the current shell and use the npm script
   $env:BROWSERLESS_TOKEN = "<your token>"
   npm run smoke:browserless
   ```

## Expected output

```json
{
  "target": "https://example.com/",
  "token": "present",
  "status": 200,
  "title": "Example Domain",
  "url": "https://example.com/",
  "browser": "<Chromium version>"
}
```

Exit code is `0` when Browserless answered, `1` otherwise (the JSON then carries
`error`). `BROWSERLESS_SMOKE_URL` points the run at another public page.

## Notes

- `playwright-core` needs no local browser binaries: the browser runs at Browserless.
- `BROWSERLESS_ENDPOINT` in `scripts/browserless.mjs` is the US West region; switch
  it to `wss://production-lon.browserless.io` for Europe.
- The token is read from the environment only and is never printed by these scripts.