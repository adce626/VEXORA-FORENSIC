# Release process (VEXORA)

## Required GitHub Secrets
- `WINDOWS_CERTIFICATE` — base64-encoded PFX (code signing, optional but recommended)
- `WINDOWS_CERTIFICATE_PASSWORD` — PFX password
- `TAURI_SIGNING_PRIVATE_KEY` — contents of `.tauri/updater.key` (updater signatures)
- `TAURI_SIGNING_PRIVATE_KEY_PASSWORD` — empty if key has no password

The `.tauri/` folder (private key) is gitignored. Back it up securely; losing it breaks updates.

## Build (CI)
`clean-build.yml` runs on push/PR/release. It builds NSIS+MSI, Authenticode-signs the installers
(if the certificate secrets are present), then signs the **final** installer for the updater (if
`TAURI_SIGNING_PRIVATE_KEY` is present) and generates `latest.json`.

The order matters: Authenticode changes the installer bytes, so the updater signature must be made
after it, never during `tauri build`.

## Publishing a release
1. Bump version: `npm run bump` (updates package.json, Cargo.toml, tauri.conf.json).
2. Commit & push to `main`.
3. Wait for `clean-build` to succeed; download artifacts: `VEXORA-nsis`, `VEXORA-msi`, `VEXORA-updater`.
4. Create a GitHub Release tagged `v<version>` (mark as latest, not prerelease).
5. Upload assets:
   - `*-setup.exe` (+ `.sig` if present)
   - `*.msi`
   - portable zip (built locally via `scripts/make-portable.ps1`)
   - `vexora-verify.exe`
   - `SHA256SUMS.txt`
   - `latest.json` (from `VEXORA-updater` artifact)
6. `installer-smoke` runs automatically on `release:published` and verifies the published installer.

## Portable build
```
powershell -NoProfile -ExecutionPolicy Bypass -File scripts\make-portable.ps1
```
Produces `dist/VEXORA-<version>-windows-x64-portable.zip`.

## Updater
The app checks for updates on launch using `plugins.updater.endpoints` (latest.json). Ensure
`latest.json` is uploaded to every release or updates will silently fail.
