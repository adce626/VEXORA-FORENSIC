# Public launch plan

Status: 2026-12-11

The application is stable enough to build and test. The launch is a trust
exercise: the installer must be signed, and the update path must be proven
with two versions.

## Phase 0 — stability gates (blocking)

| Gate | State | Evidence |
|---|---|---|
| Updater private key in GitHub Secrets | done | `TAURI_SIGNING_PRIVATE_KEY` + empty password secret |
| Updater manifest and signature on the release | done | `latest.json` + `VEXORA_2.1.1_x64-setup.exe.sig` on `v2.1.1` |
| Manifest key matches the app public key | done | key id `371182db29a897cd` on both sides |
| Updater signature bound to the version | done | trusted comment: `version:2.1.1` |
| Release is the latest, not a draft | done | `v2.1.1`, `draft: false`, `prerelease: false` |
| Clean-runner install + engine import | done | `installer-smoke` green on the `release` run |
| MSI install/uninstall keeps case data | done | `msi-smoke` green |
| Database migration to schema 11 | done | `a_legacy_database_upgrades_and_keeps_its_rows` |
| Signing order (Authenticode → updater `.sig`) | done | green in `clean-build` run `48826226368`; Authenticode step skipped (no certificate) |
| Authenticode code signing | **blocked** | needs `WINDOWS_CERTIFICATE` + password |
| SmartScreen on a fresh VM | **blocked** | needs the signed installer |
| Update rehearsal from an older build | **pending** | needs a published `v2.1.2` |

### Remaining Phase 0 work

1. Buy or use an OV/EV code-signing certificate in `.pfx` form.
2. Add the two secrets (Settings → Secrets and variables → Actions):

   ```powershell
   [Convert]::ToBase64String([IO.File]::ReadAllBytes("C:\path\cert.pfx")) | Set-Clipboard
   ```

   - `WINDOWS_CERTIFICATE` = the copied base64 string
   - `WINDOWS_CERTIFICATE_PASSWORD` = the PFX password

3. Push a version bump (`npm run bump patch`), let `clean-build` sign the
   NSIS + MSI, and confirm `signtool verify /pa` passes in the log.
4. Rehearse the updater:
   - install `v2.1.1` on a clean VM
   - publish `v2.1.2` with `latest.json` and `.sig`
   - launch `v2.1.1`, accept the update, confirm the relaunch reaches `2.1.2`
5. On a fresh Windows 10/11 VM with no Rust, Node or WebView2:
   - run the installer
   - confirm SmartScreen shows no "unknown publisher"
   - open a case and run one plugin
   - uninstall and confirm the case data remains

## Phase 1 — launch material

| Item | State | Where |
|---|---|---|
| Download page (installer, MSI, portable, hashes, verify) | draft | `docs/index.html` |
| 5-minute guide for CTF users | done | `docs/QUICKSTART-CTF.md` |
| 5-minute guide for incident responders | done | `docs/QUICKSTART-DFIR.md` |
| Legal training image | done | `scripts/make-training-image.mjs` |
| Example case package | pending | needs a real case run |
| Short video: image → scan → report → verify | pending | not recorded |
| Publish the download page | pending | GitHub Pages is not enabled yet |

The page uses `v2.1.1` asset names. Update the version and links with each release.

## Phase 2 — closed beta

5–10 DFIR and CTF users. Collect failures only. No new features.

## Phase 3 — public launch

Publish `v3.0.0` as the first stable public release. One clear announcement:
offline by default, verified engine, hash-chained audit, independently
verifiable reports, and memory keyword search.

## Phase 4 — after launch

One large feature per month:

1. map memory-search offsets to PID and process name
2. export search hits into the report and the audit chain
3. command-line mode for lab automation
4. parallel or mmap scanning for large images
5. validated Linux and macOS scans

## Definition of done for the launch

- Signed installer, no SmartScreen warning on a fresh VM.
- A real update from the previous version completes and relaunches.
- A third party verifies a sealed package with `vexora-verify` on another machine.
- Installer and uninstaller keep evidence intact.
- The download page, hashes and verify command are correct.
