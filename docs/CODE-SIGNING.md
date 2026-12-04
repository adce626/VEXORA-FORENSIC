# Code signing (Windows)

VEXORA ships an NSIS installer (`VEXORA_<version>_x64-setup.exe`). Without an Authenticode
signature, Windows SmartScreen shows "Windows protected your PC" on first run, which is a poor
experience for a forensic tool handed to an examiner.

## What is needed

- A **code-signing certificate** (OV or, preferably, EV) in `.pfx` form, with its password.
- The **Windows SDK** (`signtool.exe`) — installed by default on `windows-latest` runners.

## Providing the certificate to CI

Store the certificate as repository secrets (Settings → Secrets and variables → Actions → Secrets):

| Secret | Value |
|---|---|
| `WINDOWS_CERTIFICATE` | Base64-encoded contents of the `.pfx` (`[Convert]::ToBase64String([IO.File]::ReadAllBytes("cert.pfx"))`) |
| `WINDOWS_CERTIFICATE_PASSWORD` | The PFX password |

`scripts/sign-release.ps1` decodes the base64 PFX into a temp file, signs with `signtool` using
SHA-256 + an RFC 3161 timestamp, verifies the signature, and deletes the temp file. If the secrets
are absent it prints a warning and exits 0, so unsigned builds still succeed.

## Local signing

```powershell
$env:WINDOWS_CERTIFICATE_PATH = "C:\path\to\cert.pfx"
$env:WINDOWS_CERTIFICATE_PASSWORD = "..."
powershell -NoProfile -ExecutionPolicy Bypass -File scripts/sign-release.ps1
```

## WebView2 runtime

The NSIS installer checks for the WebView2 Evergreen Runtime and, if it is missing, downloads the
bootstrapper from Microsoft during installation (requires network access to Microsoft's CDN). For a
fully air-gapped site, pre-install the WebView2 Evergreen Runtime on the target machine before
running the VEXORA installer, or supply it via your own deployment tooling.

## Clean-machine verification

`clean-build.yml` has an `installer-smoke` job that:

1. Downloads the published installer
2. Runs a silent per-user install (`/S`)
3. Checks `$env:LOCALAPPDATA\VEXORA\VEXORA.exe`
4. Smoke-tests the bundled engine (`resources\engine\python\python.exe`)

Run it manually (`workflow_dispatch`) before every release. To make it a hard gate, change its
`if:` to run on `push` to `main` as well.

## Release checklist

- [ ] Bump version (`npm run bump patch|minor|major`)
- [ ] Tag `vX.Y.Z` and push
- [ ] `clean-build.yml` green on a clean runner
- [ ] Installer signed (signtool verify passes)
- [ ] `SHA256SUMS.txt` regenerated and attached to the release
- [ ] SmartScreen test on a fresh Windows 10/11 VM (no dev tools)