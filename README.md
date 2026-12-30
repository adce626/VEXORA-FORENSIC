<div align="center">

<img src="docs/brand/banner.svg" width="100%" alt="VEXORA — Forensic Intelligence Studio" />

<br/>

**Windows memory forensics that never leaves your machine.**
Hashed intake. A verified engine. An audit trail chained by hash. Reports a third party can check without your application.

<br/>

[![CI](https://img.shields.io/github/actions/workflow/status/adce626/VEXORA-FORENSIC/ci.yml?style=flat-square&label=CI&labelColor=0b0f1a)](https://github.com/adce626/VEXORA-FORENSIC/actions/workflows/ci.yml)
![Version](https://img.shields.io/badge/version-2.1.1-8b5cf6?style=flat-square&labelColor=0b0f1a)
![Tests](https://img.shields.io/badge/tests-230%20passing-3ef0c0?style=flat-square&labelColor=0b0f1a)
![Engine](https://img.shields.io/badge/Volatility-3.2.28.2-5d6890?style=flat-square&labelColor=0b0f1a)
![Network](https://img.shields.io/badge/network-offline%20by%20default-5d6890?style=flat-square&labelColor=0b0f1a)
![Licence](https://img.shields.io/badge/licence-VSL%201.0-5d6890?style=flat-square&labelColor=0b0f1a)

![Rust](https://img.shields.io/badge/Rust-0b0f1a?style=flat-square&logo=rust&logoColor=white)
![Tauri](https://img.shields.io/badge/Tauri-0b0f1a?style=flat-square&logo=tauri&logoColor=24C8D8)
![React](https://img.shields.io/badge/React-0b0f1a?style=flat-square&logo=react&logoColor=61DAFB)
![TypeScript](https://img.shields.io/badge/TypeScript-0b0f1a?style=flat-square&logo=typescript&logoColor=3178C6)
![SQLite](https://img.shields.io/badge/SQLite-0b0f1a?style=flat-square&logo=sqlite&logoColor=7FB3D5)
![Windows](https://img.shields.io/badge/Windows%2010%20%2F%2011-0b0f1a?style=flat-square&logo=windows11&logoColor=0078D4)

[**Download**](https://github.com/adce626/VEXORA-FORENSIC/releases/latest) &nbsp;|&nbsp;
[Screens](#screens) &nbsp;|&nbsp; [Features](#features) &nbsp;|&nbsp; [Flow](#case-flow) &nbsp;|&nbsp;
[Quick start](#quick-start) &nbsp;|&nbsp; [Verify a package](#verify-a-package) &nbsp;|&nbsp; [العربية](#بالعربية)

</div>

<br/>

## Screens

Captured from the running desktop app on a real case (`Win11Dump`, Windows 11). Arabic UI, RTL.

### 1. Intake

<img src="docs/screenshots/main-ar.png" alt="Intake and scan profile" width="100%" />

SHA-256 is streamed and recorded before any analysis. The source file stays read-only. Choose one of four scan profiles: Quick, Malware, Network, Comprehensive. The engine card shows Volatility detection, offline mode and unloaded plugins.

### 2. Analysis

<img src="docs/screenshots/analysis-ar.png" alt="Analysis dashboard" width="100%" />

Risk score with gauge, process, network and memory cards, the process tree with PID, PPID and state, and the MITRE ATT&CK map. A side panel shows the selected process's command line and evidence. Values keep their original form.

### 3. Plugins

<img src="docs/screenshots/plugins-ar.png" alt="Plugin library" width="100%" />

The allow-listed Volatility 3 plugin library, grouped by category, locked or unlocked per scan profile. The **needs symbols** badge marks the 31/32 library plugins that resolve kernel structures; the **raw only** badge counts the 17/32 library plugins whose output is stored under `raw/` but not parsed into typed rows. Plugin names are never typed by the user. Only exact allow-listed names reach the engine.

### 4. Reports

<img src="docs/screenshots/reports-ar.png" alt="Reports" width="100%" />

Live preview before export, three templates (executive, technical, chain of custody), selectable sections, and export to DOCX, PDF or JSON. Every report opens with the chain head and closes with a "how to recompute" page for a third party.

<br/>

## Why it exists

Memory forensics is often a folder of shell history, screenshots and a hand-built report. VEXORA keeps the four things an examiner has to defend.

| Provenance | Integrity | Repeatability | Delivery |
|:--|:--|:--|:--|
| Every run records the exact `argv`, engine path and hash, symbol folder, exit code and duration. | Image hashed at intake and re-hashable. Engine checked against a signed manifest of **1,408 files** before every run, bound into run provenance by its aggregate hash. | Allow-list, fixed engine, pinned symbols, offline mode. The same case runs the same way next month. | Executive, technical and custody reports, then a sealed package anyone can verify. |

<br/>

## Features

| | |
|:--|:--|
| **Acquire** | SHA-256 with progress, re-verified before export. One workspace folder per case. Symbols downloaded once, then fully offline. |
| **Analyse** | 34 allow-listed plugin ids (32 library plugins plus 2 YARA scanners). 15 library plugins have typed row parsers; the rest are explicitly marked **raw only** (stored under `raw/`, not analyzed) and never read as a clean result. Parallel or serial runs, per-plugin timeout, hard kill of the process tree. YARA over the whole address space or raw segments, capped and **flagged**, never silently truncated. |
| **Correlate** | Seven investigation questions answered from stored results, with `unknown`/not-analyzed when the plugin did not run or ran raw-only. Injection lab (RWX, hidden and unlinked modules) in one scored list. `.evtx` linked to PIDs, with PID reuse marked *before-process*. MITRE ATT&CK mapping. IOC and full-text search, Arabic included. |
| **Report** | Three templates, DOCX, PDF, JSON, STIX 2.1 and MISP, generated locally. |
| **Hand over** | Audit trail chained by SHA-256, a seal that freezes the case and binds the report list, image hash and run provenance, and a package with chain, seal, runs and reports. `vexora-verify` recomputes everything with no database, engine or network. |

<br/>

## Case flow

<img src="docs/brand/flow.svg" width="100%" alt="Case flow from image to third-party verification" />

The gate is enforced before every engine start, not only once at startup. The engine manifest is signed with a release key pinned in the binary; an unsigned or rewritten manifest is refused before its file list is trusted. If one byte of `engine/` changes, verification names the file and every run is refused until the engine is rebuilt and signed with the release key. Python bytecode is not trusted either: `__pycache__` folders are deleted before every run, none are written, and any other `.pyc` is refused.

```text
Scan stopped: bundled engine files do not match the manifest (modified 1 · missing 0 · extra 0).
Rebuild the engine with scripts/fetch-engine.ps1.
```

<details>
<summary><b>What an audit entry looks like</b></summary>

<br/>

```text
2026-12-02T10:16:48Z  FS-20261202-3129  plugin.run  windows.netscan.NetScan state=ok
argv=[-r,jsonl,-f,C:/Users/…/Win11Dump.mem,--offline,-s,<symbols>,windows.netscan.NetScan]
engine=…\engine  sha256=ae5e5a63…1344e
```

```json
{ "id": 312, "utc": "2026-12-02T10:16:48Z", "action": "plugin.run",
  "detail": "windows.netscan.NetScan state=ok",
  "prevHash": "9f2c…18ab", "hash": "41d0…7be2" }
```

One function builds the argument vector, and both the runner and the audit log call it, so the log cannot drift from what executed. This was once a real defect: the log said `-r json` while the runner used `-r jsonl` and omitted `--offline`. The fix was to delete the hand-written string.

</details>

<br/>

## Measured

| Path | Result |
|:--|:--|
| Build and tests | **230** tests (171 Rust library, 12 integration, 38 frontend, 9 verifier), zero warnings |
| Basic scan | info, netscan, pstree, cmdline all succeeded |
| YARA, kernel | 1,311 matches, 33 s |
| YARA, VAD per process | 15,694 matches, 4 m 5 s |
| File extraction | 376,832 bytes hashed, 52 s |
| Symbols | 58 s download, then a fully offline scan |
| Engine integrity | signed manifest verified; metadata re-checked before every run, full hash on change or every 60 s |
| EVTX linking | 200 events from a real 21 MB `Application` log, no field lost |
| Package verifier | intact package exits 0, one edited byte exits 1 and names the file |

<details>
<summary><b>Not yet verified</b></summary>

<br/>

A claim without a test is not a result, so these are listed plainly.

- Linux and macOS images: parsers are unit-tested on captured rows, but no full scan of a real dump has been run
- Typed parsers for raw-only plugins (psscan, svcscan, handles, psxview, ldrmodules, userassist, scheduled_tasks, filescan, timeliner, banners, and most Linux/macOS plugins); their raw output is stored now but not converted to typed rows
- Installation on a clean VM (no WebView2, Rust or Node)
- Browserless mode and case-archive restore
- A real handover: sealing a live case and opening its package on another machine
- **Who** sealed it. The seal is signed by default with an Ed25519 key created on this machine and the package carries its public key, so re-sealing a copy elsewhere is detectable; the signature does not name the examiner (there is no certificate or identity behind the key)

</details>

<br/>

## Quick start

**Run it.** Download `VEXORA_2.1.1_x64-setup.exe` from the [latest release](https://github.com/adce626/VEXORA-FORENSIC/releases/latest). Per-user install, engine included, `SHA256SUMS.txt` alongside.

**Build it.**

```bash
git clone https://github.com/adce626/VEXORA-FORENSIC.git
cd VEXORA-FORENSIC
npm install

# The engine is not in Git: pinned wheels, verified hashes, about 96 MB.
# Its manifest is signed with the key whose public half is pinned in the app.
$env:VEXORA_ENGINE_SIGNING_KEY = "C:\path\to\engine-signing.key"  # 64 hex chars; keep private
powershell -NoProfile -ExecutionPolicy Bypass -File scripts/fetch-engine.ps1

npm run tauri dev      # desktop app with hot reload
npm run tauri build    # release bundle in src-tauri/target/release/bundle
```

Requires Windows 10/11 x64, Node.js 22+, Rust stable (MSVC) and Microsoft Edge for PDF export.
Symbols default to `%LOCALAPPDATA%\VEXORA\symbols`; on startup, symbols found in the legacy `%LOCALAPPDATA%\Forensic Studio\symbols` folder are copied there without overwriting newer files. Prepare symbols once (Analysis, *Prepare symbols*), then scan with the cable unplugged. Offline is the default, not an option.

<details>
<summary><b>Tests and CI</b></summary>

<br/>

```bash
npm run build                                    # tsc --noEmit + vite build
cd src-tauri && cargo test --locked              # library, engine and package tests
cargo test --manifest-path ../verify/Cargo.toml  # independent verifier
npm run verify:build                             # builds vexora-verify.exe
```

CI runs the frontend build, `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings` (blocking), the Vitest suite and `cargo test --locked` on a clean Windows runner with a freshly fetched engine. A second job scans a real memory image when `FS_TEST_IMAGE_URL` and `FS_TEST_IMAGE_SHA256` are set. Until then it shows as *skipped*, never green. Tests that need an image or browser skip with a printed reason, and the CI flag turns engine skips into failures.

</details>

<br/>

## Verify a package

A sealed case ships as `package.zip`. The recipient checks it with a small binary that needs no database, engine or network.

```bash
vexora-verify.exe package.zip
vexora-verify.exe package.zip --json
```

```text
حزمة: package.zip
بصمة الملف: 9f2c…18ab
✔ الحزمة: 7 ملفاً
✔ البيان: VEXORA 2.1.1 — FORENSIC INTELLIGENCE STUDIO
✔ بصمات الملفات: 6 ملفاً مدرجاً
✔ لا أجزاء غير مدرجة: كل ملف داخل الحزمة مذكور ببصمته.
✔ سلسلة التدقيق: 3 رابطاً
✔ التوقيع: سليم بمفتاح 41d0…7be2
✔ الختم: الختم 2026-12-03T13:18:44Z
✔ الصورة: مُستشهد بها ببصمتها: 0f00815b…e9f1
```

The verifier prints Arabic; `--json` returns the same checks as data. In order: each entry's CRC, every SHA-256 and size against `manifest.json`, nothing missing from the manifest, the audit chain link by link (head matching the manifest), the case id in `case.json` matching the seal, the seal hash rebuilt from its case id, timestamp, chain head, report list and run-record provenance hash, and the mandatory Ed25519 seal signature over that preimage. Old or unsigned seals are refused.

The audit chain is tamper-evident, not a keyed MAC. For protection against a full database rewrite, save a signed audit-head checkpoint from the case readiness card and keep it outside the case; see [the audit and seal threat model](docs/AUDIT-THREAT-MODEL.md).

| Exit | Meaning |
|:--:|:--|
| `0` | intact |
| `1` | does not hold together |
| `2` | unreadable |

<br/>

## Security posture

| | |
|:--|:--|
| **No network by default** | Runs pass `--offline`. The app never checks for updates on launch: outbound requests happen only when you start the symbol download, trigger an enrichment lookup (hashes only, to VirusTotal, MalwareBazaar or HashLookup), or manually check for an app update in Settings, where the signed installer is verified before installation. |
| **No UI string reaches a shell** | The backend accepts exact allow-listed plugin names only. |
| **No interpolation** | Processes get an argument vector. Nothing is concatenated into a command line. |
| **No evidence in Git** | `.gitignore` excludes the engine, case folders, images, logs, `secrets/` and the engine/manifest signing key. |
| **Engine integrity** | The bundled engine is checked against a signed manifest with a pinned Ed25519 key before every run. An external `vol.exe` is an explicit advanced override: the UI warns that its files are unverified and only the executable is hashed in provenance. |
| **Sealed means sealed** | A sealed case refuses scans, imports, notes, reports and deletion until reopened with a written reason that enters the audit chain. |

<details>
<summary><b>Project layout</b></summary>

<br/>

```text
src/                 React + TypeScript UI (pages, components, i18n, IPC)
src-tauri/src/
  vol.rs             engine resolution, integrity gate, argv, timeouts
  case.rs            case lifecycle, plugin runs, audit log
  questions.rs       investigation questions, injection lab
  evtx.rs            wevtutil import, System-field parser, PID linking
  seal.rs            seal, package, manifest
  yara.rs            scanning, CSV export with explicit cap
  report.rs          DOCX / PDF / JSON / STIX / MISP rendering
  symbols.rs         offline symbol preparation
verify/              independent verifier (own crate, no Tauri)
scripts/             fetch-engine, bump-version, backup, notices, readme-shots
assets/yara/         shipped YARA rule set
engine/              bundled engine (git-ignored, regenerated by script)
legal/               licences and third-party notices
```

</details>

<details>
<summary><b>Versioning and backup</b></summary>

<br/>

```bash
npm run bump patch     # or minor / major / explicit version
powershell -NoProfile -ExecutionPolicy Bypass -File scripts/backup.ps1
```

`bump` rewrites `package.json`, `package-lock.json`, `Cargo.toml`, `Cargo.lock` and `tauri.conf.json`. The UI reads the version from `package.json`, Rust from `CARGO_PKG_VERSION`, reports print it in the footer. Nothing hard-codes a number. Backups land in `%USERPROFILE%\VEXORA-Backups\` with a SHA-256 and a re-read check.

</details>

<br/>

## Installers and portable build

Windows ships two installer formats (choose one) plus a no-installer folder:

| Build | Scope | Silent install | Notes |
|---|---|---|---|
| NSIS (`*-setup.exe`) | per-user, no elevation | `setup.exe /S` | Arabic + English UI, installs to `%LOCALAPPDATA%\VEXORA` |
| MSI (`*.msi`) | machine-wide, all users | `msiexec /i VEXORA_<version>_x64_en-US.msi /qn` | needs an elevated shell, installs to `%ProgramFiles%\VEXORA`; for forensic labs and managed fleets |
| Portable (`.zip`) | none | n/a | one folder, runs from anywhere, including read-only media |

```powershell
npm run tauri build              # both NSIS and MSI under src-tauri\target\release\bundle\
powershell -NoProfile -ExecutionPolicy Bypass -File scripts\make-portable.ps1
```

`make-portable.ps1` runs `tauri build --no-bundle`, stages `VEXORA.exe` with the bundled
`engine\` and `legal\` next to it, and zips the folder into `dist\`. Cases and the case
database live in `%LOCALAPPDATA%\studio.forensic.app\`, never beside the executable, so
the portable folder can sit on read-only media.

**Uninstalling never touches evidence.** Both installers remove application files only.
The case database (`forensic-studio.db`) and every case folder under
`%LOCALAPPDATA%\studio.forensic.app\cases\` are left intact; deleting them is a separate,
explicit action. The `installer-smoke` and `msi-smoke` CI jobs assert this by writing a
marker into `cases\` and checking it still exists after the uninstaller runs.

VEXORA does not register an autostart entry and does not associate `.mem`/`.raw` files:
opening an image is always an explicit choice inside the app (privacy).

## Code signing & release

The NSIS installer is signed with Authenticode when the `WINDOWS_CERTIFICATE` and
`WINDOWS_CERTIFICATE_PASSWORD` secrets are set (see [docs/CODE-SIGNING.md](docs/CODE-SIGNING.md)).
Without them the build stays unsigned and `scripts/sign-release.ps1` prints a warning instead of
failing. The installer requires the WebView2 Evergreen Runtime (downloaded from Microsoft if missing);
for air-gapped sites, pre-install WebView2 first (see docs/CODE-SIGNING.md).

A clean-machine smoke test (silent install + engine check) lives in `clean-build.yml`
(`installer-smoke` job) and should be run (`workflow_dispatch`) before every release.

## Licence

Released under the **Volatility Software License 1.0** ([LICENSE](LICENSE)). This is not a free choice: VSL 1.0 covers the Volatility 3 engine VEXORA runs and parses, and requires software built on it to be published under the same terms, source included. This repository is that publication.

[Third-party notices](legal/THIRD-PARTY-NOTICES.md) cover the bundled engine (Volatility 3, CPython, capstone, pefile, pycryptodome, yara-x). [Library notices](legal/LIBRARY-NOTICES.md) list every Rust crate and npm package, generated with `node scripts/notices.mjs`.

<br/>

<a id="بالعربية"></a>

## بالعربية

<div dir="rtl">

استوديو جنائي لذاكرة Windows يعمل كاملاً على الجهاز. تجزئة SHA-256 عند الاستلام، ومحرك Volatility 3 يُتحقق منه ملفاً ملفاً (1,408 ملف) قبل كل تشغيل، وسلسلة تدقيق مترابطة بالتجزئة، وتقارير DOCX وPDF وJSON وSTIX 2.1 وMISP يستطيع أي طرف ثالث التحقق منها عبر `vexora-verify` دون قاعدة بيانات أو محرك أو شبكة.

الوضع بدون إنترنت هو الأساس وليس خياراً. الواجهة عربية أولاً (RTL) مع دعم الإنجليزية.

</div>
