<div align="right">
<img src="app-icon.png" width="96" alt="VEXORA" />
</div>

# VEXORA

**FORENSIC INTELLIGENCE STUDIO** — a Windows memory-forensics workbench that runs the whole investigation on your own machine: no cloud, no uploads, no internet.

[![CI](https://github.com/adce626/VEXORA-FORENSIC/actions/workflows/ci.yml/badge.svg)](https://github.com/adce626/VEXORA-FORENSIC/actions/workflows/ci.yml)
![version](https://img.shields.io/badge/version-2.0.9-6f2a8f)
![platform](https://img.shields.io/badge/platform-Windows%2010%2F11-0a7ea4)
![engine](https://img.shields.io/badge/engine-Volatility%203.2.28.2-111111)
![stack](https://img.shields.io/badge/Tauri%202%20·%20React%20·%20Rust-24C8DB)

A memory image is evidence. VEXORA treats it that way: it hashes the image on intake, refuses to run a single plugin if the bundled engine does not match its manifest byte for byte, and writes every command with its real arguments, exit code and UTC timestamp into a case audit log that is never rewritten in place.

</div>

---

## Why it exists

Most memory-forensics workflows are a folder of shell history, a notebook of screenshots and a report someone assembles by hand. The chain of custody ends up in a chat message.

VEXORA keeps the four things an examiner actually has to defend:

| | |
|---|---|
| **Provenance** | Every plugin run records the exact `argv`, the engine path and its SHA-256, the symbol folder, the exit code and the duration. |
| **Integrity** | The memory image is hashed at intake and re-hashable on demand; the engine is verified against a shipped manifest (1,408 files) before it is allowed to run. |
| **Repeatability** | Plugin allow-list, fixed engine, pinned symbol set and offline mode by default — the same case runs the same way next month. |
| **Delivery** | Executive, technical and chain-of-custody reports as DOCX, PDF or JSON, stamped with the tool version and the evidence hash. |

---

## What it does

<table>
<tr><td width="50%" valign="top">

**Acquire & verify**

- SHA-256 of the image, streamed with progress, re-verified before export
- Case workspace created next to the database, one folder per case
- Symbol preparation: download once, then scan fully offline

**Analyse**

- 19 allow-listed Volatility 3 plugins (processes, network, services, registry, modules, …)
- Parallel or serial execution with per-plugin timeout and a hard kill of the process tree
- YARA scanning across the whole address space (`VadYaraScan`) or raw segments (`Yarascan`), capped and flagged instead of silently truncated
- Process dumping with automatic hashing

</td><td width="50%" valign="top">

**Correlate**

- Findings scored by built-in rules, with MITRE ATT&CK mapping
- IOC search across every table in the case
- Filterable, sortable grids that keep the original values

**Report**

- Three report templates: executive, technical, chain of custody
- DOCX and PDF generated locally (headless Edge for print-quality PDF), plus machine-readable JSON
- Every report footer carries the tool name and version; the audit log records each export with its own hash

</td></tr>
</table>

The interface is bilingual (Arabic ⇄ English) with full RTL support, and the Arabic-first typography is a design decision, not a translation layer.

---

## Requirements

- Windows 10/11 (x64)
- Node.js 20+ and Rust stable (MSVC toolchain) to build from source
- ~250 MB of disk for the bundled engine, plus the size of your memory image
- For PDF export: Microsoft Edge (present on every Windows 10/11 install)

---

## Quick start

```bash
git clone https://github.com/adce626/VEXORA-FORENSIC.git
cd VEXORA-FORENSIC

npm install

# The engine is intentionally not in Git: pinned wheels, verified hashes, ~250 MB.
powershell -NoProfile -ExecutionPolicy Bypass -File scripts/fetch-engine.ps1
```

Run it:

```bash
npm run dev                       # frontend only, hot reload on 127.0.0.1:1420
npm run tauri dev                 # full desktop app with hot reload
npm run tauri build               # release bundle in src-tauri/target/release/bundle
```

Prepare symbols once (Analysis → *Prepare symbols*), then scan with the network cable unplugged. Offline is the default, not an option.

---

## How a case flows

```
 image.mem ──► hash (SHA-256) ──► case folder ──► engine gate ──► plugin run ──► rows in SQLite
                                     │                │              │              │
                                     │                │              │              └─► findings + MITRE
                                     │                │              └─► audit.log (argv, exit, ms, sha256)
                                     │                └─► manifest.json (1,408 files, byte-exact)
                                     └─► report (docx · pdf · json) ──► export recorded with its own hash
```

The gate is not advisory. If one byte of `engine/` changes, verification reports the file by name and every run is refused until the engine is rebuilt:

```text
تم إيقاف الفحص: ملفات المحرك المضمّن لا تطابق البيان (معدّل 1 · مفقود 0 · إضافي 0).
أعد بناء المحرك عبر scripts/fetch-engine.ps1.
```

And the refusal itself is logged — a case file that only records successes is not evidence.

---

## A real audit line

```text
2026-12-02T10:16:48Z  FS-20261202-3129  plugin.run  windows.netscan.NetScan state=ok
argv=[-q,-r,jsonl,-f,C:/Users/…/Win11Dump.mem,--offline,
-s,C:\Users\…\AppData\Local\Forensic Studio\symbols,windows.netscan.NetScan]
engine=\\?\D:\…\target\debug\engine sha256=ae5e5a63…1344e
```

One function builds the argument vector, and both the runner and the audit log call it — so the log cannot drift from what actually executed. This was a real defect once: the log said `-r json` while the runner used `-r jsonl`, and omitted `--offline` and the symbol path. The fix was to remove the hand-written string, not to correct it.

---

## Project layout

```
├── src/                 React + TypeScript UI (pages, components, i18n, IPC layer)
├── src-tauri/           Rust backend
│   ├── src/vol.rs       engine resolution, integrity gate, argv, timeouts
│   ├── src/case.rs      case lifecycle, plugin runs, audit log
│   ├── src/yara.rs      scanning, CSV export with explicit cap
│   ├── src/report.rs    DOCX / PDF / JSON rendering
│   └── src/symbols.rs   offline symbol preparation
├── scripts/             fetch-engine.ps1 · bump-version.mjs · backup.ps1 · notices.mjs · verify-*.mjs
├── verify/              independent package verifier (own crate, no Tauri, no database)
├── engine/              bundled engine (git-ignored, regenerated by script)
├── assets/yara/         YARA rule set shipped with the build
├── legal/               licences, third-party notices, library list
└── LICENSE              Volatility Software License 1.0
```

---

## Verification

```bash
npm run build                                   # tsc --noEmit + vite build
cd src-tauri && cargo test --locked             # unit + engine + package tests (63)
node scripts/verify-yara-dump.mjs --yara  <image>   # YARA matches vs. raw plugin output
node scripts/verify-yara-dump.mjs --vad   <image>
node scripts/verify-yara-dump.mjs --dump  <image>
```

CI runs the same two gates on every push: `npm run build` and `cargo test --locked`, on a clean Windows runner with a freshly fetched engine.

---

## Independent package verification

A sealed case can be handed over as a package. The recipient checks it with a
small standalone binary that needs no database, no engine and no network — it
only recomputes what the package claims:

```bash
npm run verify:build                                   # verify/target/release/vexora-verify.exe
verify/target/release/vexora-verify.exe <package.zip>
verify/target/release/vexora-verify.exe <package.zip> --json
```

It verifies, in order: every stored entry's CRC, every file's SHA-256 and size
against `manifest.json`, that no part is missing from the manifest, the audit
hash chain link by link (and that the head matches the manifest), and that the
seal hash is reproduced from its own case id, timestamp, chain head and report
list. Exit codes: `0` intact · `1` does not hold together · `2` unreadable.
`cargo test --manifest-path verify/Cargo.toml` covers both acceptance and four
tampering cases.

---

## Backup

One command zips every file Git would track — including uncommitted work — writes the archive's SHA-256 beside it, and re-reads the archive to prove no entry was lost:

```bash
powershell -NoProfile -ExecutionPolicy Bypass -File scripts/backup.ps1
# C:\Users\<you>\VEXORA-Backups\VEXORA-<UTC>-<commit>.zip
```

The engine and `node_modules/` are excluded because both are rebuilt from pinned inputs (`fetch-engine.ps1`, `npm ci`); `-IncludeEngine` bundles the engine anyway. Case data never lives in the repository.

## Versioning

The version lives in one place per artifact and is moved by one command:

```bash
npm run bump patch      # or minor / major, or an explicit version
```

It rewrites `package.json`, `package-lock.json`, `Cargo.toml`, `Cargo.lock` and `tauri.conf.json`. The UI reads it from `package.json`; Rust reads it from `CARGO_PKG_VERSION`; reports print it in the footer. Nothing hard-codes a number.

---

## Security posture

- **No network by default.** Plugin runs pass `--offline`; the only outbound request in the product is the symbol download you explicitly start.
- **No plugin string from the UI reaches the shell.** The backend accepts 19 exact allow-listed names and nothing else.
- **No shell interpolation.** Processes are spawned with an argument vector; nothing is concatenated into a command line.
- **No evidence in Git.** `.gitignore` excludes the engine, case folders, `*.mem`/`*.raw`/`*.vmem`/`*.dmp`, logs and `secrets/`.

---

## Licence

VEXORA is released under the **Volatility Software License 1.0** — see [LICENSE](LICENSE). That is not a free choice: VSL 1.0 covers the Volatility 3 engine VEXORA runs and parses, and it requires software built on it to be published under the same terms, source included. This repository is that publication.

Third-party components are recorded in two files:

- [legal/THIRD-PARTY-NOTICES.md](legal/THIRD-PARTY-NOTICES.md) — the bundled engine (Volatility 3, CPython, capstone, pefile, pycryptodome, yara-x) and what each licence obliges.
- [legal/LIBRARY-NOTICES.md](legal/LIBRARY-NOTICES.md) — every Rust crate and npm package inside the build, generated from the lockfiles with `node scripts/notices.mjs`.

---

<div dir="rtl">

## بالعربية

**VEXORA — استوديو الاستخبارات الجنائية**: تطبيق سطح مكتب لتحليل صور الذاكرة على Windows، يعمل كاملاً على جهازك دون إنترنت.

- **التكامل**: بصمة SHA-256 للصورة عند الاستلام، وبوابة ترفض تشغيل المحرك إذا تغيّر بايت واحد من ملفاته (1,408 ملفاً).
- **الأثر**: كل أمر يُسجَّل في `audit.log` بوسائطه الحقيقية ورمزه الزمني ونتيجته، بما في ذلك أوامر الرفض.
- **التحليل**: 19 إضافة من Volatility 3، وفحص YARA للذاكرة كاملة، واستخراج العمليات، وتصنيف النتائج وفق MITRE ATT&CK.
- **التقرير**: قوالب تنفيذي/تقني/سلسلة حفظ، بتنسيق DOCX وPDF وJSON، ويحمل كل تقرير اسم الأداة وإصدارها وبصمة الدليل.

الواجهة عربية بالكامل مع دعم RTL، وتُبدَّل إلى الإنجليزية بضغطة واحدة.

</div>
