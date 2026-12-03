<div align="center">

<img src="docs/brand/scan.gif" width="660" alt="VEXORA" />

<img src="app-icon.png" width="74" alt="VEXORA" />

# VEXORA

### FORENSIC INTELLIGENCE STUDIO

**Windows memory forensics that never leaves your machine** — hashed intake, an engine verified
byte for byte, an audit trail chained by hash, and reports a third party can check without your
application.

[![CI](https://github.com/adce626/VEXORA-FORENSIC/actions/workflows/ci.yml/badge.svg)](https://github.com/adce626/VEXORA-FORENSIC/actions/workflows/ci.yml)
![version](https://img.shields.io/badge/version-2.0.16-6f2a8f)
![tests](https://img.shields.io/badge/tests-65%20passing-3EF0C0)
![platform](https://img.shields.io/badge/platform-Windows%2010%2F11-0a7ea4)
![engine](https://img.shields.io/badge/engine-Volatility%203.2.28.2-111111)
![offline](https://img.shields.io/badge/network-offline%20by%20default-1a2443)
![licence](https://img.shields.io/badge/licence-VSL%201.0-8b5cf6)

<a href="https://github.com/adce626/VEXORA-FORENSIC/releases/latest">⬇️ <b>Download the installer</b></a> ·
<a href="#the-app">🖼️ Screens</a> · <a href="#what-it-does">🔍 Features</a> ·
<a href="#how-a-case-flows">🧭 Flow</a> · <a href="#quick-start">⚡ Quick start</a> ·
<a href="#independent-package-verification">🛡️ Verify a package</a> ·
<a href="#بالعربية">🇸🇦 العربية</a>

</div>

---

## The app

Real captures of **VEXORA 2.0.9** on a real case (`Win11Dump`, Windows 11), taken from the running
desktop app by [`scripts/readme-shots.mjs`](scripts/readme-shots.mjs) — not mockups.

<table>
<tr>
  <th align="center" width="50%">العربية · RTL</th>
  <th align="center" width="50%">English · LTR</th>
</tr>
<tr>
  <td><img src="docs/screenshots/analysis-ar.png" alt="لوحة التحليل — VEXORA بالعربية" /></td>
  <td><img src="docs/screenshots/analysis-en.png" alt="Analysis — VEXORA in English" /></td>
</tr>
<tr>
  <td align="center"><b>لوحة التحليل</b> — تغطية التشغيل، درجة الخطورة، وشجرة العمليات</td>
  <td align="center"><b>Analysis</b> — coverage, risk score and the process tree</td>
</tr>
<tr>
  <td><img src="docs/screenshots/questions-ar.png" alt="أسئلة التحقيق — VEXORA بالعربية" /></td>
  <td><img src="docs/screenshots/questions-en.png" alt="Questions — VEXORA in English" /></td>
</tr>
<tr>
  <td align="center"><b>أسئلة التحقيق</b> — سبعة أسئلة تجيبها القضية نفسها، و«لا يمكن الإجابة» حين لا تُشغَّل الإضافة</td>
  <td align="center"><b>Questions</b> — seven questions answered by the case, and “cannot answer” when its plugin never ran</td>
</tr>
<tr>
  <td><img src="docs/screenshots/reports-ar.png" alt="التقارير — VEXORA بالعربية" /></td>
  <td><img src="docs/screenshots/reports-en.png" alt="Reports — VEXORA in English" /></td>
</tr>
<tr>
  <td align="center"><b>التقارير</b> — معاينة مباشرة قبل التصدير إلى PDF أو DOCX أو JSON</td>
  <td align="center"><b>Reports</b> — live preview before PDF, DOCX or JSON export</td>
</tr>
</table>

---

## Why it exists

Most memory-forensics workflows are a folder of shell history, a notebook of screenshots and a
report someone assembles by hand. The chain of custody ends up in a chat message.

VEXORA keeps the four things an examiner actually has to defend:

| | |
|---|---|
| 🧾 **Provenance** | Every plugin run records the exact `argv`, the engine path and its SHA-256, the symbol folder, the exit code and the duration. |
| 🔒 **Integrity** | The image is hashed at intake and re-hashable on demand; the engine is verified against a shipped manifest of **1,408 files** before it is allowed to run. |
| 🔁 **Repeatability** | Plugin allow-list, fixed engine, pinned symbols and offline mode by default — the same case runs the same way next month. |
| 📦 **Delivery** | Executive, technical and chain-of-custody reports as DOCX, PDF or JSON, then a sealed package anyone can verify. |

---

## What it does

<table>
<tr><td width="50%" valign="top">

**🛰️ Acquire & verify**

- SHA-256 of the image, streamed with progress, re-verified before export
- One workspace folder per case, next to the database
- Symbols: download once, then scan fully offline

**🔍 Analyse**

- 19 allow-listed Volatility 3 plugins (processes, network, services, registry, modules, …)
- Parallel or serial runs, per-plugin timeout, hard kill of the process tree
- YARA across the whole address space (`VadYaraScan`) or raw segments (`Yarascan`), capped and **flagged** instead of silently truncated
- Process dumping with automatic hashing
- YARA matches merged across scanners, graded by **source agreement** — not by row count

</td><td width="50%" valign="top">

**🧪 Correlate**

- Seven investigation questions answered from stored results, each with its evidence and the plugin that answers it
- Injection lab: RWX regions, hiding, unlinked modules and peers folded into one scored, reasoned list
- Event logs (`.evtx`) linked to image PIDs, with PID reuse called out as *before-process* instead of a match
- Findings scored by built-in rules, with MITRE ATT&CK mapping
- IOC search across every table; full-text search with prefixes and Arabic

**📄 Report & hand over**

- Three templates: executive, technical, chain of custody
- DOCX and PDF generated locally (headless Edge for print quality), plus machine-readable JSON
- Audit trail chained by SHA-256, a seal that freezes an exported case, and a package that carries the chain, the seal and the reports
- Every report opens with a cover naming the chain head, and closes with a **“how to recompute”** page for a third party: the two exact hash formulas, the verifier command, its exit codes and what the seal does *not* prove
- An independent verifier (`vexora-verify`) recomputes all of it — no database, no engine, no network

</td></tr>
</table>

<details>
<summary><b>🎛️ Interface details</b></summary>

- Bilingual Arabic ⇄ English, full RTL; Arabic-first typography is a design decision, not a
  translation layer
- Dark, keyboard-friendly grids that keep original values (no “smart” reformatting of evidence)
- Every destructive action states what it touches; deleting a case requires typing its id

</details>

---

## How a case flows

```mermaid
flowchart LR
    A[image.mem] --> B[SHA-256<br/>intake]
    B --> C[case folder]
    C --> D{engine manifest<br/>1,408 files}
    D -- matches --> E[plugin run]
    D -- differs --> X[refused<br/>and logged]
    E --> F[(SQLite<br/>per case)]
    F --> G[findings +<br/>MITRE]
    F --> H[audit.log<br/>chained]
    F --> I[EVTX link]
    G --> J[report<br/>docx · pdf · json]
    H --> J
    I --> J
    J --> K[seal]
    K --> L[package.zip]
    L --> M[vexora-verify<br/>third party]
```

The gate is not advisory. If one byte of `engine/` changes, verification names the file and every
run is refused until the engine is rebuilt:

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

The same entry in the database carries the chain link that makes it evidence:

```json
{ "id": 312, "utc": "2026-12-02T10:16:48Z", "action": "plugin.run",
  "detail": "windows.netscan.NetScan state=ok",
  "prevHash": "9f2c…18ab", "hash": "41d0…7be2" }
```

One function builds the argument vector, and both the runner and the audit log call it — so the log
cannot drift from what actually executed. This was a real defect once: the log said `-r json` while
the runner used `-r jsonl`, and omitted `--offline` and the symbol path. The fix was to remove the
hand-written string, not to correct it.

---

## Measured, not estimated

| Path | Real result |
|---|---|
| Build & tests | **65** tests (61 library · 3 engine · 1 package), zero warnings |
| Basic scan | info / netscan / pstree / cmdline all succeeded on the image |
| YARA (kernel) | 1,311 matches in ~12–104 s |
| YARA (VAD per process) | 15,694 matches in 6 m 12 s |
| File extraction | 376,832 bytes, SHA-256 computed, 40 s |
| Symbols offline | 58 s download, then a fully offline scan |
| Engine integrity | verified (1,408 files) after every run |
| EVTX linking | 200 events from a real exported `Application` log (21 MB), no field lost |
| Package verifier | real package → exit 0; one edited byte → exit 1 naming the file |

<details>
<summary><b>Not yet verified</b> (stated plainly, because a claim without a test is not a result)</summary>

- Linux images and `.lime` — the Windows path is the tested one
- Installation on a genuinely clean VM (no WebView2, no Rust, no Node)
- Browserless mode, case-archive restore
- A real court-style handover: sealing a live case and opening its package on another machine
- The sealed hash **binds**, it does not **sign**: no key is involved yet

</details>

---

## Quick start

**Just want to run it?** Download `VEXORA_2.0.9_x64-setup.exe` from the
[latest release](https://github.com/adce626/VEXORA-FORENSIC/releases/latest) — per-user NSIS install, engine
included, and `SHA256SUMS.txt` beside it. Build from source instead:

```bash
git clone https://github.com/adce626/VEXORA-FORENSIC.git
cd VEXORA-FORENSIC

npm install

# The engine is intentionally not in Git: pinned wheels, verified hashes, ~250 MB.
powershell -NoProfile -ExecutionPolicy Bypass -File scripts/fetch-engine.ps1
```

```bash
npm run dev            # frontend only, hot reload on 127.0.0.1:1420
npm run tauri dev      # full desktop app with hot reload
npm run tauri build    # release bundle in src-tauri/target/release/bundle
```

**Requirements:** Windows 10/11 x64 · Node.js 20+ · Rust stable (MSVC) to build · ~250 MB for the
engine plus your image · Microsoft Edge for PDF export (part of Windows).

Prepare symbols once (Analysis → *Prepare symbols*), then scan with the cable unplugged. **Offline
is the default, not an option.**

---

## Verification

```bash
npm run build                                    # tsc --noEmit + vite build
cd src-tauri && cargo test --locked              # 61 library + 3 engine + 1 package test
cargo test --manifest-path ../verify/Cargo.toml  # the independent verifier, 5 tests
npm run verify:build                             # builds verify/target/release/vexora-verify.exe
```

CI runs the frontend build, `cargo fmt --check` and `cargo test --locked` on a clean Windows runner
with a freshly fetched engine. A second, explicitly gated job scans a **real memory image** when the
repository variables `FS_TEST_IMAGE_URL` and `FS_TEST_IMAGE_SHA256` are set — until then it shows as
*skipped*, never as green.

<details>
<summary><b>What CI checks, and what it refuses to fake</b></summary>

- The engine is rebuilt from pinned wheels with `--require-hashes`, then started once
- Formatting is checked before compilation, so a style failure never hides a compile failure
- Tests that need an image or a browser are skipped **with a printed reason**, and the CI flag makes
  the engine checks fail instead of skipping

</details>

---

## Independent package verification

A sealed case can be handed over as `package.zip`. The recipient checks it with a small binary that
needs no database, no engine and no network — it only recomputes what the package claims:

```bash
verify/target/release/vexora-verify.exe <package.zip>
verify/target/release/vexora-verify.exe <package.zip> --json
```

Example run against a test case (seven parts: manifest, case, results, audit, seal, log, one report):

```text
✔ الحزمة: 7 ملفاً
✔ البيان: VEXORA 2.0.9 — FORENSIC INTELLIGENCE STUDIO
✔ بصمات الملفات: 6 ملفاً مدرجاً
✔ لا أجزاء غير مدرجة: كل ملف داخل الحزمة مذكور ببصمته.
✔ سلسلة التدقيق: 3 رابطاً
✔ الختم: الختم 2026-12-03T13:18:44Z
✔ الصورة: مُستشهد بها ببصمتها: 0f00815b…e9f1
```

It verifies, in order: each stored entry's CRC, every file's SHA-256 and size against
`manifest.json`, that nothing is missing from the manifest, the audit hash chain link by link (and
that its head matches the manifest), and that the seal hash is reproduced from its own case id,
timestamp, chain head and report list. Exit codes: **0** intact · **1** does not hold together ·
**2** unreadable.

---

## Project layout

```text
├── src/                 React + TypeScript UI (pages, components, i18n, IPC layer)
├── src-tauri/           Rust backend
│   ├── src/vol.rs       engine resolution, integrity gate, argv, timeouts
│   ├── src/case.rs      case lifecycle, plugin runs, audit log
│   ├── src/questions.rs investigation questions + injection lab
│   ├── src/evtx.rs      wevtutil import, System-field parser, PID linking
│   ├── src/seal.rs      seal, package, manifest
│   ├── src/yara.rs      scanning, CSV export with explicit cap
│   ├── src/report.rs    DOCX / PDF / JSON rendering
│   └── src/symbols.rs   offline symbol preparation
├── verify/              independent package verifier (own crate, no Tauri)
├── scripts/             fetch-engine · bump-version · backup · notices · readme-shots · make-banner
├── docs/                banner + screenshots used by this file
├── engine/              bundled engine (git-ignored, regenerated by script)
├── assets/yara/         YARA rule set shipped with the build
├── legal/               licences, third-party notices, library list
└── LICENSE              Volatility Software License 1.0
```

---

## Security posture

- **No network by default.** Plugin runs pass `--offline`; the only outbound request is the symbol
  download you explicitly start.
- **No plugin string from the UI reaches the shell.** The backend accepts exact allow-listed names.
- **No shell interpolation.** Processes are spawned with an argument vector; nothing is concatenated
  into a command line.
- **No evidence in Git.** `.gitignore` excludes the engine, case folders,
  `*.mem`/`*.raw`/`*.vmem`/`*.dmp`, logs and `secrets/`.
- **Sealed means sealed.** A sealed case refuses scans, imports, notes, reports and deletion until it
  is reopened with a written reason that enters the audit chain.

---

## Versioning & backup

The version lives in one place per artifact and moves by one command:

```bash
npm run bump patch      # also: minor / major, or an explicit version
```

It rewrites `package.json`, `package-lock.json`, `Cargo.toml`, `Cargo.lock` and `tauri.conf.json`.
The UI reads it from `package.json`, Rust from `CARGO_PKG_VERSION`, reports print it in the footer.
Nothing hard-codes a number.

```bash
powershell -NoProfile -ExecutionPolicy Bypass -File scripts/backup.ps1
# C:\Users\<you>\VEXORA-Backups\VEXORA-<UTC>-<commit>.zip  (+ SHA-256, re-read to verify)
```

---

## Licence

VEXORA is released under the **Volatility Software License 1.0** — see [LICENSE](LICENSE). That is
not a free choice: VSL 1.0 covers the Volatility 3 engine VEXORA runs and parses, and it requires
software built on it to be published under the same terms, source included. This repository is that
publication.

- [legal/THIRD-PARTY-NOTICES.md](legal/THIRD-PARTY-NOTICES.md) — the bundled engine (Volatility 3,
  CPython, capstone, pefile, pycryptodome, yara-x) and what each licence obliges.
- [legal/LIBRARY-NOTICES.md](legal/LIBRARY-NOTICES.md) — every Rust crate and npm package inside the
  build, generated from the lockfiles with `node scripts/notices.mjs`.

---

<div dir="rtl" align="right">

## بالعربية

<img src="docs/brand/scan.gif" width="100%" alt="VEXORA" />

### VEXORA — استوديو الاستخبارات الجنائية

تطبيق سطح مكتب لتحليل صور الذاكرة على Windows، يعمل كاملاً على جهازك: لا سحابة، ولا رفع لملفات،
ولا إنترنت.

<table>
<tr>
  <td width="50%"><img src="docs/screenshots/analysis-ar.png" alt="لوحة التحليل" /></td>
  <td width="50%"><img src="docs/screenshots/reports-ar.png" alt="التقارير" /></td>
</tr>
<tr>
  <td align="center">لوحة التحليل: التغطية، درجة الخطورة، وشجرة العمليات</td>
  <td align="center">التقارير: معاينة قبل التصدير إلى PDF وDOCX وJSON</td>
</tr>
</table>

**أربعة أشياء يحميها VEXORA لأنها هي ما يُسأل عنه المحلل:**

| | |
|---|---|
| 🧾 **الأثر** | كل أمر يُسجَّل في `audit.log` بوسائطه الحقيقية ورمزه الزمني ونتيجته — **بما في ذلك أوامر الرفض**. |
| 🔒 **التكامل** | بصمة SHA-256 للصورة عند الاستلام، وبوابة ترفض تشغيل المحرك إذا تغيّر بايت واحد من ملفاته (1,408 ملفاً). |
| 🧪 **التحليل** | 19 إضافة من Volatility 3، فحص YARA للذاكرة كاملة، أسئلة تحقيق تجيبها القضية، ومختبر حقن، وربط سجلات EVTX بعمليات الصورة. |
| 📦 **التسليم** | تقارير تنفيذي/تقني/سلسلة حفظ بصيغ DOCX وPDF وJSON، ثم **ختم** يجمّد القضية، و**حزمة** يفحصها الطرف الآخر بأداة مستقلة. |

**لماذا يهم «المدقق المستقل»؟** لأن تسليم ملف لا يُثبت شيئاً؛ `vexora-verify` يعيد حساب بصمات كل
جزء وسلسلة التدقيق والختم دون قاعدة بيانات ولا محرك ولا شبكة — فيصبح الختم إثباتاً يقوم به
المستلم، لا ادعاءً منّا.

**التشغيل السريع:**

```bash
npm install
powershell -NoProfile -ExecutionPolicy Bypass -File scripts/fetch-engine.ps1
npm run tauri dev
```

**الحدود المعلنة:** صور Linux لم تُختبر بعد، والتثبيت لم يُجرَّب على جهاز نظيف تماماً، والختم
**يربط ولا يوقّع** (لا مفتاح بعد). الواجهة عربية بالكامل مع RTL، وتُبدَّل إلى الإنجليزية بضغطة،
والصور أعلاه مأخوذة من التطبيق نفسه بالحالتين.

</div>
