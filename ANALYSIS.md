# ANALYSIS.md — تحليل مشروع VEXORA

## 1. هدف المشروع والمستخدمون

- **الاسم:** VEXORA — FORENSIC INTELLIGENCE STUDIO (الإصدار 2.1.1).
- **الهدف:** تحليل جنائي لصور الذاكرة (Memory Forensics) على Windows، يعمل كاملاً على جهاز المحلل. إدخال مُدرَج ببصمة، محرك مُتحقق منه، سجل تدقيق مُسلسل بالتجزئة، وتقارير يمكن لطرف ثالث التحقق منها دون التطبيق.
- **المستخدمون:** محققو جرائم رقمية (DFIR)، محللو برمجيات خبيثة، فرق الاستجابة للحوادث. التطبيق لسطح المكتب (Windows 10/11 x64)، واجهة عربية أولاً (RTL) مع إنجليزية.
- **المنشور:** GitHub `adce626/VEXORA-FORENSIC`، ترخيص Volatility Software License 1.0.

## 2. التقنيات والمكتبات

**Frontend (`src/`):**
- React 19.3.1 + TypeScript 7.0.2, Vite 8.4.0, ESLint 10.
- Tauri 2 APIs: dialog, process, updater.
- react-window 2.5.4 (قوائم افتراضية), jsdom/vitest للاختبارات.

**Backend (`src-tauri/`):**
- Rust 2021, Tauri 2, rust-version 1.77.2.
- rusqlite 0.41 (bundled SQLite), serde/serde_json, sha2 0.10, hex, getrandom.
- ed25519-dalek 3 (توقيع/ختم), plist, reqwest 0.13 (rustls).
- windows-sys 0.61 (DPAPI: Win32_Security_Cryptography).
- tauri-plugin-dialog/updater/process.

**المحرك:**
- Volatility 3.2.28.2 مضمّن (~96 MB)، 34 إضافة allow-listed (`vol.rs:78` `ALLOWED_PLUGINS`).
- YARA (yarascan/vadyarascan) اختياري.

**قاعدة البيانات:** SQLite واحدة لكل تثبيت (`forensic-studio.db`)، جداول لكل قضية (`cases`, `procs`, `net`, `timeline`, `mem`, `findings`, `plugin_runs`, `info_rows`, `audit`, `assessments`, `scan_plans`, `notes`, `evtx_events`, `flag_hits`, `persistence_findings`, `yara_matches`, `file_hashes`, `case_seals`, `enrichment_cache`, `search_index` FTS5).

**أداة تحقق مستقلة:** `verify/` (Rust crate منفصل، ed25519-dalek 2.1).

## 3. البنية العامة وتدفق البيانات

```
UI (React) --invoke--> Tauri commands (case::*, vol::*, ...)
  -> AppState { conn: Mutex<Connection>, scan: ScanControl }
  -> SQLite (per-install) + case folders (per case)
  -> Volatility engine (subprocess, argv vector, NDJSON)
```

- `lib.rs:60` يهيئ DB في `app_local_data_dir/forensic-studio.db`، ويجد المحرك المضمّن، ويتحقق من سلامته في الخلفية.
- `vol.rs`: gate سلامة المحرك (1,408 ملف)، allow-list, argv vector, timeout, kill tree.
- `case.rs`: دورة حياة القضية، `run_info`, `detect_os`, `run_scan`, `delete_case`, reports, seal, package.
- `db.rs`: schema + migrations (أعمدة `os_family`, `sealed_utc` تُضاف عبر ALTER).
- `seal.rs`: ختم Ed25519، حزمة zip، manifest, verify.
- `report.rs`: DOCX/PDF/JSON/STIX/MISP.

**تدفق قضية:** صورة → SHA-256 → مجلد قضية → gate المحرك → تشغيل الإضافات → SQLite → findings + MITRE → audit.log → EVTX linking → تقرير → ختم → حزمة → verify.

## 4. أمان (ملخص)

- لا شبكة افتراضياً (`--offline`); الرموز تنزيل صريح.
- لا shell interpolation: `Command` مع argv vector.
- allow-list exact plugin names (`vol.rs:78`).
- أسرار (API keys) في `secrets.json` مشفّرة DPAPI (Windows) (`secrets.rs`).
- مفتاح Analyst Ed25519 في `analyst.key` مشفّر DPAPI (`dpapi.rs`).
- حذف قضية يتطلب كتابة معرّفها (`case.rs:delete_case`).
- قضية مختومة ترفض scans/imports/notes/reports/deletion (`seal.rs`).
- CSP/WebView2: لم أفحص `tauri.conf.json` بالكامل (غير مُفحص).

## 5. الاختبارات والتوثيق

- Rust: 129 unit + 3 engine (phase3) + 2 package + 3 benchmark (leads) = 137 (README يقول 174 inkl. 31 frontend + 6 verifier).
- Frontend: 31 (vitest).
- Verifier: 6 (cargo test في verify/).
- CI: `.github/workflows/ci.yml` (fmt, clippy -D warnings, cargo test --locked, vitest, SBOM, cargo audit عبر taiki-e). مهمة `engine-image` مشروطة بـ `FS_TEST_IMAGE_URL`/`FS_TEST_IMAGE_SHA256`.
- توثيق: README.md, README.ar.md, docs/*, RELEASE.md.

## 6. الأجزاء غير المُفحوصة (صراحة)

- `report.rs` بالكامل (2,900+ سطر) — فحصتُ أجزاء (MITRE, seal hooks) فقط.
- `questions.rs`, `evtx.rs`, `yara.rs`, `persistence.rs`, `rules.rs`, `enrichment.rs`, `flags.rs`, `ioc.rs`, `dump.rs`, `parse.rs` — فحصتُ signatures/patterns، not deep.
- Frontend pages (10 pages) — فحصتُ AnalysisPage جزئياً; لم أفحص كل interactions.
- `tauri.conf.json`, `Cargo.lock` (versions), installer scripts.
- Mobile support: لا يوجد (desktop only).
- E2E/browser tests: لم تُشغَّل (playwright-core موجود devDep، سكربت smoke-browserless).
- DB migrations beyond os_family/sealed_utc: لم أفحص كل ALTER.

## 7. ملاحظات سريعة من البناء

- `npm run build`: نجح (503.93 kB chunk، تحذير حجم).
- `cargo test --locked`: 129 + 3 + 2 + 3 = 137 passed.
- `vitest`: 31 passed.
- `clippy -D warnings`: نجح.
- `cargo fmt --check`: نجح.
- `eslint`: 0 errors, 9 warnings (react-hooks deps, react-refresh).
- `cargo audit`: 0 ثغرات، 8 تحذيرات (من الذاكرة).

---
*تم إنشاء هذا الملف كمرحلة 1 من التحليل. BUGS.md, IMPROVEMENTS.md, ROADMAP.md تليه.*
