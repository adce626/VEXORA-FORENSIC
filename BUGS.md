# BUGS.md — الأخطاء (مرتبة حسب الخطورة)

## طريقة الفحص

- ملفات Rust مفحوصة: `report.rs`, `parse.rs`, `evtx.rs`, `dump.rs`, `enrichment.rs`, `secrets.rs`, `seal.rs`, `questions.rs`, `yara.rs`, `persistence.rs`, `rules.rs`, `flags.rs`, `ioc.rs`, `vol.rs`, `db.rs`, `case.rs`.
- إعدادات مفحوصة: `tauri.conf.json`, `capabilities/default.json`, إعداد updater.
- Frontend مفحوص (grep): `dangerouslySetInnerHTML`/`innerHTML`/`eval` = 0.
- `cargo audit` (src-tauri): 0 ثغرات، 8 تحذيرات (RUSTSEC-2026-0543 chrono unmaintained، RUSTSEC-2024-0370 proc-macro-error unmaintained، RUSTSEC-2024-0429 glib unsound، yanked: pin-project-lite, serde 1.0.229, serde_core, serde_derive, sha2 0.11.2).
- `npm audit`: 0 ثغرات.

## اختبارات أُجريت

- **XSS في التقارير:** `report.rs` يمرّ كل قيمة ديناميكية عبر `esc()` (src-tauri/src/report.rs:504). Frontend لا يستخدم `dangerouslySetInnerHTML`. لم يُجرَ اختبار تلقائي (لا توجد أداة fuzz).
- **Path Traversal في الحزم:** `seal::safe_relative_path` (src-tauri/src/seal.rs:553) يرفض `..`, مسارات مطلقة, أحرف محرك, أجهزة محجوزة. اختبارات في seal.rs موجودة وتنتقل (14 اختباراً).
- **رفض القضية المختومة للتعديل:** `db::ensure_open` (src-tauri/src/db.rs:1591) يرفض التعديل. اختبار في seal.rs (`a_sealed_case_freezes_changes_until_reopened_with_a_reason`).
- **عدم الاتصال بالشبكة دون إذن:** enrichments (VirusTotal/MalwareBazaar/HashLookup) تُستدعى فقط بطلب المحلل. Updater (App.tsx) يفحص التحديثات عند الإطلاق (probable: اتصال عند الإطلاق دون opt-in صريح).
- **سلامة المحرك قبل الفحص:** `vol::integrity_gate` (vol.rs) يرفض المحرك المضمّن غير المطابق للبيان؛ يفشل بشكل مغلق (no verdict = refusal).

## حرجة (Critical)

### B1 — `run_scan` لا يخزّن `windows.info.Info` ولا يشتق `os_name`/`os_family` (دمج B16)
- **الحالة:** confirmed.
- **المكان:** `src-tauri/src/case.rs` (run_scan_blocking, arm `_ => {}` ~1439)؛ `db::set_case_status` (db.rs:996).
- **الوصف:** الفحص الجماعي يسجّل plugin_run لـ Info (20 صف، ok=1) لكن لا ينادي `db::insert_info_rows` (db.rs:1027) ولا `set_case_os_name` (db.rs:1018). النتيجة: `info_rows` = 0 و`os_name`/`os_family` = NULL.
- **التأثير:** صفحة التحليل تفقد معلومات النظام؛ التقرير يعرض «—»؛ قواعد os-gated لا تعمل (B2).
- **إعادة الإنتاج:** أنشئ قضية عبر run_scan، افتح DB: `SELECT COUNT(*) FROM info_rows WHERE case_id=...` = 0؛ `SELECT os_name, os_family FROM cases` = NULL,NULL.
- **اختبار:** `src-tauri/tests/b1_info_not_stored.rs` (2 اختبارات pass).
- **الإصلاح:** إضافة arm `\"windows.info.Info\"` (استخراج NtBuildLab/NtBuildLabEx أو NtMajor/Minor) + نداء insert_info_rows + set_case_os_name. ~1-2h.

### B2 — `os_family` يُكتب فقط عبر `detect_os`، ولا يُنادى في `run_scan`
- **الحالة:** confirmed.
- **المكان:** `src-tauri/src/case.rs` (detect_os_blocking ~3228، set_case_os_family db.rs:1009)؛ run_scan لا ينادي detect_os.
- **الوصف:** `os_family` يبقى NULL ما لم يُشغَّل `detect_os` (banners) يدوياً.
- **التأثير:** rules/assessment (os_family-gated) تُفلتر (PS-010 linux-gated لا يعمل). اختبار: `src-tauri/tests/os_family_null_effect.rs`.
- **إعادة الإنتاج:** evaluate مع os_family=None → PS-010 غائب؛ مع Some("linux") → حاضر.
- **الإصلاح:** نداء detect_os داخل run_scan (أو derivation من Info). ~2h.

### B3 — `delete_case` عدم اتساق при فشل I/O
- **الحالة:** probable.
- **المكان:** `src-tauri/src/case.rs:3099`.
- **الوصف:** DELETE ثم forget_search ثم audit؛ إذا فشل remove_dir_all بعد الحذف، تُفقد البيانات (القضية حُذفت من DB but folder remains). تم التعامل (خطأ يُبلّغ) لكن لا rollback.
- **التأثير:** عدم اتساق عند فشل I/O.
- **إعادة الإنتاج:** صعب (I/O failure injection). Code review.
- **الإصلاح:** transaction + إزالة مجلد قبل/مع audit. ~3h.

## عالي (High)

### B4 — XSS محتمل عبر تقرير HTML
- **الحالة:** probable (منخفضة).
- **المكان:** `src-tauri/src/report.rs` (esc() at :504); Frontend (no dangerouslySetInnerHTML).
- **الوصف:** report.rs يمرّ القيم الديناميكية عبر esc(). Path traversal في restore مُعالَج (safe_relative_path :553). لم يُجرَ اختبار تلقائي (no fuzz).
- **التأثير:** محتمل (يحتاج hostile data). 
- **إعادة الإنتاج:** لم يُجرَ. Code review only.
- **الإصلاح:** audit XSS (4h) — اختياري.

## متوسط (Medium)

### B6 — `MAX_ROWS=100_000` truncates silently
- **الحالة:** confirmed (by design, marked truncated).
- **المكان:** `vol.rs:26` (MAX_ROWS), `vol.rs:28` (RAW_HEAD_LIMIT).
- **الوصف:** huge plugins truncated; raw NDJSON on disk keeps all rows.
- **التأثير:** ملاحظة UX. ~low.

### B7 — `RAW_HEAD_LIMIT=8MB` in memory
- **الحالة:** probable.
- **المكان:** `vol.rs:28`.
- **الوصف:** head of raw stream stored in memory up to 8MB.
- **التأثير:** potential memory on huge plugins. ~medium.

### B8 — `set_case_status` uses COALESCE so NULL inputs never clear
- **الحالة:** confirmed (design).
- **المكان:** `db.rs:996`.
- **الوصف:** os_name/os_family can't be reset via set_case_status.
- **التأثير:** low (workaround: direct UPDATE).
- **الإصلاح:** allow NULL to clear. ~1h.

### B9 — ESLint warnings (9)
- **الحالة:** confirmed.
- **المكان:** App.tsx:64, TitleBar.tsx:7, YaraPanel.tsx:169, caseStore.tsx:203/419/465, store.tsx:34/41/137.
- **الوصف:** missing deps in hooks (stale closures).
- **الإصلاح:** إضافة deps. ~2h.

### B10 — Bundle size 503.93 kB (>500kB warning)
- **الحالة:** confirmed.
- **المكان:** vite build output.
- **الإصلاح:** code-splitting. ~4h.

### B11 — `info_pairs` expects "Variable"/"Key" keys; if Volatility changes column names, os_name fails silently
- **الحالة:** probable.
- **المكان:** `case.rs:687` (info_pairs).
- **التأثير:** fragility. ~1h.

### B13 — DB schema migrations ad-hoc (version tracked via PRAGMA user_version)
- **الحالة:** probable (low).
- **المكان:** `db.rs` migrate() (~650). Version tracked (SCHEMA_VERSION=11).
- **الوصف:** migrations exist and are transactional; version tracking present. Not "no version table".
- **التأثير:** low. ~8h (if refactor).

### B14 — Search index FTS5 row count huge
- **الحالة:** probable (needs verification).
- **المكان:** `search_index` (db.rs migrate step 2).
- **الوصف:** observed 100k rows; possibly all cases. Performance.
- **الإصلاح:** verify + index scoping. ~4h.

### B17 — `analyst` default empty string; no validation
- **الحالة:** probable.
- **المكان:** db.rs insert_case (analyst default '').
- **التأثير:** low.

### B19 — `npm run lint` no `--max-warnings 0`; CI doesn't fail on warnings
- **الحالة:** confirmed.
- **المكان:** package.json scripts / CI.
- **الإصلاح:** add --max-warnings 0. ~0.5h.

### B20/B21 — build logs / dev-run.log committed?
- **الحالة:** probable (check .gitignore).
- **المكان:** root: build-*.log, dev-run.log.
- **الإصلاح:** verify .gitignore. ~0.5h.

## أمن (Security notes)

- Updater plugin enabled (`tauri-plugin-updater`); endpoint GitHub releases; pubkey present. Auto-check on launch (App.tsx) → network on launch.
- CSP: `default-src 'self'; ... connect-src 'self' ipc: http://ipc.localhost`. Enrichments use reqwest (Rust side, not CSP-gated).
- DPAPI only Windows; non-Windows stores secrets plaintext (acceptable for dev).
- No authentication (single-user desktop) — by design.
- Engine integrity gate (vol.rs) fails closed.

## B22 — التحقق من التحديث التلقائي عند الإطلاق
- **الحالة:** probable.
- **المكان:** `src/App.tsx` (auto-check on launch); `tauri-plugin-updater`.
- **الوصف:** فحص التحديثات عند الإطلاق يُنشئ اتصالاً بالشبكة دون opt-in صريح (مع confirm dialog).
- **التأثير:** network on launch; privacy. ~1h (add setting).

## قواعد متأثرة بـ os_family=NULL
عند `os_family = NULL`، `rules::evaluate` يفلتر أي قاعدة فيها `os` (os-gated) → لا تُقيَّم. من rules.default.json:
- PS-010 (user_writable_path, os=linux) — "Executable running from a temporary directory (Linux)".
(القواعد غير المقيّدة بـ os تعمل دائماً.)

## مخرجات cargo audit (خام)
```
Crate:     chrono
Version:   0.4.45
Warning:   unmaintained
ID:        RUSTSEC-2026-0543
Crate:     proc-macro-error
Version:   1.0.4
Warning:   unmaintained
ID:        RUSTSEC-2024-0370
Crate:     glib
Version:   0.18.5
Warning:   unsound
ID:        RUSTSEC-2024-0429
Crate:     pin-project-lite 0.2.18 (yanked)
Crate:     serde 1.0.229 (yanked)
Crate:     serde_core 1.0.229 (yanked)
Crate:     serde_derive 1.0.229 (yanked)
Crate:     sha2 0.11.2 (yanked)
warning: 8 allowed warnings found
```
npm audit: 0 vulnerabilities.

## فحوصات إضافية
- **تجمد الواجهة أثناء الفحص:** لم يُختبر (no automated UI test). Rust side uses spawn_blocking; frontend awaits invoke. Probable: UI stays responsive. Not verified.
- **حقن في CSV/DOCX/STIX/MISP:** لم يُختبر تلقائياً. report.rs uses esc() for HTML; JSON/STIX/MISP serialize via serde_json (escaped). CSV not in report export. Not verified.

## أجزاء مفحوصة (لا أخطاء مؤكدة)
- `evtx.rs`: parse_events isolates System section; link_events detects PID reuse. OK.
- `dump.rs`: writes into case dump dir; hashes extracted bytes. OK.
- `enrichment.rs`: API keys never logged/audited; rate limiter local. OK.
- `secrets.rs`: DPAPI protect; never echoed. OK.
- `seal.rs`: safe_relative_path tested; package verify includes chain+seal+signature. OK.
- `questions.rs`: reads case data only; no injection. OK.
- `yara.rs`: allow-listed plugins; shell-free (args array). OK.
- `persistence.rs`: symlink-safe walk; size guards. OK.
- `flags.rs`: bounded hits; streaming; resets between files. OK.
- `ioc.rs`: bounded hits; raw scan size cap. OK.
- `parse.rs`: JSON parsing with fallback. OK.

## أخطاء محذوفة (ليست أخطاء)
- B5 (IDOR) — N/A (single-user desktop).
- B12 (`run_info` only accepts windows.info.Info) — by design.
- B15 (delete_case image path protection) — by design.
- B18 (no mobile support) — by design.

---
*تم تحديث هذا الملف بعد الفحص الفعلي.*