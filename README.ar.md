<div align="center">

<img src="docs/brand/scan.gif" width="660" alt="VEXORA" />

<img src="app-icon.png" width="74" alt="VEXORA" />

# VEXORA

### استوديو الاستخبارات الجنائية

**تحليل جنائي لصور الذاكرة على Windows، يعمل كاملاً على جهازك** — إدخال مُدرَج ببصمة،
محرك مُتحقق منه بايتاً ببايت، سجل تدقيق مُسلسل بالتجزئة، وتقارير يستطيع طرف ثالث
التحقق منها دون تطبيقك.

[![CI](https://github.com/adce626/VEXORA-FORENSIC/actions/workflows/ci.yml/badge.svg)](https://github.com/adce626/VEXORA-FORENSIC/actions/workflows/ci.yml)
![version](https://img.shields.io/badge/version-2.1.2-6f2a8f)
![tests](https://img.shields.io/badge/tests-230%20passing-3EF0C0)
![platform](https://img.shields.io/badge/platform-Windows%2010%2F11-0a7ea4)
![engine](https://img.shields.io/badge/engine-Volatility%203.2.28.2-111111)
![offline](https://img.shields.io/badge/network-offline%20by%20default-1a2443)
![licence](https://img.shields.io/badge/licence-VSL%201.0-8b5cf6)

<a href="https://github.com/adce626/VEXORA-FORENSIC/releases/latest">⬇️ <b>تحميل المثبّت</b></a> ·
<a href="#التطبيق">🖼️ شاشات</a> · <a href="#لماذا-يوجد">🔍 الميزات</a> ·
<a href="#كيف-تجري-قضية">🧭 المسار</a> · <a href="#البدء-السريع">⚡ بدء سريع</a> ·
<a href="#التحقق-المستقل-من-الحزمة">🛡️ التحقق</a>

</div>

---

## التطبيق

لقطات حقيقية من **VEXORA** على تطبيق سطح المكتب (واجهة عربية، RTL).

| | |
|---|---|
| ![الصفحة الرئيسية](screenshot-1-main.png) | ![الأرشيف](screenshot-2-archive.png) |
| الصفحة الرئيسية — قضية جديدة ونمط الفحص | الأرشيف — القضايا المحفوظة |
| ![التقارير](screenshot-3-reports.png) | ![الإعدادات](screenshot-4-settings.png) |
| التقارير — القوالب والتصدير | الإعدادات — المحرك والمظهر |

---

## لماذا يوجد

대부분 سير العمل في تحليل الذاكرة هو مجلد من سجلات shell ودفتر من لقطات الشاشة وتقرير
يُجمع يدوياً. سلسلة الحيازة تنتهي في رسالة chat.

VEXORA يحفظ الأربعة أشياء التي يُسأل عنها المحلل فعلاً:

| | |
|---|---|
| 🧾 **الأثر** | كل أمر يُسجَّل في `audit.log` بوسائطه الحقيقية ورمزه الزمني ونتيجته — **بما في ذلك أوامر الرفض**. |
| 🔒 **التكامل** | بصمة SHA-256 للصورة عند الاستلام، وبوابة ترفض تشغيل المحرك إذا تغيّر بايت واحد من ملفاته (1,408 ملفاً). |
| 🧪 **التحليل** | 34 معرّف إضافة مسموحاً (32 إضافة مكتبة + ماسحا YARA)، فحص YARA للذاكرة كاملة، أسئلة تحقيق تجيبها القضية، ومختبر حقن، وربط سجلات EVTX بعمليات الصورة. |
| 📦 **التسليم** | تقارير تنفيذي/تقني/سلسلة حفظ بصيغ DOCX وPDF وJSON وSTIX 2.1 وMISP، ثم **ختم** يجمّد القضية، و**حزمة** يفحصها الطرف الآخر بأداة مستقلة. |

---

## ماذا يفعل

<table>
<tr><td width="50%" valign="top">

**🛰️ الاستلام والتحقق**

- بصمة SHA-256 للصورة، متدفقة مع تقدم، إعادة تحقق قبل التصدير
- مجلد عمل واحد لكل قضية، بجانب قاعدة البيانات
- الرموز: تنزيل مرة واحدة، ثم فحص دون اتصال

**🔍 التحليل**

- 34 معرّف إضافة مسموحاً (32 إضافة مكتبة + 2 YARA)؛ 15 إضافة مكتبة لها محلّل صفوف مُنمَّطة، والباقي خام فقط (raw only) ولا يُقرأ كنتيجة نظيفة
- تشغيل متوازي أو تسلسلي، مهلة لكل إضافة، إيقاف قسري لشجرة العمليات
- YARA على كامل فضاء العنوان (`VadYaraScan`) أو مقاطع خام (`Yarascan`)، محدودة و**مُعلَّمة** بدل التقطيع الصامت
- تفريغ عمليات مع تجزئة تلقائية
- دمج نتائج YARA عبر الماسحات، تقييمها حسب **اتفاق المصادر** — لا حسب عدد الصفوف

</td><td width="50%" valign="top">

**🧪 الربط**

- سبعة أسئلة تحقيق تُجاب من النتائج المخزنة، كل منها بدليله والإضافة التي تجيبه
- مختبر حقن: مناطق RWX، الإخفاء، وحدات غير مرتبطة ونظراء مطوية في قائمة مُقيَّمة ومُعلَّلة
- سجلات الأحداث (`.evtx`) مرتبطة بـ PIDs الصورة، مع كشف إعادة استخدام PID كـ *before-process*
- نتائج مُقيَّمة بقواعد مدمجة، مع ربط MITRE ATT&CK
- بحث IOC عبر كل الجداول؛ بحث نصي كامل مع بادئات وعربية

**📄 التقرير والتسليم**

- ثلاثة قوالب: تنفيذي، تقني، سلسلة حيازة
- DOCX وPDF تُولَّد محلياً (Edge headless لجودة الطباعة)، بالإضافة إلى JSON قابل للقراءة آلياً، وصيغتي تبادل المؤشرات STIX 2.1 وMISP
- سجل تدقيق مُسلسل بـ SHA-256، ختم يجمّد قضية مُصدَّرة، حزمة تحمل السلسلة والختم والتقارير
- كل تقرير يبدأ بصفحة غلاف تذكر رأس السلسلة، ويُغلق بصفحة «كيف تعيد الحساب» لطرف ثالث: صيغتي التجزئة الدقيقتين، أمر المُتحقق، رموز خروجه، وما **لا** يثبته الختم
- مُتحقق مستقل (`vexora-verify`) يعيد حساب كل شيء — بدون قاعدة بيانات ولا محرك ولا شبكة

</td></tr>
</table>

<details>
<summary><b>🎛️ تفاصيل الواجهة</b></summary>

- ثنائية اللغة عربية ⇄ إنجليزية، RTL كامل؛ Arabic-first typography قرار تصميم، لا طبقة ترجمة
- شبكات داكنة، ملائمة للوحة المفاتيح، تحافظ على القيم الأصلية (لا «إعادة تنسيق ذكية» للأدلة)
- كل إجراء مدمّر يذكر ما يلمسه؛ حذف قضية يتطلب كتابة معرّفها

</details>

---

## كيف تجري قضية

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
    G --> J[report<br/>docx · pdf · json · stix · misp]
    H --> J
    I --> J
    J --> K[seal]
    K --> L[package.zip]
    L --> M[vexora-verify<br/>third party]
```

البوابة ليست استشارية. إذا تغيّر بايت واحد من `engine/`، يذكر التحقق الملف وكل تشغيل يُرفض حتى إعادة بناء المحرك:

```text
تم إيقاف الفحص: ملفات المحرك المضمّن لا تطابق البيان (معدّل 1 · مفقود 0 · إضافي 0).
أعد بناء المحرك عبر scripts/fetch-engine.ps1.
```

والرفض نفسه يُسجَّل — ملف قضية يسجل النجاحات فقط ليس دليلاً.

---

## سطر تدقيق حقيقي

```text
2026-12-02T10:16:48Z  FS-20261202-3129  plugin.run  windows.netscan.NetScan state=ok
argv=[-r,jsonl,-f,C:/Users/…/Win11Dump.mem,--offline,
-s,C:\Users\…\AppData\Local\VEXORA\symbols,windows.netscan.NetScan]
engine=\\?\D:\…\target\debug\engine sha256=ae5e5a63…1344e
```

السطر نفسه في قاعدة البيانات يحمل رابط السلسلة الذي يجعله دليلاً:

```json
{ "id": 312, "utc": "2026-12-02T10:16:48Z", "action": "plugin.run",
  "detail": "windows.netscan.NetScan state=ok",
  "prevHash": "9f2c…18ab", "hash": "41d0…7be2" }
```

دالة واحدة تبني متجه الوسائط، وكل من المشغّل وسجل التدقيق تستدعيها — لذا لا يمكن للسجل أن ينحرف عمّا نُفِّذ فعلاً. كان هذا عيباً حقيقياً: السجل قال `-r json` بينما المشغّل استخدم `-r jsonl`، وغفل `--offline` ومسار الرموز. الإصلاح كان إزالة السلسلة المكتوبة بيد، لا تصحيحها.

---

## مُقاس، لا مُقدَّر

| المسار | نتيجة حقيقية |
|---|---|
| البناء والاختبارات | **230** اختبار (171 مكتبة Rust · 12 تكامل · 38 واجهة · 9 مدقق)، صفر تحذيرات |
| الفحص الأساسي | info / netscan / pstree / cmdline كلها ناجحة على الصورة |
| YARA (kernel) | 1,311 تطابق في 33 ث |
| YARA (VAD per process) | 15,694 تطابقاً في 4 د 5 ث |
| استخراج ملفات | 376,832 بايت، SHA-256 محسوب، 52 ث |
| الرموز دون اتصال | 58 ث تنزيل، ثم فحص كامل دون اتصال |
| تكامل المحرك | مُتحقق (1,408 ملفاً) بعد كل تشغيل |
| ربط EVTX | 200 حدث من سجل `Application` حقيقي (21 MB)، لا حقل مفقود |
| مُتحقق الحزمة | حزمة حقيقية → خروج 0؛ بايت واحد معدّل → خروج 1 يذكر الملف |

<details>
<summary><b>لم يُتحقق بعد</b> (مذكور صراحة، لأن ادعاءً بلا اختبار ليس نتيجة)</summary>

- صور Linux/macOS — كشف نظام التشغيل ومحلّلات pslist/net/malfind والأسئلة الخاصة بنظام التشغيل منفّذة ومغطاة باختبارات على صفوف محفوظة، لكن لم يُنفَّذ فحص كامل لصورة Linux أو macOS حقيقية من البداية إلى النهاية
- التثبيت على VM نظيفة تماماً (بدون WebView2، بدون Rust، بدون Node)
- وضع browserless
- تسليم court-style حقيقي: ختم قضية حية وفتح حزمتها على جهاز آخر
- **هوية** الخاتم: الختم موقّع افتراضيًا بمفتاح Ed25519 يُنشأ على هذا الجهاز وتحمل الحزمة مفتاحه العام، فأي إعادة ختم في مكان آخر تُكشف؛ لكن التوقيع لا يسمّي المحلل (لا شهادة هوية خلف المفتاح)

</details>

---

## البدء السريع

**تريد فقط تشغيله؟** حمّل `VEXORA_2.1.1_x64-setup.exe` من
[latest release](https://github.com/adce626/VEXORA-FORENSIC/releases/latest) — تثبيت NSIS per-user،
المحرك مضمّن، و`SHA256SUMS.txt` beside it. للبناء من المصدر:

```bash
git clone https://github.com/adce626/VEXORA-FORENSIC.git
cd VEXORA-FORENSIC

npm install

# المحرك ليس في Git: wheels مثبتة، hashes مُتحقق منها، ~96 MB.
powershell -NoProfile -ExecutionPolicy Bypass -File scripts/fetch-engine.ps1
```

```bash
npm run dev            # frontend only, hot reload on 127.0.0.1:1420
npm run tauri dev      # full desktop app with hot reload
npm run tauri build    # release bundle in src-tauri/target/release/bundle
```

**المتطلبات:** Windows 10/11 x64 · Node.js 22+ · Rust stable (MSVC) للبناء · ~96 MB للمحرك
بالإضافة إلى صورتك · Microsoft Edge لتصدير PDF (جزء من Windows).

Symbols default to `%LOCALAPPDATA%\VEXORA\symbols`; on startup, symbols found in the legacy `%LOCALAPPDATA%\Forensic Studio\symbols` folder are copied there without overwriting newer files. جهّز الرموز مرة واحدة (Analysis → *Prepare symbols*)، ثم افحص مع سلك مفصول. **Don't connect
is the default, not an option.**

---

## التحقق

```bash
npm run build                                    # tsc --noEmit + vite build
cd src-tauri && cargo test --locked              # 171 library + 12 integration tests
cargo test --manifest-path ../verify/Cargo.toml  # the independent verifier, 9 tests
npm run verify:build                             # builds verify/target/release/vexora-verify.exe
```

CI runs the frontend build, `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`
(blocking), the Vitest suite and `cargo test --locked` on a clean Windows runner with a freshly
fetched engine. A second, explicitly gated job scans a **real memory image** when the
repository variables `FS_TEST_IMAGE_URL` and `FS_TEST_IMAGE_SHA256` are set — until then it shows as
*skipped*, never as green.

---

## التحقق المستقل من الحزمة

قضية مختومة تُسلَّم كـ `package.zip`. المستلم يفحصها بـ binary صغير doesn't need database،
no engine and no network — it only recomputes what the package claims:

```bash
verify/target/release/vexora-verify.exe <package.zip>
verify/target/release/vexora-verify.exe <package.zip> --json
```

مثال تشغيل على قضية اختبار (سبعة أجزاء: manifest, case, results, audit, seal, log, one report):

```text
✔ الحزمة: 7 ملفاً
✔ البيان: VEXORA 2.1.1 — FORENSIC INTELLIGENCE STUDIO
✔ بصمات الملفات: 6 ملفاً مدرجاً
✔ لا أجزاء غير مدرجة: كل ملف داخل الحزمة مذكور ببصمته.
✔ سلسلة التدقيق: 3 رابطاً
✔ التوقيع: سليم بمفتاح 41d0…7be2
✔ الختم: الختم 2026-12-03T13:18:44Z
✔ الصورة: مُستشهد بها ببصمتها: 0f00815b…e9f1
```

يتحقق، بالترتيب: CRC كل entry مخزنة، SHA-256 وsize كل ملف مقابل `manifest.json`، that nothing is
missing from the manifest، سلسلة التدقيق link by link (وأن رأسها يطابق manifest)، وأن hash الختم
يُعاد إنتاجه من case id الخاص به، timestamp، chain head وقائمة التقارير. رموز خروج: **0** intact ·
**1** does not hold together · **2** unreadable.

---

## تخطيط المشروع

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

## وضع الأمان

- **لا شبكة افتراضياً.** تشغيل الإضافات يمر `--offline`؛ الطلبات الصادرة تحدث فقط عند بدء تنزيل الرموز، أو طلب إثراء (بصمات فقط إلى VirusTotal/MalwareBazaar/HashLookup)، أو فحص تحديث يدوياً من الإعدادات.
- **لا سلسلة إضافة من UI تصل إلى shell.** الخلفية يقبل أسماء allow-listed exact.
- **لا shell interpolation.** العمليات تُشغَّل بـ argument vector؛ nothing is concatenated into a
  command line.
- **لا أدلة في Git.** `.gitignore` يُستثنى engine، مجلدات القضايا، `*.mem`/`*.raw`/`*.vmem`/`*.dmp`،
  logs و`secrets/`.
- **مختوم يعني مختوم.** قضية مختومة ترفض scans, imports, notes, reports and deletion until it is
  reopened with a written reason that enters the audit chain.

---

## الإصدارات والنسخ الاحتياطي

الإصدار يعيش في مكان واحد لكل artifact ويتحرك بأمر واحد:

```bash
npm run bump patch      # also: minor / major, or an explicit version
```

يُعيد كتابة `package.json`، `package-lock.json`، `Cargo.toml`، `Cargo.lock` و`tauri.conf.json`.
UI يقرأه من `package.json`، Rust من `CARGO_PKG_VERSION`، reports print it in the footer.
Nothing hard-codes a number.

```bash
powershell -NoProfile -ExecutionPolicy Bypass -File scripts/backup.ps1
# C:\Users\<you>\VEXORA-Backups\VEXORA-<UTC>-<commit>.zip  (+ SHA-256, re-read to verify)
```

---

## الترخيص

VEXORA يُصدر تحت **Volatility Software License 1.0** — see [LICENSE](LICENSE). That is not a free
choice: VSL 1.0 covers the Volatility 3 engine VEXORA runs and parses, and it requires software
built on it to be published under the same terms, source included. This repository is that
publication.

- [legal/THIRD-PARTY-NOTICES.md](legal/THIRD-PARTY-NOTICES.md) — the bundled engine (Volatility 3,
  CPython, capstone, pefile, pycryptodome, yara-x) and what each licence obliges.
- [legal/LIBRARY-NOTICES.md](legal/LIBRARY-NOTICES.md) — every Rust crate and npm package inside the
  build, generated from the lockfiles with `node scripts/notices.mjs`.

---

<div align="center">

**VEXORA — FORENSIC INTELLIGENCE STUDIO** · v2.1.2 · Windows 10/11 x64

</div>
