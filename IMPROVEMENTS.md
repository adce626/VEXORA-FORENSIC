# IMPROVEMENTS.md — التحسينات والميزات

## تحسينات للموجود (Improvements)

| # | الاقتراح | الفائدة | الصعوبة | الأولوية |
|---|---|---|---|---|
| I1 | إصلاح B1+B2: خزن info rows وشتق os_name/os_family في run_scan | تحليل/تقرير يعرضان نظام التشغيل | صغير | P0 |
| I2 | إضافة deps ESLint (B9) | تجنب stale closures | صغير | P1 |
| I3 | code-splitting (B10) | أداء تحميل | متوسط | P2 |
| I4 | جدول schema_version + migrations منظمة (B13) | ترقيات آمنة | متوسط | P2 |
| I5 | تحقق XSS في report (B4) | أمان | متوسط | P1 |
| I6 | FTS5 index size review (B14) | أداء بحث | صغير | P3 |
| I7 | i18n coverage audit (ar/en) | جودة | صغير | P3 |
| I8 | `npm run lint` مع `--max-warnings 0` في CI | جودة | صغير | P2 |

## ميزات جديدة (New Features)

| # | الميزة | الفائدة | الصعوبة | الأولوية |
|---|---|---|---|---|
| F1 | MD5/SHA-1 (optional) hashing at intake | توافق مع أدوات أخرى | صغير | P2 |
| F2 | Search in plugin catalog | UX | صغير | P3 |
| F3 | HTML report export | تنسيق بديل | متوسط | P3 |
| F4 | Verification guidance for MITRE findings | تحليل أفضل | متوسط | P2 |
| F5 | Mobile/web companion (read-only) | توسع | كبير | P4 |
| F6 | Multi-case comparison enhancements (موجود ComparePage) | تحليل | متوسط | P3 |
| F7 | Automated backup scheduling | safety | صغير | P2 |
| F8 | Plugin result caching/resume improvements | أداء | متوسط | P2 |

## ملاحظات
- لا تُضاف ميزات without approval (per rules).
- Prioritize P0/P1 first.

---
*تم إنشاء هذا الملف كمرحلة 3.*
