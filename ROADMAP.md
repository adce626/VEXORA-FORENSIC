# ROADMAP.md — خارطة الطريق

## المرحلة 1 (0-1 شهر): إصلاح الأخطاء الحرجة والاستقرار
- **الأهداف:** إصلاح B1, B2, B3, B4 (XSS audit), B9.
- **المهام:** خزن info rows/os_name في run_scan؛ transaction في delete_case؛ ESLint deps؛ XSS audit.
- **المتطلبات:** بيئة dev (موجودة).
- **المخاطر:** تغيير schema (مهاجرات).
- **معيار النجاح:** tests pass; os_name مملوء لقضايا جديدة.

## المرحلة 2 (1-3 أشهر): التحسينات والميزات الأساسية
- **الأهداف:** I3, I4, I5, I7, I8; F1, F4, F7.
- **المهام:** code-splitting; schema_version; HTML? (لا، F3 optional); backup scheduling.
- **المتطلبات:** CI green.
- **المخاطر:** حجم bundle.
- **معيار النجاح:** lint zero warnings; backup tested.

## المرحلة 3 (3-6 أشهر): ميزات جديدة وقابلية التوسع
- **الأهداف:** F2, F5 (read-only web), F6, F8.
- **المهام:** plugin search; web companion; comparison enhancements.
- **المتطلبات:** backend API (maybe).
- **المخاطر:** security of web exposure.
- **معيار النجاح:** web companion read-only works.

## المرحلة 4 (6-12 شهر): التوسع والربح وأسواق جديدة
- **الأهداف:** monetization, enterprise features, certification.
- **المهام:** licensing, SSO (if needed), compliance docs.
- **المتطلبات:** legal review.
- **المخاطر:** license (VSL 1.0).
- **معيار النجاح:** revenue pilot.

---
*تم إنشاء هذا الملف كمرحلة 4.*
