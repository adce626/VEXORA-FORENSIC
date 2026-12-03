// Unified, locale-aware number/date formatting helpers.
// Arabic uses Arabic-Indic digits in "ar" locale via Intl; we keep Western
// digits (en-US) for forensic evidence readability in both languages by
// default, but callers can pass locale.

export function formatNumber(lang: "ar" | "en", value: number, opts?: Intl.NumberFormatOptions): string {
  const locale = lang === "ar" ? "ar" : "en-US";
  return new Intl.NumberFormat(locale, opts).format(value);
}

export function formatBytes(lang: "ar" | "en", bytes: number): string {
  const gb = bytes / 1073741824;
  if (gb >= 1) return `${formatNumber(lang, gb, { maximumFractionDigits: 2 })} GB`;
  const mb = bytes / 1048576;
  if (mb >= 1) return `${formatNumber(lang, mb, { maximumFractionDigits: 1 })} MB`;
  const kb = bytes / 1024;
  return `${formatNumber(lang, kb, { maximumFractionDigits: 1 })} KB`;
}

export function formatDate(lang: "ar" | "en", value: string | number | Date): string {
  const locale = lang === "ar" ? "ar" : "en-US";
  const d = value instanceof Date ? value : new Date(value);
  return new Intl.DateTimeFormat(locale, { year: "numeric", month: "short", day: "2-digit" }).format(d);
}