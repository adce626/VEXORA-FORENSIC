/**
 * Real plugin paths verified against the installed Volatility 3.28.2
 * (`vol -q <plugin> --help` succeeds for every id below).
 */

export type ProfileId = "quick" | "malware" | "network" | "full";
export type PluginCat = "sys" | "proc" | "mal" | "net" | "reg" | "file";

export type Plugin = {
  id: string;
  cat: PluginCat;
  ar: string;
  en: string;
  /** Cost hint shown under the name: dump-heavy plugins are explicit-only. */
  heavy?: boolean;
  /** Resolves kernel structures from the image's symbols; no symbols, no rows. */
  symbols?: boolean;
};

export const CATS: { id: PluginCat | "all"; ar: string; en: string; tint: string }[] = [
  { id: "all", ar: "الكل", en: "All", tint: "#B7C3E0" },
  { id: "sys", ar: "النظام", en: "System", tint: "#B7C3E0" },
  { id: "proc", ar: "العمليات", en: "Processes", tint: "#3EF0C0" },
  { id: "mal", ar: "البرمجيات الخبيثة", en: "Malware", tint: "#FFB547" },
  { id: "net", ar: "الشبكة", en: "Network", tint: "#6CC4FF" },
  { id: "reg", ar: "السجل", en: "Registry", tint: "#B4A9FF" },
  { id: "file", ar: "الملفات والزمن", en: "Files & time", tint: "#FF9DA8" },
];

export const PLUGINS: Plugin[] = [
  { id: "windows.info.Info", cat: "sys", ar: "تعريف النظام والرموز", en: "Image and symbol information", symbols: true },
  { id: "windows.svcscan.SvcScan", cat: "sys", ar: "فك خدمات النظام", en: "Scan Windows services", symbols: true },
  { id: "windows.pslist.PsList", cat: "proc", ar: "قائمة العمليات في صورة الذاكرة", en: "List processes from the image", symbols: true },
  { id: "windows.psscan.PsScan", cat: "proc", ar: "فحص العمليات في صورة الذاكرة", en: "Scan processes in the image", symbols: true },
  { id: "windows.pstree.PsTree", cat: "proc", ar: "العمليات مرتبة حسب العملية الأم", en: "Processes as a parent tree", symbols: true },
  { id: "windows.cmdline.CmdLine", cat: "proc", ar: "سطر أوامر كل عملية", en: "Per-process command line", symbols: true },
  { id: "windows.handles.Handles", cat: "proc", ar: "المقابض المفتوحة لكل عملية", en: "Open handles per process", heavy: true, symbols: true },
  { id: "windows.malware.malfind.Malfind", cat: "mal", ar: "مناطق ذاكرة قد تحتوي شيفرة محقونة", en: "Memory ranges with injected code", symbols: true },
  { id: "windows.malware.psxview.PsXView", cat: "mal", ar: "مقارنة طرق سرد العمليات لكشف المخفي", en: "Compare process listings for hidden tasks", symbols: true },
  { id: "windows.malware.ldrmodules.LdrModules", cat: "mal", ar: "فحص قوائم الوحدات المحمّلة", en: "Inspect loaded module lists", symbols: true },
  { id: "windows.netscan.NetScan", cat: "net", ar: "البحث عن كائنات الشبكة", en: "Scan for network objects", symbols: true },
  { id: "windows.netstat.NetStat", cat: "net", ar: "تتبع هياكل اتصالات الشبكة", en: "Trace network connection structures", symbols: true },
  { id: "windows.registry.userassist.UserAssist", cat: "reg", ar: "مفاتيح UserAssist في السجل", en: "UserAssist registry keys", symbols: true },
  { id: "windows.registry.scheduled_tasks.ScheduledTasks", cat: "reg", ar: "فك معلومات المهام المجدولة", en: "Scheduled task records", symbols: true },
  { id: "windows.filescan.FileScan", cat: "file", ar: "البحث عن كائنات الملفات", en: "Scan for file objects", heavy: true, symbols: true },
  { id: "timeliner.Timeliner", cat: "file", ar: "ترتيب الأحداث على خط زمني", en: "Order events on a timeline", heavy: true, symbols: true },
  { id: "windows.dumpfiles.DumpFiles", cat: "file", ar: "استخراج الملفات المخزنة مؤقتاً (عند الطلب فقط)", en: "Extract cached files (explicit only)", heavy: true, symbols: true },
];

export type Profile = {
  id: ProfileId;
  ar: string;
  en: string;
  desc: string;
  descEn: string;
  tint: string;
  icon: string;
  /** Plugin ids run by the profile, before user overrides. */
  plugins: string[];
};

export const PROFILES: Profile[] = [
  {
    id: "quick",
    ar: "فرز سريع",
    en: "Quick triage",
    desc: "نظرة أولى على العمليات والأوامر",
    descEn: "First pass over processes and command lines",
    tint: "#3EF0C0",
    icon: "M13 2L4 14h7l-1 8 9-12h-7z",
    plugins: ["windows.info.Info", "windows.pslist.PsList", "windows.pstree.PsTree", "windows.cmdline.CmdLine"],
  },
  {
    id: "malware",
    ar: "صيد البرمجيات الخبيثة",
    en: "Malware hunt",
    desc: "حقن الذاكرة وإخفاء العمليات",
    descEn: "Memory injection and hidden processes",
    tint: "#FFB547",
    icon: "M12 3l8 3v6c0 5-4 8-8 9-4-1-8-4-8-9V6zM12 8v5M12 17v.1",
    plugins: [
      "windows.info.Info",
      "windows.pstree.PsTree",
      "windows.cmdline.CmdLine",
      "windows.malware.malfind.Malfind",
      "windows.psscan.PsScan",
      "windows.malware.psxview.PsXView",
      "windows.malware.ldrmodules.LdrModules",
      "windows.netscan.NetScan",
    ],
  },
  {
    id: "network",
    ar: "تحليل الشبكة",
    en: "Network",
    desc: "الاتصالات والعمليات المرتبطة بها",
    descEn: "Connections and their owning processes",
    tint: "#6CC4FF",
    icon: "M12 3a9 9 0 100 18 9 9 0 000-18zM3 12h18M12 3c3 3 3 15 0 18M12 3c-3 3-3 15 0 18",
    plugins: ["windows.info.Info", "windows.pslist.PsList", "windows.netscan.NetScan", "windows.netstat.NetStat"],
  },
  {
    id: "full",
    ar: "تحقيق شامل",
    en: "Full investigation",
    desc: "كل المراحل مع الخط الزمني",
    descEn: "Every stage including the timeline",
    tint: "#B4A9FF",
    icon: "M12 3l9 5-9 5-9-5zM3 13l9 5 9-5",
    plugins: [
      "windows.info.Info",
      "windows.pslist.PsList",
      "windows.pstree.PsTree",
      "windows.cmdline.CmdLine",
      "windows.malware.malfind.Malfind",
      "windows.psscan.PsScan",
      "windows.malware.psxview.PsXView",
      "windows.malware.ldrmodules.LdrModules",
      "windows.netscan.NetScan",
      "windows.netstat.NetStat",
      "windows.svcscan.SvcScan",
      "windows.handles.Handles",
      "windows.filescan.FileScan",
      "windows.registry.userassist.UserAssist",
      "windows.registry.scheduled_tasks.ScheduledTasks",
      "timeliner.Timeliner",
    ],
  },
];

export const PLUGIN_BY_ID = new Map(PLUGINS.map((p) => [p.id, p]));

/** "windows.registry.scheduled_tasks.ScheduledTasks" → "scheduledtasks" (design's footer style). */
export function shortPluginName(id: string): string {
  const parts = id.split(".");
  return parts[parts.length - 1].toLowerCase();
}
