/**
 * Real plugin paths verified against the installed Volatility 3.28.2
 * (`vol -q <plugin> --help` succeeds for every id below).
 */

export type ProfileId = "quick" | "malware" | "network" | "full";
export type PluginCat = "sys" | "proc" | "mal" | "net" | "reg" | "file";

export type Plugin = {
  id: string;
  cat: PluginCat;
  key: string;
  /** Cost hint shown under the name: dump-heavy plugins are explicit-only. */
  heavy?: boolean;
  /** Resolves kernel structures from the image's symbols; no symbols, no rows. */
  symbols?: boolean;
  /** Stored as raw evidence only: output has no typed parser and is not analyzed. */
  rawOnly?: boolean;
};

export const CATS: { id: PluginCat | "all"; key: string; tint: string }[] = [
  { id: "all", key: "cat-all", tint: "#B7C3E0" },
  { id: "sys", key: "cat-sys", tint: "#B7C3E0" },
  { id: "proc", key: "cat-proc", tint: "#3EF0C0" },
  { id: "mal", key: "cat-mal", tint: "#FFB547" },
  { id: "net", key: "cat-net", tint: "#6CC4FF" },
  { id: "reg", key: "cat-reg", tint: "#B4A9FF" },
  { id: "file", key: "cat-file", tint: "#FF9DA8" },
];

export const PLUGINS: Plugin[] = [
  { id: "windows.info.Info", cat: "sys", key: "plugin-windows-info-info", symbols: true },
  { id: "banners.Banners", cat: "sys", key: "plugin-banners-banners", rawOnly: true },
  { id: "linux.pslist.PsList", cat: "proc", key: "plugin-linux-pslist-pslist", symbols: true },
  { id: "linux.pstree.PsTree", cat: "proc", key: "plugin-linux-pstree-pstree", symbols: true, rawOnly: true },
  { id: "linux.bash.Bash", cat: "proc", key: "plugin-linux-bash-bash", symbols: true, rawOnly: true },
  { id: "linux.sockstat.Sockstat", cat: "net", key: "plugin-linux-sockstat-sockstat", symbols: true },
  { id: "linux.malware.malfind.Malfind", cat: "mal", key: "plugin-linux-malware-malfind-malfind", symbols: true },
  { id: "linux.lsof.Lsof", cat: "file", key: "plugin-linux-lsof-lsof", symbols: true, rawOnly: true },
  { id: "linux.lsmod.Lsmod", cat: "sys", key: "plugin-linux-lsmod-lsmod", symbols: true, rawOnly: true },
  { id: "mac.pslist.PsList", cat: "proc", key: "plugin-mac-pslist-pslist", symbols: true },
  { id: "mac.pstree.PsTree", cat: "proc", key: "plugin-mac-pstree-pstree", symbols: true, rawOnly: true },
  { id: "mac.bash.Bash", cat: "proc", key: "plugin-mac-bash-bash", symbols: true, rawOnly: true },
  { id: "mac.netstat.Netstat", cat: "net", key: "plugin-mac-netstat-netstat", symbols: true },
  { id: "mac.malfind.Malfind", cat: "mal", key: "plugin-mac-malfind-malfind", symbols: true },
  { id: "mac.list_files.List_Files", cat: "file", key: "plugin-mac-list_files-listfiles", symbols: true, rawOnly: true },
  { id: "mac.lsmod.Lsmod", cat: "sys", key: "plugin-mac-lsmod-lsmod", symbols: true, rawOnly: true },
  { id: "windows.svcscan.SvcScan", cat: "sys", key: "plugin-windows-svcscan-svcscan", symbols: true, rawOnly: true },
  { id: "windows.pslist.PsList", cat: "proc", key: "plugin-windows-pslist-pslist", symbols: true },
  { id: "windows.psscan.PsScan", cat: "proc", key: "plugin-windows-psscan-psscan", symbols: true, rawOnly: true },
  { id: "windows.pstree.PsTree", cat: "proc", key: "plugin-windows-pstree-pstree", symbols: true },
  { id: "windows.cmdline.CmdLine", cat: "proc", key: "plugin-windows-cmdline-cmdline", symbols: true },
  { id: "windows.handles.Handles", cat: "proc", key: "plugin-windows-handles-handles", heavy: true, symbols: true, rawOnly: true },
  { id: "windows.malware.malfind.Malfind", cat: "mal", key: "plugin-windows-malware-malfind-malfind", symbols: true },
  { id: "windows.malware.psxview.PsXView", cat: "mal", key: "plugin-windows-malware-psxview-psxview", symbols: true, rawOnly: true },
  { id: "windows.malware.ldrmodules.LdrModules", cat: "mal", key: "plugin-windows-malware-ldrmodules-ldrmodules", symbols: true, rawOnly: true },
  { id: "windows.netscan.NetScan", cat: "net", key: "plugin-windows-netscan-netscan", symbols: true },
  { id: "windows.netstat.NetStat", cat: "net", key: "plugin-windows-netstat-netstat", symbols: true },
  { id: "windows.registry.userassist.UserAssist", cat: "reg", key: "plugin-windows-registry-userassist-userassist", symbols: true, rawOnly: true },
  { id: "windows.registry.scheduled_tasks.ScheduledTasks", cat: "reg", key: "plugin-windows-registry-scheduled_tasks-scheduledtasks", symbols: true, rawOnly: true },
  { id: "windows.filescan.FileScan", cat: "file", key: "plugin-windows-filescan-filescan", heavy: true, symbols: true, rawOnly: true },
  { id: "timeliner.Timeliner", cat: "file", key: "plugin-timeliner-timeliner", heavy: true, symbols: true, rawOnly: true },
  { id: "windows.dumpfiles.DumpFiles", cat: "file", key: "plugin-windows-dumpfiles-dumpfiles", heavy: true, symbols: true, rawOnly: true },
];

export type Profile = {
  id: ProfileId;
  key: string;
  descKey: string;
  tint: string;
  icon: string;
  /** Plugin ids run by the profile, before user overrides. */
  plugins: string[];
};

export const PROFILES: Profile[] = [
  {
    id: "quick",
    key: "profile-quick",
    descKey: "profile-quick-desc",
    tint: "#3EF0C0",
    icon: "M13 2L4 14h7l-1 8 9-12h-7z",
    plugins: ["windows.info.Info", "windows.pslist.PsList", "windows.pstree.PsTree", "windows.cmdline.CmdLine"],
  },
  {
    id: "malware",
    key: "profile-malware",
    descKey: "profile-malware-desc",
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
    key: "profile-network",
    descKey: "profile-network-desc",
    tint: "#6CC4FF",
    icon: "M12 3a9 9 0 100 18 9 9 0 000-18zM3 12h18M12 3c3 3 3 15 0 18M12 3c-3 3-3 15 0 18",
    plugins: ["windows.info.Info", "windows.pslist.PsList", "windows.netscan.NetScan", "windows.netstat.NetStat"],
  },
  {
    id: "full",
    key: "profile-full",
    descKey: "profile-full-desc",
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
