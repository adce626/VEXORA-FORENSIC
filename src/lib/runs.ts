import type { PluginRun } from "./ipc";

/**
 * Where each plugin stands now. `runs` is the full history, oldest first, and
 * only the latest run of a plugin counts: an earlier failure does not outlive a
 * successful re-run, nor an earlier success a later failure.
 */
export function pluginStatus(runs: PluginRun[]) {
  const latest = [...new Map(runs.map((r) => [r.plugin, r])).values()];
  const names = (keep: (r: PluginRun) => boolean) => latest.filter(keep).map((r) => r.plugin);
  return {
    run: names((r) => r.ok && r.analyzed),
    failed: names((r) => !r.ok),
    rawOnly: names((r) => r.ok && !r.analyzed),
    truncated: names((r) => r.rowsTruncated || r.rawTruncated),
  };
}
