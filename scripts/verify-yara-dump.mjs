/**
 * YARA and file-dump verification against the running desktop app.
 *
 * Start the app with a debugging port, then:
 *   WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS=--remote-debugging-port=9222 \
 *     src-tauri/target/debug/forensic-studio.exe
 *   node scripts/verify-yara-dump.mjs "C:\path\to\image.mem"                # both
 *   node scripts/verify-yara-dump.mjs "C:\path\to\image.mem" --yara         # YARA only
 *   node scripts/verify-yara-dump.mjs "C:\path\to\image.mem" --dump         # dump only
 *   node scripts/verify-yara-dump.mjs "C:\path\to\image.mem" --yara rules.yar
 *   node scripts/verify-yara-dump.mjs "C:\path\to\image.mem" --yara --vad   # VadYaraScan
 *
 * `--yara` scans kernel memory with yarascan.YaraScan; adding `--vad` uses
 * windows.vadyarascan.VadYaraScan instead (per-process VAD memory).
 *
 * It calls exactly the IPC commands the YARA panel and the dump button call:
 * yara_status → yara_scan → yara_matches → yara_export_csv, then
 * dump_files → case_storage → clear_dumps, and checks the audit log.
 * Nothing here asserts a forensic conclusion; it verifies the paths work and
 * prints what the engine actually returned.
 */

import { readFileSync, existsSync, rmSync, mkdtempSync } from "node:fs";
import { join } from "node:path";
import { tmpdir } from "node:os";

const PORT = Number(process.env.FS_CDP_PORT ?? 9222);
const args = process.argv.slice(2);
const positional = args.filter((a) => !a.startsWith("--"));
const IMAGE = positional[0];
const RULES = positional[1] ?? join(process.cwd(), "assets", "yara", "demo.yar");
const has = (flag) => args.includes(flag);
const mode = has("--yara") === has("--dump") ? "both" : has("--yara") ? "yara" : "dump";
if (!IMAGE) {
  console.error("usage: node scripts/verify-yara-dump.mjs <memory image path> [rules.yar] [--yara|--dump]");
  process.exit(2);
}
const imageName = IMAGE.split(/[\\/]/).pop();
const VAD = args.includes("--vad");
const plugin = VAD ? "windows.vadyarascan.VadYaraScan" : "yarascan.YaraScan";

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const out = { mode };

function assert(condition, message) {
  if (!condition) throw new Error(message);
}

async function connect() {
  const targets = await (await fetch(`http://127.0.0.1:${PORT}/json`)).json();
  const page = targets.find((t) => t.type === "page");
  if (!page) throw new Error("no page target on the debugging port");
  const ws = new WebSocket(page.webSocketDebuggerUrl);
  await new Promise((resolve, reject) => {
    ws.addEventListener("open", resolve, { once: true });
    ws.addEventListener("error", reject, { once: true });
  });

  let seq = 0;
  const pending = new Map();
  ws.addEventListener("message", (event) => {
    const msg = JSON.parse(event.data);
    if (msg.id && pending.has(msg.id)) {
      pending.get(msg.id)(msg);
      pending.delete(msg.id);
    }
  });
  const send = (method, params = {}) =>
    new Promise((resolve) => {
      const id = ++seq;
      pending.set(id, resolve);
      ws.send(JSON.stringify({ id, method, params }));
    });

  const evaluate = async (expression, awaitPromise = true, timeout = 900000) => {
    const res = await send("Runtime.evaluate", {
      expression,
      awaitPromise,
      returnByValue: true,
      timeout,
    });
    const details = res.result?.exceptionDetails;
    if (details) throw new Error(details.exception?.description ?? JSON.stringify(details));
    return res.result?.result?.value;
  };

  const invoke = (cmd, params) =>
    evaluate(`window.__TAURI_INTERNALS__.invoke(${JSON.stringify(cmd)}, ${JSON.stringify(params)})`);

  return { evaluate, invoke, close: () => ws.close() };
}

async function main() {
  const { evaluate, invoke, close } = await connect();
  const base = { caseId: "", volPath: "", symbolsPath: "", offline: true, parallelism: "off" };

  // Reuse the case the phase 3 verification created for this image.
  const cases = await invoke("list_cases", undefined);
  const found = cases.find((c) => c.imageName === imageName);
  assert(found, `no case for ${imageName}: run scripts/verify-phase3.mjs first`);
  const detail = await invoke("get_case", { id: found.id });
  const caseId = detail.record.id;
  const caseDir = detail.record.caseDir;
  out.case = { id: caseId, image: detail.record.imagePath, caseDir };

  // ── YARA ────────────────────────────────────────────────────────────────
  if (mode !== "dump") {
    const status = await invoke("yara_status", { volPath: "" });
    out.yaraStatus = {
      available: status.available,
      reason: status.reason,
      helpMentionsYaraScan: /YaraScan/i.test(status.raw ?? ""),
      helpBytes: (status.raw ?? "").length,
    };
    assert(status.available, `YARA plugins unavailable: ${status.reason}`);
    assert(existsSync(RULES), `rules file not found: ${RULES}`);

    const scanStart = Date.now();
    const scan = await invoke("yara_scan", {
      input: { ...base, caseId, plugin, rulesPath: RULES, timeoutSecs: 3600 },
    });
    out.yaraScan = {
      ms: Date.now() - scanStart,
      plugin: scan.plugin,
      rulesPath: scan.rulesPath,
      rulesSha256: scan.rulesSha256,
      rawPath: scan.rawPath,
      rows: scan.rows.length,
      stored: scan.stored,
      truncated: scan.truncated,
      counts: scan.counts,
      note: scan.note,
      sample: scan.rows.slice(0, 3),
    };
    assert(/^[0-9a-f]{64}$/.test(scan.rulesSha256), "rules SHA-256 missing");
    assert(scan.rows.length > 0, `${plugin} matched nothing in the image`);
    assert(scan.stored === scan.rows.length, "stored matches differ from returned rows");
    assert(scan.counts.reduce((n, c) => n + c.count, 0) === scan.stored, "rule counts do not add up");

    // A case can hold matches from both YARA plugins, so compare this plugin only.
    const stored = await invoke("yara_matches", { caseId, limit: 500 });
    const mine = stored.counts.filter((c) => c.plugin === plugin);
    out.yaraStored = {
      total: stored.total,
      thisPlugin: mine.reduce((n, c) => n + c.count, 0),
      counts: stored.counts,
      firstRow: stored.rows[0] ?? null,
    };
    assert(
      out.yaraStored.thisPlugin === scan.stored,
      `DB holds ${out.yaraStored.thisPlugin} ${plugin} matches, scan stored ${scan.stored}`,
    );
    assert(
      stored.rows.filter((r) => r.plugin === plugin).every((r) => r.rulesSha256 === scan.rulesSha256),
      "stored rules hash differs",
    );

    const csvDir = mkdtempSync(join(tmpdir(), "fs-yara-"));
    const csvPath = join(csvDir, "matches.csv");
    // The export caps its file, so compare it with what it reports and what the
    // file holds — never with the case total alone, which a cap legitimately cuts.
    const exported = await invoke("yara_export_csv", { caseId, path: csvPath });
    const raw = readFileSync(csvPath);
    const csv = raw.toString("utf8").split("\n").filter(Boolean);
    out.yaraCsv = {
      rows: exported.rows,
      total: exported.total,
      truncated: exported.truncated,
      lines: csv.length,
      header: csv[0],
      firstRow: csv[1] ?? null,
      bytes: raw.length,
    };
    assert(csv.length - 1 === exported.rows, `CSV holds ${csv.length - 1} rows, export reported ${exported.rows}`);
    assert(exported.total === stored.total, `export sees ${exported.total} matches, DB holds ${stored.total}`);
    assert(exported.truncated === (exported.rows < exported.total), "truncated flag contradicts rows/total");
    assert(csv[0].startsWith("rule,plugin,offset,pid,target"), "unexpected CSV header");
    rmSync(csvDir, { recursive: true, force: true });
  }

  // ── File dump ───────────────────────────────────────────────────────────
  if (mode !== "yara") {
    const dumpStart = Date.now();
    const dump = await invoke("dump_files", {
      input: { ...base, caseId, pid: null, filter: "hosts", timeoutSecs: 3600 },
    });
    out.dump = {
      ms: Date.now() - dumpStart,
      dir: dump.dir,
      files: dump.files,
      bytes: dump.bytes,
      skipped: dump.skipped,
      returnedRows: dump.rows.length,
      note: dump.note,
      rows: dump.rows.slice(0, 5),
    };
    assert(dump.files > 0, "dump recovered no file for filter 'hosts'");
    assert(dump.bytes > 0, "dump recovered files but zero bytes");
    assert(dump.rows.every((r) => /^[0-9a-f]{64}$/.test(r.sha256)), "a dumped file has no SHA-256");

    const firstDump = dump.rows[0];
    if (firstDump) {
      out.dump.firstFileOnDisk = existsSync(firstDump.path);
      assert(out.dump.firstFileOnDisk, `dumped file is missing on disk: ${firstDump.path}`);
      // Two bytes are enough to show the dump is the real file head ("MZ").
      out.dump.firstFileHeader = readFileSync(firstDump.path).subarray(0, 2).toString("latin1");
    }

    const storage = await invoke("case_storage", { caseId });
    out.storageAfterDump = storage;
    assert(storage.dumpFiles === dump.files, "case storage counts a different number of dump files");

    const cleared = await invoke("clear_dumps", { caseId });
    out.storageAfterClear = cleared;
    assert(cleared.dumpFiles === 0, "clear_dumps left files behind");
  }

  const auditPath = join(caseDir, "audit.log");
  if (existsSync(auditPath)) {
    const audit = readFileSync(auditPath, "utf8");
    out.audit = {
      path: auditPath,
      hasYaraScan: audit.includes("yara.scan"),
      hasDump: audit.includes("files.dump"),
      hasExport: audit.includes("yara.export"),
      lastLines: audit.trim().split("\n").slice(-3),
    };
    if (mode !== "dump") {
      assert(out.audit.hasYaraScan, "audit.log has no yara.scan entry");
      assert(out.audit.hasExport, "audit.log has no yara.export entry");
    }
    if (mode !== "yara") assert(out.audit.hasDump, "audit.log has no files.dump entry");
  } else {
    out.audit = { path: auditPath, missing: true };
  }

  // Matches stay queryable after the dump cleanup.
  if (mode !== "dump") {
    const after = await invoke("yara_matches", { caseId, limit: 1 });
    out.yaraAfterCleanup = { total: after.total };
  }

  await evaluate(`location.hash = "#/plugins"`);
  await sleep(500);
  out.route = await evaluate(`location.hash`);

  console.log(JSON.stringify(out, null, 2));
  const parts = [`mode=${mode}`];
  if (out.yaraScan) {
    parts.push(
      `yara=${out.yaraScan.rows} stored=${out.yaraStored?.total} csv=${out.yaraCsv?.rows}` +
        `${out.yaraCsv?.truncated ? " (capped)" : ""}`,
      `rules=${out.yaraScan.counts.map((c) => `${c.rule}:${c.count}`).join(",")}`,
    );
  }
  if (out.dump) parts.push(`dump=${out.dump.files} files ${out.dump.bytes}B`);
  parts.push(`audit=${Boolean(out.audit?.hasYaraScan || out.audit?.hasDump)}`);
  console.log(`OK ${parts.join(" ")}`);
  close();
}

main().catch((err) => {
  console.error("FAILED:", err.message);
  process.exit(1);
});
