/**
 * Phase 4 verification against the running desktop app.
 *
 *   WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS=--remote-debugging-port=9222 \
 *     src-tauri/target/debug/forensic-studio.exe
 *   node scripts/verify-phase4.mjs "C:\path\to\image.mem"            # scan + UI + stop
 *   node scripts/verify-phase4.mjs "C:\path\to\image.mem" --stop-only # stop test only
 */

import { writeFileSync, mkdirSync } from "node:fs";
import { join } from "node:path";

const PORT = Number(process.env.FS_CDP_PORT ?? 9222);
const IMAGE = process.argv[2];
const STOP_ONLY = process.argv[3] === "--stop-only";
if (!IMAGE) {
  console.error("usage: node scripts/verify-phase4.mjs <memory image path> [--stop-only]");
  process.exit(2);
}

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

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

  const evaluate = async (expression, awaitPromise = true, timeout = 600000) => {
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

  const invoke = (cmd, args) =>
    evaluate(`window.__TAURI_INTERNALS__.invoke(${JSON.stringify(cmd)}, ${JSON.stringify(args)})`);

  return { send, evaluate, invoke, close: () => ws.close() };
}

const imageName = IMAGE.split(/[\\/]/).pop();
const out = {};

async function main() {
  const { send, evaluate, invoke, close } = await connect();

  const list = await invoke("list_cases", undefined);
  const existing = list.find((c) => c.imageName === imageName);
  if (!existing) throw new Error("run the phase 3 verification first: no case for this image");
  const source = await invoke("get_case", { id: existing.id });

  if (!STOP_ONLY) {
    const scanPlugins = [
      "windows.info.Info",
      "windows.pstree.PsTree",
      "windows.cmdline.CmdLine",
      "windows.netscan.NetScan",
    ];
    const t0 = Date.now();
    const detail = await invoke("run_scan", {
      input: {
        caseId: source.record.id,
        plugins: scanPlugins,
        volPath: "",
        symbolsPath: "",
        offline: true,
        parallelism: "off",
      },
    });
    out.scanMs = Date.now() - t0;
    out.caseId = detail.record.id;
    out.status = detail.record.status;
    out.counts = {
      procs: detail.procs.length,
      net: detail.net.length,
      timeline: detail.timeline.length,
    };
    out.depth = {
      max: Math.max(...detail.procs.map((p) => p.depth)),
      topLevel: detail.procs.filter((p) => p.depth === 0).length,
    };
    out.withCmd = detail.procs.filter((p) => p.cmd).length;
    out.runs = detail.runs.map((r) => ({
      plugin: r.plugin,
      ok: r.ok,
      rows: r.rows,
      ms: r.durationMs,
    }));
    out.sample = {
      proc: detail.procs.slice(0, 2),
      net: detail.net.slice(0, 2),
      timeline: detail.timeline.slice(0, 2),
    };

    if (out.counts.procs < 50) throw new Error(`only ${out.counts.procs} processes`);
    if (out.counts.net < 1) throw new Error("no network rows");
    if (out.counts.timeline < 50) throw new Error("timeline looks empty");

    const dir = join(process.cwd(), "screenshots");
    mkdirSync(dir, { recursive: true });
    await evaluate(`location.hash = "#/archive"`);
    await sleep(1000);
    await evaluate(`
      (() => {
        const btn = [...document.querySelectorAll("button")].find((b) => b.textContent.includes("فتح القضية"));
        btn?.click();
        return !!btn;
      })()
    `);
    await sleep(1800);
    const shot = await send("Page.captureScreenshot", { format: "png" });
    writeFileSync(join(dir, "phase4-analysis-real.png"), Buffer.from(shot.result.data, "base64"));
  }

  // Cancellation: timeliner walks the whole image, so 4 s is safely mid-run.
  const stopCase = await invoke("create_case", {
    input: {
      imagePath: source.record.imagePath,
      sha256: source.record.sha256,
      caseDir: "",
      analyst: "stop-test",
      volVersion: source.record.volVersion,
    },
  });
  await evaluate(
    `window.__stopTest = window.__TAURI_INTERNALS__.invoke("run_scan", ${JSON.stringify({
      input: {
        caseId: stopCase.id,
        plugins: ["timeliner.Timeliner", "windows.netscan.NetScan"],
        volPath: "",
        symbolsPath: "",
        offline: true,
        parallelism: "off",
      },
    })})`,
    false,
  );
  await sleep(4000);
  await invoke("stop_scan", undefined);
  let returned = null;
  try {
    returned = await evaluate("window.__stopTest");
  } catch (err) {
    returned = { error: String(err.message) };
  }
  const after = await invoke("get_case", { id: stopCase.id });
  out.stop = {
    status: after.record.status,
    runs: after.runs.map((r) => ({
      plugin: r.plugin,
      ok: r.ok,
      exitCode: r.exitCode,
      error: r.error,
    })),
    cancelled: after.runs.some((r) => r.error === "stopped by user"),
    onlyFirstPlugin: after.runs.length === 1,
    returnedError: returned?.error ?? null,
  };
  if (!out.stop.cancelled) throw new Error("stop did not record a cancelled run");
  if (!out.stop.onlyFirstPlugin) throw new Error("scan continued after stop");

  out.uiStopButton = await evaluate(`
    (() => {
      location.hash = "#/analysis";
      const btn = [...document.querySelectorAll("button")].find((b) => b.textContent.trim() === "إيقاف");
      return btn ? { found: true, disabled: btn.disabled } : { found: false };
    })()
  `);

  console.log(JSON.stringify(out, null, 2));
  close();
}

main().catch((err) => {
  console.error("FAILED:", err.message);
  process.exit(1);
});
