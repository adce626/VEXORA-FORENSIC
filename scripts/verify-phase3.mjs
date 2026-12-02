/**
 * Phase 3 verification against the running desktop app.
 *
 * Start the app with a debugging port, then:
 *   WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS=--remote-debugging-port=9222 \
 *     src-tauri/target/debug/forensic-studio.exe
 *   node scripts/verify-phase3.mjs "C:\path\to\image.mem"
 *
 * It calls exactly the IPC commands the UI calls, then opens the case through
 * the archive button and captures the native window.
 */

import { writeFileSync, mkdirSync } from "node:fs";
import { join } from "node:path";

const PORT = Number(process.env.FS_CDP_PORT ?? 9222);
const IMAGE = process.argv[2];
if (!IMAGE) {
  console.error("usage: node scripts/verify-phase3.mjs <memory image path>");
  process.exit(2);
}

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

async function main() {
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

  const evaluate = async (expression, timeout = 240000) => {
    const res = await send("Runtime.evaluate", {
      expression,
      awaitPromise: true,
      returnByValue: true,
      timeout,
    });
    if (res.result?.exceptionDetails) {
      throw new Error(
        `eval failed: ${res.result.exceptionDetails.exception?.description ?? JSON.stringify(res.result.exceptionDetails)}`,
      );
    }
    return res.result?.result?.value;
  };

  const invoke = (cmd, args) =>
    evaluate(`window.__TAURI_INTERNALS__.invoke(${JSON.stringify(cmd)}, ${JSON.stringify(args)})`);

  const report = {};
  report.probe = await invoke("probe_vol", { configured: "" });

  const started = Date.now();
  report.sha256 = await invoke("hash_image", { path: IMAGE });
  report.hashMs = Date.now() - started;
  if (!/^[0-9a-f]{64}$/.test(report.sha256)) throw new Error("hash is not 64 hex chars");

  report.case = await invoke("create_case", {
    input: {
      imagePath: IMAGE,
      sha256: report.sha256,
      caseDir: "",
      analyst: "phase3-verify",
      volVersion: report.probe?.version ?? null,
    },
  });

  const runStart = Date.now();
  report.detail = await invoke("run_info", {
    input: {
      caseId: report.case.id,
      plugin: "windows.info.Info",
      volPath: "",
      symbolsPath: "",
      offline: true,
      parallelism: "off",
    },
  });
  report.runMs = Date.now() - runStart;

  report.cases = await invoke("list_cases", undefined);
  report.reloaded = await invoke("get_case", { id: report.case.id });

  const info = report.reloaded.info;
  const pick = (k) => info.find((r) => r.key === k)?.value ?? null;
  report.summary = {
    caseId: report.reloaded.record.id,
    status: report.reloaded.record.status,
    osName: report.reloaded.record.osName,
    volVersion: report.reloaded.record.volVersion,
    infoRows: info.length,
    kernelBase: pick("Kernel Base"),
    is64Bit: pick("Is64Bit"),
    symbols: pick("Symbols"),
    runs: report.reloaded.runs.map((r) => ({ plugin: r.plugin, ok: r.ok, rows: r.rows, ms: r.durationMs })),
    auditAt: join(report.reloaded.record.caseDir, "audit.log"),
  };

  // Open the case through the real UI path (archive button → get_case → analysis).
  const dir = join(process.cwd(), "screenshots");
  mkdirSync(dir, { recursive: true });
  await evaluate(`location.hash = "#/archive"`);
  await sleep(1200);
  const archiveShot = await send("Page.captureScreenshot", { format: "png", captureBeyondViewport: false });
  writeFileSync(join(dir, "phase3-archive-real.png"), Buffer.from(archiveShot.result.data, "base64"));

  const clicked = await evaluate(`
    (() => {
      const btn = [...document.querySelectorAll("button")].find((b) => b.textContent.includes("فتح القضية"));
      if (!btn) return "no-button";
      btn.click();
      return "clicked";
    })()
  `);
  await sleep(1800);
  report.uiClick = clicked;
  report.route = await evaluate(`location.hash`);

  const shot = await send("Page.captureScreenshot", { format: "png", captureBeyondViewport: false });
  const file = join(dir, "phase3-analysis-real.png");
  writeFileSync(file, Buffer.from(shot.result.data, "base64"));
  report.screenshot = file;

  console.log(
    `OK case=${report.summary.caseId} sha256=${report.sha256} hashMs=${report.hashMs} ` +
      `info=${report.summary.infoRows} rows os=${report.summary.osName} vol=${report.summary.volVersion} ` +
      `run=${report.summary.runs[0]?.ms}ms route=${report.route} click=${report.uiClick}`,
  );
  console.log(JSON.stringify(report.summary, null, 2));
  ws.close();
}

main().catch((err) => {
  console.error("FAILED:", err.message);
  process.exit(1);
});
