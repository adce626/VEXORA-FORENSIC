/**
 * Captures README screenshots from the running desktop app.
 *
 *   WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS=--remote-debugging-port=9222 \
 *     src-tauri/target/release/forensic-studio.exe
 *   node scripts/readme-shots.mjs
 *
 * It opens the most recent case, visits three pages in Arabic and two in
 * English, and writes them to docs/screenshots/. The language setting is
 * restored when it finishes, so the app is left as it was found.
 */

import { mkdirSync, writeFileSync } from "node:fs";
import { join } from "node:path";

const PORT = Number(process.env.FS_CDP_PORT ?? 9222);
const OUT = join("docs", "screenshots");
const SETTINGS_KEY = "forensic-studio.settings.v1";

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

  const evaluate = async (expression, timeout = 60000) => {
    const res = await send("Runtime.evaluate", {
      expression,
      awaitPromise: true,
      returnByValue: true,
      timeout,
    });
    const details = res.result?.exceptionDetails;
    if (details) throw new Error(details.exception?.description ?? JSON.stringify(details));
    return res.result?.result?.value;
  };

  return {
    send,
    evaluate,
    close: () => ws.close(),
    invoke: (cmd, args) => evaluate(`window.__TAURI_INTERNALS__.invoke(${JSON.stringify(cmd)}, ${JSON.stringify(args ?? null)})`),
  };
}

async function main() {
  mkdirSync(OUT, { recursive: true });
  const { send, evaluate, invoke, close } = await connect();

  const original = await evaluate(`localStorage.getItem(${JSON.stringify(SETTINGS_KEY)})`);
  const langOf = (raw) => {
    try {
      return JSON.parse(raw ?? "{}").lang ?? "ar";
    } catch {
      return "ar";
    }
  };
  const originalLang = langOf(original);

  const setLang = async (lang) => {
    await evaluate(`(() => {
      const key = ${JSON.stringify(SETTINGS_KEY)};
      const current = JSON.parse(localStorage.getItem(key) ?? "{}");
      localStorage.setItem(key, JSON.stringify({ ...current, lang: ${JSON.stringify(lang)} }));
      location.reload();
    })()`);
    await sleep(3500);
  };

  const go = async (route) => {
    await evaluate(`location.hash = ${JSON.stringify(`#/${route}`)}`);
    await sleep(1800);
  };

  const shot = async (name) => {
    const res = await send("Page.captureScreenshot", { format: "png" });
    const data = res.result?.data;
    if (!data) throw new Error(`screenshot failed for ${name}`);
    writeFileSync(join(OUT, `${name}.png`), Buffer.from(data, "base64"));
    console.log(`wrote docs/screenshots/${name}.png`);
  };

  const cases = await invoke("list_cases");
  if (!cases.length) throw new Error("no cases on this machine to photograph");

  for (const lang of ["ar", "en"]) {
    await setLang(lang);
    // Intake and the plugin library need no open case, so they come first.
    await go("main");
    await shot(`main-${lang}`);
    await go("plugins");
    await shot(`plugins-${lang}`);
    await go("archive");
    // The newest case is the first card; opening it selects it for every page.
    const opened = await evaluate(`(() => {
      const button = [...document.querySelectorAll("button")].find((b) =>
        /فتح|open/i.test(b.textContent ?? "")
      );
      if (!button) return false;
      button.click();
      return true;
    })()`);
    if (!opened) throw new Error(`no case card to open in ${lang}`);
    await sleep(2500);

    await go("analysis");
    await shot(`analysis-${lang}`);
    await go("questions");
    await shot(`questions-${lang}`);
    await go("reports");
    await shot(`reports-${lang}`);
  }

  await evaluate(`(() => {
    const key = ${JSON.stringify(SETTINGS_KEY)};
    const raw = ${JSON.stringify(original)};
    if (raw === null) localStorage.removeItem(key);
    else localStorage.setItem(key, raw);
    location.reload();
  })()`);
  await sleep(1500);
  console.log(`restored language: ${originalLang}`);
  close();
}

main().catch((err) => {
  console.error(err.message ?? err);
  process.exit(1);
});
