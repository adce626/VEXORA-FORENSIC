import { readFileSync } from "node:fs";
import sharp from "sharp";

const svg = readFileSync(new URL("../assets/icon.svg", import.meta.url));
// One-colour mark for places that must not carry brand colour (taskbar, tray,
// print). White on transparent so the shell can tint it.
const mono = Buffer.from(
  readFileSync(new URL("../assets/icon-mono.svg", import.meta.url), "utf8").replaceAll("currentColor", "#FFFFFF"),
);

const out = (name) => new URL(`../${name}`, import.meta.url).pathname.replace(/^\/([A-Za-z]:)/, "$1");
const clear = { r: 0, g: 0, b: 0, alpha: 0 };

async function render(source, name) {
  await sharp(source, { density: 288 })
    .resize(1024, 1024, { fit: "contain", background: clear })
    .png({ compressionLevel: 9 })
    .toFile(out(name));
}

await render(svg, "app-icon.png");
await render(mono, "app-icon-mono.png");

console.log("app-icon.png and app-icon-mono.png written (1024x1024, transparent corners)");
