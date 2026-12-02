import { readFileSync } from "node:fs";
import sharp from "sharp";

const svg = readFileSync(new URL("../assets/icon.svg", import.meta.url));

await sharp(svg, { density: 288 })
  .resize(1024, 1024, { fit: "contain", background: { r: 0, g: 0, b: 0, alpha: 0 } })
  .png({ compressionLevel: 9 })
  .toFile(new URL("../app-icon.png", import.meta.url).pathname.replace(/^\/([A-Za-z]:)/, "$1"));

console.log("app-icon.png written (1024x1024, transparent corners)");
