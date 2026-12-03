/**
 * Draws the README's animated banner: a memory grid with a scanning line.
 *
 *   node scripts/make-banner.mjs
 *
 * It writes docs/brand/scan.gif with a hand-written GIF89a/LZW encoder — no
 * image library, no network, so the banner is a build artifact of this repo.
 */

import { mkdirSync, writeFileSync } from "node:fs";
import { join } from "node:path";

const W = 900;
const H = 220;
const FRAMES = 36;
const DELAY = 6; // hundredths of a second → ~2.2 s loop

// A small fixed palette keeps the file tiny.
const PALETTE = [
  [7, 11, 20],
  [10, 16, 30],
  [13, 21, 38],
  [17, 28, 50],
  [24, 38, 66],
  [38, 57, 92],
  [62, 240, 192],
  [120, 255, 220],
  [8, 40, 36],
  [18, 74, 66],
  [255, 255, 255],
  [10, 14, 26],
];

function paletteIndex(r, g, b) {
  let best = 0;
  let bestD = Infinity;
  for (let i = 0; i < PALETTE.length; i++) {
    const [pr, pg, pb] = PALETTE[i];
    const d = (pr - r) ** 2 + (pg - g) ** 2 + (pb - b) ** 2;
    if (d < bestD) {
      bestD = d;
      best = i;
    }
  }
  return best;
}

const OUT = join("docs", "brand");
mkdirSync(OUT, { recursive: true });

function drawFrame(t) {
  const pixels = new Uint8Array(W * H);
  const sweep = (t / FRAMES) * (H + 80) - 40;

  for (let y = 0; y < H; y++) {
    for (let x = 0; x < W; x++) {
      let [r, g, b] = y < H / 2 ? [7, 11, 20] : [10, 16, 30];
      // A faint memory grid, brighter near the sweep.
      const gx = x % 30 === 0;
      const gy = y % 24 === 0;
      const near = Math.max(0, 1 - Math.abs(y - sweep) / 90);
      if (gx || gy) {
        const lift = Math.round(14 + 70 * near);
        r += lift;
        g += lift;
        b += lift + 8;
      }
      // The sweep itself: a mint line with a soft falloff.
      const d = Math.abs(y - sweep);
      if (d < 1.4) {
        r = 120;
        g = 255;
        b = 220;
      } else if (d < 16) {
        const k = (1 - d / 16) ** 2;
        r = Math.round(r + (62 - r) * k);
        g = Math.round(g + (240 - g) * k);
        b = Math.round(b + (192 - b) * k);
      }

      // The lens mark: a ring with a handle, rotating dashes.
      const cx = W / 2;
      const cy = H / 2;
      const dx = x - cx;
      const dy = y - cy;
      const dist = Math.sqrt(dx * dx + dy * dy);
      const angle = Math.atan2(dy, dx);
      const spin = (t / FRAMES) * Math.PI * 2;
      if (Math.abs(dist - 72) < 1.8) {
        const dash = Math.cos(angle * 6 + spin) > -0.2;
        if (dash) {
          r = 62;
          g = 240;
          b = 192;
        }
      }
      if (Math.abs(dist - 58) < 1) {
        r = 18;
        g = 74;
        b = 66;
      }
      // Handle of the magnifier.
      if (x > cx + 48 && x < cx + 84 && Math.abs(y - (cy + (x - cx - 48))) < 2.2) {
        r = 62;
        g = 240;
        b = 192;
      }

      pixels[y * W + x] = paletteIndex(
        Math.min(255, r),
        Math.min(255, g),
        Math.min(255, b),
      );
    }
  }
  return pixels;
}

function lzwEncode(indices, minCodeSize) {
  const clear = 1 << minCodeSize;
  const eoi = clear + 1;
  let codeSize = minCodeSize + 1;
  let next = eoi + 1;
  let dict = new Map();
  const out = [];
  let cur = 0;
  let bits = 0;

  const emit = (code) => {
    cur |= code << bits;
    bits += codeSize;
    while (bits >= 8) {
      out.push(cur & 0xff);
      cur >>= 8;
      bits -= 8;
    }
  };

  emit(clear);
  let prefix = indices[0];
  for (let i = 1; i < indices.length; i++) {
    const k = indices[i];
    const key = prefix * 256 + k;
    const found = dict.get(key);
    if (found !== undefined) {
      prefix = found;
      continue;
    }
    emit(prefix);
    dict.set(key, next);
    next++;
    if (next > 1 << codeSize) {
      if (codeSize < 12) codeSize++;
    }
    if (next > 4095) {
      emit(clear);
      dict = new Map();
      codeSize = minCodeSize + 1;
      next = eoi + 1;
    }
    prefix = k;
  }
  emit(prefix);
  emit(eoi);
  if (bits > 0) out.push(cur & 0xff);
  return out;
}

function subBlocks(bytes) {
  const out = [];
  for (let i = 0; i < bytes.length; i += 255) {
    const chunk = bytes.slice(i, i + 255);
    out.push(chunk.length, ...chunk);
  }
  out.push(0);
  return out;
}

function u16(value) {
  return [value & 0xff, (value >> 8) & 0xff];
}

const bytes = [];
bytes.push(...Buffer.from("GIF89a", "ascii"));
bytes.push(...u16(W), ...u16(H), 0xf4, 0, 0);
for (let i = 0; i < 32; i++) {
  const [r, g, b] = PALETTE[i] ?? [0, 0, 0];
  bytes.push(r, g, b);
}
// Loop forever.
bytes.push(0x21, 0xff, 0x0b, ...Buffer.from("NETSCAPE2.0", "ascii"), 0x03, 0x01, 0x00, 0x00, 0x00);

for (let t = 0; t < FRAMES; t++) {
  const pixels = drawFrame(t);
  bytes.push(0x21, 0xf9, 0x04, 0x04, ...u16(DELAY), 0x00, 0x00);
  bytes.push(0x2c, ...u16(0), ...u16(0), ...u16(W), ...u16(H), 0x00);
  const minCodeSize = 5;
  bytes.push(minCodeSize);
  const encoded = lzwEncode(pixels, minCodeSize);
  bytes.push(...subBlocks(encoded));
}
bytes.push(0x3b);

const path = join(OUT, "scan.gif");
writeFileSync(path, Buffer.from(bytes));
console.log(`wrote ${path} (${(bytes.length / 1024).toFixed(0)} KB, ${FRAMES} frames)`);
