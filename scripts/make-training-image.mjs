// Build a small, legal training image for the Memory search page.
//
// It is not a Windows memory image: Volatility plugins will not run on it.
// It only contains text in ASCII, UTF-16LE and UTF-8 so the keyword scanner
// can be practised without handling real evidence.
import { createHash } from "node:crypto";
import { mkdirSync, writeFileSync } from "node:fs";

const SIZE = 4 * 1024 * 1024;
const buf = Buffer.alloc(SIZE, 0);

// Deterministic binary noise, so every run produces the same file.
let seed = 0x12_34_56_78;
for (let i = 0; i < SIZE; i += 1) {
  seed = (Math.imul(seed, 1_664_525) + 1_013_904_223) >>> 0;
  buf[i] = seed & 0xff;
}

const put = (offset, text, encoding = "utf8") => {
  const bytes = Buffer.from(text, encoding);
  if (offset + bytes.length > SIZE) throw new Error(`text does not fit at ${offset}`);
  bytes.copy(buf, offset);
};

// A few plausible strings for context.
put(0x1000, "Windows 11 Pro 26200.1");
put(0x1200, "C:\\Windows\\System32\\notepad.exe");
put(0x1400, "powershell.exe -NoProfile -EncodedCommand SQBFAFgA");
put(0x1600, "10.10.14.7:443 -> 185.220.101.4:8443");
put(0x1800, "Analyst note: the next token looks like a flag{not_this_one}");

// The actual training tokens.
put(0x2000, "flag{training_ascii_flag}");
put(0x2200, "CTF{memory_search_demo_2026}");
put(0x2400, "THM{word_boundary_check}");
put(0x2600, "HTB{utf16_training_flag}", "utf16le");
put(0x2800, "picoCTF{عربي_تدريب}", "utf8");
put(0x2a00, "flag{utf16_ascii_mix_عربي}", "utf16le");

// Decoys: the word appears, but it is not a complete flag token.
put(0x3000, "flag is a normal English word here.");
put(0x3200, "the string flagx{not_a_flag} must not match");
put(0x3400, "ctfe is not ctf");

mkdirSync("dist", { recursive: true });
const out = "dist/training-memory.mem";
writeFileSync(out, buf);
const sha256 = createHash("sha256").update(buf).digest("hex");
console.log(`wrote ${out}`);
console.log(`bytes  ${SIZE}`);
console.log(`sha256 ${sha256}`);
console.log("use keywords: flag, ctf, htb, picoctf, thm");
