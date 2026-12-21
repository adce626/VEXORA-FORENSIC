// Generate a Tauri updater `latest.json` manifest for a GitHub Release.
//
// Usage:
//   node scripts/make-update-manifest.mjs <version> <installer.exe> <signature.sig> <out.json>
//
// The installer and its .sig must already exist (signed via `tauri signer sign`
// or `tauri build` with TAURI_SIGNING_PRIVATE_KEY set). The manifest is uploaded
// to the release as `latest.json` alongside the installer and .sig.
import { readFileSync, writeFileSync } from "node:fs";
import { basename } from "node:path";

const [version, installer, sigPath, out] = process.argv.slice(2);
if (!version || !installer || !sigPath || !out) {
  console.error("usage: make-update-manifest.mjs <version> <installer> <sig> <out>");
  process.exit(1);
}

const signature = readFileSync(sigPath, "utf8").trim();
// CI runs on Windows and passes a full path with backslashes; basename()
// normalises both separators so the download URL never embeds a local path.
const installerName = basename(installer);
const manifest = {
  version,
  notes: `VEXORA ${version}`,
  pub_date: new Date().toISOString(),
  platforms: {
    "windows-x86_64": {
      signature,
      url: `https://github.com/adce626/VEXORA-FORENSIC/releases/latest/download/${installerName}`,
    },
  },
};
writeFileSync(out, JSON.stringify(manifest, null, 2) + "\n");
console.log("wrote", out);
