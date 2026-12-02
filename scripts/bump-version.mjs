/**
 * Bumps the app version everywhere it is written down, so a build never ships
 * the previous number.
 *
 *   node scripts/bump-version.mjs patch     # 2.0.0 → 2.0.1
 *   node scripts/bump-version.mjs minor     # 2.0.0 → 2.1.0
 *   node scripts/bump-version.mjs major     # 2.0.0 → 3.0.0
 *   node scripts/bump-version.mjs 2.4.1     # exact version
 *
 * Files kept in step: package.json (also read by the UI), src-tauri/Cargo.toml,
 * src-tauri/Cargo.lock, package-lock.json (npm ci compares it) and
 * src-tauri/tauri.conf.json (bundle + window version), plus the README badge.
 */

import { readFileSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const wanted = process.argv[2];

function nextVersion(current, request) {
  if (/^\d+\.\d+\.\d+$/.test(request)) return request;
  const [major, minor, patch] = current.split(".").map(Number);
  if (request === "major") return `${major + 1}.0.0`;
  if (request === "minor") return `${major}.${minor + 1}.0`;
  if (request === "patch") return `${major}.${minor}.${patch + 1}`;
  return null;
}

/** Applies `transform` to a file and fails loudly when the version was not found. */
function rewrite(relative, transform) {
  const path = join(root, relative);
  const text = readFileSync(path, "utf8");
  const updated = transform(text);
  if (updated === text) throw new Error(`no version field to update in ${relative}`);
  writeFileSync(path, updated);
  return relative;
}

const pkgPath = join(root, "package.json");
const current = JSON.parse(readFileSync(pkgPath, "utf8")).version;
if (!wanted) {
  console.error(`usage: node scripts/bump-version.mjs <patch|minor|major|x.y.z>\ncurrent: ${current}`);
  process.exit(2);
}
const next = nextVersion(current, wanted);
if (!next) {
  console.error(`invalid request: ${wanted}`);
  process.exit(2);
}
if (next === current) {
  console.error(`already at ${current}`);
  process.exit(1);
}

const changed = [
  rewrite("package.json", (text) => text.replace(`"version": "${current}"`, `"version": "${next}"`)),
  // The first `version =` line is the [package] one; deps are inline tables.
  rewrite(join("src-tauri", "Cargo.toml"), (text) =>
    text.replace(/^version = "[^"]+"$/m, `version = "${next}"`),
  ),
  rewrite(join("src-tauri", "Cargo.lock"), (text) =>
    text.replace(/(name = "forensic-studio"\nversion = ")[^"]+(")/, `$1${next}$2`),
  ),
  // `npm ci` compares the lock with package.json, so both copies must move.
  rewrite("package-lock.json", (text) =>
    text.replace(/("name": "forensic-studio",\s*"version": ")[^"]+(")/g, `$1${next}$2`),
  ),
  rewrite(join("src-tauri", "tauri.conf.json"), (text) =>
    text.replace(`"version": "${current}"`, `"version": "${next}"`),
  ),
  // The README badge is the version a reader sees first; it must move too.
  rewrite("README.md", (text) => text.replace(`badge/version-${current}-`, `badge/version-${next}-`)),
];

console.log(`${current} → ${next}`);
for (const file of changed) console.log(`  updated ${file}`);
console.log("Rebuild to bake the new number into the window title and reports.");
