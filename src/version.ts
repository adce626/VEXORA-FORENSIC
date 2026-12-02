// The product identity shown in the UI. The version is read from package.json,
// which `scripts/bump-version.mjs` keeps in step with Cargo.toml, tauri.conf.json
// and Cargo.lock, so every build reports the number it was built with.
import pkg from "../package.json";

export const APP_NAME = "VEXORA";
export const APP_TAGLINE = "FORENSIC INTELLIGENCE STUDIO";
export const APP_VERSION = pkg.version;
