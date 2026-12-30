# Dependency audit review (2026-12-19)

Run from `src-tauri`:

```powershell
cargo audit
```

## Fixed in this pass

- `pin-project-lite` 0.2.18 -> 0.2.19 (was yanked)
- `serde`, `serde_core`, `serde_derive` 1.0.229 -> 1.0.230 (were yanked)
- `sha2` 0.11.2 -> 0.11.3 (was yanked; the direct 0.10.9 dependency is unchanged)
- `chrono` 0.4.45 -> 0.4.46 (latest compatible)

## Verifier (2026-12-30)

`verify/` has its own `Cargo.lock`, which CI did not audit until now. Fixed there:

- `serde_json` 1.0.154 -> 1.0.157 (RUSTSEC-2026-0649, RUSTSEC-2026-0650, RUSTSEC-2026-0659)
- `curve25519-dalek` 4.1.3 -> 4.1.4 (RUSTSEC-2026-0620)
- `serde`, `serde_core`, `serde_derive` 1.0.229 -> 1.0.230 (were yanked)

No advisory is ignored for the verifier.

## Accepted transitive advisories

These are ignored in `src-tauri/.cargo/audit.toml`. None has a fixed upgrade
available without moving off the current Tauri 2 / GTK 0.18 stack.

| Advisory | Crate | Kind | Path | Why accepted |
|:--|:--|:--|:--|:--|
| RUSTSEC-2026-0543 | chrono | unmaintained | tauri-utils -> serde_with -> chrono | No fixed upgrade; only build/utility dependency of Tauri, not used by VEXORA code. Re-evaluate on Tauri upgrades. |
| RUSTSEC-2024-0370 | proc-macro-error | unmaintained | gtk 0.18 -> glib-macros -> proc-macro-error | Linux/GTK-only build dependency; no fixed upgrade in gtk 0.18. Re-evaluate when Tauri moves to gtk 0.20+. |
| RUSTSEC-2024-0429 | glib | unsound | gtk 0.18 -> glib 0.18 | Linux/GTK-only runtime stack; not compiled on Windows. No fixed upgrade in gtk 0.18. |

Vulnerabilities (not warnings) still fail `cargo audit`, and yanked crates are
not ignored so a new yank is visible in CI output.
