# VEXORA-FORENSIC

FORENSIC INTELLIGENCE STUDIO — offline Windows memory forensics on Volatility 3.

## Build

```bash
npm install
powershell -NoProfile -ExecutionPolicy Bypass -File scripts/fetch-engine.ps1   # bundled engine (not in Git)
npm run dev          # UI only
npm run tauri build  # desktop application
npm run bump patch   # new version in every file that records it
```
