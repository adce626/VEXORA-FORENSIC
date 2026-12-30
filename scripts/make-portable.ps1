# Build a portable (no-installer) Windows package for VEXORA.
#
# Usage:
#   powershell -NoProfile -ExecutionPolicy Bypass -File scripts\make-portable.ps1
#   powershell -NoProfile -ExecutionPolicy Bypass -File scripts\make-portable.ps1 -SkipBuild
#
# Output:
#   dist\VEXORA-<version>-windows-x64-portable\      run VEXORA.exe from this folder
#   dist\VEXORA-<version>-windows-x64-portable.zip   copy this to an air-gapped machine
#
# Portable = one folder holding VEXORA.exe next to WebView2Loader.dll, engine\ (the
# bundled Volatility engine) and legal\. There is no installer, no registry entry
# and no uninstaller:
# deleting the folder removes the application. Cases and the case database live in
# %LOCALAPPDATA%\studio.forensic.app and are never written next to the executable,
# so the folder may sit on read-only media.
param(
    [switch]$SkipBuild,
    [string]$OutDir = "dist"
)

$ErrorActionPreference = "Stop"
$root = Split-Path $PSScriptRoot -Parent
Set-Location $root

if (-not $SkipBuild) {
    if (-not (Test-Path "engine/vol.py")) {
        throw "engine/ is missing. Run scripts/fetch-engine.ps1 first."
    }
    Write-Host "-- Building the release binary (no installer)..." -ForegroundColor Cyan
    npm run tauri build -- --no-bundle
    if ($LASTEXITCODE -ne 0) { throw "tauri build --no-bundle failed." }
}

$release = "src-tauri/target/release"
$exe = Join-Path $release "VEXORA.exe"
if (-not (Test-Path $exe)) {
    throw "release binary not found: $exe (build without -SkipBuild first)."
}

$version = (Get-Content "package.json" -Raw | ConvertFrom-Json).version
$name = "VEXORA-$version-windows-x64-portable"
$stage = Join-Path $OutDir $name

if (Test-Path $stage) { Remove-Item $stage -Recurse -Force }
New-Item -ItemType Directory -Path $stage -Force | Out-Null

Write-Host "-- Staging $stage ..." -ForegroundColor Cyan
# The bundler renames the cargo binary to the product name; do the same here so
# the portable build and the installers run the same executable name.
Copy-Item -Path $exe -Destination (Join-Path $stage "VEXORA.exe") -Force
# The GNU toolchain links WebView2Loader.dll dynamically; without it VEXORA.exe
# aborts at startup with "WebView2Loader.dll was not found" on a clean machine.
$webviewLoader = Join-Path $release "WebView2Loader.dll"
if (-not (Test-Path -LiteralPath $webviewLoader)) {
    throw "WebView2Loader.dll not found at $webviewLoader (build without -SkipBuild first)."
}
Copy-Item -Path $webviewLoader -Destination (Join-Path $stage "WebView2Loader.dll") -Force
Copy-Item -Path "engine" -Destination (Join-Path $stage "engine") -Recurse -Force
# The portable folder may sit on read-only media, where the app could not delete
# Python caches before a run and would refuse the engine.
Get-ChildItem -LiteralPath (Join-Path $stage "engine") -Recurse -Directory -Force -Filter "__pycache__" |
    ForEach-Object { Remove-Item -LiteralPath $_.FullName -Recurse -Force }
Copy-Item -Path "legal" -Destination (Join-Path $stage "legal") -Recurse -Force
if (Test-Path "LICENSE") { Copy-Item -Path "LICENSE" -Destination $stage -Force }

if (-not (Test-Path (Join-Path $stage "VEXORA.exe"))) {
    throw "VEXORA.exe was not staged."
}
if (-not (Test-Path (Join-Path $stage "WebView2Loader.dll"))) {
    throw "WebView2Loader.dll was not staged."
}
# Optional Authenticode signing of the portable exe (mirrors sign-release.ps1).
$signtool = Get-Command signtool.exe -ErrorAction SilentlyContinue
if (-not $signtool) {
    $sdk = Get-ChildItem "C:\Program Files (x86)\Windows Kits\10\bin" -Recurse -Filter signtool.exe -ErrorAction SilentlyContinue | Sort-Object FullName -Descending | Select-Object -First 1
    if ($sdk) { $signtool = $sdk.FullName }
}
if ($env:WINDOWS_CERTIFICATE -and $signtool) {
    $certPath = Join-Path $env:TEMP "vexora-portable.pfx"
    [IO.File]::WriteAllBytes($certPath, [Convert]::FromBase64String($env:WINDOWS_CERTIFICATE))
    $ts = if ($env:TIMESTAMP_URL) { $env:TIMESTAMP_URL } else { "http://timestamp.digicert.com" }
    & $signtool sign /f $certPath /p $env:WINDOWS_CERTIFICATE_PASSWORD /tr $ts /td sha256 /fd sha256 (Join-Path $stage "VEXORA.exe")
    Remove-Item $certPath -Force -ErrorAction SilentlyContinue
    Write-Host "Signed portable VEXORA.exe"
} elseif ($env:WINDOWS_CERTIFICATE) {
    Write-Warning "signtool.exe not found; portable left unsigned."
}
if (-not (Test-Path (Join-Path $stage "engine/python/python.exe"))) {
    throw "the bundled engine was not staged (engine/python/python.exe missing)."
}

$zip = Join-Path $OutDir "$name.zip"
if (Test-Path $zip) { Remove-Item $zip -Force }
Write-Host "-- Compressing $zip ..." -ForegroundColor Cyan
Compress-Archive -Path $stage -DestinationPath $zip -CompressionLevel Optimal

$size = [math]::Round((Get-Item $zip).Length / 1MB, 1)
Write-Host "Portable folder: $stage" -ForegroundColor Green
Write-Host "Portable zip:    $zip ($size MB)" -ForegroundColor Green
Write-Host "No installer: run VEXORA.exe from the folder; delete the folder to remove it."
