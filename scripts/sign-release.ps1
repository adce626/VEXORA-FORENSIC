<#
.SYNOPSIS
  Signs the VEXORA installers (NSIS and MSI) with Authenticode (signtool).

.DESCRIPTION
  Looks for a code-signing certificate in this priority order:
    1. $env:WINDOWS_CERTIFICATE (base64-encoded PFX) + $env:WINDOWS_CERTIFICATE_PASSWORD
    2. $env:WINDOWS_CERTIFICATE_PATH (path to a .pfx) + $env:WINDOWS_CERTIFICATE_PASSWORD

  If no certificate is available the script prints a warning and exits 0, so CI
  runs without signing secrets still succeed (unsigned build).

  The timestamp server defaults to DigiCert; override with $env:TIMESTAMP_URL.

  Usage:
    powershell -NoProfile -ExecutionPolicy Bypass -File scripts/sign-release.ps1
    powershell ... -Installer src-tauri/target/release/bundle/nsis/VEXORA_2.1.0_x64-setup.exe
#>
param(
  [string]$Installer = ""
)

$ErrorActionPreference = "Stop"

if (-not $Installer) {
  $candidates = Get-ChildItem -Path "src-tauri/target/release/bundle/nsis" -Filter "*-setup.exe" -ErrorAction SilentlyContinue
  if (-not $candidates) { throw "no installer found under src-tauri/target/release/bundle/nsis" }
  $Installer = $candidates | Sort-Object LastWriteTime -Descending | Select-Object -First 1 -ExpandProperty FullName
}

if (-not (Test-Path $Installer)) { throw "installer not found: $Installer" }

$signtool = Get-Command signtool.exe -ErrorAction SilentlyContinue
if (-not $signtool) {
  # Windows SDK default install location
  $sdk = Get-ChildItem "C:\Program Files (x86)\Windows Kits\10\bin" -Recurse -Filter signtool.exe -ErrorAction SilentlyContinue |
         Sort-Object FullName -Descending | Select-Object -First 1
  if ($sdk) { $signtool = $sdk.FullName } else { $signtool = $null }
}
if (-not $signtool) {
  Write-Warning "signtool.exe not found; cannot sign. Install Windows SDK."
  exit 0
}

$certPath = $null
$cleanup = $false
if ($env:WINDOWS_CERTIFICATE) {
  $bytes = [Convert]::FromBase64String($env:WINDOWS_CERTIFICATE)
  $certPath = Join-Path $env:TEMP "vexora-signing.pfx"
  [IO.File]::WriteAllBytes($certPath, $bytes)
  $cleanup = $true
} elseif ($env:WINDOWS_CERTIFICATE_PATH) {
  $certPath = $env:WINDOWS_CERTIFICATE_PATH
} else {
  Write-Warning "No signing certificate provided (WINDOWS_CERTIFICATE / WINDOWS_CERTIFICATE_PATH). Building unsigned."
  exit 0
}

if (-not $env:WINDOWS_CERTIFICATE_PASSWORD) {
  Write-Warning "WINDOWS_CERTIFICATE_PASSWORD not set; cannot sign."
  if ($cleanup -and $certPath) { Remove-Item $certPath -Force -ErrorAction SilentlyContinue }
  exit 0
}

$ts = if ($env:TIMESTAMP_URL) { $env:TIMESTAMP_URL } else { "http://timestamp.digicert.com" }

Write-Host "Signing $Installer"
& $signtool sign /f $certPath /p $env:WINDOWS_CERTIFICATE_PASSWORD /tr $ts /td sha256 /fd sha256 $Installer
if ($LASTEXITCODE -ne 0) {
  if ($cleanup -and $certPath) { Remove-Item $certPath -Force -ErrorAction SilentlyContinue }
  throw "signtool failed with exit code $LASTEXITCODE"
}

Write-Host "Verifying signature"
& $signtool verify /pa $Installer
if ($LASTEXITCODE -ne 0) {
  if ($cleanup -and $certPath) { Remove-Item $certPath -Force -ErrorAction SilentlyContinue }
  throw "signature verification failed"
}

$msi = Get-ChildItem -Path "src-tauri/target/release/bundle/msi" -Filter "*.msi" -ErrorAction SilentlyContinue |
       Sort-Object LastWriteTime -Descending | Select-Object -First 1
if ($msi) {
  Write-Host "Signing $($msi.FullName)"
  & $signtool sign /f $certPath /p $env:WINDOWS_CERTIFICATE_PASSWORD /tr $ts /td sha256 /fd sha256 $msi.FullName
  if ($LASTEXITCODE -ne 0) {
    if ($cleanup -and $certPath) { Remove-Item $certPath -Force -ErrorAction SilentlyContinue }
    throw "signtool failed on the MSI with exit code $LASTEXITCODE"
  }
  Write-Host "Verifying MSI signature"
  & $signtool verify /pa $msi.FullName
  if ($LASTEXITCODE -ne 0) {
    if ($cleanup -and $certPath) { Remove-Item $certPath -Force -ErrorAction SilentlyContinue }
    throw "MSI signature verification failed"
  }
  Write-Host "Signed and verified: $($msi.FullName)"
} else {
  Write-Warning "No MSI under src-tauri/target/release/bundle/msi; the NSIS installer was signed only."
}

if ($cleanup -and $certPath) { Remove-Item $certPath -Force -ErrorAction SilentlyContinue }
Write-Host "Signed and verified: $Installer"