<#
  VEXORA — project backup.

  Zips every file Git would track (committed and uncommitted, so work in
  progress is included), writes the archive's SHA-256 next to it, and re-opens
  the archive to confirm every entry survived.

  Deliberately excluded, because both are rebuilt from pinned inputs rather than
  stored:
    engine/        scripts/fetch-engine.ps1 (verified wheels, ~250 MB)
    node_modules/  npm ci
    dist/, target/ build output
    cases/         case data lives outside the repository, under %LOCALAPPDATA%

  Usage:
    powershell -NoProfile -ExecutionPolicy Bypass -File scripts/backup.ps1
    powershell -NoProfile -ExecutionPolicy Bypass -File scripts/backup.ps1 -Destination D:\Backups\VEXORA
    powershell -NoProfile -ExecutionPolicy Bypass -File scripts/backup.ps1 -IncludeEngine

  Restore: expand the archive over a clean clone, then run
    npm ci
    powershell -NoProfile -ExecutionPolicy Bypass -File scripts/fetch-engine.ps1
#>
param(
  [string]$Destination = (Join-Path $env:USERPROFILE "VEXORA-Backups"),
  [switch]$IncludeEngine
)

$ErrorActionPreference = "Stop"
# ZipArchiveMode lives in System.IO.Compression; ZipFile in FileSystem. 5.1 needs both.
Add-Type -AssemblyName System.IO.Compression
Add-Type -AssemblyName System.IO.Compression.FileSystem

$root = Split-Path -Parent $PSScriptRoot
Push-Location $root
try {
  $status = @(git status --porcelain)
  if ($status.Count -gt 0) {
    Write-Host "Note: the working tree has uncommitted changes; they are included in the archive." -ForegroundColor Yellow
  }

  # --cached + --others, minus ignored: committed files and new work, nothing else.
  $relative = @(git ls-files --cached --others --exclude-standard)
  $files = @(
    foreach ($item in $relative) {
      $full = Join-Path $root $item
      if (-not (Test-Path -LiteralPath $full -PathType Leaf)) { continue }
      if (-not $IncludeEngine -and $item -like "engine/*") { continue }
      $full
    }
  )
  if ($files.Count -eq 0) { throw "no files to archive" }

  $head = (git rev-parse --short HEAD).Trim()
  if (@(git status --porcelain).Count -gt 0) { $head = "$head-dirty" }
  $stamp = (Get-Date).ToUniversalTime().ToString("yyyyMMdd-HHmmss")
  $name = "VEXORA-$stamp-$head.zip"

  New-Item -ItemType Directory -Force -Path $Destination | Out-Null
  $archive = Join-Path $Destination $name
  if (Test-Path -LiteralPath $archive) { throw "archive already exists: $archive" }

  $zip = [System.IO.Compression.ZipFile]::Open($archive, [System.IO.Compression.ZipArchiveMode]::Create)
  try {
    foreach ($full in $files) {
      # Normalise separators so the archive restores the same on any platform.
      $entryName = $full.Substring($root.Length).TrimStart('\', '/') -replace '\\', '/'
      [System.IO.Compression.ZipFileExtensions]::CreateEntryFromFile(
        $zip, $full, $entryName, [System.IO.Compression.CompressionLevel]::Optimal
      ) | Out-Null
    }
  } finally {
    $zip.Dispose()
  }

  # Verify by reading the archive back, not by trusting the writer.
  $check = [System.IO.Compression.ZipFile]::OpenRead($archive)
  try {
    $entries = $check.Entries.Count
  } finally {
    $check.Dispose()
  }
  if ($entries -ne $files.Count) {
    throw "archive holds $entries entries but $($files.Count) files were added"
  }

  $hash = (Get-FileHash -LiteralPath $archive -Algorithm SHA256).Hash.ToLowerInvariant()
  $size = (Get-Item -LiteralPath $archive).Length
  "$hash  $name" | Set-Content -LiteralPath "$archive.sha256" -Encoding ascii

  Write-Host ""
  Write-Host "Backup written" -ForegroundColor Green
  Write-Host "  archive  $archive"
  Write-Host "  files    $($files.Count) (verified by re-reading the archive)"
  Write-Host ("  size     {0:N1} MB" -f ($size / 1MB))
  Write-Host "  sha256   $hash"
  Write-Host "  verify   Get-FileHash '$archive' -Algorithm SHA256"
} finally {
  Pop-Location
}
