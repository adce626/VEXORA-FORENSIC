# Builds the engine folder that ships inside the app: a private Python 3.12
# (embeddable, no system install needed) plus Volatility 3 and its wheels.
# Run it before `npm run tauri build`; the result is git-ignored.
#
#   powershell -NoProfile -ExecutionPolicy Bypass -File scripts/fetch-engine.ps1
#
# The build refuses to continue if the Python archive, pip, or any wheel does
# not match its pinned SHA-256, and it writes a per-file manifest that the app
# verifies at startup.
param(
    [string]$PyVersion = "3.12.10",
    [string]$Out = (Join-Path $PSScriptRoot "..\engine"),
    [switch]$RebuildManifest,
    [string]$SigningKey = $env:VEXORA_ENGINE_SIGNING_KEY
)

$ErrorActionPreference = "Stop"
$Out = [System.IO.Path]::GetFullPath($Out)
$requirements = Join-Path $PSScriptRoot "engine-requirements.txt"
$manifest = Join-Path $Out "manifest.json"

# SHA-256 of the official embeddable archive per Python version. A version
# without a pin is rejected instead of being downloaded unverified.
$EmbeddedHashes = @{
    "3.12.10" = "4acbed6dd1c744b0376e3b1cf57ce906f9dc9e95e68824584c8099a63025a3c3"
}

# pip is the one tool that installs the engine's wheels, so it cannot install
# itself: the embeddable build has no ensurepip, and get-pip.py is a script that
# changes over time and would arrive unverified. Instead the pinned pip *wheel*
# is downloaded from its immutable files.pythonhosted.org URL and unpacked — a
# wheel is a zip, so nothing from the network is executed.
$PipVersion = "26.3"
$PipHashes = @{
    "26.3" = "f3b60b20ffaadd4415ed7957212a38ac63fa4c5fa375bd0f4a797777940fad13"
}
$PipWheelUrls = @{
    "26.3" = "https://files.pythonhosted.org/packages/07/25/ee8c38ae72d66b844ce8eb9711ba905dba21ca1a8a0c960057c41cd23337/pip-26.3-py3-none-any.whl"
}

function Get-Sha256([string]$Path) {
    (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLower()
}

# pip and any engine start leave __pycache__ behind. The app deletes those caches
# before every run, which fails in a read-only install, so none may ship.
function Remove-BytecodeCaches([string]$Root) {
    Get-ChildItem -LiteralPath $Root -Recurse -Directory -Force -Filter "__pycache__" |
        ForEach-Object { Remove-Item -LiteralPath $_.FullName -Recurse -Force }
}

# Everything shipped under engine/ except the manifest, byte-compiled caches
# and pip metadata churn, so the digest describes stable engine code only.
function Get-ManifestFiles([string]$Root) {
    Get-ChildItem -LiteralPath $Root -Recurse -File -Force |
        Where-Object {
            $rel = $_.FullName.Substring($Root.Length + 1)
            $rel -ne "manifest.json" -and
            $rel -notmatch '(^|\\)__pycache__(\\|$)' -and
            $rel -notlike "*.pyc"
        } |
        Sort-Object FullName |
        ForEach-Object {
            [pscustomobject]@{
                path   = $_.FullName.Substring($Root.Length + 1).Replace('\', '/')
                sha256 = (Get-Sha256 $_.FullName)
                size   = $_.Length
            }
        }
}

function Write-EngineManifest([string]$Root) {
    $files = @(Get-ManifestFiles $Root)
    $lines = ($files | ForEach-Object { "$($_.path):$($_.sha256)" }) -join "`n"
    $tmp = Join-Path $env:TEMP "engine-hash-lines.txt"
    $lines | Set-Content -Path $tmp -Encoding ascii -NoNewline
    $aggregate = Get-Sha256 $tmp
    Remove-Item $tmp -Force -ErrorAction SilentlyContinue

    $py = Join-Path $Root "python\python.exe"
    $packages = if (Test-Path $py) { (& $py -m pip freeze) -join "`n" } else { "" }
    $pyVersion = if (Test-Path $py) { (& $py --version) } else { "" }

    [ordered]@{
        manifest_version = 2
        python_version   = $pyVersion
        packages         = $packages
        engine_sha256    = $aggregate
        files            = $files
        created_utc      = (Get-Date).ToUniversalTime().ToString("o")
    } | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath $manifest -Encoding utf8

    if ([string]::IsNullOrWhiteSpace($SigningKey)) {
        throw "engine signing key required: pass -SigningKey <file> or set VEXORA_ENGINE_SIGNING_KEY (file path or 64 hex chars)"
    }
    $tempKey = $null
    if ($SigningKey.Trim() -match '^[0-9a-fA-F]{64}$') {
        $tempKey = Join-Path $env:TEMP "vexora-engine-signing-key.txt"
        Set-Content -LiteralPath $tempKey -Value $SigningKey.Trim() -Encoding ascii -NoNewline
        $keyPath = $tempKey
    } else {
        $keyPath = [System.IO.Path]::GetFullPath($SigningKey)
        if (-not (Test-Path -LiteralPath $keyPath)) { throw "signing key not found: $keyPath" }
    }
    $verifyManifest = Join-Path $PSScriptRoot "..\verify\Cargo.toml"
    try {
        & cargo run --quiet --manifest-path $verifyManifest --bin sign-engine-manifest -- sign $manifest $keyPath
        if ($LASTEXITCODE -ne 0) { throw "engine manifest signing failed (exit $LASTEXITCODE)" }
    } finally {
        if ($tempKey -and (Test-Path -LiteralPath $tempKey)) { Remove-Item -LiteralPath $tempKey -Force -ErrorAction SilentlyContinue }
    }
    $signed = Get-Content -LiteralPath $manifest -Raw | ConvertFrom-Json
    if (-not $signed.signature -or -not $signed.engine_sha256) { throw "signed manifest is missing signature fields" }
    $aggregate = $signed.engine_sha256

    Write-Host ("manifest: {0} files, aggregate {1}" -f $files.Count, $aggregate)
    return $aggregate
}

# Fails when a listed file is absent, changed, or when an unlisted file was
# added. This is the same comparison the app performs at runtime.
function Test-EngineManifest([string]$Root) {
    if (-not (Test-Path $manifest)) { throw "manifest missing: $manifest" }
    $stored = Get-Content -LiteralPath $manifest -Raw | ConvertFrom-Json
    if (-not $stored.files) { throw "manifest has no file list: $manifest" }

    $onDisk = @{}
    foreach ($f in @(Get-ManifestFiles $Root)) { $onDisk[$f.path] = $f.sha256 }

    $problems = @()
    foreach ($f in $stored.files) {
        if (-not $onDisk.ContainsKey($f.path)) {
            $problems += "missing:$($f.path)"
        } elseif ($onDisk[$f.path] -ne $f.sha256) {
            $problems += "modified:$($f.path)"
        }
        $onDisk.Remove($f.path) | Out-Null
    }
    foreach ($extra in @($onDisk.Keys)) { $problems += "added:$extra" }

    if ($problems.Count -gt 0) {
        throw "engine manifest mismatch: $($problems -join ', ')"
    }
    return $stored.engine_sha256
}

if ($RebuildManifest) {
    if (-not (Test-Path (Join-Path $Out "python\python.exe"))) { throw "no engine at $Out" }
    $hash = Write-EngineManifest $Out
    Test-EngineManifest $Out | Out-Null
    Remove-BytecodeCaches $Out
    Write-Host "manifest rebuilt and verified: $hash"
    exit 0
}

if (Test-Path (Join-Path $Out "python\python.exe")) {
    # A cached engine is only reusable when its files match the manifest and
    # the manifest carries the signed format the app pins. Otherwise an old
    # unsigned cache would silently break the bundled-engine test and every
    # runtime integrity check with a confusing failure far from the cause.
    try {
        $stored = Get-Content -LiteralPath $manifest -Raw -ErrorAction Stop | ConvertFrom-Json
        if ($stored.signature_version -ne 1 -or [string]::IsNullOrWhiteSpace($stored.signature)) {
            throw "manifest is unsigned or predates signature_version 1"
        }
        Test-EngineManifest $Out | Out-Null
    } catch {
        throw "engine already present at $Out but its manifest is not usable: $($_.Exception.Message). Delete engine/ and rebuild, or refresh it deliberately with -RebuildManifest and VEXORA_ENGINE_SIGNING_KEY."
    }
    Remove-BytecodeCaches $Out
    Write-Host "engine already present and manifest verified: $Out"
    Write-Host "run with -RebuildManifest to refresh manifest.json after a change"
    exit 0
}

if (-not $EmbeddedHashes.ContainsKey($PyVersion)) {
    throw "no pinned SHA-256 for Python $PyVersion; add it to EmbeddedHashes deliberately"
}
$expected = $EmbeddedHashes[$PyVersion]
$zip = Join-Path $env:TEMP "python-$PyVersion-embed-amd64.zip"
$url = "https://www.python.org/ftp/python/$PyVersion/python-$PyVersion-embed-amd64.zip"

Write-Host "downloading $url"
Invoke-WebRequest -Uri $url -OutFile $zip
$actual = Get-Sha256 $zip
if ($actual -ne $expected) {
    Remove-Item $zip -Force -ErrorAction SilentlyContinue
    throw "python zip hash mismatch: got $actual, expected $expected. Refusing to extract."
}
Write-Host "python zip sha256 verified: $actual"

New-Item -ItemType Directory -Force -Path (Join-Path $Out "python") | Out-Null
Expand-Archive -LiteralPath $zip -DestinationPath (Join-Path $Out "python") -Force
Remove-Item $zip -Force

# The embeddable build ignores site-packages unless the ._pth file says so.
$pth = Join-Path $Out "python\python$($PyVersion.Split('.')[0])$($PyVersion.Split('.')[1])._pth"
@("python312.zip", ".", "Lib\site-packages", "", "import site") | Set-Content -Path $pth -Encoding ascii

$py = Join-Path $Out "python\python.exe"
$site = Join-Path $Out "python\Lib\site-packages"

# The engine must never import from the analyst's user site-packages.
$env:PYTHONNOUSERSITE = "1"

if (-not (Test-Path (Join-Path $site "pip"))) {
    if (-not $PipHashes.ContainsKey($PipVersion)) {
        throw "no pinned SHA-256 for pip $PipVersion; add it to PipHashes deliberately"
    }
    $pipWheel = Join-Path $env:TEMP "pip-$PipVersion-py3-none-any.whl"
    $pipUrl = $PipWheelUrls[$PipVersion]
    Write-Host "downloading $pipUrl"
    Invoke-WebRequest -Uri $pipUrl -OutFile $pipWheel
    $actual = Get-Sha256 $pipWheel
    if ($actual -ne $PipHashes[$PipVersion]) {
        Remove-Item $pipWheel -Force -ErrorAction SilentlyContinue
        throw "pip wheel hash mismatch: got $actual, expected $($PipHashes[$PipVersion]). Refusing to unpack."
    }
    Write-Host "pip wheel sha256 verified: $actual"
    # Unpacking the wheel installs pip without running any downloaded script.
    # Expand-Archive refuses .whl by extension, so use the zip reader directly.
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    [System.IO.Compression.ZipFile]::ExtractToDirectory($pipWheel, $site)
    Remove-Item $pipWheel -Force
}

# Every wheel is pinned with its SHA-256 in engine-requirements.txt; a changed
# or substituted wheel aborts the install instead of shipping silently.
& $py -m pip install --target $site --upgrade --only-binary :all: `
    --no-warn-script-location --require-hashes -r $requirements
if ($LASTEXITCODE -ne 0) { throw "pip install failed with exit code $LASTEXITCODE" }

# Verify the dependency set is consistent (no missing/conflicting requirements).
& $py -m pip check
if ($LASTEXITCODE -ne 0) { throw "pip check failed with exit code $LASTEXITCODE" }

@'
"""Launcher for the bundled Volatility 3 engine (equivalent to the `vol` console script)."""
import sys

from volatility3.cli import main

if __name__ == "__main__":
    sys.argv[0] = "vol"
    main()
'@ | Set-Content -Path (Join-Path $Out "vol.py") -Encoding utf8

$hash = Write-EngineManifest $Out
Test-EngineManifest $Out | Out-Null

# Capture the banner into a variable: piping into Select-Object -First 1 would
# close the pipe early and make $LASTEXITCODE report a false failure (-1).
$banner = & $py -B (Join-Path $Out "vol.py") -q -h
if ($LASTEXITCODE -ne 0) { throw "the built engine did not start (exit $LASTEXITCODE)" }
Write-Host ($banner | Select-Object -First 1)
Remove-BytecodeCaches $Out
Write-Host "engine ready: $Out (aggregate sha256 $hash)"
