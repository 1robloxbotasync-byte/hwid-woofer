# Builds, hashes and writes manifest.json for the auto-updater.
# Usage:  .\tools\publish.ps1 -Version 1.1.0 -BaseUrl https://your.host/robrun/
param(
    [Parameter(Mandatory = $true)][string]$Version,
    [string]$BaseUrl = "https://github.com/1robloxbotasync-byte/hwid-woofer/releases/download/",
    [string]$Tag = "",
    [string]$Notes = "",
    [string]$ManifestOut = ""
)

if (-not $Tag) { $Tag = 'v' + $Version }

$root = Split-Path -Parent $PSScriptRoot
Set-Location $root

# 1. stamp the version
$vh = Join-Path $root 'src\version.h'
$lines = @('#pragma once', ('#define ROBRUN_VERSION "' + $Version + '"'))
Set-Content -Path $vh -Value $lines -Encoding ASCII

# 2. build
$cmake = 'C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\Common7\IDE\CommonExtensions\Microsoft\CMake\CMake\bin\cmake.exe'
& $cmake --build build_cpp --config Release | Out-Null
if ($LASTEXITCODE -ne 0) { throw 'build failed' }

# 3. stage + hash
$stage = Join-Path $root ('release\' + $Version)
New-Item -ItemType Directory -Force -Path $stage | Out-Null

$names = @('robruncheat.exe', 'probe.dll')
$files = @()
foreach ($n in $names) {
    $src = Join-Path $root ('build_cpp\Release\' + $n)
    Copy-Item $src $stage -Force
    $h = (Get-FileHash -Algorithm SHA256 -Path $src).Hash.ToLower()
    $files += [pscustomobject]@{ name = $n; url = ($BaseUrl + $Tag + '/' + $n); sha256 = $h }
}

# 4. manifest
$manifest = [pscustomobject]@{
    version = $Version
    notes   = $Notes
    files   = $files
}
$json = $manifest | ConvertTo-Json -Depth 4
$json | Set-Content -Path (Join-Path $stage 'manifest.json') -Encoding ASCII
if ($ManifestOut -ne "") { $json | Set-Content -Path $ManifestOut -Encoding ASCII; Write-Output ('manifest copy: ' + $ManifestOut) }

Write-Output ('staged: ' + $stage)
Get-ChildItem $stage | Select-Object Name, Length | Format-Table -AutoSize
