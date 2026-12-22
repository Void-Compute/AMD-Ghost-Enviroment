# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 Christopher Maniut (Void-Compute)

param(
    [Parameter(Mandatory = $true)]
    [string]$Label,

    [string]$SourceDir = "Source Code",
    [string]$OutputRoot = "dist"
)

$ErrorActionPreference = "Stop"

$safeLabel = ($Label -replace '[^A-Za-z0-9._-]', '-').Trim('-')
if (-not $safeLabel) {
    throw "Package label is empty after sanitizing: '$Label'"
}

$exe = Join-Path $SourceDir "target/release/ghost_amd.exe"
if (-not (Test-Path $exe -PathType Leaf)) {
    throw "Missing release binary: $exe"
}

$packageName = "Ghost-$safeLabel-windows-x64"
$packageDir = Join-Path $OutputRoot $packageName
$zipPath = Join-Path $OutputRoot "$packageName.zip"

if (Test-Path $packageDir) {
    Remove-Item $packageDir -Recurse -Force
}
if (Test-Path $zipPath) {
    Remove-Item $zipPath -Force
}
New-Item -ItemType Directory -Force -Path $packageDir | Out-Null

Copy-Item $exe (Join-Path $packageDir "ghost_amd.exe")
foreach ($file in @("README.md", "LICENSE", "CITATION.cff")) {
    if (-not (Test-Path $file -PathType Leaf)) {
        throw "Missing package file: $file"
    }
    Copy-Item $file (Join-Path $packageDir $file)
}

$files = Get-ChildItem $packageDir -File |
    Where-Object { $_.Name -ne "SHA256SUMS.txt" } |
    Sort-Object Name
$lines = foreach ($file in $files) {
    $hash = (Get-FileHash $file.FullName -Algorithm SHA256).Hash.ToLower()
    "$hash  $($file.Name)"
}
$lines | Set-Content (Join-Path $packageDir "SHA256SUMS.txt") -Encoding ascii

Compress-Archive -Path (Join-Path $packageDir "*") -DestinationPath $zipPath -CompressionLevel Optimal
if (-not (Test-Path $zipPath -PathType Leaf)) {
    throw "Release archive was not created: $zipPath"
}

$archiveHash = (Get-FileHash $zipPath -Algorithm SHA256).Hash.ToLower()
$archiveSize = (Get-Item $zipPath).Length
$packageFiles = ((Get-ChildItem $packageDir -File | Sort-Object Name | Select-Object -ExpandProperty Name) -join ", ")

if ($env:GITHUB_STEP_SUMMARY) {
    @(
        "### Release package"
        ""
        "- Package: ``$packageName``"
        "- Archive: ``$packageName.zip`` ($archiveSize bytes)"
        "- SHA-256: ``$archiveHash``"
        "- Contents: $packageFiles"
    ) | Out-File -FilePath $env:GITHUB_STEP_SUMMARY -Append -Encoding utf8
}

Write-Host "Packaged $zipPath ($archiveSize bytes, SHA-256 $archiveHash)"
Write-Host "Contents: $packageFiles"
