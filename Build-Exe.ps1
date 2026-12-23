<#
.SYNOPSIS
    Builds the Log Collector EXE from the PowerShell script with PS2EXE.

.DESCRIPTION
    - Picks the LogCollector script in the same folder (the highest version
      if several LogCollector*_v*.ps1 files exist), or the file given in -Source.
    - Reads the version from $ScriptVersion in that script, so the EXE always
      carries the same version as the script.
    - Compiles it with PS2EXE using the project's standard settings
      (GUI application without console, administrator rights, STA, icon).
    - Checks the version of the finished EXE.

    Requires the PS2EXE module (Install-Module ps2exe -Scope CurrentUser).
    Runs in Windows PowerShell 5.1 or PowerShell 7 on Windows.

.PARAMETER Source
    Path of the script to compile. Default: newest LogCollector*.ps1 in this folder.

.PARAMETER OutputDir
    Folder for the EXE. Default: the folder of this build script.

.EXAMPLE
    .\Build-Exe.ps1
    Builds LogCollector_GDPR_v<version>.exe from the newest script in this folder.

.EXAMPLE
    .\Build-Exe.ps1 -WhatIf
    Shows which script and settings would be used, without compiling.
#>
[CmdletBinding(SupportsShouldProcess)]
param(
    [string]$Source = "",
    [string]$OutputDir = ""
)

$ErrorActionPreference = 'Stop'
$baseDir = if ($PSScriptRoot) { $PSScriptRoot } else { (Get-Location).Path }
if (-not $OutputDir) { $OutputDir = $baseDir }

# ---- Find the source script ----
if ($Source) {
    $sourceFile = Get-Item -LiteralPath $Source
}
else {
    $candidates = @(Get-ChildItem -LiteralPath $baseDir -Filter 'LogCollector*.ps1' -File)
    if ($candidates.Count -eq 0) { throw "No LogCollector*.ps1 found in $baseDir" }
    # Sort by the version in the file name (v4.15.0 > v4.9.2), files without a version last
    $sourceFile = $candidates | Sort-Object -Descending -Property @{
        Expression = {
            if ($_.BaseName -match '_v(\d+(?:\.\d+){1,3})$') { [version]$Matches[1] } else { [version]'0.0' }
        }
    } | Select-Object -First 1
}

# ---- Read the version from the script ----
$versionLine = Select-String -LiteralPath $sourceFile.FullName -Pattern "^\s*\`$ScriptVersion\s*=\s*'([^']+)'" | Select-Object -First 1
if (-not $versionLine) { throw "No `$ScriptVersion = '...' found in $($sourceFile.Name)" }
$version = $versionLine.Matches[0].Groups[1].Value

# Warn if the file name carries a different version than the script itself
if ($sourceFile.BaseName -match '_v(\d+(?:\.\d+){1,3})$' -and $Matches[1] -ne $version) {
    Write-Warning "File name says v$($Matches[1]), but `$ScriptVersion is $version. The EXE gets $version."
}

$iconFile   = Join-Path $baseDir 'LogCollector.ico'
$outputFile = Join-Path $OutputDir "LogCollector_GDPR_v$version.exe"

Write-Host "Source : $($sourceFile.FullName)"
Write-Host "Version: $version"
Write-Host "Icon   : $(if (Test-Path -LiteralPath $iconFile) { $iconFile } else { '(none - LogCollector.ico not found)' })"
Write-Host "Output : $outputFile"

if (-not $PSCmdlet.ShouldProcess($outputFile, "Compile $($sourceFile.Name) with PS2EXE")) { return }

# ---- Check PS2EXE ----
if (-not (Get-Module -ListAvailable -Name ps2exe)) {
    throw "The PS2EXE module is not installed. Install it with: Install-Module ps2exe -Scope CurrentUser"
}
Import-Module ps2exe

# ---- Compile ----
$ps2exeArgs = @{
    inputFile    = $sourceFile.FullName
    outputFile   = $outputFile
    noConsole    = $true
    requireAdmin = $true
    STA          = $true
    version      = $version
    product      = 'Log Collector'
    title        = 'Log Collector'
    description  = 'Collects and pseudonymises Windows logs'
    copyright    = 'GPL-3.0'
}
if (Test-Path -LiteralPath $iconFile) { $ps2exeArgs['iconFile'] = $iconFile }

Invoke-ps2exe @ps2exeArgs

# ---- Verify ----
if (-not (Test-Path -LiteralPath $outputFile)) { throw "PS2EXE did not create $outputFile" }
$info = (Get-Item -LiteralPath $outputFile).VersionInfo
# PS2EXE may pad the version to four parts (4.15.0.0)
if ($info.FileVersion -notlike "$version*") {
    Write-Warning "EXE version is $($info.FileVersion), expected $version."
}
Write-Host ""
Write-Host "Done: $outputFile ($([math]::Round((Get-Item -LiteralPath $outputFile).Length / 1KB)) KB, version $($info.FileVersion))" -ForegroundColor Green
