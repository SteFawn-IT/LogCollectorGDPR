<#
.SYNOPSIS
    Log Collector - collects event logs, WER files (Windows Error Reports)
    and extended system diagnostics from Windows 11 PCs.
    In addition, a pseudonymised copy of the logs is created for cloud processing.

.DESCRIPTION
    Collects filtered Windows event logs (Application, Security, Setup,
    System), WER files and a wide range of system diagnostics (operating
    system, applications, drivers, graphics, network, power, system,
    security, storage, USB, registry export of HKLM\HARDWARE, SOFTWARE and
    SYSTEM - without SECURITY and SAM) from a defined time range, wherever
    time filtering is reasonably possible.

    Every run creates ONE ZIP file <PC>_<timestamp>.zip containing:
    - Folder Original: unchanged original data in all original formats
    - Folder Pseudo:   pseudonymised copy
    - <PC>_<timestamp>_TranslationTable.md in the root (Markdown; contains
      plain-text data and reverses the pseudonymisation - share only the
      Pseudo folder)
    Two-stage pseudonymisation:
    1. Inventory from system sources: computer, domains, IPs, users and full
       names (local accounts, profiles, Microsoft/Entra accounts, Security
       log), serial numbers (BIOS, board, disk, RAM, battery, monitor, all
       PnP devices such as USB sticks, smartphones, printers, sensors),
       machine ID/GUID/UUID, BitLocker IDs, product ID, MACs (adapters,
       Bluetooth devices, gateways), Wi-Fi/network names and DNS suffixes.
    2. Pattern search across all pseudo files: SIDs, MAC/BSSID/DUID, private
       IPv4 (10/8, 172.16/12, 192.168/16, 169.254/16), machine IDs.
    Pseudonyms: COMPUTER-001, DOMAIN-001, USER-001, NAME-001, WLAN-001,
    SERIAL-001, PRODUCTID-001, S-1-5-21-0-0-1-<RID>, MAC 02-00-00-00-00-01,
    GUID 00000000-0000-0000-0000-000000000001, IPv4 from 192.0.2.x, IPv6 from
    2001:db8::x.
    - A leak check then looks for remaining fragments inside longer words
      (e.g. "Jonathan" for the shortened profile name "jonat") and
      pseudonymises them as well.
    - Event logs and tabular data as CSV, free-text output as Markdown,
      HTML reports and text logs in their original format (text replaced only).
    - MsInfo32 (.nfo) is parsed and converted to Markdown, event logs (.evtx)
      to CSV.
    - Not included: memory dumps, HKLM export, Wi-Fi report, binary files.

    In GUI mode the collection runs in a separate PowerShell runspace in the
    background, so the window stays responsive. The Cancel button stops
    everything immediately: running collection tools are terminated, the
    collection is stopped and temporary data is removed.

.PARAMETER TimeRange
    Time range of the logs: 12h, 24h, 7d, 30d, all

.PARAMETER Target
    Target path for the ZIP file

.PARAMETER Scope
    full = complete collection (default), small = event logs and WER only

.PARAMETER Ticket
    Optional prefix for the ZIP file name (max. 10 characters)

.EXAMPLE
    .\LogCollector_GDPR_v4.15.0.ps1
    Starts the GUI.

.EXAMPLE
    .\LogCollector_GDPR_v4.15.0.ps1 -TimeRange 24h -Target "C:\Logs"
    CLI mode: collects logs of the last 24 hours and saves them to C:\Logs.

.EXAMPLE
    .\LogCollector_GDPR_v4.15.0.ps1 -TimeRange 7d -Scope small -Ticket T262234 -Target "\\Server\Share\Logs"
    CLI mode: event logs and WER of the last 7 days, saved to a network share.

.EXAMPLE
    .\LogCollector_GDPR_v4.15.0.ps1 -TimeRange all -Target "C:\Logs"
    CLI mode: collects all available logs without a time filter.

.NOTES
    IMPORTANT: Before using the pseudonymised data with cloud services,
    always review the leak check in the translation table (Markdown file in
    the root of the ZIP, section "Leak check").

    Author:   SteFawnIT, ClaudeAI
    Version:  4.15.0
    Requires: Windows 11 x64, Administrator
#>
[CmdletBinding()]
param(
    [ValidateSet("12h","24h","7d","30d","all")]
    [string]$TimeRange = "",

    [string]$Target = "",

    [ValidateSet("full","small")]
    [string]$Scope = "full",

    [string]$Ticket = ""
)

Set-ExecutionPolicy -ExecutionPolicy Bypass -Scope Process -Force

# ============================================================
# HiDPI support (compatible with PowerShell 5.1)
# ============================================================

Add-Type -AssemblyName System.Windows.Forms
Add-Type -AssemblyName System.Drawing

if (-not ("DpiHelper" -as [type])) {
    Add-Type @'
using System;
using System.Runtime.InteropServices;
public class DpiHelper {
    [DllImport("shcore.dll")]
    public static extern int SetProcessDpiAwareness(int value);
    [DllImport("user32.dll")]
    public static extern bool SetProcessDPIAware();
}
'@
}
# Per-monitor DPI aware (value 2) via shcore.dll; fallback to user32.
# Must run BEFORE any window exists - fails in the ISE (a window is already
# active there), hence try/catch. Real test only outside the ISE.
try {
    [void][DpiHelper]::SetProcessDpiAwareness(2)
}
catch {
    try { [void][DpiHelper]::SetProcessDPIAware() } catch { }
}

# ============================================================
# UAC elevation
# ============================================================

if (-not ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    $argList = "-ExecutionPolicy Bypass -File `"$PSCommandPath`""
    if ($TimeRange)        { $argList += " -TimeRange $TimeRange" }
    if ($Target)           { $argList += " -Target `"$Target`"" }
    if ($Scope)            { $argList += " -Scope $Scope" }
    if ($Ticket)           { $argList += " -Ticket `"$Ticket`"" }
    Start-Process powershell -Verb RunAs -ArgumentList $argList
    exit
}

# Version and authors (window title and About window).
# When the version changes, also update the value in the header comment (.NOTES).
$ScriptVersion = '4.15.0'
$ScriptAutoren = 'SteFawnIT, ClaudeAI'

# ============================================================
# Number of collection steps (for the "X/Y" progress display)
# Full log: 8 base steps (event logs 4 + WER 1 + ZIP/move/temp 3)
#   + 30 diagnostic steps + 8 pseudonymisation steps = 46.
# Small log: without the 30 diagnostic steps and without the MsInfo32 step = 15.
# Must match the number of "..." messages in the core logic.
# ============================================================

$StepGesamtGross = 46
$StepGesamtKlein = 15

# ============================================================
# Core logic (configuration + functions)
#
# Kept in a single script block because this block is both
# - dot-sourced into the current scope (CLI mode), and
# - transferred unchanged via .ToString() into a separate background runspace
#   (GUI mode), so that the window does not block.
# ============================================================

$CoreLogic = {

    $WerPfad  = "C:\ProgramData\Microsoft\Windows\WER\ReportArchive"
    $TempBase = $env:TEMP
    $PCName   = $env:COMPUTERNAME

    $Logs = @(
        @{ Name = "Application";  Log = "Application" }
        @{ Name = "Security";     Log = "Security"    }
        @{ Name = "Setup";        Log = "Setup"       }
        @{ Name = "System";       Log = "System"      }
    )

    # Windows PowerShell 5.1 writes Out-File as UTF-16LE by default.
    # Safeguard in addition to the explicit -Encoding parameters below.
    $PSDefaultParameterValues['Out-File:Encoding'] = 'utf8'

    # Formats the duration of a collection step: under 1 minute "34 s", otherwise "01:05 min"
    function Format-SchrittDauer {
        param([datetime]$Start)
        $sek = [int][math]::Round(((Get-Date) - $Start).TotalSeconds)
        if ($sek -lt 60) { return "$sek s" }
        return ('{0:D2}:{1:D2} min' -f [int][math]::Floor($sek / 60), ($sek % 60))
    }

    # English display name for internal type keys (status messages)
    function Get-TypName {
        param([string]$Typ)
        switch ($Typ) {
            'Domaene'      { return 'Domain' }
            'Seriennummer' { return 'SerialNumber' }
            'ProduktID'    { return 'ProductID' }
            default        { return $Typ }
        }
    }

    function Get-StundenVonZeitraum {
        param([string]$Z)
        switch ($Z) {
            "12h"    { return 12  }
            "24h"    { return 24  }
            "7d"     { return 168 }
            "30d"    { return 720 }
            "all"    { return -1  }
        }
    }

    # =========================================================
    # Pseudonymisation helper functions
    # =========================================================

    # Relative path of an item below $Basis, determined via the folder
    # structure instead of the character length. Independent of 8.3 short
    # names or a different spelling of the path before it.
    function Get-RelativerPfad {
        param(
            [System.IO.FileSystemInfo]$Element,
            [string]$Basis
        )
        $basisName  = Split-Path $Basis -Leaf
        $elternName = Split-Path (Split-Path $Basis -Parent) -Leaf
        $teile = [System.Collections.Generic.List[string]]::new()
        $teile.Add($Element.Name)
        $p = if ($Element -is [System.IO.FileInfo]) { $Element.Directory } else { $Element.Parent }
        while ($null -ne $p) {
            if ($p.Name -eq $basisName -and $null -ne $p.Parent -and $p.Parent.Name -eq $elternName) {
                $teile.Reverse()
                return ($teile -join '\')
            }
            $teile.Add($p.Name)
            $p = $p.Parent
        }
        throw "Base folder '$Basis' not found for '$($Element.FullName)'"
    }

    # Additionally writes tabular data as CSV into the pseudo staging
    # folder (only when pseudonymisation is active) and remembers that the
    # corresponding .txt file is already covered as CSV.
    function Export-PseudoCsv {
        param(
            $Daten,
            [string]$CsvOrdner,
            [string]$CsvRel,
            [string]$TxtRel,
            $Abgedeckt
        )
        if ([string]::IsNullOrEmpty($CsvOrdner)) { return }
        try {
            $zielDatei = Join-Path $CsvOrdner $CsvRel
            $zielDir   = Split-Path $zielDatei -Parent
            if (-not (Test-Path $zielDir)) { New-Item -Path $zielDir -ItemType Directory -Force | Out-Null }
            @($Daten) | Export-Csv -Path $zielDatei -NoTypeInformation -Encoding UTF8 -ErrorAction Stop
            if ($TxtRel -and ($null -ne $Abgedeckt)) { [void]$Abgedeckt.Add($TxtRel) }
        }
        catch { }
    }

    # Determines the encoding of a file: BOM detection, otherwise a test for
    # valid UTF-8, otherwise system ANSI. This way the file is written back
    # in the same encoding it was read in.
    function Get-DateiEncoding {
        param([string]$Pfad)
        # Cache: determine the encoding of each file only once. Replacing writes
        # back in the same encoding, so the entry stays valid. The cache is
        # cleared at the end of Invoke-Collect (done or cancelled).
        $cache = $global:LogCollectorEncodingCache
        if ($null -ne $cache -and $cache.ContainsKey($Pfad)) { return $cache[$Pfad] }
        $enc = Get-DateiEncodingErmitteln -Pfad $Pfad
        if ($null -ne $cache) { $cache[$Pfad] = $enc }
        return $enc
    }

    function Get-DateiEncodingErmitteln {
        param([string]$Pfad)
        $puffer = New-Object byte[] 1048576
        $anzahl = 0
        $fs = [System.IO.File]::OpenRead($Pfad)
        try { $anzahl = $fs.Read($puffer, 0, $puffer.Length) }
        finally { $fs.Dispose() }

        if ($anzahl -ge 3 -and $puffer[0] -eq 0xEF -and $puffer[1] -eq 0xBB -and $puffer[2] -eq 0xBF) {
            return (New-Object System.Text.UTF8Encoding($true))
        }
        if ($anzahl -ge 2 -and $puffer[0] -eq 0xFF -and $puffer[1] -eq 0xFE) {
            return (New-Object System.Text.UnicodeEncoding($false, $true))
        }
        if ($anzahl -ge 2 -and $puffer[0] -eq 0xFE -and $puffer[1] -eq 0xFF) {
            return (New-Object System.Text.UnicodeEncoding($true, $true))
        }

        # Do not check multi-byte characters cut off at the end of the buffer
        $ende = $anzahl
        while ($ende -gt 0 -and $puffer[$ende - 1] -ge 0x80) { $ende-- }
        try {
            $strikt = New-Object System.Text.UTF8Encoding($false, $true)
            [void]$strikt.GetString($puffer, 0, $ende)
            return (New-Object System.Text.UTF8Encoding($false))
        }
        catch {
            return [System.Text.Encoding]::Default
        }
    }

    # Builds a regex from all values (longest first, case-insensitive).
    # With boundaries: matches only as a standalone token (no letter,
    # no digit, no underscore before/after; IPs not as part of a
    # longer IP). Without boundaries: for the leak check.
    function New-PseudoRegex {
        param(
            [string[]]$Werte,
            [switch]$OhneGrenzen
        )
        $sortiert = @($Werte | Where-Object { -not [string]::IsNullOrEmpty($_) } | Sort-Object -Property Length -Descending)
        if ($OhneGrenzen) {
            $alt = ($sortiert | ForEach-Object { [regex]::Escape($_) }) -join '|'
            $muster = '(?:' + $alt + ')'
        }
        else {
            # IPs additionally: no "digit." before and no ".digit" after,
            # so that 10.10.20.5 does not match inside 10.10.20.55. This does not
            # apply to names, otherwise e.g. "pc-0815.ad.firma.local" would be split wrongly.
            $ips   = @($sortiert | Where-Object { $_ -match '^\d{1,3}(\.\d{1,3}){3}$' -or $_.Contains(':') })
            $namen = @($sortiert | Where-Object { -not ($_ -match '^\d{1,3}(\.\d{1,3}){3}$' -or $_.Contains(':')) })
            $teile = @()
            if ($namen.Count -gt 0) {
                $teile += '(?:' + (($namen | ForEach-Object { [regex]::Escape($_) }) -join '|') + ')'
            }
            if ($ips.Count -gt 0) {
                $teile += '(?<!\d\.)(?:' + (($ips | ForEach-Object { [regex]::Escape($_) }) -join '|') + ')(?!\.\d)'
            }
            $muster = '(?<![\p{L}\p{Nd}_])(?:' + ($teile -join '|') + ')(?![\p{L}\p{Nd}_])'
        }
        $optionen = [System.Text.RegularExpressions.RegexOptions]::IgnoreCase -bor
                    [System.Text.RegularExpressions.RegexOptions]::CultureInvariant -bor
                    [System.Text.RegularExpressions.RegexOptions]::Compiled
        return (New-Object System.Text.RegularExpressions.Regex($muster, $optionen))
    }

    # System, default and generic network names that are not pseudonymised.
    function Get-PseudoStoppliste {
        $liste = @(
            'SYSTEM', 'LOCAL SERVICE', 'NETWORK SERVICE', 'LOKALER DIENST', 'NETZWERKDIENST',
            'LocalService', 'NetworkService', 'systemprofile',
            'ANONYMOUS LOGON', 'ANONYMOUS-ANMELDUNG', 'Administrator', 'Administratoren', 'Administrators',
            'Gast', 'Guest', 'DefaultAccount', 'WDAGUtilityAccount', 'defaultuser0', 'Public', 'Default',
            'Default User', 'All Users', 'TEMP', 'NT AUTHORITY', 'NT SERVICE', 'NT VIRTUAL MACHINE',
            'Window Manager', 'Font Driver Host', 'WORKGROUP', 'ARBEITSGRUPPE', 'IUSR', 'BUILTIN',
            'VORDEFINIERT', 'LOCAL', 'MicrosoftAccount', 'AzureAD',
            'Netzwerk', 'Network', 'Nicht identifiziertes Netzwerk', 'Unidentified network',
            'Windows User', 'Windows-Benutzer', 'Benutzer', 'User', 'Owner', 'Besitzer',
            '<none>', '<keine>', 'Ethernet', 'WLAN', 'Wi-Fi'
        )
        $liste += ('NT-AUTORIT' + [char]0x00C4 + 'T')
        $set = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
        foreach ($s in $liste) { [void]$set.Add($s) }
        return ,$set
    }

    # One counter object for the whole run, so pseudonyms stay sequential.
    function New-PseudoZaehler {
        return @{
            Computer = 0; Domaene = 0; User = 0; Name = 0; SSID = 0
            Seriennummer = 0; ProduktID = 0; ID = 0; MAC = 0; DUID = 0
            IP4 = 0; IP6 = 0; SID12 = 0; SidDom = @{}
        }
    }

    # Assigns the next pseudonym for a type.
    function New-Pseudonym {
        param(
            [string]$Typ,
            [string]$Original,
            [hashtable]$Zaehler
        )
        switch ($Typ) {
            'IP' {
                if ($Original.Contains(':')) {
                    $Zaehler['IP6'] = $Zaehler['IP6'] + 1
                    return ('2001:db8::{0:x}' -f $Zaehler['IP6'])
                }
                $Zaehler['IP4'] = $Zaehler['IP4'] + 1
                $k = $Zaehler['IP4']
                if ($k -le 254) { return "192.0.2.$k" }
                if ($k -le 508) { return "198.51.100.$($k - 254)" }
                return "203.0.113.$($k - 508)"
            }
            'SID' {
                # Pseudonymise the computer/domain part, keep the RID (500, 1001 ...)
                if ($Original -match '^S-1-5-21-(\d+-\d+-\d+)(?:-(\d+))?$') {
                    $dom = $Matches[1]
                    $rid = $Matches[2]
                    if (-not $Zaehler['SidDom'].ContainsKey($dom)) { $Zaehler['SidDom'][$dom] = $Zaehler['SidDom'].Count + 1 }
                    $p = "S-1-5-21-0-0-$($Zaehler['SidDom'][$dom])"
                    if ($rid) { $p += "-$rid" }
                    return $p
                }
                $Zaehler['SID12'] = $Zaehler['SID12'] + 1
                return "S-1-12-1-0-0-0-$($Zaehler['SID12'])"
            }
            'MAC' {
                # Locally administered address (02-...), so never a real vendor MAC
                $Zaehler['MAC'] = $Zaehler['MAC'] + 1
                $k = $Zaehler['MAC']
                return ('02-00-00-00-{0:X2}-{1:X2}' -f ($k -shr 8), ($k -band 255))
            }
            'DUID' {
                $Zaehler['DUID'] = $Zaehler['DUID'] + 1
                $k     = $Zaehler['DUID']
                $sep   = if ($Original.Contains(':')) { ':' } else { '-' }
                $anz   = ($Original -split '[-:]').Count
                $teile = @(@('00') * ($anz - 2)) + @(('{0:X2}' -f ($k -shr 8)), ('{0:X2}' -f ($k -band 255)))
                return ($teile -join $sep)
            }
            'ID' {
                $Zaehler['ID'] = $Zaehler['ID'] + 1
                return ('00000000-0000-0000-0000-{0:D12}' -f $Zaehler['ID'])
            }
            default {
                $praefix = @{
                    Computer = 'COMPUTER'; Domaene = 'DOMAIN'; User = 'USER'; Name = 'NAME'
                    SSID = 'WLAN'; Seriennummer = 'SERIAL'; ProduktID = 'PRODUCTID'
                }[$Typ]
                $Zaehler[$Typ] = $Zaehler[$Typ] + 1
                return ('{0}-{1:D3}' -f $praefix, $Zaehler[$Typ])
            }
        }
    }

    # Sets the pseudonym and spelling variants of an entry.
    # MAC: with "-", with ":" and without separators; DUID: with both separators.
    function Complete-PseudoEintrag {
        param(
            $Eintrag,
            [hashtable]$Zaehler
        )
        $Eintrag.Pseudonym = New-Pseudonym -Typ $Eintrag.Typ -Original $Eintrag.Original -Zaehler $Zaehler
        $o = $Eintrag.Original
        $p = $Eintrag.Pseudonym
        if ($Eintrag.Typ -eq 'MAC') {
            $Eintrag.Varianten = @(
                [pscustomobject]@{ O = ($o -replace '-', ':'); P = ($p -replace '-', ':') }
                [pscustomobject]@{ O = ($o -replace '-', '');  P = ($p -replace '-', '') }
            )
        }
        elseif ($Eintrag.Typ -eq 'DUID') {
            $andere = if ($o.Contains(':')) { '-' } else { ':' }
            $Eintrag.Varianten = @(
                [pscustomobject]@{ O = ($o -replace '[-:]', $andere); P = ($p -replace '[-:]', $andere) }
            )
        }
        elseif ($Eintrag.Typ -eq 'SSID') {
            # Wi-Fi profile XMLs also store the SSID as hex (<hex>...).
            $bytes = [System.Text.Encoding]::UTF8.GetBytes($o)
            $hex   = ($bytes | ForEach-Object { '{0:X2}' -f $_ }) -join ''
            if ($hex.Length -ge 6) {
                $Eintrag.Varianten = @(
                    [pscustomobject]@{ O = $hex;                 P = $p }
                    [pscustomobject]@{ O = $hex.ToLowerInvariant(); P = $p }
                )
            }
        }
    }

    # Collects the personal and device-related data of the PC from
    # system sources and assigns pseudonyms.
    function Get-PseudoInventur {
        param(
            [string]$TempOrdner,
            [hashtable]$Zaehler,
            [scriptblock]$StatusCallback
        )

        $stopp   = Get-PseudoStoppliste
        $gesehen = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
        $liste   = [System.Collections.Generic.List[object]]::new()
        $pcName  = $env:COMPUTERNAME

        # Ignore errors of individual sources (source missing, no access ...)
        $sicher = {
            param([scriptblock]$Block)
            try { & $Block } catch { }
        }

        $merke = {
            param([string]$Typ, [string]$Wert)
            if ([string]::IsNullOrWhiteSpace($Wert)) { return }
            $w = $Wert.Trim().TrimEnd('.')
            if ($Typ -ne 'IP' -and $w.Length -lt 3) { return }
            if ($stopp.Contains($w)) { return }
            if ($w -match '^(DWM|UMFD)-\d+$') { return }
            if ($Typ -eq 'SSID' -and $w -match '^(Netzwerk|Network)\s*\d*$') { return }
            if ($w.Contains('|')) { return }
            if (-not $gesehen.Add($w)) { return }
            $liste.Add([pscustomobject]@{
                Nr = $liste.Count + 1; Typ = $Typ; Original = $w; Pseudonym = $null; Abgeleitet = $false; Varianten = $null
            })
        }

        # Full name: complete and each part of the name separately
        $merkeName = {
            param([string]$Wert)
            if ([string]::IsNullOrWhiteSpace($Wert)) { return }
            & $merke 'Name' $Wert
            foreach ($teil in ($Wert -split '[\s,]+')) { & $merke 'Name' $teil }
        }

        # MAC in any notation or as a byte array
        $merkeMac = {
            param($Wert)
            if ($null -eq $Wert) { return }
            if ($Wert -is [byte[]]) { $hex = (($Wert | ForEach-Object { '{0:X2}' -f $_ }) -join '') }
            else { $hex = ([string]$Wert -replace '[-:.\s]', '').ToUpperInvariant() }
            if ($hex -notmatch '^[0-9A-F]{12}$') { return }
            if ($hex -match '^(0{12}|F{12})$') { return }
            & $merke 'MAC' ((($hex -split '(..)') | Where-Object { $_ }) -join '-')
        }

        # Serial number with plausibility check
        $merkeSerial = {
            param([string]$Wert)
            if ([string]::IsNullOrWhiteSpace($Wert)) { return }
            $w = $Wert.Trim().TrimEnd('.')
            if ($w.Length -lt 6) { return }
            if ($w -notmatch '\d') { return }
            if ($w -match '\s') { return }
            if ($w -match '^(.)\1+$') { return }
            if ($w -match '^0+[0-9A-Fa-f]?$') { return }
            if ($w -match 'O\.E\.M|Default|Serial|None|Not Specified|To be filled') { return }
            & $merke 'Seriennummer' $w
        }

        # GUID (with or without curly braces)
        $merkeGuid = {
            param([string]$Wert)
            if ([string]::IsNullOrWhiteSpace($Wert)) { return }
            $g = $Wert.Trim().Trim('{', '}')
            if ($g -notmatch '^[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}$') { return }
            if ($g -match '^[0-]+$' -or $g -match '^[Ff-]+$') { return }
            & $merke 'ID' $g.ToUpperInvariant()
        }

        # ---- Computer ----
        & $merke 'Computer' $pcName
        $cs = $null
        try { $cs = Get-CimInstance Win32_ComputerSystem -ErrorAction Stop } catch { }
        if ($null -ne $cs) {
            & $merke 'Computer' $cs.DNSHostName
            if ($cs.PartOfDomain) { & $merke 'Domaene' $cs.Domain }
            if ($cs.UserName) {
                $teile = $cs.UserName -split '\\'
                if ($teile.Count -eq 2) {
                    if ($teile[0] -ne $pcName) { & $merke 'Domaene' $teile[0] }
                    & $merke 'User' $teile[1]
                }
            }
        }

        # ---- Domains ----
        & $sicher {
            Get-CimInstance Win32_NTDomain -ErrorAction Stop | Where-Object { $_.DnsForestName } | ForEach-Object {
                & $merke 'Domaene' $_.DnsForestName
                & $merke 'Domaene' $_.DomainName
            }
        }
        if ($env:USERDNSDOMAIN) { & $merke 'Domaene' $env:USERDNSDOMAIN }
        if ($env:USERDOMAIN -and $env:USERDOMAIN -ne $pcName) { & $merke 'Domaene' $env:USERDOMAIN }

        # ---- IP addresses of the local adapters ----
        & $sicher {
            Get-NetIPAddress -ErrorAction Stop | ForEach-Object {
                $ip = ($_.IPAddress -replace '%.*$', '')
                if ($ip -notmatch '^127\.' -and $ip -ne '::1') { & $merke 'IP' $ip }
            }
        }

        # ---- Users: local accounts incl. full name ----
        & $sicher {
            Get-LocalUser -ErrorAction Stop | ForEach-Object {
                & $merke 'User' $_.Name
                & $merkeName $_.FullName
            }
        }

        # ---- Users: profiles (folder name and resolved account) ----
        & $sicher {
            Get-CimInstance Win32_UserProfile -ErrorAction Stop | Where-Object { -not $_.Special } | ForEach-Object {
                $leaf = Split-Path $_.LocalPath -Leaf
                & $merke 'User' (($leaf -split '\.')[0])
                try {
                    $sid   = New-Object System.Security.Principal.SecurityIdentifier($_.SID)
                    $konto = $sid.Translate([System.Security.Principal.NTAccount]).Value
                    $teile = $konto -split '\\'
                    if ($teile.Count -eq 2) {
                        if ($teile[0] -ne $pcName) { & $merke 'Domaene' $teile[0] }
                        & $merke 'User' $teile[1]
                    }
                } catch { }
            }
        }
        & $merke 'User' $env:USERNAME

        # ---- Microsoft/Entra accounts: sign-in and display name ----
        # For these accounts Windows shortens the profile folder (e.g. to 5 characters),
        # the full name is stored in the IdentityStore cache.
        & $sicher {
            Get-ChildItem -Path 'HKLM:\SOFTWARE\Microsoft\IdentityStore\Cache' -Recurse -ErrorAction Stop | ForEach-Object {
                $prop = Get-ItemProperty -LiteralPath $_.PSPath -ErrorAction SilentlyContinue
                if ($null -eq $prop) { return }
                foreach ($feld in @('UserName', 'SAMName', 'IdentityName')) {
                    $wert = [string]$prop.$feld
                    if (-not $wert) { continue }
                    $wert = ($wert -split '\\')[-1]
                    & $merke 'User' $wert
                    if ($wert.Contains('@')) { & $merke 'User' ($wert.Split('@')[0]) }
                }
                foreach ($feld in @('DisplayName', 'GivenName', 'Surname')) {
                    & $merkeName ([string]$prop.$feld)
                }
            }
        }

        # ---- Users from the Security log (already time-filtered) ----
        # 4624 logon, 4625 failed logon, 4648 explicit credentials.
        # Properties[1]/[2] = subject user/domain, [5]/[6] = target user/domain.
        $secEvtx = Join-Path $TempOrdner "Security.evtx"
        if (Test-Path $secEvtx) {
            $n = 0
            Get-WinEvent -FilterHashtable @{ Path = $secEvtx; Id = 4624, 4625, 4648 } -ErrorAction SilentlyContinue | ForEach-Object {
                $n++
                if (($n % 2000) -eq 0) { & $StatusCallback "" $false }
                foreach ($i in 1, 5) {
                    if ($_.Properties.Count -gt ($i + 1)) {
                        $u = [string]$_.Properties[$i].Value
                        $d = [string]$_.Properties[$i + 1].Value
                        if ($u.EndsWith('$')) { & $merke 'Computer' $u.TrimEnd('$') } else { & $merke 'User' $u }
                        if ($d -and $d -ne $pcName) { & $merke 'Domaene' $d }
                    }
                }
            }
        }

        # ---- Operating system: registered owner, organisation, product ID ----
        & $sicher {
            $os = Get-CimInstance Win32_OperatingSystem -ErrorAction Stop
            & $merkeName ([string]$os.RegisteredUser)
            & $merke 'Name' ([string]$os.Organization)
            & $merke 'ProduktID' ([string]$os.SerialNumber)
        }

        # ---- Hardware serial numbers ----
        & $sicher { & $merkeSerial ([string](Get-CimInstance Win32_BIOS -ErrorAction Stop).SerialNumber) }
        & $sicher { Get-CimInstance Win32_SystemEnclosure -ErrorAction Stop | ForEach-Object { & $merkeSerial ([string]$_.SerialNumber) } }
        & $sicher { Get-CimInstance Win32_BaseBoard -ErrorAction Stop | ForEach-Object { & $merkeSerial ([string]$_.SerialNumber) } }
        & $sicher {
            Get-CimInstance Win32_ComputerSystemProduct -ErrorAction Stop | ForEach-Object {
                & $merkeSerial ([string]$_.IdentifyingNumber)
                & $merkeGuid ([string]$_.UUID)
            }
        }
        & $sicher { Get-CimInstance Win32_DiskDrive -ErrorAction Stop | ForEach-Object { & $merkeSerial ([string]$_.SerialNumber) } }
        & $sicher { Get-PhysicalDisk -ErrorAction Stop | ForEach-Object { & $merkeSerial ([string]$_.SerialNumber) } }
        & $sicher { Get-CimInstance Win32_PhysicalMemory -ErrorAction Stop | ForEach-Object { & $merkeSerial ([string]$_.SerialNumber) } }
        & $sicher { Get-CimInstance -Namespace root\wmi -ClassName BatteryStaticData -ErrorAction Stop | ForEach-Object { & $merkeSerial ([string]$_.SerialNumber) } }
        & $sicher {
            Get-CimInstance -Namespace root\wmi -ClassName WmiMonitorID -ErrorAction Stop | ForEach-Object {
                & $merkeSerial (-join [char[]]@($_.SerialNumberID | Where-Object { $_ -ne 0 }))
            }
        }

        # ---- Machine IDs and BitLocker key protectors ----
        & $sicher { & $merkeGuid ([string](Get-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\SQMClient' -ErrorAction Stop).MachineId) }
        & $sicher { & $merkeGuid ([string](Get-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Cryptography' -ErrorAction Stop).MachineGuid) }
        & $sicher {
            Get-BitLockerVolume -ErrorAction Stop | ForEach-Object {
                foreach ($kp in @($_.KeyProtector)) { & $merkeGuid ([string]$kp.KeyProtectorId) }
            }
        }

        # ---- MAC addresses of the local adapters ----
        & $sicher { Get-NetAdapter -IncludeHidden -ErrorAction Stop | ForEach-Object { & $merkeMac $_.MacAddress } }
        & $sicher { Get-CimInstance Win32_NetworkAdapter -ErrorAction Stop | ForEach-Object { & $merkeMac $_.MACAddress } }

        # ---- Bluetooth: local adapter and paired devices ----
        & $sicher {
            $bt = 'HKLM:\SYSTEM\CurrentControlSet\Services\BTHPORT\Parameters'
            Get-ChildItem -Path "$bt\Devices" -ErrorAction Stop | ForEach-Object { & $merkeMac $_.PSChildName }
            Get-ChildItem -Path "$bt\Keys" -ErrorAction Stop | ForEach-Object {
                & $merkeMac $_.PSChildName
                $prop = Get-ItemProperty -LiteralPath $_.PSPath -ErrorAction SilentlyContinue
                if ($null -ne $prop) {
                    $prop.PSObject.Properties | Where-Object { $_.Name -notlike 'PS*' } | ForEach-Object { & $merkeMac $_.Name }
                }
            }
        }

        # ---- All PnP devices (including disconnected ones) ----
        # For USB devices the last segment of the instance ID is the serial number
        # (stick, smartphone, printer, fingerprint sensor); IDs generated by
        # Windows contain "&" and are skipped.
        & $sicher {
            Get-PnpDevice -ErrorAction Stop | ForEach-Object {
                $id  = [string]$_.InstanceId
                $seg = ($id -split '\\')[-1]
                if ($seg -match '^([^&]+)&\d+$') { $seg = $Matches[1] }
                if ($seg -notmatch '[&{}.#:\s]') { & $merkeSerial $seg }
                if ($id -match '^BTH') {
                    foreach ($mm in [regex]::Matches($id, '(?<![0-9A-Fa-f-])[0-9A-Fa-f]{12}(?![0-9A-Fa-f])')) { & $merkeMac $mm.Value }
                }
            }
        }

        # ---- Printers: name, port and serial number (network printers too) ----
        # Network printers do not appear in USB instance IDs, hence handled separately.
        & $sicher {
            Get-CimInstance Win32_Printer -ErrorAction Stop | ForEach-Object {
                & $merkeSerial ([string]$_.SerialNumber)
                # On many printers the port name contains the serial number or the IP
                $port = [string]$_.PortName
                if ($port -match '([0-9A-Za-z]{6,})') { & $merkeSerial $Matches[1] }
            }
        }
        & $sicher {
            Get-PnpDevice -Class 'Printer', 'PrintQueue' -ErrorAction Stop | ForEach-Object {
                foreach ($feld in @('DEVPKEY_Device_SerialNumber', 'DEVPKEY_Device_FriendlyName')) {
                    $wert = (Get-PnpDeviceProperty -InstanceId $_.InstanceId -KeyName $feld -ErrorAction SilentlyContinue).Data
                    if ($wert) { & $merkeSerial ([string]$wert) }
                }
            }
        }

        # ---- Networks: DNS suffixes, gateway MACs, network and Wi-Fi names ----
        $nl = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\NetworkList'
        & $sicher {
            Get-ChildItem -Path "$nl\Signatures" -Recurse -ErrorAction Stop | ForEach-Object {
                $prop = Get-ItemProperty -LiteralPath $_.PSPath -ErrorAction SilentlyContinue
                if ($null -eq $prop) { return }
                & $merke 'Domaene' ([string]$prop.DnsSuffix)
                & $merkeMac $prop.DefaultGatewayMac
                & $merke 'SSID' ([string]$prop.FirstNetwork)
            }
        }
        & $sicher {
            Get-ChildItem -Path "$nl\Profiles" -ErrorAction Stop | ForEach-Object {
                $prop = Get-ItemProperty -LiteralPath $_.PSPath -ErrorAction SilentlyContinue
                if ($null -eq $prop) { return }
                & $merke 'SSID' ([string]$prop.ProfileName)
                & $merke 'SSID' ([string]$prop.Description)
            }
        }
        & $sicher {
            Get-ChildItem -Path "$env:ProgramData\Microsoft\Wlansvc\Profiles\Interfaces" -Recurse -Filter '*.xml' -ErrorAction Stop | ForEach-Object {
                try {
                    $x = [xml](Get-Content -LiteralPath $_.FullName -Raw)
                    & $merke 'SSID' ([string]$x.WLANProfile.name)
                    foreach ($s in @($x.WLANProfile.SSIDConfig.SSID)) { & $merke 'SSID' ([string]$s.name) }
                } catch { }
            }
        }
        & $sicher {
            Get-WinEvent -LogName 'Microsoft-Windows-WLAN-AutoConfig/Operational' -MaxEvents 5000 -ErrorAction Stop | ForEach-Object {
                $x = [xml]$_.ToXml()
                foreach ($d in @($x.Event.EventData.Data)) {
                    if ($d.Name -eq 'SSID' -or $d.Name -eq 'ProfileName') { & $merke 'SSID' ([string]$d.'#text') }
                    elseif ($d.Name -eq 'BSSID') { & $merkeMac ([string]$d.'#text') }
                }
            }
        }

        # ---- Assign pseudonyms ----
        foreach ($e in $liste) { Complete-PseudoEintrag -Eintrag $e -Zaehler $Zaehler }
        return $liste
    }

    # Converts the already time-filtered exported .evtx files to CSV.
    # Reads directly from the .evtx files in the Original folder via Get-WinEvent:
    # works for modern logs such as "Setup" as well (Get-EventLog only knows
    # classic logs) and returns exactly the same events as the original.
    function Convert-EvtxZuCsv {
        param(
            [string]$TempOrdner,
            [string]$PseudoOrdner,
            $Logs,
            [scriptblock]$StatusCallback
        )
        $kopf = '"Level","Date and Time","Source","Event ID","Task Category","User","Computer","Message"'

        # SID -> account name, resolve each SID only once
        $kontoCache = @{}
        $konto = {
            param($Sid)
            if ($null -eq $Sid) { return '' }
            $s = $Sid.Value
            if (-not $kontoCache.ContainsKey($s)) {
                try   { $kontoCache[$s] = $Sid.Translate([System.Security.Principal.NTAccount]).Value }
                catch { $kontoCache[$s] = $s }
            }
            return $kontoCache[$s]
        }

        # Column order as in the Event Viewer CSV export
        $spalten = @(
            @{ Name = 'Level';         Expression = { $_.LevelDisplayName } }
            @{ Name = 'Date and Time'; Expression = { $_.TimeCreated } }
            @{ Name = 'Source';        Expression = { $_.ProviderName } }
            @{ Name = 'Event ID';      Expression = { $_.Id } }
            @{ Name = 'Task Category'; Expression = { $_.TaskDisplayName } }
            @{ Name = 'User';          Expression = { & $konto $_.UserId } }
            @{ Name = 'Computer';      Expression = { $_.MachineName } }
            @{ Name = 'Message';       Expression = { $_.Message } }
        )

        $anzahl = 0
        foreach ($log in $Logs) {
            $csv  = Join-Path $PseudoOrdner "$($log.Name).csv"
            $evtx = Join-Path $TempOrdner "$($log.Name).evtx"
            $geschrieben = $false
            if (Test-Path -LiteralPath $evtx) {
                try {
                    $n = 0
                    Get-WinEvent -Path $evtx -ErrorAction Stop |
                        ForEach-Object {
                            $n++
                            if (($n % 2000) -eq 0) { & $StatusCallback "" $false }
                            $_
                        } |
                        Select-Object $spalten |
                        Export-Csv -Path $csv -NoTypeInformation -Encoding UTF8
                    $geschrieben = $true
                }
                catch {
                    # Pass cancellation on; anything else (e.g. no events
                    # in the time range) results in an empty CSV with a header row
                    if ($_.Exception.Message -like '*ABGEBROCHEN*') { throw }
                }
            }
            if (-not $geschrieben) { $kopf | Out-File -FilePath $csv -Encoding utf8 }
            $anzahl++
        }
        return $anzahl
    }

    # Converts the MsInfo32 file (.nfo, XML internally) into readable Markdown.
    # Replaces the former second msinfo32 run (/report). Structure:
    # categories as (nested) headings, followed by the data -
    # with two columns as a list "Item: Value", otherwise as a table.
    # The column names come from the file itself (depending on the system language).
    function Convert-NfoZuMarkdown {
        param(
            [string]$Quelle,
            [string]$Ziel,
            [string]$Titel,
            [scriptblock]$StatusCallback
        )
        $xml = New-Object System.Xml.XmlDocument
        $xml.XmlResolver = $null
        $xml.Load($Quelle)
        if ($null -eq $xml.DocumentElement) { throw "Empty or invalid .nfo file" }

        $w = New-Object System.IO.StreamWriter($Ziel, $false, (New-Object System.Text.UTF8Encoding($true)))
        try {
            # Line breaks and "|" in cell content, so the list/table stays intact
            $umbruch = New-Object System.Text.RegularExpressions.Regex('\s*[\r\n]+\s*')

            function Write-NfoKategorie {
                param($Kategorie, [int]$Ebene)
                & $StatusCallback "" $false
                $w.WriteLine("")
                $w.WriteLine(('#' * [math]::Min($Ebene, 6)) + ' ' + $Kategorie.GetAttribute('name'))

                # Split each data row once into column -> text
                $zeilen  = [System.Collections.Generic.List[hashtable]]::new()
                $spalten = [System.Collections.Generic.List[string]]::new()
                foreach ($z in $Kategorie.SelectNodes('Data')) {
                    $werte = @{}
                    foreach ($c in $z.ChildNodes) {
                        if ($c.NodeType -ne [System.Xml.XmlNodeType]::Element) { continue }
                        if (-not $spalten.Contains($c.LocalName)) { $spalten.Add($c.LocalName) }
                        $t = $umbruch.Replace(([string]$c.InnerText).Trim(), ' ').Replace('|', '\|')
                        $werte[$c.LocalName] = $t
                    }
                    $zeilen.Add($werte)
                }

                if ($zeilen.Count -gt 0 -and $spalten.Count -gt 0) {
                    $w.WriteLine("")
                    if ($spalten.Count -eq 2) {
                        foreach ($z in $zeilen) {
                            $a = $z[$spalten[0]]; $b = $z[$spalten[1]]
                            if (-not $a) { $a = '-' }
                            if (-not $b) { $b = '-' }
                            $w.WriteLine("- ${a}: $b")
                        }
                    }
                    else {
                        $w.WriteLine("| " + ($spalten -join ' | ') + " |")
                        $w.WriteLine("|" + (($spalten | ForEach-Object { '---' }) -join '|') + "|")
                        foreach ($z in $zeilen) {
                            $zellen = foreach ($s in $spalten) { if ($z[$s]) { $z[$s] } else { '-' } }
                            $w.WriteLine("| " + ($zellen -join ' | ') + " |")
                        }
                    }
                }
                foreach ($unter in $Kategorie.SelectNodes('Category')) {
                    Write-NfoKategorie -Kategorie $unter -Ebene ($Ebene + 1)
                }
            }

            $w.WriteLine("# $Titel")
            foreach ($k in @($xml.DocumentElement.SelectNodes('Category'))) {
                Write-NfoKategorie -Kategorie $k -Ebene 2
            }
        }
        finally { $w.Dispose() }
    }

    # Wraps a free-text output as Markdown (raw output in a code block).
    function Convert-TextZuMarkdown {
        param(
            [string]$Quelle,
            [string]$Ziel,
            [string]$Titel
        )
        $enc = Get-DateiEncoding -Pfad $Quelle
        $r = New-Object System.IO.StreamReader($Quelle, $enc, $true)
        $w = New-Object System.IO.StreamWriter($Ziel, $false, (New-Object System.Text.UTF8Encoding($true)))
        try {
            $w.WriteLine("# $Titel")
            $w.WriteLine("")
            $w.WriteLine('```text')
            while ($null -ne ($zeile = $r.ReadLine())) { $w.WriteLine($zeile) }
            $w.WriteLine('```')
        }
        finally {
            $r.Dispose()
            $w.Dispose()
        }
    }

    # Assembles the pseudo source files: text logs/HTML/CSV are copied,
    # free-text .txt files are wrapped as Markdown. .txt files already
    # covered as CSV, dumps, the registry export and binary files are skipped.
    function Copy-PseudoQuellen {
        param(
            [string]$TempOrdner,
            [string]$PseudoOrdner,
            $Abgedeckt,
            [scriptblock]$StatusCallback
        )
        $textEndungen = @('.html', '.htm', '.csv', '.log', '.wer', '.xml', '.txt', '.md')
        $anzahl = 0
        foreach ($d in (Get-ChildItem -Path $TempOrdner -Recurse -File)) {
            & $StatusCallback "" $false
            $rel   = Get-RelativerPfad -Element $d -Basis $TempOrdner
            $erste = ($rel -split '\\')[0]
            if ($erste -eq 'MemoryDumps' -or $erste -eq 'Registry') { continue }
            # The Wi-Fi report contains almost nothing but PII and cannot be reliably
            # pseudonymised; it therefore stays in the Original folder only.
            if ($d.Name -like 'wlan-report*') { continue }
            $ext = $d.Extension.ToLowerInvariant()
            if ($textEndungen -notcontains $ext) { continue }
            if ($Abgedeckt.Contains($rel)) { continue }

            $zielDatei = Join-Path $PseudoOrdner $rel
            $zielDir   = Split-Path $zielDatei -Parent
            if (-not (Test-Path $zielDir)) { New-Item -Path $zielDir -ItemType Directory -Force | Out-Null }

            $istFreitext = ($ext -eq '.txt') -and ($erste -ne 'WER') -and ($d.Name -ne 'WindowsUpdateLog.txt')
            if ($istFreitext) {
                Convert-TextZuMarkdown -Quelle $d.FullName -Ziel ([System.IO.Path]::ChangeExtension($zielDatei, '.md')) -Titel $rel
            }
            else {
                Copy-Item -LiteralPath $d.FullName -Destination $zielDatei -Force
            }
            $anzahl++
        }
        return $anzahl
    }

    # Replaces all matches in a file, the encoding is preserved.
    # Small files as a whole (line endings stay exact), large files line by line.
    function Invoke-PseudoDatei {
        param(
            [string]$Pfad,
            [System.Text.RegularExpressions.Regex]$Regex,
            [System.Text.RegularExpressions.MatchEvaluator]$Eval
        )
        $enc  = Get-DateiEncoding -Pfad $Pfad
        $info = Get-Item -LiteralPath $Pfad
        if ($info.Length -lt 33554432) {
            $text = [System.IO.File]::ReadAllText($Pfad, $enc)
            $neu  = $Regex.Replace($text, $Eval)
            if ($neu -cne $text) { [System.IO.File]::WriteAllText($Pfad, $neu, $enc) }
        }
        else {
            $tmp = "$Pfad.pseudotmp"
            $r = New-Object System.IO.StreamReader($Pfad, $enc, $true)
            $w = New-Object System.IO.StreamWriter($tmp, $false, $enc)
            try {
                while ($null -ne ($zeile = $r.ReadLine())) { $w.WriteLine($Regex.Replace($zeile, $Eval)) }
            }
            finally {
                $r.Dispose()
                $w.Dispose()
            }
            Move-Item -LiteralPath $tmp -Destination $Pfad -Force
        }
    }

    # Pseudonymises all files and then file/folder names in the staging folder.
    function Invoke-PseudoOrdner {
        param(
            [string]$PseudoOrdner,
            [System.Text.RegularExpressions.Regex]$Regex,
            [System.Text.RegularExpressions.MatchEvaluator]$Eval,
            [scriptblock]$StatusCallback
        )
        $dateien = @(Get-ChildItem -Path $PseudoOrdner -Recurse -File)
        foreach ($d in $dateien) {
            & $StatusCallback "" $false
            Invoke-PseudoDatei -Pfad $d.FullName -Regex $Regex -Eval $Eval
        }

        # Rename names, deepest items first
        $elemente = @(Get-ChildItem -Path $PseudoOrdner -Recurse | Sort-Object { $_.FullName.Length } -Descending)
        foreach ($el in $elemente) {
            $neu = $Regex.Replace($el.Name, $Eval)
            if ($neu -cne $el.Name) {
                $neu = $neu -replace ':', '-'
                Rename-Item -LiteralPath $el.FullName -NewName $neu -Force
            }
        }
        return $dateien.Count
    }

    # Searches all pseudo files for technical identifiers that no inventory
    # can fully anticipate: SIDs, MAC/BSSID/DUID, private IPv4,
    # machine IDs and GUIDs in BitLocker output.
    function Find-PseudoMuster {
        param(
            [string]$PseudoOrdner,
            [scriptblock]$StatusCallback
        )
        $opt = [System.Text.RegularExpressions.RegexOptions]::IgnoreCase -bor
               [System.Text.RegularExpressions.RegexOptions]::CultureInvariant

        $sidRegex  = New-Object System.Text.RegularExpressions.Regex('(?<![0-9A-Za-z-])S-1-(?:5-21-\d{1,10}-\d{1,10}-\d{1,10}(?:-\d{1,10})?|12-1-\d{1,10}-\d{1,10}-\d{1,10}-\d{1,10})(?![0-9A-Za-z])', $opt)
        $hexRegex  = New-Object System.Text.RegularExpressions.Regex('(?<![0-9A-Fa-f])(?<![0-9A-Fa-f]{2}[-:])[0-9A-Fa-f]{2}([-:])(?:[0-9A-Fa-f]{2}\1){4,}[0-9A-Fa-f]{2}(?![0-9A-Fa-f])(?![-:][0-9A-Fa-f]{2})', $opt)
        $ipRegex   = New-Object System.Text.RegularExpressions.Regex('(?<![\d.])(?:10(?:\.\d{1,3}){3}|172\.(?:1[6-9]|2\d|3[01])(?:\.\d{1,3}){2}|192\.168(?:\.\d{1,3}){2}|169\.254(?:\.\d{1,3}){2})(?!\d|\.\d)', $opt)
        $midRegex  = New-Object System.Text.RegularExpressions.Regex('Machine ?Id\W{0,10}\{?([0-9A-F]{8}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{12})', $opt)
        $guidRegex = New-Object System.Text.RegularExpressions.Regex('\{([0-9A-F]{8}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{12})\}', $opt)
        # Version 1 GUID (third block starts with "1"): the last 12 digits are the
        # MAC of the generating computer. Captured separately so that only the MAC part
        # is replaced. Microsoft constants (see $macStopp) stay unchanged.
        $guidV1Regex = New-Object System.Text.RegularExpressions.Regex('([0-9A-F]{8}-[0-9A-F]{4}-1[0-9A-F]{3}-[0-9A-F]{4}-)([0-9A-F]{12})', $opt)
        # E-mail: local part @ domain. Domain ending limited to known TLD lengths
        # (2-24), so that a following file extension (.ost/.nst) does not become
        # part of the domain. Group 1 = local part, group 2 = domain.
        # Local part @ one or more subdomains . TLD. A possibly appended
        # Outlook/file extension (.ost/.nst/...) is cut off after the match.
        $mailRegex = New-Object System.Text.RegularExpressions.Regex('([A-Za-z0-9._%+-]+)@((?:[A-Za-z0-9-]+\.)+[A-Za-z]{2,24})', $opt)
        # Technical domains that are not pseudonymised
        $domainStopp = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
        foreach ($dm in @('microsoft.com', 'windows.com', 'live.com', 'office.com', 'office365.com', 'outlook.com', 'example.com', 'localhost')) { [void]$domainStopp.Add($dm) }
        $macStopp = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
        foreach ($mc in @('08002BE10318', '00805F9B34FB', '000000000000', 'FFFFFFFFFFFF')) { [void]$macStopp.Add($mc) }
        # USB/USBSTOR instance ID: the last segment (after \ or #) is the
        # device serial number, provided it has no "&" (Windows-generated IDs have "&").
        # Covers sticks, smartphones, printers, sensors etc. regardless of vendor.
        $usbRegex  = New-Object System.Text.RegularExpressions.Regex('USB(?:STOR)?[\\#](?:[^\\#\s]+[\\#])+([0-9A-Za-z][0-9A-Za-z._-]{5,})(?![0-9A-Za-z._-])', $opt)

        # Generic placeholder segments that are NOT real serial numbers
        # (they occur regardless of the device). Skipped when found.
        $serialStop = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
        foreach ($s in @('Device', 'Volume', 'Disk', 'Generic', 'Default', 'Unknown', 'Storage', 'Enum', 'HarddiskVolumeSnapshot', 'HarddiskVolume')) { [void]$serialStop.Add($s) }

        $sids    = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
        $hex     = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
        $ips     = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
        $ids     = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
        $serials = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
        $guidMacs = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
        $mailLokal = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
        $mailDomains = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)

        $pruefe = {
            param([string]$Text, [bool]$AlleGuids)
            foreach ($m in $sidRegex.Matches($Text)) { [void]$sids.Add($m.Value.ToUpperInvariant()) }
            foreach ($m in $hexRegex.Matches($Text)) { [void]$hex.Add($m.Value.ToUpperInvariant()) }
            foreach ($m in $ipRegex.Matches($Text)) {
                $okt = @($m.Value.Split('.') | ForEach-Object { [int]$_ })
                if (@($okt | Where-Object { $_ -gt 255 }).Count -eq 0) { [void]$ips.Add($m.Value) }
            }
            foreach ($m in $midRegex.Matches($Text)) { [void]$ids.Add($m.Groups[1].Value.ToUpperInvariant()) }
            if ($AlleGuids) {
                foreach ($m in $guidRegex.Matches($Text)) { [void]$ids.Add($m.Groups[1].Value.ToUpperInvariant()) }
            }
            foreach ($m in $usbRegex.Matches($Text)) {
                $sn = $m.Groups[1].Value
                # Positive condition instead of continue: continue does not behave
                # in a script block called via & the way it does in a function.
                $gueltig = ($sn.Length -ge 6) -and ($sn.Length -le 64) -and
                           ($sn -match '[0-9]') -and               # letters only = usually a model name
                           ($sn -notmatch '^[0-]+$') -and          # not just zeros/hyphens
                           (-not $serialStop.Contains($sn))
                if ($gueltig) { [void]$serials.Add($sn) }
            }
            foreach ($m in $mailRegex.Matches($Text)) {
                $lokal  = $m.Groups[1].Value
                $domain = $m.Groups[2].Value.TrimEnd('.')
                # Safety net: cut off an appended Outlook/file extension
                $domain = $domain -replace '\.(ost|nst|pst|msg|eml)$', ''
                if ($lokal.Length -ge 2) { [void]$mailLokal.Add($lokal) }
                if ($domain -match '\.[A-Za-z]{2,24}$' -and -not $domainStopp.Contains($domain)) { [void]$mailDomains.Add($domain) }
            }
            foreach ($m in $guidV1Regex.Matches($Text)) {
                $mac = $m.Groups[2].Value.ToUpperInvariant()
                # second hex pair with the I/G bit set? Real MACs usually have the
                # multicast bit (lowest bit of the first octet) set to 0.
                $erstesOktett = [Convert]::ToInt32($mac.Substring(0, 2), 16)
                $istEcht = (-not $macStopp.Contains($mac)) -and (($erstesOktett -band 1) -eq 0)
                if ($istEcht) { [void]$guidMacs.Add($mac) }
            }
        }

        foreach ($d in (Get-ChildItem -Path $PseudoOrdner -Recurse -File)) {
            & $StatusCallback "" $false
            $rel       = Get-RelativerPfad -Element $d -Basis $PseudoOrdner
            $alleGuids = $d.Name -like 'Bitlocker*'
            & $pruefe $rel $false
            $enc = Get-DateiEncoding -Pfad $d.FullName
            $r = New-Object System.IO.StreamReader($d.FullName, $enc, $true)
            try {
                while ($null -ne ($zeile = $r.ReadLine())) { & $pruefe $zeile $alleGuids }
            }
            finally { $r.Dispose() }
        }

        return [pscustomobject]@{ SIDs = @($sids); HexRuns = @($hex); IPs = @($ips); IDs = @($ids); Serials = @($serials); GuidMacs = @($guidMacs); MailLokal = @($mailLokal); MailDomains = @($mailDomains) }
    }

    # Adds the identifiers found to the table (without duplicates).
    function Add-PseudoMusterFunde {
        param(
            $Tabelle,
            $Funde,
            [hashtable]$Zaehler
        )
        $vorhanden = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
        foreach ($e in $Tabelle) {
            [void]$vorhanden.Add($e.Original)
            foreach ($v in @($e.Varianten)) { if ($null -ne $v) { [void]$vorhanden.Add($v.O) } }
        }
        $neu = [System.Collections.Generic.List[object]]::new()
        $add = {
            param([string]$Typ, [string]$Wert)
            if (-not $vorhanden.Add($Wert)) { return }
            $e = [pscustomobject]@{
                Nr = @($Tabelle).Count + $neu.Count + 1; Typ = $Typ; Original = $Wert; Pseudonym = $null; Abgeleitet = $false; Varianten = $null
            }
            Complete-PseudoEintrag -Eintrag $e -Zaehler $Zaehler
            $neu.Add($e)
        }

        foreach ($s in $Funde.SIDs) { & $add 'SID' $s }
        foreach ($h in $Funde.HexRuns) {
            $teile  = @($h -split '[-:]')
            $nurHex = $teile -join ''
            if ($nurHex -match '^(0+|F+)$') { continue }
            if ($teile.Count -eq 6) { & $add 'MAC' ($teile -join '-') }
            else { & $add 'DUID' $h }
        }
        foreach ($ip in $Funde.IPs) { & $add 'IP' $ip }
        foreach ($id in $Funde.IDs) {
            if ($id -match '^[0-]+$') { continue }
            & $add 'ID' $id
        }
        foreach ($sn in $Funde.Serials) { & $add 'Seriennummer' $sn }
        foreach ($gm in $Funde.GuidMacs) {
            # 12-digit hex sequence in MAC notation with hyphens
            $macMitStrich = (0..5 | ForEach-Object { $gm.Substring($_ * 2, 2) }) -join '-'
            & $add 'MAC' $macMitStrich
        }
        if ($null -ne $Funde.MailDomains) {
            foreach ($dm in $Funde.MailDomains) { & $add 'Domaene' $dm }
        }
        if ($null -ne $Funde.MailLokal) {
            foreach ($lk in $Funde.MailLokal) {
                # Do not replace a local part that already contains a pseudonym
                # (e.g. "S.NAME-003") as a whole again. Instead add the pure prefix
                # before the pseudonym (the initial "S.") as part of a name.
                if ($lk -match '^(.+?)(COMPUTER|DOMAIN|USER|NAME|WLAN|SERIAL|PRODUCTID)-\d{3}') {
                    $praefix = $Matches[1].TrimEnd('.', '_', '-')
                    if ($praefix.Length -ge 2) { & $add 'Name' $praefix }
                }
                elseif ($lk -notmatch '(COMPUTER|DOMAIN|USER|NAME|WLAN|SERIAL|PRODUCTID)-\d{3}') {
                    & $add 'User' $lk
                }
            }
        }
        return $neu
    }

    # Builds the replacement regex and evaluator from table entries
    # (incl. spelling variants). Three groups with matching boundaries:
    # technical identifiers (no letters/digits next to them), IPs (additionally
    # not part of a longer IP) and names (no letters/digits/_ next to them).
    function New-PseudoErsetzer {
        param($Tabelle)
        $map     = [System.Collections.Generic.Dictionary[string,string]]::new([System.StringComparer]::OrdinalIgnoreCase)
        $namen   = [System.Collections.Generic.List[string]]::new()
        $ips     = [System.Collections.Generic.List[string]]::new()
        $ids     = [System.Collections.Generic.List[string]]::new()
        $sids    = [System.Collections.Generic.List[string]]::new()
        $frei    = [System.Collections.Generic.List[string]]::new()   # without word boundaries
        $idTypen = @('MAC', 'DUID', 'ID', 'ProduktID')

        foreach ($e in $Tabelle) {
            $paare = @([pscustomobject]@{ O = $e.Original; P = $e.Pseudonym })
            if ($null -ne $e.Varianten) { $paare += @($e.Varianten) }
            foreach ($v in $paare) {
                if ([string]::IsNullOrEmpty($v.O) -or $map.ContainsKey($v.O)) { continue }
                $map[$v.O] = $v.P
                if ($e.Typ -eq 'IP') { $ips.Add($v.O) }
                elseif ($e.Typ -eq 'SID') { $sids.Add($v.O) }
                # Serial numbers and MAC hex sequences (12 digits, embedded in GUIDs)
                # without boundaries, so they also match as a substring.
                elseif ($e.Typ -eq 'Seriennummer') { $frei.Add($v.O) }
                elseif ($e.Typ -eq 'MAC' -and $v.O -match '^[0-9A-Fa-f]{12}$') { $frei.Add($v.O) }
                elseif ($idTypen -contains $e.Typ) { $ids.Add($v.O) }
                else { $namen.Add($v.O) }
            }
        }

        $alt = {
            param($Werte)
            (@($Werte | Sort-Object -Property Length -Descending) | ForEach-Object { [regex]::Escape($_) }) -join '|'
        }
        $teile = @()
        # SIDs: no left boundary (they always start with "S-1-"), so that
        # "...UserS-1-5-21-..." is matched as well; no digit may follow on the right.
        if ($sids.Count -gt 0)  { $teile += '(?:' + (& $alt $sids) + ')(?!\d)' }
        if ($frei.Count -gt 0)  { $teile += '(?:' + (& $alt $frei) + ')' }
        if ($ids.Count -gt 0)   { $teile += '(?<![0-9A-Za-z])(?:' + (& $alt $ids) + ')(?![0-9A-Za-z])' }
        if ($ips.Count -gt 0)   { $teile += '(?<![\p{L}\p{Nd}_])(?<!\d\.)(?:' + (& $alt $ips) + ')(?!\.\d)(?![\p{L}\p{Nd}_])' }
        if ($namen.Count -gt 0) { $teile += '(?<![\p{L}\p{Nd}_])(?:' + (& $alt $namen) + ')(?![\p{L}\p{Nd}_])' }

        $optionen = [System.Text.RegularExpressions.RegexOptions]::IgnoreCase -bor
                    [System.Text.RegularExpressions.RegexOptions]::CultureInvariant -bor
                    [System.Text.RegularExpressions.RegexOptions]::Compiled
        $regex = New-Object System.Text.RegularExpressions.Regex(($teile -join '|'), $optionen)
        $eval  = [System.Text.RegularExpressions.MatchEvaluator]({ param($m) $map[$m.Value] }.GetNewClosure())
        return @{ Regex = $regex; Eval = $eval; Anzahl = $map.Count }
    }

    # After replacing, searches for names again (without word boundaries), e.g. "jonat"
    # in "Jonathan". Returns the count and the complete words per file and value.
    # Technical identifiers (SID, MAC, IP, serial numbers ...) are not
    # checked here, since partial matches would be other values, not leftovers.
    function Test-PseudoLeak {
        param(
            [string]$PseudoOrdner,
            $Tabelle,
            [scriptblock]$StatusCallback
        )
        $treffer = [System.Collections.Generic.List[object]]::new()
        $namen   = @($Tabelle | Where-Object { @('Computer', 'Domaene', 'User', 'Name', 'SSID') -contains $_.Typ })
        if ($namen.Count -eq 0) { return $treffer }

        $origMap = [System.Collections.Generic.Dictionary[string,object]]::new([System.StringComparer]::OrdinalIgnoreCase)
        foreach ($e in $namen) { $origMap[$e.Original] = $e }

        $kernRegex   = New-PseudoRegex -Werte @($namen | ForEach-Object { $_.Original }) -OhneGrenzen
        $wortRegex   = New-Object System.Text.RegularExpressions.Regex(('[\p{L}\p{Nd}_]*' + $kernRegex.ToString() + '[\p{L}\p{Nd}_]*'), $kernRegex.Options)
        $pseudoRegex = New-PseudoRegex -Werte @($Tabelle | ForEach-Object { $_.Pseudonym }) -OhneGrenzen

        foreach ($d in (Get-ChildItem -Path $PseudoOrdner -Recurse -File)) {
            & $StatusCallback "" $false
            $rel   = Get-RelativerPfad -Element $d -Basis $PseudoOrdner
            $funde = @{}

            $texte = [System.Collections.Generic.List[string]]::new()
            $texte.Add($rel)
            $enc = Get-DateiEncoding -Pfad $d.FullName
            $r = New-Object System.IO.StreamReader($d.FullName, $enc, $true)
            try {
                while ($null -ne ($zeile = $r.ReadLine())) {
                    if (-not $kernRegex.IsMatch($zeile)) { continue }
                    $texte.Add($zeile)
                }
            }
            finally { $r.Dispose() }

            foreach ($text in $texte) {
                foreach ($m in $wortRegex.Matches($pseudoRegex.Replace($text, ' '))) {
                    $basis = $origMap[$kernRegex.Match($m.Value).Value].Original
                    if (-not $funde.ContainsKey($basis)) {
                        $funde[$basis] = [pscustomobject]@{
                            Anzahl  = 0
                            Woerter = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
                        }
                    }
                    $funde[$basis].Anzahl++
                    [void]$funde[$basis].Woerter.Add($m.Value)
                }
            }

            foreach ($k in $funde.Keys) {
                $treffer.Add([pscustomobject]@{
                    Datei    = $rel
                    Typ      = $origMap[$k].Typ
                    Original = $k
                    Anzahl   = $funde[$k].Anzahl
                    Woerter  = @($funde[$k].Woerter)
                })
            }
        }
        return $treffer
    }

    # Adds the complete words found by the leak check (e.g. "Jonathan" for
    # "jonat") as derived entries. If a value occurs in more than 20
    # different words, it is probably a common word stem
    # (e.g. "scan") - then nothing is derived, it is only reported.
    function Add-PseudoAbleitungen {
        param(
            $Tabelle,
            $Treffer,
            [hashtable]$Zaehler
        )
        $stopp     = Get-PseudoStoppliste
        $vorhanden = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
        foreach ($e in $Tabelle) {
            [void]$vorhanden.Add($e.Original)
            [void]$vorhanden.Add($e.Pseudonym)
        }

        $proBasis = @{}
        foreach ($t in $Treffer) {
            if (-not $proBasis.ContainsKey($t.Original)) {
                $proBasis[$t.Original] = [pscustomobject]@{
                    Typ     = $t.Typ
                    Woerter = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
                }
            }
            foreach ($w in $t.Woerter) { [void]$proBasis[$t.Original].Woerter.Add($w) }
        }

        $neu = [System.Collections.Generic.List[object]]::new()
        foreach ($basis in $proBasis.Keys) {
            $eintrag = $proBasis[$basis]
            if ($eintrag.Woerter.Count -gt 20) { continue }
            foreach ($wort in $eintrag.Woerter) {
                if ($wort.Length -lt 3 -or $wort.Length -gt 64) { continue }
                if ($stopp.Contains($wort)) { continue }
                if (-not $vorhanden.Add($wort)) { continue }
                $e = [pscustomobject]@{
                    Nr = @($Tabelle).Count + $neu.Count + 1; Typ = $eintrag.Typ; Original = $wort; Pseudonym = $null; Abgeleitet = $true; Varianten = $null
                }
                Complete-PseudoEintrag -Eintrag $e -Zaehler $Zaehler
                $neu.Add($e)
            }
        }
        return $neu
    }

    # Writes the translation table as Markdown (UTF-8).
    # Machine-readable: table rows start with "|", the first two of them
    # are the header row and the separator line.
    function Write-UebersetzungsTabelle {
        param(
            [string]$Pfad,
            $Tabelle,
            $Treffer,
            [string]$PCName,
            [string]$Timestamp,
            [string]$ZeitraumWahl
        )
        $zeitraumText = @{
            '12h'    = 'Last 12 hours'
            '24h'    = 'Last 24 hours'
            '7d'     = 'Last 7 days'
            '30d'    = 'Last 30 days'
            'all'    = 'All (no filter)'
        }[$ZeitraumWahl]
        $typText = @{
            Computer = 'Computer'; Domaene = 'Domain'; User = 'User'; Name = 'Name'
            SID = 'SID'; IP = 'IP'; MAC = 'MAC'; DUID = 'DUID'; SSID = 'Wi-Fi/network'
            Seriennummer = 'Serial number'; ID = 'Device/machine ID'; ProduktID = 'Product ID'
        }
        $rang = @{
            Computer = 1; Domaene = 2; User = 3; Name = 4; SID = 5; IP = 6; MAC = 7; DUID = 8
            SSID = 9; Seriennummer = 10; ID = 11; ProduktID = 12
        }

        $sortiert = @($Tabelle | Sort-Object @{ Expression = { $rang[$_.Typ] } }, @{ Expression = { $_.Nr } })
        $anzeige = @(foreach ($e in $sortiert) {
            $t = $typText[$e.Typ]
            if ($e.Abgeleitet) { $t += ' (derived)' }
            [pscustomobject]@{ Typ = $t; Pseudonym = $e.Pseudonym; Original = $e.Original }
        })

        $bTyp = [math]::Max(3, [int](($anzeige | ForEach-Object { $_.Typ.Length }       | Measure-Object -Maximum).Maximum))
        $bPse = [math]::Max(9, [int](($anzeige | ForEach-Object { $_.Pseudonym.Length } | Measure-Object -Maximum).Maximum))
        $bOri = [math]::Max(8, [int](($anzeige | ForEach-Object { $_.Original.Length }  | Measure-Object -Maximum).Maximum))

        $zeilen = [System.Collections.Generic.List[string]]::new()
        $zeilen.Add("# Translation table - $PCName - $Timestamp")
        $zeilen.Add("")
        $zeilen.Add("> WARNING: Contains plain-text data and reverses the pseudonymisation.")
        $zeilen.Add("> Share only the Pseudo folder - without this file and without the Original folder.")
        $zeilen.Add("")
        $zeilen.Add("- Time range: $zeitraumText")
        $zeilen.Add("- Original folder: unchanged original data")
        $zeilen.Add("- Pseudo folder: pseudonymised data. Not included is data that cannot be reliably pseudonymised (memory dumps, registry export, Wi-Fi report, binary files) or that contains no relevant information. This data is only available in the 'Original' folder.")
        $zeilen.Add("- derived: a longer term found afterwards, e.g. the full name belonging to a shortened profile name")
        $zeilen.Add("- SID: computer/domain part replaced, the RID at the end (e.g. 500, 1001) is kept")
        $zeilen.Add("- MAC: replaced in all notations (with -, with : and without separators)")
        $zeilen.Add("- IP: pseudonyms from the documentation ranges 192.0.2.x, 198.51.100.x, 203.0.113.x and 2001:db8::")
        $zeilen.Add("")
        $zeilen.Add("## Leak check")
        $zeilen.Add("")
        if ($null -eq $Treffer -or @($Treffer).Count -eq 0) {
            $zeilen.Add("No remaining plain-text matches found in the Pseudo folder.")
        }
        else {
            $zeilen.Add("The following plain-text values still appear in the Pseudo folder as part of a longer word and were intentionally not replaced (standard term or very common word stem). Check before sharing:")
            $zeilen.Add("")
            foreach ($t in $Treffer) {
                $beispiele = (@($t.Woerter) | Select-Object -First 3) -join ', '
                $zeilen.Add("- Pseudo\" + $t.Datei + ": " + $typText[$t.Typ] + " '" + $t.Original + "' (" + $t.Anzahl + " matches, e.g. " + $beispiele + ")")
            }
        }
        $zeilen.Add("")
        $zeilen.Add("## Translation")
        $zeilen.Add("")
        $zeilen.Add("| " + 'Type'.PadRight($bTyp) + " | " + 'Pseudonym'.PadRight($bPse) + " | " + 'Original'.PadRight($bOri) + " |")
        $zeilen.Add("|" + ('-' * ($bTyp + 2)) + "|" + ('-' * ($bPse + 2)) + "|" + ('-' * ($bOri + 2)) + "|")
        foreach ($e in $anzeige) {
            $zeilen.Add("| " + $e.Typ.PadRight($bTyp) + " | " + $e.Pseudonym.PadRight($bPse) + " | " + $e.Original.PadRight($bOri) + " |")
        }
        $zeilen | Out-File -FilePath $Pfad -Encoding utf8
    }

    # =========================================================
    # System diagnostics
    # =========================================================

    function Add-Diagnostics {
        param(
            [string]$TempOrdner,
            [int]$Stunden,
            [datetime]$VonDatum,
            [string]$CsvOrdner = "",
            $Abgedeckt = $null,
            [scriptblock]$StatusCallback
        )

        # ---------------------------------------------------------
        # Operating system
        # ---------------------------------------------------------
        $osOrdner = Join-Path $TempOrdner "OperatingSystem"
        New-Item -Path $osOrdner -ItemType Directory -Force | Out-Null

        & $StatusCallback "Collecting MSInfo32..." $false
        try {
            Start-Process msinfo32.exe -ArgumentList "/nfo `"$osOrdner\MsInfo32.nfo`"" -Wait -WindowStyle Hidden
            & $StatusCallback "MSInfo32 collected" $true
        } catch { & $StatusCallback "MSInfo32 - error: $($_.Exception.Message)" $false }

        & $StatusCallback "Collecting Group Policy result..." $false
        try {
            gpresult /H (Join-Path $osOrdner "GPO_List.html") 2>$null | Out-Null
            & $StatusCallback "GPO report collected" $true
        } catch { & $StatusCallback "GPO report - error: $($_.Exception.Message)" $false }

        & $StatusCallback "Collecting system info..." $false
        try {
            systeminfo | Out-File -FilePath (Join-Path $osOrdner "SystemInfo.txt") -Encoding utf8
            & $StatusCallback "System info collected" $true
        } catch { & $StatusCallback "System info - error: $($_.Exception.Message)" $false }

        & $StatusCallback "Checking for crash dumps..." $false
        try {
            $dumpOrdner = Join-Path $TempOrdner "MemoryDumps"
            New-Item -Path $dumpOrdner -ItemType Directory -Force | Out-Null
            $statusText = @()

            $miniPath = "$env:SystemRoot\Minidump"
            if (Test-Path $miniPath) {
                $minidumps = Get-ChildItem -Path "$miniPath\*.dmp" -ErrorAction SilentlyContinue |
                    Where-Object { $Stunden -le 0 -or $_.LastWriteTime -ge $VonDatum }
                if ($minidumps) {
                    $minidumps | Copy-Item -Destination $dumpOrdner -Force -ErrorAction SilentlyContinue
                    $statusText += "Minidump(s) found in the time range and copied: $($minidumps.Count)"
                } else {
                    $statusText += "No minidumps found in the selected time range."
                }
            } else {
                $statusText += "No minidump folder found."
            }

            $fullDump = "$env:SystemRoot\memory.dmp"
            if (Test-Path $fullDump) {
                $item = Get-Item $fullDump
                if ($Stunden -le 0 -or $item.LastWriteTime -ge $VonDatum) {
                    Copy-Item -Path $fullDump -Destination $dumpOrdner -Force -ErrorAction SilentlyContinue
                    $statusText += "Full memory dump found in the time range and copied."
                } else {
                    $statusText += "Full memory dump is outside the selected time range."
                }
            } else {
                $statusText += "No full memory dump found."
            }

            $statusText -join "`r`n" | Out-File -FilePath (Join-Path $osOrdner "DumpStatus.txt") -Encoding utf8
            & $StatusCallback "Crash dumps processed" $true
        } catch { & $StatusCallback "Crash dumps - error: $($_.Exception.Message)" $false }

        & $StatusCallback "Collecting service list..." $false
        try {
            $daten = Get-Service | Sort-Object Status | Select-Object Name, DisplayName, Status, StartType
            $daten | Format-Table -AutoSize | Out-File -FilePath (Join-Path $osOrdner "Services.txt") -Encoding utf8
            Export-PseudoCsv -Daten $daten -CsvOrdner $CsvOrdner -CsvRel "OperatingSystem\Services.csv" -TxtRel "OperatingSystem\Services.txt" -Abgedeckt $Abgedeckt
            & $StatusCallback "Service list collected" $true
        } catch { & $StatusCallback "Service list - error: $($_.Exception.Message)" $false }

        & $StatusCallback "Collecting process list..." $false
        try {
            Get-Process | Sort-Object WS -Descending |
                Select-Object Name, Id, CPU, @{Name='WS(MB)';Expression={[math]::Round($_.WS/1MB,2)}} |
                Export-Csv -Path (Join-Path $osOrdner "Processes.csv") -NoTypeInformation -Encoding UTF8
            & $StatusCallback "Process list collected" $true
        } catch { & $StatusCallback "Process list - error: $($_.Exception.Message)" $false }

        & $StatusCallback "Collecting hotfix list..." $false
        try {
            $daten = Get-HotFix | Sort-Object InstalledOn -Descending
            $daten | Out-File -FilePath (Join-Path $osOrdner "Hotfixes.txt") -Encoding utf8
            Export-PseudoCsv -Daten ($daten | Select-Object Source, Description, HotFixID, InstalledBy, InstalledOn) -CsvOrdner $CsvOrdner -CsvRel "OperatingSystem\Hotfixes.csv" -TxtRel "OperatingSystem\Hotfixes.txt" -Abgedeckt $Abgedeckt
            & $StatusCallback "Hotfix list collected" $true
        } catch { & $StatusCallback "Hotfix list - error: $($_.Exception.Message)" $false }

        & $StatusCallback "Collecting scheduled tasks..." $false
        try {
            $taskListe = Get-ScheduledTask | ForEach-Object {
                $info = $_ | Get-ScheduledTaskInfo -ErrorAction SilentlyContinue
                [pscustomobject]@{
                    TaskName    = $_.TaskName
                    State       = $_.State
                    LastRunTime = $info.LastRunTime
                    NextRunTime = $info.NextRunTime
                }
            }
            if ($Stunden -gt 0) {
                $taskListe = $taskListe | Where-Object { -not $_.LastRunTime -or $_.LastRunTime -ge $VonDatum }
            }
            $daten = $taskListe | Sort-Object TaskName
            $daten | Format-Table -AutoSize | Out-File -FilePath (Join-Path $osOrdner "Taskscheduler.txt") -Encoding utf8
            Export-PseudoCsv -Daten $daten -CsvOrdner $CsvOrdner -CsvRel "OperatingSystem\Taskscheduler.csv" -TxtRel "OperatingSystem\Taskscheduler.txt" -Abgedeckt $Abgedeckt
            & $StatusCallback "Scheduled tasks collected" $true
        } catch { & $StatusCallback "Scheduled tasks - error: $($_.Exception.Message)" $false }

        & $StatusCallback "Collecting BCD information..." $false
        try {
            bcdedit /enum | Out-File -FilePath (Join-Path $osOrdner "BCD.txt") -Encoding utf8
            & $StatusCallback "BCD information collected" $true
        } catch { & $StatusCallback "BCD information - error: $($_.Exception.Message)" $false }

        & $StatusCallback "Collecting PnP device list..." $false
        try {
            $daten = Get-CimInstance Win32_PnPEntity | Select-Object Name, DeviceID, Status, Manufacturer
            $daten | Out-File -FilePath (Join-Path $osOrdner "PNP_Devices.txt") -Encoding utf8
            Export-PseudoCsv -Daten $daten -CsvOrdner $CsvOrdner -CsvRel "OperatingSystem\PNP_Devices.csv" -TxtRel "OperatingSystem\PNP_Devices.txt" -Abgedeckt $Abgedeckt
            & $StatusCallback "PnP device list collected" $true
        } catch { & $StatusCallback "PnP device list - error: $($_.Exception.Message)" $false }

        & $StatusCallback "Collecting Windows Update log..." $false
        try {
            Get-WindowsUpdateLog -LogPath (Join-Path $osOrdner "WindowsUpdateLog.txt") -ErrorAction SilentlyContinue | Out-Null
            & $StatusCallback "Windows Update log collected" $true
        } catch { & $StatusCallback "Windows Update log - error: $($_.Exception.Message)" $false }

        # ---------------------------------------------------------
        # Applications
        # ---------------------------------------------------------
        $appOrdner = Join-Path $TempOrdner "Application"
        New-Item -Path $appOrdner -ItemType Directory -Force | Out-Null

        & $StatusCallback "Collecting installed programs..." $false
        try {
            $uninstallPfade = @(
                "HKLM:\Software\Microsoft\Windows\CurrentVersion\Uninstall\*",
                "HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*"
            )
            $apps = Get-ItemProperty -Path $uninstallPfade -ErrorAction SilentlyContinue |
                Where-Object { $_.DisplayName } |
                Select-Object DisplayName, DisplayVersion, Publisher, InstallDate

            if ($Stunden -gt 0) {
                $apps = $apps | Where-Object {
                    if (-not $_.InstallDate) { return $true }
                    try {
                        $d = [datetime]::ParseExact($_.InstallDate, "yyyyMMdd", $null)
                        return $d -ge $VonDatum
                    } catch { return $true }
                }
            }
            $daten = $apps | Sort-Object InstallDate
            $daten | Out-File -FilePath (Join-Path $appOrdner "Installed_Apps.txt") -Encoding utf8
            Export-PseudoCsv -Daten $daten -CsvOrdner $CsvOrdner -CsvRel "Application\Installed_Apps.csv" -TxtRel "Application\Installed_Apps.txt" -Abgedeckt $Abgedeckt
            & $StatusCallback "Installed programs collected" $true
        } catch { & $StatusCallback "Installed programs - error: $($_.Exception.Message)" $false }

        & $StatusCallback "Collecting Appx packages..." $false
        try {
            $daten = Get-AppxPackage | Select-Object PackageFullName | Sort-Object PackageFullName
            $daten | Out-File -FilePath (Join-Path $appOrdner "Installed_Appx.txt") -Encoding utf8
            Export-PseudoCsv -Daten $daten -CsvOrdner $CsvOrdner -CsvRel "Application\Installed_Appx.csv" -TxtRel "Application\Installed_Appx.txt" -Abgedeckt $Abgedeckt
            & $StatusCallback "Appx packages collected" $true
        } catch { & $StatusCallback "Appx packages - error: $($_.Exception.Message)" $false }

        & $StatusCallback "Collecting autostart entries..." $false
        try {
            $daten = Get-CimInstance Win32_StartupCommand | Select-Object Name, Command, Location, User
            $daten | Format-List | Out-File -FilePath (Join-Path $appOrdner "Startup_Processes.txt") -Encoding utf8
            Export-PseudoCsv -Daten $daten -CsvOrdner $CsvOrdner -CsvRel "Application\Startup_Processes.csv" -TxtRel "Application\Startup_Processes.txt" -Abgedeckt $Abgedeckt
            & $StatusCallback "Autostart entries collected" $true
        } catch { & $StatusCallback "Autostart entries - error: $($_.Exception.Message)" $false }

        & $StatusCallback "Collecting SetupAPI application log..." $false
        try {
            $setupApiApp = "$env:SystemRoot\INF\setupapi.app.log"
            if (Test-Path $setupApiApp) { Copy-Item -Path $setupApiApp -Destination $appOrdner -Force }
            & $StatusCallback "SetupAPI application log collected" $true
        } catch { & $StatusCallback "SetupAPI application log - error: $($_.Exception.Message)" $false }

        # ---------------------------------------------------------
        # Drivers
        # ---------------------------------------------------------
        $drvOrdner = Join-Path $TempOrdner "Driver"
        New-Item -Path $drvOrdner -ItemType Directory -Force | Out-Null

        & $StatusCallback "Collecting driver store..." $false
        try {
            Dism /online /Get-Drivers /All /Format:Table |
                Out-File -FilePath (Join-Path $drvOrdner "Driver_Store.txt") -Encoding utf8
            & $StatusCallback "Driver store collected" $true
        } catch { & $StatusCallback "Driver store - error: $($_.Exception.Message)" $false }

        & $StatusCallback "Collecting devices in error state..." $false
        try {
            pnputil /enum-devices /problem /ids |
                Out-File -FilePath (Join-Path $drvOrdner "Error_State_Drivers.txt") -Encoding utf8
            & $StatusCallback "Devices in error state collected" $true
        } catch { & $StatusCallback "Devices in error state - error: $($_.Exception.Message)" $false }

        & $StatusCallback "Collecting driver list..." $false
        try {
            $treiber = Get-CimInstance Win32_PnPSignedDriver
            $liste   = $treiber | Select-Object DeviceName, DriverVersion, DriverDate | Sort-Object DeviceName
            $liste | Out-File -FilePath (Join-Path $drvOrdner "Driver_List.txt") -Encoding utf8
            $treiber | Select-Object * | Out-File -FilePath (Join-Path $drvOrdner "Driver_Details.txt") -Encoding utf8
            Export-PseudoCsv -Daten $liste -CsvOrdner $CsvOrdner -CsvRel "Driver\Driver_List.csv" -TxtRel "Driver\Driver_List.txt" -Abgedeckt $Abgedeckt
            Export-PseudoCsv -Daten ($treiber | Select-Object * -ExcludeProperty Cim*) -CsvOrdner $CsvOrdner -CsvRel "Driver\Driver_Details.csv" -TxtRel "Driver\Driver_Details.txt" -Abgedeckt $Abgedeckt
            & $StatusCallback "Driver list collected" $true
        } catch { & $StatusCallback "Driver list - error: $($_.Exception.Message)" $false }

        & $StatusCallback "Collecting SetupAPI device log..." $false
        try {
            $setupApiDev = "$env:SystemRoot\INF\setupapi.dev.log"
            if (Test-Path $setupApiDev) { Copy-Item -Path $setupApiDev -Destination $drvOrdner -Force }
            & $StatusCallback "SetupAPI device log collected" $true
        } catch { & $StatusCallback "SetupAPI device log - error: $($_.Exception.Message)" $false }

        # ---------------------------------------------------------
        # Graphics
        # ---------------------------------------------------------
        $gfxOrdner = Join-Path $TempOrdner "Graphics"
        New-Item -Path $gfxOrdner -ItemType Directory -Force | Out-Null

        & $StatusCallback "Collecting DirectX diagnostics..." $false
        try {
            Start-Process dxdiag.exe -ArgumentList "/t `"$gfxOrdner\DXdiag.txt`"" -Wait -WindowStyle Hidden
            & $StatusCallback "DirectX diagnostics collected" $true
        } catch { & $StatusCallback "DirectX diagnostics - error: $($_.Exception.Message)" $false }

        & $StatusCallback "Collecting graphics/monitor details..." $false
        try {
            $vc = Get-CimInstance Win32_VideoController
            $vc | Select-Object Caption, CurrentHorizontalResolution, CurrentVerticalResolution, CurrentRefreshRate, DriverVersion |
                Out-File -FilePath (Join-Path $gfxOrdner "Video.txt") -Encoding utf8
            $vc | Select-Object * | Out-File -FilePath (Join-Path $gfxOrdner "Video.txt") -Append -Encoding utf8
            Export-PseudoCsv -Daten ($vc | Select-Object * -ExcludeProperty Cim*) -CsvOrdner $CsvOrdner -CsvRel "Graphics\Video.csv" -TxtRel "Graphics\Video.txt" -Abgedeckt $Abgedeckt

            $mon = Get-CimInstance -Namespace root\wmi -ClassName WmiMonitorID -ErrorAction SilentlyContinue |
                Select-Object InstanceName, YearOfManufacture, WeekOfManufacture, Active
            $mon | Out-File -FilePath (Join-Path $gfxOrdner "Monitor.txt") -Encoding utf8
            Export-PseudoCsv -Daten $mon -CsvOrdner $CsvOrdner -CsvRel "Graphics\Monitor.csv" -TxtRel "Graphics\Monitor.txt" -Abgedeckt $Abgedeckt
            & $StatusCallback "Graphics/monitor details collected" $true
        } catch { & $StatusCallback "Graphics/monitor details - error: $($_.Exception.Message)" $false }

        # ---------------------------------------------------------
        # Network
        # ---------------------------------------------------------
        $netOrdner = Join-Path $TempOrdner "Network"
        New-Item -Path $netOrdner -ItemType Directory -Force | Out-Null

        & $StatusCallback "Collecting network configuration..." $false
        try {
            ipconfig /all | Out-File -FilePath (Join-Path $netOrdner "IPConfig_all.txt") -Encoding utf8
            netsh lan show interfaces |
                Out-File -FilePath (Join-Path $netOrdner "Current_Wired_Network_Interfaces.txt") -Encoding utf8
            netsh lan show profiles |
                Out-File -FilePath (Join-Path $netOrdner "Wired_Profiles.txt") -Encoding utf8
            netsh lan show settings |
                Out-File -FilePath (Join-Path $netOrdner "Wired_Settings.txt") -Encoding utf8
            $na = Get-NetAdapterAdvancedProperty
            $na | Out-File -FilePath (Join-Path $netOrdner "Net_Adapter_Adv_Properties.txt") -Encoding utf8
            Export-PseudoCsv -Daten ($na | Select-Object Name, DisplayName, DisplayValue, RegistryKeyword) -CsvOrdner $CsvOrdner -CsvRel "Network\Net_Adapter_Adv_Properties.csv" -TxtRel "Network\Net_Adapter_Adv_Properties.txt" -Abgedeckt $Abgedeckt
            netsh mbn show interfaces |
                Out-File -FilePath (Join-Path $netOrdner "Broadband_Adapter.txt") -Encoding utf8
            & $StatusCallback "Network configuration collected" $true
        } catch { & $StatusCallback "Network configuration - error: $($_.Exception.Message)" $false }

        & $StatusCallback "Collecting Wi-Fi report..." $false
        try {
            netsh wlan show wlanreport | Out-Null
            $wlanReport = "$env:ProgramData\Microsoft\Windows\wlanreport\wlan-report-latest.html"
            if (Test-Path $wlanReport) { Copy-Item -Path $wlanReport -Destination $netOrdner -Force }
            & $StatusCallback "Wi-Fi report collected" $true
        } catch { & $StatusCallback "Wi-Fi report - error: $($_.Exception.Message)" $false }

        & $StatusCallback "Running ping test (localhost, google.de)..." $false
        try {
            $pingOut = @()
            $pingOut += "---- PING LOCALHOST ----"
            $pingOut += (Test-Connection -ComputerName localhost -Count 4 -ErrorAction SilentlyContinue | Out-String)
            $pingOut += "---- PING GOOGLE.DE ----"
            $pingOut += (Test-Connection -ComputerName google.de -Count 4 -ErrorAction SilentlyContinue | Out-String)
            $pingOut | Out-File -FilePath (Join-Path $netOrdner "Ping_Test.txt") -Encoding utf8
            & $StatusCallback "Ping test completed" $true
        } catch { & $StatusCallback "Ping test - error: $($_.Exception.Message)" $false }

        # ---------------------------------------------------------
        # Power
        # ---------------------------------------------------------
        $pwrOrdner = Join-Path $TempOrdner "Power"
        New-Item -Path $pwrOrdner -ItemType Directory -Force | Out-Null

        & $StatusCallback "Collecting power settings..." $false
        try {
            $pwrSchemesDatei = Join-Path $pwrOrdner "Power_Schemes.txt"
            powercfg /list | Out-File -FilePath $pwrSchemesDatei -Encoding utf8
            powercfg /query | Out-File -FilePath $pwrSchemesDatei -Append -Encoding utf8
            powercfg /a | Out-File -FilePath (Join-Path $pwrOrdner "Available_Sleepstates.txt") -Encoding utf8
            powercfg /devicequery wake_armed |
                Out-File -FilePath (Join-Path $pwrOrdner "Device_Wake_Armed.txt") -Encoding utf8
            powercfg /lastwake | Out-File -FilePath (Join-Path $pwrOrdner "Lastwake.txt") -Encoding utf8
            powercfg /waketimers | Out-File -FilePath (Join-Path $pwrOrdner "Waketimers.txt") -Encoding utf8
            powercfg /requests | Out-File -FilePath (Join-Path $pwrOrdner "Power_Requests.txt") -Encoding utf8
            powercfg /energy /output (Join-Path $pwrOrdner "Energy.html") /duration 30 | Out-Null
            powercfg /sleepstudy /output (Join-Path $pwrOrdner "Sleepstudy.html") | Out-Null

            # Derive the battery report duration (days) from the selected time range, otherwise the default of 14 days
            $tageDauer = if ($Stunden -gt 0) { [math]::Max(1, [math]::Ceiling($Stunden/24)) } else { 14 }
            powercfg /batteryreport /output (Join-Path $pwrOrdner "Battery_Report.html") /duration $tageDauer | Out-Null
            & $StatusCallback "Power settings collected" $true
        } catch { & $StatusCallback "Power settings - error: $($_.Exception.Message)" $false }

        # ---------------------------------------------------------
        # System (board / RAM)
        # ---------------------------------------------------------
        $sysOrdner = Join-Path $TempOrdner "System"
        New-Item -Path $sysOrdner -ItemType Directory -Force | Out-Null

        & $StatusCallback "Collecting board and memory information..." $false
        try {
            $board = Get-CimInstance Win32_BaseBoard | Select-Object Manufacturer, Product, SerialNumber
            $board | Out-File -FilePath (Join-Path $sysOrdner "System_Board.txt") -Encoding utf8
            Export-PseudoCsv -Daten $board -CsvOrdner $CsvOrdner -CsvRel "System\System_Board.csv" -TxtRel "System\System_Board.txt" -Abgedeckt $Abgedeckt

            $mm = Get-Mmagent
            $mm | Out-File -FilePath (Join-Path $sysOrdner "Memory_Info.txt") -Encoding utf8
            $capacityGB = @{Name='Capacity(GB)';Expression={$_.Capacity/1GB}}
            $ram = Get-CimInstance Win32_PhysicalMemory |
                Select-Object Tag, BankLabel, DeviceLocator, $capacityGB, Speed, Manufacturer, PartNumber, SerialNumber
            $ram | Format-Table -AutoSize |
                Out-File -FilePath (Join-Path $sysOrdner "Memory_Info.txt") -Append -Encoding utf8
            Export-PseudoCsv -Daten $mm  -CsvOrdner $CsvOrdner -CsvRel "System\Memory_MMAgent.csv" -TxtRel "System\Memory_Info.txt" -Abgedeckt $Abgedeckt
            Export-PseudoCsv -Daten $ram -CsvOrdner $CsvOrdner -CsvRel "System\Memory_Module.csv" -TxtRel "System\Memory_Info.txt" -Abgedeckt $Abgedeckt
            & $StatusCallback "Board and memory information collected" $true
        } catch { & $StatusCallback "Board and memory information - error: $($_.Exception.Message)" $false }

        # ---------------------------------------------------------
        # Storage
        # ---------------------------------------------------------
        $stgOrdner = Join-Path $TempOrdner "Storage"
        New-Item -Path $stgOrdner -ItemType Directory -Force | Out-Null

        & $StatusCallback "Collecting disk details..." $false
        try {
            $disks = Get-CimInstance Win32_DiskDrive
            $disks | Format-List * | Out-File -FilePath (Join-Path $stgOrdner "Disk_Drives.txt") -Encoding utf8
            Export-PseudoCsv -Daten ($disks | Select-Object * -ExcludeProperty Cim*) -CsvOrdner $CsvOrdner -CsvRel "Storage\Disk_Drives.csv" -TxtRel "Storage\Disk_Drives.txt" -Abgedeckt $Abgedeckt

            $parts = Get-CimInstance Win32_DiskPartition
            $parts | Format-List * | Out-File -FilePath (Join-Path $stgOrdner "Disk_Volumes.txt") -Encoding utf8
            Export-PseudoCsv -Daten ($parts | Select-Object * -ExcludeProperty Cim*) -CsvOrdner $CsvOrdner -CsvRel "Storage\Disk_Volumes.csv" -TxtRel "Storage\Disk_Volumes.txt" -Abgedeckt $Abgedeckt
            & $StatusCallback "Disk details collected" $true
        } catch { & $StatusCallback "Disk details - error: $($_.Exception.Message)" $false }

        # ---------------------------------------------------------
        # Security
        # ---------------------------------------------------------
        $secOrdner = Join-Path $TempOrdner "Security"
        New-Item -Path $secOrdner -ItemType Directory -Force | Out-Null

        & $StatusCallback "Collecting security information (BitLocker/TPM)..." $false
        try {
            manage-bde -status | Out-File -FilePath (Join-Path $secOrdner "Bitlocker_Status.txt") -Encoding utf8
            manage-bde $env:SystemDrive -protectors -get -type TPM |
                Out-File -FilePath (Join-Path $secOrdner "Bitlocker_PCRs.txt") -Encoding utf8
            $tpm = Get-Tpm
            $tpm | Out-File -FilePath (Join-Path $secOrdner "TPM.txt") -Encoding utf8
            Export-PseudoCsv -Daten $tpm -CsvOrdner $CsvOrdner -CsvRel "Security\TPM.csv" -TxtRel "Security\TPM.txt" -Abgedeckt $Abgedeckt
            & $StatusCallback "Security information collected" $true
        } catch { & $StatusCallback "Security information - error: $($_.Exception.Message)" $false }

        # ---------------------------------------------------------
        # USB
        # ---------------------------------------------------------
        $usbOrdner = Join-Path $TempOrdner "USB"
        New-Item -Path $usbOrdner -ItemType Directory -Force | Out-Null

        & $StatusCallback "Collecting USB device list..." $false
        try {
            # With Get-CimInstance, Dependent is a CIM reference, not a WMI path;
            # Get-CimInstance -InputObject loads the complete device object.
            $usb = Get-CimInstance Win32_USBControllerDevice | ForEach-Object {
                Get-CimInstance -InputObject $_.Dependent -ErrorAction SilentlyContinue
            } | Sort-Object Manufacturer, Name | Select-Object Manufacturer, Name, Description, Service, DeviceID
            $usb | Format-Table -AutoSize | Out-File -FilePath (Join-Path $usbOrdner "USB_Devices.txt") -Encoding utf8
            Export-PseudoCsv -Daten $usb -CsvOrdner $CsvOrdner -CsvRel "USB\USB_Devices.csv" -TxtRel "USB\USB_Devices.txt" -Abgedeckt $Abgedeckt
            & $StatusCallback "USB device list collected" $true
        } catch { & $StatusCallback "USB device list - error: $($_.Exception.Message)" $false }

        # ---------------------------------------------------------
        # Registry export: HKLM\HARDWARE, HKLM\SOFTWARE, HKLM\SYSTEM
        # The SECURITY and SAM hives are deliberately NOT exported: accessing
        # them matches the pattern of credential dumping and triggers alerts
        # in behaviour-based security software (EDR). They contain no data
        # relevant for troubleshooting.
        # Note: .reg files stay UTF-16LE (Windows default).
        # ---------------------------------------------------------
        $regOrdner = Join-Path $TempOrdner "Registry"
        New-Item -Path $regOrdner -ItemType Directory -Force | Out-Null

        & $StatusCallback "Exporting registry HARDWARE/SOFTWARE/SYSTEM (this may take a while)..." $false
        $regFehler = @()
        foreach ($zweig in @('HARDWARE', 'SOFTWARE', 'SYSTEM')) {
            try {
                $regFile = Join-Path $regOrdner "HKLM_$zweig.reg"
                reg.exe export "HKLM\$zweig" $regFile /y 2>$null | Out-Null
                if ($LASTEXITCODE -ne 0) { $regFehler += $zweig }
            }
            catch { $regFehler += $zweig }
        }
        if ($regFehler.Count -eq 0) {
            & $StatusCallback "Registry exported (HARDWARE, SOFTWARE, SYSTEM - without SECURITY and SAM)" $true
        }
        else {
            & $StatusCallback "Registry export incomplete, failed: $($regFehler -join ', ')" $false
        }
    }

    # =========================================================
    # Main flow
    # =========================================================

    function Invoke-Collect {
        param(
            [string]$ZeitraumWahl,
            [string]$ZielPfad,
            [ValidateSet('full', 'small')]
            [string]$Umfang = 'full',
            [string]$Ticket = '',
            [scriptblock]$StatusCallback
        )

        # Clean up the ticket: only file-name-safe characters, max. 10, with "_" as separator.
        $ticketPraefix = ''
        if (-not [string]::IsNullOrWhiteSpace($Ticket)) {
            $t = ($Ticket -replace '[^0-9A-Za-z#_.-]', '').Trim()
            if ($t.Length -gt 10) { $t = $t.Substring(0, 10) }
            if ($t) { $ticketPraefix = "${t}_" }
        }

        $laufStart = Get-Date
        $stunden   = Get-StundenVonZeitraum -Z $ZeitraumWahl
        $vonDatum  = if ($stunden -gt 0) { (Get-Date).AddHours(-$stunden) } else { [datetime]::MinValue }
        $timestamp = Get-Date -Format "yyyyMMdd_HHmmss"

        # Layout of the temp folder = layout of the final ZIP:
        #   <PC>_<timestamp>_TranslationTable.md
        #   Original\   unchanged original data
        #   Pseudo\     pseudonymised copy
        $rootOrdner   = Join-Path $TempBase "LogCollector_$timestamp"
        $tempOrdner   = Join-Path $rootOrdner "Original"
        $pseudoOrdner = Join-Path $rootOrdner "Pseudo"
        $abgedeckt    = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
        $zipPfad      = $null
        $zipBehalten  = $false

        # Encoding cache for this run (cleared in finally)
        $global:LogCollectorEncodingCache = [System.Collections.Generic.Dictionary[string,object]]::new([System.StringComparer]::OrdinalIgnoreCase)

        try {
            New-Item -Path $tempOrdner   -ItemType Directory -Force | Out-Null
            New-Item -Path $pseudoOrdner -ItemType Directory -Force | Out-Null

            # ---- Event logs ----
            foreach ($log in $Logs) {
                & $StatusCallback "Collecting event log: $($log.Name)..." $false

                $evtx = Join-Path $tempOrdner "$($log.Name).evtx"

                try {
                    if ($stunden -gt 0) {
                        $query = "*[System[TimeCreated[timediff(@SystemTime) <= $($stunden * 3600000)]]]"
                        $ausgabe = wevtutil epl $log.Log $evtx /q:"$query" 2>&1
                    } else {
                        $ausgabe = wevtutil epl $log.Log $evtx 2>&1
                    }
                    # try/catch does not catch errors of external programs - check the exit code
                    if ($LASTEXITCODE -ne 0 -or -not (Test-Path -LiteralPath $evtx)) {
                        $grund = (@($ausgabe) | ForEach-Object { "$_" } | Where-Object { $_.Trim() }) -join ' '
                        if (-not $grund) { $grund = "Exit code $LASTEXITCODE" }
                        & $StatusCallback "Event log $($log.Name) - error: $grund" $false
                    }
                    else {
                        & $StatusCallback "Event log $($log.Name) collected" $true
                    }
                }
                catch {
                    & $StatusCallback "Event log $($log.Name) - error: $($_.Exception.Message)" $false
                }
            }

            # ---- WER files ----
            & $StatusCallback "Collecting WER files..." $false

            if (Test-Path $WerPfad) {
                $werOrdner = Join-Path $tempOrdner "WER"
                New-Item -Path $werOrdner -ItemType Directory -Force | Out-Null

                Get-ChildItem -Path $WerPfad -Recurse -ErrorAction SilentlyContinue |
                    Where-Object {
                        -not $_.PSIsContainer -and (
                            $stunden -lt 0 -or $_.CreationTime -ge $vonDatum
                        )
                    } |
                    ForEach-Object {
                        $rel  = $_.FullName.Substring($WerPfad.Length).TrimStart('\')
                        $dest = Join-Path $werOrdner $rel
                        $dir  = Split-Path $dest -Parent
                        if (-not (Test-Path $dir)) { New-Item -Path $dir -ItemType Directory -Force | Out-Null }
                        Copy-Item -Path $_.FullName -Destination $dest -Force -ErrorAction SilentlyContinue
                    }

                & $StatusCallback "WER files collected" $true
            }
            else {
                & $StatusCallback "WER path not found - skipped." $false
            }

            # ---- Extended system diagnostics (full log only) ----
            if ($Umfang -eq 'full') {
                Add-Diagnostics -TempOrdner $tempOrdner -Stunden $stunden -VonDatum $vonDatum -CsvOrdner $pseudoOrdner -Abgedeckt $abgedeckt -StatusCallback $StatusCallback
            }
            else {
                & $StatusCallback "Small log selected - system diagnostics skipped." $false
            }

            # =================================================
            # Pseudonymised copy (Pseudo folder)
            # On a serious error the folder is discarded, so that
            # no half-pseudonymised data ends up in the ZIP.
            # =================================================
            $pseudoOk      = $false
            $zaehler       = New-PseudoZaehler
            $tabelle       = @()
            $treffer       = @()
            $tabellenDatei = $null

            do {
                # ---- P1: inventory ----
                & $StatusCallback "Detecting personal data..." $false
                try {
                    $tabelle = @(Get-PseudoInventur -TempOrdner $tempOrdner -Zaehler $zaehler -StatusCallback $StatusCallback)
                    $uebersicht = ($tabelle | Group-Object Typ | Sort-Object Name | ForEach-Object { "$($_.Count) $(Get-TypName $_.Name)" }) -join ', '
                    & $StatusCallback "System sources inventoried: $uebersicht" $true
                }
                catch {
                    & $StatusCallback "Inventory - error: $($_.Exception.Message)" $false
                    break
                }
                if ($tabelle.Count -eq 0) {
                    & $StatusCallback "No personal data found" $false
                    break
                }

                # ---- P2: event logs -> CSV ----
                & $StatusCallback "Converting event logs to CSV..." $false
                try {
                    $n = Convert-EvtxZuCsv -TempOrdner $tempOrdner -PseudoOrdner $pseudoOrdner -Logs $Logs -StatusCallback $StatusCallback
                    & $StatusCallback "Event logs converted to CSV ($n logs)" $true
                }
                catch { & $StatusCallback "Event log CSV - error: $($_.Exception.Message)" $false }

                # ---- P3: MsInfo32 (.nfo) as Markdown - full log only ----
                # Uses the .nfo already collected, no second msinfo32 run.
                if ($Umfang -eq 'full') {
                    & $StatusCallback "Converting MsInfo32 to Markdown..." $false
                    try {
                        $nfo = Join-Path $tempOrdner "OperatingSystem\MsInfo32.nfo"
                        if ((Test-Path -LiteralPath $nfo) -and (Get-Item -LiteralPath $nfo).Length -gt 0) {
                            $msDir = Join-Path $pseudoOrdner "OperatingSystem"
                            if (-not (Test-Path $msDir)) { New-Item -Path $msDir -ItemType Directory -Force | Out-Null }
                            Convert-NfoZuMarkdown -Quelle $nfo -Ziel (Join-Path $msDir "MsInfo32.md") -Titel "OperatingSystem\MsInfo32" -StatusCallback $StatusCallback
                            & $StatusCallback "MsInfo32 converted to Markdown" $true
                        }
                        else {
                            & $StatusCallback "MsInfo32.nfo not found - skipped." $false
                        }
                    }
                    catch { & $StatusCallback "MsInfo32 Markdown - error: $($_.Exception.Message)" $false }
                }

                # ---- P4: assemble files ----
                & $StatusCallback "Assembling pseudonymisation files..." $false
                try {
                    $n = Copy-PseudoQuellen -TempOrdner $tempOrdner -PseudoOrdner $pseudoOrdner -Abgedeckt $abgedeckt -StatusCallback $StatusCallback
                    & $StatusCallback "Pseudonymisation files assembled ($n files, $($abgedeckt.Count) tables as CSV)" $true
                }
                catch { & $StatusCallback "Assembly - error: $($_.Exception.Message)" $false }

                # ---- P5a: pattern search for technical identifiers ----
                & $StatusCallback "Searching for technical identifiers (SID, MAC, private IPs)..." $false
                try {
                    $funde = Find-PseudoMuster -PseudoOrdner $pseudoOrdner -StatusCallback $StatusCallback
                    $neu   = @(Add-PseudoMusterFunde -Tabelle $tabelle -Funde $funde -Zaehler $zaehler)
                    $tabelle += $neu
                    $uebersicht = ($neu | Group-Object Typ | Sort-Object Name | ForEach-Object { "$($_.Count) $(Get-TypName $_.Name)" }) -join ', '
                    if (-not $uebersicht) { $uebersicht = 'none' }
                    & $StatusCallback "Additionally found in the files: $uebersicht" $true
                }
                catch {
                    & $StatusCallback "Pattern search - error: $($_.Exception.Message)" $false
                    break
                }

                # ---- P5: pseudonymise (serious error -> discard folder) ----
                & $StatusCallback "Pseudonymising files..." $false
                try {
                    $ersetzer = New-PseudoErsetzer -Tabelle $tabelle
                    $n = Invoke-PseudoOrdner -PseudoOrdner $pseudoOrdner -Regex $ersetzer.Regex -Eval $ersetzer.Eval -StatusCallback $StatusCallback
                    & $StatusCallback "Files pseudonymised ($n files, $($ersetzer.Anzahl) values incl. spelling variants)" $true
                }
                catch {
                    & $StatusCallback "Pseudonymisation - error: $($_.Exception.Message)" $false
                    break
                }

                # ---- P6: leak check with additional pseudonymisation ----
                # Longer words found (e.g. "Jonathan" for "jonat") are added as
                # derived entries and replaced; up to 3 passes.
                & $StatusCallback "Checking for remaining plain-text data..." $false
                try {
                    $abgeleitetGesamt = 0
                    $treffer = @(Test-PseudoLeak -PseudoOrdner $pseudoOrdner -Tabelle $tabelle -StatusCallback $StatusCallback)
                    for ($runde = 1; $runde -le 3 -and $treffer.Count -gt 0; $runde++) {
                        $neu = @(Add-PseudoAbleitungen -Tabelle $tabelle -Treffer $treffer -Zaehler $zaehler)
                        if ($neu.Count -eq 0) { break }
                        $tabelle += $neu
                        $abgeleitetGesamt += $neu.Count

                        $ersetzerNeu = New-PseudoErsetzer -Tabelle $neu
                        [void](Invoke-PseudoOrdner -PseudoOrdner $pseudoOrdner -Regex $ersetzerNeu.Regex -Eval $ersetzerNeu.Eval -StatusCallback $StatusCallback)

                        $treffer = @(Test-PseudoLeak -PseudoOrdner $pseudoOrdner -Tabelle $tabelle -StatusCallback $StatusCallback)
                    }

                    if ($abgeleitetGesamt -gt 0) {
                        & $StatusCallback "Leak check: $abgeleitetGesamt derived terms (e.g. full names) pseudonymised in addition" $true
                    }
                    if ($treffer.Count -eq 0) {
                        & $StatusCallback "Leak check: no plain-text matches left" $true
                    }
                    else {
                        $dateienMitTreffer = @($treffer | Select-Object -ExpandProperty Datei -Unique)
                        & $StatusCallback "WARNING: $($treffer.Count) plain-text matches in $($dateienMitTreffer.Count) files not replaced - check before sharing (details in the translation table)" $false
                        foreach ($t in @($treffer | Select-Object -First 20)) {
                            & $StatusCallback "   Pseudo\$($t.Datei) ($(Get-TypName $t.Typ), $($t.Anzahl)x)" $false
                        }
                        if ($treffer.Count -gt 20) {
                            & $StatusCallback "   more matches: see translation table" $false
                        }
                    }
                }
                catch { & $StatusCallback "Leak check - error: $($_.Exception.Message)" $false }

                $pseudoOk = $true
            } while ($false)

            if (-not $pseudoOk) {
                if (Test-Path $pseudoOrdner) { Remove-Item -Path $pseudoOrdner -Recurse -Force -ErrorAction SilentlyContinue }
                & $StatusCallback "Pseudonymised data discarded - the ZIP contains only the Original folder" $false
            }
            else {
                # ---- P7: translation table (Markdown, root of the ZIP) ----
                & $StatusCallback "Writing translation table..." $false
                try {
                    $tabellenDatei = Join-Path $rootOrdner "${ticketPraefix}${PCName}_${timestamp}_TranslationTable.md"
                    Write-UebersetzungsTabelle -Pfad $tabellenDatei -Tabelle $tabelle -Treffer $treffer -PCName $PCName -Timestamp $timestamp -ZeitraumWahl $ZeitraumWahl
                    & $StatusCallback "Translation table written" $true
                }
                catch {
                    & $StatusCallback "Translation table - error: $($_.Exception.Message)" $false
                    $tabellenDatei = $null
                }
            }

            # ---- ONE ZIP: Original, Pseudo, translation table ----
            & $StatusCallback "Creating ZIP file..." $false

            $zipName = "${ticketPraefix}${PCName}_${timestamp}.zip"
            $zipPfad = Join-Path $TempBase $zipName

            try {
                # .NET ZipArchive instead of Compress-Archive: faster and without the
                # 2 GB per-file limit of PowerShell 5.1 (memory dumps).
                # One cancellation checkpoint per file.
                Add-Type -AssemblyName System.IO.Compression, System.IO.Compression.FileSystem
                if (Test-Path -LiteralPath $zipPfad) { Remove-Item -LiteralPath $zipPfad -Force }
                $zip = [System.IO.Compression.ZipFile]::Open($zipPfad, [System.IO.Compression.ZipArchiveMode]::Create)
                try {
                    foreach ($datei in (Get-ChildItem -Path $rootOrdner -Recurse -File)) {
                        & $StatusCallback "" $false
                        $eintrag = (Get-RelativerPfad -Element $datei -Basis $rootOrdner) -replace '\\', '/'
                        [void][System.IO.Compression.ZipFileExtensions]::CreateEntryFromFile(
                            $zip, $datei.FullName, $eintrag, [System.IO.Compression.CompressionLevel]::Optimal)
                    }
                }
                finally { $zip.Dispose() }
                & $StatusCallback "ZIP file created" $true
            }
            catch {
                & $StatusCallback "ZIP error: $($_.Exception.Message)" $false
                return
            }

            # ---- Move ZIP ----
            & $StatusCallback "Moving ZIP to target folder..." $false

            try {
                if (-not (Test-Path $ZielPfad)) { New-Item -Path $ZielPfad -ItemType Directory -Force | Out-Null }
                Move-Item -Path $zipPfad -Destination (Join-Path $ZielPfad $zipName) -Force
                $zipBehalten = $true
                & $StatusCallback "ZIP moved" $true
            }
            catch {
                # Deliberately keep the finished ZIP in TEMP, so it is not lost
                $zipBehalten = $true
                & $StatusCallback "Moving ZIP failed: $($_.Exception.Message) - ZIP is still at $zipPfad" $false
                return
            }

            # ---- Clean up temp ----
            & $StatusCallback "Cleaning up temporary files..." $false

            try {
                Remove-Item -Path $rootOrdner -Recurse -Force -ErrorAction SilentlyContinue
                & $StatusCallback "Temporary files deleted" $true
            }
            catch {
                & $StatusCallback "Temp cleanup failed: $($_.Exception.Message)" $false
            }

            if ($pseudoOk) {
                & $StatusCallback "ZIP contents: Original folder, Pseudo folder, translation table" $true
            }
            & $StatusCallback "DONE - $(Join-Path $ZielPfad $zipName) (total duration: $(Format-SchrittDauer -Start $laufStart))" $true
            if ($pseudoOk) {
                if (@($treffer).Count -gt 0) {
                    & $StatusCallback "NOTE: Review the leak check in the translation table before using cloud services - $(@($treffer).Count) open matches!" $false
                }
                else {
                    & $StatusCallback "NOTE: Review the leak check in the translation table before using cloud services." $false
                }
            }
        }
        finally {
            # Always remove temp data (contains plain text) on cancellation/error.
            if ($rootOrdner -and (Test-Path -LiteralPath $rootOrdner)) {
                Remove-Item -LiteralPath $rootOrdner -Recurse -Force -ErrorAction SilentlyContinue
            }
            # Remove a half-finished or unmoved ZIP. Exception: a finished
            # ZIP that only could not be moved to the target folder.
            if (-not $zipBehalten -and $zipPfad -and (Test-Path -LiteralPath $zipPfad)) {
                Remove-Item -LiteralPath $zipPfad -Force -ErrorAction SilentlyContinue
            }
            # Clear the encoding cache (done and cancelled)
            Remove-Variable -Name LogCollectorEncodingCache -Scope Global -ErrorAction SilentlyContinue
        }
    }
}

# Load the core logic into the current scope (CLI mode uses it directly;
# GUI mode transfers it into the background runspace).
. $CoreLogic

# ============================================================
# CLI mode
# ============================================================

if ($TimeRange -and $Target) {

    $cliSteps = if ($Scope -eq 'small') { $StepGesamtKlein } else { $StepGesamtGross }

    Write-Host "==== Log-Collector [CLI] ====" -ForegroundColor Cyan
    Write-Host "Time range: $TimeRange | Target: $Target | Scope: $Scope" -ForegroundColor White
    Write-Host "-----------------------------" -ForegroundColor White

    $script:CliStepZaehler = 0
    $script:CliSchrittStart = $null
    $callback = {
        param([string]$Msg, [bool]$OK)
        if ([string]::IsNullOrEmpty($Msg)) { return }
        if (-not $OK -and $Msg -match '\.\.\.$') {
            $script:CliStepZaehler++
            $Msg = "$script:CliStepZaehler/$cliSteps $Msg"
            $script:CliSchrittStart = Get-Date
        }
        elseif ($OK -and $script:CliSchrittStart) {
            # Append the duration to the first success message of the step
            $Msg = "$Msg ($(Format-SchrittDauer -Start $script:CliSchrittStart))"
            $script:CliSchrittStart = $null
        }
        if ($OK) {
            Write-Host "  [OK] $Msg" -ForegroundColor Green
        } else {
            Write-Host "  [..] $Msg" -ForegroundColor Yellow
        }
    }

    Invoke-Collect -ZeitraumWahl $TimeRange -ZielPfad $Target -Umfang $Scope -Ticket $Ticket -StatusCallback $callback
    exit
}

# ============================================================
# GUI mode (dark mode)
# ============================================================

# ---- Colour scheme ----
# ---- Background style: 'Glass' (black and gold) or 'Carbon' (tile look) ----
$HintergrundStil = 'Glass'

$farbe = @{
    Hintergrund1 = [System.Drawing.Color]::FromArgb(38, 40, 46)
    Hintergrund2 = [System.Drawing.Color]::FromArgb(20, 21, 24)
    Text         = [System.Drawing.Color]::FromArgb(232, 234, 237)
    TextGedimmt  = [System.Drawing.Color]::FromArgb(150, 156, 166)
    Linie        = [System.Drawing.Color]::FromArgb(62, 66, 74)
    Eingabe      = [System.Drawing.Color]::FromArgb(43, 45, 50)
    LogHinter    = [System.Drawing.Color]::FromArgb(13, 14, 16)
    LogText      = [System.Drawing.Color]::FromArgb(255, 212, 59)
    Akzent       = [System.Drawing.Color]::FromArgb(222, 172, 0)
    AkzentHover  = [System.Drawing.Color]::FromArgb(242, 194, 24)
    AkzentText   = [System.Drawing.Color]::FromArgb(24, 24, 24)
    Abbruch      = [System.Drawing.Color]::FromArgb(146, 42, 42)
    AbbruchHover = [System.Drawing.Color]::FromArgb(176, 54, 54)
    Knopf        = [System.Drawing.Color]::FromArgb(52, 55, 61)
    KnopfHover   = [System.Drawing.Color]::FromArgb(66, 70, 78)
    InfoHinter   = [System.Drawing.Color]::FromArgb(60, 48, 20)
    InfoRand     = [System.Drawing.Color]::FromArgb(180, 140, 40)
    InfoText     = [System.Drawing.Color]::FromArgb(255, 212, 59)
}

# ---- Dark title bar and dark scroll bars (Windows 10 20H1+ / Windows 11) ----
if (-not ("DarkModeHelper" -as [type])) {
    Add-Type @'
using System;
using System.Runtime.InteropServices;
public class DarkModeHelper {
    [DllImport("dwmapi.dll")]
    public static extern int DwmSetWindowAttribute(IntPtr hwnd, int attr, ref int value, int size);
    [DllImport("uxtheme.dll", CharSet = CharSet.Unicode)]
    public static extern int SetWindowTheme(IntPtr hwnd, string appName, string idList);
}
'@
}

# Creates the structured background: vertical gradient, fine
# diagonal lines and slight noise - all very subtle.
function New-HintergrundTextur {
    param(
        [int]$Breite,
        [int]$Hoehe,
        [System.Drawing.Color]$Oben,
        [System.Drawing.Color]$Unten,
        [ValidateSet('Carbon', 'Glass')]
        [string]$Stil = 'Carbon'
    )
    if ($Stil -eq 'Glass') { return (New-GlasTextur -Breite $Breite -Hoehe $Hoehe) }
    $bmp = New-Object System.Drawing.Bitmap($Breite, $Hoehe)
    $g   = [System.Drawing.Graphics]::FromImage($bmp)
    try {
        $rect    = New-Object System.Drawing.Rectangle(0, 0, $Breite, $Hoehe)
        $verlauf = New-Object System.Drawing.Drawing2D.LinearGradientBrush($rect, $Oben, $Unten, [single]90)
        $g.FillRectangle($verlauf, $rect)
        $verlauf.Dispose()

        # Carbon look (diagonal): carbon-fibre tiles rotated by 45 degrees as a
        # diamond grid. Each diamond carries a diagonal gloss gradient whose
        # direction alternates like a chessboard -> typical woven look.
        $g.SmoothingMode = [System.Drawing.Drawing2D.SmoothingMode]::AntiAlias
        $zelle = 16                      # twice as large as before
        $halb  = [int]($zelle / 2)
        $glanzHell   = [System.Drawing.Color]::FromArgb(32, 255, 255, 255)
        $glanzDunkel = [System.Drawing.Color]::FromArgb(45, 0, 0, 0)
        $reihe = 0
        for ($y = -$zelle; $y -lt ($Hoehe + $zelle); $y += $halb) {
            # every second row offset by half a cell (diamond grid)
            $versatz = if (($reihe % 2) -eq 0) { 0 } else { $halb }
            for ($x = -$zelle; $x -lt ($Breite + $zelle); $x += $zelle) {
                $cx = $x + $versatz
                $cy = $y
                # Diamond (square standing on its tip) as a polygon
                $punkte = @(
                    (New-Object System.Drawing.Point($cx,         ($cy - $halb)))
                    (New-Object System.Drawing.Point(($cx + $halb), $cy))
                    (New-Object System.Drawing.Point($cx,         ($cy + $halb)))
                    (New-Object System.Drawing.Point(($cx - $halb), $cy))
                )
                $kachel = New-Object System.Drawing.Rectangle(($cx - $halb), ($cy - $halb), $zelle, $zelle)
                $winkel = if (((($x / $zelle) + $reihe) % 2) -eq 0) { [single]45 } else { [single]135 }
                try {
                    $verlauf = New-Object System.Drawing.Drawing2D.LinearGradientBrush($kachel, $glanzHell, $glanzDunkel, $winkel)
                    $g.FillPolygon($verlauf, $punkte)
                    $verlauf.Dispose()
                } catch { }
            }
            $reihe++
        }
    }
    finally { $g.Dispose() }
    return $bmp
}

# Creates a glass look in black and gold: deep black gradient, golden
# shimmer in two corners, a curved glass edge (edge of a large, cropped
# glass surface with a soft light seam), a fine gold edge at the top and
# slight noise as a frosted-glass texture. All sizes relative to the window,
# so usable for the main and the About window.
function New-GlasTextur {
    param(
        [int]$Breite,
        [int]$Hoehe
    )
    $bmp = New-Object System.Drawing.Bitmap($Breite, $Hoehe)
    $g   = [System.Drawing.Graphics]::FromImage($bmp)
    try {
        $g.SmoothingMode = [System.Drawing.Drawing2D.SmoothingMode]::AntiAlias
        $rect = New-Object System.Drawing.Rectangle(0, 0, $Breite, $Hoehe)

        # Base area: almost black, slightly darker towards the bottom
        $basis = New-Object System.Drawing.Drawing2D.LinearGradientBrush($rect,
            [System.Drawing.Color]::FromArgb(24, 23, 21),
            [System.Drawing.Color]::FromArgb(8, 8, 9), [single]90)
        $g.FillRectangle($basis, $rect)
        $basis.Dispose()

        # Soft gold shimmer as an ellipse (opaque centre, transparent edge)
        $schimmer = {
            param([double]$Mx, [double]$My, [double]$Rx, [double]$Ry, [int]$Alpha)
            $pfad = New-Object System.Drawing.Drawing2D.GraphicsPath
            $pfad.AddEllipse([single]($Mx - $Rx), [single]($My - $Ry), [single](2 * $Rx), [single](2 * $Ry))
            $pinsel = New-Object System.Drawing.Drawing2D.PathGradientBrush($pfad)
            $pinsel.CenterPoint    = New-Object System.Drawing.PointF([single]$Mx, [single]$My)
            $pinsel.CenterColor    = [System.Drawing.Color]::FromArgb($Alpha, 222, 172, 0)
            $pinsel.SurroundColors = @([System.Drawing.Color]::FromArgb(0, 222, 172, 0))
            $g.FillPath($pinsel, $pfad)
            $pinsel.Dispose()
            $pfad.Dispose()
        }
        & $schimmer ($Breite * 0.92) ($Hoehe * 0.02) ($Breite * 0.75) ($Hoehe * 0.55) 80
        & $schimmer ($Breite * 0.05) ($Hoehe * 1.00) ($Breite * 0.60) ($Hoehe * 0.45) 40

        # Curved glass edge: large ellipse that extends out of the image at the top left.
        # Transparent inside, brighter towards the edge (FocusScales defines the
        # transparent core). The brightness decreases towards the right.
        $glasRand = {
            param([double]$Spitze, [double]$Fokus)
            $cx = $Breite * 0.15; $cy = -$Hoehe * 0.35
            $rx = $Breite * 0.95; $ry = $Hoehe * 0.95
            $pfad = New-Object System.Drawing.Drawing2D.GraphicsPath
            $pfad.AddEllipse([single]($cx - $rx), [single]($cy - $ry), [single](2 * $rx), [single](2 * $ry))
            $pinsel = New-Object System.Drawing.Drawing2D.PathGradientBrush($pfad)
            $pinsel.CenterPoint = New-Object System.Drawing.PointF([single]$cx, [single]$cy)
            $pinsel.CenterColor = [System.Drawing.Color]::FromArgb(0, 255, 225, 150)
            $pinsel.FocusScales = New-Object System.Drawing.PointF([single]$Fokus, [single]$Fokus)
            # Edge colour per path point: strong on the left, peak at 40 %, weak on the right
            $farben = foreach ($pt in $pfad.PathPoints) {
                $s = [math]::Min(1, [math]::Max(0, $pt.X / $Breite))
                $f = if ($s -le 0.4) { 0.7 + 0.3 * ($s / 0.4) } else { 1 - 0.85 * (($s - 0.4) / 0.6) }
                [System.Drawing.Color]::FromArgb([int]($Spitze * $f), 255, 225, 150)
            }
            $pinsel.SurroundColors = [System.Drawing.Color[]]@($farben)
            # Steep fall-off right at the edge, then fading out softly
            $verlaufBlend = New-Object System.Drawing.Drawing2D.Blend(3)
            $verlaufBlend.Positions = @([single]0, [single]0.35, [single]1)
            $verlaufBlend.Factors   = @([single]0, [single]0.75, [single]1)
            $pinsel.Blend = $verlaufBlend
            $g.FillPath($pinsel, $pfad)
            $pinsel.Dispose()
            $pfad.Dispose()
        }
        & $glasRand 60 0.80
        & $glasRand 70 0.97

        # Frosted glass: very fine, barely visible noise
        $zufall = New-Object System.Random(42)
        $hell   = New-Object System.Drawing.SolidBrush([System.Drawing.Color]::FromArgb(10, 255, 235, 190))
        $dunkel = New-Object System.Drawing.SolidBrush([System.Drawing.Color]::FromArgb(14, 0, 0, 0))
        $anzahl = [int](($Breite * $Hoehe) / 120)
        for ($i = 0; $i -lt $anzahl; $i++) {
            $pinsel = if (($i % 2) -eq 0) { $hell } else { $dunkel }
            $g.FillRectangle($pinsel, $zufall.Next($Breite), $zufall.Next($Hoehe), 2, 2)
        }
        $hell.Dispose()
        $dunkel.Dispose()

        # Fine gold edge at the top (glass edge), strongest towards the middle
        $kanteRect = New-Object System.Drawing.Rectangle(0, 0, $Breite, 3)
        $kante = New-Object System.Drawing.Drawing2D.LinearGradientBrush($kanteRect,
            [System.Drawing.Color]::FromArgb(0, 222, 172, 0),
            [System.Drawing.Color]::FromArgb(0, 222, 172, 0), [single]0)
        $kBlend = New-Object System.Drawing.Drawing2D.ColorBlend(3)
        $kBlend.Colors = @(
            [System.Drawing.Color]::FromArgb(0,   222, 172, 0)
            [System.Drawing.Color]::FromArgb(220, 222, 172, 0)
            [System.Drawing.Color]::FromArgb(0,   222, 172, 0)
        )
        $kBlend.Positions = @([single]0, [single]0.5, [single]1)
        $kante.InterpolationColors = $kBlend
        $g.FillRectangle($kante, $kanteRect)
        $kante.Dispose()
    }
    finally { $g.Dispose() }
    return $bmp
}

# Consistent style for flat buttons incl. colour in the disabled state
function Set-KnopfStil {
    param(
        [System.Windows.Forms.Button]$Knopf,
        [System.Drawing.Color]$Hinter,
        [System.Drawing.Color]$Hover,
        [System.Drawing.Color]$Schrift,
        [int]$Rand = 0
    )
    $Knopf.FlatStyle = [System.Windows.Forms.FlatStyle]::Flat
    $Knopf.FlatAppearance.BorderSize         = $Rand
    $Knopf.FlatAppearance.BorderColor        = $farbe.Linie
    $Knopf.FlatAppearance.MouseOverBackColor = $Hover
    $Knopf.FlatAppearance.MouseDownBackColor = $Hinter
    $Knopf.BackColor = $Hinter
    $Knopf.ForeColor = $Schrift
    $Knopf.Cursor    = [System.Windows.Forms.Cursors]::Hand
    $Knopf.Tag       = @{ Hinter = $Hinter; Schrift = $Schrift }
    $Knopf.Add_EnabledChanged({
        param($s, $e)
        if ($s.Enabled) {
            $s.BackColor = $s.Tag.Hinter
            $s.ForeColor = $s.Tag.Schrift
        }
        else {
            $s.BackColor = $farbe.Knopf
            $s.ForeColor = $farbe.TextGedimmt
        }
    })
}

$font       = New-Object System.Drawing.Font("Segoe UI", 10)
$fontFeld   = New-Object System.Drawing.Font("Segoe UI", 11)
$fontBold   = New-Object System.Drawing.Font("Segoe UI", 10, [System.Drawing.FontStyle]::Bold)
$fontMono   = New-Object System.Drawing.Font("Consolas", 10)
$fontHeader = New-Object System.Drawing.Font("Segoe UI Semibold", 11)

$form = New-Object System.Windows.Forms.Form
$form.Text            = "Log-Collector v$ScriptVersion - $PCName"
$form.ClientSize      = New-Object System.Drawing.Size(1092, 1040)
$form.StartPosition   = "CenterScreen"
$form.FormBorderStyle = "FixedDialog"
$form.MaximizeBox     = $false
$form.Font            = $font
$form.AutoScaleMode   = [System.Windows.Forms.AutoScaleMode]::Dpi
# All positions and sizes are specified for 100 % scaling (96 DPI).
# WinForms scales them up to the actual scaling when loading
# (200 % -> factor 2), so fonts and fields always match -
# regardless of whether the script runs in the ISE, in powershell.exe or as a
# PS2EXE file.
$form.AutoScaleDimensions = New-Object System.Drawing.SizeF(96, 96)
$form.BackColor       = $farbe.Hintergrund2
$form.ForeColor       = $farbe.Text
$form.BackgroundImageLayout = [System.Windows.Forms.ImageLayout]::None
# DoubleBuffered against flicker while drawing (protected property)
$form.GetType().GetProperty('DoubleBuffered', [System.Reflection.BindingFlags]'NonPublic, Instance').SetValue($form, $true, $null)

# ---- About window (opens when the logo is clicked) ----
# Built with an auto-sized FlowLayoutPanel: the window grows with its
# content, so the text is not cut off at any DPI scaling.
function Show-AboutFenster {
    $breite = 380

    $about = New-Object System.Windows.Forms.Form
    $about.Text            = "About Log Collector"
    $about.StartPosition   = [System.Windows.Forms.FormStartPosition]::CenterParent
    $about.FormBorderStyle = [System.Windows.Forms.FormBorderStyle]::FixedDialog
    $about.MaximizeBox     = $false
    $about.MinimizeBox     = $false
    $about.ShowInTaskbar   = $false
    $about.TopMost         = $true
    $about.Font            = $font
    $about.AutoScaleMode   = [System.Windows.Forms.AutoScaleMode]::Dpi
    $about.AutoScaleDimensions = New-Object System.Drawing.SizeF(96, 96)
    $about.AutoSize        = $true
    $about.AutoSizeMode    = [System.Windows.Forms.AutoSizeMode]::GrowAndShrink
    $about.BackColor       = $farbe.Hintergrund1
    $about.ForeColor       = $farbe.Text
    $about.BackgroundImageLayout = [System.Windows.Forms.ImageLayout]::None

    $flow = New-Object System.Windows.Forms.FlowLayoutPanel
    $flow.FlowDirection = [System.Windows.Forms.FlowDirection]::TopDown
    $flow.WrapContents  = $false
    $flow.AutoSize      = $true
    $flow.AutoSizeMode  = [System.Windows.Forms.AutoSizeMode]::GrowAndShrink
    $flow.Padding       = New-Object System.Windows.Forms.Padding(30, 20, 30, 20)
    $flow.BackColor     = [System.Drawing.Color]::Transparent
    $about.Controls.Add($flow)

    # Fixed width, height adapts to the text
    $neuesLabel = {
        param([string]$Text, $Schrift, $Farbe, $Ausrichtung, [int]$AbstandOben)
        $l = New-Object System.Windows.Forms.Label
        $l.Text        = $Text
        $l.Font        = $Schrift
        $l.ForeColor   = $Farbe
        $l.BackColor   = [System.Drawing.Color]::Transparent
        $l.AutoSize    = $true
        $l.MinimumSize = New-Object System.Drawing.Size($breite, 0)
        $l.MaximumSize = New-Object System.Drawing.Size($breite, 0)
        $l.TextAlign   = $Ausrichtung
        $l.Margin      = New-Object System.Windows.Forms.Padding(0, $AbstandOben, 0, 0)
        $flow.Controls.Add($l)
    }
    $mitte = [System.Drawing.ContentAlignment]::TopCenter
    $links = [System.Drawing.ContentAlignment]::TopLeft

    & $neuesLabel "Log-Collector" (New-Object System.Drawing.Font("Segoe UI Semibold", 14)) $farbe.Text $mitte 12
    & $neuesLabel "Version $ScriptVersion" $font $farbe.Text $mitte 4
    & $neuesLabel "Authors: $ScriptAutoren" $font $farbe.TextGedimmt $mitte 4

    # Fine separator line
    $sepAbout = New-Object System.Windows.Forms.Label
    $sepAbout.BackColor = $farbe.Linie
    $sepAbout.AutoSize  = $false
    $sepAbout.Size      = New-Object System.Drawing.Size($breite, 1)
    $sepAbout.Margin    = New-Object System.Windows.Forms.Padding(0, 14, 0, 0)
    $flow.Controls.Add($sepAbout)

    # Quick guide
    & $neuesLabel "Log Collector stores logs in two forms: in their original format and in a pseudonymised format. A translation table maps the pseudonymised values to the original values so they can be reversed later." $font $farbe.Text $links 12

    $btnOk = New-Object System.Windows.Forms.Button
    $btnOk.Text         = "OK"
    $btnOk.Size         = New-Object System.Drawing.Size(160, 46)
    $btnOk.Font         = $fontBold
    $btnOk.DialogResult = [System.Windows.Forms.DialogResult]::OK
    # Centred via the left margin in the FlowLayoutPanel
    $btnOk.Margin       = New-Object System.Windows.Forms.Padding([int](($breite - 160) / 2), 18, 0, 0)
    Set-KnopfStil -Knopf $btnOk -Hinter $farbe.Akzent -Hover $farbe.AkzentHover -Schrift $farbe.AkzentText
    $flow.Controls.Add($btnOk)
    $about.AcceptButton = $btnOk
    $about.CancelButton = $btnOk

    # Dark title bar as in the main window
    $about.Add_Shown({
        param($s, $e)
        # Same background as the main window, at the actual size
        try {
            $s.BackgroundImage = New-HintergrundTextur -Breite $s.ClientSize.Width -Hoehe $s.ClientSize.Height -Oben $farbe.Hintergrund1 -Unten $farbe.Hintergrund2 -Stil $HintergrundStil
        } catch { }
        try {
            $an = 1
            if ([DarkModeHelper]::DwmSetWindowAttribute($s.Handle, 20, [ref]$an, 4) -ne 0) {
                [void][DarkModeHelper]::DwmSetWindowAttribute($s.Handle, 19, [ref]$an, 4)
            }
        } catch { }
    })

    try { [void]$about.ShowDialog($form) }
    finally { $about.Dispose() }
}

# ---- Logo at the top right ----
# The logo is embedded as Base64 so the script stays a single portable
# file (no external image file needed). Original: 380x887 JPEG (portrait).
$logoBase64 = @'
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
'@


try {
    $logoBytes  = [System.Convert]::FromBase64String(($logoBase64 -replace '\s', ''))
    $logoStream = New-Object System.IO.MemoryStream(,$logoBytes)
    $logoBild   = [System.Drawing.Image]::FromStream($logoStream)

    # Draw the current version at the bottom of the logo, so the image always
    # matches $ScriptVersion. Style like the title box in the image: dark blue
    # rounded box with white text. Sizes are relative to the image width.
    try {
        $mitVersion = New-Object System.Drawing.Bitmap($logoBild)
        $g = [System.Drawing.Graphics]::FromImage($mitVersion)
        $schrift = New-Object System.Drawing.Font("Segoe UI Semibold", [single]($mitVersion.Width * 0.075),
            [System.Drawing.FontStyle]::Bold, [System.Drawing.GraphicsUnit]::Pixel)
        try {
            $g.SmoothingMode     = [System.Drawing.Drawing2D.SmoothingMode]::AntiAlias
            $g.TextRenderingHint = [System.Drawing.Text.TextRenderingHint]::AntiAliasGridFit
            $versionText = "v$ScriptVersion"
            $textGroesse = $g.MeasureString($versionText, $schrift)
            $padX   = $mitVersion.Width * 0.05
            $padY   = $mitVersion.Width * 0.015
            $boxB   = $textGroesse.Width + 2 * $padX
            $boxH   = $textGroesse.Height + 2 * $padY
            $boxX   = ($mitVersion.Width - $boxB) / 2
            $boxY   = $mitVersion.Height - $boxH - $mitVersion.Height * 0.03
            $radius = $boxH * 0.3

            # Rounded rectangle
            $pfad = New-Object System.Drawing.Drawing2D.GraphicsPath
            $pfad.AddArc([single]$boxX, [single]$boxY, [single](2 * $radius), [single](2 * $radius), 180, 90)
            $pfad.AddArc([single]($boxX + $boxB - 2 * $radius), [single]$boxY, [single](2 * $radius), [single](2 * $radius), 270, 90)
            $pfad.AddArc([single]($boxX + $boxB - 2 * $radius), [single]($boxY + $boxH - 2 * $radius), [single](2 * $radius), [single](2 * $radius), 0, 90)
            $pfad.AddArc([single]$boxX, [single]($boxY + $boxH - 2 * $radius), [single](2 * $radius), [single](2 * $radius), 90, 90)
            $pfad.CloseFigure()
            $fuellung = New-Object System.Drawing.SolidBrush([System.Drawing.Color]::FromArgb(235, 13, 33, 64))
            $g.FillPath($fuellung, $pfad)
            $fuellung.Dispose()
            $pfad.Dispose()

            $g.DrawString($versionText, $schrift, [System.Drawing.Brushes]::White,
                [single]($boxX + $padX), [single]($boxY + $padY))
        }
        finally {
            $schrift.Dispose()
            $g.Dispose()
        }
        $logoBild = $mitVersion
    }
    catch { }

    $script:LogoBild = $logoBild

    $picLogo = New-Object System.Windows.Forms.PictureBox
    $picLogo.Image     = $logoBild
    $picLogo.SizeMode  = [System.Windows.Forms.PictureBoxSizeMode]::Zoom
    $picLogo.BackColor = [System.Drawing.Color]::Transparent
    $picLogo.Size      = New-Object System.Drawing.Size(190, 444)
    # Portrait logo in the right-hand column with a 30 px margin, from the top
    # down to just above the info banner (190x444, aspect ratio of the image).
    # The separator, target path hint, path field and Browse button to the
    # left of it are narrower accordingly.
    $logoX = $form.ClientSize.Width - 190 - 30
    $picLogo.Location  = New-Object System.Drawing.Point($logoX, 25)
    $form.Controls.Add($picLogo)
    $picLogo.BringToFront()

    # Clickable logo: opens the About window
    $picLogo.Cursor = [System.Windows.Forms.Cursors]::Hand
    $tipLogo = New-Object System.Windows.Forms.ToolTip
    $tipLogo.SetToolTip($picLogo, "About Log Collector")
    $picLogo.Add_Click({ Show-AboutFenster })
}
catch { }

# ---- Time range ----
$lblZeitraum = New-Object System.Windows.Forms.Label
$lblZeitraum.Text      = "Select time range (event logs):"
$lblZeitraum.Location  = New-Object System.Drawing.Point(30, 25)
$lblZeitraum.Size      = New-Object System.Drawing.Size(500, 40)
$lblZeitraum.Font      = $fontHeader
$lblZeitraum.BackColor = [System.Drawing.Color]::Transparent
$lblZeitraum.ForeColor = $farbe.Text
$form.Controls.Add($lblZeitraum)

$zeitraumOptionen = @(
    @{ Text = "Last 12 hours";        Wert = "12h";    Y = 70  }
    @{ Text = "Last 24 hours";        Wert = "24h";    Y = 110 }
    @{ Text = "Last 7 days";          Wert = "7d";     Y = 150 }
    @{ Text = "Last 30 days";         Wert = "30d";    Y = 190 }
    @{ Text = "All (no filter)";      Wert = "all";    Y = 230 }
)

# Panel as container = separate radio button group (independent of the scope group)
$pnlZeitraum = New-Object System.Windows.Forms.Panel
$pnlZeitraum.Location  = New-Object System.Drawing.Point(30, 62)
$pnlZeitraum.Size      = New-Object System.Drawing.Size(420, 210)
$pnlZeitraum.BackColor = [System.Drawing.Color]::Transparent
$form.Controls.Add($pnlZeitraum)

$rbGruppe = @{}
foreach ($opt in $zeitraumOptionen) {
    $rb = New-Object System.Windows.Forms.RadioButton
    $rb.Text      = $opt.Text
    $rb.Tag       = $opt.Wert
    $rb.Location  = New-Object System.Drawing.Point(20, ($opt.Y - 70))
    $rb.Size      = New-Object System.Drawing.Size(380, 36)
    $rb.Font      = $font
    $rb.BackColor = [System.Drawing.Color]::Transparent
    $rb.ForeColor = $farbe.Text
    $rb.Cursor    = [System.Windows.Forms.Cursors]::Hand
    if ($opt.Wert -eq "24h") { $rb.Checked = $true }
    $pnlZeitraum.Controls.Add($rb)
    $rbGruppe[$opt.Wert] = $rb
}

# ---- Scope (second group next to it) ----
$lblUmfang = New-Object System.Windows.Forms.Label
$lblUmfang.Text      = "Select scope:"
$lblUmfang.Location  = New-Object System.Drawing.Point(480, 25)
$lblUmfang.Size      = New-Object System.Drawing.Size(350, 40)
$lblUmfang.Font      = $fontHeader
$lblUmfang.BackColor = [System.Drawing.Color]::Transparent
$lblUmfang.ForeColor = $farbe.Text
$form.Controls.Add($lblUmfang)
$lblUmfang.BringToFront()

$pnlUmfang = New-Object System.Windows.Forms.Panel
$pnlUmfang.Location  = New-Object System.Drawing.Point(480, 62)
# Width up to just before the logo (logo starts at x = 872)
$pnlUmfang.Size      = New-Object System.Drawing.Size(365, 90)
$pnlUmfang.BackColor = [System.Drawing.Color]::Transparent
$form.Controls.Add($pnlUmfang)

$umfangOptionen = @(
    @{ Text = "Full log (everything)";     Wert = "full";  Y = 0  }
    @{ Text = "Small log (events, WER)";   Wert = "small"; Y = 40 }
)
$rbUmfang = @{}
foreach ($opt in $umfangOptionen) {
    $rb = New-Object System.Windows.Forms.RadioButton
    $rb.Text      = $opt.Text
    $rb.Tag       = $opt.Wert
    $rb.Location  = New-Object System.Drawing.Point(20, $opt.Y)
    $rb.Size      = New-Object System.Drawing.Size(320, 36)
    # Width follows the text, so nothing is cut off
    $rb.AutoSize  = $true
    $rb.Font      = $font
    $rb.BackColor = [System.Drawing.Color]::Transparent
    $rb.ForeColor = $farbe.Text
    $rb.Cursor    = [System.Windows.Forms.Cursors]::Hand
    if ($opt.Wert -eq "full") { $rb.Checked = $true }
    $pnlUmfang.Controls.Add($rb)
    $rbUmfang[$opt.Wert] = $rb
}

# ---- Ticket # (below the scope box) ----
$lblTicket = New-Object System.Windows.Forms.Label
$lblTicket.Text      = "Ticket #:"
$lblTicket.Location  = New-Object System.Drawing.Point(480, 166)
$lblTicket.Size      = New-Object System.Drawing.Size(150, 32)
$lblTicket.Font      = $fontHeader
$lblTicket.TextAlign = [System.Drawing.ContentAlignment]::MiddleLeft
$lblTicket.BackColor = [System.Drawing.Color]::Transparent
$lblTicket.ForeColor = $farbe.Text
$form.Controls.Add($lblTicket)
$lblTicket.BringToFront()

$script:txtTicket = New-Object System.Windows.Forms.TextBox
$script:txtTicket.Location    = New-Object System.Drawing.Point(640, 158)
$script:txtTicket.Width       = 190
$script:txtTicket.Font        = $fontFeld
$script:txtTicket.MaxLength   = 10
$script:txtTicket.BackColor   = $farbe.Eingabe
$script:txtTicket.ForeColor   = $farbe.Text
$script:txtTicket.BorderStyle = [System.Windows.Forms.BorderStyle]::FixedSingle
$form.Controls.Add($script:txtTicket)

$lblTicketHint = New-Object System.Windows.Forms.Label
$lblTicketHint.Text      = "(max. 10 char., used as ZIP prefix)"
$lblTicketHint.Location  = New-Object System.Drawing.Point(480, 214)
$lblTicketHint.Size      = New-Object System.Drawing.Size(350, 24)
$lblTicketHint.Font      = New-Object System.Drawing.Font("Segoe UI", 8)
$lblTicketHint.BackColor = [System.Drawing.Color]::Transparent
$lblTicketHint.ForeColor = $farbe.TextGedimmt
$form.Controls.Add($lblTicketHint)
$lblTicketHint.BringToFront()


# ---- Separator line 1 ----
$sep1 = New-Object System.Windows.Forms.Label
$sep1.BackColor = $farbe.Linie
$sep1.Location  = New-Object System.Drawing.Point(30, 282)
$sep1.Size      = New-Object System.Drawing.Size(826, 1)
$form.Controls.Add($sep1)

# ---- Target path ----
$lblZiel = New-Object System.Windows.Forms.Label
$lblZiel.Text      = "Where should the logs be saved?"
$lblZiel.Location  = New-Object System.Drawing.Point(30, 295)
$lblZiel.Size      = New-Object System.Drawing.Size(700, 40)
$lblZiel.Font      = $fontHeader
$lblZiel.BackColor = [System.Drawing.Color]::Transparent
$lblZiel.ForeColor = $farbe.Text
$form.Controls.Add($lblZiel)

$lblZielHint = New-Object System.Windows.Forms.Label
$lblZielHint.Text      = "Enter a local or DFS path directly (e.g. \\server\share\logs)"
$lblZielHint.Location  = New-Object System.Drawing.Point(30, 338)
$lblZielHint.Size      = New-Object System.Drawing.Size(826, 52)
$lblZielHint.Font      = New-Object System.Drawing.Font("Segoe UI", 9)
$lblZielHint.BackColor = [System.Drawing.Color]::Transparent
$lblZielHint.ForeColor = $farbe.TextGedimmt
$form.Controls.Add($lblZielHint)

$script:txtZiel = New-Object System.Windows.Forms.TextBox
$script:txtZiel.Location    = New-Object System.Drawing.Point(30, 392)
$script:txtZiel.Width       = 606
$script:txtZiel.Font        = $fontFeld
$script:txtZiel.BackColor   = $farbe.Eingabe
$script:txtZiel.ForeColor   = $farbe.Text
$script:txtZiel.BorderStyle = [System.Windows.Forms.BorderStyle]::FixedSingle
$form.Controls.Add($script:txtZiel)

$btnBrowse = New-Object System.Windows.Forms.Button
$btnBrowse.Text     = "Browse..."
$btnBrowse.Location = New-Object System.Drawing.Point(650, 392)
$btnBrowse.Size     = New-Object System.Drawing.Size(206, 72)
$btnBrowse.Font     = $fontBold
Set-KnopfStil -Knopf $btnBrowse -Hinter $farbe.Knopf -Hover $farbe.KnopfHover -Schrift $farbe.Text -Rand 1
$btnBrowse.Add_Click({
    try {
        $dialog = New-Object System.Windows.Forms.FolderBrowserDialog
        $dialog.Description         = "Select the target folder for the ZIP file"
        $dialog.ShowNewFolderButton = $true

        if ($script:txtZiel.Text.Trim()) {
            $dialog.SelectedPath = $script:txtZiel.Text.Trim()
        }

        $dialogResult = $dialog.ShowDialog(
            [System.Windows.Forms.Form]::ActiveForm
        )

        if ($dialogResult -eq [System.Windows.Forms.DialogResult]::OK) {
            $script:txtZiel.Text = $dialog.SelectedPath
        }
    }
    catch [System.Management.Automation.PipelineStoppedException] {
        # ISE-internal pipeline quirk - not a real error
    }
    catch {
        [System.Windows.Forms.MessageBox]::Show(
            "Error opening the dialog:`n$($_.Exception.Message)", "Error"
        )
    }
})
$form.Controls.Add($btnBrowse)

# ---- Separator line 2 ----
$sep2 = New-Object System.Windows.Forms.Label
$sep2.BackColor = $farbe.Linie
$sep2.Location  = New-Object System.Drawing.Point(30, 483)
$sep2.Size      = New-Object System.Drawing.Size(1030, 1)
$form.Controls.Add($sep2)

# ---- Info banner (highlighted in colour) ----
$pnlInfo = New-Object System.Windows.Forms.Panel
$pnlInfo.Location  = New-Object System.Drawing.Point(30, 493)
$pnlInfo.Size      = New-Object System.Drawing.Size(1030, 112)
$pnlInfo.BackColor = $farbe.InfoRand
$pnlInfo.Padding   = New-Object System.Windows.Forms.Padding(1)
$form.Controls.Add($pnlInfo)

$lblInfo = New-Object System.Windows.Forms.Label
$lblInfo.Dock      = [System.Windows.Forms.DockStyle]::Fill
$lblInfo.Padding   = New-Object System.Windows.Forms.Padding(8, 4, 8, 4)
$lblInfo.Text      = "(i)  Behaviour-based security software may block the collection process. This is expected, as the tool reads large amounts of registry and system data. Ignore the warning or allow (whitelist) this app."
$lblInfo.Font      = $fontBold
$lblInfo.BackColor = $farbe.InfoHinter
$lblInfo.ForeColor = $farbe.InfoText
$lblInfo.TextAlign = [System.Drawing.ContentAlignment]::MiddleLeft
$pnlInfo.Controls.Add($lblInfo)

# ---- Status line ----
$lblStatus = New-Object System.Windows.Forms.Label
$lblStatus.Text      = "Status:"
$lblStatus.Location  = New-Object System.Drawing.Point(30, 621)
$lblStatus.Size      = New-Object System.Drawing.Size(110, 40)
$lblStatus.Font      = $fontHeader
$lblStatus.BackColor = [System.Drawing.Color]::Transparent
$lblStatus.ForeColor = $farbe.Text
$form.Controls.Add($lblStatus)

# Pulsing status indicator right next to "Status:"
$script:StatusPhasen = @{
    Standby    = @{ Text = 'Ready';           Farbe = $farbe.TextGedimmt }
    Laeuft     = @{ Text = 'running';         Farbe = $farbe.LogText }
    Abgebrochen= @{ Text = 'cancelled';       Farbe = [System.Drawing.Color]::FromArgb(230, 90, 90) }
    Fertig     = @{ Text = 'done';            Farbe = [System.Drawing.Color]::FromArgb(90, 200, 110) }
}
$script:StatusBlinkt = $false
$script:StatusAn     = $true

$lblStatusWert = New-Object System.Windows.Forms.Label
# Wide enough for the countdown text; centre still at x = 546
$lblStatusWert.Location  = New-Object System.Drawing.Point(150, 621)
$lblStatusWert.Size      = New-Object System.Drawing.Size(792, 40)
$lblStatusWert.Font      = $fontHeader
$lblStatusWert.TextAlign = [System.Drawing.ContentAlignment]::MiddleCenter
$lblStatusWert.BackColor = [System.Drawing.Color]::Transparent
$form.Controls.Add($lblStatusWert)

# Sets the status indicator to a phase; $blinkt controls the pulsing in the timer.
function Set-StatusAnzeige {
    param([string]$Phase, [bool]$Blinkt)
    $p = $script:StatusPhasen[$Phase]
    $lblStatusWert.Text      = $p.Text
    $lblStatusWert.ForeColor = $p.Farbe
    $lblStatusWert.Tag       = $p.Farbe
    $script:StatusBlinkt     = $Blinkt
    $script:StatusAn         = $true
}

Set-StatusAnzeige -Phase 'Standby' -Blinkt $false

# ---- Log area: dark with yellow text, 1 px border via a panel ----
$logRahmen = New-Object System.Windows.Forms.Panel
$logRahmen.Location  = New-Object System.Drawing.Point(30, 664)
$logRahmen.Size      = New-Object System.Drawing.Size(1030, 278)
$logRahmen.BackColor = $farbe.Linie
$logRahmen.Padding   = New-Object System.Windows.Forms.Padding(1)
$form.Controls.Add($logRahmen)

$statusBox = New-Object System.Windows.Forms.ListBox
$statusBox.Dock                = [System.Windows.Forms.DockStyle]::Fill
$statusBox.BorderStyle         = [System.Windows.Forms.BorderStyle]::None
$statusBox.IntegralHeight      = $false
$statusBox.BackColor           = $farbe.LogHinter
$statusBox.ForeColor           = $farbe.LogText
$statusBox.Font                = $fontMono
$statusBox.ScrollAlwaysVisible = $true
$statusBox.HorizontalScrollbar = $true
$logRahmen.Controls.Add($statusBox)

# ---- Start and Cancel buttons ----
$btnStart = New-Object System.Windows.Forms.Button
$btnStart.Text     = "Start log collection"
$btnStart.Location = New-Object System.Drawing.Point(30, 950)
$btnStart.Size     = New-Object System.Drawing.Size(760, 62)
$btnStart.Font     = New-Object System.Drawing.Font("Segoe UI", 13, [System.Drawing.FontStyle]::Bold)
Set-KnopfStil -Knopf $btnStart -Hinter $farbe.Akzent -Hover $farbe.AkzentHover -Schrift $farbe.AkzentText
$form.Controls.Add($btnStart)

$btnAbbrechen = New-Object System.Windows.Forms.Button
$btnAbbrechen.Text     = "Cancel"
$btnAbbrechen.Location = New-Object System.Drawing.Point(800, 950)
$btnAbbrechen.Size     = New-Object System.Drawing.Size(260, 62)
$btnAbbrechen.Font     = New-Object System.Drawing.Font("Segoe UI", 13, [System.Drawing.FontStyle]::Bold)
Set-KnopfStil -Knopf $btnAbbrechen -Hinter $farbe.Abbruch -Hover $farbe.AbbruchHover -Schrift $farbe.Text
$btnAbbrechen.Enabled = $false
$form.Controls.Add($btnAbbrechen)

# ============================================================
# Background execution
#
# $RunnerLogic runs AFTER $CoreLogic in the same background runspace.
# Status messages go into a thread-safe queue in the $Sync object,
# a UI timer reads them. Empty messages only serve as cancellation
# checkpoints (e.g. per file during pseudonymisation).
# ============================================================

$RunnerLogic = {
    param($ZeitraumWahl, $ZielPfad, $Umfang, $Ticket, $Sync)

    $StatusCallback = {
        param([string]$Msg, [bool]$OK)
        if ([string]::IsNullOrEmpty($Msg)) {
            if ($Sync.Cancelled) { throw "ABGEBROCHEN" }
            return
        }
        if (-not $OK -and $Msg -match '\.\.\.$') {
            $Sync.StepAktuell++
            $Msg = "$($Sync.StepAktuell)/$($Sync.StepGesamt) $Msg"
            $Sync.SchrittStart = Get-Date
        }
        elseif ($OK -and $Sync.SchrittStart) {
            # Append the duration to the first success message of the step
            $Msg = "$Msg ($(Format-SchrittDauer -Start $Sync.SchrittStart))"
            $Sync.SchrittStart = $null
        }
        $Sync.Queue.Enqueue([pscustomobject]@{ Msg = $Msg; OK = $OK })
        if ($Sync.Cancelled) {
            throw "ABGEBROCHEN"
        }
    }.GetNewClosure()

    try {
        Invoke-Collect -ZeitraumWahl $ZeitraumWahl -ZielPfad $ZielPfad -Umfang $Umfang -Ticket $Ticket -StatusCallback $StatusCallback
        if (-not $Sync.Cancelled) {
            $Sync.Erfolg  = $true
            $Sync.ZielDir = $ZielPfad
        }
    }
    catch {
        # On cancellation the GUI reports itself (also after a hard pipeline stop)
        if (-not $Sync.Cancelled -and $_.Exception.Message -notlike "*ABGEBROCHEN*") {
            $Sync.Queue.Enqueue([pscustomobject]@{ Msg = "Unexpected error: $($_.Exception.Message)"; OK = $false })
        }
    }
    finally {
        $Sync.Fertig = $true
    }
}

$script:Sync           = $null
$script:GuiStart       = $false
$script:BlinkZaehler   = 0
$script:AbschlussTimer = $null
$script:PsInstance     = $null
$script:AsyncResult = $null
$script:StartZeit   = $null

# ============================================================
# Full cancellation
#
# Terminates all collection tools that this script has started (directly or
# via intermediate processes). Other processes are not touched:
# only descendants of the own PowerShell process AND only known tools.
# ============================================================

function Stop-SammelProzesse {
    $toolNamen = @(
        'msinfo32.exe', 'dxdiag.exe', 'gpresult.exe', 'systeminfo.exe', 'reg.exe',
        'powercfg.exe', 'dism.exe', 'dismhost.exe', 'pnputil.exe', 'wevtutil.exe',
        'netsh.exe', 'bcdedit.exe', 'manage-bde.exe', 'tracerpt.exe', 'ping.exe'
    )
    try {
        $alle = @(Get-CimInstance Win32_Process -ErrorAction Stop | Select-Object ProcessId, ParentProcessId, Name)
    }
    catch { return }

    # Determine all descendants of the own process (breadth-first search)
    $nachkommen = [System.Collections.Generic.HashSet[int]]::new()
    $offen = [System.Collections.Generic.Queue[int]]::new()
    $offen.Enqueue([int]$PID)
    while ($offen.Count -gt 0) {
        $eltern = $offen.Dequeue()
        foreach ($p in $alle) {
            if ($p.ParentProcessId -eq $eltern -and $nachkommen.Add([int]$p.ProcessId)) {
                $offen.Enqueue([int]$p.ProcessId)
            }
        }
    }

    foreach ($p in $alle) {
        if ($nachkommen.Contains([int]$p.ProcessId) -and $toolNamen -contains ([string]$p.Name).ToLowerInvariant()) {
            Stop-Process -Id $p.ProcessId -Force -ErrorAction SilentlyContinue
        }
    }
}

# Removes temp leftovers of this run (working folder and half-finished ZIP).
# Only items created since the start of this run.
function Remove-AbbruchReste {
    param([datetime]$Seit)
    Get-ChildItem -Path $env:TEMP -Directory -Filter 'LogCollector_*' -ErrorAction SilentlyContinue |
        Where-Object { $_.CreationTime -ge $Seit } |
        ForEach-Object { Remove-Item -LiteralPath $_.FullName -Recurse -Force -ErrorAction SilentlyContinue }
    # ZIP with and without ticket prefix (<Ticket>_<PC>_<time>.zip / <PC>_<time>.zip)
    Get-ChildItem -Path $env:TEMP -File -Filter "*$($env:COMPUTERNAME)_*.zip" -ErrorAction SilentlyContinue |
        Where-Object { $_.CreationTime -ge $Seit } |
        ForEach-Object { Remove-Item -LiteralPath $_.FullName -Force -ErrorAction SilentlyContinue }
    # Working folder of Get-WindowsUpdateLog, if created during this run
    Get-ChildItem -Path $env:TEMP -Directory -Filter 'WindowsUpdateLog*' -ErrorAction SilentlyContinue |
        Where-Object { $_.CreationTime -ge $Seit } |
        ForEach-Object { Remove-Item -LiteralPath $_.FullName -Recurse -Force -ErrorAction SilentlyContinue }
}

$timerUI = New-Object System.Windows.Forms.Timer
$timerUI.Interval = 100
$timerUI.Add_Tick({
    if (-not $script:Sync) { return }

    # Pulsing status indicator: the colour fades smoothly between full
    # brightness and approx. 25 % (period approx. 1.6 s at a 100 ms tick)
    if ($script:StatusBlinkt) {
        $script:BlinkZaehler = ($script:BlinkZaehler + 1) % 16
        $welle  = 0.5 + 0.5 * [math]::Cos(2 * [math]::PI * $script:BlinkZaehler / 16)
        $anteil = 0.25 + 0.75 * $welle
        $voll   = [System.Drawing.Color]$lblStatusWert.Tag
        $grund  = $farbe.Hintergrund2
        $lblStatusWert.ForeColor = [System.Drawing.Color]::FromArgb(
            [int]($grund.R + ($voll.R - $grund.R) * $anteil),
            [int]($grund.G + ($voll.G - $grund.G) * $anteil),
            [int]($grund.B + ($voll.B - $grund.B) * $anteil))
    }

    $item = $null
    while ($script:Sync.Queue.TryDequeue([ref]$item)) {
        $prefix = if ($item.OK) { "[OK]" } else { "[..]" }
        $statusBox.Items.Add("$prefix  $($item.Msg)")
        $statusBox.TopIndex = $statusBox.Items.Count - 1
    }

    # End: finished normally OR pipeline stopped after cancellation
    $beendet = $script:Sync.Fertig
    if (-not $beendet -and $script:PsInstance) {
        $zustand = $script:PsInstance.InvocationStateInfo.State
        $beendet = @('Stopped', 'Completed', 'Failed') -contains [string]$zustand
    }

    if ($beendet) {
        $timerUI.Stop()
        $btnStart.Enabled     = $true
        $btnAbbrechen.Enabled = $false

        $erfolg = $script:Sync.Erfolg
        $zielationDir = $script:Sync.ZielDir

        if ($script:PsInstance) {
            try { [void]$script:PsInstance.EndInvoke($script:AsyncResult) } catch { }
            $script:PsInstance.Dispose()
            $script:PsInstance = $null
        }

        if ($script:Sync.Cancelled) {
            Stop-SammelProzesse
            Remove-AbbruchReste -Seit $script:StartZeit
            $statusBox.Items.Add("[..]  Collection cancelled - collection tools stopped, temporary data removed.")
            $statusBox.TopIndex = $statusBox.Items.Count - 1
            Set-StatusAnzeige -Phase 'Abgebrochen' -Blinkt $false
        }
        elseif ($erfolg) {
            Set-StatusAnzeige -Phase 'Fertig' -Blinkt $false
            # Only when started from the GUI (not set via the constructor): open
            # Explorer and then close the GUI together with the program.
            if ($script:GuiStart -and $zielationDir -and (Test-Path -LiteralPath $zielationDir)) {
                try { Start-Process explorer.exe -ArgumentList "`"$zielationDir`"" } catch { }
            }
            # 20-second countdown in the status indicator, then the app closes
            $script:Restsekunden = 20
            $script:CountdownText = {
                $einheit = if ($script:Restsekunden -eq 1) { 'second' } else { 'seconds' }
                $lblStatusWert.Text = "Done. App closes automatically in $($script:Restsekunden) $einheit"
            }
            & $script:CountdownText
            $script:AbschlussTimer = New-Object System.Windows.Forms.Timer
            $script:AbschlussTimer.Interval = 1000
            $script:AbschlussTimer.Add_Tick({
                $script:Restsekunden--
                if ($script:Restsekunden -gt 0) {
                    & $script:CountdownText
                    return
                }
                $script:AbschlussTimer.Stop()
                $form.Close()
            })
            $script:AbschlussTimer.Start()
        }
        else {
            # Error that prevented the ZIP from being created: the window stays open,
            # status set to 'cancelled', notice in the log area in capital letters.
            Set-StatusAnzeige -Phase 'Abgebrochen' -Blinkt $false
            $statusBox.Items.Add("[!!]  ERROR: NO ZIP FILE WAS CREATED. PLEASE CHECK THE MESSAGES ABOVE.")
            $statusBox.TopIndex = $statusBox.Items.Count - 1
        }
    }
})

# ---- Button click: start collection ----
$btnStart.Add_Click({

    $gewaehlterZeitraum = ($rbGruppe.Values | Where-Object { $_.Checked }).Tag
    $gewaehlterUmfang   = ($rbUmfang.Values | Where-Object { $_.Checked }).Tag
    $ticketText         = $script:txtTicket.Text.Trim()
    $zielPfad           = $script:txtZiel.Text.Trim()

    if (-not $gewaehlterZeitraum) {
        [System.Windows.Forms.MessageBox]::Show("Please select a time range.", "Error")
        return
    }
    if (-not $gewaehlterUmfang) { $gewaehlterUmfang = 'full' }
    if ([string]::IsNullOrWhiteSpace($zielPfad)) {
        [System.Windows.Forms.MessageBox]::Show("Please enter a target path.", "Error")
        return
    }

    $statusBox.Items.Clear()
    $script:StartZeit = (Get-Date).AddSeconds(-2)
    $script:GuiStart  = $true
    $btnStart.Enabled      = $false
    $btnAbbrechen.Enabled  = $true
    $script:BlinkZaehler   = 0
    Set-StatusAnzeige -Phase 'Laeuft' -Blinkt $true

    $schritte = if ($gewaehlterUmfang -eq 'small') { $StepGesamtKlein } else { $StepGesamtGross }

    $script:Sync = [hashtable]::Synchronized(@{
        Queue       = [System.Collections.Concurrent.ConcurrentQueue[psobject]]::new()
        Cancelled   = $false
        StepAktuell = 0
        SchrittStart = $null
        StepGesamt  = $schritte
        Fertig      = $false
        Erfolg      = $false
        ZielDir     = $null
    })

    $script:PsInstance = [powershell]::Create()
    [void]$script:PsInstance.AddScript($CoreLogic.ToString())
    [void]$script:PsInstance.AddStatement()
    [void]$script:PsInstance.AddScript($RunnerLogic.ToString())
    [void]$script:PsInstance.AddArgument($gewaehlterZeitraum)
    [void]$script:PsInstance.AddArgument($zielPfad)
    [void]$script:PsInstance.AddArgument($gewaehlterUmfang)
    [void]$script:PsInstance.AddArgument($ticketText)
    [void]$script:PsInstance.AddArgument($script:Sync)

    $script:AsyncResult = $script:PsInstance.BeginInvoke()

    $timerUI.Start()
})

# ---- Button click: Cancel ----
$btnAbbrechen.Add_Click({
    $btnAbbrechen.Enabled = $false
    if ($script:Sync -and -not $script:Sync.Fertig) {
        $script:Sync.Cancelled = $true
        $statusBox.Items.Add("[..]  Cancelling - stopping running collection tools and the collection")
        $statusBox.TopIndex = $statusBox.Items.Count - 1

        # First terminate the external programs (otherwise e.g. Start-Process -Wait keeps waiting),
        # then stop the background pipeline immediately (non-blocking).
        Stop-SammelProzesse
        if ($script:PsInstance) {
            try { [void]$script:PsInstance.BeginStop($null, $null) } catch { }
        }
    }
})

# ---- Clean up when the window closes ----
$form.Add_FormClosing({
    $timerUI.Stop()
    if ($script:AbschlussTimer) { $script:AbschlussTimer.Stop() }
    if ($script:PsInstance) {
        try {
            if ($script:Sync) { $script:Sync.Cancelled = $true }
            Stop-SammelProzesse
            $script:PsInstance.Stop()
            $script:PsInstance.Dispose()
        } catch { }
        if ($script:StartZeit) { Remove-AbbruchReste -Seit $script:StartZeit }
    }
})

$form.Topmost = $true
$form.Add_Shown({
    # Scaling factor (1 at 100 %, 2 at 200 %) - fine alignment only here,
    # after WinForms has converted the layout to the actual scaling
    $faktor = 1.0
    try { $faktor = $form.CurrentAutoScaleDimensions.Width / 96 } catch { }

    # Ticket: the field height results from the font. Place the hint directly below
    # (otherwise it covers the lower part of the field), centre the label next to it.
    try {
        $lblTicketHint.Top = $script:txtTicket.Bottom + [int](6 * $faktor)
        $lblTicket.Top     = $script:txtTicket.Top + [int](($script:txtTicket.Height - $lblTicket.Height) / 2)
    } catch { }

    # Check: the scope texts must not run into the logo. If there is not
    # enough room, the logo is shrunk right-aligned until everything fits
    # (to half its size at most).
    try {
        if ($picLogo) {
            $abstand = [int](12 * $faktor)
            $minB    = [int]($picLogo.Width / 2)
            $verh    = $picLogo.Height / $picLogo.Width
            $textEnde = 0
            foreach ($rb in $rbUmfang.Values) {
                $ende = $pnlUmfang.Left + $rb.Left + $rb.PreferredSize.Width
                if ($ende -gt $textEnde) { $textEnde = $ende }
            }
            if ($textEnde + $abstand -gt $picLogo.Left) {
                $rechts = $picLogo.Right
                $neuB   = [math]::Max($minB, $rechts - $textEnde - $abstand)
                $neuH   = [int][math]::Round($neuB * $verh)
                $picLogo.Size     = New-Object System.Drawing.Size($neuB, $neuH)
                $picLogo.Location = New-Object System.Drawing.Point(($rechts - $neuB), $picLogo.Top)
            }
            $pnlUmfang.Width = [math]::Max($pnlUmfang.Width, $picLogo.Left - $pnlUmfang.Left)
        }
    } catch { }
    # Structured background at the actual (DPI-scaled) size
    try {
        $form.BackgroundImage = New-HintergrundTextur -Breite $form.ClientSize.Width -Hoehe $form.ClientSize.Height -Oben $farbe.Hintergrund1 -Unten $farbe.Hintergrund2 -Stil $HintergrundStil
    } catch { }
    # Dark title bar (attribute 20, older builds 19) and dark scroll bars
    try {
        $an = 1
        if ([DarkModeHelper]::DwmSetWindowAttribute($form.Handle, 20, [ref]$an, 4) -ne 0) {
            [void][DarkModeHelper]::DwmSetWindowAttribute($form.Handle, 19, [ref]$an, 4)
        }
        [void][DarkModeHelper]::SetWindowTheme($statusBox.Handle, 'DarkMode_Explorer', $null)
    } catch { }
    $form.Activate()
})
[void]$form.ShowDialog()