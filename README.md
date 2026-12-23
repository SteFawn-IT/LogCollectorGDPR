<p align="center">
  <img src="Logo_Octopus.png" alt="Log Collector logo" width="380">
</p>

<h1 align="center">Windows Log Collector (Original + Pseudonymised)</h1>

<p align="center">
  Collects Windows event logs, crash reports and system diagnostics into a single ZIP file —<br>
  once in their original form and once as a pseudonymised copy that is safer to share.
</p>

<p align="center">
  <img alt="Platform" src="https://img.shields.io/badge/platform-Windows%2011%20x64-blue">
  <img alt="PowerShell" src="https://img.shields.io/badge/PowerShell-5.1-5391FE">
  <img alt="License" src="https://img.shields.io/badge/license-GPL--3.0-green">
</p>

---

## Download

| File | Description |
|---|---|
| [**LogCollector_GDPR_v4.15.0.exe**](../../releases/latest) | Ready-to-run Windows application (compiled with PS2EXE). Recommended for most users. |
| [LogCollector_GDPR_v4.15.0.ps1](LogCollector_GDPR_v4.15.0.ps1) | PowerShell source script – identical functionality, readable and auditable. |

The EXE is attached to every [release](../../releases) and is **not** stored in the repository itself. It is a compiled wrapper around the same script, so you can always check what it does by reading `LogCollector_GDPR_v4.15.0.ps1`, or build it yourself (see [Building the EXE yourself](#building-the-exe-yourself)).

> Windows SmartScreen may warn about the unsigned EXE on first start (*"Windows protected your PC"*). Click **More info → Run anyway**, or use the `.ps1` instead. Some antivirus products also flag compiled PowerShell scripts heuristically.

---

## Contents

- [Download](#download)
- [Why this tool exists](#why-this-tool-exists)
- [Features](#features)
- [Requirements](#requirements)
- [Quick start](#quick-start)
- [Usage](#usage)
  - [GUI mode](#gui-mode)
  - [Command-line mode](#command-line-mode)
- [What gets collected](#what-gets-collected)
- [Output structure](#output-structure)
- [How the pseudonymisation works](#how-the-pseudonymisation-works)
- [Data protection notes](#data-protection-notes)
- [Building the EXE yourself](#building-the-exe-yourself)
- [Known limitations](#known-limitations)
- [License](#license)
- [Authors](#authors)

---

## Why this tool exists

Troubleshooting a Windows PC usually starts with the same chore: gathering event logs, crash reports and a dozen diagnostic outputs, then packing them up for analysis. Increasingly, that analysis happens with the help of cloud services and AI assistants — but raw logs are full of personal and device-specific data: user names, computer names, IP and MAC addresses, serial numbers, Wi-Fi names and more.

**Log Collector** does both jobs in one run. It gathers everything a technician typically needs and, in the same step, produces a pseudonymised copy in which identifying values are replaced by consistent placeholders (`USER-001`, `COMPUTER-001`, `192.0.2.1`, …). The relationships in the data stay intact, so the copy is still useful for analysis, while the original values never have to leave your hands. A translation table lets you map every placeholder back to its original value later.

The tool was built by a freelance IT administrator for day-to-day support work at small and mid-sized businesses.

> **Note:** Since version 4.15.0 the user interface, output files and command-line parameters are in English. Version 4.14.1 and earlier used German names (see [Upgrading from 4.14](#upgrading-from-414)).

---

## Features

- **One click, one ZIP** – every run produces a single ZIP file named after the PC and a timestamp, optionally prefixed with a ticket number.
- **Two variants in every run** – an untouched `Original` folder and a pseudonymised `Pseudo` folder, side by side.
- **Two-stage pseudonymisation** – an inventory of identifying values read directly from the system, followed by a pattern search across all files (SIDs, MAC/BSSID/DUID, private IPv4 ranges, machine IDs).
- **Leak check** – after replacement, the tool searches for leftover fragments of original values inside longer words and pseudonymises those too; anything suspicious is listed in the translation table for manual review.
- **Analysis-friendly formats** – event logs and tabular data as CSV, free-text outputs as Markdown, HTML reports kept as HTML with only the text replaced.
- **Configurable time range** – 12 hours, 24 hours, 7 days, 30 days or everything, applied wherever time filtering makes sense.
- **Full or small scope** – a full diagnostic collection, or a quick run with event logs and Windows Error Reports only.
- **GUI and CLI** – a WinForms interface for interactive use and parameters for scripted or remote use.
- **Responsive and cancellable** – collection runs in a background runspace; *Cancel* stops all spawned tools immediately and removes every temporary file, including half-written ZIPs.
- **Timing per step** – the output window shows how long each step took and the total duration.
- **Security-software friendly** – the `SECURITY` and `SAM` registry hives are deliberately never read, as this tends to trigger behaviour-based endpoint protection.
- **HiDPI aware** – the window scales correctly at 100 %, 150 %, 200 % and beyond.
- **Single portable file** – one `.ps1` (logo embedded), or a compiled `.exe` from the Releases page.

---

## Repository contents

| File | Purpose |
|---|---|
| `LogCollector_GDPR_v4.15.0.ps1` | The tool itself (GUI and CLI) |
| `Build-Exe.ps1` | Build script: compiles the EXE with PS2EXE |
| `LogCollector.ico` | Application icon, used when compiling the EXE |
| `Logo_Octopus.png` | Project logo (shown in this README) |
| `Logo_Octopus_portrait.png` | Project logo, portrait format (embedded in the script and shown in the app window) |
| `LICENSE` | GNU General Public License v3.0 |

---

## Requirements

| | |
|---|---|
| Operating system | Windows 11 x64 (Windows 10 generally works but is not the test target) |
| PowerShell | Windows PowerShell 5.1 (built into Windows) |
| .NET | .NET Framework 4.8 (built into Windows 10/11 — nothing to install) |
| Rights | Local administrator (the script requests elevation automatically) |
| Disk space | Enough free space in `%TEMP%` for the collected data; full memory dumps can be several GB |

No additional modules or third-party tools are required. Everything the script uses ships with Windows.

---

## Quick start

**Option A – use the EXE**

1. Download `LogCollector_GDPR_v4.15.0.exe` from the [Releases](../../releases) page.
2. Run it and confirm the UAC prompt.
3. Choose a time range, scope and target folder, then click **Start**.

**Option B – run the script**

```powershell
# In an elevated or normal Windows PowerShell 5.1 window
.\LogCollector_GDPR_v4.15.0.ps1
```

If script execution is blocked by policy, start it like this:

```powershell
powershell.exe -ExecutionPolicy Bypass -File .\LogCollector_GDPR_v4.15.0.ps1
```

> Tip: for testing without compiling, run the script in `powershell.exe` rather than in the PowerShell ISE. The ISE scales the window differently, so fonts can look smaller there than in the compiled EXE.

---

## Usage

### GUI mode

Start the script or EXE without parameters. The window lets you set:

- **Time range** (event logs): last 12 hours, 24 hours, 7 days, 30 days or all (no filter)
- **Scope**:
  - *Full log (everything)* – full collection including all system diagnostics
  - *Small log (events, WER)* – event logs and Windows Error Reports only
- **Ticket #** – optional prefix of up to 10 characters for the ZIP file name
- **Target path** – local folder or network share for the finished ZIP

While running, the status indicator pulses and the output window lists each step with its duration. When the run finishes, the target folder opens in Explorer and the application closes automatically after a 20-second countdown.

Click the logo to open the **About** window with version, authors and a short explanation.

### Command-line mode

Passing `-TimeRange` and `-Target` runs the collection without a window.

| Parameter | Values | Default | Description |
|---|---|---|---|
| `-TimeRange` | `12h`, `24h`, `7d`, `30d`, `all` | – | Time range for the logs (`all` = everything) |
| `-Target` | path | – | Target folder or UNC path for the ZIP |
| `-Scope` | `full`, `small` | `full` | Full or small collection |
| `-Ticket` | text, max. 10 characters | – | Prefix for the ZIP file name |

Examples:

```powershell
# Last 24 hours, full collection, saved locally
.\LogCollector_GDPR_v4.15.0.ps1 -TimeRange 24h -Target "C:\Logs"

# Last 7 days, small collection, with ticket prefix, saved to a share
.\LogCollector_GDPR_v4.15.0.ps1 -TimeRange 7d -Scope small -Ticket T262234 -Target "\\Server\Share\Logs"

# Everything that is available
.\LogCollector_GDPR_v4.15.0.ps1 -TimeRange all -Target "C:\Logs"
```

> Do not end the target path with a backslash (`"C:\Logs\"`). When the script restarts itself with elevated rights, the trailing backslash escapes the closing quote and the parameters arrive garbled.

### Upgrading from 4.14

Version 4.15.0 renamed the command-line parameters and some output files. The German names are no longer accepted, so scheduled tasks or scripts that call the tool need to be updated:

| Up to 4.14.1 | From 4.15.0 |
|---|---|
| `-Zeitraum` (`gesamt`) | `-TimeRange` (`all`) |
| `-Ziel` | `-Target` |
| `-Umfang` (`gross` / `klein`) | `-Scope` (`full` / `small`) |
| `Anwendung` / `Sicherheit` / `Installation` `.evtx` / `.csv` | `Application` / `Security` / `Setup` `.evtx` / `.csv` |
| `…_Uebersetzungstabelle.md` | `…_TranslationTable.md` |
| `PRODUKTID-001` | `PRODUCTID-001` |

---

## What gets collected

### Small scope (`small`)

- **Event logs** – Application, Security, Setup and System, filtered to the chosen time range (exported as `.evtx`)
- **Windows Error Reports (WER)** – crash and hang reports from the chosen time range

### Full scope (`full`) – additionally

| Area | Examples |
|---|---|
| Operating system | `systeminfo`, installed hotfixes, services, running processes, MSInfo32 report (`.nfo`), boot configuration (BCD), scheduled tasks |
| Applications | installed programs, Appx packages, autostart entries |
| Hardware & drivers | mainboard and memory, driver list, driver store (DISM), PnP device list, devices in error state, USB devices, SetupAPI logs |
| Graphics | DirectX diagnostics (`dxdiag`), graphics and monitor details |
| Network | network configuration (`ipconfig /all` and more), Wi-Fi report, ping test (localhost, google.de) |
| Power | energy report (`powercfg /energy`, 30 s trace), battery report, sleep study |
| Security | TPM status, BitLocker status, Group Policy result |
| Storage | disk drives and volumes |
| Memory dumps | minidumps and full memory dumps from the chosen time range |
| Registry | export of `HKLM\HARDWARE`, `HKLM\SOFTWARE` and `HKLM\SYSTEM` (never `SECURITY` or `SAM`) |
| Windows Update | Windows Update log |

The time range is applied wherever the source supports it. Snapshot-type data (installed software, hardware, configuration) is always collected in its current state.

---

## Output structure

Every run creates **one** ZIP file:

```
[<Ticket>_]<PC>_<yyyyMMdd_HHmmss>.zip
├── Original/                              untouched data in its original formats
│   ├── Application.evtx, Security.evtx, Setup.evtx, System.evtx
│   ├── WER/ …
│   ├── OperatingSystem/ …  (incl. MsInfo32.nfo)
│   ├── Network/ …
│   └── …
├── Pseudo/                                pseudonymised copy for sharing
│   ├── Application.csv, Security.csv, Setup.csv, System.csv
│   ├── OperatingSystem/MsInfo32.md
│   ├── Network/IPConfig_all.md
│   └── …
└── <PC>_<yyyyMMdd_HHmmss>_TranslationTable.md   translation table
```

- **`Original`** contains everything exactly as collected, including data that cannot be pseudonymised reliably.
- **`Pseudo`** contains the pseudonymised copy. Not included are files that cannot be pseudonymised reliably – memory dumps, the registry export, the Wi-Fi report and binary files – as well as data without relevant content.
- **The translation table** (Markdown) maps every placeholder to its original value and lists the results of the leak check.

> ⚠️ **Only the `Pseudo` folder is meant to be shared.** The `Original` folder and the translation table contain plain-text personal and device data. Keep them separate from the pseudonymised copy.

---

## How the pseudonymisation works

### Stage 1 – inventory from system sources

Before anything is replaced, the tool reads identifying values directly from the system, so it knows *what* to look for:

- computer name, domains and DNS suffixes
- IP addresses (IPv4 and IPv6)
- user names and full names – local accounts, user profiles, Microsoft and Entra ID accounts, and accounts found in the Security log (logons 4624/4648, failed logons 4625)
- serial numbers – BIOS, mainboard, disks, RAM, battery, monitors and all Plug-and-Play devices such as USB sticks, smartphones, printers and sensors
- machine ID / GUID / UUID, BitLocker key protector IDs, Windows product ID
- MAC addresses – network adapters, Bluetooth devices, gateways
- Wi-Fi and network names

### Stage 2 – pattern search across all files

A second pass scans every file in the `Pseudo` folder for values that the inventory cannot know in advance:

- security identifiers (SIDs)
- MAC, BSSID and DUID values
- private IPv4 addresses (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `169.254.0.0/16`)
- machine IDs

### Placeholders

Values are replaced consistently – the same original always becomes the same placeholder within one run – so correlations across files are preserved.

| Type | Placeholder |
|---|---|
| Computer | `COMPUTER-001` |
| Domain | `DOMAIN-001` |
| User / full name | `USER-001` / `NAME-001` |
| Wi-Fi | `WLAN-001` |
| Serial number | `SERIAL-001` |
| Product ID | `PRODUCTID-001` |
| SID | `S-1-5-21-0-0-1-<RID>` (the well-known RID is kept) |
| MAC | `02-00-00-00-00-01` (locally administered range) |
| GUID | `00000000-0000-0000-0000-000000000001` |
| IPv4 | `192.0.2.x` (RFC 5737 documentation range) |
| IPv6 | `2001:db8::x` (RFC 3849 documentation range) |

Placeholders keep the original format (a MAC still looks like a MAC, an IP like an IP), so parsers and analysis tools continue to work. The original encoding of every file (UTF-8, UTF-16, ANSI) is preserved.

### Leak check

Names often appear in shortened or extended forms – a profile folder `jonat` next to the full name `Jonathan`, or a user name inside `PC-0815_backup`. After replacement, the leak check searches for such fragments inside longer words, pseudonymises them in up to three rounds and lists everything it found in the translation table under *Leak check*.

---

## Data protection notes

Please read this before using the pseudonymised output with any external service.

- **Pseudonymised data is still personal data.** Under the GDPR (Art. 4(5)), pseudonymisation reduces risk but does not make data anonymous, because the translation table allows re-identification. Handle the `Pseudo` folder accordingly and check whether your use of a cloud or AI service is covered by an appropriate legal basis and data processing agreement.
- **Review before sharing.** Always read the *Leak check* section of the translation table and spot-check the `Pseudo` folder. Automated pseudonymisation catches known values and patterns; it cannot guarantee that every free-text mention of a person has been found.
- **Keep the key separate.** The translation table and the `Original` folder contain plain-text data. Do not share them together with the `Pseudo` folder.
- **Encoded values are not detected.** Names inside HTML entities, URL-encoded strings or Base64 blobs are not recognised by the text replacement.
- **Common account names are replaced everywhere.** Generic account names such as `scan`, `backup` or `service` are replaced in ordinary text as well. This reduces readability, not privacy.
- **No warranty.** The tool is provided as is (see [License](#license)). You remain responsible for the data you collect and share.

---

## Building the EXE yourself

The EXE on the Releases page is built with [PS2EXE](https://github.com/MScholtes/PS2EXE) using the included build script `Build-Exe.ps1`:

```powershell
Install-Module ps2exe -Scope CurrentUser   # once
.\Build-Exe.ps1
```

The build script
- picks the newest `LogCollector*_v*.ps1` in its folder (or the file given with `-Source`),
- reads the version from `$ScriptVersion` in that script, so the EXE always carries the script's version,
- compiles it with the project's standard settings (no console window, administrator rights, STA, icon `LogCollector.ico`),
- checks the version of the finished `LogCollector_GDPR_v<version>.exe`.

Use `.\Build-Exe.ps1 -WhatIf` to see which script and version would be used without compiling. `-OutputDir` writes the EXE to another folder.

If you prefer to call PS2EXE directly, these are the settings the build script uses:

```powershell
Invoke-ps2exe -inputFile ".\LogCollector_GDPR_v4.15.0.ps1" -outputFile ".\LogCollector_GDPR_v4.15.0.exe" `
    -iconFile ".\LogCollector.ico" -noConsole -requireAdmin -STA -version "4.15.0" `
    -product "Log Collector" -title "Log Collector" `
    -description "Collects and pseudonymises Windows logs" -copyright "GPL-3.0"
```

Do not use the `-DPIAware` or `-winFormsDPIAware` switches – the script handles DPI scaling itself.

---

## Known limitations

- Designed and tested for **Windows 11 x64**; other versions may work but are not tested.
- **Window size:** at high scaling on small screens (e.g. 1920×1080 at 150 %) the window may not fit completely.
- **Duration:** a full collection takes several minutes; `msinfo32`, `dxdiag`, the Windows Update log and the 30-second energy trace account for most of it.
- **Setup event log:** it is often empty for short time ranges, simply because Windows only writes to it during updates or feature changes.
- **ZIP64:** files larger than 4 GB (full memory dumps) are stored in ZIP64 format, which very old unzip tools cannot read. Windows Explorer and 7-Zip can.

---

## License

This project is licensed under the **GNU General Public License v3.0** – see [LICENSE](LICENSE) for the full text.

You may use, study, share and modify the tool. If you distribute a modified version, it must also be released under the GPL-3.0 with its source code.

---

## Authors

- **SteFawnIT** – idea, requirements, testing and maintenance
- Developed with the assistance of **Claude** (Anthropic)

Issues and pull requests are welcome.
