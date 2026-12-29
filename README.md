# AegisTriage

**First look at a Windows PC that may be compromised: hardening, event logs, autostart entries, processes, memory and suspicious files. Read-only, one small `.exe`, written in Rust without external crates.**

![Windows x64](https://img.shields.io/badge/Platform-Windows%2010%2F11%2FServer%20x64-0284c7?style=flat-square)
![Pure Rust](https://img.shields.io/badge/Rust-Zero%20Crates-f97316?style=flat-square)
![Binary Size](https://img.shields.io/badge/Release%20Binary-under%201%20MB-10b981?style=flat-square)
![Read-Only DFIR](https://img.shields.io/badge/Mode-Read--Only%20DFIR-6366f1?style=flat-square)
![License](https://img.shields.io/badge/License-MIT-64748b?style=flat-square)

![AegisTriage Hardening Posture Overview](docs/screenshots/posture.png)

## Why AegisTriage?

Copy one file to a Windows 10, 11 or Server machine and run it. Nothing is installed, no PowerShell or WMI process is started, and nothing is written to the disk or registry except the reports you export. Every check calls the Windows APIs directly (`advapi32`, `wevtapi`, `wintrust`, `crypt32`, `bcrypt`, `iphlpapi`, `netapi32`, `kernel32`, `gdiplus`, `dwmapi`).

## What it can and cannot tell you

A finding is a reason to look closer, not proof of an infection, and an empty list is not a clean bill of health. Run it as administrator: without that, Windows hides the Security log and the memory of most system processes. Anything that could not be checked is listed at the top of the first page and under `coverage_gaps` in the JSON report.

## Screenshots

### 1. Event logs (`wevtapi.dll`)
Direct XPath queries against **System** (`7045`, `104`, `7040`), **Security** (`1102`, `4625`, `4648`, `4720`, `4732`, `4697`, `4698`), **PowerShell Operational** (`4104` AMSI/IEX/Base64/cradle detection), **Windows Defender** (`1116`, `1117`, `5001`, `5007`), and **TaskScheduler** (`106`, `140`) with MITRE ATT&CK mapping and a multi-line Event Log & XML Inspector.

![AegisTriage Event Log Hunter](docs/screenshots/events.png)

### 2. Persistence
Audits `HKLM`/`HKCU` Run/RunOnce keys, `WOW6432Node`, policy Run keys, every program in Winlogon Shell/Userinit, **IFEO Debuggers** (`T1546.012`), **`AppInit_DLLs`** (`T1546.010`), **`Netsh` Helper DLLs** (`T1546.007`), Startup folders, and auto-start Services, including the DLL behind each `svchost.exe` service. Commands that go through `rundll32`, `regsvr32`, `msiexec`, PowerShell and similar are judged by the file they load, with Authenticode + OS Security Catalog signature verification and CNG `SHA-256`.

![AegisTriage Persistence Hunter](docs/screenshots/persistence.png)

### 3. Memory and DLL sideloading
Walks live process virtual address spaces (`VirtualQueryEx`) to detect unbacked `MEM_PRIVATE` + `PAGE_EXECUTE_READWRITE` (`RWX`) shellcode/reflective-loader regions (`T1055`), rates regions in processes that run a JIT compiler (.NET, Java, V8, PHP, Python) as informational, and flags unsigned DLLs loaded from Temp or AppData (`T1574.002`).

![AegisTriage Memory and DLL Sideloading Hunter](docs/screenshots/memory.png)

### 4. Artifacts
Collects **Scheduled Tasks** (`C:\Windows\System32\Tasks`, `T1053.005`; tasks under `\Microsoft\Windows` are listed only if they look suspicious), **Defender Exclusions** (`T1562.001`), **Hosts File** redirections (`T1565.001`), live **Named Pipes** (`\\.\pipe\*`) matched against Cobalt Strike / PsExec / Impacket / Mimikatz C2 pipe signatures (`T1559`), **NTFS Alternate Data Streams** (`FindFirstStreamW` hidden streams + `Zone.Identifier` Mark-of-the-Web origins, `T1564.004`), **Local Administrators** group membership (`NetLocalGroupGetMembers`, `T1098`), and **Inbound Allow Firewall Rules** targeting user-writable paths, LOLBins, or unrestricted remote-admin ports (`T1562.004`). Selecting an entry shows the full evidence, with buttons to copy it and reveal the file.

![AegisTriage Deep DFIR Artifacts](docs/screenshots/artifacts.png)

### 5. File inspection
Drop any `.exe`, `.dll`, or `.sys` onto the window to see: CNG `SHA-256`/`MD5`, Mandiant-standard **Imphash** (with one-click Copy Imphash), COFF **compile timestamp** (with timestomping / out-of-range detection, `T1070.006`), CodeView **`RSDS` PDB path** extraction, **PE Export Table** count, VirusTotal lookup, Authenticode & OS Security Catalog signer, PE32/PE32+ exploit mitigation flags (`ASLR`, `High-VA`, `DEP/NX`, `CFG`, `ForceIntegrity`, `NoSEH`), **PE Overlay** detection & entropy, per-section **Shannon Entropy** heatmap + `RWX` warnings, sensitive Win32 API imports, URLs, addresses and commands found in its ASCII and UTF-16 strings, and matching rules.

![AegisTriage PE Forensics Lab](docs/screenshots/pe-forensics.png)

### 6. IOC and rule scanner
12 built-in rules, matched in any case as ASCII or UTF-16 (`AEG-001`–`AEG-012`: ransomware shadow deletion, Mimikatz indicators, AMSI/ETW patching, PowerShell cradles, process injection API clusters, LSASS MiniDump, PHP/ASPX webshells, HTA droppers, reverse shells, UPX/VMProtect/Themida packers, Certutil/Bitsadmin LOLBins), embedded **PE-in-PE stub detection**, extreme-entropy flagging, a one-click scan of Downloads, Desktop, Startup and Temp, folder scans (or drop a folder), and your own IOC lists.

IOC lists hold one SHA-256 hash or text pattern per line. From `.yar` files the text and plain hex strings are used and any one of them counts as a hit; conditions, regular expressions and wildcards are not evaluated. A scan covers up to 20,000 files of up to 48 MB each and reports how many it left out.

![AegisTriage IOC and YARA-Lite Rule Scanner](docs/screenshots/ioc-scanner.png)

---

## Modules

| Key | Module | Primary Win32 / Native APIs |
|---|---|---|
| `1` | **Posture & Triage** | 12 live hardening baseline checks (`RegOpenKeyExW` / `RegQueryValueExW`), 0–100 Hardening Score, findings summary, click-to-copy remediation |
| `2` | **Event Log Hunter** | `wevtapi.dll` (`EvtQuery`, `EvtNext`, `EvtRender`) across System, Security, PowerShell, Defender, and TaskScheduler |
| `3` | **Persistence** | Registry Run/RunOnce, Winlogon, Services, IFEO, `AppInit_DLLs`, `Netsh` helpers, Startup folders + `WinVerifyTrust` / `CryptCATAdmin*` |
| `4` | **Process & Net** | `CreateToolhelp32Snapshot`, parent-child lineage & suspicious Office/WebServer/WMI spawn detection (`T1566.001`, `T1505.003`, `T1047`), `QueryFullProcessImageNameW`, `GetExtendedTcpTable` |
| `5` | **Memory & DLLs** | `VirtualQueryEx` (`MEM_PRIVATE` + `PAGE_EXECUTE_READWRITE`) + `Module32FirstW`/`NextW` JIT-aware RWX & DLL sideloading audit |
| `6` | **Deep Artifacts** | Tasks XML parser, Defender exclusions, Hosts parser, `FindFirstFileW` (`\\.\pipe\*`), `FindFirstStreamW` (NTFS ADS & MotW), `NetLocalGroupGetMembers` (Local Admins), Firewall allow-rule auditor |
| `7` | **PE Forensics Lab** | Pure-Rust PE32/PE32+ parser, CNG `BCryptHashData` (SHA-256/MD5/Imphash), COFF compile UTC timestamp, RSDS PDB debug path, Exports, Shannon entropy, overlay & sensitive imports |
| `8` | **IOC / Rule Scanner** | Built-in 12-rule YARA-lite engine, PE-in-PE polyglot detector, entropy anomaly scanner, custom `.txt`/`.yar` IOC loader |

## Command line

```powershell
# Open the window
AegisTriage.exe

# Open on a given page
AegisTriage.exe --tab events        # posture | events | persistence | processes | memory | artifacts | pe | ioc

# Run every check without a window and write a report (.json or .csv)
AegisTriage.exe --export-json host_triage.json

# Compare live host triage against a saved golden baseline JSON (writes delta .json or .csv)
AegisTriage.exe --diff golden_baseline.json --export delta.json

# Mask host names, user names, user folders and public IPs before sharing
AegisTriage.exe --redact --export-json host_triage_redacted.json

# Inspect one file
AegisTriage.exe --inspect C:\Windows\System32\cmd.exe

# Scan a folder with the rules
AegisTriage.exe --tab ioc --scan-ioc C:\Users\Public
```

The exit code is 0 when the report was written and 1 when it was not. AegisTriage is a windowed program, so a script has to wait for it:

```powershell
$p = Start-Process AegisTriage.exe '--export-json','host.json' -Wait -PassThru
$p.ExitCode
```

## Build from Source

Requires Rust (`stable-x86_64-pc-windows-gnu` with MinGW64, or `msvc`) on Windows:

```powershell
git clone https://github.com/AiBilouz/AegisTriage.git
cd AegisTriage

# Run the tests
cargo test

# Build the release binary
cargo build --release
```

The executable is written to `target\release\AegisTriage.exe`.

## License

Released under the [MIT License](LICENSE). Strictly for defensive security operations, authorized audits, and digital forensics.
