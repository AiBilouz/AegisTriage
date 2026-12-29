# AegisTriage

**Standalone, read-only native Windows DFIR, threat-hunting, and binary forensics workstation written in pure Rust — zero external crate dependencies, ~794 KB portable `.exe`.**

![Windows x64](https://img.shields.io/badge/Platform-Windows%2010%2F11%2FServer%20x64-0284c7?style=flat-square)
![Pure Rust](https://img.shields.io/badge/Rust-Zero%20Crates-f97316?style=flat-square)
![Binary Size](https://img.shields.io/badge/Release%20Binary-~794%20KB-10b981?style=flat-square)
![Read-Only DFIR](https://img.shields.io/badge/Mode-Read--Only%20DFIR-6366f1?style=flat-square)
![License](https://img.shields.io/badge/License-MIT-64748b?style=flat-square)

![AegisTriage Hardening Posture and Tactical Overview](docs/screenshots/posture.png)

## Why AegisTriage?

Drop a single ~794 KB portable executable onto any Windows 10, Windows 11, or Windows Server host and run full incident triage with **zero installation**, **zero external crates**, **zero PowerShell/WMI subprocess spawning**, and **zero disk or registry writes**. Built in a matte forensic carbon & clinical teal dossier interface (`#111418` + `#2AA198`) talking directly to native Windows APIs (`advapi32`, `wevtapi`, `wintrust`, `crypt32`, `bcrypt`, `iphlpapi`, `kernel32`, `gdiplus`, `dwmapi`).

## Screenshots

### 1. Native Windows Event Log Hunter (`wevtapi.dll`)
Direct XPath queries against **System** (`7045`, `104`, `7040`), **Security** (`1102`, `4625`, `4648`, `4720`, `4732`, `4697`, `4698`), **PowerShell Operational** (`4104` AMSI/IEX/Base64/cradle detection), **Windows Defender** (`1116`, `1117`, `5001`, `5007`), and **TaskScheduler** (`106`, `140`) with MITRE ATT&CK mapping and a multi-line Event Log & XML Inspector.

![AegisTriage Event Log Hunter](docs/screenshots/events.png)

### 2. Persistence & Autoruns Hunter
Audits `HKLM`/`HKCU` Run/RunOnce keys, `WOW6432Node`, Winlogon Shell/Userinit, **IFEO Debuggers** (`T1546.012`), **`AppInit_DLLs`** (`T1546.010`), **`Netsh` Helper DLLs** (`T1546.007`), Startup folders, and third-party auto-start Services with Authenticode + OS Security Catalog signature verification and CNG `SHA-256`.

![AegisTriage Persistence Hunter](docs/screenshots/persistence.png)

### 3. Live Memory RWX & DLL Sideloading Hunter
Walks live process virtual address spaces (`VirtualQueryEx`) to detect unbacked `MEM_PRIVATE` + `PAGE_EXECUTE_READWRITE` (`RWX`) shellcode/reflective-loader regions (`T1055`), dynamically verifying loaded JIT/CLR/JVM/V8/PHP/Python runtime modules (`TH32CS_SNAPMODULE`) to suppress benign runtime noise while flagging anomalous native RWX allocations and unsigned Temp/AppData **DLL Sideloading** (`T1574.002`).

![AegisTriage Memory and DLL Sideloading Hunter](docs/screenshots/memory.png)

### 4. Deep DFIR Artifacts Collector + Artifact Inspector
Collects **Scheduled Tasks XML** (`C:\Windows\System32\Tasks`, `T1053.005`), **Defender Exclusions** (`T1562.001`), **Hosts File** redirections (`T1565.001`), live **Named Pipes** (`\\.\pipe\*`) matched against Cobalt Strike / PsExec / Impacket / Mimikatz C2 pipe signatures (`T1559`), and **NTFS Alternate Data Streams** (`FindFirstStreamW` hidden streams + `Zone.Identifier` Mark-of-the-Web origins, `T1564.004`), paired with a wrapped right-hand **Artifact Inspector** for full evidence copy and Explorer reveal.

![AegisTriage Deep DFIR Artifacts](docs/screenshots/artifacts.png)

### 5. PE Forensics Lab
Drop any `.exe`, `.dll`, or `.sys` directly onto the window for instant static triage: CNG `SHA-256`/`MD5` + VirusTotal lookup, Authenticode & OS Security Catalog signer, PE32/PE32+ exploit mitigation flags (`ASLR`, `High-VA`, `DEP/NX`, `CFG`, `ForceIntegrity`, `NoSEH`), **PE Overlay** detection & entropy, per-section **Shannon Entropy** heatmap + `RWX` warnings, sensitive Win32 API imports, static string IOCs, and automatic YARA-lite rule matching.

![AegisTriage PE Forensics Lab](docs/screenshots/pe-forensics.png)

### 6. IOC & YARA-Lite Rule Scanner
12 built-in DFIR rules (`AEG-001`–`AEG-012`: ransomware shadow deletion, Mimikatz indicators, AMSI/ETW patching, PowerShell cradles, process injection API clusters, LSASS MiniDump, PHP/ASPX webshells, HTA droppers, reverse shells, UPX/VMProtect/Themida packers, Certutil/Bitsadmin LOLBins), embedded **PE-in-PE stub detection**, extreme-entropy flagging, 1-click Hotspot scan, Folder scan (or drag-and-drop a folder), and custom `.txt`/`.yar` SHA-256 & pattern IOC list import.

![AegisTriage IOC and YARA-Lite Rule Scanner](docs/screenshots/ioc-scanner.png)

---

## All 8 Integrated Tactical Modules

| Key | Module | Primary Win32 / Native APIs |
|---|---|---|
| `1` | **Posture & Triage** | 12 live hardening baseline checks (`RegOpenKeyExW` / `RegQueryValueExW`), 0–100 Hardening Score, findings summary, click-to-copy remediation |
| `2` | **Event Log Hunter** | `wevtapi.dll` (`EvtQuery`, `EvtNext`, `EvtRender`) across System, Security, PowerShell, Defender, and TaskScheduler |
| `3` | **Persistence** | Registry Run/RunOnce, Winlogon, Services, IFEO, `AppInit_DLLs`, `Netsh` helpers, Startup folders + `WinVerifyTrust` / `CryptCATAdmin*` |
| `4` | **Process & Net** | `CreateToolhelp32Snapshot`, `QueryFullProcessImageNameW`, `GetExtendedTcpTable` (IPv4/IPv6 external peer correlation) |
| `5` | **Memory & DLLs** | `VirtualQueryEx` (`MEM_PRIVATE` + `PAGE_EXECUTE_READWRITE`) + `Module32FirstW`/`NextW` JIT-aware RWX & DLL sideloading audit |
| `6` | **Deep Artifacts** | Tasks XML parser, Defender exclusions, Hosts parser, `FindFirstFileW` (`\\.\pipe\*`), `FindFirstStreamW` (NTFS ADS & MotW) |
| `7` | **PE Forensics Lab** | Pure-Rust PE32/PE32+ parser, CNG `BCryptHashData` (SHA-256/MD5), Shannon entropy, overlay & sensitive import analyzer |
| `8` | **IOC / Rule Scanner** | Built-in 12-rule YARA-lite engine, PE-in-PE polyglot detector, entropy anomaly scanner, custom `.txt`/`.yar` IOC loader |

## Command-Line Automation & Flags

```powershell
# Launch interactive DFIR GUI workstation
AegisTriage.exe

# Jump directly to a specific tactical module
AegisTriage.exe --tab events        # posture | events | persistence | processes | memory | artifacts | pe | ioc

# Run headless full 8-module DFIR triage and emit structured JSON/CSV evidence bundle
AegisTriage.exe --export-json host_triage.json

# Privacy-redacted mode (masks hostnames, usernames, user paths, and public IPs for sharing tickets/screenshots)
AegisTriage.exe --redact --export-json host_triage_redacted.json

# Open PE Forensics Lab directly on a suspect binary
AegisTriage.exe --inspect C:\Windows\System32\cmd.exe

# Launch IOC/Rule Scanner directly on a directory
AegisTriage.exe --tab ioc --scan-ioc C:\Users\Public
```

## Build from Source

Requires Rust (`stable-x86_64-pc-windows-gnu` with MinGW64, or `msvc`) on Windows:

```powershell
git clone https://github.com/AiBilouz/AegisTriage.git
cd AegisTriage

# Run unit & live Win32 end-to-end tests
cargo test

# Build optimized standalone binary (LTO + stripped)
cargo build --release
```

The portable executable is emitted at `target\release\AegisTriage.exe`.

## License

Released under the [MIT License](LICENSE). Strictly for defensive security operations, authorized audits, and digital forensics.
