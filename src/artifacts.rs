use std::fs;
use std::path::Path;

use crate::triage::Severity;
use crate::win32::{
    reg_enum_string_values, to_wide, FindClose, FindFirstFileW, FindFirstStreamW, FindNextFileW,
    FindNextStreamW, HKEY_LOCAL_MACHINE, INVALID_HANDLE_VALUE, WIN32_FIND_DATAW,
    WIN32_FIND_STREAM_DATA,
};

#[derive(Clone, Debug)]
pub struct ArtifactEntry {
    pub kind: &'static str, // "Scheduled Task" | "Named Pipe" | "AV Exclusion" | "Hosts File" | "NTFS ADS"
    pub severity: Severity,
    pub mitre: &'static str,
    pub name: String,
    pub target: String,
    pub detail: String,
}

/// Collects deep Windows DFIR artifacts: Scheduled Tasks XML, Defender Exclusions, Hosts File,
/// Live Named Pipes (C2/PostEx signatures), and NTFS Alternate Data Streams (ADS / MotW).
pub fn collect_deep_artifacts() -> Vec<ArtifactEntry> {
    let mut out = Vec::with_capacity(128);

    collect_defender_exclusions(&mut out);
    collect_hosts_file(&mut out);
    collect_scheduled_tasks(&mut out);
    collect_named_pipes(&mut out);
    collect_ntfs_ads(&mut out);

    out.sort_unstable_by(|a, b| {
        a.severity
            .cmp(&b.severity)
            .then_with(|| a.kind.cmp(b.kind))
            .then_with(|| a.name.cmp(&b.name))
    });
    out
}

/// 1. Windows Defender Exclusions (Paths, Extensions, Processes) — T1562.001
fn collect_defender_exclusions(out: &mut Vec<ArtifactEntry>) {
    let branches = [
        (r"SOFTWARE\Microsoft\Windows Defender\Exclusions\Paths", "Path Exclusion"),
        (r"SOFTWARE\Microsoft\Windows Defender\Exclusions\Extensions", "Extension Exclusion"),
        (r"SOFTWARE\Microsoft\Windows Defender\Exclusions\Processes", "Process Exclusion"),
        (r"SOFTWARE\Policies\Microsoft\Windows Defender\Exclusions\Paths", "Policy Path Excl."),
    ];
    for (subkey, label) in branches {
        // Defender stores exclusion strings as Value Names with DWORD 0 (or string values)
        for name in enum_reg_value_names_any_type(HKEY_LOCAL_MACHINE, subkey) {
            let low = name.to_ascii_lowercase();
            let high_risk = low == "c:\\"
                || low == "c:\\users"
                || low.contains("\\temp")
                || low.contains("\\appdata")
                || low == ".exe"
                || low == ".dll"
                || low == ".ps1"
                || low.contains("powershell");
            out.push(ArtifactEntry {
                kind: "AV Exclusion",
                severity: if high_risk { Severity::Critical } else { Severity::High },
                mitre: "T1562.001",
                name: format!("{}: {}", label, name),
                target: subkey.to_string(),
                detail: if high_risk {
                    "Broad or high-risk Windows Defender exclusion — common attacker defense evasion".into()
                } else {
                    "Active Windows Defender exclusion — verify legitimate administrative approval".into()
                },
            });
        }
    }
}

fn enum_reg_value_names_any_type(root: crate::win32::HKEY, subkey: &str) -> Vec<String> {
    use crate::win32::{
        RegCloseKey, RegEnumValueW, RegOpenKeyExW, ERROR_NO_MORE_ITEMS, ERROR_SUCCESS, KEY_READ,
        KEY_WOW64_64KEY,
    };
    use std::ptr::null_mut;

    let mut names = Vec::new();
    let sk = to_wide(subkey);
    let mut hk = null_mut();
    unsafe {
        if RegOpenKeyExW(root, sk.as_ptr(), 0, KEY_READ | KEY_WOW64_64KEY, &mut hk) != ERROR_SUCCESS {
            return names;
        }
        let mut idx = 0u32;
        let mut nbuf = [0u16; 512];
        loop {
            let mut nlen = nbuf.len() as u32;
            let rc = RegEnumValueW(hk, idx, nbuf.as_mut_ptr(), &mut nlen, null_mut(), null_mut(), null_mut(), null_mut());
            if rc == ERROR_NO_MORE_ITEMS {
                break;
            }
            idx += 1;
            if rc == ERROR_SUCCESS && nlen > 0 {
                names.push(String::from_utf16_lossy(&nbuf[..nlen as usize]));
            }
            if idx > 256 {
                break;
            }
        }
        RegCloseKey(hk);
    }
    let _ = reg_enum_string_values; // keep helper reference
    names
}

/// 2. Hosts File Hijack & Redirection Auditor — T1565.001
fn collect_hosts_file(out: &mut Vec<ArtifactEntry>) {
    let hosts_path = r"C:\Windows\System32\drivers\etc\hosts";
    let Ok(content) = fs::read_to_string(hosts_path) else {
        return;
    };
    for line in content.lines() {
        let clean = line.split('#').next().unwrap_or("").trim();
        if clean.is_empty() {
            continue;
        }
        let parts: Vec<&str> = clean.split_whitespace().collect();
        if parts.len() >= 2 {
            let ip = parts[0];
            let host = parts[1..].join(", ");
            let low_h = host.to_ascii_lowercase();
            let sec_vendor = low_h.contains("microsoft")
                || low_h.contains("defender")
                || low_h.contains("virustotal")
                || low_h.contains("windowsupdate")
                || low_h.contains("crowdstrike")
                || low_h.contains("sentinel")
                || low_h.contains("malwarebytes");
            let is_localhost = low_h == "localhost" && (ip == "127.0.0.1" || ip == "::1");
            if is_localhost {
                continue;
            }
            out.push(ArtifactEntry {
                kind: "Hosts File",
                severity: if sec_vendor { Severity::Critical } else { Severity::Medium },
                mitre: "T1565.001",
                name: format!("{} -> {}", host, ip),
                target: hosts_path.to_string(),
                detail: if sec_vendor {
                    "Security vendor / update domain overridden in hosts file — possible AV sinkholing!".into()
                } else {
                    "Custom static DNS override in Windows hosts file".into()
                },
            });
        }
    }
}

/// 3. Scheduled Tasks XML Scanner (`C:\Windows\System32\Tasks`) — T1053.005
fn collect_scheduled_tasks(out: &mut Vec<ArtifactEntry>) {
    let base = Path::new(r"C:\Windows\System32\Tasks");
    if !base.exists() {
        return;
    }
    let mut stack = vec![base.to_path_buf()];
    let mut inspected = 0usize;

    while let Some(dir) = stack.pop() {
        let Ok(rd) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in rd.flatten() {
            let p = entry.path();
            let rel = p
                .strip_prefix(base)
                .map(|r| r.to_string_lossy().into_owned())
                .unwrap_or_default();
            // Skip core inbox Microsoft\Windows tasks to highlight third-party/custom persistence tasks
            if rel.to_ascii_lowercase().starts_with(r"microsoft\windows") {
                continue;
            }
            if p.is_dir() {
                stack.push(p);
                continue;
            }
            inspected += 1;
            if inspected > 120 {
                return;
            }
            if let Some(xml) = read_task_xml(&p) {
                let cmd = extract_xml_val(&xml, "Command").unwrap_or_default();
                let args = extract_xml_val(&xml, "Arguments").unwrap_or_default();
                if cmd.is_empty() {
                    continue;
                }
                let full_cmd = if args.is_empty() {
                    cmd.clone()
                } else {
                    format!("{} {}", cmd, args)
                };
                let low = full_cmd.to_ascii_lowercase();
                let sev = if low.contains("-enc") || low.contains("bypass") || low.contains("downloadstring") || low.contains("mshta") {
                    Severity::Critical
                } else if low.contains("powershell") || low.contains("cmd.exe") || low.contains("wscript") || low.contains("\\temp\\") || low.contains("\\appdata\\") {
                    Severity::High
                } else {
                    Severity::Low
                };
                out.push(ArtifactEntry {
                    kind: "Scheduled Task",
                    severity: sev,
                    mitre: "T1053.005",
                    name: format!("\\{}", rel),
                    target: cmd,
                    detail: format!("Exec: {}", full_cmd.chars().take(160).collect::<String>()),
                });
            }
        }
    }
}

fn read_task_xml(path: &Path) -> Option<String> {
    let bytes = fs::read(path).ok()?;
    if bytes.len() >= 2 && bytes[0] == 0xFF && bytes[1] == 0xFE {
        // UTF-16 LE BOM (standard Windows Task Scheduler XML format!)
        let words: Vec<u16> = bytes[2..]
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        Some(String::from_utf16_lossy(&words))
    } else {
        Some(String::from_utf8_lossy(&bytes).into_owned())
    }
}

fn extract_xml_val(xml: &str, tag: &str) -> Option<String> {
    let open = format!("<{}>", tag);
    let close = format!("</{}>", tag);
    let s = xml.find(&open)? + open.len();
    let e = xml[s..].find(&close)?;
    Some(xml[s..s + e].trim().to_string())
}

/// 4. Live Windows Named Pipes Threat Hunter (`\\.\pipe\*`) — T1559 / T1021.002
fn collect_named_pipes(out: &mut Vec<ArtifactEntry>) {
    let pat = to_wide(r"\\.\pipe\*");
    let mut fd: WIN32_FIND_DATAW = unsafe { std::mem::zeroed() };
    let h = unsafe { FindFirstFileW(pat.as_ptr(), &mut fd) };
    if h == INVALID_HANDLE_VALUE || h.is_null() {
        return;
    }

    let mut total_pipes = 0usize;
    let mut notable_added = 0usize;

    unsafe {
        loop {
            let nlen = fd.cFileName.iter().position(|&c| c == 0).unwrap_or(fd.cFileName.len());
            let pipe = String::from_utf16_lossy(&fd.cFileName[..nlen]);
            total_pipes += 1;

            if let Some((sev, desc)) = classify_suspicious_pipe(&pipe) {
                out.push(ArtifactEntry {
                    kind: "Named Pipe",
                    severity: sev,
                    mitre: "T1559",
                    name: format!(r"\\.\pipe\{}", pipe),
                    target: pipe,
                    detail: desc.to_string(),
                });
                notable_added += 1;
            }
            if FindNextFileW(h, &mut fd) == 0 {
                break;
            }
        }
        FindClose(h);
    }

    if notable_added == 0 {
        out.push(ArtifactEntry {
            kind: "Named Pipe",
            severity: Severity::Pass,
            mitre: "T1559",
            name: format!("{} live named pipes audited", total_pipes),
            target: r"\\.\pipe\*".to_string(),
            detail: "Zero Cobalt Strike, PsExec, Impacket, Metasploit, or Mimikatz C2 pipe signatures matched".into(),
        });
    }
}

pub fn classify_suspicious_pipe(pipe: &str) -> Option<(Severity, &'static str)> {
    let low = pipe.to_ascii_lowercase();
    if (low.starts_with("msse-") && low.ends_with("-server"))
        || low.starts_with("postex_")
        || low.starts_with("postex_ssh_")
        || low.starts_with("msagent_")
        || low.starts_with("status_") && low.len() <= 14
    {
        return Some((Severity::Critical, "Matches known Cobalt Strike default SMB/Post-Ex C2 named pipe pattern!"));
    }
    if low == "psexesvc" || low.starts_with("psexesvc-") || low.starts_with("paexec") || low.starts_with("remcom_") || low.starts_with("csexecsvc") {
        return Some((Severity::High, "Remote execution service named pipe (PsExec / PAExec / RemCom lateral movement)"));
    }
    if low.contains("mimikatz") || low.contains("meterpreter") || low.contains("bloodhound") || low.contains("rubeus") {
        return Some((Severity::Critical, "Offensive security / post-exploitation framework pipe name detected!"));
    }
    None
}

/// 5. NTFS Alternate Data Streams (ADS) & Zone.Identifier MotW Hunter (`FindFirstStreamW`) — T1564.004
fn collect_ntfs_ads(out: &mut Vec<ArtifactEntry>) {
    let mut dirs = Vec::new();
    if let Ok(profile) = std::env::var("USERPROFILE") {
        dirs.push(format!(r"{}\Downloads", profile));
        dirs.push(format!(r"{}\Desktop", profile));
    }
    if let Ok(tmp) = std::env::var("TEMP") {
        dirs.push(tmp);
    }

    let mut motw_hits = 0usize;
    let mut hidden_ads_hits = 0usize;

    for dir in dirs {
        let Ok(rd) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in rd.flatten().take(120) {
            let p = entry.path();
            if !p.is_file() {
                continue;
            }
            let full_str = p.to_string_lossy().into_owned();
            let fname = entry.file_name().to_string_lossy().into_owned();
            let wide = to_wide(&full_str);
            let mut fsd: WIN32_FIND_STREAM_DATA = unsafe { std::mem::zeroed() };
            let h = unsafe { FindFirstStreamW(wide.as_ptr(), 0, &mut fsd as *mut _ as *mut _, 0) };
            if h == INVALID_HANDLE_VALUE || h.is_null() {
                continue;
            }
            unsafe {
                loop {
                    let slen = fsd.cStreamName.iter().position(|&c| c == 0).unwrap_or(fsd.cStreamName.len());
                    let sname = String::from_utf16_lossy(&fsd.cStreamName[..slen]);
                    if !sname.is_empty() && !sname.eq_ignore_ascii_case("::$DATA") {
                        let is_zone = sname.to_ascii_lowercase().starts_with(":zone.identifier");
                        if !is_zone {
                            hidden_ads_hits += 1;
                            if hidden_ads_hits <= 25 {
                                out.push(ArtifactEntry {
                                    kind: "NTFS ADS",
                                    severity: Severity::High,
                                    mitre: "T1564.004",
                                    name: format!("{}{}", fname, sname),
                                    target: full_str.clone(),
                                    detail: format!(
                                        "Hidden non-standard NTFS Alternate Data Stream ({} bytes) — potential payload concealment",
                                        fsd.StreamSize
                                    ),
                                });
                            }
                        } else if motw_hits < 12 {
                            // Parse Zone.Identifier for download origin URL forensics!
                            let stream_path = format!("{}:Zone.Identifier", full_str);
                            let origin = fs::read_to_string(&stream_path)
                                .ok()
                                .and_then(|txt| {
                                    txt.lines()
                                        .find(|l| l.starts_with("HostUrl=") || l.starts_with("ReferrerUrl="))
                                        .map(|l| l.to_string())
                                })
                                .unwrap_or_else(|| "ZoneId=3 (Internet Mark-of-the-Web)".into());
                            motw_hits += 1;
                            out.push(ArtifactEntry {
                                kind: "NTFS ADS",
                                severity: Severity::Low,
                                mitre: "T1564.004",
                                name: format!("{} (MotW)", fname),
                                target: full_str.clone(),
                                detail: format!("Mark-of-the-Web origin: {}", origin.chars().take(120).collect::<String>()),
                            });
                        }
                    }
                    if FindNextStreamW(h, &mut fsd as *mut _ as *mut _) == 0 {
                        break;
                    }
                }
                FindClose(h);
            }
        }
    }
}
