use std::fs;
use std::path::Path;

use crate::cmdline::{powershell_use, PowerShellUse};
use crate::evtlog::decode_xml_entities;
use crate::triage::{is_user_writable_path, Severity};
use crate::win32::{
    enum_local_group_members, reg_enum_string_values, reg_enum_values, to_wide, FindClose,
    FindFirstFileW, FindFirstStreamW, FindNextFileW, FindNextStreamW, HKEY_LOCAL_MACHINE,
    INVALID_HANDLE_VALUE, WIN32_FIND_DATAW, WIN32_FIND_STREAM_DATA,
};

#[derive(Clone, Debug)]
pub struct ArtifactEntry {
    pub kind: &'static str, // "Scheduled Task" | "Named Pipe" | "AV Exclusion" | "Hosts File" | "NTFS ADS" | "Firewall" | "Local Admin"
    pub severity: Severity,
    pub mitre: &'static str,
    pub name: String,
    pub target: String,
    pub detail: String,
}

/// Collects deep Windows DFIR artifacts: Scheduled Tasks XML, Defender Exclusions, Hosts File,
/// Live Named Pipes (C2/PostEx signatures), NTFS Alternate Data Streams (ADS / MotW),
/// Local Administrators membership, and high-risk Inbound Allow Firewall Rules.
pub fn collect_deep_artifacts() -> Vec<ArtifactEntry> {
    let mut out = Vec::with_capacity(140);

    collect_defender_exclusions(&mut out);
    collect_hosts_file(&mut out);
    collect_local_admins(&mut out);
    collect_firewall_rules(&mut out);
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
        (r"SOFTWARE\Policies\Microsoft\Windows Defender\Exclusions\Extensions", "Policy Ext. Excl."),
        (r"SOFTWARE\Policies\Microsoft\Windows Defender\Exclusions\Processes", "Policy Process Excl."),
    ];
    for (subkey, label) in branches {
        // The exclusion is the value's name; its data is unused
        for (name, _, _) in reg_enum_values(HKEY_LOCAL_MACHINE, subkey) {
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

/// 2. Hosts File Hijack & Redirection Auditor — T1565.001
fn collect_hosts_file(out: &mut Vec<ArtifactEntry>) {
    let hosts_path = r"C:\Windows\System32\drivers\etc\hosts";
    // Comments are often in a legacy code page, which is not valid UTF-8
    let Ok(bytes) = fs::read(hosts_path) else {
        return;
    };
    let content = String::from_utf8_lossy(&bytes);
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
                    "Security vendor / update domain overridden in hosts file — may block security updates".into()
                } else {
                    "Custom static DNS override in Windows hosts file".into()
                },
            });
        }
    }
}

/// 3. Scheduled tasks (`C:\Windows\System32\Tasks`) — T1053.005
fn collect_scheduled_tasks(out: &mut Vec<ArtifactEntry>) {
    let base = Path::new(r"C:\Windows\System32\Tasks");
    let mut stack = vec![base.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(rd) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in rd.flatten() {
            let p = entry.path();
            if p.is_dir() {
                stack.push(p);
                continue;
            }
            let Some(xml) = read_task_xml(&p) else {
                continue;
            };
            let rel = p
                .strip_prefix(base)
                .map(|r| r.to_string_lossy().into_owned())
                .unwrap_or_default();
            // Windows ships some 200 tasks in this folder. List only the ones that look wrong.
            let in_windows_folder = rel.to_ascii_lowercase().starts_with(r"microsoft\windows\");
            for (command, arguments) in task_actions(&xml) {
                let full = format!("{} {}", command, arguments);
                let severity = task_severity(&full);
                if in_windows_folder && severity > Severity::Medium {
                    continue;
                }
                out.push(ArtifactEntry {
                    kind: "Scheduled Task",
                    severity,
                    mitre: "T1053.005",
                    name: format!("\\{}", rel),
                    target: command,
                    detail: format!("Runs: {}", full.trim().chars().take(600).collect::<String>()),
                });
            }
        }
    }
}

fn task_severity(command: &str) -> Severity {
    let low = command.to_ascii_lowercase();
    let has = |words: &[&str]| words.iter().any(|w| low.contains(w));
    if powershell_use(command) == Some(PowerShellUse::Suspicious)
        || has(&["mshta", "downloadstring", "\\users\\public\\"])
    {
        Severity::Critical
    } else if has(&["powershell", "cmd.exe", "wscript", "cscript", "\\temp\\", "\\appdata\\"]) {
        Severity::High
    } else {
        Severity::Low
    }
}

/// Command and arguments of every program a task starts. A task can have several.
fn task_actions(xml: &str) -> Vec<(String, String)> {
    xml.split("<Exec")
        .skip(1)
        .filter_map(|after| {
            let action = after.split("</Exec>").next()?;
            let command = extract_xml_val(action, "Command").filter(|c| !c.is_empty())?;
            Some((command, extract_xml_val(action, "Arguments").unwrap_or_default()))
        })
        .collect()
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
    Some(decode_xml_entities(xml[s..s + e].trim()))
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
            name: format!("{} named pipes checked", total_pipes),
            target: r"\\.\pipe\*".to_string(),
            detail: "None match the known Cobalt Strike, PsExec, Metasploit or Mimikatz names".into(),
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
        return Some((Severity::Critical, "Matches known Cobalt Strike default SMB/Post-Ex C2 named pipe pattern"));
    }
    if low == "psexesvc" || low.starts_with("psexesvc-") || low.starts_with("paexec") || low.starts_with("remcom_") || low.starts_with("csexecsvc") {
        return Some((Severity::High, "Remote execution service named pipe (PsExec / PAExec / RemCom lateral movement)"));
    }
    if low.contains("mimikatz") || low.contains("meterpreter") || low.contains("bloodhound") || low.contains("rubeus") {
        return Some((Severity::Critical, "Offensive security / post-exploitation framework pipe name"));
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
        for entry in rd.flatten().take(5000) {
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
                            let known = is_known_stream(&sname);
                            if hidden_ads_hits <= 200 {
                                out.push(ArtifactEntry {
                                    kind: "NTFS ADS",
                                    severity: if known { Severity::Low } else { Severity::High },
                                    mitre: "T1564.004",
                                    name: format!("{}{}", fname, sname),
                                    target: full_str.clone(),
                                    detail: format!(
                                        "Hidden data stream of {} bytes{}",
                                        fsd.StreamSize,
                                        if known {
                                            ", a name used by Windows or Dropbox"
                                        } else {
                                            ". Files can hide a payload this way"
                                        }
                                    ),
                                });
                            }
                        } else if motw_hits < 12 {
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

/// Stream names that Windows, Edge and Dropbox attach to ordinary files.
fn is_known_stream(name: &str) -> bool {
    let low = name.to_ascii_lowercase();
    let stream = low.trim_start_matches(':').split(':').next().unwrap_or("");
    matches!(
        stream,
        "smartscreen" | "favicon" | "encryptable" | "com.dropbox.attributes" | "com.dropbox.attrs"
            | "ms-properties" | "oecustomproperty" | "afp_afpinfo" | "afp_resource"
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_every_task_action_and_decodes_it() {
        let xml = r#"<Actions Context="Author">
            <Exec><Command>C:\ok.exe</Command></Exec>
            <Exec id="2"><Command>powershell.exe</Command>
                <Arguments>-c &quot;iex (gc a.txt)&quot; &amp;&amp; x</Arguments></Exec>
            <ComHandler><ClassId>{0}</ClassId></ComHandler>
        </Actions>"#;
        let actions = task_actions(xml);
        assert_eq!(actions.len(), 2);
        assert_eq!(actions[1].1, r#"-c "iex (gc a.txt)" && x"#);
        assert_eq!(task_severity(&actions[0].0), Severity::Low);
        assert_eq!(task_severity(&format!("{} {}", actions[1].0, actions[1].1)), Severity::Critical);
    }

    #[test]
    fn knows_common_benign_streams() {
        assert!(is_known_stream(":SmartScreen:$DATA"));
        assert!(!is_known_stream(":payload.exe:$DATA"));
    }

    #[test]
    fn flags_risky_inbound_firewall_rules_and_ignores_benign() {
        let evil = "v2.31|Action=Allow|Active=TRUE|Dir=In|App=C:\\Users\\Public\\beacon.exe|Name=Updater|";
        let (sev, _) = evaluate_firewall_rule("rule1", evil).expect("user-writable inbound allow");
        assert_eq!(sev, Severity::High);

        let rdp = "v2.31|Action=Allow|Active=TRUE|Dir=In|Protocol=6|LPort=3389|Name=OpenRDP|";
        let (sev2, _) = evaluate_firewall_rule("rule2", rdp).expect("unrestricted RDP");
        assert_eq!(sev2, Severity::Medium);

        let scoped_rdp = "v2.31|Action=Allow|Active=TRUE|Dir=In|Protocol=6|LPort=3389|RA4=10.0.0.0/24|Name=ScopedRDP|";
        assert!(evaluate_firewall_rule("rule3", scoped_rdp).is_none());

        let outbound = "v2.31|Action=Allow|Active=TRUE|Dir=Out|App=C:\\Users\\Public\\beacon.exe|Name=Out|";
        assert!(evaluate_firewall_rule("rule4", outbound).is_none());
    }
}

/// 6. Local Administrators Group Membership Auditor (`netapi32.dll`) — T1098
fn collect_local_admins(out: &mut Vec<ArtifactEntry>) {
    let members = enum_local_group_members("Administrators");
    for member in members {
        let account = member.rsplit('\\').next().unwrap_or(&member);
        let is_builtin = account.eq_ignore_ascii_case("administrator")
            || account.eq_ignore_ascii_case("domain admins")
            || account.eq_ignore_ascii_case("enterprise admins");
        out.push(ArtifactEntry {
            kind: "Local Admin",
            severity: if is_builtin { Severity::Low } else { Severity::Medium },
            mitre: "T1098",
            name: member,
            target: "Local Group: Administrators".to_string(),
            detail: if is_builtin {
                "Built-in local administrator principal".into()
            } else {
                "Member of local Administrators group — verify privileged access authorization".into()
            },
        });
    }
}

/// 7. High-Risk Inbound Allow Windows Firewall Rules Auditor — T1562.004
fn collect_firewall_rules(out: &mut Vec<ArtifactEntry>) {
    const FW_KEY: &str =
        r"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\FirewallRules";
    let rules = reg_enum_string_values(HKEY_LOCAL_MACHINE, FW_KEY);
    let mut active_inbound = 0usize;
    let mut flagged = 0usize;

    for (val_name, raw) in rules {
        let low = raw.to_ascii_lowercase();
        if low.contains("action=allow") && low.contains("active=true") && low.contains("dir=in") {
            active_inbound += 1;
            if let Some((sev, detail)) = evaluate_firewall_rule(&val_name, &raw) {
                if flagged < 25 {
                    let rule_name = fw_field(&raw, "Name")
                        .filter(|s| !s.starts_with('@'))
                        .unwrap_or(&val_name)
                        .to_string();
                    let target = fw_field(&raw, "App")
                        .map(|s| s.to_string())
                        .or_else(|| fw_field(&raw, "LPort").map(|p| format!("Inbound Port {}", p)))
                        .unwrap_or_else(|| FW_KEY.to_string());
                    out.push(ArtifactEntry {
                        kind: "Firewall",
                        severity: sev,
                        mitre: "T1562.004",
                        name: rule_name,
                        target,
                        detail,
                    });
                }
                flagged += 1;
            }
        }
    }

    if flagged == 0 {
        out.push(ArtifactEntry {
            kind: "Firewall",
            severity: Severity::Pass,
            mitre: "T1562.004",
            name: format!("{} inbound allow rules audited", active_inbound),
            target: FW_KEY.to_string(),
            detail: "No active inbound allow rules targeting Temp/AppData/LOLBins or unrestricted admin ports".into(),
        });
    }
}

fn fw_field<'a>(raw: &'a str, key: &str) -> Option<&'a str> {
    let prefix = format!("{}=", key);
    raw.split('|').find_map(|part| {
        if part.len() > prefix.len() && part[..prefix.len()].eq_ignore_ascii_case(&prefix) {
            Some(&part[prefix.len()..])
        } else {
            None
        }
    })
}

fn evaluate_firewall_rule(_id: &str, raw: &str) -> Option<(Severity, String)> {
    let action = fw_field(raw, "Action").unwrap_or("");
    let active = fw_field(raw, "Active").unwrap_or("");
    let dir = fw_field(raw, "Dir").unwrap_or("");
    if !action.eq_ignore_ascii_case("allow")
        || !active.eq_ignore_ascii_case("true")
        || !dir.eq_ignore_ascii_case("in")
    {
        return None;
    }

    let app = fw_field(raw, "App").unwrap_or("");
    let app_low = app.to_ascii_lowercase();
    let lport = fw_field(raw, "LPort").unwrap_or("");
    let has_remote_scope = fw_field(raw, "RA4").is_some()
        || fw_field(raw, "RA6").is_some()
        || fw_field(raw, "RPort").is_some();

    let lolbin = [
        "powershell.exe", "pwsh.exe", "cmd.exe", "mshta.exe", "wscript.exe", "cscript.exe",
        "rundll32.exe", "nc.exe", "ncat.exe", "python.exe",
    ]
    .iter()
    .any(|b| app_low.ends_with(b));

    if !app.is_empty() && (is_user_writable_path(&app_low) || lolbin) {
        return Some((
            Severity::High,
            format!(
                "Inbound Allow firewall rule for user-writable or script/shell binary ({})",
                if lport.is_empty() { "all ports" } else { lport }
            ),
        ));
    }

    let risky_port = lport
        .split(',')
        .map(str::trim)
        .any(|p| matches!(p, "22" | "23" | "445" | "3389" | "5985" | "5986"));
    if risky_port && !has_remote_scope {
        return Some((
            Severity::Medium,
            format!(
                "Unrestricted inbound Allow rule exposes remote administration port {}",
                lport
            ),
        ));
    }
    None
}
