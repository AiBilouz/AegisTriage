use std::collections::{HashMap, HashSet};
use std::fs::{self, File};
use std::io::{BufWriter, Write};
use std::path::Path;
use std::ptr::null_mut;
use std::time::Instant;

use crate::artifacts::{collect_deep_artifacts, ArtifactEntry};
use crate::cmdline::{launch_target, powershell_use, resolve_executable_path, PowerShellUse};
use crate::crypto::{sha256_file, verify_authenticode, SignatureInfo, TrustStatus};
use crate::evtlog::{hunt_event_logs, EventAlert};
use crate::memhunt::{hunt_memory_and_modules, MemoryFinding};
use crate::redact::{Redactor, FAKE_HOST};
use crate::theme;
use crate::win32::{
    reg_enum_string_values, reg_enum_subkeys, reg_read_dword, reg_read_string,
    CloseHandle, CreateToolhelp32Snapshot, GetExtendedTcpTable, OpenProcess, Process32FirstW,
    Process32NextW, QueryFullProcessImageNameW, AF_INET, AF_INET6, HKEY_CURRENT_USER,
    HKEY_LOCAL_MACHINE, INVALID_HANDLE_VALUE, MIB_TCP6ROW_OWNER_PID, MIB_TCPROW_OWNER_PID,
    NO_ERROR, PROCESSENTRY32W, PROCESS_QUERY_LIMITED_INFORMATION, TCP_TABLE_OWNER_PID_ALL,
    TH32CS_SNAPPROCESS,
};

#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Severity {
    Critical = 0,
    High = 1,
    Medium = 2,
    Low = 3,
    Pass = 4,
}

impl Severity {
    pub const fn label(self) -> &'static str {
        match self {
            Severity::Critical => "CRITICAL",
            Severity::High => "HIGH",
            Severity::Medium => "MEDIUM",
            Severity::Low => "INFO",
            Severity::Pass => "PASS",
        }
    }

    pub const fn accent(self) -> u32 {
        match self {
            Severity::Critical => theme::ACCENT_CRIMSON,
            Severity::High => theme::ACCENT_ORANGE,
            Severity::Medium => theme::ACCENT_AMBER,
            Severity::Low => theme::ACCENT_CYAN,
            Severity::Pass => theme::ACCENT_EMERALD,
        }
    }
}

#[derive(Clone, Debug)]
pub struct PostureCheck {
    pub id: &'static str,
    pub category: &'static str,
    pub title: &'static str,
    pub status_text: String,
    pub severity: Severity,
    pub mitre: &'static str,
    pub detail: String,
    pub remediation: &'static str,
}

#[derive(Clone, Debug)]
pub struct PersistenceEntry {
    pub category: &'static str, // "Run Key", "Service", "Winlogon", "IFEO", "Startup"
    pub location: String,
    pub name: String,
    pub raw_command: String,
    pub resolved_path: String,
    pub signature: SignatureInfo,
    pub sha256: String,
    pub severity: Severity,
    pub mitre: &'static str,
    pub reason: String,
}

#[derive(Clone, Debug)]
pub struct ProcessHuntEntry {
    pub pid: u32,
    pub ppid: u32,
    pub parent_name: String,
    pub name: String,
    pub exe_path: String,
    pub signature: SignatureInfo,
    pub sha256: String,
    pub external_peers: Vec<String>,
    pub severity: Severity,
    pub mitre: &'static str,
    pub reason: String,
}

#[derive(Clone, Debug)]
pub struct TriageReport {
    pub host_name: String,
    pub duration_ms: u64,
    pub posture_score: u32,
    pub posture_checks: Vec<PostureCheck>,
    /// What this run could not look at. Listed with the results so gaps don't read as "clean".
    pub coverage_gaps: Vec<PostureCheck>,
    pub persistence: Vec<PersistenceEntry>,
    pub processes: Vec<ProcessHuntEntry>,
    pub event_alerts: Vec<EventAlert>,
    pub memory_findings: Vec<MemoryFinding>,
    pub artifacts: Vec<ArtifactEntry>,
    pub count_critical: usize,
    pub count_high: usize,
    pub count_medium: usize,
    pub count_pass: usize,
}

impl TriageReport {
    /// Replaces names, user folders, public addresses and custom folder names for safe sharing.
    pub fn redact_pii(&mut self) {
        let redactor = Redactor::from_environment();
        let scrub = |s: &mut String| *s = redactor.text(s);

        self.host_name = FAKE_HOST.into();

        for ev in &mut self.event_alerts {
            scrub(&mut ev.title);
            scrub(&mut ev.summary);
            scrub(&mut ev.raw_excerpt);
        }

        let mut custom_idx = 0usize;
        for p in &mut self.persistence {
            for field in [&mut p.location, &mut p.name, &mut p.raw_command, &mut p.resolved_path, &mut p.reason] {
                scrub(field);
            }
            if is_custom_root_path(&p.resolved_path) {
                custom_idx += 1;
                p.name = format!("CustomService_{:02}", custom_idx);
                p.resolved_path = format!(r"C:\Apps\svc_{:02}\service_host.exe", custom_idx);
                p.raw_command = p.resolved_path.clone();
            }
        }

        let mut proc_idx = 0usize;
        for pr in &mut self.processes {
            scrub(&mut pr.parent_name);
            scrub(&mut pr.exe_path);
            scrub(&mut pr.reason);
            pr.external_peers.iter_mut().for_each(scrub);
            if is_custom_root_path(&pr.exe_path) {
                proc_idx += 1;
                pr.name = format!("local_worker_{:02}.exe", proc_idx);
                pr.exe_path = format!(r"C:\Apps\worker_{:02}\{}", proc_idx, pr.name);
            }
        }

        let mut mem_idx = 0usize;
        for mf in &mut self.memory_findings {
            scrub(&mut mf.detail_path);
            scrub(&mut mf.reason);
            if is_custom_root_path(&mf.detail_path) {
                mem_idx += 1;
                mf.process_name = format!("local_service_{:02}.exe", mem_idx);
                mf.detail_path = format!(r"C:\Apps\service_{:02}\{}", mem_idx, mf.process_name);
            }
        }

        let mut ads_idx = 0usize;
        let mut task_idx = 0usize;
        let mut admin_idx = 0usize;
        let mut fw_idx = 0usize;
        for art in &mut self.artifacts {
            scrub(&mut art.name);
            scrub(&mut art.target);
            scrub(&mut art.detail);
            if art.kind == "Local Admin" {
                let acct = art.name.rsplit('\\').next().unwrap_or(&art.name);
                if acct.eq_ignore_ascii_case("administrator") {
                    art.name = format!(r"{}\Administrator", FAKE_HOST);
                } else if acct.eq_ignore_ascii_case("domain admins") {
                    art.name = r"CORP\Domain Admins".into();
                } else {
                    admin_idx += 1;
                    art.name = format!(r"{}\local_admin_{:02}", FAKE_HOST, admin_idx);
                }
            }
            if art.kind == "Firewall" && is_custom_root_path(&art.target) {
                fw_idx += 1;
                art.name = format!("LocalAppRule_{:02}", fw_idx);
                art.target = format!(r"C:\Apps\svc_{:02}\service.exe", fw_idx);
            }
            if art.kind == "Scheduled Task" {
                let dlow = art.detail.to_ascii_lowercase();
                let nlow = art.name.to_ascii_lowercase();
                let is_std = nlow.contains("microsoft")
                    || nlow.contains("windows")
                    || nlow.contains("certbot")
                    || nlow.contains("edge")
                    || nlow.contains("onedrive")
                    || nlow.contains("update");
                if !is_std && (dlow.contains("c:\\") || is_custom_root_path(&art.target)) {
                    task_idx += 1;
                    art.name = format!(r"\LocalMaintenanceTask_{:02}", task_idx);
                    art.target = format!(r"C:\Apps\tasks\worker_{:02}.exe", task_idx);
                    art.detail = format!(r"Runs: C:\Apps\tasks\worker_{:02}.exe --sync", task_idx);
                }
            }
            if art.kind == "NTFS ADS" {
                ads_idx += 1;
                let ext = Path::new(&art.target)
                    .extension()
                    .map(|e| e.to_string_lossy().to_ascii_lowercase())
                    .unwrap_or_else(|| "bin".into());
                let folder = if art.target.to_ascii_lowercase().contains(r"\desktop\") {
                    "Desktop"
                } else {
                    "Downloads"
                };
                let fname = format!("downloaded_sample_{:02}.{}", ads_idx, ext);
                let suffix = if art.name.contains("(MotW)") { " (MotW)" } else { " (ADS)" };
                art.name = format!("{}{}", fname, suffix);
                art.target = format!(r"C:\Users\analyst\{}\{}", folder, fname);
                if art.detail.contains("http://") || art.detail.contains("https://") {
                    art.detail = "Mark-of-the-Web origin: HostUrl=https://downloads.example.com/release/".into();
                }
            }
        }
    }

    pub fn export_report(&self, out_path: &str) -> std::io::Result<()> {
        let file = File::create(out_path)?;
        let mut w = BufWriter::new(file);
        let is_csv = out_path.to_ascii_lowercase().ends_with(".csv");

        if is_csv {
            // The BOM makes Excel read accented text as UTF-8.
            writeln!(w, "\u{FEFF}Source,Severity,MITRE,Name,Target,Signature,Signer,SHA256,Detail")?;
            for c in self.coverage_gaps.iter().chain(&self.posture_checks) {
                writeln!(
                    w,
                    "Posture,{},{},{},{},N/A,N/A,,{}",
                    c.severity.label(),
                    c.mitre,
                    csv_esc(c.title),
                    csv_esc(&c.status_text),
                    csv_esc(&c.detail)
                )?;
            }
            for p in &self.persistence {
                writeln!(
                    w,
                    "Persistence:{},{},{},{},{},{},{},{},{}",
                    p.category,
                    p.severity.label(),
                    p.mitre,
                    csv_esc(&p.name),
                    csv_esc(&p.resolved_path),
                    p.signature.status.label(),
                    csv_esc(&p.signature.signer),
                    p.sha256,
                    csv_esc(&p.reason)
                )?;
            }
            for pr in &self.processes {
                if pr.severity <= Severity::Medium || !pr.external_peers.is_empty() {
                    writeln!(
                        w,
                        "Process,{},{},{},{},{},{},{},{}",
                        pr.severity.label(),
                        pr.mitre,
                        csv_esc(&format!("{} (PID {})", pr.name, pr.pid)),
                        csv_esc(&pr.exe_path),
                        pr.signature.status.label(),
                        csv_esc(&pr.signature.signer),
                        pr.sha256,
                        csv_esc(&pr.reason)
                    )?;
                }
            }
            for ev in &self.event_alerts {
                writeln!(
                    w,
                    "EventLog:{},{},{},{},{},N/A,N/A,,{}",
                    ev.channel, ev.severity.label(), ev.mitre, csv_esc(&ev.title), ev.event_id, csv_esc(&ev.summary)
                )?;
            }
            for mf in &self.memory_findings {
                writeln!(
                    w,
                    "Memory:{},{},{},{},{},{},N/A,,{}",
                    mf.kind, mf.severity.label(), mf.mitre, csv_esc(&format!("{} (PID {})", mf.process_name, mf.pid)),
                    csv_esc(&mf.detail_path), mf.signature.label(), csv_esc(&mf.reason)
                )?;
            }
            for art in &self.artifacts {
                writeln!(
                    w,
                    "Artifact:{},{},{},{},{},N/A,N/A,,{}",
                    art.kind, art.severity.label(), art.mitre, csv_esc(&art.name), csv_esc(&art.target), csv_esc(&art.detail)
                )?;
            }
        } else {
            writeln!(w, "{{")?;
            writeln!(w, "  \"tool\": \"AegisTriage\",")?;
            writeln!(w, "  \"version\": \"{}\",", env!("CARGO_PKG_VERSION"))?;
            writeln!(w, "  \"host\": {},", json_esc(&self.host_name))?;
            writeln!(w, "  \"scan_duration_ms\": {},", self.duration_ms)?;
            writeln!(w, "  \"posture_score\": {},", self.posture_score)?;
            writeln!(w, "  \"summary\": {{\"critical\": {}, \"high\": {}, \"medium\": {}, \"pass\": {}}},",
                self.count_critical, self.count_high, self.count_medium, self.count_pass)?;

            let gaps: Vec<String> = self
                .coverage_gaps
                .iter()
                .map(|g| json_esc(&format!("{}: {}", g.title, g.detail)))
                .collect();
            writeln!(w, "  \"coverage_gaps\": [{}],", gaps.join(", "))?;

            writeln!(w, "  \"posture_checks\": [")?;
            for (i, c) in self.posture_checks.iter().enumerate() {
                let comma = if i + 1 < self.posture_checks.len() { "," } else { "" };
                writeln!(
                    w,
                    "    {{\"id\": {}, \"category\": {}, \"title\": {}, \"status\": {}, \"severity\": {}, \"mitre\": {}, \"detail\": {}, \"remediation\": {}}}{}",
                    json_esc(c.id), json_esc(c.category), json_esc(c.title), json_esc(&c.status_text),
                    json_esc(c.severity.label()), json_esc(c.mitre), json_esc(&c.detail), json_esc(c.remediation), comma
                )?;
            }
            writeln!(w, "  ],")?;

            writeln!(w, "  \"persistence\": [")?;
            for (i, p) in self.persistence.iter().enumerate() {
                let comma = if i + 1 < self.persistence.len() { "," } else { "" };
                writeln!(
                    w,
                    "    {{\"category\": {}, \"location\": {}, \"name\": {}, \"command\": {}, \"path\": {}, \"trust\": {}, \"signer\": {}, \"sha256\": {}, \"severity\": {}, \"mitre\": {}, \"reason\": {}}}{}",
                    json_esc(p.category), json_esc(&p.location), json_esc(&p.name), json_esc(&p.raw_command),
                    json_esc(&p.resolved_path), json_esc(p.signature.status.label()), json_esc(&p.signature.signer),
                    json_esc(&p.sha256), json_esc(p.severity.label()), json_esc(p.mitre), json_esc(&p.reason), comma
                )?;
            }
            writeln!(w, "  ],")?;

            writeln!(w, "  \"processes\": [")?;
            for (i, pr) in self.processes.iter().enumerate() {
                let comma = if i + 1 < self.processes.len() { "," } else { "" };
                writeln!(
                    w,
                    "    {{\"pid\": {}, \"ppid\": {}, \"parent_name\": {}, \"name\": {}, \"path\": {}, \"trust\": {}, \"signer\": {}, \"sha256\": {}, \"external_peers\": {}, \"peers\": [{}], \"severity\": {}, \"mitre\": {}, \"reason\": {}}}{}",
                    pr.pid, pr.ppid, json_esc(&pr.parent_name), json_esc(&pr.name), json_esc(&pr.exe_path),
                    json_esc(pr.signature.status.label()), json_esc(&pr.signature.signer),
                    json_esc(&pr.sha256), pr.external_peers.len(),
                    pr.external_peers.iter().map(|p| json_esc(p)).collect::<Vec<_>>().join(", "),
                    json_esc(pr.severity.label()),
                    json_esc(pr.mitre), json_esc(&pr.reason), comma
                )?;
            }
            writeln!(w, "  ],")?;

            writeln!(w, "  \"event_alerts\": [")?;
            for (i, ev) in self.event_alerts.iter().enumerate() {
                let comma = if i + 1 < self.event_alerts.len() { "," } else { "" };
                writeln!(
                    w,
                    "    {{\"timestamp\": {}, \"channel\": {}, \"event_id\": {}, \"severity\": {}, \"mitre\": {}, \"title\": {}, \"summary\": {}}}{}",
                    json_esc(&ev.timestamp), json_esc(ev.channel), ev.event_id, json_esc(ev.severity.label()),
                    json_esc(ev.mitre), json_esc(&ev.title), json_esc(&ev.summary), comma
                )?;
            }
            writeln!(w, "  ],")?;

            writeln!(w, "  \"memory_findings\": [")?;
            for (i, mf) in self.memory_findings.iter().enumerate() {
                let comma = if i + 1 < self.memory_findings.len() { "," } else { "" };
                writeln!(
                    w,
                    "    {{\"kind\": {}, \"severity\": {}, \"mitre\": {}, \"pid\": {}, \"process\": {}, \"address\": \"0x{:X}\", \"size\": {}, \"protection\": {}, \"path\": {}, \"reason\": {}}}{}",
                    json_esc(mf.kind), json_esc(mf.severity.label()), json_esc(mf.mitre), mf.pid,
                    json_esc(&mf.process_name), mf.address, mf.region_size, json_esc(mf.protection),
                    json_esc(&mf.detail_path), json_esc(&mf.reason), comma
                )?;
            }
            writeln!(w, "  ],")?;

            writeln!(w, "  \"artifacts\": [")?;
            for (i, art) in self.artifacts.iter().enumerate() {
                let comma = if i + 1 < self.artifacts.len() { "," } else { "" };
                writeln!(
                    w,
                    "    {{\"kind\": {}, \"severity\": {}, \"mitre\": {}, \"name\": {}, \"target\": {}, \"detail\": {}}}{}",
                    json_esc(art.kind), json_esc(art.severity.label()), json_esc(art.mitre),
                    json_esc(&art.name), json_esc(&art.target), json_esc(&art.detail), comma
                )?;
            }
            writeln!(w, "  ]")?;
            writeln!(w, "}}")?;
        }
        w.flush()
    }
}

/// Runs every check. Takes a few seconds, so the UI calls it from a worker thread.
pub fn run_full_triage() -> TriageReport {
    let started = Instant::now();
    let host_name = std::env::var("COMPUTERNAME").unwrap_or_else(|_| String::from("WINDOWS-HOST"));

    // Many entries point at the same file (svchost.exe, for one); verify and hash each file once
    let mut file_cache: HashMap<String, (SignatureInfo, String)> = HashMap::with_capacity(256);

    let posture_checks = collect_posture_checks();
    let persistence = collect_persistence(&mut file_cache);
    let processes = collect_process_hunt(&mut file_cache);
    let (event_alerts, unreadable_logs) = hunt_event_logs();
    let (memory_findings, denied_processes) = hunt_memory_and_modules(&mut file_cache);
    let artifacts = collect_deep_artifacts();
    let coverage_gaps = describe_coverage_gaps(&unreadable_logs, denied_processes);

    // Compute Hardening Score (0–100) from real posture checks
    let total_checks = posture_checks.len().max(1);
    let mut score_acc = 0.0f32;
    for c in &posture_checks {
        score_acc += match c.severity {
            Severity::Pass => 100.0,
            Severity::Low => 80.0,
            Severity::Medium => 45.0,
            Severity::High => 15.0,
            Severity::Critical => 0.0,
        };
    }
    let posture_score = (score_acc / total_checks as f32).round().clamp(0.0, 100.0) as u32;

    let severities: Vec<Severity> = posture_checks
        .iter()
        .map(|x| x.severity)
        .chain(persistence.iter().map(|x| x.severity))
        .chain(processes.iter().map(|x| x.severity))
        .chain(event_alerts.iter().map(|x| x.severity))
        .chain(memory_findings.iter().map(|x| x.severity))
        .chain(artifacts.iter().map(|x| x.severity))
        .collect();
    let count = |wanted| severities.iter().filter(|&&s| s == wanted).count();
    let count_critical = count(Severity::Critical);
    let count_high = count(Severity::High);
    let count_medium = count(Severity::Medium);
    // Only hardening checks can "pass"; elsewhere it just means nothing stood out
    let count_pass = posture_checks.iter().filter(|c| c.severity == Severity::Pass).count();

    TriageReport {
        host_name,
        duration_ms: started.elapsed().as_millis() as u64,
        posture_score,
        posture_checks,
        coverage_gaps,
        persistence,
        processes,
        event_alerts,
        memory_findings,
        artifacts,
        count_critical,
        count_high,
        count_medium,
        count_pass,
    }
}

fn describe_coverage_gaps(unreadable_logs: &[&str], denied_processes: usize) -> Vec<PostureCheck> {
    let gap = |id, title, detail| PostureCheck {
        id,
        category: "Coverage",
        title,
        status_text: "NOT CHECKED".into(),
        severity: Severity::Low,
        mitre: "—",
        detail,
        remediation: "Run AegisTriage as administrator to include this",
    };
    let mut gaps = Vec::new();
    if !unreadable_logs.is_empty() {
        gaps.push(gap(
            "GAP-01",
            "Event logs",
            format!("Could not open: {}. No events are reported from there", unreadable_logs.join(", ")),
        ));
    }
    if denied_processes > 0 {
        gaps.push(gap(
            "GAP-02",
            "Process memory",
            format!("Windows denied access to {} process(es), so their memory was not searched", denied_processes),
        ));
    }
    gaps
}

fn inspect_file_cached(
    path: &str,
    cache: &mut HashMap<String, (SignatureInfo, String)>,
) -> (SignatureInfo, String) {
    if path.is_empty() {
        return (
            SignatureInfo {
                status: TrustStatus::AccessDenied,
                signer: String::new(),
            },
            String::new(),
        );
    }
    let key = path.to_ascii_lowercase();
    if let Some(hit) = cache.get(&key) {
        return hit.clone();
    }
    let sig = verify_authenticode(path);
    let hash = if sig.status != TrustStatus::Missing && sig.status != TrustStatus::AccessDenied {
        sha256_file(path).unwrap_or_default()
    } else {
        String::new()
    };
    let entry = (sig, hash);
    cache.insert(key, entry.clone());
    entry
}

// ---------- 1. Real Windows Security Posture & Hardening Auditor ----------

fn collect_posture_checks() -> Vec<PostureCheck> {
    let mut checks = Vec::with_capacity(12);

    // 1. Windows Defender Real-Time Protection
    let flag_set = |key: &str, value: &str| reg_read_dword(HKEY_LOCAL_MACHINE, key, value) == Some(1);
    // Local setting and group policy both count
    let defender_off = [
        (r"SOFTWARE\Microsoft\Windows Defender\Real-Time Protection", "DisableRealtimeMonitoring"),
        (r"SOFTWARE\Policies\Microsoft\Windows Defender\Real-Time Protection", "DisableRealtimeMonitoring"),
        (r"SOFTWARE\Policies\Microsoft\Windows Defender", "DisableAntiSpyware"),
    ]
    .iter()
    .any(|(key, value)| flag_set(key, value));
    checks.push(if defender_off {
        PostureCheck {
            id: "DEF-01",
            category: "Endpoint AV",
            title: "Defender Real-Time Protection",
            status_text: "DISABLED".into(),
            severity: Severity::Critical,
            mitre: "T1562.001",
            detail: "DisableRealtimeMonitoring or DisableAntiSpyware is set to 1 in Registry".into(),
            remediation: "Re-enable Defender RTP via Set-MpPreference -DisableRealtimeMonitoring $false",
        }
    } else {
        PostureCheck {
            id: "DEF-01",
            category: "Endpoint AV",
            title: "Defender Real-Time Protection",
            status_text: "ENABLED".into(),
            severity: Severity::Pass,
            mitre: "T1562.001",
            detail: "No registry override disabling Defender Real-Time Monitoring".into(),
            remediation: "Keep Tamper Protection enabled via Security Center / Intune",
        }
    });

    // 2. Windows Firewall (Domain / Private / Public)
    let firewall = |policy_profile: &str, local_profile: &str| {
        // Group policy overrides the local setting
        reg_read_dword(
            HKEY_LOCAL_MACHINE,
            &format!(r"SOFTWARE\Policies\Microsoft\WindowsFirewall\{}", policy_profile),
            "EnableFirewall",
        )
        .or_else(|| {
            reg_read_dword(
                HKEY_LOCAL_MACHINE,
                &format!(
                    r"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\{}",
                    local_profile
                ),
                "EnableFirewall",
            )
        })
        .unwrap_or(1)
    };
    let fw_dom = firewall("DomainProfile", "DomainProfile");
    let fw_priv = firewall("PrivateProfile", "StandardProfile");
    let fw_pub = firewall("PublicProfile", "PublicProfile");
    let fw_disabled_count = usize::from(fw_dom == 0) + usize::from(fw_priv == 0) + usize::from(fw_pub == 0);
    checks.push(if fw_disabled_count > 0 {
        PostureCheck {
            id: "NET-01",
            category: "Firewall",
            title: "Windows Firewall Profiles",
            status_text: format!("{}/3 ENABLED", 3 - fw_disabled_count),
            severity: if fw_pub == 0 { Severity::High } else { Severity::Medium },
            mitre: "T1562.004",
            detail: format!("Domain={}, Private={}, Public={}", fw_dom, fw_priv, fw_pub),
            remediation: "Enable all profiles: Set-NetFirewallProfile -Profile Domain,Public,Private -Enabled True",
        }
    } else {
        PostureCheck {
            id: "NET-01",
            category: "Firewall",
            title: "Windows Firewall Profiles",
            status_text: "ALL 3 ACTIVE".into(),
            severity: Severity::Pass,
            mitre: "T1562.004",
            detail: "Domain, Private, and Public firewall profiles are all enabled".into(),
            remediation: "Audit inbound allow rules regularly",
        }
    });

    // 3. UAC Enforcement
    let enable_lua = reg_read_dword(
        HKEY_LOCAL_MACHINE,
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System",
        "EnableLUA",
    )
    .unwrap_or(1);
    let consent_admin = reg_read_dword(
        HKEY_LOCAL_MACHINE,
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System",
        "ConsentPromptBehaviorAdmin",
    )
    .unwrap_or(5);
    checks.push(if enable_lua == 0 {
        PostureCheck {
            id: "IAM-01",
            category: "Privilege",
            title: "User Account Control (UAC)",
            status_text: "DISABLED".into(),
            severity: Severity::Critical,
            mitre: "T1548.002",
            detail: "EnableLUA = 0 disables UAC token filtering system-wide".into(),
            remediation: "Set EnableLUA = 1 and ConsentPromptBehaviorAdmin = 2 (Prompt on secure desktop)",
        }
    } else if consent_admin == 0 {
        PostureCheck {
            id: "IAM-01",
            category: "Privilege",
            title: "User Account Control (UAC)",
            status_text: "SILENT ELEVATE".into(),
            severity: Severity::High,
            mitre: "T1548.002",
            detail: "ConsentPromptBehaviorAdmin = 0 allows silent elevation without prompt".into(),
            remediation: "Set ConsentPromptBehaviorAdmin to 2 (Always Notify) or 5 (Default)",
        }
    } else {
        PostureCheck {
            id: "IAM-01",
            category: "Privilege",
            title: "User Account Control (UAC)",
            status_text: "ENFORCED".into(),
            severity: Severity::Pass,
            mitre: "T1548.002",
            detail: format!("EnableLUA = 1, ConsentPromptBehaviorAdmin = {}", consent_admin),
            remediation: "Consider level 2 (Always Notify) for privileged admin workstations",
        }
    });

    // 4. LSASS Credential Protection (RunAsPPL)
    let run_as_ppl = reg_read_dword(
        HKEY_LOCAL_MACHINE,
        r"SYSTEM\CurrentControlSet\Control\Lsa",
        "RunAsPPL",
    )
    .unwrap_or(0);
    checks.push(if run_as_ppl >= 1 {
        PostureCheck {
            id: "CRD-01",
            category: "Credentials",
            title: "LSASS Protected Process (RunAsPPL)",
            status_text: "PROTECTED".into(),
            severity: Severity::Pass,
            mitre: "T1003.001",
            detail: format!("RunAsPPL = {} hardens lsass.exe against user-mode memory dumping", run_as_ppl),
            remediation: "Keep Credential Guard enabled where virtualization is supported",
        }
    } else {
        PostureCheck {
            id: "CRD-01",
            category: "Credentials",
            title: "LSASS Protected Process (RunAsPPL)",
            status_text: "NOT SET".into(),
            severity: Severity::Medium,
            mitre: "T1003.001",
            detail: "RunAsPPL is not enabled in HKLM\\SYSTEM\\CurrentControlSet\\Control\\Lsa".into(),
            remediation: "Enable LSA Protection (RunAsPPL = 1) to block LSASS credential dumping",
        }
    });

    // 5. WDigest Clear-Text Password Caching
    let wdigest = reg_read_dword(
        HKEY_LOCAL_MACHINE,
        r"SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest",
        "UseLogonCredential",
    )
    .unwrap_or(0);
    checks.push(if wdigest == 1 {
        PostureCheck {
            id: "CRD-02",
            category: "Credentials",
            title: "WDigest Clear-Text Creds",
            status_text: "EXPOSED".into(),
            severity: Severity::Critical,
            mitre: "T1003.001",
            detail: "UseLogonCredential = 1 stores plaintext passwords in LSASS memory".into(),
            remediation: "Set UseLogonCredential = 0 immediately under SecurityProviders\\WDigest",
        }
    } else {
        PostureCheck {
            id: "CRD-02",
            category: "Credentials",
            title: "WDigest Clear-Text Creds",
            status_text: "HARDENED".into(),
            severity: Severity::Pass,
            mitre: "T1003.001",
            detail: "WDigest plaintext logon credential caching is disabled".into(),
            remediation: "Monitor registry key for adversary downgrade tampering",
        }
    });

    // 6. AlwaysInstallElevated PrivEsc Misconfiguration
    let aie_lm = reg_read_dword(
        HKEY_LOCAL_MACHINE,
        r"SOFTWARE\Policies\Microsoft\Windows\Installer",
        "AlwaysInstallElevated",
    )
    .unwrap_or(0);
    let aie_cu = reg_read_dword(
        HKEY_CURRENT_USER,
        r"SOFTWARE\Policies\Microsoft\Windows\Installer",
        "AlwaysInstallElevated",
    )
    .unwrap_or(0);
    checks.push(if aie_lm == 1 && aie_cu == 1 {
        PostureCheck {
            id: "PRV-01",
            category: "Privilege",
            title: "AlwaysInstallElevated Policy",
            status_text: "VULNERABLE".into(),
            severity: Severity::Critical,
            mitre: "T1548",
            detail: "Both HKLM and HKCU AlwaysInstallElevated = 1 allow unprivileged SYSTEM MSI escalation".into(),
            remediation: "Delete or set AlwaysInstallElevated = 0 in both HKLM and HKCU Installer policies",
        }
    } else {
        PostureCheck {
            id: "PRV-01",
            category: "Privilege",
            title: "AlwaysInstallElevated Policy",
            status_text: "SAFE".into(),
            severity: Severity::Pass,
            mitre: "T1548",
            detail: "MSI AlwaysInstallElevated privilege escalation vector is disabled".into(),
            remediation: "Maintain default policy (0)",
        }
    });

    // 7. SMBv1 Legacy Protocol
    let smb1_srv = reg_read_dword(
        HKEY_LOCAL_MACHINE,
        r"SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters",
        "SMB1",
    );
    let mrxsmb10 = reg_read_dword(
        HKEY_LOCAL_MACHINE,
        r"SYSTEM\CurrentControlSet\Services\mrxsmb10",
        "Start",
    );
    let smb1_active = smb1_srv == Some(1) || matches!(mrxsmb10, Some(2) | Some(3));
    checks.push(if smb1_active {
        PostureCheck {
            id: "NET-02",
            category: "Protocol",
            title: "SMBv1 Legacy Protocol",
            status_text: "ENABLED".into(),
            severity: Severity::High,
            mitre: "T1210",
            detail: "Legacy SMBv1 client/server driver appears enabled (EternalBlue / relay risk)".into(),
            remediation: "Disable SMBv1 via Disable-WindowsOptionalFeature -Online -FeatureName SMB1Protocol",
        }
    } else {
        PostureCheck {
            id: "NET-02",
            category: "Protocol",
            title: "SMBv1 Legacy Protocol",
            status_text: "DISABLED".into(),
            severity: Severity::Pass,
            mitre: "T1210",
            detail: "SMBv1 legacy protocol is disabled or not installed".into(),
            remediation: "Enforce SMB signing & SMBv3 encryption on file shares",
        }
    });

    // 8. RDP Exposure & Network Level Authentication (NLA)
    let rdp_deny = reg_read_dword(
        HKEY_LOCAL_MACHINE,
        r"SYSTEM\CurrentControlSet\Control\Terminal Server",
        "fDenyTSConnections",
    )
    .unwrap_or(1);
    let rdp_nla = reg_read_dword(
        HKEY_LOCAL_MACHINE,
        r"SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp",
        "UserAuthentication",
    )
    .unwrap_or(1);
    checks.push(if rdp_deny == 0 && rdp_nla == 0 {
        PostureCheck {
            id: "NET-03",
            category: "Remote Access",
            title: "RDP Network Level Auth (NLA)",
            status_text: "RDP OPEN / NO NLA".into(),
            severity: Severity::High,
            mitre: "T1021.001",
            detail: "Remote Desktop is enabled without NLA (pre-auth exposure to BlueKeep/brute force)".into(),
            remediation: "Set UserAuthentication = 1 under RDP-Tcp and restrict port 3389 by firewall",
        }
    } else if rdp_deny == 0 {
        PostureCheck {
            id: "NET-03",
            category: "Remote Access",
            title: "RDP Network Level Auth (NLA)",
            status_text: "ENABLED + NLA".into(),
            severity: Severity::Low,
            mitre: "T1021.001",
            detail: "RDP is enabled and protected by Network Level Authentication (NLA)".into(),
            remediation: "Restrict RDP access behind VPN / Bastion / Just-in-Time rules",
        }
    } else {
        PostureCheck {
            id: "NET-03",
            category: "Remote Access",
            title: "RDP Network Level Auth (NLA)",
            status_text: "RDP DISABLED".into(),
            severity: Severity::Pass,
            mitre: "T1021.001",
            detail: "Inbound Remote Desktop connections are disabled".into(),
            remediation: "Keep disabled when remote GUI access is not needed",
        }
    });

    // 9. PowerShell Script Block Logging (Event ID 4104)
    let ps_sbl = reg_read_dword(
        HKEY_LOCAL_MACHINE,
        r"SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging",
        "EnableScriptBlockLogging",
    )
    .unwrap_or(0);
    checks.push(if ps_sbl == 1 {
        PostureCheck {
            id: "LOG-01",
            category: "Detection",
            title: "PowerShell Script Block Logging",
            status_text: "ENABLED".into(),
            severity: Severity::Pass,
            mitre: "T1059.001",
            detail: "Full de-obfuscated PowerShell script blocks logged to Event ID 4104".into(),
            remediation: "Forward Microsoft-Windows-PowerShell/Operational logs to SIEM",
        }
    } else {
        PostureCheck {
            id: "LOG-01",
            category: "Detection",
            title: "PowerShell Script Block Logging",
            status_text: "NOT ENABLED".into(),
            severity: Severity::Medium,
            mitre: "T1059.001",
            detail: "EnableScriptBlockLogging policy not set — reduces visibility into fileless scripts".into(),
            remediation: "Enable via GPO: Computer Config > Admin Templates > Windows PowerShell > Turn on Script Block Logging",
        }
    });

    // 10. PowerShell Execution Policy
    let ps_exec = [
        r"SOFTWARE\Policies\Microsoft\Windows\PowerShell", // group policy wins
        r"SOFTWARE\Microsoft\PowerShell\1\ShellIds\Microsoft.PowerShell",
    ]
    .iter()
    .find_map(|key| reg_read_string(HKEY_LOCAL_MACHINE, key, "ExecutionPolicy"))
    .unwrap_or_else(|| String::from("Restricted (Default)"));
    let ps_weak = ps_exec.eq_ignore_ascii_case("Unrestricted") || ps_exec.eq_ignore_ascii_case("Bypass");
    checks.push(if ps_weak {
        PostureCheck {
            id: "POL-01",
            category: "Execution",
            title: "PowerShell Execution Policy",
            status_text: ps_exec.to_ascii_uppercase(),
            severity: Severity::Medium,
            mitre: "T1059.001",
            detail: format!("Machine PowerShell policy is '{}', allowing unsigned scripts", ps_exec),
            remediation: "Set to RemoteSigned or AllSigned + enforce Constrained Language Mode via WDAC",
        }
    } else {
        PostureCheck {
            id: "POL-01",
            category: "Execution",
            title: "PowerShell Execution Policy",
            status_text: ps_exec.clone(),
            severity: Severity::Pass,
            mitre: "T1059.001",
            detail: format!("Machine PowerShell execution policy: {}", ps_exec),
            remediation: "Pair with AMSI and Script Block Logging for defense in depth",
        }
    });

    // 11. UEFI Secure Boot State
    let secure_boot = reg_read_dword(
        HKEY_LOCAL_MACHINE,
        r"SYSTEM\CurrentControlSet\Control\SecureBoot\State",
        "UEFISecureBootEnabled",
    );
    checks.push(match secure_boot {
        Some(1) => PostureCheck {
            id: "FRM-01",
            category: "Firmware",
            title: "UEFI Secure Boot",
            status_text: "ACTIVE".into(),
            severity: Severity::Pass,
            mitre: "T1542.003",
            detail: "UEFI Secure Boot is enforcing signed bootloaders and kernel drivers".into(),
            remediation: "Keep UEFI DBX revocation list up to date via Windows Update",
        },
        Some(0) => PostureCheck {
            id: "FRM-01",
            category: "Firmware",
            title: "UEFI Secure Boot",
            status_text: "DISABLED".into(),
            severity: Severity::Medium,
            mitre: "T1542.003",
            detail: "UEFISecureBootEnabled = 0 — bootkit protection is inactive".into(),
            remediation: "Enable Secure Boot in UEFI firmware / VM security settings",
        },
        _ => PostureCheck {
            id: "FRM-01",
            category: "Firmware",
            title: "UEFI Secure Boot",
            status_text: "LEGACY / N/A".into(),
            severity: Severity::Low,
            mitre: "T1542.003",
            detail: "Secure Boot state key absent (Legacy BIOS or virtualized guest)".into(),
            remediation: "Prefer Gen2 UEFI VMs with Secure Boot + vTPM where supported",
        },
    });

    // 12. Windows Defender Tamper Protection
    let tamper = reg_read_dword(
        HKEY_LOCAL_MACHINE,
        r"SOFTWARE\Microsoft\Windows Defender\Features",
        "TamperProtection",
    );
    checks.push(match tamper {
        Some(5) => PostureCheck {
            id: "DEF-02",
            category: "Endpoint AV",
            title: "Defender Tamper Protection",
            status_text: "LOCKED ON".into(),
            severity: Severity::Pass,
            mitre: "T1562.001",
            detail: "TamperProtection = 5 prevents unauthorized local disablement of AV settings".into(),
            remediation: "Manage centrally via Microsoft Defender for Endpoint / Intune",
        },
        Some(v) => PostureCheck {
            id: "DEF-02",
            category: "Endpoint AV",
            title: "Defender Tamper Protection",
            status_text: format!("STATE {}", v),
            severity: Severity::Medium,
            mitre: "T1562.001",
            detail: format!("TamperProtection value is {} (expected 5 for fully enforced)", v),
            remediation: "Enable Tamper Protection in Windows Security > Virus & threat protection",
        },
        None => PostureCheck {
            id: "DEF-02",
            category: "Endpoint AV",
            title: "Defender Tamper Protection",
            status_text: "PROTECTED KEY".into(),
            severity: Severity::Low,
            mitre: "T1562.001",
            detail: "Defender Features key is ACL-restricted (requires elevated/SYSTEM read)".into(),
            remediation: "Verify Tamper Protection status via Get-MpComputerStatus",
        },
    });

    checks.sort_unstable_by(|a, b| a.severity.cmp(&b.severity).then_with(|| a.id.cmp(b.id)));
    checks
}

// ---------- 2. Real Windows Persistence & Autorun Hunter ----------

fn collect_persistence(
    cache: &mut HashMap<String, (SignatureInfo, String)>,
) -> Vec<PersistenceEntry> {
    let mut entries = Vec::with_capacity(96);

    // A. Standard Registry Run / RunOnce keys (T1547.001)
    let run_keys = [
        (HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run", "HKLM\\...\\Run"),
        (HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce", "HKLM\\...\\RunOnce"),
        (HKEY_LOCAL_MACHINE, r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run", "HKLM\\WOW64\\Run"),
        (HKEY_LOCAL_MACHINE, r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce", "HKLM\\WOW64\\RunOnce"),
        (HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run", "HKLM\\...\\Policies\\Run"),
        (HKEY_CURRENT_USER, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run", "HKCU\\...\\Policies\\Run"),
        (HKEY_CURRENT_USER, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run", "HKCU\\...\\Run"),
        (HKEY_CURRENT_USER, r"SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce", "HKCU\\...\\RunOnce"),
    ];
    for (root, subkey, short_loc) in run_keys {
        for (name, raw_cmd) in reg_enum_string_values(root, subkey) {
            let target = launch_target(&raw_cmd);
            let resolved = target.path;
            let (sig, hash) = inspect_file_cached(&resolved, cache);
            let (sev, mitre, reason) =
                evaluate_persistence_risk("Run Key", &raw_cmd, &resolved, target.via, &sig);
            entries.push(PersistenceEntry {
                category: "Run Key",
                location: short_loc.to_string(),
                name,
                raw_command: raw_cmd,
                resolved_path: resolved,
                signature: sig,
                sha256: hash,
                severity: sev,
                mitre,
                reason,
            });
        }
    }

    // B. Winlogon Shell & Userinit (T1547.004). Both hold a comma-separated list, and malware appends
    // itself after the legitimate program, so every item gets its own entry.
    let winlogon = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon";
    for (root, location) in [
        (HKEY_LOCAL_MACHINE, "HKLM\\...\\Winlogon"),
        (HKEY_CURRENT_USER, "HKCU\\...\\Winlogon"),
    ] {
        for (val_name, default) in [
            ("Shell", r"c:\windows\explorer.exe"),
            ("Userinit", r"c:\windows\system32\userinit.exe"),
        ] {
            let Some(value) = reg_read_string(root, winlogon, val_name) else {
                continue;
            };
            for command in value.split(',').map(str::trim).filter(|c| !c.is_empty()) {
                let resolved = resolve_executable_path(command);
                let (sig, hash) = inspect_file_cached(&resolved, cache);
                let (sev, reason) = if resolved.eq_ignore_ascii_case(default) || command.eq_ignore_ascii_case("explorer.exe") {
                    (Severity::Pass, format!("Default Winlogon {}", val_name))
                } else {
                    (Severity::High, format!("Not the Windows default for Winlogon {}. It runs at every sign-in", val_name))
                };
                entries.push(PersistenceEntry {
                    category: "Winlogon",
                    location: location.to_string(),
                    name: val_name.to_string(),
                    raw_command: value.clone(),
                    resolved_path: resolved,
                    signature: sig,
                    sha256: hash,
                    severity: sev,
                    mitre: "T1547.004",
                    reason,
                });
            }
        }
    }

    // C. Image File Execution Options (IFEO) Debugger Hijacks (T1546.012)
    let ifeo_base = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options";
    for sub in reg_enum_subkeys(HKEY_LOCAL_MACHINE, ifeo_base) {
        let full = format!("{}\\{}", ifeo_base, sub);
        if let Some(dbg) = reg_read_string(HKEY_LOCAL_MACHINE, &full, "Debugger") {
            let resolved = resolve_executable_path(&dbg);
            let (sig, hash) = inspect_file_cached(&resolved, cache);
            let sev = if sig.status == TrustStatus::Verified {
                Severity::Medium
            } else {
                Severity::Critical
            };
            entries.push(PersistenceEntry {
                category: "IFEO",
                location: format!("IFEO\\{}", sub),
                name: format!("{} -> Debugger", sub),
                raw_command: dbg,
                resolved_path: resolved,
                signature: sig,
                sha256: hash,
                severity: sev,
                mitre: "T1546.012",
                reason: "IFEO Debugger key intercepts execution of target binary".to_string(),
            });
        }
    }

    // C2. AppInit_DLLs and Netsh helper DLLs (T1546.010 / T1546.007)
    for appinit_key in [
        r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows",
        r"SOFTWARE\WOW6432Node\Microsoft\Windows NT\CurrentVersion\Windows",
    ] {
        if let Some(dlls) = reg_read_string(HKEY_LOCAL_MACHINE, appinit_key, "AppInit_DLLs") {
            let trimmed = dlls.trim();
            if !trimmed.is_empty() {
                let resolved = resolve_executable_path(trimmed);
                let (sig, hash) = inspect_file_cached(&resolved, cache);
                entries.push(PersistenceEntry {
                    category: "AppInit",
                    location: "HKLM\\...\\AppInit_DLLs".into(),
                    name: "AppInit_DLLs".into(),
                    raw_command: trimmed.to_string(),
                    resolved_path: resolved,
                    signature: sig,
                    sha256: hash,
                    severity: Severity::Critical,
                    mitre: "T1546.010",
                    reason: "Loaded into every program that has a window".into(),
                });
            }
        }
    }

    for (name, val) in reg_enum_string_values(HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\NetSh") {
        let low = val.to_ascii_lowercase();
        let inbox = matches!(
            low.as_str(),
            "authfwcfg.dll" | "dhcpcmonitor.dll" | "dot3cfg.dll" | "fwcfg.dll" | "hnetmon.dll"
                | "ifmon.dll" | "napmontr.dll" | "netiohlp.dll" | "nettrace.dll" | "nshhttp.dll"
                | "nshipsec.dll" | "nshwfp.dll" | "p2pnetsh.dll" | "rasmontr.dll" | "rpcnsh.dll"
                | "whhelper.dll" | "wlancfg.dll" | "wshelper.dll" | "wwancfg.dll" | "peerdistsh.dll"
        );
        if !inbox {
            let resolved = resolve_executable_path(&val);
            let (sig, hash) = inspect_file_cached(&resolved, cache);
            entries.push(PersistenceEntry {
                category: "Netsh",
                location: "HKLM\\SOFTWARE\\Microsoft\\NetSh".into(),
                name,
                raw_command: val,
                resolved_path: resolved,
                signature: sig,
                sha256: hash,
                severity: Severity::High,
                mitre: "T1546.007",
                reason: "Non-default Netsh Helper DLL registered (stealth execution via netsh.exe)".into(),
            });
        }
    }

    // D. Startup Folders (User & All Users) (T1547.001)
    let mut startup_dirs = Vec::new();
    if let Ok(appdata) = std::env::var("APPDATA") {
        startup_dirs.push((
            format!(r"{}\Microsoft\Windows\Start Menu\Programs\Startup", appdata),
            "User Startup",
        ));
    }
    startup_dirs.push((
        r"C:\ProgramData\Microsoft\Windows\Start Menu\Programs\Startup".to_string(),
        "Common Startup",
    ));
    for (dir, label) in startup_dirs {
        if let Ok(rd) = fs::read_dir(&dir) {
            for item in rd.flatten() {
                let p = item.path();
                if !p.is_file() {
                    continue;
                }
                let fname = item.file_name().to_string_lossy().into_owned();
                if fname.eq_ignore_ascii_case("desktop.ini") {
                    continue;
                }
                let full_p = p.to_string_lossy().into_owned();
                let (sig, hash) = inspect_file_cached(&full_p, cache);
                let (sev, mitre, reason) = evaluate_persistence_risk("Startup", &full_p, &full_p, None, &sig);
                entries.push(PersistenceEntry {
                    category: "Startup",
                    location: label.to_string(),
                    name: fname,
                    raw_command: full_p.clone(),
                    resolved_path: full_p,
                    signature: sig,
                    sha256: hash,
                    severity: sev,
                    mitre,
                    reason,
                });
            }
        }
    }

    // E. Services and drivers that start with Windows (T1543.003). Drivers in System32\drivers are left
    // out: Windows refuses to load unsigned ones.
    let svc_base = r"SYSTEM\CurrentControlSet\Services";
    for svc in reg_enum_subkeys(HKEY_LOCAL_MACHINE, svc_base) {
        let sk = format!("{}\\{}", svc_base, svc);
        // 0 = boot, 1 = system, 2 = automatic
        if reg_read_dword(HKEY_LOCAL_MACHINE, &sk, "Start").unwrap_or(4) > 2 {
            continue;
        }
        let Some(img) = reg_read_string(HKEY_LOCAL_MACHINE, &sk, "ImagePath") else {
            continue;
        };
        let target = launch_target(&img);
        let low_path = target.path.to_ascii_lowercase();
        if low_path.starts_with(r"c:\windows\system32\drivers\") {
            continue;
        }
        // svchost.exe only hosts the service; the code is in the DLL named by ServiceDll
        let (command, resolved, via) = if low_path == r"c:\windows\system32\svchost.exe" {
            let dll = reg_read_string(HKEY_LOCAL_MACHINE, &format!(r"{}\Parameters", sk), "ServiceDll")
                .or_else(|| reg_read_string(HKEY_LOCAL_MACHINE, &sk, "ServiceDll"));
            match dll {
                Some(dll) => {
                    let path = resolve_executable_path(&dll);
                    (format!("{}  [ServiceDll: {}]", img, dll), path, Some("svchost"))
                }
                None => continue,
            }
        } else {
            (img, target.path, target.via)
        };
        let (sig, hash) = inspect_file_cached(&resolved, cache);
        let (sev, mitre, reason) = evaluate_persistence_risk("Service", &command, &resolved, via, &sig);
        // Some 80 signed Windows services would bury the rest
        if via == Some("svchost") && sev == Severity::Pass {
            continue;
        }
        entries.push(PersistenceEntry {
            category: "Service",
            location: format!("Services\\{}", svc),
            name: svc,
            raw_command: command,
            resolved_path: resolved,
            signature: sig,
            sha256: hash,
            severity: sev,
            mitre,
            reason,
        });
    }

    entries.sort_unstable_by(|a, b| a.severity.cmp(&b.severity).then_with(|| a.name.cmp(&b.name)));
    entries
}

fn evaluate_persistence_risk(
    category: &'static str,
    raw_cmd: &str,
    resolved: &str,
    via: Option<&str>,
    sig: &SignatureInfo,
) -> (Severity, &'static str, String) {
    let low_cmd = raw_cmd.to_ascii_lowercase();
    let low_path = resolved.to_ascii_lowercase();
    let default_mitre = if category == "Service" { "T1543.003" } else { "T1547.001" };

    // Check for suspicious LOLBin / encoded PowerShell / script host abuse
    if powershell_use(raw_cmd) == Some(PowerShellUse::Suspicious) {
        return (
            Severity::Critical,
            "T1059.001",
            "Starts PowerShell with encoded, hidden, policy-bypassing or downloading code".into(),
        );
    }
    if low_cmd.contains("mshta") || low_cmd.contains("wscript") || low_cmd.contains("cscript") || low_cmd.contains("regsvr32") || low_cmd.contains("certutil") {
        return (
            Severity::High,
            "T1218",
            "Starts through a Windows script or proxy tool that malware often borrows".into(),
        );
    }
    if sig.status == TrustStatus::Untrusted {
        return (
            Severity::Critical,
            default_mitre,
            "Target binary has an invalid or untrusted Authenticode signature".into(),
        );
    }
    if sig.status == TrustStatus::Missing {
        return (
            Severity::Medium,
            default_mitre,
            "Orphaned persistence entry — target binary does not exist on disk".into(),
        );
    }

    let user_writable = is_user_writable_path(&low_path);
    if sig.status == TrustStatus::AccessDenied {
        return (
            Severity::Low,
            default_mitre,
            "Windows denied access to the file, so its signature was not checked".into(),
        );
    }
    if let Some(launcher) = via.filter(|&v| sig.status != TrustStatus::Verified && v != "cmd") {
        return (
            Severity::High,
            if launcher == "rundll32" { "T1218.011" } else { default_mitre },
            format!("{} loads a file that has no valid signature", launcher),
        );
    }
    if powershell_use(raw_cmd).is_some() && sig.status == TrustStatus::Verified {
        return (
            Severity::Medium,
            "T1059.001",
            "Runs PowerShell at startup. Check what it executes".into(),
        );
    }
    if sig.status == TrustStatus::Unsigned && user_writable {
        return (
            Severity::High,
            default_mitre,
            "Unsigned binary executing from user-writable path (Temp / AppData / Public)".into(),
        );
    }
    if sig.status == TrustStatus::Unsigned {
        return (
            Severity::Medium,
            default_mitre,
            "Auto-start target binary is not Authenticode-signed".into(),
        );
    }
    if user_writable {
        return (
            Severity::Low,
            default_mitre,
            format!("Signed ({}) but located in user-writable directory", sig.signer),
        );
    }
    (
        Severity::Pass,
        default_mitre,
        if sig.signer.is_empty() {
            "Verified Authenticode signature".into()
        } else {
            format!("Verified publisher: {}", sig.signer)
        },
    )
}

// ---------- 3. Live Process & External Network Anomaly Correlator ----------

fn collect_process_hunt(
    cache: &mut HashMap<String, (SignatureInfo, String)>,
) -> Vec<ProcessHuntEntry> {
    let ext_net = collect_external_tcp_by_pid();
    let mut results = Vec::with_capacity(180);

    let snap = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
    if snap == INVALID_HANDLE_VALUE || snap.is_null() {
        return results;
    }

    let mut pe: PROCESSENTRY32W = unsafe { std::mem::zeroed() };
    pe.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;
    let mut path_buf = [0u16; 512];

    let mut raw_procs: Vec<(u32, u32, String)> = Vec::with_capacity(200);
    let mut pid_names: HashMap<u32, String> = HashMap::with_capacity(200);

    unsafe {
        if Process32FirstW(snap, &mut pe) != 0 {
            loop {
                let pid = pe.th32ProcessID;
                let nlen = pe.szExeFile.iter().position(|&c| c == 0).unwrap_or(pe.szExeFile.len());
                let name = String::from_utf16_lossy(&pe.szExeFile[..nlen]);
                pid_names.insert(pid, name.clone());
                if pid > 4 {
                    raw_procs.push((pid, pe.th32ParentProcessID, name));
                }
                if Process32NextW(snap, &mut pe) == 0 {
                    break;
                }
            }
        }
        CloseHandle(snap);
    }

    for (pid, ppid, name) in raw_procs {
        let mut exe_path = String::new();
        unsafe {
            let h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
            if !h.is_null() {
                let mut plen = path_buf.len() as u32;
                if QueryFullProcessImageNameW(h, 0, path_buf.as_mut_ptr(), &mut plen) != 0 && plen > 0 {
                    exe_path = String::from_utf16_lossy(&path_buf[..plen as usize]);
                }
                CloseHandle(h);
            }
        }

        let parent_name = pid_names
            .get(&ppid)
            .cloned()
            .unwrap_or_else(|| match ppid {
                0 => "System Idle".into(),
                4 => "System".into(),
                _ => "<exited>".into(),
            });

        let (sig, hash) = inspect_file_cached(&exe_path, cache);
        let peers = ext_net.get(&pid).cloned().unwrap_or_default();
        let (sev, mitre, reason) = evaluate_process_risk(&name, &parent_name, &exe_path, &sig, &peers);

        results.push(ProcessHuntEntry {
            pid,
            ppid,
            parent_name,
            name,
            exe_path,
            signature: sig,
            sha256: hash,
            external_peers: peers,
            severity: sev,
            mitre,
            reason,
        });
    }

    results.sort_unstable_by(|a, b| {
        a.severity
            .cmp(&b.severity)
            .then_with(|| b.external_peers.len().cmp(&a.external_peers.len()))
            .then_with(|| a.name.to_ascii_lowercase().cmp(&b.name.to_ascii_lowercase()))
    });
    results
}

/// Detects high-signal suspicious parent-child execution chains (Office macro drops, webshells, WMI/MMC LOLBins).
pub fn detect_suspicious_lineage(parent_name: &str, child_name: &str) -> Option<(Severity, &'static str, String)> {
    let p = parent_name.to_ascii_lowercase();
    let c = child_name.to_ascii_lowercase();

    let is_shell_or_lolbin = matches!(
        c.as_str(),
        "cmd.exe" | "powershell.exe" | "pwsh.exe" | "mshta.exe" | "wscript.exe"
            | "cscript.exe" | "rundll32.exe" | "regsvr32.exe" | "certutil.exe" | "bitsadmin.exe"
    );
    let is_office_or_reader = matches!(
        p.as_str(),
        "winword.exe" | "excel.exe" | "powerpnt.exe" | "outlook.exe"
            | "onenote.exe" | "msaccess.exe" | "acrord32.exe" | "acrobat.exe"
    );
    if is_office_or_reader && is_shell_or_lolbin {
        return Some((
            Severity::Critical,
            "T1566.001",
            format!("Suspicious Office/Document child spawn: {} -> {}", parent_name, child_name),
        ));
    }

    let is_web_or_db = matches!(
        p.as_str(),
        "w3wp.exe" | "httpd.exe" | "nginx.exe" | "php-cgi.exe" | "sqlservr.exe"
    );
    let is_webshell_child = is_shell_or_lolbin
        || matches!(c.as_str(), "whoami.exe" | "net.exe" | "net1.exe" | "nltest.exe");
    if is_web_or_db && is_webshell_child {
        return Some((
            Severity::Critical,
            "T1505.003",
            format!("Possible web/database shell execution: {} -> {}", parent_name, child_name),
        ));
    }

    let is_wmi_or_dcom = matches!(p.as_str(), "wmiprvse.exe" | "scrcons.exe" | "msdt.exe");
    if is_wmi_or_dcom && is_shell_or_lolbin {
        return Some((
            Severity::High,
            "T1047",
            format!("Suspicious WMI/DCOM child process: {} -> {}", parent_name, child_name),
        ));
    }

    None
}

fn evaluate_process_risk(
    name: &str,
    parent_name: &str,
    exe_path: &str,
    sig: &SignatureInfo,
    external_peers: &[String],
) -> (Severity, &'static str, String) {
    let low_name = name.to_ascii_lowercase();
    let low_path = exe_path.to_ascii_lowercase();

    // System binary masquerading check (T1036.005)
    let core_sys = matches!(
        low_name.as_str(),
        "svchost.exe" | "lsass.exe" | "csrss.exe" | "services.exe" | "smss.exe" | "wininit.exe" | "winlogon.exe" | "taskhostw.exe"
    );
    // 64-bit Windows also ships a 32-bit svchost.exe
    let expected_folder = low_path.starts_with(r"c:\windows\system32\")
        || (low_name == "svchost.exe" && low_path.starts_with(r"c:\windows\syswow64\"));
    if core_sys && !exe_path.is_empty() && !expected_folder {
        return (
            Severity::Critical,
            "T1036.005",
            format!("'{}' is a Windows system process but runs from outside C:\\Windows\\System32", name),
        );
    }

    if let Some(lineage_hit) = detect_suspicious_lineage(parent_name, name) {
        return lineage_hit;
    }

    if sig.status == TrustStatus::Untrusted {
        return (
            Severity::Critical,
            "T1553.002",
            "Running process binary has an invalid or tampered Authenticode signature".into(),
        );
    }

    let user_writable = is_user_writable_path(&low_path);
    let has_net = !external_peers.is_empty();

    if sig.status == TrustStatus::Unsigned && user_writable && has_net {
        return (
            Severity::High,
            "T1071",
            format!("Unsigned user-space binary with {} active external TCP connection(s)", external_peers.len()),
        );
    }
    if sig.status == TrustStatus::Unsigned && has_net {
        return (
            Severity::High,
            "T1071",
            format!("Unsigned binary maintaining {} external network connection(s)", external_peers.len()),
        );
    }
    if sig.status == TrustStatus::Unsigned && user_writable {
        return (
            Severity::Medium,
            "T1204",
            "Unsigned executable running from user-writable path (Temp/AppData/Downloads)".into(),
        );
    }
    if sig.status == TrustStatus::Unsigned {
        return (
            Severity::Low,
            "T1204",
            "Running process binary is not Authenticode-signed".into(),
        );
    }
    if sig.status == TrustStatus::AccessDenied {
        return (
            Severity::Low,
            "—",
            "Protected / elevated process image path".into(),
        );
    }
    if has_net {
        return (
            Severity::Pass,
            "—",
            format!("Signed ({}) • {} external peer(s)", sig.signer, external_peers.len()),
        );
    }
    (
        Severity::Pass,
        "—",
        if sig.signer.is_empty() {
            "Verified Authenticode signature".into()
        } else {
            format!("Verified: {}", sig.signer)
        },
    )
}

fn collect_external_tcp_by_pid() -> HashMap<u32, Vec<String>> {
    let mut map: HashMap<u32, HashSet<String>> = HashMap::new();

    // IPv4 ESTABLISHED external connections
    unsafe {
        let mut sz = 0u32;
        GetExtendedTcpTable(null_mut(), &mut sz, 0, AF_INET, TCP_TABLE_OWNER_PID_ALL, 0);
        if sz >= 4 {
            let mut buf = vec![0u8; sz as usize + 512];
            sz = buf.len() as u32;
            if GetExtendedTcpTable(buf.as_mut_ptr() as *mut _, &mut sz, 0, AF_INET, TCP_TABLE_OWNER_PID_ALL, 0) == NO_ERROR {
                let count = std::ptr::read_unaligned(buf.as_ptr() as *const u32) as usize;
                let rsz = std::mem::size_of::<MIB_TCPROW_OWNER_PID>();
                let max_r = (buf.len().saturating_sub(4)) / rsz;
                for i in 0..count.min(max_r) {
                    let row = std::ptr::read_unaligned(buf.as_ptr().add(4 + i * rsz) as *const MIB_TCPROW_OWNER_PID);
                    if row.dwState == 5 {
                        let b = row.dwRemoteAddr.to_ne_bytes();
                        if row.dwRemoteAddr != 0 && b[0] != 127 {
                            let port = u16::from_be((row.dwRemotePort & 0xFFFF) as u16);
                            let peer = format!("{}.{}.{}.{}:{}", b[0], b[1], b[2], b[3], port);
                            map.entry(row.dwOwningPid).or_default().insert(peer);
                        }
                    }
                }
            }
        }

        // IPv6 ESTABLISHED external connections
        let mut sz6 = 0u32;
        GetExtendedTcpTable(null_mut(), &mut sz6, 0, AF_INET6, TCP_TABLE_OWNER_PID_ALL, 0);
        if sz6 >= 4 {
            let mut buf = vec![0u8; sz6 as usize + 512];
            sz6 = buf.len() as u32;
            if GetExtendedTcpTable(buf.as_mut_ptr() as *mut _, &mut sz6, 0, AF_INET6, TCP_TABLE_OWNER_PID_ALL, 0) == NO_ERROR {
                let count = std::ptr::read_unaligned(buf.as_ptr() as *const u32) as usize;
                let rsz = std::mem::size_of::<MIB_TCP6ROW_OWNER_PID>();
                let max_r = (buf.len().saturating_sub(4)) / rsz;
                for i in 0..count.min(max_r) {
                    let row = std::ptr::read_unaligned(buf.as_ptr().add(4 + i * rsz) as *const MIB_TCP6ROW_OWNER_PID);
                    if row.dwState == 5 {
                        let ip = std::net::Ipv6Addr::from(row.ucRemoteAddr);
                        if !ip.is_unspecified() && !ip.is_loopback() {
                            let port = u16::from_be((row.dwRemotePort & 0xFFFF) as u16);
                            let peer = format!("[{}]:{}", ip, port);
                            map.entry(row.dwOwningPid).or_default().insert(peer);
                        }
                    }
                }
            }
        }
    }

    map.into_iter()
        .map(|(k, v)| {
            let mut list: Vec<String> = v.into_iter().collect();
            list.sort();
            (k, list)
        })
        .collect()
}

pub fn is_user_writable_path(low_path: &str) -> bool {
    low_path.contains(r"\appdata\")
        || low_path.contains(r"\temp\")
        || low_path.contains(r"\tmp\")
        || low_path.contains(r"\downloads\")
        || low_path.contains(r"\users\public\")
        || low_path.contains(r"\programdata\")
}

/// Quotes a CSV field. Fields a spreadsheet would run as a formula get a leading apostrophe: this
/// report quotes file names, commands and log text that an attacker may have written.
fn csv_esc(s: &str) -> String {
    let is_formula = s.starts_with(['=', '+', '-', '@', '\t', '\r']);
    let field = if is_formula { format!("'{}", s) } else { s.to_string() };
    if field.contains([',', '"', '\n', '\r']) {
        format!("\"{}\"", field.replace('"', "\"\""))
    } else {
        field
    }
}

fn json_esc(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn is_custom_root_path(path: &str) -> bool {
    let low = path.to_ascii_lowercase();
    if low.is_empty() || !low.starts_with("c:\\") {
        return false;
    }
    !(low.starts_with(r"c:\windows\")
        || low.starts_with(r"c:\program files\")
        || low.starts_with(r"c:\program files (x86)\")
        || low.starts_with(r"c:\programdata\")
        || low.starts_with(r"c:\users\")
        || low.starts_with(r"c:\xampp\")
        || low.starts_with(r"c:\packages\"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn risk(command: &str, status: TrustStatus) -> Severity {
        let target = launch_target(command);
        let sig = SignatureInfo {
            status,
            signer: "Contoso".into(),
        };
        evaluate_persistence_risk("Run Key", command, &target.path, target.via, &sig).0
    }

    #[test]
    fn rates_autostart_commands() {
        use TrustStatus::{Unsigned, Verified};
        assert_eq!(risk(r"C:\Program Files\App\a.exe", Verified), Severity::Pass);
        assert_eq!(risk(r"rundll32.exe C:\App\a.dll,Run", Verified), Severity::Pass);
        assert_eq!(risk(r"rundll32.exe C:\App\a.dll,Run", Unsigned), Severity::High);
        assert_eq!(risk("powershell.exe -e SQBFAFgA", Verified), Severity::Critical);
        assert_eq!(risk("powershell.exe Start-Sleep 1", Verified), Severity::Medium);
    }

    #[test]
    fn csv_fields_cannot_become_formulas() {
        assert_eq!(csv_esc("=HYPERLINK(1)"), "'=HYPERLINK(1)");
        assert_eq!(csv_esc("-enc a,b"), "\"'-enc a,b\"");
        assert_eq!(csv_esc("plain"), "plain");
    }

    #[test]
    fn system_names_are_only_trusted_in_system_folders() {
        let sig = SignatureInfo { status: TrustStatus::Verified, signer: String::new() };
        let rate = |path: &str| evaluate_process_risk("svchost.exe", "services.exe", path, &sig, &[]).0;
        assert_eq!(rate(r"C:\Windows\SysWOW64\svchost.exe"), Severity::Pass);
        assert_eq!(rate(r"C:\Users\a\svchost.exe"), Severity::Critical);
    }
}
