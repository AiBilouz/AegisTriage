//! Golden Baseline Diff engine (`--diff <baseline.json>`):
//! Parses a prior AegisTriage JSON report using a pure-Rust zero-crate JSON scanner and computes
//! a delta report highlighting posture regressions plus newly added persistence, processes, and artifacts.

use std::collections::{HashMap, HashSet};
use std::fs::File;
use std::io::{self, BufWriter, Write};

use crate::artifacts::ArtifactEntry;
use crate::triage::{PersistenceEntry, ProcessHuntEntry, TriageReport};

#[derive(Clone, Debug)]
pub struct PostureChange {
    pub id: String,
    pub title: String,
    pub baseline_status: String,
    pub current_status: String,
    pub baseline_severity: String,
    pub current_severity: String,
}

#[derive(Clone, Debug)]
pub struct BaselineDiff {
    pub baseline_path: String,
    pub baseline_host: String,
    pub current_host: String,
    pub baseline_score: u32,
    pub current_score: u32,
    pub score_delta: i32,
    pub posture_changes: Vec<PostureChange>,
    pub new_persistence: Vec<PersistenceEntry>,
    pub new_processes: Vec<ProcessHuntEntry>,
    pub new_artifacts: Vec<ArtifactEntry>,
}

struct ParsedBaseline {
    host: String,
    score: u32,
    posture: HashMap<String, (String, String)>, // id -> (status, severity)
    persistence_keys: HashSet<(String, String, String, String)>, // (category, location, name, sha256_or_path)
    process_keys: HashSet<(String, String)>,    // (lower_name, sha256_or_lower_path)
    artifact_keys: HashSet<(String, String, String)>, // (kind, lower_name, lower_target)
}

impl BaselineDiff {
    pub fn compute(baseline_path: &str, baseline_json: &str, current: &TriageReport) -> Result<Self, String> {
        let base = parse_baseline_json(baseline_json)?;

        let mut posture_changes = Vec::new();
        for c in &current.posture_checks {
            if let Some((b_status, b_sev)) = base.posture.get(c.id) {
                if b_status != &c.status_text || b_sev != c.severity.label() {
                    posture_changes.push(PostureChange {
                        id: c.id.to_string(),
                        title: c.title.to_string(),
                        baseline_status: b_status.clone(),
                        current_status: c.status_text.clone(),
                        baseline_severity: b_sev.clone(),
                        current_severity: c.severity.label().to_string(),
                    });
                }
            }
        }

        let new_persistence: Vec<PersistenceEntry> = current
            .persistence
            .iter()
            .filter(|p| {
                let id_key = if p.sha256.is_empty() {
                    p.resolved_path.to_ascii_lowercase()
                } else {
                    p.sha256.to_ascii_lowercase()
                };
                let key = (
                    p.category.to_string(),
                    p.location.to_ascii_lowercase(),
                    p.name.to_ascii_lowercase(),
                    id_key,
                );
                !base.persistence_keys.contains(&key)
            })
            .cloned()
            .collect();

        let mut seen_proc = HashSet::new();
        let new_processes: Vec<ProcessHuntEntry> = current
            .processes
            .iter()
            .filter(|pr| {
                let id_key = if pr.sha256.is_empty() {
                    pr.exe_path.to_ascii_lowercase()
                } else {
                    pr.sha256.to_ascii_lowercase()
                };
                let key = (pr.name.to_ascii_lowercase(), id_key);
                !base.process_keys.contains(&key) && seen_proc.insert(key)
            })
            .cloned()
            .collect();

        let new_artifacts: Vec<ArtifactEntry> = current
            .artifacts
            .iter()
            .filter(|a| {
                let key = (
                    a.kind.to_string(),
                    a.name.to_ascii_lowercase(),
                    a.target.to_ascii_lowercase(),
                );
                !base.artifact_keys.contains(&key)
            })
            .cloned()
            .collect();

        let score_delta = current.posture_score as i32 - base.score as i32;

        Ok(Self {
            baseline_path: baseline_path.to_string(),
            baseline_host: base.host,
            current_host: current.host_name.clone(),
            baseline_score: base.score,
            current_score: current.posture_score,
            score_delta,
            posture_changes,
            new_persistence,
            new_processes,
            new_artifacts,
        })
    }

    pub fn export(&self, out_path: &str) -> io::Result<()> {
        let file = File::create(out_path)?;
        let mut w = BufWriter::new(file);
        let is_csv = out_path.to_ascii_lowercase().ends_with(".csv");

        if is_csv {
            writeln!(w, "\u{FEFF}DeltaSection,Severity,MITRE,Name,Target,Detail")?;
            for c in &self.posture_changes {
                writeln!(
                    w,
                    "PostureChange,{},—,{},{},{}",
                    c.current_severity,
                    csv_esc(&format!("{} ({})", c.title, c.id)),
                    csv_esc(&format!("{} -> {}", c.baseline_status, c.current_status)),
                    csv_esc(&format!("Severity {} -> {}", c.baseline_severity, c.current_severity)),
                )?;
            }
            for p in &self.new_persistence {
                writeln!(
                    w,
                    "NewPersistence:{},{},{},{},{},{}",
                    p.category,
                    p.severity.label(),
                    p.mitre,
                    csv_esc(&p.name),
                    csv_esc(&p.resolved_path),
                    csv_esc(&p.reason),
                )?;
            }
            for pr in &self.new_processes {
                writeln!(
                    w,
                    "NewProcess,{},{},{},{},{}",
                    pr.severity.label(),
                    pr.mitre,
                    csv_esc(&format!("{} (PID {})", pr.name, pr.pid)),
                    csv_esc(&pr.exe_path),
                    csv_esc(&pr.reason),
                )?;
            }
            for a in &self.new_artifacts {
                writeln!(
                    w,
                    "NewArtifact:{},{},{},{},{},{}",
                    a.kind,
                    a.severity.label(),
                    a.mitre,
                    csv_esc(&a.name),
                    csv_esc(&a.target),
                    csv_esc(&a.detail),
                )?;
            }
        } else {
            writeln!(w, "{{")?;
            writeln!(w, "  \"tool\": \"AegisTriage\",")?;
            writeln!(w, "  \"mode\": \"baseline_diff\",")?;
            writeln!(w, "  \"version\": \"{}\",", env!("CARGO_PKG_VERSION"))?;
            writeln!(w, "  \"baseline_file\": {},", json_esc(&self.baseline_path))?;
            writeln!(w, "  \"baseline_host\": {},", json_esc(&self.baseline_host))?;
            writeln!(w, "  \"current_host\": {},", json_esc(&self.current_host))?;
            writeln!(w, "  \"baseline_score\": {},", self.baseline_score)?;
            writeln!(w, "  \"current_score\": {},", self.current_score)?;
            writeln!(w, "  \"score_delta\": {},", self.score_delta)?;
            writeln!(
                w,
                "  \"summary\": {{\"posture_changes\": {}, \"new_persistence\": {}, \"new_processes\": {}, \"new_artifacts\": {}}},",
                self.posture_changes.len(),
                self.new_persistence.len(),
                self.new_processes.len(),
                self.new_artifacts.len()
            )?;

            writeln!(w, "  \"posture_changes\": [")?;
            for (i, c) in self.posture_changes.iter().enumerate() {
                let comma = if i + 1 < self.posture_changes.len() { "," } else { "" };
                writeln!(
                    w,
                    "    {{\"id\": {}, \"title\": {}, \"baseline_status\": {}, \"current_status\": {}, \"baseline_severity\": {}, \"current_severity\": {}}}{}",
                    json_esc(&c.id),
                    json_esc(&c.title),
                    json_esc(&c.baseline_status),
                    json_esc(&c.current_status),
                    json_esc(&c.baseline_severity),
                    json_esc(&c.current_severity),
                    comma
                )?;
            }
            writeln!(w, "  ],")?;

            writeln!(w, "  \"new_persistence\": [")?;
            for (i, p) in self.new_persistence.iter().enumerate() {
                let comma = if i + 1 < self.new_persistence.len() { "," } else { "" };
                writeln!(
                    w,
                    "    {{\"category\": {}, \"location\": {}, \"name\": {}, \"path\": {}, \"sha256\": {}, \"severity\": {}, \"mitre\": {}, \"reason\": {}}}{}",
                    json_esc(p.category),
                    json_esc(&p.location),
                    json_esc(&p.name),
                    json_esc(&p.resolved_path),
                    json_esc(&p.sha256),
                    json_esc(p.severity.label()),
                    json_esc(p.mitre),
                    json_esc(&p.reason),
                    comma
                )?;
            }
            writeln!(w, "  ],")?;

            writeln!(w, "  \"new_processes\": [")?;
            for (i, pr) in self.new_processes.iter().enumerate() {
                let comma = if i + 1 < self.new_processes.len() { "," } else { "" };
                writeln!(
                    w,
                    "    {{\"pid\": {}, \"ppid\": {}, \"parent_name\": {}, \"name\": {}, \"path\": {}, \"sha256\": {}, \"severity\": {}, \"mitre\": {}, \"reason\": {}}}{}",
                    pr.pid,
                    pr.ppid,
                    json_esc(&pr.parent_name),
                    json_esc(&pr.name),
                    json_esc(&pr.exe_path),
                    json_esc(&pr.sha256),
                    json_esc(pr.severity.label()),
                    json_esc(pr.mitre),
                    json_esc(&pr.reason),
                    comma
                )?;
            }
            writeln!(w, "  ],")?;

            writeln!(w, "  \"new_artifacts\": [")?;
            for (i, a) in self.new_artifacts.iter().enumerate() {
                let comma = if i + 1 < self.new_artifacts.len() { "," } else { "" };
                writeln!(
                    w,
                    "    {{\"kind\": {}, \"severity\": {}, \"mitre\": {}, \"name\": {}, \"target\": {}, \"detail\": {}}}{}",
                    json_esc(a.kind),
                    json_esc(a.severity.label()),
                    json_esc(a.mitre),
                    json_esc(&a.name),
                    json_esc(&a.target),
                    json_esc(&a.detail),
                    comma
                )?;
            }
            writeln!(w, "  ]")?;
            writeln!(w, "}}")?;
        }
        w.flush()
    }
}

// ---------- Lightweight zero-crate JSON reader for AegisTriage baselines ----------

fn parse_baseline_json(input: &str) -> Result<ParsedBaseline, String> {
    if !input.contains("\"posture_checks\"") || !input.contains("\"persistence\"") {
        return Err("File does not look like an AegisTriage JSON report".into());
    }
    let host = extract_top_string(input, "host").unwrap_or_else(|| "UNKNOWN".into());
    let score = extract_top_u32(input, "posture_score").unwrap_or(0);

    let mut posture = HashMap::new();
    for obj in extract_array_objects(input, "posture_checks") {
        let fields = parse_flat_json_object(&obj);
        if let (Some(id), Some(status), Some(sev)) = (
            fields.get("id"),
            fields.get("status"),
            fields.get("severity"),
        ) {
            posture.insert(id.clone(), (status.clone(), sev.clone()));
        }
    }

    let mut persistence_keys = HashSet::new();
    for obj in extract_array_objects(input, "persistence") {
        let fields = parse_flat_json_object(&obj);
        let cat = fields.get("category").cloned().unwrap_or_default();
        let loc = fields.get("location").cloned().unwrap_or_default().to_ascii_lowercase();
        let name = fields.get("name").cloned().unwrap_or_default().to_ascii_lowercase();
        let sha = fields.get("sha256").cloned().unwrap_or_default().to_ascii_lowercase();
        let path = fields.get("path").cloned().unwrap_or_default().to_ascii_lowercase();
        let id_key = if sha.is_empty() { path } else { sha };
        persistence_keys.insert((cat, loc, name, id_key));
    }

    let mut process_keys = HashSet::new();
    for obj in extract_array_objects(input, "processes") {
        let fields = parse_flat_json_object(&obj);
        let name = fields.get("name").cloned().unwrap_or_default().to_ascii_lowercase();
        let sha = fields.get("sha256").cloned().unwrap_or_default().to_ascii_lowercase();
        let path = fields.get("path").cloned().unwrap_or_default().to_ascii_lowercase();
        let id_key = if sha.is_empty() { path } else { sha };
        if !name.is_empty() {
            process_keys.insert((name, id_key));
        }
    }

    let mut artifact_keys = HashSet::new();
    for obj in extract_array_objects(input, "artifacts") {
        let fields = parse_flat_json_object(&obj);
        let kind = fields.get("kind").cloned().unwrap_or_default();
        let name = fields.get("name").cloned().unwrap_or_default().to_ascii_lowercase();
        let target = fields.get("target").cloned().unwrap_or_default().to_ascii_lowercase();
        if !kind.is_empty() {
            artifact_keys.insert((kind, name, target));
        }
    }

    Ok(ParsedBaseline {
        host,
        score,
        posture,
        persistence_keys,
        process_keys,
        artifact_keys,
    })
}

fn extract_top_string(input: &str, key: &str) -> Option<String> {
    let needle = format!("\"{}\":", key);
    let idx = input.find(&needle)? + needle.len();
    let rest = input[idx..].trim_start();
    if !rest.starts_with('"') {
        return None;
    }
    read_json_string(rest.as_bytes(), 0).map(|(s, _)| s)
}

fn extract_top_u32(input: &str, key: &str) -> Option<u32> {
    let needle = format!("\"{}\":", key);
    let idx = input.find(&needle)? + needle.len();
    let rest = input[idx..].trim_start();
    let end = rest.find(|c: char| !c.is_ascii_digit()).unwrap_or(rest.len());
    rest[..end].parse::<u32>().ok()
}

/// Extracts top-level `{...}` JSON objects inside `"<key>": [ ... ]`, respecting quoted strings.
fn extract_array_objects(input: &str, key: &str) -> Vec<String> {
    let needle = format!("\"{}\":", key);
    let Some(pos) = input.find(&needle) else {
        return Vec::new();
    };
    let bytes = input.as_bytes();
    let mut i = pos + needle.len();
    while i < bytes.len() && bytes[i] != b'[' {
        i += 1;
    }
    if i >= bytes.len() {
        return Vec::new();
    }
    i += 1; // skip '['

    let mut out = Vec::new();
    let mut in_str = false;
    let mut esc = false;
    let mut arr_depth = 1usize;
    let mut obj_depth = 0usize;
    let mut obj_start = 0usize;

    while i < bytes.len() && arr_depth > 0 {
        let b = bytes[i];
        if in_str {
            if esc {
                esc = false;
            } else if b == b'\\' {
                esc = true;
            } else if b == b'"' {
                in_str = false;
            }
        } else {
            match b {
                b'"' => in_str = true,
                b'[' => arr_depth += 1,
                b']' => arr_depth -= 1,
                b'{' => {
                    if obj_depth == 0 {
                        obj_start = i;
                    }
                    obj_depth += 1;
                }
                b'}' => {
                    if obj_depth > 0 {
                        obj_depth -= 1;
                        if obj_depth == 0 {
                            out.push(input[obj_start..=i].to_string());
                        }
                    }
                }
                _ => {}
            }
        }
        i += 1;
    }
    out
}

fn parse_flat_json_object(obj: &str) -> HashMap<String, String> {
    let mut map = HashMap::new();
    let bytes = obj.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        while i < bytes.len() && bytes[i] != b'"' {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        let Some((key, next)) = read_json_string(bytes, i) else {
            break;
        };
        i = next;
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() || bytes[i] != b':' {
            continue;
        }
        i += 1;
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        if bytes[i] == b'"' {
            if let Some((val, next_v)) = read_json_string(bytes, i) {
                map.insert(key, val);
                i = next_v;
            } else {
                break;
            }
        } else if bytes[i] == b'[' {
            // Skip nested array (e.g. peers: [...])
            let mut depth = 1usize;
            let mut in_s = false;
            let mut esc = false;
            i += 1;
            while i < bytes.len() && depth > 0 {
                let b = bytes[i];
                if in_s {
                    if esc { esc = false; } else if b == b'\\' { esc = true; } else if b == b'"' { in_s = false; }
                } else if b == b'"' {
                    in_s = true;
                } else if b == b'[' {
                    depth += 1;
                } else if b == b']' {
                    depth -= 1;
                }
                i += 1;
            }
        } else {
            let start = i;
            while i < bytes.len() && !matches!(bytes[i], b',' | b'}' | b'\r' | b'\n') {
                i += 1;
            }
            map.insert(key, obj[start..i].trim().to_string());
        }
    }
    map
}

fn read_json_string(bytes: &[u8], start: usize) -> Option<(String, usize)> {
    if bytes.get(start) != Some(&b'"') {
        return None;
    }
    let mut out = String::new();
    let mut i = start + 1;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'"' {
            return Some((out, i + 1));
        }
        if b == b'\\' && i + 1 < bytes.len() {
            i += 1;
            match bytes[i] {
                b'"' => out.push('"'),
                b'\\' => out.push('\\'),
                b'/' => out.push('/'),
                b'n' => out.push('\n'),
                b'r' => out.push('\r'),
                b't' => out.push('\t'),
                b'u' if i + 4 < bytes.len() => {
                    if let Ok(hex) = std::str::from_utf8(&bytes[i + 1..i + 5]) {
                        if let Ok(code) = u32::from_str_radix(hex, 16) {
                            if let Some(ch) = char::from_u32(code) {
                                out.push(ch);
                            }
                        }
                    }
                    i += 4;
                }
                other => out.push(other as char),
            }
            i += 1;
            continue;
        }
        // Preserve multi-byte UTF-8 safely
        if let Ok(rest) = std::str::from_utf8(&bytes[i..]) {
            if let Some(ch) = rest.chars().next() {
                out.push(ch);
                i += ch.len_utf8();
                continue;
            }
        }
        i += 1;
    }
    None
}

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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::{SignatureInfo, TrustStatus};
    use crate::triage::{PostureCheck, Severity};

    #[test]
    fn detects_posture_regression_and_new_persistence_against_baseline() {
        let baseline_json = r#"{
  "tool": "AegisTriage",
  "host": "GOLDEN-01",
  "posture_score": 92,
  "posture_checks": [
    {"id": "DEF-01", "title": "Defender Real-Time Protection", "status": "ENABLED", "severity": "PASS"}
  ],
  "persistence": [
    {"category": "Run Key", "location": "HKLM\\...\\Run", "name": "SecurityHealth", "path": "C:\\Windows\\System32\\SecurityHealthSystray.exe", "sha256": "aaaa"}
  ],
  "processes": [
    {"pid": 100, "name": "explorer.exe", "path": "C:\\Windows\\explorer.exe", "sha256": "bbbb", "peers": []}
  ],
  "artifacts": [
    {"kind": "Local Admin", "name": "GOLDEN-01\\Administrator", "target": "Administrators"}
  ]
}"#;

        let current = TriageReport {
            host_name: "GOLDEN-01".into(),
            duration_ms: 50,
            posture_score: 70,
            posture_checks: vec![PostureCheck {
                id: "DEF-01",
                category: "Endpoint AV",
                title: "Defender Real-Time Protection",
                status_text: "DISABLED".into(),
                severity: Severity::Critical,
                mitre: "T1562.001",
                detail: "Disabled".into(),
                remediation: "Re-enable".into(),
            }],
            coverage_gaps: vec![],
            persistence: vec![
                PersistenceEntry {
                    category: "Run Key",
                    location: r"HKLM\...\Run".into(),
                    name: "SecurityHealth".into(),
                    raw_command: String::new(),
                    resolved_path: r"C:\Windows\System32\SecurityHealthSystray.exe".into(),
                    signature: SignatureInfo { status: TrustStatus::Verified, signer: "Microsoft".into() },
                    sha256: "aaaa".into(),
                    severity: Severity::Pass,
                    mitre: "T1547.001",
                    reason: "Verified".into(),
                },
                PersistenceEntry {
                    category: "Run Key",
                    location: r"HKCU\...\Run".into(),
                    name: "Updater".into(),
                    raw_command: r"C:\Users\analyst\AppData\Local\Temp\upd.exe".into(),
                    resolved_path: r"C:\Users\analyst\AppData\Local\Temp\upd.exe".into(),
                    signature: SignatureInfo { status: TrustStatus::Unsigned, signer: String::new() },
                    sha256: "deadbeef".into(),
                    severity: Severity::High,
                    mitre: "T1547.001",
                    reason: "Unsigned".into(),
                },
            ],
            processes: vec![ProcessHuntEntry {
                pid: 4444,
                ppid: 100,
                parent_name: "winword.exe".into(),
                name: "powershell.exe".into(),
                exe_path: r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe".into(),
                signature: SignatureInfo { status: TrustStatus::Verified, signer: "Microsoft".into() },
                sha256: "cccc".into(),
                external_peers: vec![],
                severity: Severity::Critical,
                mitre: "T1566.001",
                reason: "Suspicious parent".into(),
            }],
            event_alerts: vec![],
            memory_findings: vec![],
            artifacts: vec![ArtifactEntry {
                kind: "Local Admin",
                severity: Severity::Medium,
                mitre: "T1098",
                name: r"GOLDEN-01\svc_backdoor".into(),
                target: "Administrators".into(),
                detail: "New local admin".into(),
            }],
            count_critical: 2,
            count_high: 1,
            count_medium: 1,
            count_pass: 0,
        };

        let diff = BaselineDiff::compute("golden.json", baseline_json, &current).unwrap();
        assert_eq!(diff.score_delta, -22);
        assert_eq!(diff.posture_changes.len(), 1);
        assert_eq!(diff.posture_changes[0].current_status, "DISABLED");
        assert_eq!(diff.new_persistence.len(), 1);
        assert_eq!(diff.new_persistence[0].name, "Updater");
        assert_eq!(diff.new_processes.len(), 1);
        assert_eq!(diff.new_processes[0].name, "powershell.exe");
        assert_eq!(diff.new_artifacts.len(), 1);
        assert_eq!(diff.new_artifacts[0].name, r"GOLDEN-01\svc_backdoor");
    }
}
