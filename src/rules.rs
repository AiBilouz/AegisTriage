use std::collections::HashSet;
use std::fs::{self, File};
use std::io::Read;
use std::path::PathBuf;
use std::time::Instant;

use crate::crypto::{sha256_file, shannon_entropy};
use crate::triage::Severity;

#[derive(Clone, Debug)]
pub struct ThreatRule {
    pub id: &'static str,
    pub name: &'static str,
    pub category: &'static str,
    pub severity: Severity,
    pub mitre: &'static str,
    pub all_needles: &'static [&'static [u8]],
    pub any_needles: &'static [&'static [u8]],
}

#[derive(Clone, Debug)]
pub struct IocMatch {
    pub rule_id: String,
    pub rule_name: String,
    pub category: String,
    pub severity: Severity,
    pub mitre: String,
    pub file_path: String,
    pub file_name: String,
    pub file_size: u64,
    pub sha256: String,
    pub evidence: String,
}

#[derive(Clone, Debug)]
pub struct IocScanSummary {
    pub scanned_root: String,
    pub files_scanned: usize,
    pub duration_ms: u64,
    pub custom_ioc_count: usize,
    pub hits: Vec<IocMatch>,
}

/// Curated built-in DFIR / YARA-lite static detection rules for white-hat triage & malware hunting.
pub const BUILTIN_RULES: &[ThreatRule] = &[
    ThreatRule {
        id: "AEG-001",
        name: "Ransomware Shadow Copy / Recovery Deletion",
        category: "Ransomware",
        severity: Severity::Critical,
        mitre: "T1490",
        all_needles: &[],
        any_needles: &[
            b"vssadmin delete shadows",
            b"vssadmin.exe delete shadows",
            b"wmic shadowcopy delete",
            b"wbadmin delete catalog",
            b"bcdedit /set {default} recoveryenabled no",
        ],
    },
    ThreatRule {
        id: "AEG-002",
        name: "Credential Dumping / Mimikatz Indicators",
        category: "Credentials",
        severity: Severity::Critical,
        mitre: "T1003.001",
        all_needles: &[],
        any_needles: &[
            b"sekurlsa::logonpasswords",
            b"lsadump::sam",
            b"lsadump::dcsync",
            b"gentilkiwi",
            b"privilege::debug",
        ],
    },
    ThreatRule {
        id: "AEG-003",
        name: "AMSI / ETW Defense Evasion Patching Pattern",
        category: "Evasion",
        severity: Severity::Critical,
        mitre: "T1562.001",
        all_needles: &[],
        any_needles: &[
            b"amsiinitfailed",
            b"amsiutils",
            b"set-mppreference -disablerealtimemonitoring",
            b"add-mppreference -exclusionpath",
        ],
    },
    ThreatRule {
        id: "AEG-004",
        name: "PowerShell Encoded / Download Cradle",
        category: "Execution",
        severity: Severity::High,
        mitre: "T1059.001",
        all_needles: &[b"powershell"],
        any_needles: &[
            b"-encodedcommand",
            b"downloadstring(",
            b"frombase64string(",
            b"invoke-expression",
            b"-ep bypass",
        ],
    },
    ThreatRule {
        id: "AEG-005",
        name: "Process Hollowing / Remote Injection API Cluster",
        category: "Injection",
        severity: Severity::High,
        mitre: "T1055",
        all_needles: &[b"virtualallocex", b"writeprocessmemory", b"createremotethread"],
        any_needles: &[],
    },
    ThreatRule {
        id: "AEG-006",
        name: "LSASS Memory MiniDump Pattern",
        category: "Credentials",
        severity: Severity::High,
        mitre: "T1003.001",
        all_needles: &[b"minidumpwritedump", b"lsass"],
        any_needles: &[],
    },
    ThreatRule {
        id: "AEG-007",
        name: "PHP / ASPX Webshell Execution Primitive",
        category: "Webshell",
        severity: Severity::Critical,
        mitre: "T1505.003",
        all_needles: &[],
        any_needles: &[
            b"eval(base64_decode(",
            b"assert(base64_decode(",
            b"system($_post[",
            b"system($_get[",
            b"passthru($_",
            b"shell_exec($_",
        ],
    },
    ThreatRule {
        id: "AEG-008",
        name: "HTA / Script Host Dropper Pattern",
        category: "Dropper",
        severity: Severity::High,
        mitre: "T1218.005",
        all_needles: &[b"wscript.shell"],
        any_needles: &[b"mshta", b"xmlhttp", b"adodb.stream", b"powershell"],
    },
    ThreatRule {
        id: "AEG-009",
        name: "Reverse Shell / Interactive Socket Pattern",
        category: "C2 / Shell",
        severity: Severity::High,
        mitre: "T1059",
        all_needles: &[],
        any_needles: &[
            b"new-object system.net.sockets.tcpclient",
            b"nc.exe -e cmd",
            b"/dev/tcp/",
            b"cmd.exe /c powershell",
        ],
    },
    ThreatRule {
        id: "AEG-010",
        name: "UPX Executable Packer Signature",
        category: "Packer",
        severity: Severity::Medium,
        mitre: "T1027.002",
        all_needles: &[b"upx0", b"upx1"],
        any_needles: &[b"upx!"],
    },
    ThreatRule {
        id: "AEG-011",
        name: "Commercial Protector Signature (VMProtect / Themida)",
        category: "Packer",
        severity: Severity::Medium,
        mitre: "T1027.002",
        all_needles: &[],
        any_needles: &[b".vmp0", b".vmp1", b".themida", b".mpress1"],
    },
    ThreatRule {
        id: "AEG-012",
        name: "Certutil / Bitsadmin LOLBin Download Pattern",
        category: "LOLBin",
        severity: Severity::High,
        mitre: "T1105",
        all_needles: &[],
        any_needles: &[
            b"certutil -urlcache",
            b"certutil.exe -urlcache",
            b"bitsadmin /transfer",
        ],
    },
];

#[derive(Clone, Default)]
pub struct CustomIocSet {
    pub sha256_hashes: HashSet<String>,
    pub literal_patterns: Vec<String>,
}

impl CustomIocSet {
    pub fn load_from_file(path: &str) -> std::io::Result<Self> {
        let txt = fs::read_to_string(path)?;
        let mut set = Self::default();
        for line in txt.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with("//") {
                continue;
            }
            if trimmed.len() == 64 && trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
                set.sha256_hashes.insert(trimmed.to_ascii_lowercase());
            } else if trimmed.len() >= 5 {
                set.literal_patterns.push(trimmed.to_ascii_lowercase());
            }
        }
        Ok(set)
    }

    pub fn total_count(&self) -> usize {
        self.sha256_hashes.len() + self.literal_patterns.len()
    }
}

/// Evaluates all built-in DFIR rules against an in-memory buffer (also called by PE Forensics Lab & unit tests).
pub fn match_rules_on_bytes(data: &[u8]) -> Vec<(&'static ThreatRule, String)> {
    // Fast lowercase ASCII projection for case-insensitive matching
    let lower: Vec<u8> = data.iter().map(|b| b.to_ascii_lowercase()).collect();
    let mut hits = Vec::new();

    for rule in BUILTIN_RULES {
        let all_ok = rule
            .all_needles
            .iter()
            .all(|n| find_subslice(&lower, n).is_some());
        if !all_ok {
            continue;
        }
        let evidence = if rule.any_needles.is_empty() {
            if let Some(first) = rule.all_needles.first() {
                String::from_utf8_lossy(first).into_owned()
            } else {
                String::new()
            }
        } else if let Some(matched) = rule.any_needles.iter().find(|n| find_subslice(&lower, n).is_some()) {
            String::from_utf8_lossy(matched).into_owned()
        } else {
            continue;
        };
        hits.push((rule, evidence));
    }
    hits
}

/// Detects an embedded PE/MZ payload hidden inside another binary or document (polyglot / dropper stub).
pub fn detect_embedded_pe_offset(data: &[u8]) -> Option<usize> {
    const DOS_STUB: &[u8] = b"This program cannot be run in DOS mode";
    let first = find_subslice(data, DOS_STUB)?;
    // Look for a SECOND independent DOS stub further inside the file
    let search_start = first + DOS_STUB.len() + 64;
    if search_start >= data.len() {
        return None;
    }
    let second_rel = find_subslice(&data[search_start..], DOS_STUB)?;
    Some(search_start + second_rel)
}

/// Scans a folder or standard DFIR hotspots recursively against built-in YARA-lite rules, embedded PE stubs,
/// high-entropy executable anomalies, and any loaded custom IOC list.
pub fn scan_paths_for_iocs(roots: &[PathBuf], label: String, custom: &CustomIocSet) -> IocScanSummary {
    let started = Instant::now();
    let mut hits = Vec::new();
    let mut files_scanned = 0usize;
    let mut stack: Vec<(PathBuf, usize)> = roots.iter().cloned().map(|p| (p, 0)).collect();
    let self_exe = std::env::current_exe()
        .ok()
        .map(|p| p.to_string_lossy().to_ascii_lowercase())
        .unwrap_or_default();

    while let Some((dir, depth)) = stack.pop() {
        if depth > 4 || files_scanned >= 2500 {
            break;
        }
        let Ok(rd) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in rd.flatten() {
            if files_scanned >= 2500 {
                break;
            }
            let p = entry.path();
            if p.is_dir() {
                let dname = entry.file_name().to_string_lossy().to_ascii_lowercase();
                if dname == ".git" || dname == "node_modules" || dname == "target" {
                    continue;
                }
                stack.push((p, depth + 1));
                continue;
            }
            if !p.is_file() {
                continue;
            }
            let full_str = p.to_string_lossy().into_owned();
            // Avoid self-matching our own rule strings inside AegisTriage.exe!
            if !self_exe.is_empty() && full_str.to_ascii_lowercase() == self_exe {
                continue;
            }
            let fname = entry.file_name().to_string_lossy().into_owned();
            let low_ext = p
                .extension()
                .map(|e| e.to_string_lossy().to_ascii_lowercase())
                .unwrap_or_default();

            let interesting_ext = matches!(
                low_ext.as_str(),
                "exe" | "dll" | "sys" | "scr" | "com" | "cpl" | "ocx" | "ps1" | "psm1" | "bat"
                    | "cmd" | "vbs" | "vbe" | "js" | "jse" | "hta" | "wsf" | "wsh" | "php"
                    | "aspx" | "jsp" | "py" | "sh" | "jar" | "lnk" | "msi" | "reg" | "inf"
            );
            if !interesting_ext && custom.sha256_hashes.is_empty() {
                continue;
            }

            let fsize = fs::metadata(&p).map(|m| m.len()).unwrap_or(0);
            if fsize == 0 || fsize > 48 * 1024 * 1024 {
                continue;
            }

            files_scanned += 1;

            // 1. Custom SHA-256 hash IOC match
            if !custom.sha256_hashes.is_empty() {
                if let Some(h) = sha256_file(&full_str) {
                    if custom.sha256_hashes.contains(&h) {
                        hits.push(IocMatch {
                            rule_id: "IOC-HASH".into(),
                            rule_name: "Custom Threat-Intel SHA-256 Hash Match".into(),
                            category: "Custom IOC".into(),
                            severity: Severity::Critical,
                            mitre: "T1204".into(),
                            file_path: full_str.clone(),
                            file_name: fname.clone(),
                            file_size: fsize,
                            sha256: h.clone(),
                            evidence: format!("Exact SHA-256 IOC match: {}", h),
                        });
                        continue;
                    }
                }
            }

            if !interesting_ext {
                continue;
            }

            // Read up to 4 MB for fast rule & entropy evaluation
            let mut buf = Vec::new();
            if let Ok(mut f) = File::open(&p) {
                let _ = (&mut f).take(4 * 1024 * 1024).read_to_end(&mut buf);
            }
            if buf.is_empty() {
                continue;
            }

            let rule_hits = match_rules_on_bytes(&buf);
            let mut cached_sha: Option<String> = None;

            for (rule, ev) in rule_hits {
                let sha = cached_sha
                    .get_or_insert_with(|| sha256_file(&full_str).unwrap_or_default())
                    .clone();
                hits.push(IocMatch {
                    rule_id: rule.id.into(),
                    rule_name: rule.name.into(),
                    category: rule.category.into(),
                    severity: rule.severity,
                    mitre: rule.mitre.into(),
                    file_path: full_str.clone(),
                    file_name: fname.clone(),
                    file_size: fsize,
                    sha256: sha,
                    evidence: format!("Matched signature: '{}'", ev),
                });
            }

            // Custom string patterns
            if !custom.literal_patterns.is_empty() {
                let low_buf: Vec<u8> = buf.iter().map(|b| b.to_ascii_lowercase()).collect();
                for pat in &custom.literal_patterns {
                    if find_subslice(&low_buf, pat.as_bytes()).is_some() {
                        let sha = cached_sha
                            .get_or_insert_with(|| sha256_file(&full_str).unwrap_or_default())
                            .clone();
                        hits.push(IocMatch {
                            rule_id: "IOC-STR".into(),
                            rule_name: "Custom IOC Pattern Match".into(),
                            category: "Custom IOC".into(),
                            severity: Severity::High,
                            mitre: "T1027".into(),
                            file_path: full_str.clone(),
                            file_name: fname.clone(),
                            file_size: fsize,
                            sha256: sha,
                            evidence: format!("Matched custom pattern: '{}'", pat),
                        });
                        break;
                    }
                }
            }

            // Embedded PE-in-PE check on executables/scripts
            if buf.len() > 2048 && (low_ext == "exe" || low_ext == "dll" || low_ext == "ps1") {
                if let Some(off) = detect_embedded_pe_offset(&buf) {
                    let sha = cached_sha
                        .get_or_insert_with(|| sha256_file(&full_str).unwrap_or_default())
                        .clone();
                    hits.push(IocMatch {
                        rule_id: "AEG-PE2".into(),
                        rule_name: "Embedded PE-in-PE Stub Detected".into(),
                        category: "Dropper / Packer".into(),
                        severity: Severity::Medium,
                        mitre: "T1027.009".into(),
                        file_path: full_str.clone(),
                        file_name: fname.clone(),
                        file_size: fsize,
                        sha256: sha,
                        evidence: format!("Secondary DOS PE stub found at offset 0x{:X}", off),
                    });
                } else if (low_ext == "exe" || low_ext == "dll") && buf.len() >= 16384 {
                    let ent = shannon_entropy(&buf);
                    if ent >= 7.65 {
                        let sha = cached_sha
                            .get_or_insert_with(|| sha256_file(&full_str).unwrap_or_default())
                            .clone();
                        hits.push(IocMatch {
                            rule_id: "AEG-ENT".into(),
                            rule_name: "Extreme Binary Entropy (Packed / Encrypted)".into(),
                            category: "Obfuscation".into(),
                            severity: Severity::Medium,
                            mitre: "T1027.002".into(),
                            file_path: full_str.clone(),
                            file_name: fname.clone(),
                            file_size: fsize,
                            sha256: sha,
                            evidence: format!("Whole-file Shannon entropy {:.2} bits/byte (>= 7.65)", ent),
                        });
                    }
                }
            }
        }
    }

    hits.sort_unstable_by(|a, b| a.severity.cmp(&b.severity).then_with(|| a.file_name.cmp(&b.file_name)));

    IocScanSummary {
        scanned_root: label,
        files_scanned,
        duration_ms: started.elapsed().as_millis() as u64,
        custom_ioc_count: custom.total_count(),
        hits,
    }
}

pub fn default_hotspot_paths() -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    if let Ok(profile) = std::env::var("USERPROFILE") {
        dirs.push(PathBuf::from(format!(r"{}\Downloads", profile)));
        dirs.push(PathBuf::from(format!(r"{}\Desktop", profile)));
    }
    if let Ok(appdata) = std::env::var("APPDATA") {
        dirs.push(PathBuf::from(format!(r"{}\Microsoft\Windows\Start Menu\Programs\Startup", appdata)));
    }
    if let Ok(tmp) = std::env::var("TEMP") {
        dirs.push(PathBuf::from(tmp));
    }
    dirs.into_iter().filter(|d| d.exists()).collect()
}

#[inline]
fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || needle.len() > haystack.len() {
        return None;
    }
    let first = needle[0];
    let limit = haystack.len() - needle.len();
    let mut i = 0usize;
    while i <= limit {
        if haystack[i] == first && &haystack[i..i + needle.len()] == needle {
            return Some(i);
        }
        i += 1;
    }
    None
}
