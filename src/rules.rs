use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Mutex;
use std::thread;
use std::time::Instant;

use crate::crypto::{sha256_file, shannon_entropy};
use crate::redact::Redactor;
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
    /// Files that should have been scanned but were too large, unreadable or over the limit.
    pub files_skipped: usize,
    pub duration_ms: u64,
    pub custom_ioc_count: usize,
    pub hits: Vec<IocMatch>,
}

impl IocScanSummary {
    pub fn redact_pii(&mut self) {
        let redactor = Redactor::from_environment();
        self.scanned_root = redactor.names(&self.scanned_root);
        for hit in &mut self.hits {
            hit.file_path = redactor.names(&hit.file_path);
        }
    }
}

/// Built-in detection rules. Needles are lowercase and match any case, as ASCII or UTF-16.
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

/// A string to look for in files.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Pattern {
    /// Lowercase when `any_case` is set.
    pub bytes: Vec<u8>,
    /// Match regardless of case, and as UTF-16 too. Off for hex strings, which match byte for byte.
    pub any_case: bool,
    pub label: String,
}

impl Pattern {
    fn text(text: &str) -> Self {
        Self {
            bytes: text.to_ascii_lowercase().into_bytes(),
            any_case: true,
            label: text.to_string(),
        }
    }
}

#[derive(Clone, Default)]
pub struct CustomIocSet {
    pub sha256_hashes: HashSet<String>,
    pub patterns: Vec<Pattern>,
    /// Entries this scanner cannot use: MD5/SHA-1 hashes, regular expressions, hex wildcards.
    pub unsupported: usize,
}

/// Shorter patterns match by chance all over binary files.
const MIN_PATTERN_LEN: usize = 5;

impl CustomIocSet {
    pub fn load_from_file(path: &str) -> std::io::Result<Self> {
        Ok(Self::parse(&decode_text(&fs::read(path)?)))
    }

    /// Reads a plain list (one SHA-256 or text pattern per line) or the strings of a YARA file.
    pub fn parse(text: &str) -> Self {
        let is_yara = text.contains("condition:")
            && text.lines().any(|l| {
                let l = l.trim_start();
                ["rule ", "private rule ", "global rule "].iter().any(|p| l.starts_with(p))
            });
        let mut set = Self::default();
        if is_yara {
            set.add_yara_strings(text);
        } else {
            set.add_list(text);
        }
        set
    }

    pub fn total_count(&self) -> usize {
        self.sha256_hashes.len() + self.patterns.len()
    }

    fn add_list(&mut self, text: &str) {
        for line in text.lines().map(str::trim) {
            if line.is_empty() || line.starts_with('#') || line.starts_with("//") {
                continue;
            }
            // Feeds often add columns after the hash: "hash,family,date"
            let first = line.split([',', ';', '\t', ' ']).next().unwrap_or("").trim_matches('"');
            let is_hex = !first.is_empty() && first.bytes().all(|b| b.is_ascii_hexdigit());
            match first.len() {
                64 if is_hex => {
                    self.sha256_hashes.insert(first.to_ascii_lowercase());
                }
                32 | 40 if is_hex => self.unsupported += 1,
                _ if line.len() >= MIN_PATTERN_LEN => self.patterns.push(Pattern::text(line)),
                _ => self.unsupported += 1,
            }
        }
    }

    /// Takes the text and hex strings from YARA rules. Conditions are not evaluated: any string is a hit.
    fn add_yara_strings(&mut self, text: &str) {
        let mut rest = text;
        while let Some(line_end) = rest.find('\n').map(|i| i + 1).or((!rest.is_empty()).then_some(rest.len())) {
            let line = rest[..line_end].trim();
            let definition = line
                .strip_prefix('$')
                .and_then(|l| l.split_once('='))
                .map(|(_, value)| value.trim());
            let Some(value) = definition else {
                rest = &rest[line_end..];
                continue;
            };

            let mut consumed = line_end;
            let pattern = if let Some(quoted) = value.strip_prefix('"') {
                parse_yara_text(quoted)
            } else if value.starts_with('{') {
                // Hex strings may run over several lines
                let open = rest.find('{').unwrap_or(0);
                let close = rest[open..].find('}').map_or(rest.len(), |i| open + i);
                consumed = consumed.max(close);
                parse_yara_hex(&rest[open + 1..close])
            } else {
                None // regular expression
            };
            match pattern {
                Some(p) if p.bytes.len() >= MIN_PATTERN_LEN => self.patterns.push(p),
                _ => self.unsupported += 1,
            }
            rest = &rest[consumed..];
        }
    }
}

fn decode_text(bytes: &[u8]) -> String {
    match bytes {
        // PowerShell's `>` writes UTF-16
        [0xFF, 0xFE, rest @ ..] => {
            let words: Vec<u16> = rest.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
            String::from_utf16_lossy(&words)
        }
        [0xEF, 0xBB, 0xBF, rest @ ..] => String::from_utf8_lossy(rest).into_owned(),
        _ => String::from_utf8_lossy(bytes).into_owned(),
    }
}

/// Parses a YARA text string, given everything after its opening quote.
fn parse_yara_text(quoted: &str) -> Option<Pattern> {
    let mut bytes = Vec::new();
    let mut chars = quoted.chars();
    loop {
        match chars.next()? {
            '"' => break,
            '\\' => match chars.next()? {
                'n' => bytes.push(b'\n'),
                'r' => bytes.push(b'\r'),
                't' => bytes.push(b'\t'),
                'x' => {
                    let digits: String = chars.by_ref().take(2).collect();
                    bytes.push(u8::from_str_radix(&digits, 16).ok()?);
                }
                other => bytes.extend(other.to_string().bytes()),
            },
            other => bytes.extend(other.to_string().bytes()),
        }
    }
    let label = String::from_utf8_lossy(&bytes).into_owned();
    bytes.make_ascii_lowercase();
    Some(Pattern {
        bytes,
        any_case: true,
        label,
    })
}

/// Parses the inside of a YARA hex string. Wildcards, jumps and alternatives are not supported.
fn parse_yara_hex(hex: &str) -> Option<Pattern> {
    let digits: String = hex.chars().filter(|c| !c.is_whitespace()).collect();
    if digits.len() % 2 != 0 || !digits.is_ascii() {
        return None;
    }
    let bytes = (0..digits.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&digits[i..i + 2], 16).ok())
        .collect::<Option<Vec<u8>>>()?;
    Some(Pattern {
        bytes,
        any_case: false,
        label: format!("{{ {} }}", digits.to_uppercase()),
    })
}

/// Which of `patterns` occur in `data`, found in a single pass.
fn find_patterns(data: &[u8], patterns: &[(&[u8], bool)]) -> Vec<bool> {
    let mut found = vec![false; patterns.len()];
    let mut by_first_byte: Vec<Vec<usize>> = vec![Vec::new(); 256];
    for (i, (bytes, any_case)) in patterns.iter().enumerate() {
        let Some(&first) = bytes.first() else {
            continue;
        };
        by_first_byte[first as usize].push(i);
        if *any_case && first.is_ascii_lowercase() {
            by_first_byte[first.to_ascii_uppercase() as usize].push(i);
        }
    }

    for (pos, &byte) in data.iter().enumerate() {
        for &i in &by_first_byte[byte as usize] {
            if found[i] {
                continue;
            }
            let (bytes, any_case) = patterns[i];
            let rest = &data[pos..];
            found[i] = if any_case {
                starts_with_any_case(rest, bytes) || starts_with_utf16(rest, bytes)
            } else {
                rest.starts_with(bytes)
            };
        }
    }
    found
}

fn starts_with_any_case(data: &[u8], lowercase: &[u8]) -> bool {
    data.len() >= lowercase.len()
        && data.iter().zip(lowercase).all(|(d, l)| d.to_ascii_lowercase() == *l)
}

/// Windows and .NET programs store most of their strings as UTF-16.
fn starts_with_utf16(data: &[u8], lowercase: &[u8]) -> bool {
    data.len() >= lowercase.len() * 2
        && data
            .chunks_exact(2)
            .zip(lowercase)
            .all(|(d, l)| d[1] == 0 && d[0].to_ascii_lowercase() == *l)
}

/// Checks a buffer against the built-in rules. Returns each hit with the string that matched.
pub fn match_rules_on_bytes(data: &[u8]) -> Vec<(&'static ThreatRule, String)> {
    match_all(data, &[]).0
}

/// Checks a buffer against the built-in rules and `custom` together.
fn match_all<'a>(
    data: &[u8],
    custom: &'a [Pattern],
) -> (Vec<(&'static ThreatRule, String)>, Vec<&'a Pattern>) {
    let needles: Vec<(&[u8], bool)> = BUILTIN_RULES
        .iter()
        .flat_map(|rule| rule.all_needles.iter().chain(rule.any_needles))
        .map(|&needle| (needle, true))
        .chain(custom.iter().map(|p| (p.bytes.as_slice(), p.any_case)))
        .collect();
    let mut found = find_patterns(data, &needles).into_iter();

    let mut rule_hits = Vec::new();
    for rule in BUILTIN_RULES {
        let all: Vec<bool> = found.by_ref().take(rule.all_needles.len()).collect();
        let any: Vec<bool> = found.by_ref().take(rule.any_needles.len()).collect();
        let evidence = if rule.any_needles.is_empty() {
            rule.all_needles.first()
        } else {
            any.iter().position(|&hit| hit).map(|i| &rule.any_needles[i])
        };
        if let (true, Some(evidence)) = (all.iter().all(|&hit| hit), evidence) {
            rule_hits.push((rule, String::from_utf8_lossy(evidence).into_owned()));
        }
    }
    let custom_hits = custom.iter().zip(found).filter(|(_, hit)| *hit).map(|(p, _)| p).collect();
    (rule_hits, custom_hits)
}

/// Offset of a second DOS stub, which means another executable is stored inside the file.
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

const MAX_FILES: usize = 20_000;
const MAX_DEPTH: usize = 32;
const MAX_FILE_SIZE: u64 = 48 * 1024 * 1024;

/// Scans folders recursively with the built-in rules and `custom`. Links are not followed.
pub fn scan_paths_for_iocs(roots: &[PathBuf], label: String, custom: &CustomIocSet) -> IocScanSummary {
    let started = Instant::now();
    let (files, mut files_skipped) = collect_files(roots, custom);

    let next = AtomicUsize::new(0);
    let unreadable = AtomicUsize::new(0);
    let results = Mutex::new(Vec::new());
    // Each worker holds one file of up to MAX_FILE_SIZE in memory
    let workers = thread::available_parallelism().map_or(2, |n| n.get()).min(6);
    thread::scope(|scope| {
        for _ in 0..workers {
            scope.spawn(|| {
                while let Some(path) = files.get(next.fetch_add(1, Ordering::Relaxed)) {
                    match scan_file(path, custom) {
                        Some(hits) if hits.is_empty() => {}
                        Some(hits) => results.lock().unwrap().extend(hits),
                        None => {
                            unreadable.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                }
            });
        }
    });

    let unreadable = unreadable.into_inner();
    files_skipped += unreadable;
    let mut hits = results.into_inner().unwrap();
    hits.sort_by(|a: &IocMatch, b| {
        a.severity
            .cmp(&b.severity)
            .then_with(|| a.file_path.cmp(&b.file_path))
            .then_with(|| a.rule_id.cmp(&b.rule_id))
    });

    IocScanSummary {
        scanned_root: label,
        files_scanned: files.len() - unreadable,
        files_skipped,
        duration_ms: started.elapsed().as_millis() as u64,
        custom_ioc_count: custom.total_count(),
        hits,
    }
}

/// Lists the files worth scanning, and counts those left out.
fn collect_files(roots: &[PathBuf], custom: &CustomIocSet) -> (Vec<PathBuf>, usize) {
    // Our own binary contains every rule string
    let self_exe = std::env::current_exe().ok().and_then(|p| p.canonicalize().ok());
    let mut files = Vec::new();
    let mut skipped = 0usize;
    let mut stack: Vec<(PathBuf, usize)> = roots.iter().map(|p| (p.clone(), 0)).collect();

    while let Some((dir, depth)) = stack.pop() {
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let Ok(kind) = entry.file_type() else {
                continue;
            };
            let path = entry.path();
            if kind.is_dir() {
                if depth < MAX_DEPTH {
                    stack.push((path, depth + 1));
                }
                continue;
            }
            if !kind.is_file() || (!has_scannable_extension(&path) && custom.sha256_hashes.is_empty()) {
                continue;
            }
            let size = entry.metadata().map_or(0, |m| m.len());
            if size == 0 || (self_exe.is_some() && path.canonicalize().ok() == self_exe) {
                continue;
            }
            if size > MAX_FILE_SIZE || files.len() >= MAX_FILES {
                skipped += 1;
            } else {
                files.push(path);
            }
        }
    }
    (files, skipped)
}

fn extension_lower(path: &Path) -> String {
    path.extension()
        .map(|e| e.to_string_lossy().to_ascii_lowercase())
        .unwrap_or_default()
}

fn has_scannable_extension(path: &Path) -> bool {
    matches!(
        extension_lower(path).as_str(),
        "exe" | "dll" | "sys" | "scr" | "com" | "cpl" | "ocx" | "ps1" | "psm1" | "bat" | "cmd"
            | "vbs" | "vbe" | "js" | "jse" | "hta" | "wsf" | "wsh" | "php" | "aspx" | "jsp" | "py"
            | "sh" | "jar" | "lnk" | "msi" | "reg" | "inf"
    )
}

/// Returns `None` if the file cannot be read.
fn scan_file(path: &Path, custom: &CustomIocSet) -> Option<Vec<IocMatch>> {
    let data = fs::read(path).ok()?;
    let file_path = path.to_string_lossy().into_owned();
    let mut sha256: Option<String> = None;
    let mut hash = || {
        sha256
            .get_or_insert_with(|| sha256_file(&file_path).unwrap_or_default())
            .clone()
    };
    let mut hits = Vec::new();
    let mut report = |id: &str, name: &str, category: &str, severity, mitre: &str, sha256, evidence| {
        hits.push(IocMatch {
            rule_id: id.into(),
            rule_name: name.into(),
            category: category.into(),
            severity,
            mitre: mitre.into(),
            file_path: file_path.clone(),
            file_name: path.file_name().unwrap_or_default().to_string_lossy().into_owned(),
            file_size: data.len() as u64,
            sha256,
            evidence,
        });
    };

    if !custom.sha256_hashes.is_empty() && custom.sha256_hashes.contains(&hash()) {
        let evidence = "The file's SHA-256 is on the loaded list".to_string();
        report("IOC-HASH", "Known bad SHA-256", "Custom IOC", Severity::Critical, "T1204", hash(), evidence);
    }
    if !has_scannable_extension(path) {
        return Some(hits);
    }

    let (rule_hits, custom_hits) = match_all(&data, &custom.patterns);
    for (rule, needle) in rule_hits {
        let evidence = format!("Contains '{}'", needle);
        report(rule.id, rule.name, rule.category, rule.severity, rule.mitre, hash(), evidence);
    }
    if let Some(first) = custom_hits.first() {
        let evidence = match custom_hits.len() {
            1 => format!("Contains '{}'", first.label),
            n => format!("Contains '{}' and {} more loaded pattern(s)", first.label, n - 1),
        };
        report("IOC-STR", "Custom pattern", "Custom IOC", Severity::High, "T1027", hash(), evidence);
    }

    let extension = extension_lower(path);
    let is_binary = matches!(extension.as_str(), "exe" | "dll" | "sys" | "scr" | "ocx" | "cpl");
    if is_binary || extension == "ps1" {
        if let Some(offset) = detect_embedded_pe_offset(&data) {
            let evidence = format!("Second DOS stub at offset 0x{:X}", offset);
            report("AEG-PE2", "Embedded executable", "Dropper / Packer", Severity::Medium, "T1027.009", hash(), evidence);
        } else if is_binary && data.len() >= 16 * 1024 {
            let entropy = shannon_entropy(&data);
            if entropy >= 7.65 {
                let evidence = format!("Entropy {:.2} bits per byte; packed or encrypted", entropy);
                report("AEG-ENT", "Very high entropy", "Obfuscation", Severity::Medium, "T1027.002", hash(), evidence);
            }
        }
    }
    Some(hits)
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

#[cfg(test)]
mod tests {
    use super::*;

    fn utf16(text: &str) -> Vec<u8> {
        text.encode_utf16().flat_map(u16::to_le_bytes).collect()
    }

    fn rule_ids(data: &[u8]) -> Vec<&'static str> {
        match_rules_on_bytes(data).into_iter().map(|(rule, _)| rule.id).collect()
    }

    #[test]
    fn finds_ascii_and_utf16_in_any_case() {
        assert_eq!(rule_ids(b"xx VSSADMIN Delete Shadows /all"), ["AEG-001"]);
        assert_eq!(rule_ids(&utf16("[Ref].Assembly.GetType('AmsiUtils')")), ["AEG-003"]);
        // Every needle of an "all" rule is required
        assert!(rule_ids(b"VirtualAllocEx WriteProcessMemory").is_empty());
        assert_eq!(rule_ids(b"VirtualAllocEx WriteProcessMemory CreateRemoteThread"), ["AEG-005"]);
    }

    #[test]
    fn reads_plain_ioc_lists() {
        let sha = "BA7816BF8F01CFEA414140DE5DAE2223B00361A396177A9CB410FF61F20015AD";
        let set = CustomIocSet::parse(&format!(
            "# feed\n{sha},Emotet,2026-01-02\n900150983cd24fb0d6963f7d28e17f72\nevil.example.com\nabc\n"
        ));
        assert!(set.sha256_hashes.contains(&sha.to_ascii_lowercase()));
        assert_eq!(set.patterns, [Pattern::text("evil.example.com")]);
        assert_eq!(set.unsupported, 2); // the MD5 and the three-letter pattern
    }

    #[test]
    fn reads_strings_from_yara_rules() {
        let set = CustomIocSet::parse(
            r#"rule Demo : trojan
{
    meta:
        author = "someone"
    strings:
        $a = "Evil\\Path \"x\"" ascii wide
        $b = { 4D 5A 90 00
               03 00 }
        $c = { 4D ?? 90 }
        $d = /ev[il]+/
    condition:
        any of them
}"#,
        );
        let labels: Vec<&str> = set.patterns.iter().map(|p| p.label.as_str()).collect();
        assert_eq!(labels, [r#"Evil\Path "x""#, "{ 4D5A90000300 }"]);
        assert_eq!(set.unsupported, 2);

        let hits = |data: &[u8]| match_all(data, &set.patterns).1.len();
        assert_eq!(hits(br#"..evil\path "X".."#), 1);
        assert_eq!(hits(&[0, 0x4D, 0x5A, 0x90, 0, 3, 0]), 1);
        assert_eq!(hits(b"rule Demo strings: condition: any of them"), 0);
    }

    #[test]
    fn a_deep_folder_does_not_end_the_scan() {
        let root = std::env::temp_dir().join(format!("aegis_scan_{}", std::process::id()));
        let deep = root.join(r"a\b\c\d\e\f\g");
        fs::create_dir_all(&deep).unwrap();
        fs::create_dir_all(root.join("target")).unwrap();
        let bad = "vssadmin delete shadows";
        fs::write(deep.join("deep.bat"), bad).unwrap();
        fs::write(root.join("top.bat"), bad).unwrap();
        fs::write(root.join(r"target\hidden.ps1"), utf16(bad)).unwrap();
        // Past the first 4 MB
        let mut big = vec![b' '; 5 * 1024 * 1024];
        big.extend(bad.bytes());
        fs::write(root.join("big.cmd"), big).unwrap();

        let summary = scan_paths_for_iocs(&[root.clone()], "test".into(), &CustomIocSet::default());
        fs::remove_dir_all(&root).unwrap();
        let mut names: Vec<&str> = summary.hits.iter().map(|h| h.file_name.as_str()).collect();
        names.sort_unstable();
        assert_eq!(names, ["big.cmd", "deep.bat", "hidden.ps1", "top.bat"]);
        assert_eq!((summary.files_scanned, summary.files_skipped), (4, 0));
    }
}
