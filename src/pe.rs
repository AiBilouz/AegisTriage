use std::collections::HashSet;
use std::fs;
use std::path::Path;

use crate::crypto::{hash_file_sha256_md5, shannon_entropy, verify_authenticode, SignatureInfo, TrustStatus};

#[derive(Clone, Debug)]
pub struct PeSectionInfo {
    pub name: String,
    pub virtual_addr: u32,
    pub virtual_size: u32,
    pub raw_offset: u32,
    pub raw_size: u32,
    pub entropy: f32,
    pub readable: bool,
    pub writable: bool,
    pub executable: bool,
    pub is_rwx: bool,
    pub is_high_entropy: bool,
}

impl PeSectionInfo {
    pub fn perm_string(&self) -> String {
        format!(
            "{}{}{}",
            if self.readable { 'R' } else { '-' },
            if self.writable { 'W' } else { '-' },
            if self.executable { 'X' } else { '-' }
        )
    }
}

#[derive(Clone, Debug)]
pub struct FlaggedImport {
    pub dll: String,
    pub api: String,
    pub capability: &'static str,
    pub severity: &'static str, // "HIGH" | "MEDIUM" | "INFO"
}

#[derive(Clone, Debug)]
#[allow(dead_code)]
pub struct PeReport {
    pub file_path: String,
    pub file_name: String,
    pub file_size: u64,
    pub sha256: String,
    pub md5: String,
    pub overall_entropy: f32,
    pub signature: SignatureInfo,
    pub is_valid_pe: bool,
    pub error_note: Option<String>,
    pub arch: &'static str,
    pub subsystem: &'static str,
    pub is_dll: bool,
    pub entry_point_rva: u32,
    pub compile_timestamp: u32,
    pub has_aslr: bool,
    pub has_high_entropy_va: bool,
    pub has_dep: bool,
    pub has_cfg: bool,
    pub has_force_integrity: bool,
    pub has_no_seh: bool,
    pub has_embedded_sig_dir: bool,
    pub overlay_bytes: u64,
    pub overlay_entropy: f32,
    pub rule_hits: Vec<String>,
    pub sections: Vec<PeSectionInfo>,
    pub imported_dll_count: usize,
    pub imported_api_count: usize,
    pub flagged_imports: Vec<FlaggedImport>,
    pub ioc_urls: Vec<String>,
    pub ioc_ips: Vec<String>,
    pub ioc_reg_paths: Vec<String>,
    pub ioc_commands: Vec<String>,
    pub risk_notes: Vec<String>,
}

/// Runs full static PE/COFF forensic analysis, CNG hashing, Authenticode check, entropy, imports & IOC scan.
pub fn analyze_pe_file(path: &str) -> PeReport {
    let file_name = Path::new(path)
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| path.to_string());

    let meta_size = fs::metadata(path).map(|m| m.len()).unwrap_or(0);
    let (sha256, md5) = hash_file_sha256_md5(path)
        .unwrap_or_else(|| (String::from("(unreadable)"), String::from("(unreadable)")));
    let signature = verify_authenticode(path);

    // Cap full memory read to 64 MB for static parsing so huge installers never exhaust memory
    let data = match fs::File::open(path) {
        Ok(mut f) => {
            use std::io::Read;
            let cap = (meta_size as usize).min(64 * 1024 * 1024);
            let mut buf = Vec::with_capacity(cap.min(4 * 1024 * 1024));
            let _ = (&mut f).take(cap as u64).read_to_end(&mut buf);
            buf
        }
        Err(e) => {
            return empty_report(
                path,
                &file_name,
                meta_size,
                sha256,
                md5,
                signature,
                Some(format!("Unable to open file: {}", e)),
            );
        }
    };

    let mut report = parse_pe_bytes(path, &file_name, meta_size, &data, sha256, md5, signature);
    finalize_risk_notes(&mut report);
    report
}

/// Pure-byte PE parser (also directly unit-testable on synthetic PE fixtures).
pub fn parse_pe_bytes(
    file_path: &str,
    file_name: &str,
    file_size: u64,
    data: &[u8],
    sha256: String,
    md5: String,
    signature: SignatureInfo,
) -> PeReport {
    let overall_entropy = shannon_entropy(&data[..data.len().min(4 * 1024 * 1024)]);

    if data.len() < 64 || &data[0..2] != b"MZ" {
        let mut r = empty_report(
            file_path,
            file_name,
            file_size,
            sha256,
            md5,
            signature,
            Some("Not a Windows MZ/PE binary".to_string()),
        );
        r.overall_entropy = overall_entropy;
        extract_string_iocs(&data[..data.len().min(4 * 1024 * 1024)], &mut r);
        return r;
    }

    let pe_off = read_u32(data, 0x3C).unwrap_or(0) as usize;
    if pe_off + 24 > data.len() || &data[pe_off..pe_off + 4] != b"PE\0\0" {
        let mut r = empty_report(
            file_path,
            file_name,
            file_size,
            sha256,
            md5,
            signature,
            Some("Invalid NT PE signature".to_string()),
        );
        r.overall_entropy = overall_entropy;
        return r;
    }

    let coff_off = pe_off + 4;
    let machine = read_u16(data, coff_off).unwrap_or(0);
    let num_sections = read_u16(data, coff_off + 2).unwrap_or(0) as usize;
    let compile_ts = read_u32(data, coff_off + 4).unwrap_or(0);
    let opt_size = read_u16(data, coff_off + 16).unwrap_or(0) as usize;
    let coff_chars = read_u16(data, coff_off + 18).unwrap_or(0);

    let arch = match machine {
        0x8664 => "x64 (AMD64)",
        0x014C => "x86 (i386)",
        0xAA64 => "ARM64",
        0x01C4 => "ARM Thumb-2",
        _ => "Unknown Arch",
    };
    let is_dll = (coff_chars & 0x2000) != 0;

    let opt_off = coff_off + 20;
    let opt_magic = read_u16(data, opt_off).unwrap_or(0);
    let is_pe32_plus = opt_magic == 0x20B;
    let entry_point_rva = read_u32(data, opt_off + 16).unwrap_or(0);
    let subsystem_code = read_u16(data, opt_off + 68).unwrap_or(0);
    let dll_chars = read_u16(data, opt_off + 70).unwrap_or(0);

    let subsystem = match subsystem_code {
        1 => "Native / Driver",
        2 => "Windows GUI",
        3 => "Windows Console",
        10..=13 => "EFI",
        _ => "Other",
    };

    let has_high_entropy_va = (dll_chars & 0x0020) != 0;
    let has_aslr = (dll_chars & 0x0040) != 0;
    let has_force_integrity = (dll_chars & 0x0080) != 0;
    let has_dep = (dll_chars & 0x0100) != 0;
    let has_no_seh = (dll_chars & 0x0400) != 0;
    let has_cfg = (dll_chars & 0x4000) != 0;

    let dd_off = if is_pe32_plus { opt_off + 112 } else { opt_off + 96 };
    let num_rva = read_u32(data, dd_off.saturating_sub(4)).unwrap_or(0) as usize;
    let import_rva = if num_rva > 1 {
        read_u32(data, dd_off + 8).unwrap_or(0)
    } else {
        0
    };
    let sig_dir_size = if num_rva > 4 {
        read_u32(data, dd_off + 36).unwrap_or(0)
    } else {
        0
    };

    // Parse Section Table
    let sec_table_off = opt_off + opt_size;
    let mut sections = Vec::with_capacity(num_sections.min(64));
    for i in 0..num_sections.min(64) {
        let so = sec_table_off + i * 40;
        if so + 40 > data.len() {
            break;
        }
        let raw_name = &data[so..so + 8];
        let name_end = raw_name.iter().position(|&b| b == 0).unwrap_or(8);
        let name = String::from_utf8_lossy(&raw_name[..name_end]).into_owned();
        let virtual_size = read_u32(data, so + 8).unwrap_or(0);
        let virtual_addr = read_u32(data, so + 12).unwrap_or(0);
        let raw_size = read_u32(data, so + 16).unwrap_or(0);
        let raw_offset = read_u32(data, so + 20).unwrap_or(0);
        let schars = read_u32(data, so + 36).unwrap_or(0);

        let readable = (schars & 0x4000_0000) != 0;
        let writable = (schars & 0x8000_0000) != 0;
        let executable = (schars & 0x2000_0000) != 0;
        let is_rwx = writable && executable;

        let entropy = if raw_size > 0 && (raw_offset as usize) < data.len() {
            let end = (raw_offset as usize).saturating_add(raw_size as usize).min(data.len());
            shannon_entropy(&data[raw_offset as usize..end])
        } else {
            0.0
        };

        sections.push(PeSectionInfo {
            name,
            virtual_addr,
            virtual_size,
            raw_offset,
            raw_size,
            entropy,
            readable,
            writable,
            executable,
            is_rwx,
            is_high_entropy: entropy >= 7.20 && raw_size >= 4096,
        });
    }

    // Parse Import Directory Table
    let (imported_dll_count, imported_api_count, flagged_imports) =
        parse_imports(data, &sections, import_rva, is_pe32_plus);

    // Compute PE Overlay (appended data after last raw section, excluding Authenticode cert directory)
    let max_sec_end = sections
        .iter()
        .map(|s| (s.raw_offset as u64).saturating_add(s.raw_size as u64))
        .max()
        .unwrap_or(0);
    let cert_adj = if sig_dir_size > 0 { sig_dir_size as u64 } else { 0 };
    let overlay_bytes = file_size.saturating_sub(max_sec_end).saturating_sub(cert_adj);
    let overlay_entropy = if overlay_bytes > 256 && (max_sec_end as usize) < data.len() {
        let ov_end = (max_sec_end as usize)
            .saturating_add((overlay_bytes as usize).min(2 * 1024 * 1024))
            .min(data.len());
        shannon_entropy(&data[max_sec_end as usize..ov_end])
    } else {
        0.0
    };

    let rule_hits: Vec<String> = crate::rules::match_rules_on_bytes(&data[..data.len().min(4 * 1024 * 1024)])
        .into_iter()
        .map(|(r, ev)| format!("{} ({}): {}", r.id, r.mitre, ev))
        .collect();

    let mut report = PeReport {
        file_path: file_path.to_string(),
        file_name: file_name.to_string(),
        file_size,
        sha256,
        md5,
        overall_entropy,
        signature,
        is_valid_pe: true,
        error_note: None,
        arch,
        subsystem,
        is_dll,
        entry_point_rva,
        compile_timestamp: compile_ts,
        has_aslr,
        has_high_entropy_va,
        has_dep,
        has_cfg,
        has_force_integrity,
        has_no_seh,
        has_embedded_sig_dir: sig_dir_size > 0,
        overlay_bytes,
        overlay_entropy,
        rule_hits,
        sections,
        imported_dll_count,
        imported_api_count,
        flagged_imports,
        ioc_urls: Vec::new(),
        ioc_ips: Vec::new(),
        ioc_reg_paths: Vec::new(),
        ioc_commands: Vec::new(),
        risk_notes: Vec::new(),
    };

    extract_string_iocs(&data[..data.len().min(6 * 1024 * 1024)], &mut report);
    report
}

fn rva_to_offset(sections: &[PeSectionInfo], rva: u32) -> Option<usize> {
    for s in sections {
        let span = s.virtual_size.max(s.raw_size);
        if rva >= s.virtual_addr && rva < s.virtual_addr.saturating_add(span) {
            let delta = rva - s.virtual_addr;
            if delta < s.raw_size {
                return Some((s.raw_offset + delta) as usize);
            }
        }
    }
    None
}

fn parse_imports(
    data: &[u8],
    sections: &[PeSectionInfo],
    import_rva: u32,
    is_pe32_plus: bool,
) -> (usize, usize, Vec<FlaggedImport>) {
    let mut dll_count = 0usize;
    let mut api_count = 0usize;
    let mut flagged = Vec::new();
    let mut seen_flagged: HashSet<String> = HashSet::new();

    if import_rva == 0 {
        return (0, 0, flagged);
    }
    let Some(mut desc_off) = rva_to_offset(sections, import_rva) else {
        return (0, 0, flagged);
    };

    for _ in 0..256 {
        if desc_off + 20 > data.len() {
            break;
        }
        let orig_first_thunk = read_u32(data, desc_off).unwrap_or(0);
        let name_rva = read_u32(data, desc_off + 12).unwrap_or(0);
        let first_thunk = read_u32(data, desc_off + 16).unwrap_or(0);
        if orig_first_thunk == 0 && name_rva == 0 && first_thunk == 0 {
            break;
        }
        desc_off += 20;

        let dll_name = rva_to_offset(sections, name_rva)
            .and_then(|o| read_cstr(data, o, 128))
            .unwrap_or_default();
        if dll_name.is_empty() {
            continue;
        }
        dll_count += 1;

        let thunk_rva = if orig_first_thunk != 0 {
            orig_first_thunk
        } else {
            first_thunk
        };
        let Some(mut t_off) = rva_to_offset(sections, thunk_rva) else {
            continue;
        };

        let step = if is_pe32_plus { 8 } else { 4 };
        for _ in 0..2048 {
            if t_off + step > data.len() {
                break;
            }
            let val = if is_pe32_plus {
                read_u64(data, t_off).unwrap_or(0)
            } else {
                read_u32(data, t_off).unwrap_or(0) as u64
            };
            t_off += step;
            if val == 0 {
                break;
            }
            api_count += 1;

            let is_ordinal = if is_pe32_plus {
                (val & (1u64 << 63)) != 0
            } else {
                (val & (1u64 << 31)) != 0
            };
            if is_ordinal {
                continue;
            }
            let hint_rva = (val & 0x7FFF_FFFF) as u32;
            if let Some(h_off) = rva_to_offset(sections, hint_rva) {
                if let Some(api_name) = read_cstr(data, h_off + 2, 128) {
                    if let Some((cap, sev)) = classify_sensitive_api(&api_name) {
                        if seen_flagged.insert(api_name.clone()) {
                            flagged.push(FlaggedImport {
                                dll: dll_name.clone(),
                                api: api_name,
                                capability: cap,
                                severity: sev,
                            });
                        }
                    }
                }
            }
        }
    }

    flagged.sort_unstable_by(|a, b| {
        sev_rank(a.severity)
            .cmp(&sev_rank(b.severity))
            .then_with(|| a.capability.cmp(b.capability))
            .then_with(|| a.api.cmp(&b.api))
    });

    (dll_count, api_count, flagged)
}

fn sev_rank(s: &str) -> u8 {
    match s {
        "HIGH" => 0,
        "MEDIUM" => 1,
        _ => 2,
    }
}

/// Identifies security-sensitive Win32 APIs commonly audited during malware triage & white-hat review.
pub fn classify_sensitive_api(api: &str) -> Option<(&'static str, &'static str)> {
    let base = api.trim_end_matches(&['A', 'W'][..]);
    match base {
        // Process Injection / Hollowing / Remote Memory
        "VirtualAllocEx" | "WriteProcessMemory" | "CreateRemoteThread" | "CreateRemoteThreadEx"
        | "NtUnmapViewOfSection" | "ZwUnmapViewOfSection" | "QueueUserAPC" | "SetThreadContext"
        | "RtlCreateUserThread" | "NtCreateThreadEx" | "NtWriteVirtualMemory" => {
            Some(("Process Injection", "HIGH"))
        }
        // Credential / Token / Memory Dumping
        "MiniDumpWriteDump" | "LsaEnumerateLogonSessions" | "CredEnumerate" | "SamConnect"
        | "AdjustTokenPrivileges" | "ImpersonateLoggedOnUser" | "DuplicateTokenEx" => {
            Some(("Privilege / Creds", "HIGH"))
        }
        // Defense Evasion / Anti-Debug / Hook
        "AmsiScanBuffer" | "EtwEventWrite" | "SetWindowsHookEx" | "IsDebuggerPresent"
        | "CheckRemoteDebuggerPresent" | "VirtualProtect" | "VirtualProtectEx"
        | "NtSetInformationThread" => Some(("Evasion / Memory", "MEDIUM")),
        // Network / Downloader / C2
        "URLDownloadToFile" | "InternetOpen" | "InternetOpenUrl" | "InternetConnect"
        | "HttpOpenRequest" | "WinHttpOpen" | "WinHttpConnect" | "WSAStartup" | "connect" => {
            Some(("Network / HTTP", "INFO"))
        }
        // Persistence / Execution
        "CreateService" | "StartService" | "ChangeServiceConfig" | "RegSetValueEx"
        | "ShellExecute" | "ShellExecuteEx" | "WinExec" | "CreateProcess" => {
            Some(("Exec / Persist", "INFO"))
        }
        _ => None,
    }
}

fn extract_string_iocs(data: &[u8], report: &mut PeReport) {
    let mut urls: HashSet<String> = HashSet::new();
    let mut ips: HashSet<String> = HashSet::new();
    let mut regs: HashSet<String> = HashSet::new();
    let mut cmds: HashSet<String> = HashSet::new();

    let mut i = 0usize;
    let n = data.len();
    while i < n {
        if is_printable_ascii(data[i]) {
            let start = i;
            while i < n && is_printable_ascii(data[i]) && (i - start) < 220 {
                i += 1;
            }
            if i - start >= 7 {
                if let Ok(s) = std::str::from_utf8(&data[start..i]) {
                    let trimmed = s.trim();
                    let low = trimmed.to_ascii_lowercase();

                    if (low.starts_with("http://") || low.starts_with("https://"))
                        && trimmed.len() >= 12
                        && urls.len() < 20
                    {
                        let clean: String = trimmed
                            .chars()
                            .take_while(|c| !c.is_whitespace() && *c != '"' && *c != '\'' && *c != '<' && *c != '>')
                            .collect();
                        if clean.len() >= 12 && !clean.contains("schemas.microsoft.com") && !clean.contains("www.w3.org") {
                            urls.insert(clean);
                        }
                    } else if (low.contains("currentversion\\run")
                        || low.contains("currentcontrolset\\services")
                        || low.contains("image file execution options")
                        || low.contains("windows defender\\exclusions"))
                        && regs.len() < 15
                    {
                        regs.insert(trimmed.to_string());
                    } else if (low.contains("powershell")
                        || low.contains("cmd.exe /c")
                        || low.contains("vssadmin")
                        || low.contains("certutil")
                        || low.contains("mshta")
                        || low.contains("schtasks")
                        || low.contains("bcdedit"))
                        && cmds.len() < 15
                    {
                        cmds.insert(trimmed.to_string());
                    } else if ips.len() < 15 {
                        if let Some(ip) = extract_ipv4_token(trimmed) {
                            ips.insert(ip);
                        }
                    }
                }
            }
        } else {
            i += 1;
        }
    }

    report.ioc_urls = urls.into_iter().collect();
    report.ioc_ips = ips.into_iter().collect();
    report.ioc_reg_paths = regs.into_iter().collect();
    report.ioc_commands = cmds.into_iter().collect();
    report.ioc_urls.sort();
    report.ioc_ips.sort();
    report.ioc_reg_paths.sort();
    report.ioc_commands.sort();
}

#[inline]
fn is_printable_ascii(b: u8) -> bool {
    (0x20..=0x7E).contains(&b)
}

fn extract_ipv4_token(s: &str) -> Option<String> {
    // Require the string itself to be a clean IPv4 (avoid matching DLL version strings like 10.0.26100.1)
    let tok = s.trim_matches(|c: char| !c.is_ascii_digit() && c != '.');
    let parts: Vec<&str> = tok.split('.').collect();
    if parts.len() != 4 {
        return None;
    }
    let mut octs = [0u8; 4];
    for (idx, p) in parts.iter().enumerate() {
        if p.is_empty() || p.len() > 3 || (p.len() > 1 && p.starts_with('0')) {
            return None;
        }
        octs[idx] = p.parse::<u8>().ok()?;
    }
    // Filter out non-routable / version-string noise (0.x, 127.x, x.x.0.0 manifest versions, 255.255.255.255)
    if octs[0] == 0
        || octs[0] == 127
        || (octs[2] == 0 && octs[3] == 0)
        || (octs[0] <= 2 && octs[1] == 0)
        || octs == [255, 255, 255, 255]
    {
        return None;
    }
    Some(format!("{}.{}.{}.{}", octs[0], octs[1], octs[2], octs[3]))
}

fn finalize_risk_notes(r: &mut PeReport) {
    if !r.is_valid_pe {
        return;
    }
    match r.signature.status {
        TrustStatus::Untrusted => r.risk_notes.push("CRITICAL: Authenticode signature failed verification or tampered".into()),
        TrustStatus::Unsigned => r.risk_notes.push("WARN: Binary is not Authenticode-signed".into()),
        _ => {}
    }
    if r.sections.iter().any(|s| s.is_rwx) {
        r.risk_notes.push("HIGH: Section with simultaneous Write + Execute (RWX) permissions detected".into());
    }
    if r.sections.iter().any(|s| s.is_high_entropy) {
        r.risk_notes.push("HIGH: High-entropy section (>= 7.20 bits/byte) — possible packing or encryption".into());
    }
    if !r.has_aslr || !r.has_dep {
        r.risk_notes.push("MEDIUM: Missing modern exploit mitigation (ASLR or DEP disabled)".into());
    }
    if r.overlay_bytes > 4096 {
        r.risk_notes.push(format!(
            "WARN: Appended PE Overlay detected ({} KB, entropy {:.2}) — inspect for appended payload/installer",
            r.overlay_bytes / 1024,
            r.overlay_entropy
        ));
    }
    if !r.rule_hits.is_empty() {
        r.risk_notes.push(format!(
            "HIGH: Matched {} DFIR static rule(s): {}",
            r.rule_hits.len(),
            r.rule_hits[0]
        ));
    }
    let high_imp = r.flagged_imports.iter().filter(|i| i.severity == "HIGH").count();
    if high_imp > 0 {
        r.risk_notes.push(format!("INFO: Imports {} high-sensitivity injection/credential Win32 APIs", high_imp));
    }
}

fn empty_report(
    file_path: &str,
    file_name: &str,
    file_size: u64,
    sha256: String,
    md5: String,
    signature: SignatureInfo,
    error_note: Option<String>,
) -> PeReport {
    PeReport {
        file_path: file_path.to_string(),
        file_name: file_name.to_string(),
        file_size,
        sha256,
        md5,
        overall_entropy: 0.0,
        signature,
        is_valid_pe: false,
        error_note,
        arch: "N/A",
        subsystem: "N/A",
        is_dll: false,
        entry_point_rva: 0,
        compile_timestamp: 0,
        has_aslr: false,
        has_high_entropy_va: false,
        has_dep: false,
        has_cfg: false,
        has_force_integrity: false,
        has_no_seh: false,
        has_embedded_sig_dir: false,
        overlay_bytes: 0,
        overlay_entropy: 0.0,
        rule_hits: Vec::new(),
        sections: Vec::new(),
        imported_dll_count: 0,
        imported_api_count: 0,
        flagged_imports: Vec::new(),
        ioc_urls: Vec::new(),
        ioc_ips: Vec::new(),
        ioc_reg_paths: Vec::new(),
        ioc_commands: Vec::new(),
        risk_notes: Vec::new(),
    }
}

#[inline]
fn read_u16(b: &[u8], off: usize) -> Option<u16> {
    let sl = b.get(off..off + 2)?;
    Some(u16::from_le_bytes([sl[0], sl[1]]))
}

#[inline]
fn read_u32(b: &[u8], off: usize) -> Option<u32> {
    let sl = b.get(off..off + 4)?;
    Some(u32::from_le_bytes([sl[0], sl[1], sl[2], sl[3]]))
}

#[inline]
fn read_u64(b: &[u8], off: usize) -> Option<u64> {
    let sl = b.get(off..off + 8)?;
    Some(u64::from_le_bytes([sl[0], sl[1], sl[2], sl[3], sl[4], sl[5], sl[6], sl[7]]))
}

fn read_cstr(b: &[u8], off: usize, max_len: usize) -> Option<String> {
    if off >= b.len() {
        return None;
    }
    let slice = &b[off..b.len().min(off + max_len)];
    let end = slice.iter().position(|&c| c == 0).unwrap_or(slice.len());
    if end == 0 {
        return None;
    }
    Some(String::from_utf8_lossy(&slice[..end]).into_owned())
}
