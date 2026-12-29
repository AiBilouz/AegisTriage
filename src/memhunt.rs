use std::collections::HashMap;
use std::ffi::c_void;

use crate::crypto::{verify_authenticode, SignatureInfo, TrustStatus};
use crate::triage::{is_user_writable_path, Severity};
use crate::win32::{
    CloseHandle, CreateToolhelp32Snapshot, Module32FirstW, Module32NextW, OpenProcess,
    Process32FirstW, Process32NextW, QueryFullProcessImageNameW, VirtualQueryEx,
    INVALID_HANDLE_VALUE, MEMORY_BASIC_INFORMATION, MEM_COMMIT, MEM_PRIVATE, MODULEENTRY32W,
    PAGE_EXECUTE_READWRITE, PAGE_EXECUTE_WRITECOPY, PAGE_GUARD,
    PROCESSENTRY32W, PROCESS_QUERY_INFORMATION, PROCESS_VM_READ, TH32CS_SNAPMODULE,
    TH32CS_SNAPMODULE32, TH32CS_SNAPPROCESS,
};

#[derive(Clone, Debug)]
pub struct MemoryFinding {
    pub kind: &'static str, // "RWX Private" | "Unbacked Exec" | "DLL Sideload" | "User-Space DLL"
    pub severity: Severity,
    pub mitre: &'static str,
    pub pid: u32,
    pub process_name: String,
    pub address: u64,
    pub region_size: u64,
    pub protection: &'static str,
    pub detail_path: String,
    pub signature: TrustStatus,
    pub reason: String,
}

/// Scans accessible live processes for:
/// 1) Private RWX (`MEM_PRIVATE` + `PAGE_EXECUTE_READWRITE`) memory regions (shellcode / reflective loaders, T1055)
/// 2) Loaded DLLs in user-writable directories or unsigned DLLs inside signed host processes (DLL Sideloading, T1574.002)
///
/// Also returns how many processes Windows would not let us open.
pub fn hunt_memory_and_modules(
    sig_cache: &mut HashMap<String, (SignatureInfo, String)>,
) -> (Vec<MemoryFinding>, usize) {
    let mut findings = Vec::with_capacity(64);
    let snap = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
    if snap == INVALID_HANDLE_VALUE || snap.is_null() {
        return (findings, 0);
    }

    let mut pe: PROCESSENTRY32W = unsafe { std::mem::zeroed() };
    pe.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;
    let mut path_buf = [0u16; 512];
    let mut denied = 0usize;

    unsafe {
        if Process32FirstW(snap, &mut pe) != 0 {
            loop {
                let pid = pe.th32ProcessID;
                if pid > 4 {
                    let nlen = pe.szExeFile.iter().position(|&c| c == 0).unwrap_or(pe.szExeFile.len());
                    let proc_name = String::from_utf16_lossy(&pe.szExeFile[..nlen]);
                    let h = OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, 0, pid);
                    if h.is_null() {
                        denied += 1;
                    } else {
                        let mut plen = path_buf.len() as u32;
                        let proc_exe = if QueryFullProcessImageNameW(h, 0, path_buf.as_mut_ptr(), &mut plen) != 0 && plen > 0 {
                            String::from_utf16_lossy(&path_buf[..plen as usize])
                        } else {
                            String::new()
                        };

                        // A. Loaded DLL Module Sideloading Audit + Live JIT/CLR Runtime Module Detection
                        let proc_signed = check_sig_cached(&proc_exe, sig_cache) == TrustStatus::Verified;
                        let jit_mod = scan_process_modules(pid, &proc_name, proc_signed, sig_cache, &mut findings);
                        let jit_reason = jit_mod.or_else(|| {
                            // A file name proves nothing on its own, a signature does
                            if proc_signed && is_known_jit_process(&proc_name, &proc_exe) {
                                Some(proc_name.clone())
                            } else {
                                None
                            }
                        });

                        // B. Virtual Memory RWX / Private Executable Region Audit
                        scan_process_memory(h, pid, &proc_name, &proc_exe, jit_reason.as_deref(), &mut findings);

                        CloseHandle(h);
                    }
                }
                if Process32NextW(snap, &mut pe) == 0 {
                    break;
                }
            }
        }
        CloseHandle(snap);
    }

    findings.sort_unstable_by(|a, b| {
        a.severity
            .cmp(&b.severity)
            .then_with(|| b.region_size.cmp(&a.region_size))
            .then_with(|| a.process_name.cmp(&b.process_name))
    });
    (findings, denied)
}

unsafe fn scan_process_memory(
    h_proc: *mut c_void,
    pid: u32,
    proc_name: &str,
    proc_exe: &str,
    jit_runtime: Option<&str>,
    out: &mut Vec<MemoryFinding>,
) {
    let mut addr: usize = 0;
    let mut mbi = MEMORY_BASIC_INFORMATION::default();
    let mbi_len = std::mem::size_of::<MEMORY_BASIC_INFORMATION>();
    let mut rwx_regions = 0usize;
    let mut rwx_total_bytes = 0u64;
    let mut first_rwx_addr = 0u64;
    let mut regions_walked = 0usize;

    while regions_walked < 1_000_000 {
        regions_walked += 1;
        let ret = VirtualQueryEx(h_proc, addr as *const c_void, &mut mbi, mbi_len);
        if ret == 0 || mbi.RegionSize == 0 {
            break;
        }
        let next = mbi.BaseAddress.saturating_add(mbi.RegionSize);
        if next <= addr {
            break;
        }
        addr = next;

        if mbi.State != MEM_COMMIT || (mbi.Protect & PAGE_GUARD) != 0 {
            continue;
        }

        let base_prot = mbi.Protect & 0xFF;
        let is_rwx = base_prot == PAGE_EXECUTE_READWRITE || base_prot == PAGE_EXECUTE_WRITECOPY;
        if mbi.Type == MEM_PRIVATE && is_rwx {
            rwx_regions += 1;
            rwx_total_bytes = rwx_total_bytes.saturating_add(mbi.RegionSize as u64);
            if first_rwx_addr == 0 {
                first_rwx_addr = mbi.BaseAddress as u64;
            }
        }
    }

    if rwx_regions > 0 {
        let (sev, reason) = if let Some(jit_lbl) = jit_runtime {
            (
                Severity::Low,
                format!(
                    "{} private RWX region(s) ({} KB), expected from a JIT compiler ({})",
                    rwx_regions,
                    rwx_total_bytes / 1024,
                    jit_lbl
                ),
            )
        } else {
            (
                Severity::High,
                format!(
                    "{} private RWX region(s) ({} KB) in a process with no known JIT compiler. Check for injected code",
                    rwx_regions,
                    rwx_total_bytes / 1024
                ),
            )
        };
        out.push(MemoryFinding {
            kind: "RWX Private",
            severity: sev,
            mitre: "T1055",
            pid,
            process_name: proc_name.to_string(),
            address: first_rwx_addr,
            region_size: rwx_total_bytes,
            protection: "RWX",
            detail_path: proc_exe.to_string(),
            signature: TrustStatus::AccessDenied,
            reason,
        });
    }
}

unsafe fn scan_process_modules(
    pid: u32,
    proc_name: &str,
    host_is_signed: bool,
    sig_cache: &mut HashMap<String, (SignatureInfo, String)>,
    out: &mut Vec<MemoryFinding>,
) -> Option<String> {
    let snap = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid);
    if snap == INVALID_HANDLE_VALUE || snap.is_null() {
        return None;
    }

    let mut me: MODULEENTRY32W = std::mem::zeroed();
    me.dwSize = std::mem::size_of::<MODULEENTRY32W>() as u32;
    let mut mod_hits = 0usize;
    let mut jit_module: Option<String> = None;

    if Module32FirstW(snap, &mut me) != 0 {
        loop {
            let plen = me.szExePath.iter().position(|&c| c == 0).unwrap_or(me.szExePath.len());
            let mod_path = String::from_utf16_lossy(&me.szExePath[..plen]);
            let low = mod_path.to_ascii_lowercase();
            let dll_name = low.rsplit('\\').next().unwrap_or(&low);

            // Don't let a renamed DLL in Temp excuse the RWX memory it created
            if jit_module.is_none()
                && is_jit_runtime_dll(dll_name)
                && (!is_user_writable_path(&low)
                    || check_sig_cached(&mod_path, sig_cache) == TrustStatus::Verified)
            {
                jit_module = Some(dll_name.to_string());
            }

            if low.ends_with(".dll") && mod_hits < 5 {
                let in_temp_or_dl = low.contains(r"\temp\")
                    || low.contains(r"\tmp\")
                    || low.contains(r"\downloads\")
                    || low.contains(r"\users\public\");
                let in_appdata = low.contains(r"\appdata\");

                if in_temp_or_dl || in_appdata {
                    let sig = check_sig_cached(&mod_path, sig_cache);
                    if sig != TrustStatus::Verified {
                        let (kind, sev, reason) = if in_temp_or_dl {
                            (
                                "DLL Sideload",
                                Severity::High,
                                format!("Unsigned DLL loaded from high-risk Temp/Downloads/Public path into {}", proc_name),
                            )
                        } else if host_is_signed {
                            (
                                "DLL Sideload",
                                Severity::Medium,
                                format!("Unsigned AppData DLL loaded inside signed process {}", proc_name),
                            )
                        } else {
                            (
                                "User-Space DLL",
                                Severity::Low,
                                format!("Unsigned user-space DLL loaded by {}", proc_name),
                            )
                        };
                        out.push(MemoryFinding {
                            kind,
                            severity: sev,
                            mitre: "T1574.002",
                            pid,
                            process_name: proc_name.to_string(),
                            address: me.modBaseAddr as u64,
                            region_size: me.modBaseSize as u64,
                            protection: "IMG",
                            detail_path: mod_path,
                            signature: sig,
                            reason,
                        });
                        mod_hits += 1;
                    }
                }
            }

            if Module32NextW(snap, &mut me) == 0 {
                break;
            }
        }
    }
    CloseHandle(snap);
    jit_module
}

fn is_jit_runtime_dll(dll_low: &str) -> bool {
    matches!(
        dll_low,
        "clr.dll"
            | "coreclr.dll"
            | "clrjit.dll"
            | "mscoreei.dll"
            | "mscorlib.ni.dll"
            | "jvm.dll"
            | "v8.dll"
            | "libcef.dll"
            | "msedge.dll"
            | "chakra.dll"
            | "jscript9.dll"
            | "xul.dll"
            | "node.dll"
            | "pcre2-8.dll"
            | "libpcre.dll"
            | "php8ts.dll"
            | "php7ts.dll"
            | "php8apache2_4.dll"
    ) || dll_low.starts_with("python3")
        || dll_low.starts_with("mono-2.0")
}

fn check_sig_cached(
    path: &str,
    cache: &mut HashMap<String, (SignatureInfo, String)>,
) -> TrustStatus {
    if path.is_empty() {
        return TrustStatus::AccessDenied;
    }
    let key = path.to_ascii_lowercase();
    if let Some((sig, _)) = cache.get(&key) {
        return sig.status;
    }
    let sig = verify_authenticode(path);
    let status = sig.status;
    cache.insert(key, (sig, String::new()));
    status
}

fn is_known_jit_process(name: &str, path: &str) -> bool {
    let n = name.to_ascii_lowercase();
    let p = path.to_ascii_lowercase();
    matches!(
        n.as_str(),
        "msedge.exe"
            | "chrome.exe"
            | "firefox.exe"
            | "code.exe"
            | "node.exe"
            | "electron.exe"
            | "antigravity.exe"
            | "claude.exe"
            | "dotnet.exe"
            | "powershell.exe"
            | "pwsh.exe"
            | "java.exe"
            | "javaw.exe"
            | "python.exe"
            | "w3wp.exe"
            | "language_server.exe"
    ) || p.contains("microsoft\\edge")
        || p.contains("google\\chrome")
        || p.contains("dotnet")
}
