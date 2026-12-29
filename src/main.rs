#![windows_subsystem = "windows"]

mod app;
mod artifacts;
mod cmdline;
mod crypto;
mod diff;
mod evtlog;
mod gfx;
mod memhunt;
mod pe;
mod redact;
mod rules;
mod theme;
mod triage;
mod win32;

use std::ptr::{null, null_mut};

use app::{wnd_proc, LaunchConfig, ViewTab};
use gfx::GdiPlusGuard;
use win32::{
    enable_per_monitor_dpi, get_system_dpi, to_wide, AttachConsole, CoInitializeEx, CoUninitialize,
    CreateWindowExW, DispatchMessageW, GetMessageW, GetModuleHandleW, GetSystemMetrics,
    LoadCursorW, LoadIconW, RegisterClassExW, ShowWindow, TranslateMessage, UpdateWindow,
    CS_DBLCLKS, CS_HREDRAW, CS_VREDRAW, IDC_ARROW, MSG, SM_CXSCREEN, SM_CYSCREEN, SW_SHOW,
    WNDCLASSEXW, WS_CLIPCHILDREN, WS_EX_ACCEPTFILES, WS_EX_APPWINDOW, WS_OVERLAPPEDWINDOW,
    WS_VISIBLE,
};

const ATTACH_PARENT_PROCESS: u32 = u32::MAX;

struct CliArgs {
    launch: LaunchConfig,
    headless_export: Option<String>,
    diff_baseline: Option<String>,
}

fn parse_args() -> CliArgs {
    let mut cfg = LaunchConfig::default();
    let mut headless_export = None;
    let mut diff_baseline = None;
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--tab" | "-t" => {
                if let Some(val) = args.next() {
                    if let Some(tab) = ViewTab::from_str_opt(&val) {
                        cfg.initial_tab = tab;
                    }
                }
            }
            "--inspect" | "-i" => {
                if let Some(val) = args.next() {
                    cfg.inspect_pe_path = Some(val);
                    cfg.initial_tab = ViewTab::PeForensics;
                }
            }
            "--scan-ioc" => {
                if let Some(val) = args.next() {
                    cfg.scan_ioc_path = Some(val);
                    cfg.initial_tab = ViewTab::IocScanner;
                }
            }
            "--export-json" | "--export" => {
                if let Some(val) = args.next() {
                    headless_export = Some(val);
                }
            }
            "--diff" => {
                if let Some(val) = args.next() {
                    diff_baseline = Some(val);
                }
            }
            "--screenshot" => {
                if let Some(val) = args.next() {
                    cfg.screenshot_path = Some(val);
                }
            }
            "--redact" => {
                cfg.redact = true;
            }
            _ => {}
        }
    }
    CliArgs {
        launch: cfg,
        headless_export,
        diff_baseline,
    }
}

fn main() {
    let cli = parse_args();

    // Baseline diff mode: compare live host triage against a saved golden JSON snapshot
    if let Some(base_path) = cli.diff_baseline {
        let out_path = cli
            .headless_export
            .unwrap_or_else(|| String::from("aegistriage_diff.json"));
        let base_json = match std::fs::read_to_string(&base_path) {
            Ok(s) => s,
            Err(e) => {
                unsafe { AttachConsole(ATTACH_PARENT_PROCESS); }
                eprintln!("AegisTriage: cannot read baseline {}: {}", base_path, e);
                std::process::exit(1);
            }
        };
        let mut rep = triage::run_full_triage();
        if cli.launch.redact {
            rep.redact_pii();
        }
        let delta = match diff::BaselineDiff::compute(&base_path, &base_json, &rep) {
            Ok(d) => d,
            Err(e) => {
                unsafe { AttachConsole(ATTACH_PARENT_PROCESS); }
                eprintln!("AegisTriage: invalid baseline {}: {}", base_path, e);
                std::process::exit(1);
            }
        };
        if let Err(e) = delta.export(&out_path) {
            unsafe { AttachConsole(ATTACH_PARENT_PROCESS); }
            eprintln!("AegisTriage: cannot write {}: {}", out_path, e);
            std::process::exit(1);
        }
        return;
    }

    // No window: write the report and exit. The exit code says whether that worked.
    if let Some(out_path) = cli.headless_export {
        let mut rep = triage::run_full_triage();
        if cli.launch.redact {
            rep.redact_pii();
        }
        if let Err(e) = rep.export_report(&out_path) {
            // A GUI program starts without a console; borrow the caller's to say what went wrong
            unsafe {
                AttachConsole(ATTACH_PARENT_PROCESS);
            }
            eprintln!("AegisTriage: cannot write {}: {}", out_path, e);
            std::process::exit(1);
        }
        return;
    }

    enable_per_monitor_dpi();
    unsafe {
        CoInitializeEx(null_mut(), 0x2);
    }

    let _gdip = match GdiPlusGuard::init() {
        Some(g) => g,
        None => {
            unsafe { CoUninitialize(); }
            return;
        }
    };

    let hinstance = unsafe { GetModuleHandleW(null()) };
    let class_name = to_wide("AegisTriageMainWindowClass");
    let title = to_wide("AegisTriage");

    let app_icon = unsafe { LoadIconW(hinstance, 1 as *const u16) };
    let wc = WNDCLASSEXW {
        cbSize: std::mem::size_of::<WNDCLASSEXW>() as u32,
        style: CS_HREDRAW | CS_VREDRAW | CS_DBLCLKS,
        lpfnWndProc: Some(wnd_proc),
        cbClsExtra: 0,
        cbWndExtra: 0,
        hInstance: hinstance,
        hIcon: app_icon,
        hCursor: unsafe { LoadCursorW(null_mut(), IDC_ARROW) },
        hbrBackground: null_mut(),
        lpszMenuName: null(),
        lpszClassName: class_name.as_ptr(),
        hIconSm: app_icon,
    };

    if unsafe { RegisterClassExW(&wc) } == 0 {
        unsafe { CoUninitialize(); }
        return;
    }

    let scr_w = unsafe { GetSystemMetrics(SM_CXSCREEN) }.max(1024);
    let scr_h = unsafe { GetSystemMetrics(SM_CYSCREEN) }.max(700);
    let dpi_hint = get_system_dpi() as f32 / 96.0;
    let win_w = ((1420.0 * dpi_hint).round() as i32).min((scr_w as f32 * 0.93) as i32);
    let win_h = ((880.0 * dpi_hint).round() as i32).min((scr_h as f32 * 0.91) as i32);
    let pos_x = ((scr_w - win_w) / 2).max(0);
    let pos_y = ((scr_h - win_h) / 2).max(0);

    let cfg_ptr = Box::into_raw(Box::new(cli.launch)) as *mut std::ffi::c_void;
    let hwnd = unsafe {
        CreateWindowExW(
            WS_EX_APPWINDOW | WS_EX_ACCEPTFILES,
            class_name.as_ptr(),
            title.as_ptr(),
            WS_OVERLAPPEDWINDOW | WS_CLIPCHILDREN | WS_VISIBLE,
            pos_x,
            pos_y,
            win_w,
            win_h,
            null_mut(),
            null_mut(),
            hinstance,
            cfg_ptr,
        )
    };

    if hwnd.is_null() {
        unsafe {
            CoUninitialize();
        }
        return;
    }

    unsafe {
        ShowWindow(hwnd, SW_SHOW);
        UpdateWindow(hwnd);

        let mut msg: MSG = std::mem::zeroed();
        while GetMessageW(&mut msg, null_mut(), 0, 0) > 0 {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
        CoUninitialize();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use artifacts::classify_suspicious_pipe;
    use crypto::{md5_bytes, sha256_bytes, shannon_entropy, verify_authenticode, TrustStatus};
    use evtlog::{analyze_event_xml, decode_xml_entities};
    use pe::{analyze_pe_file, classify_sensitive_api};
    use rules::{detect_embedded_pe_offset, match_rules_on_bytes};
    use triage::{run_full_triage, Severity};

    #[test]
    fn test_cng_sha256_and_md5_nist_vectors() {
        assert_eq!(
            sha256_bytes(b"").as_deref(),
            Some("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855")
        );
        assert_eq!(
            sha256_bytes(b"abc").as_deref(),
            Some("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")
        );
        assert_eq!(
            md5_bytes(b"abc").as_deref(),
            Some("900150983cd24fb0d6963f7d28e17f72")
        );
    }

    #[test]
    fn test_shannon_entropy_bounds() {
        assert!(shannon_entropy(&vec![0x41u8; 4096]) < 0.001);
        let full: Vec<u8> = (0..=255u8).cycle().take(4096).collect();
        assert!((shannon_entropy(&full) - 8.0).abs() < 0.01);
    }

    #[test]
    fn test_win32_security_abi_sizes_x64() {
        assert_eq!(std::mem::size_of::<win32::WINTRUST_FILE_INFO>(), 32);
        assert_eq!(std::mem::size_of::<win32::WINTRUST_DATA>(), 88);
        assert_eq!(std::mem::size_of::<win32::MEMORY_BASIC_INFORMATION>(), 48);
        assert_eq!(std::mem::size_of::<win32::MODULEENTRY32W>(), 1080);
        assert_eq!(std::mem::size_of::<win32::WIN32_FIND_STREAM_DATA>(), 600);
    }

    #[test]
    fn test_authenticode_catalog_and_pe_forensics() {
        let cmd_path = r"C:\Windows\System32\cmd.exe";
        let sig = verify_authenticode(cmd_path);
        assert_eq!(sig.status, TrustStatus::Verified);
        let pe = analyze_pe_file(cmd_path);
        assert!(pe.is_valid_pe);
        assert_eq!(pe.arch, "x64 (AMD64)");
        assert!(pe.has_aslr && pe.has_dep);
        assert_eq!(pe.sha256.len(), 64);
        assert_eq!(pe.imphash.len(), 32);
        assert!(!pe.compile_utc.is_empty());
    }

    #[test]
    fn test_suspicious_parent_child_lineage() {
        let hit = triage::detect_suspicious_lineage("WINWORD.EXE", "powershell.exe").unwrap();
        assert_eq!(hit.0, Severity::Critical);
        assert_eq!(hit.1, "T1566.001");
        let web = triage::detect_suspicious_lineage("w3wp.exe", "cmd.exe").unwrap();
        assert_eq!(web.0, Severity::Critical);
        assert_eq!(web.1, "T1505.003");
        assert!(triage::detect_suspicious_lineage("explorer.exe", "cmd.exe").is_none());
    }

    #[test]
    fn test_event_xml_threat_parser() {
        let xml_clear = "<Event><System><EventID>1102</EventID><TimeCreated SystemTime='2026-12-29T15:00:00.000Z'/></System></Event>";
        let a = analyze_event_xml("Security", xml_clear).expect("1102 alert");
        assert_eq!(a.severity, Severity::Critical);
        assert_eq!(a.mitre, "T1070.001");

        assert_eq!(decode_xml_entities("a &amp;quot; &lt;b&gt; &#x41;&#66; &bogus; &"), "a &quot; <b> AB &bogus; &");

        let xml_ps = "<Event><System><EventID>4104</EventID><TimeCreated SystemTime='2026-12-29T15:01:00.000Z'/></System><EventData><Data Name='ScriptBlockText'>[Ref].Assembly.GetType('System.Management.Automation.AmsiUtils')</Data></EventData></Event>";
        let a2 = analyze_event_xml("PowerShell", xml_ps).expect("4104 alert");
        assert_eq!(a2.severity, Severity::Critical);
        assert_eq!(a2.mitre, "T1059.001");
    }

    #[test]
    fn test_named_pipe_c2_signatures() {
        assert_eq!(classify_suspicious_pipe("MSSE-4182-server").map(|x| x.0), Some(Severity::Critical));
        assert_eq!(classify_suspicious_pipe("postex_91a2").map(|x| x.0), Some(Severity::Critical));
        assert_eq!(classify_suspicious_pipe("PSEXESVC").map(|x| x.0), Some(Severity::High));
        assert_eq!(classify_suspicious_pipe("chrome.sync.1234"), None);
    }

    #[test]
    fn test_yara_lite_rules_and_embedded_pe() {
        let ransom = b"cmd.exe /c vssadmin delete shadows /all /quiet";
        let hits = match_rules_on_bytes(ransom);
        assert!(hits.iter().any(|(r, _)| r.id == "AEG-001"));

        let creds = b"invoke sekurlsa::logonpasswords full";
        let hits2 = match_rules_on_bytes(creds);
        assert!(hits2.iter().any(|(r, _)| r.id == "AEG-002"));

        let mut polyglot = Vec::new();
        polyglot.extend_from_slice(b"MZ...This program cannot be run in DOS mode...");
        polyglot.extend_from_slice(&[0u8; 128]);
        polyglot.extend_from_slice(b"MZ...This program cannot be run in DOS mode...");
        assert!(detect_embedded_pe_offset(&polyglot).is_some());
    }

    #[test]
    fn test_sensitive_apis() {
        assert_eq!(classify_sensitive_api("VirtualAllocEx"), Some(("Process Injection", "HIGH")));
    }

    #[test]
    fn test_live_triage_end_to_end() {
        let rep = run_full_triage();
        assert_eq!(rep.posture_checks.len(), 12);
        assert!(rep.posture_score <= 100);
        assert!(!rep.processes.is_empty());
        assert!(!rep.persistence.is_empty());
        assert!(!rep.artifacts.is_empty());
    }
}
