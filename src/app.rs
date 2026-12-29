use std::path::PathBuf;
use std::ptr::{null, null_mut};
use std::rc::Rc;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Instant;

use crate::artifacts::ArtifactEntry;
use crate::crypto::TrustStatus;
use crate::evtlog::EventAlert;
use crate::gfx::{Canvas, FontCache, Surface};
use crate::memhunt::MemoryFinding;
use crate::pe::{analyze_pe_file, PeReport};
use crate::rules::{
    default_hotspot_paths, scan_paths_for_iocs, CustomIocSet, IocMatch, IocScanSummary,
    BUILTIN_RULES,
};
use crate::theme::{self, dp, with_alpha};
use crate::triage::{run_full_triage, PersistenceEntry, ProcessHuntEntry, Severity, TriageReport};
use crate::win32::{
    apply_dark_window_chrome, browse_for_folder, copy_to_clipboard, extract_dropped_path,
    get_window_dpi, hiword, hiword_wparam, is_key_down, loword, open_binary_dialog,
    open_ioc_file_dialog, open_url, paste_from_clipboard, reveal_in_explorer, save_report_dialog,
    to_wide, AppendMenuW, BeginPaint, ClientToScreen, CreatePopupMenu, DefWindowProcW, DestroyMenu,
    DestroyWindow, DragAcceptFiles, EndPaint, GetClientRect, GetWindowLongPtrW, InvalidateRect,
    KillTimer, LoadCursorW, PostMessageW, PostQuitMessage, ReleaseCapture, SetCapture, SetCursor, SetTimer, SetWindowLongPtrW,
    SetWindowPos, TrackMouseEvent, TrackPopupMenu, GWLP_USERDATA, HDROP, HTCLIENT, HWND, IDC_ARROW,
    IDC_HAND, IDC_IBEAM, LPARAM, LRESULT, MF_SEPARATOR, MF_STRING, MINMAXINFO, PAINTSTRUCT, POINT,
    RECT, RectF, TME_LEAVE, TPM_NONOTIFY, TPM_RETURNCMD, TPM_RIGHTBUTTON, TRACKMOUSEEVENT, UINT,
    VK_BACK, VK_CONTROL, VK_DOWN, VK_END, VK_ESCAPE, VK_F5, VK_HOME, VK_NEXT, VK_PRIOR, VK_RETURN,
    VK_UP, WM_APP_IOC_DONE, WM_APP_PE_DONE, WM_APP_TRIAGE_DONE, WM_CHAR, WM_CLOSE, WM_CREATE,
    WM_DESTROY, WM_DPICHANGED, WM_DROPFILES, WM_ERASEBKGND, WM_GETMINMAXINFO, WM_KEYDOWN,
    WM_KILLFOCUS, WM_LBUTTONDBLCLK, WM_LBUTTONDOWN, WM_LBUTTONUP, WM_MOUSELEAVE, WM_MOUSEMOVE,
    WM_MOUSEWHEEL, WM_PAINT, WM_RBUTTONUP, WM_SETCURSOR, WM_SIZE, WM_TIMER, WPARAM,
};

const TIMER_ANIM: usize = 1;
const CMD_INSPECT_PE: i32 = 3001;
const CMD_VIRUSTOTAL: i32 = 3002;
const CMD_COPY_SHA: i32 = 3003;
const CMD_REVEAL: i32 = 3004;

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum ViewTab {
    Posture,
    EventLogs,
    Persistence,
    ProcessHunt,
    MemoryHunt,
    Artifacts,
    PeForensics,
    IocScanner,
}

impl ViewTab {
    pub fn from_str_opt(s: &str) -> Option<Self> {
        match s.to_ascii_lowercase().as_str() {
            "posture" | "overview" | "triage" => Some(Self::Posture),
            "events" | "evtlog" | "logs" => Some(Self::EventLogs),
            "persistence" | "autoruns" | "persist" => Some(Self::Persistence),
            "hunt" | "processes" | "proc" => Some(Self::ProcessHunt),
            "memory" | "mem" | "dlls" => Some(Self::MemoryHunt),
            "artifacts" | "pipes" | "tasks" | "ads" => Some(Self::Artifacts),
            "pe" | "forensics" | "binary" => Some(Self::PeForensics),
            "ioc" | "yara" | "rules" | "scanner" => Some(Self::IocScanner),
            _ => None,
        }
    }

    pub const fn label(self) -> &'static str {
        match self {
            ViewTab::Posture => "Posture & Triage",
            ViewTab::EventLogs => "Event Log Hunter",
            ViewTab::Persistence => "Persistence",
            ViewTab::ProcessHunt => "Process & Net",
            ViewTab::MemoryHunt => "Memory & DLLs",
            ViewTab::Artifacts => "Deep Artifacts",
            ViewTab::PeForensics => "PE Forensics Lab",
            ViewTab::IocScanner => "IOC / Rule Scanner",
        }
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum PersistFilter {
    All,
    Flagged,
    Unsigned,
    RunKeys,
    Services,
    Advanced,
}

impl PersistFilter {
    pub const ALL: [PersistFilter; 6] = [
        PersistFilter::All,
        PersistFilter::Flagged,
        PersistFilter::Unsigned,
        PersistFilter::RunKeys,
        PersistFilter::Services,
        PersistFilter::Advanced,
    ];
    pub const fn label(self) -> &'static str {
        match self {
            Self::All => "All",
            Self::Flagged => "Flagged",
            Self::Unsigned => "Unsigned",
            Self::RunKeys => "Run / Winlogon",
            Self::Services => "Services",
            Self::Advanced => "IFEO / AppInit / Startup",
        }
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum HuntFilter {
    All,
    Flagged,
    Unsigned,
    ExternalNet,
    Verified,
}

impl HuntFilter {
    pub const ALL: [HuntFilter; 5] = [
        HuntFilter::All,
        HuntFilter::Flagged,
        HuntFilter::Unsigned,
        HuntFilter::ExternalNet,
        HuntFilter::Verified,
    ];
    pub const fn label(self) -> &'static str {
        match self {
            Self::All => "All",
            Self::Flagged => "Flagged",
            Self::Unsigned => "Unsigned",
            Self::ExternalNet => "External Net",
            Self::Verified => "Verified",
        }
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum EvtFilter {
    All,
    HighCrit,
    System,
    Security,
    PowerShell,
    Defender,
}

impl EvtFilter {
    pub const ALL: [EvtFilter; 6] = [
        EvtFilter::All,
        EvtFilter::HighCrit,
        EvtFilter::System,
        EvtFilter::Security,
        EvtFilter::PowerShell,
        EvtFilter::Defender,
    ];
    pub const fn label(self) -> &'static str {
        match self {
            Self::All => "All Events",
            Self::HighCrit => "Crit / High",
            Self::System => "System",
            Self::Security => "Security",
            Self::PowerShell => "PowerShell",
            Self::Defender => "Defender",
        }
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum ArtFilter {
    All,
    Flagged,
    Tasks,
    Exclusions,
    Pipes,
    Hosts,
    Ads,
    Firewall,
    Admins,
}

impl ArtFilter {
    pub const ALL: [ArtFilter; 9] = [
        ArtFilter::All,
        ArtFilter::Flagged,
        ArtFilter::Tasks,
        ArtFilter::Exclusions,
        ArtFilter::Pipes,
        ArtFilter::Hosts,
        ArtFilter::Ads,
        ArtFilter::Firewall,
        ArtFilter::Admins,
    ];
    pub const fn label(self) -> &'static str {
        match self {
            Self::All => "All",
            Self::Flagged => "Flagged",
            Self::Tasks => "Tasks",
            Self::Exclusions => "Exclusions",
            Self::Pipes => "Pipes",
            Self::Hosts => "Hosts",
            Self::Ads => "ADS",
            Self::Firewall => "Firewall",
            Self::Admins => "Admins",
        }
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum MemFilter {
    All,
    Flagged,
    Rwx,
    DllSideload,
}

impl MemFilter {
    pub const ALL: [MemFilter; 4] = [
        MemFilter::All,
        MemFilter::Flagged,
        MemFilter::Rwx,
        MemFilter::DllSideload,
    ];
    pub const fn label(self) -> &'static str {
        match self {
            Self::All => "All",
            Self::Flagged => "Flagged (High/Med)",
            Self::Rwx => "Private RWX",
            Self::DllSideload => "DLL Sideloading",
        }
    }
}

#[derive(Clone, Debug)]
pub struct LaunchConfig {
    pub initial_tab: ViewTab,
    pub inspect_pe_path: Option<String>,
    pub screenshot_path: Option<String>,
    pub scan_ioc_path: Option<String>,
    pub redact: bool,
}

impl Default for LaunchConfig {
    fn default() -> Self {
        Self {
            initial_tab: ViewTab::Posture,
            inspect_pe_path: None,
            screenshot_path: None,
            scan_ioc_path: None,
            redact: false,
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
enum HitAction {
    OpenPeDialog,
    Rescan,
    Export,
    SearchBox,
    SearchClear,
    Tab(ViewTab),
    PersistFilter(PersistFilter),
    HuntFilter(HuntFilter),
    EvtFilter(EvtFilter),
    ArtFilter(ArtFilter),
    MemFilter(MemFilter),
    PersistRow(usize),
    ProcessRow(usize),
    EventRow(usize),
    MemRow(usize),
    ArtRow(usize),
    IocRow(usize),
    ScanHotspots,
    ScanFolderDialog,
    LoadCustomIocs,
    InspectPePath(String),
    OpenVirusTotal(String),
    CopyText(String, String),
    RevealPath(String),
    ScrollbarTrack,
}

/// Work that opens a modal window (dialog, menu, shell prompt).
///
/// Modal windows run their own message loop, which calls back into `wnd_proc`. They are therefore
/// started by `run_deferred` after the current message is done and `AppState` is no longer borrowed.
enum Deferred {
    OpenPe,
    Export,
    ScanFolder,
    LoadIocs,
    OpenUrl(String),
    Reveal(String),
    FileMenu { path: String, sha256: String, x: i32, y: i32 },
}

#[derive(Clone)]
struct HitZone {
    rect: RectF,
    action: HitAction,
    pointer: bool,
    ibeam: bool,
}

struct Toast {
    message: String,
    color: u32,
    created: Instant,
}

#[derive(Copy, Clone, Default)]
struct ScrollInfo {
    track: RectF,
    thumb: RectF,
    max_scroll: f32,
    view_height: f32,
}

pub struct AppState {
    hwnd: HWND,
    config: LaunchConfig,
    width: i32,
    height: i32,
    dpi: u32,
    scale: f32,

    frame_surface: Surface,
    fonts: FontCache,

    triage_slot: Arc<Mutex<Option<TriageReport>>>,
    /// Finished analysis, tagged with the request it belongs to.
    pe_slot: Arc<Mutex<Option<(u64, PeReport)>>>,
    pe_request: u64,
    ioc_slot: Arc<Mutex<Option<IocScanSummary>>>,
    report: Option<Rc<TriageReport>>,
    pe_report: Option<Rc<PeReport>>,
    ioc_summary: Option<IocScanSummary>,
    custom_iocs: CustomIocSet,

    scanning_triage: bool,
    scanning_pe: bool,
    scanning_ioc: bool,

    active_tab: ViewTab,
    persist_filter: PersistFilter,
    hunt_filter: HuntFilter,
    evt_filter: EvtFilter,
    art_filter: ArtFilter,
    mem_filter: MemFilter,
    search_query: String,
    search_focused: bool,

    selected_persist: Option<usize>,
    selected_proc: Option<usize>,
    selected_evt: Option<usize>,
    selected_mem: Option<usize>,
    selected_art: Option<usize>,
    selected_ioc: Option<usize>,

    scroll_y: f32,
    scroll_info: ScrollInfo,
    dragging_scroll: bool,
    drag_scroll_offset: f32,

    mouse: Option<(f32, f32)>,
    hovered_zone: Option<HitZone>,
    deferred: Option<Deferred>,
    hit_zones: Vec<HitZone>,
    anim_started: Instant,
    toast: Option<Toast>,
    screenshot_captured: bool,
}

impl AppState {
    pub fn new(hwnd: HWND, config: LaunchConfig) -> Self {
        let dpi = get_window_dpi(hwnd);
        let scale = dpi as f32 / 96.0;
        let tab = config.initial_tab;

        Self {
            hwnd,
            config,
            width: 1420,
            height: 880,
            dpi,
            scale,
            frame_surface: Surface::new(),
            fonts: FontCache::new(scale),
            triage_slot: Arc::new(Mutex::new(None)),
            pe_slot: Arc::new(Mutex::new(None)),
            pe_request: 0,
            ioc_slot: Arc::new(Mutex::new(None)),
            report: None,
            pe_report: None,
            ioc_summary: None,
            custom_iocs: CustomIocSet::default(),
            scanning_triage: false,
            scanning_pe: false,
            scanning_ioc: false,
            active_tab: tab,
            persist_filter: PersistFilter::All,
            hunt_filter: HuntFilter::All,
            evt_filter: EvtFilter::All,
            art_filter: ArtFilter::All,
            mem_filter: MemFilter::All,
            search_query: String::new(),
            search_focused: false,
            selected_persist: None,
            selected_proc: None,
            selected_evt: None,
            selected_mem: None,
            selected_art: None,
            selected_ioc: None,
            scroll_y: 0.0,
            scroll_info: ScrollInfo::default(),
            dragging_scroll: false,
            drag_scroll_offset: 0.0,
            mouse: None,
            hovered_zone: None,
            deferred: None,
            hit_zones: Vec::with_capacity(256),
            anim_started: Instant::now(),
            toast: None,
            screenshot_captured: false,
        }
    }

    pub fn initialize(&mut self) {
        apply_dark_window_chrome(self.hwnd, theme::CAPTION_RGB, theme::CAPTION_TEXT_RGB);
        unsafe {
            DragAcceptFiles(self.hwnd, 1);
            SetTimer(self.hwnd, TIMER_ANIM, 45, null());
        }
        self.start_triage_scan();

        if let Some(path) = self.config.inspect_pe_path.clone() {
            self.start_pe_analysis(path, false);
        }

        if let Some(ioc_dir) = self.config.scan_ioc_path.clone() {
            self.start_ioc_scan(vec![PathBuf::from(&ioc_dir)], ioc_dir);
        } else if self.active_tab == ViewTab::IocScanner {
            self.scan_hotspots();
        }
    }

    fn scan_hotspots(&mut self) {
        self.start_ioc_scan(default_hotspot_paths(), "Downloads, Desktop, Startup, Temp".into());
    }

    fn start_triage_scan(&mut self) {
        if self.scanning_triage {
            return;
        }
        self.scanning_triage = true;
        self.anim_started = Instant::now();
        let slot = Arc::clone(&self.triage_slot);
        let hwnd_raw = self.hwnd as usize;
        thread::spawn(move || {
            let rep = run_full_triage();
            if let Ok(mut g) = slot.lock() {
                *g = Some(rep);
            }
            unsafe {
                PostMessageW(hwnd_raw as HWND, WM_APP_TRIAGE_DONE, 0, 0);
            }
        });
        self.invalidate();
    }

    fn start_pe_analysis(&mut self, path: String, switch_to_tab: bool) {
        if path.is_empty() {
            return;
        }
        self.scanning_pe = true;
        if switch_to_tab {
            self.active_tab = ViewTab::PeForensics;
            self.scroll_y = 0.0;
        }
        // A large file picked first can finish after a small one picked next. Only the latest counts.
        self.pe_request += 1;
        let request = self.pe_request;
        let slot = Arc::clone(&self.pe_slot);
        let hwnd_raw = self.hwnd as usize;
        thread::spawn(move || {
            let rep = analyze_pe_file(&path);
            if let Ok(mut g) = slot.lock() {
                if g.as_ref().is_none_or(|(waiting, _)| *waiting < request) {
                    *g = Some((request, rep));
                }
            }
            unsafe {
                PostMessageW(hwnd_raw as HWND, WM_APP_PE_DONE, 0, 0);
            }
        });
        self.invalidate();
    }

    fn start_ioc_scan(&mut self, roots: Vec<PathBuf>, label: String) {
        if roots.is_empty() {
            return;
        }
        if self.scanning_ioc {
            self.set_toast("A scan is already running".into(), theme::ACCENT_AMBER);
            self.invalidate();
            return;
        }
        self.scanning_ioc = true;
        let slot = Arc::clone(&self.ioc_slot);
        let custom = self.custom_iocs.clone();
        let hwnd_raw = self.hwnd as usize;
        thread::spawn(move || {
            let summary = scan_paths_for_iocs(&roots, label, &custom);
            if let Ok(mut g) = slot.lock() {
                *g = Some(summary);
            }
            unsafe {
                PostMessageW(hwnd_raw as HWND, WM_APP_IOC_DONE, 0, 0);
            }
        });
        self.invalidate();
    }

    fn on_triage_done(&mut self) {
        self.scanning_triage = false;
        let rep_opt = self.triage_slot.lock().ok().and_then(|mut g| g.take());
        if let Some(mut rep) = rep_opt {
            if self.config.redact {
                rep.redact_pii();
            }
            let msg = format!(
                "Triage finished in {} ms • Score {}/100 • {} events • {} memory • {} artifacts",
                rep.duration_ms,
                rep.posture_score,
                rep.event_alerts.len(),
                rep.memory_findings.len(),
                rep.artifacts.len()
            );
            self.report = Some(Rc::new(rep));
            self.selected_persist = None;
            self.selected_proc = None;
            self.selected_evt = None;
            self.selected_mem = None;
            self.selected_art = None;
            if self.config.screenshot_path.is_none() {
                self.set_toast(msg, theme::ACCENT_EMERALD);
            }
        }
        self.invalidate();
    }

    fn on_pe_done(&mut self) {
        let finished = self.pe_slot.lock().ok().and_then(|mut g| g.take());
        if let Some((_, mut rep)) = finished.filter(|(request, _)| *request == self.pe_request) {
            self.scanning_pe = false;
            if self.config.redact {
                rep.redact_pii();
            }
            let name = rep.file_name.clone();
            self.pe_report = Some(Rc::new(rep));
            if self.config.screenshot_path.is_none() && self.active_tab == ViewTab::PeForensics {
                self.set_toast(format!("Analyzed PE binary: {}", name), theme::ACCENT_CYAN);
            }
        }
        self.invalidate();
    }

    fn on_ioc_done(&mut self) {
        self.scanning_ioc = false;
        let ioc_opt = self.ioc_slot.lock().ok().and_then(|mut g| g.take());
        if let Some(mut sum) = ioc_opt {
            if self.config.redact {
                sum.redact_pii();
            }
            let msg = format!(
                "IOC scan complete: {} files in {} ms • {} match(es)",
                sum.files_scanned,
                sum.duration_ms,
                sum.hits.len()
            );
            let col = if sum.hits.is_empty() { theme::ACCENT_EMERALD } else { theme::ACCENT_ORANGE };
            self.ioc_summary = Some(sum);
            self.selected_ioc = None;
            if self.config.screenshot_path.is_none() {
                self.set_toast(msg, col);
            }
        }
        self.invalidate();
    }

    fn invalidate(&self) {
        unsafe {
            InvalidateRect(self.hwnd, null(), 0);
        }
    }

    fn set_toast(&mut self, msg: String, color: u32) {
        self.toast = Some(Toast {
            message: msg,
            color,
            created: Instant::now(),
        });
    }

    fn switch_tab(&mut self, tab: ViewTab) {
        if self.active_tab != tab {
            self.active_tab = tab;
            self.scroll_y = 0.0;
            if tab == ViewTab::IocScanner && self.ioc_summary.is_none() && !self.scanning_ioc {
                self.scan_hotspots();
            }
            self.invalidate();
        }
    }

    // ---------- Layout & Rendering ----------

    fn layout_metrics(&self) -> LayoutMetrics {
        let s = self.scale;
        let w = self.width.max(1) as f32;
        let h = self.height.max(1) as f32;
        let top_h = dp(54.0, s);
        let status_h = dp(28.0, s);
        let rail_w = dp(212.0, s).min(w * 0.24);
        let pad = dp(12.0, s);

        let top_bar = RectF::new(0.0, 0.0, w, top_h);
        let status_bar = RectF::new(0.0, (h - status_h).max(top_h), w, status_h);
        let content_h = (status_bar.y - top_h).max(0.0);
        let rail = RectF::new(0.0, top_h, rail_w, content_h);
        let body = RectF::new(rail_w, top_h, (w - rail_w).max(100.0), content_h);

        LayoutMetrics {
            top_bar,
            rail,
            body,
            status_bar,
            pad,
        }
    }

    fn paint(&mut self) {
        let mut ps = PAINTSTRUCT {
            hdc: null_mut(),
            fErase: 0,
            rcPaint: RECT::default(),
            fRestore: 0,
            fIncUpdate: 0,
            rgbReserved: [0; 32],
        };
        let screen_hdc = unsafe { BeginPaint(self.hwnd, &mut ps) };
        if screen_hdc.is_null() {
            return;
        }

        let mut rc = RECT::default();
        unsafe {
            GetClientRect(self.hwnd, &mut rc);
        }
        let w = (rc.right - rc.left).max(1);
        let h = (rc.bottom - rc.top).max(1);
        self.width = w;
        self.height = h;
        self.fonts.ensure_scale(self.scale);
        self.frame_surface.ensure_size(screen_hdc, w, h);

        let m = self.layout_metrics();
        self.hit_zones.clear();

        if let Some(canvas) = Canvas::from_hdc(self.frame_surface.hdc) {
            canvas.clear(theme::BG_BASE);
            self.draw_top_bar(&canvas, &m);
            self.draw_nav_rail(&canvas, &m);

            if self.report.is_none()
                && self.active_tab != ViewTab::PeForensics
                && self.active_tab != ViewTab::IocScanner
            {
                self.draw_scanning_splash(&canvas, &m);
            } else {
                match self.active_tab {
                    ViewTab::Posture => self.draw_posture_tab(&canvas, &m),
                    ViewTab::EventLogs => self.draw_event_logs_tab(&canvas, &m),
                    ViewTab::Persistence => self.draw_persistence_tab(&canvas, &m),
                    ViewTab::ProcessHunt => self.draw_process_hunt_tab(&canvas, &m),
                    ViewTab::MemoryHunt => self.draw_memory_tab(&canvas, &m),
                    ViewTab::Artifacts => self.draw_artifacts_tab(&canvas, &m),
                    ViewTab::PeForensics => self.draw_pe_forensics_tab(&canvas, &m),
                    ViewTab::IocScanner => self.draw_ioc_scanner_tab(&canvas, &m),
                }
            }

            self.draw_status_bar(&canvas, &m);
        }

        self.frame_surface.blit_to(screen_hdc, 0, 0);
        unsafe {
            EndPaint(self.hwnd, &mut ps);
        }

        // Rows move under a still cursor when new data arrives or the list scrolls
        if self.update_hovered_zone() {
            self.invalidate();
        }

        if let Some(shot_path) = self.config.screenshot_path.clone() {
            let need_ioc = self.active_tab == ViewTab::IocScanner;
            let ready = !self.scanning_triage
                && !self.scanning_pe
                && (!need_ioc || (!self.scanning_ioc && self.ioc_summary.is_some()))
                && self.report.is_some()
                && (self.config.inspect_pe_path.is_none() || self.pe_report.is_some());
            if !self.screenshot_captured && ready {
                self.screenshot_captured = true;
                let _ = self.frame_surface.save_bmp(&shot_path);
                unsafe {
                    PostQuitMessage(0);
                }
            }
        }
    }

    fn is_hovered(&self, act: &HitAction) -> bool {
        self.hovered_zone.as_ref().is_some_and(|z| &z.action == act)
    }

    /// Looks up the zone under the cursor and reports whether it changed.
    fn update_hovered_zone(&mut self) -> bool {
        let zone = self
            .mouse
            .and_then(|(x, y)| self.hit_test(x, y))
            .map(|i| self.hit_zones[i].clone());
        let changed = zone.as_ref().map(|z| &z.action) != self.hovered_zone.as_ref().map(|z| &z.action);
        self.hovered_zone = zone;
        changed
    }

    fn push_zone(&mut self, rect: RectF, action: HitAction, pointer: bool, ibeam: bool) {
        self.hit_zones.push(HitZone {
            rect,
            action,
            pointer,
            ibeam,
        });
    }

    fn draw_button(&mut self, c: &Canvas, r: RectF, lbl: &str, act: &HitAction, accent: Option<u32>) {
        let s = self.scale;
        let hov = self.is_hovered(act);
        let (bg, border, fg) = if let Some(ac) = accent {
            if ac == theme::ACCENT_INDIGO {
                // High-craft off-white primary CTA with dark carbon ink
                (
                    if hov { 0xFFFFFFFF } else { theme::TEXT_PRIMARY },
                    theme::TEXT_PRIMARY,
                    theme::TEXT_ON_LIGHT,
                )
            } else {
                (
                    if hov { theme::BG_ELEVATED } else { theme::BG_SURFACE },
                    if hov { theme::BORDER_STRONG } else { theme::BORDER_SUBTLE },
                    ac,
                )
            }
        } else {
            (
                if hov { theme::BG_ELEVATED } else { theme::BG_SURFACE },
                if hov { theme::BORDER_STRONG } else { theme::BORDER_SUBTLE },
                theme::TEXT_PRIMARY,
            )
        };
        c.fill_round_rect(r, dp(8.0, s), bg);
        c.stroke_round_rect(r, dp(8.0, s), border, 1.0);
        c.draw_text(lbl, r, self.fonts.small_bold, self.fonts.fmt_center_mid, fg);
        self.push_zone(r, act.clone(), true, false);
    }

    fn draw_top_bar(&mut self, c: &Canvas, m: &LayoutMetrics) {
        let s = self.scale;
        c.fill_rect(m.top_bar, theme::BG_CHROME);
        c.draw_line(0.0, m.top_bar.bottom() - 1.0, m.top_bar.width, m.top_bar.bottom() - 1.0, theme::BORDER_SUBTLE, 1.0);

        let logo_sz = dp(28.0, s);
        let lx = dp(14.0, s);
        let ly = (m.top_bar.height - logo_sz) * 0.5;
        c.draw_aegis_logo(lx, ly, logo_sz);

        let brand_r = RectF::new(lx + logo_sz + dp(10.0, s), dp(7.0, s), dp(128.0, s), dp(22.0, s));
        c.draw_text("AegisTriage", brand_r, self.fonts.title, self.fonts.fmt_left_mid, theme::TEXT_PRIMARY);
        c.draw_text(
            "Endpoint DFIR",
            RectF::new(brand_r.x, dp(28.0, s), dp(148.0, s), dp(15.0, s)),
            self.fonts.tiny,
            self.fonts.fmt_left_mid,
            theme::TEXT_MUTED,
        );

        // Right-aligned action controls first so we know available middle space for live KPI pills
        let btn_h = dp(30.0, s);
        let btn_y = (m.top_bar.height - btn_h) * 0.5;
        let gap = dp(8.0, s);
        let mut rx = m.top_bar.width - dp(14.0, s);

        let exp_w = dp(94.0, s);
        rx -= exp_w;
        self.draw_button(c, RectF::new(rx, btn_y, exp_w, btn_h), "Export", &HitAction::Export, None);
        rx -= gap;

        let scan_w = dp(80.0, s);
        rx -= scan_w;
        self.draw_button(
            c,
            RectF::new(rx, btn_y, scan_w, btn_h),
            if self.scanning_triage { "Scanning" } else { "Rescan" },
            &HitAction::Rescan,
            Some(theme::ACCENT_INDIGO),
        );
        rx -= gap;

        let pe_w = dp(98.0, s);
        rx -= pe_w;
        self.draw_button(c, RectF::new(rx, btn_y, pe_w, btn_h), "Inspect PE...", &HitAction::OpenPeDialog, None);
        rx -= gap;

        let sw = dp(224.0, s).min((m.top_bar.width * 0.22).max(dp(140.0, s)));
        rx -= sw;
        self.draw_search_box(c, RectF::new(rx, btn_y, sw, btn_h));
        rx -= dp(14.0, s);

        // Quiet inline mono telemetry strip between rail and search box (zero glowing pills)
        if let Some(rep) = &self.report {
            let mut mx = m.rail.right() + dp(16.0, s);
            let readouts = [
                ("Score", format!("{}/100", rep.posture_score), score_color(rep.posture_score)),
                ("Crit", rep.count_critical.to_string(), if rep.count_critical > 0 { theme::ACCENT_CRIMSON } else { theme::TEXT_MUTED }),
                ("High", rep.count_high.to_string(), if rep.count_high > 0 { theme::ACCENT_ORANGE } else { theme::TEXT_MUTED }),
                ("Med", rep.count_medium.to_string(), theme::TEXT_SECONDARY),
                ("Host", rep.host_name.clone(), theme::TEXT_PRIMARY),
            ];
            let ph = dp(24.0, s);
            let py = (m.top_bar.height - ph) * 0.5;
            for (idx, (k, v, col)) in readouts.iter().enumerate() {
                let kw = c.measure_text_width(k, self.fonts.tiny, self.fonts.fmt_left_mid) + dp(6.0, s);
                let vw = c.measure_text_width(v, self.fonts.mono, self.fonts.fmt_left_mid) + dp(6.0, s);
                let need = kw + vw + dp(18.0, s);
                if mx + need > rx {
                    break;
                }
                if idx > 0 {
                    c.draw_line(mx - dp(9.0, s), py + dp(5.0, s), mx - dp(9.0, s), py + ph - dp(5.0, s), theme::BORDER_SUBTLE, 1.0);
                }
                c.draw_text(k, RectF::new(mx, py, kw, ph), self.fonts.tiny, self.fonts.fmt_left_mid, theme::TEXT_MUTED);
                c.draw_text(v, RectF::new(mx + kw, py, vw + dp(4.0, s), ph), self.fonts.mono, self.fonts.fmt_left_mid, *col);
                mx += need;
            }
        }
    }

    fn draw_nav_rail(&mut self, c: &Canvas, m: &LayoutMetrics) {
        let s = self.scale;
        c.fill_rect(m.rail, theme::BG_NAV);
        c.draw_line(m.rail.right() - 1.0, m.rail.y, m.rail.right() - 1.0, m.rail.bottom(), theme::BORDER_SUBTLE, 1.0);

        let pad = dp(12.0, s);
        let item_w = m.rail.width - pad * 2.0;
        let item_h = dp(32.0, s);
        let mut y = m.rail.y + dp(14.0, s);

        let (cnt_evt, cnt_pers, cnt_proc, cnt_mem, cnt_art, cnt_ioc) = (
            self.report.as_ref().map(|r| r.event_alerts.len()).unwrap_or(0),
            self.report.as_ref().map(|r| r.persistence.len()).unwrap_or(0),
            self.report.as_ref().map(|r| r.processes.len()).unwrap_or(0),
            self.report.as_ref().map(|r| r.memory_findings.len()).unwrap_or(0),
            self.report.as_ref().map(|r| r.artifacts.len()).unwrap_or(0),
            self.ioc_summary.as_ref().map(|s| s.hits.len()).unwrap_or(0),
        );

        let groups: [(&str, &[(ViewTab, &str, Option<usize>)]); 3] = [
            (
                "Triage & logs",
                &[
                    (ViewTab::Posture, "1", None),
                    (ViewTab::EventLogs, "2", Some(cnt_evt)),
                ],
            ),
            (
                "Live threat hunt",
                &[
                    (ViewTab::Persistence, "3", Some(cnt_pers)),
                    (ViewTab::ProcessHunt, "4", Some(cnt_proc)),
                    (ViewTab::MemoryHunt, "5", Some(cnt_mem)),
                    (ViewTab::Artifacts, "6", Some(cnt_art)),
                ],
            ),
            (
                "Binary & IOC lab",
                &[
                    (ViewTab::PeForensics, "7", None),
                    (ViewTab::IocScanner, "8", Some(cnt_ioc)),
                ],
            ),
        ];

        for (g_idx, (section_lbl, items)) in groups.iter().enumerate() {
            if g_idx > 0 {
                y += dp(16.0, s);
            }
            c.draw_text(
                section_lbl,
                RectF::new(pad + dp(6.0, s), y, item_w, dp(16.0, s)),
                self.fonts.tiny,
                self.fonts.fmt_left_mid,
                theme::TEXT_MUTED,
            );
            y += dp(22.0, s);

            for &(tab, key_num, badge_opt) in *items {
                let r = RectF::new(pad, y, item_w, item_h);
                let act = HitAction::Tab(tab);
                let active = self.active_tab == tab;
                let hov = self.is_hovered(&act);

                if active {
                    c.fill_round_rect(r, dp(8.0, s), theme::BG_ELEVATED);
                    c.stroke_round_rect(r, dp(8.0, s), theme::BORDER_STRONG, 1.0);
                    // Subtle clinical teal active bar
                    c.fill_round_rect(
                        RectF::new(r.x + dp(3.0, s), r.y + dp(7.0, s), dp(2.5, s), r.height - dp(14.0, s)),
                        dp(1.2, s),
                        theme::ACCENT_INDIGO,
                    );
                } else if hov {
                    c.fill_round_rect(r, dp(8.0, s), theme::BG_SURFACE);
                }

                // Signature tactile keycap
                let kr = RectF::new(r.x + dp(10.0, s), r.y + dp(7.0, s), dp(18.0, s), dp(18.0, s));
                c.fill_round_rect(kr, dp(4.0, s), theme::BG_BASE);
                c.stroke_round_rect(kr, dp(4.0, s), theme::BORDER_SUBTLE, 1.0);
                c.draw_text(
                    key_num,
                    kr,
                    self.fonts.tiny,
                    self.fonts.fmt_center_mid,
                    if active { theme::ACCENT_INDIGO } else { theme::TEXT_MUTED },
                );

                let badge_space = if badge_opt.is_some() { dp(34.0, s) } else { dp(6.0, s) };
                c.draw_text(
                    tab.label(),
                    RectF::new(r.x + dp(34.0, s), r.y, (r.width - dp(36.0, s) - badge_space).max(40.0), r.height),
                    if active { self.fonts.small_bold } else { self.fonts.small },
                    self.fonts.fmt_left_mid,
                    if active { theme::TEXT_PRIMARY } else if hov { theme::TEXT_PRIMARY } else { theme::TEXT_SECONDARY },
                );

                // Quiet mono count (no glowing colored pills)
                if let Some(cnt) = badge_opt {
                    let br = RectF::new(r.right() - dp(34.0, s), r.y, dp(28.0, s), r.height);
                    c.draw_text(
                        &cnt.to_string(),
                        br,
                        self.fonts.mono_small,
                        self.fonts.fmt_right_mid,
                        if active { theme::TEXT_PRIMARY } else { theme::TEXT_MUTED },
                    );
                }

                self.push_zone(r, act, true, false);
                y += item_h + dp(4.0, s);
            }
        }

        // Bottom quiet Read-only hardware indicator inside Rail
        let foot_h = dp(52.0, s);
        let foot = RectF::new(pad, m.rail.bottom() - foot_h - dp(12.0, s), item_w, foot_h);
        if foot.y > y + dp(12.0, s) {
            c.fill_round_rect(foot, dp(8.0, s), theme::BG_SURFACE);
            c.stroke_round_rect(foot, dp(8.0, s), theme::BORDER_SUBTLE, 1.0);
            c.fill_circle(foot.x + dp(12.0, s), foot.y + dp(17.0, s), dp(3.5, s), theme::ACCENT_EMERALD);
            c.draw_text("Read-only mode", RectF::new(foot.x + dp(22.0, s), foot.y + dp(8.0, s), foot.width - dp(28.0, s), dp(18.0, s)), self.fonts.small_bold, self.fonts.fmt_left_mid, theme::TEXT_PRIMARY);
            c.draw_text("No disk or registry writes", RectF::new(foot.x + dp(10.0, s), foot.y + dp(27.0, s), foot.width - dp(18.0, s), dp(16.0, s)), self.fonts.tiny, self.fonts.fmt_left_mid, theme::TEXT_MUTED);
        }
    }

    fn draw_search_box(&mut self, c: &Canvas, rect: RectF) {
        let s = self.scale;
        let hov = self.is_hovered(&HitAction::SearchBox);
        let bg = if self.search_focused { theme::BG_BASE } else if hov { theme::BG_ELEVATED } else { theme::BG_SURFACE };
        let bdr = if self.search_focused { theme::BORDER_FOCUS } else if hov { theme::BORDER_STRONG } else { theme::BORDER_SUBTLE };
        c.fill_round_rect(rect, dp(8.0, s), bg);
        c.stroke_round_rect(rect, dp(8.0, s), bdr, if self.search_focused { 1.4 } else { 1.0 });
        c.draw_search_icon(
            rect.x + dp(14.0, s),
            rect.y + rect.height * 0.5,
            dp(13.0, s),
            if self.search_focused { theme::ACCENT_INDIGO } else { theme::TEXT_MUTED },
        );

        let has_txt = !self.search_query.is_empty();
        let clr_w = if has_txt { dp(24.0, s) } else { dp(8.0, s) };
        let tr = RectF::new(rect.x + dp(27.0, s), rect.y, (rect.width - dp(27.0, s) - clr_w).max(20.0), rect.height);
        if has_txt {
            c.draw_text(&self.search_query, tr, self.fonts.small, self.fonts.fmt_left_mid, theme::TEXT_PRIMARY);
        } else {
            c.draw_text("Search name, hash, MITRE", tr, self.fonts.small, self.fonts.fmt_left_mid, theme::TEXT_MUTED);
        }

        if self.search_focused && (self.anim_started.elapsed().as_millis() / 530) % 2 == 0 {
            let tw = if has_txt { c.measure_text_width(&self.search_query, self.fonts.small, self.fonts.fmt_left_mid) } else { 0.0 };
            let cx = (tr.x + tw + 1.0).min(tr.right() - 1.0);
            c.draw_line(cx, rect.y + dp(6.0, s), cx, rect.bottom() - dp(6.0, s), theme::ACCENT_INDIGO, 1.5);
        }
        self.push_zone(rect, HitAction::SearchBox, false, true);

        if has_txt {
            let cr = RectF::new(rect.right() - dp(22.0, s), rect.y + dp(5.0, s), dp(18.0, s), rect.height - dp(10.0, s));
            c.draw_text("x", cr, self.fonts.small_bold, self.fonts.fmt_center_mid, theme::TEXT_SECONDARY);
            self.push_zone(cr, HitAction::SearchClear, true, false);
        }
    }

    fn draw_scanning_splash(&self, c: &Canvas, m: &LayoutMetrics) {
        let s = self.scale;
        let cw = dp(480.0, s);
        let ch = dp(148.0, s);
        let card = RectF::new(m.body.x + (m.body.width - cw) * 0.5, m.body.y + (m.body.height - ch) * 0.42, cw, ch);
        c.fill_round_rect(card, dp(12.0, s), theme::BG_SURFACE);
        c.stroke_round_rect(card, dp(12.0, s), theme::BORDER_STRONG, 1.0);
        c.draw_aegis_logo(card.x + dp(22.0, s), card.y + dp(24.0, s), dp(36.0, s));
        c.draw_text("Checking this computer...", RectF::new(card.x + dp(70.0, s), card.y + dp(22.0, s), cw - dp(90.0, s), dp(22.0, s)), self.fonts.title, self.fonts.fmt_left_mid, theme::TEXT_PRIMARY);
        c.draw_text("Posture • Persistence • Authenticode/Catalog • Event Logs • RWX Memory • Artifacts", RectF::new(card.x + dp(70.0, s), card.y + dp(46.0, s), cw - dp(90.0, s), dp(18.0, s)), self.fonts.small, self.fonts.fmt_left_mid, theme::TEXT_SECONDARY);
        let bar = RectF::new(card.x + dp(22.0, s), card.bottom() - dp(32.0, s), cw - dp(44.0, s), dp(6.0, s));
        c.fill_round_rect(bar, dp(3.0, s), theme::BG_BASE);
        let phase = (self.anim_started.elapsed().as_secs_f32() * 0.9) % 1.0;
        let seg = bar.width * 0.34;
        let sx = bar.x + (bar.width - seg) * (0.5 - 0.5 * (phase * std::f32::consts::TAU).cos());
        c.fill_round_rect(RectF::new(sx, bar.y, seg, bar.height), dp(3.0, s), theme::ACCENT_INDIGO);
    }

    // ---------- TAB 1: POSTURE & TRIAGE OVERVIEW ----------

    fn draw_posture_tab(&mut self, c: &Canvas, m: &LayoutMetrics) {
        let s = self.scale;
        let Some(rep) = self.report.clone() else { return; };

        // Asymmetric editorial proportions: 29% Posture Ring + 41% Findings Matrix + 30% Active Telemetry
        let pad = dp(16.0, s);
        let gap = dp(12.0, s);
        let inner_w = m.body.width - pad * 2.0;
        let top_h = dp(152.0, s);
        let top_y = m.body.y + pad;

        let w1 = (inner_w - gap * 2.0) * 0.29;
        let w2 = (inner_w - gap * 2.0) * 0.41;
        let r1 = RectF::new(m.body.x + pad, top_y, w1, top_h);
        let r2 = RectF::new(r1.right() + gap, top_y, w2, top_h);
        let r3 = RectF::new(r2.right() + gap, top_y, inner_w - w1 - w2 - gap * 2.0, top_h);

        let p = dp(16.0, s);
        c.fill_round_rect(r1, dp(12.0, s), theme::BG_SURFACE);
        c.stroke_round_rect(r1, dp(12.0, s), theme::BORDER_SUBTLE, 1.0);
        c.draw_text("Hardening posture", RectF::new(r1.x + p, r1.y + dp(11.0, s), r1.width - p * 2.0, dp(16.0, s)), self.fonts.small_bold, self.fonts.fmt_left_mid, theme::TEXT_SECONDARY);
        let gr = dp(38.0, s);
        let gcx = r1.x + p + gr + dp(2.0, s);
        let gcy = r1.y + dp(38.0, s) + gr + dp(4.0, s);
        let sc_col = score_color(rep.posture_score);
        c.draw_ring_gauge(gcx, gcy, gr, dp(6.5, s), rep.posture_score as f32, theme::BG_ELEVATED, sc_col);
        c.draw_text(&format!("{}", rep.posture_score), RectF::new(gcx - gr, gcy - dp(12.0, s), gr * 2.0, dp(24.0, s)), self.fonts.gauge, self.fonts.fmt_center_mid, theme::TEXT_PRIMARY);
        let ix = gcx + gr + dp(14.0, s);
        let iw = (r1.right() - p - ix).max(40.0);
        let grade = if rep.posture_score >= 85 { "Hardened" } else if rep.posture_score >= 65 { "Moderate" } else { "Exposed" };
        c.draw_text(grade, RectF::new(ix, gcy - dp(24.0, s), iw, dp(20.0, s)), self.fonts.heading, self.fonts.fmt_left_mid, theme::TEXT_PRIMARY);
        c.draw_text(&format!("{} of {} passing", rep.count_pass, rep.posture_checks.len()), RectF::new(ix, gcy - dp(2.0, s), iw, dp(16.0, s)), self.fonts.small, self.fonts.fmt_left_mid, theme::TEXT_SECONDARY);
        c.draw_text(&format!("Sweep {} ms", rep.duration_ms), RectF::new(ix, gcy + dp(16.0, s), iw, dp(16.0, s)), self.fonts.tiny, self.fonts.fmt_left_mid, theme::TEXT_MUTED);

        // Card 2: Findings Summary (quiet neutral hairline tiles, semantic ink only on numbers)
        c.fill_round_rect(r2, dp(12.0, s), theme::BG_SURFACE);
        c.stroke_round_rect(r2, dp(12.0, s), theme::BORDER_SUBTLE, 1.0);
        c.draw_text("Findings summary", RectF::new(r2.x + p, r2.y + dp(11.0, s), r2.width - p * 2.0, dp(16.0, s)), self.fonts.small_bold, self.fonts.fmt_left_mid, theme::TEXT_SECONDARY);
        let sev_items = [
            ("Critical", rep.count_critical, theme::ACCENT_CRIMSON),
            ("High", rep.count_high, theme::ACCENT_ORANGE),
            ("Medium", rep.count_medium, theme::ACCENT_AMBER),
            ("Pass", rep.count_pass, theme::ACCENT_EMERALD),
        ];
        let tile_w = (r2.width - p * 2.0 - dp(24.0, s)) / 4.0;
        let tile_y = r2.y + dp(38.0, s);
        let tile_h = dp(64.0, s);
        for (i, (lbl, cnt, col)) in sev_items.iter().enumerate() {
            let tr = RectF::new(r2.x + p + i as f32 * (tile_w + dp(8.0, s)), tile_y, tile_w, tile_h);
            c.fill_round_rect(tr, dp(8.0, s), theme::BG_BASE);
            c.stroke_round_rect(tr, dp(8.0, s), theme::BORDER_SUBTLE, 1.0);
            c.draw_text(&cnt.to_string(), RectF::new(tr.x, tr.y + dp(8.0, s), tr.width, dp(28.0, s)), self.fonts.hero, self.fonts.fmt_center_mid, if *cnt > 0 { *col } else { theme::TEXT_MUTED });
            c.draw_text(lbl, RectF::new(tr.x, tr.y + dp(40.0, s), tr.width, dp(16.0, s)), self.fonts.tiny, self.fonts.fmt_center_mid, theme::TEXT_MUTED);
        }
        let bar_r = RectF::new(r2.x + p, r2.bottom() - dp(22.0, s), r2.width - p * 2.0, dp(6.0, s));
        c.fill_round_rect(bar_r, dp(3.0, s), theme::BG_BASE);
        let tot = (rep.count_critical + rep.count_high + rep.count_medium + rep.count_pass).max(1) as f32;
        let mut bx = bar_r.x;
        for (_, cnt, col) in sev_items {
            if cnt > 0 {
                let sw = ((cnt as f32 / tot) * bar_r.width).max(dp(4.0, s)).min(bar_r.right() - bx);
                c.fill_round_rect(RectF::new(bx, bar_r.y, sw - 1.5, bar_r.height), dp(3.0, s), col);
                bx += sw;
            }
        }

        // Card 3: Active Hunt Quick-Jump
        c.fill_round_rect(r3, dp(12.0, s), theme::BG_SURFACE);
        c.stroke_round_rect(r3, dp(12.0, s), theme::BORDER_SUBTLE, 1.0);
        c.draw_text("Active telemetry", RectF::new(r3.x + p, r3.y + dp(11.0, s), r3.width - p * 2.0, dp(16.0, s)), self.fonts.small_bold, self.fonts.fmt_left_mid, theme::TEXT_SECONDARY);
        let cov_rows = [
            ("Event log alerts", format!("{} hits", rep.event_alerts.len()), theme::ACCENT_INDIGO, ViewTab::EventLogs),
            ("Memory & DLLs", format!("{} regions", rep.memory_findings.len()), theme::ACCENT_ORANGE, ViewTab::MemoryHunt),
            ("Deep artifacts", format!("{} items", rep.artifacts.len()), theme::ACCENT_CYAN, ViewTab::Artifacts),
        ];
        let mut cy = r3.y + dp(36.0, s);
        let rh = dp(32.0, s);
        for (k, v, col, tab) in cov_rows {
            let rr = RectF::new(r3.x + p, cy, r3.width - p * 2.0, rh);
            let act = HitAction::Tab(tab);
            let hov = self.is_hovered(&act);
            c.fill_round_rect(rr, dp(8.0, s), if hov { theme::BG_ELEVATED } else { theme::BG_BASE });
            c.stroke_round_rect(rr, dp(8.0, s), if hov { theme::BORDER_STRONG } else { theme::BORDER_SUBTLE }, 1.0);
            c.fill_circle(rr.x + dp(11.0, s), rr.y + rr.height * 0.5, dp(3.0, s), col);
            c.draw_text(k, RectF::new(rr.x + dp(21.0, s), rr.y, rr.width * 0.55, rr.height), self.fonts.small_bold, self.fonts.fmt_left_mid, theme::TEXT_PRIMARY);
            c.draw_text(&v, RectF::new(rr.x + rr.width * 0.52, rr.y, rr.width * 0.48 - dp(10.0, s), rr.height), self.fonts.mono_small, self.fonts.fmt_right_mid, theme::TEXT_SECONDARY);
            self.push_zone(rr, act, true, false);
            cy += rh + dp(5.0, s);
        }

        // Coverage gaps first, then the hardening checks
        let mat_y = top_y + top_h + gap;
        let panel = RectF::new(m.body.x + pad, mat_y, inner_w, (m.body.bottom() - pad - mat_y).max(80.0));
        c.fill_round_rect(panel, dp(10.0, s), theme::BG_SURFACE);
        c.stroke_round_rect(panel, dp(10.0, s), theme::BORDER_SUBTLE, 1.0);

        let q = self.search_query.trim().to_ascii_lowercase();
        let rows: Vec<_> = rep
            .coverage_gaps
            .iter()
            .chain(&rep.posture_checks)
            .filter(|ck| {
                q.is_empty()
                    || ck.title.to_ascii_lowercase().contains(&q)
                    || ck.mitre.to_ascii_lowercase().contains(&q)
                    || ck.detail.to_ascii_lowercase().contains(&q)
                    || ck.severity.label().to_ascii_lowercase().contains(&q)
            })
            .collect();

        let sb_w = dp(12.0, s);
        let tw = panel.width - sb_w - dp(4.0, s);
        let hdr_h = dp(32.0, s);
        let row_h = dp(40.0, s);
        let hdr_r = RectF::new(panel.x + 1.0, panel.y + 1.0, panel.width - 2.0, hdr_h);
        c.fill_rect(hdr_r, theme::BG_CHROME);
        c.draw_line(panel.x, hdr_r.bottom(), panel.right(), hdr_r.bottom(), theme::BORDER_SUBTLE, 1.0);

        let c_sev = dp(78.0, s);
        let c_id = dp(60.0, s);
        let c_ctrl = dp(238.0, s);
        let c_stat = dp(116.0, s);
        let c_mitre = dp(80.0, s);
        let c_det = (tw - c_sev - c_id - c_ctrl - c_stat - c_mitre - dp(16.0, s)).max(dp(160.0, s));

        let mut cx = panel.x + dp(10.0, s);
        for (lbl, cw) in [
            ("Severity", c_sev),
            ("ID", c_id),
            ("Security Control", c_ctrl),
            ("Observed State", c_stat),
            ("ATT&CK", c_mitre),
            ("Evidence & Remediation (click row to copy remediation)", c_det),
        ] {
            c.draw_text(lbl, RectF::new(cx, hdr_r.y, cw - dp(6.0, s), hdr_h), self.fonts.small_bold, self.fonts.fmt_left_mid, theme::TEXT_SECONDARY);
            cx += cw;
        }

        let list_r = RectF::new(panel.x + 1.0, hdr_r.bottom() + 1.0, tw, (panel.bottom() - hdr_r.bottom() - 2.0).max(10.0));
        self.update_scroll_metrics(list_r, panel.right() - sb_w - dp(2.0, s), sb_w, rows.len() as f32 * row_h);

        c.set_clip(list_r);
        let first = (self.scroll_y / row_h).floor().max(0.0) as usize;
        let vis = (list_r.height / row_h).ceil() as usize + 2;
        for (i, ck) in rows.iter().enumerate().skip(first).take(vis) {
            let y = list_r.y + i as f32 * row_h - self.scroll_y;
            let rr = RectF::new(list_r.x, y, list_r.width, row_h);
            let act = HitAction::CopyText(
                format!("[{}] {} — {}", ck.id, ck.title, ck.remediation),
                format!("Copied remediation for {}", ck.id),
            );
            c.fill_rect(rr, if self.is_hovered(&act) { theme::BG_ELEVATED } else if i % 2 == 1 { theme::BG_SURFACE_ALT } else { theme::BG_SURFACE });

            let mut x = panel.x + dp(10.0, s);
            let sb = RectF::new(x, y + dp(10.0, s), dp(64.0, s), dp(20.0, s));
            c.fill_round_rect(sb, dp(4.0, s), with_alpha(ck.severity.accent(), 24));
            c.draw_text(ck.severity.label(), sb, self.fonts.tiny, self.fonts.fmt_center_mid, ck.severity.accent());
            x += c_sev;
            c.draw_text(ck.id, RectF::new(x, y, c_id - dp(6.0, s), row_h), self.fonts.mono, self.fonts.fmt_left_mid, theme::TEXT_MUTED);
            x += c_id;
            c.draw_text(ck.title, RectF::new(x, y, c_ctrl - dp(8.0, s), row_h), self.fonts.body_bold, self.fonts.fmt_left_mid, theme::TEXT_PRIMARY);
            x += c_ctrl;
            c.draw_text(&ck.status_text, RectF::new(x, y, c_stat - dp(8.0, s), row_h), self.fonts.small_bold, self.fonts.fmt_left_mid, ck.severity.accent());
            x += c_stat;
            c.draw_text(ck.mitre, RectF::new(x, y, c_mitre - dp(6.0, s), row_h), self.fonts.mono_small, self.fonts.fmt_left_mid, theme::ACCENT_INDIGO);
            x += c_mitre;
            c.draw_text(&ck.detail, RectF::new(x, y + dp(4.0, s), c_det - dp(10.0, s), dp(16.0, s)), self.fonts.small, self.fonts.fmt_left_mid, theme::TEXT_PRIMARY);
            c.draw_text(ck.remediation, RectF::new(x, y + dp(20.0, s), c_det - dp(10.0, s), dp(15.0, s)), self.fonts.tiny, self.fonts.fmt_left_mid, theme::TEXT_MUTED);

            let y0 = rr.y.max(list_r.y);
            let y1 = rr.bottom().min(list_r.bottom());
            if y1 > y0 {
                self.push_zone(RectF::new(rr.x, y0, rr.width, y1 - y0), act, true, false);
            }
        }
        c.reset_clip();
        self.draw_scrollbar(c);
    }

    // ---------- TAB 2: NATIVE EVENT LOG HUNTER ----------

    fn draw_event_logs_tab(&mut self, c: &Canvas, m: &LayoutMetrics) {
        let s = self.scale;
        let Some(rep) = self.report.clone() else { return; };

        let pill_h = dp(26.0, s);
        let pill_y = m.body.y + m.pad;
        let mut px = m.body.x + m.pad;

        let counts = [
            rep.event_alerts.len(),
            rep.event_alerts.iter().filter(|e| e.severity <= Severity::High).count(),
            rep.event_alerts.iter().filter(|e| e.channel == "System").count(),
            rep.event_alerts.iter().filter(|e| e.channel == "Security").count(),
            rep.event_alerts.iter().filter(|e| e.channel == "PowerShell").count(),
            rep.event_alerts.iter().filter(|e| e.channel == "Defender").count(),
        ];

        for (filt, cnt) in EvtFilter::ALL.iter().zip(counts.iter()) {
            let lbl = format!("{}  ({})", filt.label(), cnt);
            let pw = c.measure_text_width(&lbl, self.fonts.small_bold, self.fonts.fmt_center_mid) + dp(20.0, s);
            let pr = RectF::new(px, pill_y, pw, pill_h);
            let act = HitAction::EvtFilter(*filt);
            let active = self.evt_filter == *filt;
            c.fill_round_rect(pr, dp(6.0, s), if active { theme::TEXT_PRIMARY } else if self.is_hovered(&act) { theme::BG_ELEVATED } else { theme::BG_SURFACE });
            c.stroke_round_rect(pr, dp(6.0, s), if active { theme::TEXT_PRIMARY } else { theme::BORDER_SUBTLE }, 1.0);
            c.draw_text(&lbl, pr, if active { self.fonts.small_bold } else { self.fonts.small }, self.fonts.fmt_center_mid, if active { theme::TEXT_ON_LIGHT } else { theme::TEXT_SECONDARY });
            self.push_zone(pr, act, true, false);
            px += pw + dp(6.0, s);
        }

        let q = self.search_query.trim().to_ascii_lowercase();
        let rows: Vec<usize> = rep
            .event_alerts
            .iter()
            .enumerate()
            .filter(|(_, ev)| {
                let ok_f = match self.evt_filter {
                    EvtFilter::All => true,
                    EvtFilter::HighCrit => ev.severity <= Severity::High,
                    EvtFilter::System => ev.channel == "System",
                    EvtFilter::Security => ev.channel == "Security",
                    EvtFilter::PowerShell => ev.channel == "PowerShell",
                    EvtFilter::Defender => ev.channel == "Defender",
                };
                if !ok_f { return false; }
                q.is_empty()
                    || ev.title.to_ascii_lowercase().contains(&q)
                    || ev.summary.to_ascii_lowercase().contains(&q)
                    || ev.event_id.to_string().contains(&q)
                    || ev.mitre.to_ascii_lowercase().contains(&q)
            })
            .map(|(i, _)| i)
            .collect();

        let cy = pill_y + pill_h + dp(10.0, s);
        let ch = (m.body.bottom() - m.pad - cy).max(80.0);
        let side_w = dp(312.0, s).min(m.body.width * 0.30).max(dp(248.0, s));
        let table_p = RectF::new(m.body.x + m.pad, cy, (m.body.width - side_w - m.pad * 3.0).max(200.0), ch);
        let side_p = RectF::new(table_p.right() + m.pad, cy, side_w, ch);

        c.fill_round_rect(table_p, dp(10.0, s), theme::BG_SURFACE);
        c.stroke_round_rect(table_p, dp(10.0, s), theme::BORDER_SUBTLE, 1.0);

        let sb_w = dp(12.0, s);
        let tw = table_p.width - sb_w - dp(4.0, s);
        let hdr_h = dp(32.0, s);
        let row_h = dp(32.0, s);
        let hdr_r = RectF::new(table_p.x + 1.0, table_p.y + 1.0, table_p.width - 2.0, hdr_h);
        c.fill_rect(hdr_r, theme::BG_CHROME);
        c.draw_line(table_p.x, hdr_r.bottom(), table_p.right(), hdr_r.bottom(), theme::BORDER_SUBTLE, 1.0);

        let c_sev = dp(74.0, s);
        let c_ts = dp(136.0, s);
        let c_ch = dp(82.0, s);
        let c_id = dp(56.0, s);
        let c_mit = dp(78.0, s);
        let c_title = (tw - c_sev - c_ts - c_ch - c_id - c_mit - dp(16.0, s)).max(dp(120.0, s));

        let mut hx = table_p.x + dp(8.0, s);
        for (lbl, cw) in [("Risk", c_sev), ("Timestamp (UTC)", c_ts), ("Channel", c_ch), ("EvtID", c_id), ("ATT&CK", c_mit), ("Alert Summary", c_title)] {
            c.draw_text(lbl, RectF::new(hx, hdr_r.y, cw - dp(6.0, s), hdr_h), self.fonts.small_bold, self.fonts.fmt_left_mid, theme::TEXT_SECONDARY);
            hx += cw;
        }

        let list_r = RectF::new(table_p.x + 1.0, hdr_r.bottom() + 1.0, tw, (table_p.bottom() - hdr_r.bottom() - 2.0).max(10.0));
        self.update_scroll_metrics(list_r, table_p.right() - sb_w - dp(2.0, s), sb_w, rows.len() as f32 * row_h);

        c.set_clip(list_r);
        let first = (self.scroll_y / row_h).floor().max(0.0) as usize;
        let vis = (list_r.height / row_h).ceil() as usize + 2;
        for (i, &ei) in rows.iter().enumerate().skip(first).take(vis) {
            let y = list_r.y + i as f32 * row_h - self.scroll_y;
            let rr = RectF::new(list_r.x, y, list_r.width, row_h);
            let act = HitAction::EventRow(ei);
            c.fill_rect(rr, if self.selected_evt == Some(ei) { theme::BG_SELECTED } else if self.is_hovered(&act) { theme::BG_ELEVATED } else if i % 2 == 1 { theme::BG_SURFACE_ALT } else { theme::BG_SURFACE });

            let ev = &rep.event_alerts[ei];
            let mut x = table_p.x + dp(8.0, s);
            let sb = RectF::new(x, y + dp(6.5, s), dp(62.0, s), dp(19.0, s));
            c.fill_round_rect(sb, dp(9.0, s), with_alpha(ev.severity.accent(), 36));
            c.draw_text(ev.severity.label(), sb, self.fonts.tiny, self.fonts.fmt_center_mid, ev.severity.accent());
            x += c_sev;
            c.draw_text(&ev.timestamp, RectF::new(x, y, c_ts - dp(6.0, s), row_h), self.fonts.mono_small, self.fonts.fmt_left_mid, theme::TEXT_MUTED);
            x += c_ts;
            c.draw_text(ev.channel, RectF::new(x, y, c_ch - dp(6.0, s), row_h), self.fonts.small_bold, self.fonts.fmt_left_mid, theme::ACCENT_CYAN);
            x += c_ch;
            c.draw_text(&ev.event_id.to_string(), RectF::new(x, y, c_id - dp(6.0, s), row_h), self.fonts.mono, self.fonts.fmt_left_mid, theme::TEXT_PRIMARY);
            x += c_id;
            c.draw_text(ev.mitre, RectF::new(x, y, c_mit - dp(6.0, s), row_h), self.fonts.mono_small, self.fonts.fmt_left_mid, theme::ACCENT_INDIGO);
            x += c_mit;
            c.draw_text(&ev.title, RectF::new(x, y, c_title - dp(8.0, s), row_h), self.fonts.body_bold, self.fonts.fmt_left_mid, theme::TEXT_PRIMARY);

            let y0 = rr.y.max(list_r.y);
            let y1 = rr.bottom().min(list_r.bottom());
            if y1 > y0 {
                self.push_zone(RectF::new(rr.x, y0, rr.width, y1 - y0), act, true, false);
            }
        }
        c.reset_clip();
        if rows.is_empty() {
            c.draw_text("No matching Windows Event Log alerts (run as Administrator to query Security log)", list_r, self.fonts.small, self.fonts.fmt_center_mid, theme::TEXT_MUTED);
        }
        self.draw_scrollbar(c);

        let sel = self.selected_evt.and_then(|i| rep.event_alerts.get(i)).or_else(|| rows.first().and_then(|&i| rep.event_alerts.get(i))).cloned();
        self.draw_event_inspector(c, side_p, sel.as_ref());
    }

    fn draw_event_inspector(&mut self, c: &Canvas, panel: RectF, ev_opt: Option<&EventAlert>) {
        let s = self.scale;
        let pad = dp(14.0, s);
        c.fill_round_rect(panel, dp(10.0, s), theme::BG_SURFACE);
        c.stroke_round_rect(panel, dp(10.0, s), theme::BORDER_SUBTLE, 1.0);
        c.draw_text("Event inspector", RectF::new(panel.x + pad, panel.y + dp(12.0, s), panel.width - pad * 2.0, dp(16.0, s)), self.fonts.small_bold, self.fonts.fmt_left_mid, theme::TEXT_SECONDARY);
        let Some(ev) = ev_opt else { return; };

        let w = panel.width - pad * 2.0;
        let mut y = panel.y + dp(34.0, s);
        c.draw_text(&format!("Event ID {} ({})", ev.event_id, ev.channel), RectF::new(panel.x + pad, y, w - dp(76.0, s), dp(22.0, s)), self.fonts.heading, self.fonts.fmt_left_mid, theme::TEXT_PRIMARY);
        let mb = RectF::new(panel.right() - pad - dp(72.0, s), y + 1.0, dp(72.0, s), dp(19.0, s));
        c.fill_round_rect(mb, dp(4.0, s), theme::BG_ELEVATED);
        c.draw_text(ev.mitre, mb, self.fonts.mono_small, self.fonts.fmt_center_mid, theme::ACCENT_INDIGO);
        y += dp(28.0, s);

        let btn_area = dp(48.0, s);
        let avail_bottom = panel.bottom() - btn_area;

        let fields: [(&str, String, f32, bool); 4] = [
            ("Timestamp (UTC)", ev.timestamp.clone(), dp(42.0, s), false),
            ("Alert", ev.title.clone(), dp(54.0, s), false),
            ("Parsed summary", ev.summary.clone(), dp(116.0, s), false),
            ("Raw XML excerpt", ev.raw_excerpt.clone(), (avail_bottom - y - dp(230.0, s)).max(dp(96.0, s)), true),
        ];
        for (k, v, card_h, is_mono) in fields {
            let h = card_h.min((avail_bottom - y - dp(6.0, s)).max(0.0));
            if h < dp(36.0, s) { break; }
            let r = RectF::new(panel.x + pad, y, w, h);
            c.fill_round_rect(r, dp(8.0, s), theme::BG_BASE);
            c.stroke_round_rect(r, dp(8.0, s), theme::BORDER_SUBTLE, 1.0);
            c.draw_text(k, RectF::new(r.x + dp(9.0, s), r.y + dp(4.0, s), r.width - dp(16.0, s), dp(14.0, s)), self.fonts.tiny, self.fonts.fmt_left_mid, theme::TEXT_MUTED);
            let body_r = RectF::new(r.x + dp(9.0, s), r.y + dp(20.0, s), r.width - dp(18.0, s), (r.height - dp(24.0, s)).max(dp(16.0, s)));
            c.draw_text(
                &v,
                body_r,
                if is_mono { self.fonts.mono_small } else if k == "Timestamp (UTC)" { self.fonts.small_bold } else { self.fonts.small },
                self.fonts.fmt_left_wrap,
                if is_mono { theme::TEXT_SECONDARY } else { theme::TEXT_PRIMARY },
            );
            y += h + dp(6.0, s);
        }

        let btn_r = RectF::new(panel.x + pad, panel.bottom() - pad - dp(30.0, s), w, dp(30.0, s));
        self.draw_button(c, btn_r, "Copy event detail", &HitAction::CopyText(format!("[{}] Event {} {} - {}", ev.timestamp, ev.event_id, ev.title, ev.summary), "Event alert copied".into()), Some(theme::ACCENT_INDIGO));
    }

    // ---------- TAB 3: PERSISTENCE HUNTER ----------

    fn filtered_persistence(&self, rep: &TriageReport) -> Vec<usize> {
        let q = self.search_query.trim().to_ascii_lowercase();
        rep.persistence
            .iter()
            .enumerate()
            .filter(|(_, p)| {
                let ok_f = match self.persist_filter {
                    PersistFilter::All => true,
                    PersistFilter::Flagged => p.severity <= Severity::Medium,
                    PersistFilter::Unsigned => p.signature.status != TrustStatus::Verified,
                    PersistFilter::RunKeys => p.category == "Run Key" || p.category == "Winlogon",
                    PersistFilter::Services => p.category == "Service",
                    PersistFilter::Advanced => matches!(p.category, "Startup" | "IFEO" | "AppInit" | "Netsh"),
                };
                if !ok_f { return false; }
                q.is_empty()
                    || p.name.to_ascii_lowercase().contains(&q)
                    || p.resolved_path.to_ascii_lowercase().contains(&q)
                    || p.location.to_ascii_lowercase().contains(&q)
                    || p.mitre.to_ascii_lowercase().contains(&q)
                    || p.sha256.contains(&q)
            })
            .map(|(i, _)| i)
            .collect()
    }

    fn draw_persistence_tab(&mut self, c: &Canvas, m: &LayoutMetrics) {
        let s = self.scale;
        let Some(rep) = self.report.clone() else { return; };

        let pill_h = dp(26.0, s);
        let pill_y = m.body.y + m.pad;
        let mut px = m.body.x + m.pad;

        let counts = [
            rep.persistence.len(),
            rep.persistence.iter().filter(|p| p.severity <= Severity::Medium).count(),
            rep.persistence.iter().filter(|p| p.signature.status != TrustStatus::Verified).count(),
            rep.persistence.iter().filter(|p| p.category == "Run Key" || p.category == "Winlogon").count(),
            rep.persistence.iter().filter(|p| p.category == "Service").count(),
            rep.persistence.iter().filter(|p| matches!(p.category, "Startup" | "IFEO" | "AppInit" | "Netsh")).count(),
        ];

        for (filt, cnt) in PersistFilter::ALL.iter().zip(counts.iter()) {
            let lbl = format!("{}  ({})", filt.label(), cnt);
            let pw = c.measure_text_width(&lbl, self.fonts.small_bold, self.fonts.fmt_center_mid) + dp(20.0, s);
            let pr = RectF::new(px, pill_y, pw, pill_h);
            let act = HitAction::PersistFilter(*filt);
            let active = self.persist_filter == *filt;
            c.fill_round_rect(pr, dp(6.0, s), if active { theme::TEXT_PRIMARY } else if self.is_hovered(&act) { theme::BG_ELEVATED } else { theme::BG_SURFACE });
            c.stroke_round_rect(pr, dp(6.0, s), if active { theme::TEXT_PRIMARY } else { theme::BORDER_SUBTLE }, 1.0);
            c.draw_text(&lbl, pr, if active { self.fonts.small_bold } else { self.fonts.small }, self.fonts.fmt_center_mid, if active { theme::TEXT_ON_LIGHT } else { theme::TEXT_SECONDARY });
            self.push_zone(pr, act, true, false);
            px += pw + dp(6.0, s);
        }

        let cy = pill_y + pill_h + dp(10.0, s);
        let ch = (m.body.bottom() - m.pad - cy).max(80.0);
        let side_w = dp(312.0, s).min(m.body.width * 0.30).max(dp(248.0, s));
        let table_p = RectF::new(m.body.x + m.pad, cy, (m.body.width - side_w - m.pad * 3.0).max(200.0), ch);
        let side_p = RectF::new(table_p.right() + m.pad, cy, side_w, ch);

        c.fill_round_rect(table_p, dp(10.0, s), theme::BG_SURFACE);
        c.stroke_round_rect(table_p, dp(10.0, s), theme::BORDER_SUBTLE, 1.0);

        let rows = self.filtered_persistence(&rep);
        let sb_w = dp(12.0, s);
        let tw = table_p.width - sb_w - dp(4.0, s);
        let hdr_h = dp(32.0, s);
        let row_h = dp(32.0, s);
        let hdr_r = RectF::new(table_p.x + 1.0, table_p.y + 1.0, table_p.width - 2.0, hdr_h);
        c.fill_rect(hdr_r, theme::BG_CHROME);
        c.draw_line(table_p.x, hdr_r.bottom(), table_p.right(), hdr_r.bottom(), theme::BORDER_SUBTLE, 1.0);

        let c_sev = dp(72.0, s);
        let c_cat = dp(74.0, s);
        let c_name = dp(148.0, s);
        let c_trust = dp(82.0, s);
        let c_mitre = dp(74.0, s);
        let c_path = (tw - c_sev - c_cat - c_name - c_trust - c_mitre - dp(16.0, s)).max(dp(100.0, s));

        let mut x = table_p.x + dp(8.0, s);
        for (lbl, cw) in [("Risk", c_sev), ("Source", c_cat), ("Entry Name", c_name), ("Signature", c_trust), ("ATT&CK", c_mitre), ("Resolved Binary Path", c_path)] {
            c.draw_text(lbl, RectF::new(x, hdr_r.y, cw - dp(6.0, s), hdr_h), self.fonts.small_bold, self.fonts.fmt_left_mid, theme::TEXT_SECONDARY);
            x += cw;
        }

        let list_r = RectF::new(table_p.x + 1.0, hdr_r.bottom() + 1.0, tw, (table_p.bottom() - hdr_r.bottom() - 2.0).max(10.0));
        self.update_scroll_metrics(list_r, table_p.right() - sb_w - dp(2.0, s), sb_w, rows.len() as f32 * row_h);

        c.set_clip(list_r);
        let first = (self.scroll_y / row_h).floor().max(0.0) as usize;
        let vis = (list_r.height / row_h).ceil() as usize + 2;
        for (i, &pi) in rows.iter().enumerate().skip(first).take(vis) {
            let y = list_r.y + i as f32 * row_h - self.scroll_y;
            let rr = RectF::new(list_r.x, y, list_r.width, row_h);
            let act = HitAction::PersistRow(pi);
            c.fill_rect(rr, if self.selected_persist == Some(pi) { theme::BG_SELECTED } else if self.is_hovered(&act) { theme::BG_ELEVATED } else if i % 2 == 1 { theme::BG_SURFACE_ALT } else { theme::BG_SURFACE });

            let p = &rep.persistence[pi];
            let mut rx = table_p.x + dp(8.0, s);
            let sb = RectF::new(rx, y + dp(6.5, s), dp(60.0, s), dp(19.0, s));
            c.fill_round_rect(sb, dp(9.0, s), with_alpha(p.severity.accent(), 36));
            c.draw_text(p.severity.label(), sb, self.fonts.tiny, self.fonts.fmt_center_mid, p.severity.accent());
            rx += c_sev;
            c.draw_text(p.category, RectF::new(rx, y, c_cat - dp(6.0, s), row_h), self.fonts.tiny, self.fonts.fmt_left_mid, theme::TEXT_SECONDARY);
            rx += c_cat;
            c.draw_text(&p.name, RectF::new(rx, y, c_name - dp(8.0, s), row_h), self.fonts.body_bold, self.fonts.fmt_left_mid, theme::TEXT_PRIMARY);
            rx += c_name;
            let tb = RectF::new(rx, y + dp(6.5, s), dp(70.0, s), dp(19.0, s));
            c.fill_round_rect(tb, dp(9.0, s), with_alpha(p.signature.status.accent(), 30));
            c.draw_text(p.signature.status.label(), tb, self.fonts.tiny, self.fonts.fmt_center_mid, p.signature.status.accent());
            rx += c_trust;
            c.draw_text(p.mitre, RectF::new(rx, y, c_mitre - dp(6.0, s), row_h), self.fonts.mono_small, self.fonts.fmt_left_mid, theme::ACCENT_INDIGO);
            rx += c_mitre;
            c.draw_text(&p.resolved_path, RectF::new(rx, y, c_path - dp(8.0, s), row_h), self.fonts.small, self.fonts.fmt_path_mid, theme::TEXT_MUTED);

            let y0 = rr.y.max(list_r.y);
            let y1 = rr.bottom().min(list_r.bottom());
            if y1 > y0 { self.push_zone(RectF::new(rr.x, y0, rr.width, y1 - y0), act, true, false); }
        }
        c.reset_clip();
        self.draw_scrollbar(c);

        let sel = self.selected_persist.and_then(|i| rep.persistence.get(i)).or_else(|| rows.first().and_then(|&i| rep.persistence.get(i))).cloned();
        self.draw_persistence_inspector(c, side_p, sel.as_ref());
    }

    fn draw_persistence_inspector(&mut self, c: &Canvas, panel: RectF, item_opt: Option<&PersistenceEntry>) {
        let s = self.scale;
        let pad = dp(14.0, s);
        c.fill_round_rect(panel, dp(10.0, s), theme::BG_SURFACE);
        c.stroke_round_rect(panel, dp(10.0, s), theme::BORDER_SUBTLE, 1.0);
        c.draw_text("Persistence inspector", RectF::new(panel.x + pad, panel.y + dp(12.0, s), panel.width - pad * 2.0, dp(16.0, s)), self.fonts.small_bold, self.fonts.fmt_left_mid, theme::TEXT_SECONDARY);
        let Some(p) = item_opt else { return; };

        let w = panel.width - pad * 2.0;
        let mut y = panel.y + dp(34.0, s);
        c.draw_text(&p.name, RectF::new(panel.x + pad, y, w - dp(76.0, s), dp(22.0, s)), self.fonts.heading, self.fonts.fmt_left_mid, theme::TEXT_PRIMARY);
        let mb = RectF::new(panel.right() - pad - dp(72.0, s), y + 1.0, dp(72.0, s), dp(19.0, s));
        c.fill_round_rect(mb, dp(4.0, s), theme::BG_ELEVATED);
        c.draw_text(p.mitre, mb, self.fonts.mono_small, self.fonts.fmt_center_mid, theme::ACCENT_INDIGO);
        y += dp(28.0, s);

        let signer_txt = if p.signature.signer.is_empty() { p.signature.status.label().to_string() } else { format!("{} ({})", p.signature.status.label(), p.signature.signer) };
        let rows = [
            ("Location", p.location.clone(), false),
            ("Authenticode trust", signer_txt, false),
            ("Assessment", p.reason.clone(), false),
            ("Command", p.raw_command.clone(), true),
            ("SHA-256", if p.sha256.is_empty() { "Unavailable".into() } else { p.sha256.clone() }, false),
        ];
        let card_h = dp(38.0, s);
        for (k, v, is_path) in rows {
            if y + card_h > panel.bottom() - dp(96.0, s) { break; }
            let r = RectF::new(panel.x + pad, y, w, card_h);
            c.fill_round_rect(r, dp(8.0, s), theme::BG_BASE);
            c.stroke_round_rect(r, dp(8.0, s), theme::BORDER_SUBTLE, 1.0);
            c.draw_text(k, RectF::new(r.x + dp(9.0, s), r.y + dp(3.0, s), r.width - dp(16.0, s), dp(13.0, s)), self.fonts.tiny, self.fonts.fmt_left_mid, theme::TEXT_MUTED);
            c.draw_text(&v, RectF::new(r.x + dp(9.0, s), r.y + dp(18.0, s), r.width - dp(16.0, s), dp(16.0, s)), if k == "SHA-256" { self.fonts.mono_small } else { self.fonts.small_bold }, if is_path { self.fonts.fmt_path_mid } else { self.fonts.fmt_left_mid }, if k == "Authenticode trust" { p.signature.status.accent() } else { theme::TEXT_PRIMARY });
            y += card_h + dp(6.0, s);
        }

        let btn_h = dp(30.0, s);
        let gap = dp(7.0, s);
        let hw = (w - gap) * 0.5;
        let row2 = panel.bottom() - pad - btn_h;
        let row1 = row2 - gap - btn_h;
        self.draw_button(c, RectF::new(panel.x + pad, row1, hw, btn_h), "Inspect PE", &HitAction::InspectPePath(p.resolved_path.clone()), Some(theme::ACCENT_INDIGO));
        self.draw_button(c, RectF::new(panel.x + pad + hw + gap, row1, hw, btn_h), "VirusTotal", &HitAction::OpenVirusTotal(p.sha256.clone()), Some(theme::ACCENT_CYAN));
        self.draw_button(c, RectF::new(panel.x + pad, row2, hw, btn_h), "Copy SHA-256", &HitAction::CopyText(p.sha256.clone(), "SHA-256 copied".into()), None);
        self.draw_button(c, RectF::new(panel.x + pad + hw + gap, row2, hw, btn_h), "Reveal File", &HitAction::RevealPath(p.resolved_path.clone()), None);
    }

    // ---------- TAB 4: PROCESS & NETWORK HUNT ----------

    fn filtered_processes(&self, rep: &TriageReport) -> Vec<usize> {
        let q = self.search_query.trim().to_ascii_lowercase();
        rep.processes
            .iter()
            .enumerate()
            .filter(|(_, pr)| {
                let ok_f = match self.hunt_filter {
                    HuntFilter::All => true,
                    HuntFilter::Flagged => pr.severity <= Severity::Medium,
                    HuntFilter::Unsigned => pr.signature.status == TrustStatus::Unsigned || pr.signature.status == TrustStatus::Untrusted,
                    HuntFilter::ExternalNet => !pr.external_peers.is_empty(),
                    HuntFilter::Verified => pr.signature.status == TrustStatus::Verified,
                };
                if !ok_f { return false; }
                q.is_empty()
                    || pr.name.to_ascii_lowercase().contains(&q)
                    || pr.pid.to_string().contains(&q)
                    || pr.exe_path.to_ascii_lowercase().contains(&q)
                    || pr.sha256.contains(&q)
                    || pr.external_peers.iter().any(|ip| ip.contains(&q))
            })
            .map(|(i, _)| i)
            .collect()
    }

    fn draw_process_hunt_tab(&mut self, c: &Canvas, m: &LayoutMetrics) {
        let s = self.scale;
        let Some(rep) = self.report.clone() else { return; };

        let pill_h = dp(26.0, s);
        let pill_y = m.body.y + m.pad;
        let mut px = m.body.x + m.pad;

        let counts = [
            rep.processes.len(),
            rep.processes.iter().filter(|p| p.severity <= Severity::Medium).count(),
            rep.processes.iter().filter(|p| p.signature.status == TrustStatus::Unsigned || p.signature.status == TrustStatus::Untrusted).count(),
            rep.processes.iter().filter(|p| !p.external_peers.is_empty()).count(),
            rep.processes.iter().filter(|p| p.signature.status == TrustStatus::Verified).count(),
        ];

        for (filt, cnt) in HuntFilter::ALL.iter().zip(counts.iter()) {
            let lbl = format!("{}  ({})", filt.label(), cnt);
            let pw = c.measure_text_width(&lbl, self.fonts.small_bold, self.fonts.fmt_center_mid) + dp(20.0, s);
            let pr = RectF::new(px, pill_y, pw, pill_h);
            let act = HitAction::HuntFilter(*filt);
            let active = self.hunt_filter == *filt;
            c.fill_round_rect(pr, dp(6.0, s), if active { theme::TEXT_PRIMARY } else if self.is_hovered(&act) { theme::BG_ELEVATED } else { theme::BG_SURFACE });
            c.stroke_round_rect(pr, dp(6.0, s), if active { theme::TEXT_PRIMARY } else { theme::BORDER_SUBTLE }, 1.0);
            c.draw_text(&lbl, pr, if active { self.fonts.small_bold } else { self.fonts.small }, self.fonts.fmt_center_mid, if active { theme::TEXT_ON_LIGHT } else { theme::TEXT_SECONDARY });
            self.push_zone(pr, act, true, false);
            px += pw + dp(6.0, s);
        }

        let cy = pill_y + pill_h + dp(10.0, s);
        let ch = (m.body.bottom() - m.pad - cy).max(80.0);
        let side_w = dp(312.0, s).min(m.body.width * 0.30).max(dp(248.0, s));
        let table_p = RectF::new(m.body.x + m.pad, cy, (m.body.width - side_w - m.pad * 3.0).max(200.0), ch);
        let side_p = RectF::new(table_p.right() + m.pad, cy, side_w, ch);

        c.fill_round_rect(table_p, dp(10.0, s), theme::BG_SURFACE);
        c.stroke_round_rect(table_p, dp(10.0, s), theme::BORDER_SUBTLE, 1.0);

        let rows = self.filtered_processes(&rep);
        let sb_w = dp(12.0, s);
        let tw = table_p.width - sb_w - dp(4.0, s);
        let hdr_h = dp(32.0, s);
        let row_h = dp(31.0, s);
        let hdr_r = RectF::new(table_p.x + 1.0, table_p.y + 1.0, table_p.width - 2.0, hdr_h);
        c.fill_rect(hdr_r, theme::BG_CHROME);
        c.draw_line(table_p.x, hdr_r.bottom(), table_p.right(), hdr_r.bottom(), theme::BORDER_SUBTLE, 1.0);

        let c_sev = dp(70.0, s);
        let c_name = dp(156.0, s);
        let c_pid = dp(58.0, s);
        let c_trust = dp(82.0, s);
        let c_net = dp(72.0, s);
        let c_path = (tw - c_sev - c_name - c_pid - c_trust - c_net - dp(16.0, s)).max(dp(100.0, s));

        let mut x = table_p.x + dp(8.0, s);
        for (lbl, cw, right) in [("Risk", c_sev, false), ("Process", c_name, false), ("PID", c_pid, true), ("Signature", c_trust, false), ("Ext Net", c_net, true), ("Executable Image Path", c_path, false)] {
            c.draw_text(lbl, RectF::new(x, hdr_r.y, cw - dp(6.0, s), hdr_h), self.fonts.small_bold, if right { self.fonts.fmt_right_mid } else { self.fonts.fmt_left_mid }, theme::TEXT_SECONDARY);
            x += cw;
        }

        let list_r = RectF::new(table_p.x + 1.0, hdr_r.bottom() + 1.0, tw, (table_p.bottom() - hdr_r.bottom() - 2.0).max(10.0));
        self.update_scroll_metrics(list_r, table_p.right() - sb_w - dp(2.0, s), sb_w, rows.len() as f32 * row_h);

        c.set_clip(list_r);
        let first = (self.scroll_y / row_h).floor().max(0.0) as usize;
        let vis = (list_r.height / row_h).ceil() as usize + 2;
        for (i, &pi) in rows.iter().enumerate().skip(first).take(vis) {
            let y = list_r.y + i as f32 * row_h - self.scroll_y;
            let rr = RectF::new(list_r.x, y, list_r.width, row_h);
            let act = HitAction::ProcessRow(pi);
            c.fill_rect(rr, if self.selected_proc == Some(pi) { theme::BG_SELECTED } else if self.is_hovered(&act) { theme::BG_ELEVATED } else if i % 2 == 1 { theme::BG_SURFACE_ALT } else { theme::BG_SURFACE });

            let pr = &rep.processes[pi];
            let mut rx = table_p.x + dp(8.0, s);
            let sb = RectF::new(rx, y + dp(6.0, s), dp(58.0, s), dp(19.0, s));
            c.fill_round_rect(sb, dp(9.0, s), with_alpha(pr.severity.accent(), 36));
            c.draw_text(pr.severity.label(), sb, self.fonts.tiny, self.fonts.fmt_center_mid, pr.severity.accent());
            rx += c_sev;
            c.draw_text(&pr.name, RectF::new(rx, y, c_name - dp(8.0, s), row_h), self.fonts.body_bold, self.fonts.fmt_left_mid, theme::TEXT_PRIMARY);
            rx += c_name;
            c.draw_text(&pr.pid.to_string(), RectF::new(rx, y, c_pid - dp(6.0, s), row_h), self.fonts.mono, self.fonts.fmt_right_mid, theme::TEXT_MUTED);
            rx += c_pid;
            let tb = RectF::new(rx + 2.0, y + dp(6.0, s), dp(70.0, s), dp(19.0, s));
            c.fill_round_rect(tb, dp(9.0, s), with_alpha(pr.signature.status.accent(), 30));
            c.draw_text(pr.signature.status.label(), tb, self.fonts.tiny, self.fonts.fmt_center_mid, pr.signature.status.accent());
            rx += c_trust;
            if !pr.external_peers.is_empty() {
                let nb = RectF::new(rx + dp(6.0, s), y + dp(6.0, s), c_net - dp(12.0, s), dp(19.0, s));
                c.fill_round_rect(nb, dp(9.0, s), with_alpha(theme::ACCENT_CYAN, 32));
                c.draw_text(&format!("{} ext", pr.external_peers.len()), nb, self.fonts.tiny, self.fonts.fmt_center_mid, theme::ACCENT_CYAN);
            } else {
                c.draw_text("—", RectF::new(rx, y, c_net - dp(8.0, s), row_h), self.fonts.small, self.fonts.fmt_right_mid, theme::TEXT_MUTED);
            }
            rx += c_net;
            c.draw_text(if pr.exe_path.is_empty() { "Protected / Kernel Image" } else { &pr.exe_path }, RectF::new(rx, y, c_path - dp(8.0, s), row_h), self.fonts.small, self.fonts.fmt_path_mid, theme::TEXT_MUTED);

            let y0 = rr.y.max(list_r.y);
            let y1 = rr.bottom().min(list_r.bottom());
            if y1 > y0 { self.push_zone(RectF::new(rr.x, y0, rr.width, y1 - y0), act, true, false); }
        }
        c.reset_clip();
        self.draw_scrollbar(c);

        let sel = self.selected_proc.and_then(|i| rep.processes.get(i)).or_else(|| rows.first().and_then(|&i| rep.processes.get(i))).cloned();
        self.draw_process_inspector(c, side_p, sel.as_ref());
    }

    fn draw_process_inspector(&mut self, c: &Canvas, panel: RectF, item_opt: Option<&ProcessHuntEntry>) {
        let s = self.scale;
        let pad = dp(14.0, s);
        c.fill_round_rect(panel, dp(10.0, s), theme::BG_SURFACE);
        c.stroke_round_rect(panel, dp(10.0, s), theme::BORDER_SUBTLE, 1.0);
        c.draw_text("Process inspector", RectF::new(panel.x + pad, panel.y + dp(12.0, s), panel.width - pad * 2.0, dp(16.0, s)), self.fonts.small_bold, self.fonts.fmt_left_mid, theme::TEXT_SECONDARY);
        let Some(pr) = item_opt else { return; };

        let w = panel.width - pad * 2.0;
        let mut y = panel.y + dp(34.0, s);
        c.draw_text(&pr.name, RectF::new(panel.x + pad, y, w - dp(76.0, s), dp(22.0, s)), self.fonts.heading, self.fonts.fmt_left_mid, theme::TEXT_PRIMARY);
        let pb = RectF::new(panel.right() - pad - dp(72.0, s), y + 1.0, dp(72.0, s), dp(19.0, s));
        c.fill_round_rect(pb, dp(4.0, s), with_alpha(pr.severity.accent(), 26));
        c.draw_text(pr.severity.label(), pb, self.fonts.tiny, self.fonts.fmt_center_mid, pr.severity.accent());
        y += dp(28.0, s);

        let peers_txt = if pr.external_peers.is_empty() { "No active external TCP peers".into() } else { pr.external_peers.iter().take(3).cloned().collect::<Vec<_>>().join(", ") };
        let signer_txt = if pr.signature.signer.is_empty() { pr.signature.status.label().into() } else { format!("{} ({})", pr.signature.status.label(), pr.signature.signer) };

        let rows = [
            ("Process / parent", format!("PID {}  •  Parent: {} ({})  •  {}", pr.pid, pr.parent_name, pr.ppid, pr.mitre)),
            ("Authenticode trust", signer_txt),
            ("Assessment", pr.reason.clone()),
            ("External TCP peers", peers_txt),
            ("SHA-256", if pr.sha256.is_empty() { "Protected".into() } else { pr.sha256.clone() }),
        ];
        let card_h = dp(38.0, s);
        for (k, v) in rows {
            if y + card_h > panel.bottom() - dp(96.0, s) { break; }
            let r = RectF::new(panel.x + pad, y, w, card_h);
            c.fill_round_rect(r, dp(8.0, s), theme::BG_BASE);
            c.stroke_round_rect(r, dp(8.0, s), theme::BORDER_SUBTLE, 1.0);
            c.draw_text(k, RectF::new(r.x + dp(9.0, s), r.y + dp(3.0, s), r.width - dp(16.0, s), dp(13.0, s)), self.fonts.tiny, self.fonts.fmt_left_mid, theme::TEXT_MUTED);
            c.draw_text(&v, RectF::new(r.x + dp(9.0, s), r.y + dp(18.0, s), r.width - dp(16.0, s), dp(16.0, s)), if k == "SHA-256" { self.fonts.mono_small } else { self.fonts.small_bold }, self.fonts.fmt_left_mid, if k == "Authenticode trust" { pr.signature.status.accent() } else if k == "External TCP peers" && !pr.external_peers.is_empty() { theme::ACCENT_INDIGO } else { theme::TEXT_PRIMARY });
            y += card_h + dp(6.0, s);
        }

        let btn_h = dp(30.0, s);
        let gap = dp(7.0, s);
        let hw = (w - gap) * 0.5;
        let row2 = panel.bottom() - pad - btn_h;
        let row1 = row2 - gap - btn_h;
        self.draw_button(c, RectF::new(panel.x + pad, row1, hw, btn_h), "Inspect PE", &HitAction::InspectPePath(pr.exe_path.clone()), Some(theme::ACCENT_INDIGO));
        self.draw_button(c, RectF::new(panel.x + pad + hw + gap, row1, hw, btn_h), "VirusTotal", &HitAction::OpenVirusTotal(pr.sha256.clone()), Some(theme::ACCENT_CYAN));
        self.draw_button(c, RectF::new(panel.x + pad, row2, hw, btn_h), "Copy SHA-256", &HitAction::CopyText(pr.sha256.clone(), "SHA-256 copied".into()), None);
        self.draw_button(c, RectF::new(panel.x + pad + hw + gap, row2, hw, btn_h), "Reveal Exe", &HitAction::RevealPath(pr.exe_path.clone()), None);
    }

    // ---------- TAB 5: MEMORY RWX & DLL SIDELOADING HUNTER ----------

    fn draw_memory_tab(&mut self, c: &Canvas, m: &LayoutMetrics) {
        let s = self.scale;
        let Some(rep) = self.report.clone() else { return; };

        let pill_h = dp(26.0, s);
        let pill_y = m.body.y + m.pad;
        let mut px = m.body.x + m.pad;
        let counts = [
            rep.memory_findings.len(),
            rep.memory_findings.iter().filter(|x| x.severity <= Severity::Medium).count(),
            rep.memory_findings.iter().filter(|x| x.kind == "RWX Private").count(),
            rep.memory_findings.iter().filter(|x| x.kind.contains("DLL")).count(),
        ];

        for (filt, cnt) in MemFilter::ALL.iter().zip(counts.iter()) {
            let lbl = format!("{}  ({})", filt.label(), cnt);
            let pw = c.measure_text_width(&lbl, self.fonts.small_bold, self.fonts.fmt_center_mid) + dp(20.0, s);
            let pr = RectF::new(px, pill_y, pw, pill_h);
            let act = HitAction::MemFilter(*filt);
            let active = self.mem_filter == *filt;
            c.fill_round_rect(pr, dp(6.0, s), if active { theme::TEXT_PRIMARY } else if self.is_hovered(&act) { theme::BG_ELEVATED } else { theme::BG_SURFACE });
            c.stroke_round_rect(pr, dp(6.0, s), if active { theme::TEXT_PRIMARY } else { theme::BORDER_SUBTLE }, 1.0);
            c.draw_text(&lbl, pr, if active { self.fonts.small_bold } else { self.fonts.small }, self.fonts.fmt_center_mid, if active { theme::TEXT_ON_LIGHT } else { theme::TEXT_SECONDARY });
            self.push_zone(pr, act, true, false);
            px += pw + dp(6.0, s);
        }

        let q = self.search_query.trim().to_ascii_lowercase();
        let rows: Vec<usize> = rep
            .memory_findings
            .iter()
            .enumerate()
            .filter(|(_, x)| {
                let ok_f = match self.mem_filter {
                    MemFilter::All => true,
                    MemFilter::Flagged => x.severity <= Severity::Medium,
                    MemFilter::Rwx => x.kind == "RWX Private",
                    MemFilter::DllSideload => x.kind.contains("DLL"),
                };
                if !ok_f { return false; }
                q.is_empty()
                    || x.process_name.to_ascii_lowercase().contains(&q)
                    || x.detail_path.to_ascii_lowercase().contains(&q)
                    || x.reason.to_ascii_lowercase().contains(&q)
                    || x.pid.to_string().contains(&q)
            })
            .map(|(i, _)| i)
            .collect();

        let cy = pill_y + pill_h + dp(10.0, s);
        let ch = (m.body.bottom() - m.pad - cy).max(80.0);
        let side_w = dp(312.0, s).min(m.body.width * 0.30).max(dp(248.0, s));
        let table_p = RectF::new(m.body.x + m.pad, cy, (m.body.width - side_w - m.pad * 3.0).max(200.0), ch);
        let side_p = RectF::new(table_p.right() + m.pad, cy, side_w, ch);

        c.fill_round_rect(table_p, dp(10.0, s), theme::BG_SURFACE);
        c.stroke_round_rect(table_p, dp(10.0, s), theme::BORDER_SUBTLE, 1.0);

        let sb_w = dp(12.0, s);
        let tw = table_p.width - sb_w - dp(4.0, s);
        let hdr_h = dp(32.0, s);
        let row_h = dp(32.0, s);
        let hdr_r = RectF::new(table_p.x + 1.0, table_p.y + 1.0, table_p.width - 2.0, hdr_h);
        c.fill_rect(hdr_r, theme::BG_CHROME);
        c.draw_line(table_p.x, hdr_r.bottom(), table_p.right(), hdr_r.bottom(), theme::BORDER_SUBTLE, 1.0);

        let c_sev = dp(70.0, s);
        let c_kind = dp(96.0, s);
        let c_proc = dp(148.0, s);
        let c_addr = dp(112.0, s);
        let c_prot = dp(52.0, s);
        let c_path = (tw - c_sev - c_kind - c_proc - c_addr - c_prot - dp(16.0, s)).max(dp(100.0, s));

        let mut hx = table_p.x + dp(8.0, s);
        for (lbl, cw) in [("Risk", c_sev), ("Technique", c_kind), ("Host Process", c_proc), ("Base Address", c_addr), ("Prot", c_prot), ("Module / Target Path", c_path)] {
            c.draw_text(lbl, RectF::new(hx, hdr_r.y, cw - dp(6.0, s), hdr_h), self.fonts.small_bold, self.fonts.fmt_left_mid, theme::TEXT_SECONDARY);
            hx += cw;
        }

        let list_r = RectF::new(table_p.x + 1.0, hdr_r.bottom() + 1.0, tw, (table_p.bottom() - hdr_r.bottom() - 2.0).max(10.0));
        self.update_scroll_metrics(list_r, table_p.right() - sb_w - dp(2.0, s), sb_w, rows.len() as f32 * row_h);

        c.set_clip(list_r);
        let first = (self.scroll_y / row_h).floor().max(0.0) as usize;
        let vis = (list_r.height / row_h).ceil() as usize + 2;
        for (i, &mi) in rows.iter().enumerate().skip(first).take(vis) {
            let y = list_r.y + i as f32 * row_h - self.scroll_y;
            let rr = RectF::new(list_r.x, y, list_r.width, row_h);
            let act = HitAction::MemRow(mi);
            c.fill_rect(rr, if self.selected_mem == Some(mi) { theme::BG_SELECTED } else if self.is_hovered(&act) { theme::BG_ELEVATED } else if i % 2 == 1 { theme::BG_SURFACE_ALT } else { theme::BG_SURFACE });

            let mf = &rep.memory_findings[mi];
            let mut x = table_p.x + dp(8.0, s);
            let sb = RectF::new(x, y + dp(6.5, s), dp(58.0, s), dp(19.0, s));
            c.fill_round_rect(sb, dp(9.0, s), with_alpha(mf.severity.accent(), 36));
            c.draw_text(mf.severity.label(), sb, self.fonts.tiny, self.fonts.fmt_center_mid, mf.severity.accent());
            x += c_sev;
            c.draw_text(mf.kind, RectF::new(x, y, c_kind - dp(6.0, s), row_h), self.fonts.small_bold, self.fonts.fmt_left_mid, theme::ACCENT_CYAN);
            x += c_kind;
            c.draw_text(&format!("{} ({})", mf.process_name, mf.pid), RectF::new(x, y, c_proc - dp(8.0, s), row_h), self.fonts.body_bold, self.fonts.fmt_left_mid, theme::TEXT_PRIMARY);
            x += c_proc;
            c.draw_text(&format!("0x{:X}", mf.address), RectF::new(x, y, c_addr - dp(6.0, s), row_h), self.fonts.mono_small, self.fonts.fmt_left_mid, theme::TEXT_SECONDARY);
            x += c_addr;
            let pcol = if mf.protection == "RWX" { theme::ACCENT_CRIMSON } else { theme::ACCENT_INDIGO };
            let pb = RectF::new(x, y + dp(6.5, s), dp(42.0, s), dp(19.0, s));
            c.fill_round_rect(pb, dp(4.0, s), with_alpha(pcol, 32));
            c.draw_text(mf.protection, pb, self.fonts.tiny, self.fonts.fmt_center_mid, pcol);
            x += c_prot;
            c.draw_text(&mf.detail_path, RectF::new(x, y, c_path - dp(8.0, s), row_h), self.fonts.small, self.fonts.fmt_path_mid, theme::TEXT_MUTED);

            let y0 = rr.y.max(list_r.y);
            let y1 = rr.bottom().min(list_r.bottom());
            if y1 > y0 { self.push_zone(RectF::new(rr.x, y0, rr.width, y1 - y0), act, true, false); }
        }
        c.reset_clip();
        if rows.is_empty() {
            c.draw_text("No unbacked RWX memory or DLL sideloading anomalies detected", list_r, self.fonts.small, self.fonts.fmt_center_mid, theme::ACCENT_EMERALD);
        }
        self.draw_scrollbar(c);

        let sel = self.selected_mem.and_then(|i| rep.memory_findings.get(i)).or_else(|| rows.first().and_then(|&i| rep.memory_findings.get(i))).cloned();
        self.draw_memory_inspector(c, side_p, sel.as_ref());
    }

    fn draw_memory_inspector(&mut self, c: &Canvas, panel: RectF, mf_opt: Option<&MemoryFinding>) {
        let s = self.scale;
        let pad = dp(14.0, s);
        c.fill_round_rect(panel, dp(10.0, s), theme::BG_SURFACE);
        c.stroke_round_rect(panel, dp(10.0, s), theme::BORDER_SUBTLE, 1.0);
        c.draw_text("Memory & module inspector", RectF::new(panel.x + pad, panel.y + dp(12.0, s), panel.width - pad * 2.0, dp(16.0, s)), self.fonts.small_bold, self.fonts.fmt_left_mid, theme::TEXT_SECONDARY);
        let Some(mf) = mf_opt else { return; };

        let w = panel.width - pad * 2.0;
        let mut y = panel.y + dp(34.0, s);
        c.draw_text(&format!("{} (PID {})", mf.process_name, mf.pid), RectF::new(panel.x + pad, y, w - dp(76.0, s), dp(22.0, s)), self.fonts.heading, self.fonts.fmt_left_mid, theme::TEXT_PRIMARY);
        let mb = RectF::new(panel.right() - pad - dp(72.0, s), y + 1.0, dp(72.0, s), dp(19.0, s));
        c.fill_round_rect(mb, dp(4.0, s), theme::BG_ELEVATED);
        c.draw_text(mf.mitre, mb, self.fonts.mono_small, self.fonts.fmt_center_mid, theme::ACCENT_INDIGO);
        y += dp(28.0, s);

        let avail_bottom = panel.bottom() - dp(52.0, s);
        let fields: [(&str, String, f32, bool); 4] = [
            ("Detection type", format!("{}  •  Protection: {}", mf.kind, mf.protection), dp(42.0, s), false),
            ("Base address / size", format!("0x{:016X}  ({} KB)", mf.address, mf.region_size / 1024), dp(42.0, s), true),
            ("Forensic assessment", mf.reason.clone(), dp(84.0, s), false),
            ("Target binary / DLL", mf.detail_path.clone(), dp(72.0, s), true),
        ];
        for (k, v, card_h, is_mono) in fields {
            let h = card_h.min((avail_bottom - y - dp(6.0, s)).max(0.0));
            if h < dp(36.0, s) { break; }
            let r = RectF::new(panel.x + pad, y, w, h);
            c.fill_round_rect(r, dp(8.0, s), theme::BG_BASE);
            c.stroke_round_rect(r, dp(8.0, s), theme::BORDER_SUBTLE, 1.0);
            c.draw_text(k, RectF::new(r.x + dp(9.0, s), r.y + dp(4.0, s), r.width - dp(16.0, s), dp(14.0, s)), self.fonts.tiny, self.fonts.fmt_left_mid, theme::TEXT_MUTED);
            c.draw_text(
                &v,
                RectF::new(r.x + dp(9.0, s), r.y + dp(20.0, s), r.width - dp(18.0, s), (r.height - dp(24.0, s)).max(dp(16.0, s))),
                if is_mono { self.fonts.mono_small } else if h <= dp(44.0, s) { self.fonts.small_bold } else { self.fonts.small },
                self.fonts.fmt_left_wrap,
                theme::TEXT_PRIMARY,
            );
            y += h + dp(6.0, s);
        }

        let btn_h = dp(30.0, s);
        let gap = dp(7.0, s);
        let hw = (w - gap) * 0.5;
        let row = panel.bottom() - pad - btn_h;
        self.draw_button(c, RectF::new(panel.x + pad, row, hw, btn_h), "Inspect PE", &HitAction::InspectPePath(mf.detail_path.clone()), Some(theme::ACCENT_INDIGO));
        self.draw_button(c, RectF::new(panel.x + pad + hw + gap, row, hw, btn_h), "Reveal File", &HitAction::RevealPath(mf.detail_path.clone()), None);
    }

    // ---------- TAB 6: DEEP DFIR ARTIFACTS ----------

    fn draw_artifacts_tab(&mut self, c: &Canvas, m: &LayoutMetrics) {
        let s = self.scale;
        let Some(rep) = self.report.clone() else { return; };

        let pill_h = dp(26.0, s);
        let pill_y = m.body.y + m.pad;
        let mut px = m.body.x + m.pad;
        let counts = [
            rep.artifacts.len(),
            rep.artifacts.iter().filter(|a| a.severity <= Severity::Medium).count(),
            rep.artifacts.iter().filter(|a| a.kind == "Scheduled Task").count(),
            rep.artifacts.iter().filter(|a| a.kind == "AV Exclusion").count(),
            rep.artifacts.iter().filter(|a| a.kind == "Named Pipe").count(),
            rep.artifacts.iter().filter(|a| a.kind == "Hosts File").count(),
            rep.artifacts.iter().filter(|a| a.kind == "NTFS ADS").count(),
            rep.artifacts.iter().filter(|a| a.kind == "Firewall").count(),
            rep.artifacts.iter().filter(|a| a.kind == "Local Admin").count(),
        ];

        for (filt, cnt) in ArtFilter::ALL.iter().zip(counts.iter()) {
            let lbl = format!("{} ({})", filt.label(), cnt);
            let pw = c.measure_text_width(&lbl, self.fonts.small_bold, self.fonts.fmt_center_mid) + dp(18.0, s);
            if px + pw > m.body.right() - m.pad { break; }
            let pr = RectF::new(px, pill_y, pw, pill_h);
            let act = HitAction::ArtFilter(*filt);
            let active = self.art_filter == *filt;
            c.fill_round_rect(pr, dp(6.0, s), if active { theme::TEXT_PRIMARY } else if self.is_hovered(&act) { theme::BG_ELEVATED } else { theme::BG_SURFACE });
            c.stroke_round_rect(pr, dp(6.0, s), if active { theme::TEXT_PRIMARY } else { theme::BORDER_SUBTLE }, 1.0);
            c.draw_text(&lbl, pr, if active { self.fonts.small_bold } else { self.fonts.small }, self.fonts.fmt_center_mid, if active { theme::TEXT_ON_LIGHT } else { theme::TEXT_SECONDARY });
            self.push_zone(pr, act, true, false);
            px += pw + dp(5.0, s);
        }

        let q = self.search_query.trim().to_ascii_lowercase();
        let rows: Vec<usize> = rep
            .artifacts
            .iter()
            .enumerate()
            .filter(|(_, a)| {
                let ok_f = match self.art_filter {
                    ArtFilter::All => true,
                    ArtFilter::Flagged => a.severity <= Severity::Medium,
                    ArtFilter::Tasks => a.kind == "Scheduled Task",
                    ArtFilter::Exclusions => a.kind == "AV Exclusion",
                    ArtFilter::Pipes => a.kind == "Named Pipe",
                    ArtFilter::Hosts => a.kind == "Hosts File",
                    ArtFilter::Ads => a.kind == "NTFS ADS",
                    ArtFilter::Firewall => a.kind == "Firewall",
                    ArtFilter::Admins => a.kind == "Local Admin",
                };
                if !ok_f { return false; }
                q.is_empty()
                    || a.name.to_ascii_lowercase().contains(&q)
                    || a.target.to_ascii_lowercase().contains(&q)
                    || a.detail.to_ascii_lowercase().contains(&q)
                    || a.mitre.to_ascii_lowercase().contains(&q)
            })
            .map(|(i, _)| i)
            .collect();

        let cy = pill_y + pill_h + dp(10.0, s);
        let ch = (m.body.bottom() - m.pad - cy).max(80.0);
        let side_w = dp(312.0, s).min(m.body.width * 0.30).max(dp(248.0, s));
        let panel = RectF::new(m.body.x + m.pad, cy, (m.body.width - side_w - m.pad * 3.0).max(200.0), ch);
        let side_p = RectF::new(panel.right() + m.pad, cy, side_w, ch);
        c.fill_round_rect(panel, dp(10.0, s), theme::BG_SURFACE);
        c.stroke_round_rect(panel, dp(10.0, s), theme::BORDER_SUBTLE, 1.0);

        let sb_w = dp(12.0, s);
        let tw = panel.width - sb_w - dp(4.0, s);
        let hdr_h = dp(32.0, s);
        let row_h = dp(38.0, s);
        let hdr_r = RectF::new(panel.x + 1.0, panel.y + 1.0, panel.width - 2.0, hdr_h);
        c.fill_rect(hdr_r, theme::BG_CHROME);
        c.draw_line(panel.x, hdr_r.bottom(), panel.right(), hdr_r.bottom(), theme::BORDER_SUBTLE, 1.0);

        let c_sev = dp(70.0, s);
        let c_kind = dp(100.0, s);
        let c_mit = dp(74.0, s);
        let c_name = dp(192.0, s);
        let c_det = (tw - c_sev - c_kind - c_mit - c_name - dp(16.0, s)).max(dp(120.0, s));

        let mut hx = panel.x + dp(10.0, s);
        for (lbl, cw) in [("Risk", c_sev), ("Artifact Type", c_kind), ("ATT&CK", c_mit), ("Artifact / Key", c_name), ("Forensic Evidence", c_det)] {
            c.draw_text(lbl, RectF::new(hx, hdr_r.y, cw - dp(6.0, s), hdr_h), self.fonts.small_bold, self.fonts.fmt_left_mid, theme::TEXT_SECONDARY);
            hx += cw;
        }

        let list_r = RectF::new(panel.x + 1.0, hdr_r.bottom() + 1.0, tw, (panel.bottom() - hdr_r.bottom() - 2.0).max(10.0));
        self.update_scroll_metrics(list_r, panel.right() - sb_w - dp(2.0, s), sb_w, rows.len() as f32 * row_h);

        c.set_clip(list_r);
        let first = (self.scroll_y / row_h).floor().max(0.0) as usize;
        let vis = (list_r.height / row_h).ceil() as usize + 2;
        for (i, &ai) in rows.iter().enumerate().skip(first).take(vis) {
            let y = list_r.y + i as f32 * row_h - self.scroll_y;
            let rr = RectF::new(list_r.x, y, list_r.width, row_h);
            let act = HitAction::ArtRow(ai);
            c.fill_rect(rr, if self.selected_art == Some(ai) { theme::BG_SELECTED } else if self.is_hovered(&act) { theme::BG_ELEVATED } else if i % 2 == 1 { theme::BG_SURFACE_ALT } else { theme::BG_SURFACE });

            let art: &ArtifactEntry = &rep.artifacts[ai];
            let mut x = panel.x + dp(10.0, s);
            let sb = RectF::new(x, y + dp(9.0, s), dp(58.0, s), dp(19.0, s));
            c.fill_round_rect(sb, dp(4.0, s), with_alpha(art.severity.accent(), 26));
            c.draw_text(art.severity.label(), sb, self.fonts.tiny, self.fonts.fmt_center_mid, art.severity.accent());
            x += c_sev;
            c.draw_text(art.kind, RectF::new(x, y, c_kind - dp(6.0, s), row_h), self.fonts.small, self.fonts.fmt_left_mid, theme::TEXT_SECONDARY);
            x += c_kind;
            c.draw_text(art.mitre, RectF::new(x, y, c_mit - dp(6.0, s), row_h), self.fonts.mono_small, self.fonts.fmt_left_mid, theme::ACCENT_INDIGO);
            x += c_mit;
            c.draw_text(&art.name, RectF::new(x, y, c_name - dp(8.0, s), row_h), self.fonts.body_bold, self.fonts.fmt_left_mid, theme::TEXT_PRIMARY);
            x += c_name;
            c.draw_text(&art.detail, RectF::new(x, y + dp(3.0, s), c_det - dp(10.0, s), dp(16.0, s)), self.fonts.small, self.fonts.fmt_left_mid, theme::TEXT_PRIMARY);
            c.draw_text(&art.target, RectF::new(x, y + dp(19.0, s), c_det - dp(10.0, s), dp(15.0, s)), self.fonts.tiny, self.fonts.fmt_path_mid, theme::TEXT_MUTED);

            let y0 = rr.y.max(list_r.y);
            let y1 = rr.bottom().min(list_r.bottom());
            if y1 > y0 { self.push_zone(RectF::new(rr.x, y0, rr.width, y1 - y0), act, true, false); }
        }
        c.reset_clip();
        self.draw_scrollbar(c);

        // Right-hand Deep Artifact Forensic Inspector (NEW UX flow!)
        let sel = self.selected_art.and_then(|i| rep.artifacts.get(i)).or_else(|| rows.first().and_then(|&i| rep.artifacts.get(i))).cloned();
        self.draw_artifact_inspector(c, side_p, sel.as_ref());
    }

    fn draw_artifact_inspector(&mut self, c: &Canvas, panel: RectF, art_opt: Option<&ArtifactEntry>) {
        let s = self.scale;
        let pad = dp(14.0, s);
        c.fill_round_rect(panel, dp(10.0, s), theme::BG_SURFACE);
        c.stroke_round_rect(panel, dp(10.0, s), theme::BORDER_SUBTLE, 1.0);
        c.draw_text("Artifact inspector", RectF::new(panel.x + pad, panel.y + dp(12.0, s), panel.width - pad * 2.0, dp(16.0, s)), self.fonts.small_bold, self.fonts.fmt_left_mid, theme::TEXT_SECONDARY);
        let Some(art) = art_opt else { return; };

        let w = panel.width - pad * 2.0;
        let mut y = panel.y + dp(34.0, s);
        c.draw_text(&art.name, RectF::new(panel.x + pad, y, w - dp(76.0, s), dp(22.0, s)), self.fonts.heading, self.fonts.fmt_left_mid, theme::TEXT_PRIMARY);
        let mb = RectF::new(panel.right() - pad - dp(72.0, s), y + 1.0, dp(72.0, s), dp(19.0, s));
        c.fill_round_rect(mb, dp(4.0, s), theme::BG_ELEVATED);
        c.draw_text(art.mitre, mb, self.fonts.mono_small, self.fonts.fmt_center_mid, theme::ACCENT_INDIGO);
        y += dp(28.0, s);

        let avail_bottom = panel.bottom() - dp(52.0, s);
        let fields: [(&str, String, f32, bool); 3] = [
            ("Artifact category", format!("{}  •  Risk: {}", art.kind, art.severity.label()), dp(42.0, s), false),
            ("Forensic evidence", art.detail.clone(), dp(126.0, s), false),
            ("Target path / object", art.target.clone(), dp(84.0, s), true),
        ];
        for (k, v, card_h, is_mono) in fields {
            let h = card_h.min((avail_bottom - y - dp(6.0, s)).max(0.0));
            if h < dp(36.0, s) { break; }
            let r = RectF::new(panel.x + pad, y, w, h);
            c.fill_round_rect(r, dp(8.0, s), theme::BG_BASE);
            c.stroke_round_rect(r, dp(8.0, s), theme::BORDER_SUBTLE, 1.0);
            c.draw_text(k, RectF::new(r.x + dp(9.0, s), r.y + dp(4.0, s), r.width - dp(16.0, s), dp(14.0, s)), self.fonts.tiny, self.fonts.fmt_left_mid, theme::TEXT_MUTED);
            c.draw_text(
                &v,
                RectF::new(r.x + dp(9.0, s), r.y + dp(20.0, s), r.width - dp(18.0, s), (r.height - dp(24.0, s)).max(dp(16.0, s))),
                if is_mono { self.fonts.mono_small } else if h <= dp(44.0, s) { self.fonts.small_bold } else { self.fonts.small },
                self.fonts.fmt_left_wrap,
                theme::TEXT_PRIMARY,
            );
            y += h + dp(6.0, s);
        }

        let btn_h = dp(30.0, s);
        let gap = dp(7.0, s);
        let row = panel.bottom() - pad - btn_h;
        let has_file = art.target.contains(":\\");
        if has_file {
            let hw = (w - gap) * 0.5;
            self.draw_button(c, RectF::new(panel.x + pad, row, hw, btn_h), "Copy evidence", &HitAction::CopyText(format!("{} | {} | {}", art.name, art.detail, art.target), "Artifact evidence copied".into()), Some(theme::ACCENT_INDIGO));
            self.draw_button(c, RectF::new(panel.x + pad + hw + gap, row, hw, btn_h), "Reveal target", &HitAction::RevealPath(art.target.clone()), None);
        } else {
            self.draw_button(c, RectF::new(panel.x + pad, row, w, btn_h), "Copy evidence", &HitAction::CopyText(format!("{} | {} | {}", art.name, art.detail, art.target), "Artifact evidence copied".into()), Some(theme::ACCENT_INDIGO));
        }
    }

    // ---------- TAB 7: PE BINARY FORENSICS LAB ----------

    fn draw_pe_forensics_tab(&mut self, c: &Canvas, m: &LayoutMetrics) {
        let s = self.scale;
        let pad = m.pad;
        let gap = dp(10.0, s);
        let inner_w = m.body.width - pad * 2.0;

        let Some(pe) = self.pe_report.clone() else {
            c.draw_text("Drop any .exe, .dll, or .sys file here — or click 'Inspect PE...'", m.body, self.fonts.heading, self.fonts.fmt_center_mid, theme::TEXT_MUTED);
            return;
        };

        let top_h = dp(146.0, s);
        let top = RectF::new(m.body.x + pad, m.body.y + pad, inner_w, top_h);
        c.fill_round_rect(top, dp(10.0, s), theme::BG_SURFACE);
        c.stroke_round_rect(top, dp(10.0, s), theme::BORDER_SUBTLE, 1.0);

        let p = dp(16.0, s);
        let right_actions_w = dp(352.0, s);
        c.draw_text(&pe.file_name, RectF::new(top.x + p, top.y + dp(12.0, s), top.width - p * 2.0 - right_actions_w, dp(22.0, s)), self.fonts.title, self.fonts.fmt_left_mid, theme::TEXT_PRIMARY);
        c.draw_text(&pe.file_path, RectF::new(top.x + p, top.y + dp(34.0, s), top.width - p * 2.0 - right_actions_w, dp(16.0, s)), self.fonts.small, self.fonts.fmt_path_mid, theme::TEXT_SECONDARY);

        let bx = top.right() - p - right_actions_w;
        let bgap = dp(6.0, s);
        let bw = (right_actions_w - bgap * 2.0) / 3.0;
        self.draw_button(c, RectF::new(bx, top.y + dp(14.0, s), bw, dp(28.0, s)), "Copy SHA-256", &HitAction::CopyText(pe.sha256.clone(), "SHA-256 copied".into()), None);
        self.draw_button(c, RectF::new(bx + bw + bgap, top.y + dp(14.0, s), bw, dp(28.0, s)), "Copy Imphash", &HitAction::CopyText(pe.imphash.clone(), "Imphash copied".into()), None);
        self.draw_button(c, RectF::new(bx + (bw + bgap) * 2.0, top.y + dp(14.0, s), bw, dp(28.0, s)), "VirusTotal", &HitAction::OpenVirusTotal(pe.sha256.clone()), Some(theme::ACCENT_CYAN));

        let ov_txt = if pe.overlay_bytes > 0 { format!("{} KB", pe.overlay_bytes / 1024) } else { "None".into() };
        let exp_txt = if pe.export_count > 0 && !pe.export_name.is_empty() {
            format!("{} exp ({})", pe.export_count, pe.export_name)
        } else if pe.export_count > 0 {
            format!("{} exp", pe.export_count)
        } else {
            "0 exp".into()
        };
        let meta = format!(
            "{}{}  •  {}  •  {} KB  •  Built {}  •  Ent {:.2}  •  Ov {}  •  Imp {}/{}  •  {}  •  {}",
            pe.arch, if pe.is_dll { " DLL" } else { "" }, pe.subsystem, pe.file_size / 1024, pe.compile_utc, pe.overall_entropy, ov_txt, pe.imported_dll_count, pe.imported_api_count,
            exp_txt,
            if pe.signature.signer.is_empty() { pe.signature.status.label().to_string() } else { format!("{} ({})", pe.signature.status.label(), pe.signature.signer) }
        );
        c.draw_text(&meta, RectF::new(top.x + p, top.y + dp(56.0, s), top.width - p * 2.0, dp(18.0, s)), self.fonts.small_bold, self.fonts.fmt_left_mid, theme::ACCENT_CYAN);
        let imp_disp = if pe.imphash.is_empty() { "N/A" } else { &pe.imphash };
        c.draw_text(&format!("SHA-256: {}   |   Imphash: {}   |   MD5: {}", pe.sha256, imp_disp, pe.md5), RectF::new(top.x + p, top.y + dp(78.0, s), top.width - p * 2.0, dp(18.0, s)), self.fonts.mono_small, self.fonts.fmt_left_mid, theme::TEXT_SECONDARY);

        let mut mx = top.x + p;
        let my = top.y + dp(106.0, s);
        let mh = dp(24.0, s);
        for (lbl, enabled) in [
            ("ASLR", pe.has_aslr),
            ("High-Entropy VA", pe.has_high_entropy_va),
            ("DEP / NX", pe.has_dep),
            ("Control Flow Guard", pe.has_cfg),
            ("Force Integrity", pe.has_force_integrity),
            ("No SEH", pe.has_no_seh),
            ("Embedded Cert", pe.has_embedded_sig_dir),
        ] {
            let txt = if enabled { format!("+ {}", lbl) } else { format!("- {}", lbl) };
            let mw = c.measure_text_width(&txt, self.fonts.tiny, self.fonts.fmt_center_mid) + dp(16.0, s);
            if mx + mw > top.right() - p { break; }
            let mr = RectF::new(mx, my, mw, mh);
            let col = if enabled { theme::ACCENT_EMERALD } else { theme::TEXT_MUTED };
            c.fill_round_rect(mr, dp(12.0, s), with_alpha(col, if enabled { 34 } else { 22 }));
            c.stroke_round_rect(mr, dp(12.0, s), with_alpha(col, if enabled { 130 } else { 60 }), 1.0);
            c.draw_text(&txt, mr, self.fonts.tiny, self.fonts.fmt_center_mid, col);
            mx += mw + dp(6.0, s);
        }

        let bot_y = top.bottom() + gap;
        let bot_h = (m.body.bottom() - pad - bot_y).max(100.0);
        let left_w = (inner_w - gap) * 0.52;
        let right_w = inner_w - gap - left_w;
        let left_p = RectF::new(m.body.x + pad, bot_y, left_w, bot_h);
        let right_p = RectF::new(left_p.right() + gap, bot_y, right_w, bot_h);

        c.fill_round_rect(left_p, dp(10.0, s), theme::BG_SURFACE);
        c.stroke_round_rect(left_p, dp(10.0, s), theme::BORDER_SUBTLE, 1.0);
        let hdr_h = dp(32.0, s);
        c.fill_rect(RectF::new(left_p.x + 1.0, left_p.y + 1.0, left_p.width - 2.0, hdr_h), theme::BG_CHROME);
        c.draw_text(&format!("PE sections & Shannon entropy ({} sections)", pe.sections.len()), RectF::new(left_p.x + p, left_p.y, left_p.width - p * 2.0, hdr_h), self.fonts.small_bold, self.fonts.fmt_left_mid, theme::TEXT_SECONDARY);
        c.draw_line(left_p.x, left_p.y + hdr_h, left_p.right(), left_p.y + hdr_h, theme::BORDER_SUBTLE, 1.0);

        let c_sn = dp(78.0, s);
        let c_perm = dp(56.0, s);
        let c_vsz = dp(76.0, s);
        let c_rsz = dp(76.0, s);
        let c_ent = (left_p.width - p * 2.0 - c_sn - c_perm - c_vsz - c_rsz).max(dp(100.0, s));
        let col_h = dp(22.0, s);
        let mut hx = left_p.x + p;
        for (lbl, cw, right) in [("Section", c_sn, false), ("Perms", c_perm, false), ("Virtual", c_vsz - dp(6.0, s), true), ("Raw Size", c_rsz - dp(6.0, s), true), ("Shannon Entropy (0-8 bits/B)", c_ent, false)] {
            c.draw_text(lbl, RectF::new(hx, left_p.y + hdr_h + 2.0, cw, col_h), self.fonts.tiny, if right { self.fonts.fmt_right_mid } else { self.fonts.fmt_left_mid }, theme::TEXT_MUTED);
            hx += if right { cw + dp(6.0, s) } else { cw };
        }

        let mut sy = left_p.y + hdr_h + col_h + dp(4.0, s);
        let row_h = dp(27.0, s);
        let notes_res = if pe.risk_notes.is_empty() { dp(10.0, s) } else { dp(24.0, s) + pe.risk_notes.len().min(4) as f32 * dp(20.0, s) };
        let max_sy = left_p.bottom() - notes_res;

        for (i, sec) in pe.sections.iter().enumerate() {
            if sy + row_h > max_sy { break; }
            if i % 2 == 1 { c.fill_rect(RectF::new(left_p.x + 2.0, sy, left_p.width - 4.0, row_h), theme::BG_SURFACE_ALT); }
            let mut sx = left_p.x + p;
            c.draw_text(&sec.name, RectF::new(sx, sy, c_sn, row_h), self.fonts.mono, self.fonts.fmt_left_mid, theme::TEXT_PRIMARY);
            sx += c_sn;
            let pcol = if sec.is_rwx { theme::ACCENT_CRIMSON } else if sec.executable { theme::ACCENT_CYAN } else { theme::TEXT_SECONDARY };
            let pb = RectF::new(sx, sy + dp(5.0, s), dp(44.0, s), dp(18.0, s));
            c.fill_round_rect(pb, dp(4.0, s), with_alpha(pcol, 32));
            c.draw_text(&sec.perm_string(), pb, self.fonts.mono_small, self.fonts.fmt_center_mid, pcol);
            sx += c_perm;
            c.draw_text(&format!("{} KB", sec.virtual_size / 1024), RectF::new(sx, sy, c_vsz - dp(6.0, s), row_h), self.fonts.mono_small, self.fonts.fmt_right_mid, theme::TEXT_SECONDARY);
            sx += c_vsz;
            c.draw_text(&format!("{} KB", sec.raw_size / 1024), RectF::new(sx, sy, c_rsz - dp(6.0, s), row_h), self.fonts.mono_small, self.fonts.fmt_right_mid, theme::TEXT_MUTED);
            sx += c_rsz;

            let ecol = if sec.entropy >= 7.2 { theme::ACCENT_CRIMSON } else if sec.entropy >= 6.5 { theme::ACCENT_AMBER } else { theme::ACCENT_EMERALD };
            let val_w = dp(42.0, s);
            let bw = (c_ent - val_w - dp(10.0, s)).max(dp(24.0, s));
            let br = RectF::new(sx + dp(6.0, s), sy + (row_h - dp(7.0, s)) * 0.5, bw, dp(7.0, s));
            c.fill_round_rect(br, dp(3.5, s), theme::BG_BASE);
            if sec.entropy > 0.01 {
                c.fill_round_rect(RectF::new(br.x, br.y, (br.width * (sec.entropy / 8.0).clamp(0.0, 1.0)).max(dp(3.0, s)), br.height), dp(3.5, s), ecol);
            }
            c.draw_text(&format!("{:.2}", sec.entropy), RectF::new(br.right() + dp(4.0, s), sy, val_w, row_h), self.fonts.mono_small, self.fonts.fmt_right_mid, ecol);
            sy += row_h;
        }

        if !pe.risk_notes.is_empty() {
            let ny0 = left_p.bottom() - notes_res + dp(4.0, s);
            c.draw_line(left_p.x + p, ny0, left_p.right() - p, ny0, theme::BORDER_SUBTLE, 1.0);
            let mut ny = ny0 + dp(6.0, s);
            for note in pe.risk_notes.iter().take(4) {
                let ncol = if note.starts_with("CRITICAL") || note.starts_with("HIGH") { theme::ACCENT_CRIMSON } else if note.starts_with("WARN") || note.starts_with("MEDIUM") { theme::ACCENT_AMBER } else { theme::ACCENT_CYAN };
                c.fill_circle(left_p.x + p + dp(4.0, s), ny + dp(9.0, s), dp(3.2, s), ncol);
                c.draw_text(note, RectF::new(left_p.x + p + dp(14.0, s), ny, left_p.width - p * 2.0 - dp(14.0, s), dp(18.0, s)), self.fonts.small, self.fonts.fmt_left_mid, ncol);
                ny += dp(20.0, s);
            }
        }

        c.fill_round_rect(right_p, dp(10.0, s), theme::BG_SURFACE);
        c.stroke_round_rect(right_p, dp(10.0, s), theme::BORDER_SUBTLE, 1.0);
        c.fill_rect(RectF::new(right_p.x + 1.0, right_p.y + 1.0, right_p.width - 2.0, hdr_h), theme::BG_CHROME);
        c.draw_text(&format!("Sensitive imports ({}) & extracted IOCs", pe.flagged_imports.len()), RectF::new(right_p.x + p, right_p.y, right_p.width - p * 2.0, hdr_h), self.fonts.small_bold, self.fonts.fmt_left_mid, theme::TEXT_SECONDARY);
        c.draw_line(right_p.x, right_p.y + hdr_h, right_p.right(), right_p.y + hdr_h, theme::BORDER_SUBTLE, 1.0);

        let mut ry = right_p.y + hdr_h + dp(8.0, s);
        let split_y = right_p.y + right_p.height * 0.56;
        if pe.flagged_imports.is_empty() {
            c.draw_text("No high-sensitivity injection/credential Win32 APIs in Import Table", RectF::new(right_p.x + p, ry, right_p.width - p * 2.0, dp(22.0, s)), self.fonts.small, self.fonts.fmt_left_mid, theme::ACCENT_EMERALD);
        } else {
            for imp in &pe.flagged_imports {
                if ry + dp(24.0, s) > split_y { break; }
                let icol = match imp.severity { "HIGH" => theme::ACCENT_CRIMSON, "MEDIUM" => theme::ACCENT_AMBER, _ => theme::ACCENT_CYAN };
                let b = RectF::new(right_p.x + p, ry + dp(2.0, s), dp(108.0, s), dp(18.0, s));
                c.fill_round_rect(b, dp(9.0, s), with_alpha(icol, 32));
                c.draw_text(imp.capability, b, self.fonts.tiny, self.fonts.fmt_center_mid, icol);
                c.draw_text(&imp.api, RectF::new(b.right() + dp(10.0, s), ry, right_p.width * 0.42, dp(22.0, s)), self.fonts.mono_small, self.fonts.fmt_left_mid, theme::TEXT_PRIMARY);
                c.draw_text(&imp.dll, RectF::new(right_p.right() - p - dp(104.0, s), ry, dp(104.0, s), dp(22.0, s)), self.fonts.tiny, self.fonts.fmt_right_mid, theme::TEXT_MUTED);
                ry += dp(24.0, s);
            }
        }

        c.draw_line(right_p.x + p, split_y + dp(4.0, s), right_p.right() - p, split_y + dp(4.0, s), theme::BORDER_SUBTLE, 1.0);
        let mut iy = split_y + dp(10.0, s);
        c.draw_text("Static string IOCs & YARA-lite hits", RectF::new(right_p.x + p, iy, right_p.width - p * 2.0, dp(16.0, s)), self.fonts.small_bold, self.fonts.fmt_left_mid, theme::TEXT_SECONDARY);
        iy += dp(20.0, s);

        let mut iocs: Vec<(&str, &str, u32)> = Vec::new();
        if !pe.pdb_path.is_empty() { iocs.push(("PDB", pe.pdb_path.as_str(), theme::ACCENT_INDIGO)); }
        for r in pe.rule_hits.iter().take(3) { iocs.push(("RULE", r.as_str(), theme::ACCENT_CRIMSON)); }
        for u in pe.ioc_urls.iter().take(4) { iocs.push(("URL", u.as_str(), theme::ACCENT_CYAN)); }
        for ip in pe.ioc_ips.iter().take(4) { iocs.push(("IPv4", ip.as_str(), theme::ACCENT_ORANGE)); }
        for reg in pe.ioc_reg_paths.iter().take(4) { iocs.push(("REG", reg.as_str(), theme::ACCENT_AMBER)); }
        for cmd in pe.ioc_commands.iter().take(4) { iocs.push(("CMD", cmd.as_str(), theme::ACCENT_CRIMSON)); }

        if iocs.is_empty() {
            c.draw_text("No suspicious URLs, IPs, persistence keys, or YARA-lite rule hits", RectF::new(right_p.x + p, iy, right_p.width - p * 2.0, dp(20.0, s)), self.fonts.small, self.fonts.fmt_left_mid, theme::TEXT_MUTED);
        } else {
            for (tag, val, col) in iocs {
                if iy + dp(21.0, s) > right_p.bottom() - dp(8.0, s) { break; }
                let tb = RectF::new(right_p.x + p, iy + 1.0, dp(44.0, s), dp(17.0, s));
                c.fill_round_rect(tb, dp(4.0, s), with_alpha(col, 34));
                c.draw_text(tag, tb, self.fonts.tiny, self.fonts.fmt_center_mid, col);
                c.draw_text(val, RectF::new(tb.right() + dp(8.0, s), iy, right_p.width - p * 2.0 - dp(54.0, s), dp(19.0, s)), self.fonts.mono_small, self.fonts.fmt_left_mid, theme::TEXT_SECONDARY);
                iy += dp(21.0, s);
            }
        }
    }

    // ---------- TAB 8: IOC / YARA-LITE RULE SCANNER ----------

    fn draw_ioc_scanner_tab(&mut self, c: &Canvas, m: &LayoutMetrics) {
        let s = self.scale;
        let pad = m.pad;
        let bar_y = m.body.y + pad;
        let btn_h = dp(30.0, s);
        let mut bx = m.body.x + pad;

        self.draw_button(c, RectF::new(bx, bar_y, dp(126.0, s), btn_h), "Scan Hotspots", &HitAction::ScanHotspots, Some(theme::ACCENT_INDIGO));
        bx += dp(134.0, s);
        self.draw_button(c, RectF::new(bx, bar_y, dp(120.0, s), btn_h), "Scan Folder...", &HitAction::ScanFolderDialog, None);
        bx += dp(128.0, s);
        self.draw_button(c, RectF::new(bx, bar_y, dp(140.0, s), btn_h), "Load IOCs...", &HitAction::LoadCustomIocs, Some(theme::ACCENT_CYAN));
        bx += dp(152.0, s);

        let info_txt = if self.scanning_ioc {
            "Scanning...".into()
        } else if let Some(sum) = &self.ioc_summary {
            format!(
                "{} hit(s) in {} files{}  •  {} rules, {} custom  •  {} ms  •  {}",
                sum.hits.len(),
                sum.files_scanned,
                if sum.files_skipped > 0 {
                    format!(" ({} too large or unreadable)", sum.files_skipped)
                } else {
                    String::new()
                },
                BUILTIN_RULES.len(),
                sum.custom_ioc_count,
                sum.duration_ms,
                sum.scanned_root
            )
        } else {
            format!("{} built-in rules. Pick a scan to start", BUILTIN_RULES.len())
        };
        c.draw_text(&info_txt, RectF::new(bx, bar_y, (m.body.right() - pad - bx).max(60.0), btn_h), self.fonts.small, self.fonts.fmt_left_mid, theme::TEXT_SECONDARY);

        let cy = bar_y + btn_h + dp(10.0, s);
        let ch = (m.body.bottom() - pad - cy).max(80.0);
        let side_w = dp(312.0, s).min(m.body.width * 0.30).max(dp(248.0, s));
        let table_p = RectF::new(m.body.x + pad, cy, (m.body.width - side_w - pad * 3.0).max(200.0), ch);
        let side_p = RectF::new(table_p.right() + pad, cy, side_w, ch);

        c.fill_round_rect(table_p, dp(10.0, s), theme::BG_SURFACE);
        c.stroke_round_rect(table_p, dp(10.0, s), theme::BORDER_SUBTLE, 1.0);

        let hits: Vec<IocMatch> = self
            .ioc_summary
            .as_ref()
            .map(|sum| {
                let q = self.search_query.trim().to_ascii_lowercase();
                sum.hits
                    .iter()
                    .filter(|h| {
                        q.is_empty()
                            || h.rule_name.to_ascii_lowercase().contains(&q)
                            || h.file_name.to_ascii_lowercase().contains(&q)
                            || h.mitre.to_ascii_lowercase().contains(&q)
                            || h.evidence.to_ascii_lowercase().contains(&q)
                    })
                    .cloned()
                    .collect()
            })
            .unwrap_or_default();

        let sb_w = dp(12.0, s);
        let tw = table_p.width - sb_w - dp(4.0, s);
        let hdr_h = dp(32.0, s);
        let row_h = dp(34.0, s);
        let hdr_r = RectF::new(table_p.x + 1.0, table_p.y + 1.0, table_p.width - 2.0, hdr_h);
        c.fill_rect(hdr_r, theme::BG_CHROME);
        c.draw_line(table_p.x, hdr_r.bottom(), table_p.right(), hdr_r.bottom(), theme::BORDER_SUBTLE, 1.0);

        let c_sev = dp(72.0, s);
        let c_id = dp(74.0, s);
        let c_mit = dp(76.0, s);
        let c_rule = dp(200.0, s);
        let c_file = (tw - c_sev - c_id - c_mit - c_rule - dp(16.0, s)).max(dp(110.0, s));

        let mut hx = table_p.x + dp(8.0, s);
        for (lbl, cw) in [("Risk", c_sev), ("Rule ID", c_id), ("ATT&CK", c_mit), ("Matched Threat Rule", c_rule), ("Target File", c_file)] {
            c.draw_text(lbl, RectF::new(hx, hdr_r.y, cw - dp(6.0, s), hdr_h), self.fonts.small_bold, self.fonts.fmt_left_mid, theme::TEXT_SECONDARY);
            hx += cw;
        }

        let list_r = RectF::new(table_p.x + 1.0, hdr_r.bottom() + 1.0, tw, (table_p.bottom() - hdr_r.bottom() - 2.0).max(10.0));
        self.update_scroll_metrics(list_r, table_p.right() - sb_w - dp(2.0, s), sb_w, hits.len() as f32 * row_h);

        c.set_clip(list_r);
        let first = (self.scroll_y / row_h).floor().max(0.0) as usize;
        let vis = (list_r.height / row_h).ceil() as usize + 2;
        for (i, hit) in hits.iter().enumerate().skip(first).take(vis) {
            let y = list_r.y + i as f32 * row_h - self.scroll_y;
            let rr = RectF::new(list_r.x, y, list_r.width, row_h);
            let act = HitAction::IocRow(i);
            c.fill_rect(rr, if self.selected_ioc == Some(i) { theme::BG_SELECTED } else if self.is_hovered(&act) { theme::BG_ELEVATED } else if i % 2 == 1 { theme::BG_SURFACE_ALT } else { theme::BG_SURFACE });

            let mut x = table_p.x + dp(8.0, s);
            let sb = RectF::new(x, y + dp(7.5, s), dp(60.0, s), dp(19.0, s));
            c.fill_round_rect(sb, dp(9.0, s), with_alpha(hit.severity.accent(), 36));
            c.draw_text(hit.severity.label(), sb, self.fonts.tiny, self.fonts.fmt_center_mid, hit.severity.accent());
            x += c_sev;
            c.draw_text(&hit.rule_id, RectF::new(x, y, c_id - dp(6.0, s), row_h), self.fonts.mono_small, self.fonts.fmt_left_mid, theme::ACCENT_CYAN);
            x += c_id;
            c.draw_text(&hit.mitre, RectF::new(x, y, c_mit - dp(6.0, s), row_h), self.fonts.mono_small, self.fonts.fmt_left_mid, theme::ACCENT_INDIGO);
            x += c_mit;
            c.draw_text(&hit.rule_name, RectF::new(x, y, c_rule - dp(8.0, s), row_h), self.fonts.body_bold, self.fonts.fmt_left_mid, theme::TEXT_PRIMARY);
            x += c_rule;
            c.draw_text(&hit.file_path, RectF::new(x, y, c_file - dp(8.0, s), row_h), self.fonts.small, self.fonts.fmt_path_mid, theme::TEXT_SECONDARY);

            let y0 = rr.y.max(list_r.y);
            let y1 = rr.bottom().min(list_r.bottom());
            if y1 > y0 { self.push_zone(RectF::new(rr.x, y0, rr.width, y1 - y0), act, true, false); }
        }
        c.reset_clip();

        if hits.is_empty() && !self.scanning_ioc {
            c.draw_text("Clean scan — zero built-in YARA-lite or custom IOC rules matched", list_r, self.fonts.heading, self.fonts.fmt_center_mid, theme::ACCENT_EMERALD);
        }
        self.draw_scrollbar(c);

        // Right IOC Hit Inspector
        c.fill_round_rect(side_p, dp(10.0, s), theme::BG_SURFACE);
        c.stroke_round_rect(side_p, dp(10.0, s), theme::BORDER_SUBTLE, 1.0);
        let sp = dp(14.0, s);
        c.draw_text("Rule & IOC inspector", RectF::new(side_p.x + sp, side_p.y + dp(12.0, s), side_p.width - sp * 2.0, dp(16.0, s)), self.fonts.small_bold, self.fonts.fmt_left_mid, theme::TEXT_SECONDARY);

        let sel = self.selected_ioc.and_then(|i| hits.get(i)).or_else(|| hits.first());
        if let Some(hit) = sel {
            let w = side_p.width - sp * 2.0;
            let mut y = side_p.y + dp(32.0, s);
            c.draw_text(&hit.file_name, RectF::new(side_p.x + sp, y, w - dp(76.0, s), dp(22.0, s)), self.fonts.heading, self.fonts.fmt_left_mid, theme::TEXT_PRIMARY);
            let mb = RectF::new(side_p.right() - sp - dp(72.0, s), y + 1.0, dp(72.0, s), dp(19.0, s));
            c.fill_round_rect(mb, dp(9.0, s), with_alpha(hit.severity.accent(), 38));
            c.draw_text(hit.severity.label(), mb, self.fonts.tiny, self.fonts.fmt_center_mid, hit.severity.accent());
            y += dp(28.0, s);

            let avail_bottom = side_p.bottom() - dp(84.0, s);
            let rows: [(&str, String, f32, bool); 4] = [
                ("RULE / CATEGORY", format!("{} ({}) • {}", hit.rule_id, hit.category, hit.mitre), dp(42.0, s), false),
                ("MATCH EVIDENCE", hit.evidence.clone(), dp(72.0, s), false),
                ("FILE PATH & SIZE", format!("{} ({} KB)", hit.file_path, hit.file_size / 1024), dp(66.0, s), true),
                ("SHA-256 HASH", hit.sha256.clone(), dp(56.0, s), true),
            ];
            for (k, v, card_h, is_mono) in rows {
                let h = card_h.min((avail_bottom - y - dp(6.0, s)).max(0.0));
                if h < dp(36.0, s) { break; }
                let r = RectF::new(side_p.x + sp, y, w, h);
                c.fill_round_rect(r, dp(6.0, s), theme::BG_BASE);
                c.draw_text(k, RectF::new(r.x + dp(9.0, s), r.y + dp(4.0, s), r.width - dp(16.0, s), dp(14.0, s)), self.fonts.tiny, self.fonts.fmt_left_mid, theme::TEXT_MUTED);
                c.draw_text(
                    &v,
                    RectF::new(r.x + dp(9.0, s), r.y + dp(20.0, s), r.width - dp(18.0, s), (r.height - dp(24.0, s)).max(dp(16.0, s))),
                    if is_mono { self.fonts.mono_small } else if h <= dp(44.0, s) { self.fonts.small_bold } else { self.fonts.small },
                    self.fonts.fmt_left_wrap,
                    theme::TEXT_PRIMARY,
                );
                y += h + dp(6.0, s);
            }

            let btn_h = dp(30.0, s);
            let gap = dp(7.0, s);
            let hw = (w - gap) * 0.5;
            let row2 = side_p.bottom() - sp - btn_h;
            let row1 = row2 - gap - btn_h;
            self.draw_button(c, RectF::new(side_p.x + sp, row1, hw, btn_h), "Inspect PE", &HitAction::InspectPePath(hit.file_path.clone()), Some(theme::ACCENT_INDIGO));
            self.draw_button(c, RectF::new(side_p.x + sp + hw + gap, row1, hw, btn_h), "VirusTotal", &HitAction::OpenVirusTotal(hit.sha256.clone()), Some(theme::ACCENT_CYAN));
            self.draw_button(c, RectF::new(side_p.x + sp, row2, hw, btn_h), "Copy SHA-256", &HitAction::CopyText(hit.sha256.clone(), "SHA-256 copied".into()), None);
            self.draw_button(c, RectF::new(side_p.x + sp + hw + gap, row2, hw, btn_h), "Reveal File", &HitAction::RevealPath(hit.file_path.clone()), None);
        } else {
            // Display built-in rule inventory when clean
            let mut y = side_p.y + dp(34.0, s);
            c.draw_text("Built-in ruleset", RectF::new(side_p.x + sp, y, side_p.width - sp * 2.0, dp(16.0, s)), self.fonts.small_bold, self.fonts.fmt_left_mid, theme::ACCENT_INDIGO);
            y += dp(22.0, s);
            for rule in BUILTIN_RULES {
                if y + dp(22.0, s) > side_p.bottom() - dp(10.0, s) { break; }
                c.draw_text(&format!("{}  {}", rule.id, rule.name), RectF::new(side_p.x + sp, y, side_p.width - sp * 2.0, dp(20.0, s)), self.fonts.tiny, self.fonts.fmt_left_mid, theme::TEXT_SECONDARY);
                y += dp(21.0, s);
            }
        }
    }

    fn update_scroll_metrics(&mut self, list_r: RectF, sb_x: f32, sb_w: f32, content_h: f32) {
        let max_scroll = (content_h - list_r.height).max(0.0);
        self.scroll_y = self.scroll_y.clamp(0.0, max_scroll);
        let track = RectF::new(sb_x, list_r.y + 4.0, sb_w - 2.0, (list_r.height - 8.0).max(16.0));
        let thumb = if max_scroll > 0.5 {
            let ratio = (list_r.height / content_h).clamp(0.08, 1.0);
            let th = (track.height * ratio).max(dp(28.0, self.scale));
            let travel = (track.height - th).max(1.0);
            RectF::new(track.x + 1.0, track.y + (self.scroll_y / max_scroll) * travel, (track.width - 2.0).max(4.0), th)
        } else {
            RectF::default()
        };
        self.scroll_info = ScrollInfo {
            track,
            thumb,
            max_scroll,
            view_height: list_r.height,
        };
    }

    fn draw_scrollbar(&mut self, c: &Canvas) {
        let s = self.scale;
        if self.scroll_info.max_scroll <= 0.5 { return; }
        c.fill_round_rect(self.scroll_info.track, dp(4.0, s), theme::BG_BASE);
        let col = if self.dragging_scroll { theme::ACCENT_INDIGO } else if self.is_hovered(&HitAction::ScrollbarTrack) { theme::BORDER_STRONG } else { theme::BORDER_SUBTLE };
        c.fill_round_rect(self.scroll_info.thumb, dp(4.0, s), col);
        self.push_zone(self.scroll_info.track, HitAction::ScrollbarTrack, true, false);
    }

    fn draw_status_bar(&self, c: &Canvas, m: &LayoutMetrics) {
        let s = self.scale;
        c.fill_rect(m.status_bar, theme::BG_CHROME);
        c.draw_line(0.0, m.status_bar.y, m.status_bar.width, m.status_bar.y, theme::BORDER_SUBTLE, 1.0);
        let pad = dp(14.0, s);
        let lw = m.status_bar.width * 0.58;

        if let Some(t) = &self.toast {
            c.fill_circle(pad + dp(4.0, s), m.status_bar.y + m.status_bar.height * 0.5, dp(4.0, s), t.color);
            c.draw_text(&t.message, RectF::new(pad + dp(14.0, s), m.status_bar.y, lw, m.status_bar.height), self.fonts.small_bold, self.fonts.fmt_left_mid, t.color);
        } else if let Some(rep) = &self.report {
            let txt = format!(
                "Host {}  •  Score {}/100  •  {} events  •  {} persistence  •  {} procs  •  {} memory  •  {} artifacts",
                rep.host_name, rep.posture_score, rep.event_alerts.len(), rep.persistence.len(), rep.processes.len(), rep.memory_findings.len(), rep.artifacts.len()
            );
            c.draw_text(&txt, RectF::new(pad, m.status_bar.y, lw, m.status_bar.height), self.fonts.small, self.fonts.fmt_left_mid, theme::TEXT_SECONDARY);
        }

        c.draw_text(
            "1-8: Modules  •  Ctrl+F: Filter  •  F5: Rescan  •  Drop any .exe/.dll/.sys",
            RectF::new(m.status_bar.width * 0.58, m.status_bar.y, m.status_bar.width * 0.42 - pad, m.status_bar.height),
            self.fonts.tiny,
            self.fonts.fmt_right_mid,
            theme::TEXT_MUTED,
        );
    }

    // ---------- Input & Context Menu ----------

    fn hit_test(&self, x: f32, y: f32) -> Option<usize> {
        for (i, z) in self.hit_zones.iter().enumerate().rev() {
            if z.rect.contains(x, y) { return Some(i); }
        }
        None
    }

    fn on_mouse_move(&mut self, x: f32, y: f32) {
        self.mouse = Some((x, y));
        let mut tme = TRACKMOUSEEVENT {
            cbSize: std::mem::size_of::<TRACKMOUSEEVENT>() as u32,
            dwFlags: TME_LEAVE,
            hwndTrack: self.hwnd,
            dwHoverTime: 0,
        };
        unsafe { TrackMouseEvent(&mut tme); }

        if self.dragging_scroll && self.scroll_info.max_scroll > 0.5 {
            let travel = (self.scroll_info.track.height - self.scroll_info.thumb.height).max(1.0);
            let rel = ((y - self.scroll_info.track.y - self.drag_scroll_offset) / travel).clamp(0.0, 1.0);
            self.scroll_y = rel * self.scroll_info.max_scroll;
            self.invalidate();
            return;
        }
        if self.update_hovered_zone() {
            self.invalidate();
        }
    }

    fn on_left_down(&mut self, x: f32, y: f32) {
        if let Some(zi) = self.hit_test(x, y) {
            let act = self.hit_zones[zi].action.clone();
            if act != HitAction::SearchBox && self.search_focused { self.search_focused = false; }
            match act {
                HitAction::OpenPeDialog => self.deferred = Some(Deferred::OpenPe),
                HitAction::Rescan => self.start_triage_scan(),
                HitAction::Export => self.deferred = Some(Deferred::Export),
                HitAction::SearchBox => {
                    self.search_focused = true;
                    self.anim_started = Instant::now();
                    self.invalidate();
                }
                HitAction::SearchClear => {
                    self.search_query.clear();
                    self.scroll_y = 0.0;
                    self.invalidate();
                }
                HitAction::Tab(t) => self.switch_tab(t),
                HitAction::PersistFilter(f) => { self.persist_filter = f; self.scroll_y = 0.0; self.invalidate(); }
                HitAction::HuntFilter(f) => { self.hunt_filter = f; self.scroll_y = 0.0; self.invalidate(); }
                HitAction::EvtFilter(f) => { self.evt_filter = f; self.scroll_y = 0.0; self.invalidate(); }
                HitAction::ArtFilter(f) => { self.art_filter = f; self.scroll_y = 0.0; self.invalidate(); }
                HitAction::MemFilter(f) => { self.mem_filter = f; self.scroll_y = 0.0; self.invalidate(); }
                HitAction::PersistRow(i) => { self.selected_persist = Some(i); self.invalidate(); }
                HitAction::ProcessRow(i) => { self.selected_proc = Some(i); self.invalidate(); }
                HitAction::EventRow(i) => { self.selected_evt = Some(i); self.invalidate(); }
                HitAction::MemRow(i) => { self.selected_mem = Some(i); self.invalidate(); }
                HitAction::ArtRow(i) => { self.selected_art = Some(i); self.invalidate(); }
                HitAction::IocRow(i) => { self.selected_ioc = Some(i); self.invalidate(); }
                HitAction::ScanHotspots => self.scan_hotspots(),
                HitAction::ScanFolderDialog => self.deferred = Some(Deferred::ScanFolder),
                HitAction::LoadCustomIocs => self.deferred = Some(Deferred::LoadIocs),
                HitAction::InspectPePath(p) => {
                    if !p.is_empty() { self.start_pe_analysis(p, true); }
                }
                HitAction::OpenVirusTotal(sha) => {
                    if sha.len() == 64 {
                        self.deferred = Some(Deferred::OpenUrl(virustotal_url(&sha)));
                    }
                }
                HitAction::CopyText(txt, msg) => {
                    if !txt.is_empty() && copy_to_clipboard(self.hwnd, &txt) {
                        self.set_toast(msg, theme::ACCENT_CYAN);
                        self.invalidate();
                    }
                }
                HitAction::RevealPath(p) => {
                    if !p.is_empty() { self.deferred = Some(Deferred::Reveal(p)); }
                }
                HitAction::ScrollbarTrack => {
                    if self.scroll_info.max_scroll > 0.5 {
                        // Keep receiving moves while the button is down, even outside the window
                        unsafe { SetCapture(self.hwnd); }
                        if self.scroll_info.thumb.contains(x, y) {
                            self.dragging_scroll = true;
                            self.drag_scroll_offset = y - self.scroll_info.thumb.y;
                        } else {
                            let travel = (self.scroll_info.track.height - self.scroll_info.thumb.height).max(1.0);
                            let rel = ((y - self.scroll_info.track.y - self.scroll_info.thumb.height * 0.5) / travel).clamp(0.0, 1.0);
                            self.scroll_y = rel * self.scroll_info.max_scroll;
                            self.dragging_scroll = true;
                            self.drag_scroll_offset = self.scroll_info.thumb.height * 0.5;
                            self.invalidate();
                        }
                    }
                }
            }
            return;
        }
        if self.search_focused {
            self.search_focused = false;
            self.invalidate();
        }
    }

    fn on_left_dblclk(&mut self, x: f32, y: f32) {
        if let Some(zi) = self.hit_test(x, y) {
            match self.hit_zones[zi].action.clone() {
                HitAction::PersistRow(i) => {
                    if let Some(p) = self.report.as_ref().and_then(|r| r.persistence.get(i)).map(|x| x.resolved_path.clone()) {
                        self.start_pe_analysis(p, true);
                    }
                }
                HitAction::ProcessRow(i) => {
                    if let Some(p) = self.report.as_ref().and_then(|r| r.processes.get(i)).map(|x| x.exe_path.clone()) {
                        self.start_pe_analysis(p, true);
                    }
                }
                HitAction::MemRow(i) => {
                    if let Some(p) = self.report.as_ref().and_then(|r| r.memory_findings.get(i)).map(|x| x.detail_path.clone()) {
                        self.start_pe_analysis(p, true);
                    }
                }
                // Windows reports the second of two quick clicks as a double-click
                HitAction::ScrollbarTrack | HitAction::SearchBox => self.on_left_down(x, y),
                _ => {}
            }
        }
    }

    fn on_left_up(&mut self) {
        if self.dragging_scroll {
            self.dragging_scroll = false;
            unsafe { ReleaseCapture(); }
            self.invalidate();
        }
    }

    fn on_right_up(&mut self, x: i32, y: i32) {
        let Some(zi) = self.hit_test(x as f32, y as f32) else { return; };
        let Some(rep) = self.report.clone() else { return; };
        let (path, sha256) = match self.hit_zones[zi].action {
            HitAction::PersistRow(i) => {
                let Some(p) = rep.persistence.get(i) else { return; };
                self.selected_persist = Some(i);
                (p.resolved_path.clone(), p.sha256.clone())
            }
            HitAction::ProcessRow(i) => {
                let Some(p) = rep.processes.get(i) else { return; };
                self.selected_proc = Some(i);
                (p.exe_path.clone(), p.sha256.clone())
            }
            HitAction::MemRow(i) => {
                let Some(finding) = rep.memory_findings.get(i) else { return; };
                self.selected_mem = Some(i);
                (finding.detail_path.clone(), String::new())
            }
            _ => return,
        };
        if !path.is_empty() {
            self.deferred = Some(Deferred::FileMenu { path, sha256, x, y });
        }
        self.invalidate();
    }

    fn on_mouse_wheel(&mut self, delta: i16) {
        if self.scroll_info.max_scroll > 0.5 {
            let step = dp(76.0, self.scale);
            let dy = -(delta as f32 / 120.0) * step;
            self.scroll_y = (self.scroll_y + dy).clamp(0.0, self.scroll_info.max_scroll);
            self.invalidate();
        }
    }

    fn on_key_down(&mut self, vk: usize) {
        let ctrl = is_key_down(VK_CONTROL);
        if ctrl {
            match vk {
                0x46 => {
                    self.search_focused = true;
                    self.anim_started = Instant::now();
                    self.invalidate();
                    return;
                }
                0x56 if self.search_focused => {
                    if let Some(clip) = paste_from_clipboard(self.hwnd) {
                        let clean: String = clip.chars().filter(|c| !c.is_control()).take(64).collect();
                        self.search_query.push_str(&clean);
                        self.scroll_y = 0.0;
                        self.invalidate();
                    }
                    return;
                }
                _ => {}
            }
        }

        if self.search_focused {
            match vk {
                VK_ESCAPE => {
                    if !self.search_query.is_empty() {
                        self.search_query.clear();
                        self.scroll_y = 0.0;
                    } else {
                        self.search_focused = false;
                    }
                    self.invalidate();
                }
                VK_RETURN => { self.search_focused = false; self.invalidate(); }
                VK_BACK => { if self.search_query.pop().is_some() { self.scroll_y = 0.0; self.invalidate(); } }
                _ => {}
            }
            return;
        }

        match vk {
            VK_F5 => self.start_triage_scan(),
            VK_ESCAPE => {
                if !self.search_query.is_empty() {
                    self.search_query.clear();
                    self.scroll_y = 0.0;
                    self.invalidate();
                }
            }
            0x31 => self.switch_tab(ViewTab::Posture),
            0x32 => self.switch_tab(ViewTab::EventLogs),
            0x33 => self.switch_tab(ViewTab::Persistence),
            0x34 => self.switch_tab(ViewTab::ProcessHunt),
            0x35 => self.switch_tab(ViewTab::MemoryHunt),
            0x36 => self.switch_tab(ViewTab::Artifacts),
            0x37 => self.switch_tab(ViewTab::PeForensics),
            0x38 => self.switch_tab(ViewTab::IocScanner),
            VK_DOWN => { self.scroll_y = (self.scroll_y + dp(48.0, self.scale)).clamp(0.0, self.scroll_info.max_scroll); self.invalidate(); }
            VK_UP => { self.scroll_y = (self.scroll_y - dp(48.0, self.scale)).clamp(0.0, self.scroll_info.max_scroll); self.invalidate(); }
            VK_NEXT => { self.scroll_y = (self.scroll_y + self.scroll_info.view_height * 0.85).clamp(0.0, self.scroll_info.max_scroll); self.invalidate(); }
            VK_PRIOR => { self.scroll_y = (self.scroll_y - self.scroll_info.view_height * 0.85).clamp(0.0, self.scroll_info.max_scroll); self.invalidate(); }
            VK_HOME => { self.scroll_y = 0.0; self.invalidate(); }
            VK_END => { self.scroll_y = self.scroll_info.max_scroll; self.invalidate(); }
            _ => {}
        }
    }

    fn on_char(&mut self, code: u32) {
        if !self.search_focused { return; }
        if code >= 0x20 && code != 0x7F {
            if let Some(ch) = char::from_u32(code) {
                if self.search_query.len() < 64 {
                    self.search_query.push(ch);
                    self.scroll_y = 0.0;
                    self.invalidate();
                }
            }
        }
    }

    fn on_timer(&mut self) {
        let mut repaint = self.scanning_triage || self.scanning_pe || self.scanning_ioc || self.search_focused;
        if let Some(t) = &self.toast {
            if t.created.elapsed().as_secs_f32() >= 4.0 {
                self.toast = None;
                repaint = true;
            }
        }
        if repaint { self.invalidate(); }
    }

    fn on_set_cursor(&self) -> bool {
        let cur = if let Some(z) = &self.hovered_zone {
            if z.ibeam { IDC_IBEAM } else if z.pointer { IDC_HAND } else { IDC_ARROW }
        } else {
            IDC_ARROW
        };
        unsafe {
            let h = LoadCursorW(null_mut(), cur);
            if !h.is_null() { SetCursor(h); return true; }
        }
        false
    }

    fn on_drop_files(&mut self, hdrop: HDROP) {
        if let Some(path) = extract_dropped_path(hdrop) {
            if std::path::Path::new(&path).is_dir() {
                self.active_tab = ViewTab::IocScanner;
                self.start_ioc_scan(vec![PathBuf::from(&path)], path);
            } else {
                self.start_pe_analysis(path, true);
            }
        }
    }
}

fn score_color(score: u32) -> u32 {
    if score >= 80 { theme::ACCENT_EMERALD } else if score >= 60 { theme::ACCENT_AMBER } else { theme::ACCENT_CRIMSON }
}

struct LayoutMetrics {
    top_bar: RectF,
    rail: RectF,
    body: RectF,
    status_bar: RectF,
    pad: f32,
}

#[repr(C)]
struct CreateStructPrefix {
    lp_create_params: *mut std::ffi::c_void,
}

fn virustotal_url(sha256: &str) -> String {
    format!("https://www.virustotal.com/gui/file/{}", sha256)
}

pub unsafe extern "system" fn wnd_proc(hwnd: HWND, msg: UINT, wparam: WPARAM, lparam: LPARAM) -> LRESULT {
    let result = handle_message(hwnd, msg, wparam, lparam);
    run_deferred(hwnd);
    result
}

/// Borrows the window's state for one short step. Never hold the result across a modal call.
unsafe fn with_state<R>(hwnd: HWND, f: impl FnOnce(&mut AppState) -> R) -> Option<R> {
    let ptr = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *mut AppState;
    if ptr.is_null() { None } else { Some(f(&mut *ptr)) }
}

unsafe fn toast(hwnd: HWND, message: String, color: u32) {
    with_state(hwnd, |s| {
        s.set_toast(message, color);
        s.invalidate();
    });
}

unsafe fn run_deferred(hwnd: HWND) {
    let Some(action) = with_state(hwnd, |s| s.deferred.take()).flatten() else { return; };
    match action {
        Deferred::OpenUrl(url) => open_url(hwnd, &url),
        Deferred::Reveal(path) => reveal_in_explorer(hwnd, &path),
        Deferred::OpenPe => {
            if let Some(path) = open_binary_dialog(hwnd) {
                with_state(hwnd, |s| s.start_pe_analysis(path, true));
            }
        }
        Deferred::ScanFolder => {
            if let Some(dir) = browse_for_folder(hwnd, "Select a folder to scan") {
                with_state(hwnd, |s| s.start_ioc_scan(vec![PathBuf::from(&dir)], dir));
            }
        }
        Deferred::Export => export_report(hwnd),
        Deferred::LoadIocs => load_iocs(hwnd),
        Deferred::FileMenu { path, sha256, x, y } => show_file_menu(hwnd, &path, &sha256, x, y),
    }
}

unsafe fn export_report(hwnd: HWND) {
    let Some(report) = with_state(hwnd, |s| s.report.clone()).flatten() else {
        toast(hwnd, "Nothing to export until the check finishes".into(), theme::ACCENT_AMBER);
        return;
    };
    let name = format!("aegistriage_{}.json", report.host_name.to_ascii_lowercase());
    let Some(path) = save_report_dialog(hwnd, &name) else { return; };
    match report.export_report(&path) {
        Ok(()) => toast(hwnd, format!("Exported report to {}", path), theme::ACCENT_EMERALD),
        Err(e) => toast(hwnd, format!("Export failed: {}", e), theme::ACCENT_CRIMSON),
    }
}

unsafe fn load_iocs(hwnd: HWND) {
    let Some(path) = open_ioc_file_dialog(hwnd) else { return; };
    match CustomIocSet::load_from_file(&path) {
        Ok(set) => {
            let mut message = format!("Loaded {} hashes and patterns", set.total_count());
            if set.unsupported > 0 {
                message.push_str(&format!(
                    ". Skipped {} (only SHA-256, text and plain hex strings of 5+ characters work)",
                    set.unsupported
                ));
            }
            let color = if set.total_count() > 0 { theme::ACCENT_EMERALD } else { theme::ACCENT_AMBER };
            with_state(hwnd, |s| s.custom_iocs = set);
            toast(hwnd, message, color);
        }
        Err(e) => toast(hwnd, format!("Could not load the list: {}", e), theme::ACCENT_CRIMSON),
    }
}

unsafe fn show_file_menu(hwnd: HWND, path: &str, sha256: &str, x: i32, y: i32) {
    let menu = CreatePopupMenu();
    if menu.is_null() { return; }
    let add = |id: i32, label: &str| {
        let text = to_wide(label);
        AppendMenuW(menu, MF_STRING, id as usize, text.as_ptr());
    };
    add(CMD_INSPECT_PE, "Inspect This File");
    if sha256.len() == 64 {
        add(CMD_VIRUSTOTAL, "Look Up SHA-256 on VirusTotal");
        add(CMD_COPY_SHA, "Copy SHA-256");
    }
    AppendMenuW(menu, MF_SEPARATOR, 0, null());
    add(CMD_REVEAL, "Reveal in Explorer");

    let mut pt = POINT { x, y };
    ClientToScreen(hwnd, &mut pt);
    let cmd = TrackPopupMenu(menu, TPM_RIGHTBUTTON | TPM_RETURNCMD | TPM_NONOTIFY, pt.x, pt.y, 0, hwnd, null());
    DestroyMenu(menu);

    match cmd {
        CMD_INSPECT_PE => {
            with_state(hwnd, |s| s.start_pe_analysis(path.to_string(), true));
        }
        CMD_VIRUSTOTAL => open_url(hwnd, &virustotal_url(sha256)),
        CMD_COPY_SHA => {
            if copy_to_clipboard(hwnd, sha256) {
                toast(hwnd, "Copied SHA-256".into(), theme::ACCENT_CYAN);
            }
        }
        CMD_REVEAL => reveal_in_explorer(hwnd, path),
        _ => {}
    }
}

unsafe fn handle_message(hwnd: HWND, msg: UINT, wparam: WPARAM, lparam: LPARAM) -> LRESULT {
    if msg == WM_CREATE {
        let cs = lparam as *const CreateStructPrefix;
        if !cs.is_null() {
            let cfg_ptr = (*cs).lp_create_params as *mut LaunchConfig;
            let cfg = if !cfg_ptr.is_null() { *Box::from_raw(cfg_ptr) } else { LaunchConfig::default() };
            let mut state = Box::new(AppState::new(hwnd, cfg));
            state.initialize();
            SetWindowLongPtrW(hwnd, GWLP_USERDATA, Box::into_raw(state) as isize);
        }
        return 0;
    }

    let ptr = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *mut AppState;
    if ptr.is_null() { return DefWindowProcW(hwnd, msg, wparam, lparam); }
    let state = &mut *ptr;

    match msg {
        WM_ERASEBKGND => 1,
        WM_GETMINMAXINFO => {
            let mmi = lparam as *mut MINMAXINFO;
            if !mmi.is_null() {
                (*mmi).ptMinTrackSize.x = (1060.0 * state.scale) as i32;
                (*mmi).ptMinTrackSize.y = (660.0 * state.scale) as i32;
            }
            0
        }
        WM_SIZE => { state.invalidate(); 0 }
        WM_DPICHANGED => {
            let new_dpi = (wparam & 0xFFFF) as u32;
            if new_dpi >= 72 {
                state.dpi = new_dpi;
                state.scale = new_dpi as f32 / 96.0;
                state.fonts.ensure_scale(state.scale);
            }
            let suggested = lparam as *const RECT;
            if !suggested.is_null() {
                let r = *suggested;
                SetWindowPos(hwnd, null_mut(), r.left, r.top, r.right - r.left, r.bottom - r.top, 0x0014);
            }
            state.invalidate();
            0
        }
        WM_PAINT => { state.paint(); 0 }
        WM_APP_TRIAGE_DONE => { state.on_triage_done(); 0 }
        WM_APP_PE_DONE => { state.on_pe_done(); 0 }
        WM_APP_IOC_DONE => { state.on_ioc_done(); 0 }
        WM_TIMER => { state.on_timer(); 0 }
        WM_MOUSEMOVE => { state.on_mouse_move(loword(lparam) as f32, hiword(lparam) as f32); 0 }
        WM_MOUSELEAVE => { state.mouse = None; state.hovered_zone = None; state.invalidate(); 0 }
        WM_LBUTTONDOWN => { state.on_left_down(loword(lparam) as f32, hiword(lparam) as f32); 0 }
        WM_LBUTTONUP => { state.on_left_up(); 0 }
        WM_LBUTTONDBLCLK => { state.on_left_dblclk(loword(lparam) as f32, hiword(lparam) as f32); 0 }
        WM_RBUTTONUP => { state.on_right_up(loword(lparam) as i32, hiword(lparam) as i32); 0 }
        WM_MOUSEWHEEL => { state.on_mouse_wheel(hiword_wparam(wparam)); 0 }
        WM_KEYDOWN => { state.on_key_down(wparam); 0 }
        WM_CHAR => { state.on_char(wparam as u32); 0 }
        WM_KILLFOCUS => { if state.search_focused { state.search_focused = false; state.invalidate(); } 0 }
        WM_SETCURSOR => {
            if (lparam & 0xFFFF) as isize == HTCLIENT && state.on_set_cursor() { 1 } else { DefWindowProcW(hwnd, msg, wparam, lparam) }
        }
        WM_DROPFILES => { state.on_drop_files(wparam as HDROP); 0 }
        WM_CLOSE => { DestroyWindow(hwnd); 0 }
        WM_DESTROY => {
            KillTimer(hwnd, TIMER_ANIM);
            SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0);
            drop(Box::from_raw(ptr));
            PostQuitMessage(0);
            0
        }
        _ => DefWindowProcW(hwnd, msg, wparam, lparam),
    }
}
