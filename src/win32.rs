#![allow(dead_code, non_camel_case_types, non_snake_case, clippy::upper_case_acronyms)]

use std::ffi::{c_void, OsStr};
use std::os::windows::ffi::OsStrExt;
use std::ptr::{null, null_mut};

pub type HWND = *mut c_void;
pub type HDC = *mut c_void;
pub type HINSTANCE = *mut c_void;
pub type HMODULE = *mut c_void;
pub type HICON = *mut c_void;
pub type HCURSOR = *mut c_void;
pub type HBRUSH = *mut c_void;
pub type HMENU = *mut c_void;
pub type HBITMAP = *mut c_void;
pub type HGDIOBJ = *mut c_void;
pub type HANDLE = *mut c_void;
pub type HGLOBAL = *mut c_void;
pub type HDROP = *mut c_void;
pub type HKEY = *mut c_void;
pub type WPARAM = usize;
pub type LPARAM = isize;
pub type LRESULT = isize;
pub type ATOM = u16;
pub type BOOL = i32;
pub type UINT = u32;
pub type DWORD = u32;

pub const INVALID_HANDLE_VALUE: HANDLE = -1isize as HANDLE;

// Predefined registry root handles
pub const HKEY_CURRENT_USER: HKEY = 0x8000_0001usize as HKEY;
pub const HKEY_LOCAL_MACHINE: HKEY = 0x8000_0002usize as HKEY;

pub const KEY_READ: u32 = 0x20019;
pub const KEY_WOW64_64KEY: u32 = 0x0100;
pub const REG_SZ: u32 = 1;
pub const REG_EXPAND_SZ: u32 = 2;
pub const REG_DWORD: u32 = 4;
pub const REG_MULTI_SZ: u32 = 7;
pub const ERROR_SUCCESS: u32 = 0;
pub const ERROR_NO_MORE_ITEMS: u32 = 259;

// Window & messages
pub const CS_HREDRAW: u32 = 0x0002;
pub const CS_VREDRAW: u32 = 0x0001;
pub const CS_DBLCLKS: u32 = 0x0008;
pub const WS_OVERLAPPEDWINDOW: u32 = 0x00CF_0000;
pub const WS_VISIBLE: u32 = 0x1000_0000;
pub const WS_CLIPCHILDREN: u32 = 0x0200_0000;
pub const WS_EX_ACCEPTFILES: u32 = 0x0000_0010;
pub const WS_EX_APPWINDOW: u32 = 0x0004_0000;
pub const SW_SHOW: i32 = 5;
pub const SW_SHOWNORMAL: i32 = 1;

pub const WM_CREATE: u32 = 0x0001;
pub const WM_DESTROY: u32 = 0x0002;
pub const WM_SIZE: u32 = 0x0005;
pub const WM_KILLFOCUS: u32 = 0x0008;
pub const WM_PAINT: u32 = 0x000F;
pub const WM_CLOSE: u32 = 0x0010;
pub const WM_ERASEBKGND: u32 = 0x0014;
pub const WM_SETCURSOR: u32 = 0x0020;
pub const WM_GETMINMAXINFO: u32 = 0x0024;
pub const WM_KEYDOWN: u32 = 0x0100;
pub const WM_CHAR: u32 = 0x0102;
pub const WM_TIMER: u32 = 0x0113;
pub const WM_MOUSEMOVE: u32 = 0x0200;
pub const WM_LBUTTONDOWN: u32 = 0x0201;
pub const WM_LBUTTONUP: u32 = 0x0202;
pub const WM_LBUTTONDBLCLK: u32 = 0x0203;
pub const WM_RBUTTONUP: u32 = 0x0205;
pub const WM_MOUSEWHEEL: u32 = 0x020A;
pub const WM_MOUSELEAVE: u32 = 0x02A3;
pub const WM_DROPFILES: u32 = 0x0233;
pub const WM_DPICHANGED: u32 = 0x02E0;
pub const WM_APP_TRIAGE_DONE: u32 = 0x8003;
pub const WM_APP_PE_DONE: u32 = 0x8004;
pub const WM_APP_IOC_DONE: u32 = 0x8005;

// Keys
pub const VK_BACK: usize = 0x08;
pub const VK_RETURN: usize = 0x0D;
pub const VK_ESCAPE: usize = 0x1B;
pub const VK_PRIOR: usize = 0x21;
pub const VK_NEXT: usize = 0x22;
pub const VK_END: usize = 0x23;
pub const VK_HOME: usize = 0x24;
pub const VK_UP: usize = 0x26;
pub const VK_DOWN: usize = 0x28;
pub const VK_F5: usize = 0x74;
pub const VK_CONTROL: i32 = 0x11;

// Cursors
pub const IDC_ARROW: *const u16 = 32512 as *const u16;
pub const IDC_IBEAM: *const u16 = 32513 as *const u16;
pub const IDC_HAND: *const u16 = 32649 as *const u16;
pub const HTCLIENT: isize = 1;

// Menus
pub const MF_STRING: u32 = 0x0000_0000;
pub const MF_SEPARATOR: u32 = 0x0000_0800;
pub const TPM_RIGHTBUTTON: u32 = 0x0002;
pub const TPM_RETURNCMD: u32 = 0x0100;
pub const TPM_NONOTIFY: u32 = 0x0080;

pub const TME_LEAVE: u32 = 0x0000_0002;
pub const SRCCOPY: u32 = 0x00CC_0020;
pub const DIB_RGB_COLORS: u32 = 0;
pub const BI_RGB: u32 = 0;
pub const CF_UNICODETEXT: u32 = 13;
pub const GMEM_MOVEABLE: u32 = 0x0002;
pub const GWLP_USERDATA: i32 = -21;
pub const SM_CXSCREEN: i32 = 0;
pub const SM_CYSCREEN: i32 = 1;

// DWM
pub const DWMWA_USE_IMMERSIVE_DARK_MODE: u32 = 20;
pub const DWMWA_USE_IMMERSIVE_DARK_MODE_PRE_20H1: u32 = 19;
pub const DWMWA_WINDOW_CORNER_PREFERENCE: u32 = 33;
pub const DWMWA_CAPTION_COLOR: u32 = 35;
pub const DWMWA_TEXT_COLOR: u32 = 36;

// File dialogs
pub const OFN_OVERWRITEPROMPT: u32 = 0x0000_0002;
pub const OFN_PATHMUSTEXIST: u32 = 0x0000_0800;
pub const OFN_FILEMUSTEXIST: u32 = 0x0000_1000;
pub const OFN_NOCHANGEDIR: u32 = 0x0000_0008;

// Process, Memory, Module & EventLog constants
pub const TH32CS_SNAPPROCESS: u32 = 0x0000_0002;
pub const TH32CS_SNAPMODULE: u32 = 0x0000_0008;
pub const TH32CS_SNAPMODULE32: u32 = 0x0000_0010;
pub const PROCESS_QUERY_INFORMATION: u32 = 0x0400;
pub const PROCESS_VM_READ: u32 = 0x0010;
pub const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;
pub const MEM_COMMIT: u32 = 0x1000;
pub const MEM_PRIVATE: u32 = 0x0002_0000;
pub const MEM_MAPPED: u32 = 0x0004_0000;
pub const MEM_IMAGE: u32 = 0x0100_0000;
pub const PAGE_EXECUTE: u32 = 0x10;
pub const PAGE_EXECUTE_READ: u32 = 0x20;
pub const PAGE_EXECUTE_READWRITE: u32 = 0x40;
pub const PAGE_EXECUTE_WRITECOPY: u32 = 0x80;
pub const PAGE_GUARD: u32 = 0x100;
pub const EVT_QUERY_CHANNEL_PATH: u32 = 0x1;
pub const EVT_QUERY_REVERSE_DIRECTION: u32 = 0x200;
pub const EVT_RENDER_EVENT_XML: u32 = 1;
pub const BIF_RETURNONLYFSDIRS: u32 = 0x0000_0001;
pub const BIF_NEWDIALOGSTYLE: u32 = 0x0000_0040;
pub const BIF_NONEWFOLDERBUTTON: u32 = 0x0000_0200;
pub const AF_INET: u32 = 2;
pub const AF_INET6: u32 = 23;
pub const TCP_TABLE_OWNER_PID_ALL: u32 = 5;
pub const NO_ERROR: u32 = 0;

// WinVerifyTrust & Crypt32 constants
pub const WTD_UI_NONE: u32 = 2;
pub const WTD_REVOKE_NONE: u32 = 0;
pub const WTD_CHOICE_FILE: u32 = 1;
pub const WTD_STATEACTION_VERIFY: u32 = 1;
pub const WTD_STATEACTION_CLOSE: u32 = 2;
pub const WTD_CACHE_ONLY_URL_RETRIEVAL: u32 = 0x0000_1000;
pub const TRUST_E_NOSIGNATURE: i32 = -2146762496; // 0x800B0100
pub const TRUST_E_EXPLICIT_DISTRUST: i32 = -2146762479;
pub const TRUST_E_SUBJECT_NOT_TRUSTED: i32 = -2146762748;
pub const TRUST_E_BAD_DIGEST: i32 = 0x8009_6010_u32 as i32; // contents changed after signing
pub const CRYPT_E_SECURITY_SETTINGS: i32 = 0x8009_2026_u32 as i32;

pub const CERT_QUERY_OBJECT_FILE: u32 = 1;
pub const CERT_QUERY_CONTENT_FLAG_PKCS7_SIGNED: u32 = 1 << 8; // stand-alone, as in .cat files
pub const CERT_QUERY_CONTENT_FLAG_PKCS7_SIGNED_EMBED: u32 = 1 << 10;
pub const CERT_QUERY_FORMAT_FLAG_BINARY: u32 = 1 << 1;
pub const CERT_NAME_SIMPLE_DISPLAY_TYPE: u32 = 4;

// GDI+
pub const SMOOTHING_MODE_ANTI_ALIAS: i32 = 4;
pub const TEXT_RENDERING_CLEAR_TYPE: i32 = 5;
pub const PIXEL_OFFSET_HIGH_QUALITY: i32 = 2;
pub const UNIT_PIXEL: i32 = 2;
pub const FONT_STYLE_REGULAR: i32 = 0;
pub const FONT_STYLE_BOLD: i32 = 1;
pub const STRING_ALIGNMENT_NEAR: i32 = 0;
pub const STRING_ALIGNMENT_CENTER: i32 = 1;
pub const STRING_ALIGNMENT_FAR: i32 = 2;
pub const STRING_TRIMMING_ELLIPSIS_CHARACTER: i32 = 3;
pub const STRING_TRIMMING_ELLIPSIS_PATH: i32 = 5;
pub const STRING_FORMAT_FLAGS_NO_WRAP: i32 = 0x0000_1000;
pub const LINEAR_GRADIENT_VERTICAL: i32 = 1;
pub const WRAP_MODE_TILE_FLIP_XY: i32 = 3;
pub const FILL_MODE_ALTERNATE: i32 = 0;
pub const COMBINE_MODE_REPLACE: i32 = 0;
pub const LINE_CAP_ROUND: i32 = 2;
pub const LINE_JOIN_ROUND: i32 = 2;

pub type WNDPROC = unsafe extern "system" fn(HWND, UINT, WPARAM, LPARAM) -> LRESULT;

#[repr(C)]
#[derive(Copy, Clone, Default)]
pub struct GUID {
    pub data1: u32,
    pub data2: u16,
    pub data3: u16,
    pub data4: [u8; 8],
}

#[repr(C)]
pub struct WINTRUST_FILE_INFO {
    pub cbStruct: u32,
    pub pcwszFilePath: *const u16,
    pub hFile: HANDLE,
    pub pgKnownSubject: *const GUID,
}

#[repr(C)]
pub struct WINTRUST_DATA {
    pub cbStruct: u32,
    pub pPolicyCallbackData: *mut c_void,
    pub pSIPClientData: *mut c_void,
    pub dwUIChoice: u32,
    pub fdwRevocationChecks: u32,
    pub dwUnionChoice: u32,
    pub pFile: *mut WINTRUST_FILE_INFO,
    pub dwStateAction: u32,
    pub hWVTStateData: HANDLE,
    pub pwszURLReference: *const u16,
    pub dwProvFlags: u32,
    pub dwUIContext: u32,
    pub pSignatureSettings: *mut c_void,
}

#[repr(C)]
#[derive(Copy, Clone, Default)]
pub struct POINT {
    pub x: i32,
    pub y: i32,
}

#[repr(C)]
#[derive(Copy, Clone, Default)]
pub struct PointF {
    pub x: f32,
    pub y: f32,
}

#[repr(C)]
#[derive(Copy, Clone, Default)]
pub struct RECT {
    pub left: i32,
    pub top: i32,
    pub right: i32,
    pub bottom: i32,
}

#[repr(C)]
#[derive(Copy, Clone, Default)]
pub struct MINMAXINFO {
    pub ptReserved: POINT,
    pub ptMaxSize: POINT,
    pub ptMaxPosition: POINT,
    pub ptMinTrackSize: POINT,
    pub ptMaxTrackSize: POINT,
}

#[repr(C)]
pub struct WNDCLASSEXW {
    pub cbSize: u32,
    pub style: u32,
    pub lpfnWndProc: Option<WNDPROC>,
    pub cbClsExtra: i32,
    pub cbWndExtra: i32,
    pub hInstance: HINSTANCE,
    pub hIcon: HICON,
    pub hCursor: HCURSOR,
    pub hbrBackground: HBRUSH,
    pub lpszMenuName: *const u16,
    pub lpszClassName: *const u16,
    pub hIconSm: HICON,
}

#[repr(C)]
pub struct MSG {
    pub hwnd: HWND,
    pub message: u32,
    pub wParam: WPARAM,
    pub lParam: LPARAM,
    pub time: u32,
    pub pt: POINT,
}

#[repr(C)]
pub struct PAINTSTRUCT {
    pub hdc: HDC,
    pub fErase: BOOL,
    pub rcPaint: RECT,
    pub fRestore: BOOL,
    pub fIncUpdate: BOOL,
    pub rgbReserved: [u8; 32],
}

#[repr(C)]
pub struct TRACKMOUSEEVENT {
    pub cbSize: u32,
    pub dwFlags: u32,
    pub hwndTrack: HWND,
    pub dwHoverTime: u32,
}

#[repr(C)]
#[derive(Copy, Clone, Default)]
pub struct BITMAPINFOHEADER {
    pub biSize: u32,
    pub biWidth: i32,
    pub biHeight: i32,
    pub biPlanes: u16,
    pub biBitCount: u16,
    pub biCompression: u32,
    pub biSizeImage: u32,
    pub biXPelsPerMeter: i32,
    pub biYPelsPerMeter: i32,
    pub biClrUsed: u32,
    pub biClrImportant: u32,
}

#[repr(C)]
#[derive(Copy, Clone, Default)]
pub struct RGBQUAD {
    pub rgbBlue: u8,
    pub rgbGreen: u8,
    pub rgbRed: u8,
    pub rgbReserved: u8,
}

#[repr(C)]
#[derive(Copy, Clone, Default)]
pub struct BITMAPINFO {
    pub bmiHeader: BITMAPINFOHEADER,
    pub bmiColors: [RGBQUAD; 1],
}

#[repr(C)]
pub struct PROCESSENTRY32W {
    pub dwSize: u32,
    pub cntUsage: u32,
    pub th32ProcessID: u32,
    pub th32DefaultHeapID: usize,
    pub th32ModuleID: u32,
    pub cntThreads: u32,
    pub th32ParentProcessID: u32,
    pub pcPriClassBase: i32,
    pub dwFlags: u32,
    pub szExeFile: [u16; 260],
}

#[repr(C)]
pub struct MODULEENTRY32W {
    pub dwSize: u32,
    pub th32ModuleID: u32,
    pub th32ProcessID: u32,
    pub GlblcntUsage: u32,
    pub ProccntUsage: u32,
    pub modBaseAddr: *mut u8,
    pub modBaseSize: u32,
    pub hModule: HMODULE,
    pub szModule: [u16; 256],
    pub szExePath: [u16; 260],
}

#[repr(C)]
#[derive(Copy, Clone, Default)]
pub struct MEMORY_BASIC_INFORMATION {
    pub BaseAddress: usize,
    pub AllocationBase: usize,
    pub AllocationProtect: u32,
    pub PartitionId: u16,
    pub RegionSize: usize,
    pub State: u32,
    pub Protect: u32,
    pub Type: u32,
}

#[repr(C)]
pub struct LOCALGROUP_MEMBERS_INFO_3 {
    pub lgrmi3_domainandname: *mut u16,
}

#[repr(C)]
#[derive(Copy, Clone, Default)]
pub struct FILETIME {
    pub dwLowDateTime: u32,
    pub dwHighDateTime: u32,
}

#[repr(C)]
pub struct WIN32_FIND_DATAW {
    pub dwFileAttributes: u32,
    pub ftCreationTime: FILETIME,
    pub ftLastAccessTime: FILETIME,
    pub ftLastWriteTime: FILETIME,
    pub nFileSizeHigh: u32,
    pub nFileSizeLow: u32,
    pub dwReserved0: u32,
    pub dwReserved1: u32,
    pub cFileName: [u16; 260],
    pub cAlternateFileName: [u16; 14],
}

#[repr(C)]
pub struct WIN32_FIND_STREAM_DATA {
    pub StreamSize: i64,
    pub cStreamName: [u16; 296],
}

#[repr(C)]
pub struct BROWSEINFOW {
    pub hwndOwner: HWND,
    pub pidlRoot: *const c_void,
    pub pszDisplayName: *mut u16,
    pub lpszTitle: *const u16,
    pub ulFlags: u32,
    pub lpfn: *const c_void,
    pub lParam: LPARAM,
    pub iImage: i32,
}

#[repr(C)]
#[derive(Copy, Clone)]
pub struct MIB_TCPROW_OWNER_PID {
    pub dwState: u32,
    pub dwLocalAddr: u32,
    pub dwLocalPort: u32,
    pub dwRemoteAddr: u32,
    pub dwRemotePort: u32,
    pub dwOwningPid: u32,
}

#[repr(C)]
#[derive(Copy, Clone)]
pub struct MIB_TCP6ROW_OWNER_PID {
    pub ucLocalAddr: [u8; 16],
    pub dwLocalScopeId: u32,
    pub dwLocalPort: u32,
    pub ucRemoteAddr: [u8; 16],
    pub dwRemoteScopeId: u32,
    pub dwRemotePort: u32,
    pub dwState: u32,
    pub dwOwningPid: u32,
}

#[repr(C)]
pub struct OPENFILENAMEW {
    pub lStructSize: u32,
    pub hwndOwner: HWND,
    pub hInstance: HINSTANCE,
    pub lpstrFilter: *const u16,
    pub lpstrCustomFilter: *mut u16,
    pub nMaxCustFilter: u32,
    pub nFilterIndex: u32,
    pub lpstrFile: *mut u16,
    pub nMaxFile: u32,
    pub lpstrFileTitle: *mut u16,
    pub nMaxFileTitle: u32,
    pub lpstrInitialDir: *const u16,
    pub lpstrTitle: *const u16,
    pub Flags: u32,
    pub nFileOffset: u16,
    pub nFileExtension: u16,
    pub lpstrDefExt: *const u16,
    pub lCustData: LPARAM,
    pub lpfnHook: *const c_void,
    pub lpTemplateName: *const u16,
    pub pvReserved: *mut c_void,
    pub dwReserved: u32,
    pub FlagsEx: u32,
}

#[repr(C)]
pub struct GdiplusStartupInput {
    pub GdiplusVersion: u32,
    pub DebugEventCallback: *const c_void,
    pub SuppressBackgroundThread: BOOL,
    pub SuppressExternalCodecs: BOOL,
}

#[repr(C)]
#[derive(Copy, Clone, Default, Debug)]
pub struct RectF {
    pub x: f32,
    pub y: f32,
    pub width: f32,
    pub height: f32,
}

impl RectF {
    #[inline]
    pub const fn new(x: f32, y: f32, width: f32, height: f32) -> Self {
        Self { x, y, width, height }
    }

    #[inline]
    pub fn contains(&self, px: f32, py: f32) -> bool {
        px >= self.x && px < self.x + self.width && py >= self.y && py < self.y + self.height
    }

    #[inline]
    pub fn right(&self) -> f32 {
        self.x + self.width
    }

    #[inline]
    pub fn bottom(&self) -> f32 {
        self.y + self.height
    }

    #[inline]
    pub fn inset(&self, dx: f32, dy: f32) -> Self {
        Self {
            x: self.x + dx,
            y: self.y + dy,
            width: (self.width - dx * 2.0).max(0.0),
            height: (self.height - dy * 2.0).max(0.0),
        }
    }
}

#[link(name = "kernel32")]
extern "system" {
    pub fn AttachConsole(dwProcessId: u32) -> BOOL;
    pub fn GetModuleHandleW(lpModuleName: *const u16) -> HMODULE;
    pub fn LoadLibraryW(lpLibFileName: *const u16) -> HMODULE;
    pub fn GetProcAddress(hModule: HMODULE, lpProcName: *const u8) -> *const c_void;
    pub fn GlobalAlloc(uFlags: u32, dwBytes: usize) -> HGLOBAL;
    pub fn GlobalLock(hMem: HGLOBAL) -> *mut c_void;
    pub fn GlobalUnlock(hMem: HGLOBAL) -> BOOL;
    pub fn GlobalFree(hMem: HGLOBAL) -> HGLOBAL;
    pub fn CreateToolhelp32Snapshot(dwFlags: u32, th32ProcessID: u32) -> HANDLE;
    pub fn Process32FirstW(hSnapshot: HANDLE, lppe: *mut PROCESSENTRY32W) -> BOOL;
    pub fn Process32NextW(hSnapshot: HANDLE, lppe: *mut PROCESSENTRY32W) -> BOOL;
    pub fn OpenProcess(dwDesiredAccess: u32, bInheritHandle: BOOL, dwProcessId: u32) -> HANDLE;
    pub fn CloseHandle(hObject: HANDLE) -> BOOL;
    pub fn QueryFullProcessImageNameW(
        hProcess: HANDLE,
        dwFlags: u32,
        lpExeName: *mut u16,
        lpdwSize: *mut u32,
    ) -> BOOL;
    pub fn ExpandEnvironmentStringsW(lpSrc: *const u16, lpDst: *mut u16, nSize: u32) -> u32;
    pub fn Module32FirstW(hSnapshot: HANDLE, lpme: *mut MODULEENTRY32W) -> BOOL;
    pub fn Module32NextW(hSnapshot: HANDLE, lpme: *mut MODULEENTRY32W) -> BOOL;
    pub fn VirtualQueryEx(
        hProcess: HANDLE,
        lpAddress: *const c_void,
        lpBuffer: *mut MEMORY_BASIC_INFORMATION,
        dwLength: usize,
    ) -> usize;
    pub fn FindFirstFileW(lpFileName: *const u16, lpFindFileData: *mut WIN32_FIND_DATAW) -> HANDLE;
    pub fn FindNextFileW(hFindFile: HANDLE, lpFindFileData: *mut WIN32_FIND_DATAW) -> BOOL;
    pub fn FindClose(hFindFile: HANDLE) -> BOOL;
    pub fn FindFirstStreamW(
        lpFileName: *const u16,
        InfoLevel: u32,
        lpFindStreamData: *mut c_void,
        dwFlags: u32,
    ) -> HANDLE;
    pub fn FindNextStreamW(hFindStream: HANDLE, lpFindStreamData: *mut c_void) -> BOOL;
}

#[link(name = "wevtapi")]
extern "system" {
    pub fn EvtQuery(
        Session: HANDLE,
        Path: *const u16,
        Query: *const u16,
        Flags: u32,
    ) -> HANDLE;
    pub fn EvtNext(
        ResultSet: HANDLE,
        EventArraySize: u32,
        EventArray: *mut HANDLE,
        Timeout: u32,
        Flags: u32,
        Returned: *mut u32,
    ) -> BOOL;
    pub fn EvtRender(
        Context: HANDLE,
        Fragment: HANDLE,
        Flags: u32,
        BufferSize: u32,
        Buffer: *mut c_void,
        BufferUsed: *mut u32,
        PropertyCount: *mut u32,
    ) -> BOOL;
    pub fn EvtClose(Object: HANDLE) -> BOOL;
}

#[link(name = "ole32")]
extern "system" {
    pub fn CoInitializeEx(pvReserved: *mut c_void, dwCoInit: u32) -> i32;
    pub fn CoUninitialize();
    pub fn CoTaskMemFree(pv: *mut c_void);
}

#[link(name = "advapi32")]
extern "system" {
    pub fn RegOpenKeyExW(
        hKey: HKEY,
        lpSubKey: *const u16,
        ulOptions: u32,
        samDesired: u32,
        phkResult: *mut HKEY,
    ) -> u32;
    pub fn RegCloseKey(hKey: HKEY) -> u32;
    pub fn RegQueryValueExW(
        hKey: HKEY,
        lpValueName: *const u16,
        lpReserved: *mut u32,
        lpType: *mut u32,
        lpData: *mut u8,
        lpcbData: *mut u32,
    ) -> u32;
    pub fn RegEnumValueW(
        hKey: HKEY,
        dwIndex: u32,
        lpValueName: *mut u16,
        lpcchValueName: *mut u32,
        lpReserved: *mut u32,
        lpType: *mut u32,
        lpData: *mut u8,
        lpcbData: *mut u32,
    ) -> u32;
    pub fn RegEnumKeyExW(
        hKey: HKEY,
        dwIndex: u32,
        lpName: *mut u16,
        lpcchName: *mut u32,
        lpReserved: *mut u32,
        lpClass: *mut u16,
        lpcchClass: *mut u32,
        lpftLastWriteTime: *mut c_void,
    ) -> u32;
}

#[link(name = "wintrust")]
extern "system" {
    pub fn WinVerifyTrust(
        hwnd: HWND,
        pgActionID: *mut GUID,
        pWVTData: *mut c_void,
    ) -> i32;
}

#[link(name = "crypt32")]
extern "system" {
    pub fn CryptQueryObject(
        dwObjectType: u32,
        pvObject: *const c_void,
        dwExpectedContentTypeFlags: u32,
        dwExpectedFormatTypeFlags: u32,
        dwFlags: u32,
        pdwMsgAndCertEncodingType: *mut u32,
        pdwContentType: *mut u32,
        pdwFormatType: *mut u32,
        phCertStore: *mut HANDLE,
        phMsg: *mut HANDLE,
        ppvContext: *mut *const c_void,
    ) -> BOOL;
    pub fn CertGetNameStringW(
        pCertContext: *const c_void,
        dwType: u32,
        dwFlags: u32,
        pvTypePara: *const c_void,
        pszNameString: *mut u16,
        cchNameString: u32,
    ) -> u32;
    pub fn CertCloseStore(hCertStore: HANDLE, dwFlags: u32) -> BOOL;
    pub fn CryptMsgClose(hCryptMsg: HANDLE) -> BOOL;
    pub fn CryptMsgGetParam(
        hCryptMsg: HANDLE,
        dwParamType: u32,
        dwIndex: u32,
        pvData: *mut c_void,
        pcbData: *mut u32,
    ) -> BOOL;
    pub fn CertGetSubjectCertificateFromStore(
        hCertStore: HANDLE,
        dwCertEncodingType: u32,
        pCertId: *const c_void,
    ) -> *const c_void;
    pub fn CertFreeCertificateContext(pCertContext: *const c_void) -> BOOL;
}

#[link(name = "bcrypt")]
extern "system" {
    pub fn BCryptOpenAlgorithmProvider(
        phAlgorithm: *mut HANDLE,
        pszAlgId: *const u16,
        pszImplementation: *const u16,
        dwFlags: u32,
    ) -> i32;
    pub fn BCryptCloseAlgorithmProvider(hAlgorithm: HANDLE, dwFlags: u32) -> i32;
    pub fn BCryptCreateHash(
        hAlgorithm: HANDLE,
        phHash: *mut HANDLE,
        pbHashObject: *mut u8,
        cbHashObject: u32,
        pbSecret: *const u8,
        cbSecret: u32,
        dwFlags: u32,
    ) -> i32;
    pub fn BCryptHashData(
        hHash: HANDLE,
        pbInput: *const u8,
        cbInput: u32,
        dwFlags: u32,
    ) -> i32;
    pub fn BCryptFinishHash(
        hHash: HANDLE,
        pbOutput: *mut u8,
        cbOutput: u32,
        dwFlags: u32,
    ) -> i32;
    pub fn BCryptDestroyHash(hHash: HANDLE) -> i32;
}

#[link(name = "iphlpapi")]
extern "system" {
    pub fn GetExtendedTcpTable(
        pTcpTable: *mut c_void,
        pdwSize: *mut u32,
        bOrder: BOOL,
        ulAf: u32,
        TableClass: u32,
        Reserved: u32,
    ) -> u32;
}

#[link(name = "netapi32")]
extern "system" {
    pub fn NetLocalGroupGetMembers(
        servername: *const u16,
        localgroupname: *const u16,
        level: u32,
        bufptr: *mut *mut u8,
        prefmaxlen: u32,
        entriesread: *mut u32,
        totalentries: *mut u32,
        resumehandle: *mut usize,
    ) -> u32;
    pub fn NetApiBufferFree(Buffer: *mut c_void) -> u32;
}

#[link(name = "user32")]
extern "system" {
    pub fn RegisterClassExW(lpwcx: *const WNDCLASSEXW) -> ATOM;
    pub fn CreateWindowExW(
        dwExStyle: u32,
        lpClassName: *const u16,
        lpWindowName: *const u16,
        dwStyle: u32,
        X: i32,
        Y: i32,
        nWidth: i32,
        nHeight: i32,
        hWndParent: HWND,
        hMenu: HMENU,
        hInstance: HINSTANCE,
        lpParam: *mut c_void,
    ) -> HWND;
    pub fn DefWindowProcW(hWnd: HWND, Msg: u32, wParam: WPARAM, lParam: LPARAM) -> LRESULT;
    pub fn ShowWindow(hWnd: HWND, nCmdShow: i32) -> BOOL;
    pub fn UpdateWindow(hWnd: HWND) -> BOOL;
    pub fn DestroyWindow(hWnd: HWND) -> BOOL;
    pub fn SetCapture(hWnd: HWND) -> HWND;
    pub fn ReleaseCapture() -> BOOL;
    pub fn PostQuitMessage(nExitCode: i32);
    pub fn GetMessageW(lpMsg: *mut MSG, hWnd: HWND, wMsgFilterMin: u32, wMsgFilterMax: u32) -> BOOL;
    pub fn TranslateMessage(lpMsg: *const MSG) -> BOOL;
    pub fn DispatchMessageW(lpMsg: *const MSG) -> LRESULT;
    pub fn PostMessageW(hWnd: HWND, Msg: u32, wParam: WPARAM, lParam: LPARAM) -> BOOL;
    pub fn InvalidateRect(hWnd: HWND, lpRect: *const RECT, bErase: BOOL) -> BOOL;
    pub fn BeginPaint(hWnd: HWND, lpPaint: *mut PAINTSTRUCT) -> HDC;
    pub fn EndPaint(hWnd: HWND, lpPaint: *const PAINTSTRUCT) -> BOOL;
    pub fn GetClientRect(hWnd: HWND, lpRect: *mut RECT) -> BOOL;
    pub fn LoadCursorW(hInstance: HINSTANCE, lpCursorName: *const u16) -> HCURSOR;
    pub fn SetCursor(hCursor: HCURSOR) -> HCURSOR;
    pub fn LoadIconW(hInstance: HINSTANCE, lpIconName: *const u16) -> HICON;
    pub fn GetWindowLongPtrW(hWnd: HWND, nIndex: i32) -> isize;
    pub fn SetWindowLongPtrW(hWnd: HWND, nIndex: i32, dwNewLong: isize) -> isize;
    pub fn SetTimer(hWnd: HWND, nIDEvent: usize, uElapse: u32, lpTimerFunc: *const c_void) -> usize;
    pub fn KillTimer(hWnd: HWND, uIDEvent: usize) -> BOOL;
    pub fn TrackMouseEvent(lpEventTrack: *mut TRACKMOUSEEVENT) -> BOOL;
    pub fn GetKeyState(nVirtKey: i32) -> i16;
    pub fn GetSystemMetrics(nIndex: i32) -> i32;
    pub fn ClientToScreen(hWnd: HWND, lpPoint: *mut POINT) -> BOOL;
    pub fn CreatePopupMenu() -> HMENU;
    pub fn AppendMenuW(hMenu: HMENU, uFlags: u32, uIDNewItem: usize, lpNewItem: *const u16) -> BOOL;
    pub fn TrackPopupMenu(
        hMenu: HMENU,
        uFlags: u32,
        x: i32,
        y: i32,
        nReserved: i32,
        hWnd: HWND,
        prcRect: *const RECT,
    ) -> i32;
    pub fn DestroyMenu(hMenu: HMENU) -> BOOL;
    pub fn SetWindowPos(
        hWnd: HWND,
        hWndInsertAfter: HWND,
        X: i32,
        Y: i32,
        cx: i32,
        cy: i32,
        uFlags: u32,
    ) -> BOOL;
    pub fn OpenClipboard(hWndNewOwner: HWND) -> BOOL;
    pub fn EmptyClipboard() -> BOOL;
    pub fn SetClipboardData(uFormat: u32, hMem: HANDLE) -> HANDLE;
    pub fn GetClipboardData(uFormat: u32) -> HANDLE;
    pub fn CloseClipboard() -> BOOL;
}

#[link(name = "gdi32")]
extern "system" {
    pub fn CreateCompatibleDC(hdc: HDC) -> HDC;
    pub fn DeleteDC(hdc: HDC) -> BOOL;
    pub fn SelectObject(hdc: HDC, h: HGDIOBJ) -> HGDIOBJ;
    pub fn DeleteObject(ho: HGDIOBJ) -> BOOL;
    pub fn CreateDIBSection(
        hdc: HDC,
        lpbmi: *const BITMAPINFO,
        usage: u32,
        ppvBits: *mut *mut c_void,
        hSection: HANDLE,
        offset: u32,
    ) -> HBITMAP;
    pub fn BitBlt(
        hdc: HDC,
        x: i32,
        y: i32,
        cx: i32,
        cy: i32,
        hdcSrc: HDC,
        x1: i32,
        y1: i32,
        rop: u32,
    ) -> BOOL;
}

#[link(name = "shell32")]
extern "system" {
    pub fn ShellExecuteW(
        hwnd: HWND,
        lpOperation: *const u16,
        lpFile: *const u16,
        lpParameters: *const u16,
        lpDirectory: *const u16,
        nShowCmd: i32,
    ) -> HINSTANCE;
    pub fn DragAcceptFiles(hWnd: HWND, fAccept: BOOL);
    pub fn DragQueryFileW(hDrop: HDROP, iFile: u32, lpszFile: *mut u16, cch: u32) -> u32;
    pub fn DragFinish(hDrop: HDROP);
    pub fn SHBrowseForFolderW(lpbi: *mut BROWSEINFOW) -> *mut c_void;
    pub fn SHGetPathFromIDListW(pidl: *const c_void, pszPath: *mut u16) -> BOOL;
}

#[link(name = "comdlg32")]
extern "system" {
    pub fn GetOpenFileNameW(arg1: *mut OPENFILENAMEW) -> BOOL;
    pub fn GetSaveFileNameW(arg1: *mut OPENFILENAMEW) -> BOOL;
}

#[link(name = "gdiplus")]
extern "system" {
    pub fn GdiplusStartup(token: *mut usize, input: *const GdiplusStartupInput, output: *mut c_void) -> i32;
    pub fn GdiplusShutdown(token: usize);
    pub fn GdipCreateFromHDC(hdc: HDC, graphics: *mut *mut c_void) -> i32;
    pub fn GdipDeleteGraphics(graphics: *mut c_void) -> i32;
    pub fn GdipSetSmoothingMode(graphics: *mut c_void, mode: i32) -> i32;
    pub fn GdipSetTextRenderingHint(graphics: *mut c_void, mode: i32) -> i32;
    pub fn GdipSetPixelOffsetMode(graphics: *mut c_void, mode: i32) -> i32;
    pub fn GdipGraphicsClear(graphics: *mut c_void, color: u32) -> i32;
    pub fn GdipCreateSolidFill(color: u32, brush: *mut *mut c_void) -> i32;
    pub fn GdipCreateLineBrushFromRect(
        rect: *const RectF,
        color1: u32,
        color2: u32,
        mode: i32,
        wrapMode: i32,
        lineGradient: *mut *mut c_void,
    ) -> i32;
    pub fn GdipDeleteBrush(brush: *mut c_void) -> i32;
    pub fn GdipCreatePen1(color: u32, width: f32, unit: i32, pen: *mut *mut c_void) -> i32;
    pub fn GdipDeletePen(pen: *mut c_void) -> i32;
    pub fn GdipSetPenStartCap(pen: *mut c_void, startCap: i32) -> i32;
    pub fn GdipSetPenEndCap(pen: *mut c_void, endCap: i32) -> i32;
    pub fn GdipSetPenLineJoin(pen: *mut c_void, lineJoin: i32) -> i32;
    pub fn GdipFillRectangle(g: *mut c_void, brush: *mut c_void, x: f32, y: f32, w: f32, h: f32) -> i32;
    pub fn GdipDrawRectangle(g: *mut c_void, pen: *mut c_void, x: f32, y: f32, w: f32, h: f32) -> i32;
    pub fn GdipFillEllipse(g: *mut c_void, brush: *mut c_void, x: f32, y: f32, w: f32, h: f32) -> i32;
    pub fn GdipDrawEllipse(g: *mut c_void, pen: *mut c_void, x: f32, y: f32, w: f32, h: f32) -> i32;
    pub fn GdipDrawArc(g: *mut c_void, pen: *mut c_void, x: f32, y: f32, w: f32, h: f32, start: f32, sweep: f32) -> i32;
    pub fn GdipDrawLine(g: *mut c_void, pen: *mut c_void, x1: f32, y1: f32, x2: f32, y2: f32) -> i32;
    pub fn GdipDrawLines(g: *mut c_void, pen: *mut c_void, points: *const PointF, count: i32) -> i32;
    pub fn GdipCreatePath(brushMode: i32, path: *mut *mut c_void) -> i32;
    pub fn GdipDeletePath(path: *mut c_void) -> i32;
    pub fn GdipAddPathArc(path: *mut c_void, x: f32, y: f32, w: f32, h: f32, start: f32, sweep: f32) -> i32;
    pub fn GdipAddPathPolygon(path: *mut c_void, points: *const PointF, count: i32) -> i32;
    pub fn GdipClosePathFigure(path: *mut c_void) -> i32;
    pub fn GdipFillPath(g: *mut c_void, brush: *mut c_void, path: *mut c_void) -> i32;
    pub fn GdipDrawPath(g: *mut c_void, pen: *mut c_void, path: *mut c_void) -> i32;
    pub fn GdipCreateFontFamilyFromName(name: *const u16, fc: *mut c_void, ff: *mut *mut c_void) -> i32;
    pub fn GdipDeleteFontFamily(ff: *mut c_void) -> i32;
    pub fn GdipCreateFont(ff: *const c_void, emSize: f32, style: i32, unit: i32, font: *mut *mut c_void) -> i32;
    pub fn GdipDeleteFont(font: *mut c_void) -> i32;
    pub fn GdipCreateStringFormat(attrs: i32, lang: u16, fmt: *mut *mut c_void) -> i32;
    pub fn GdipDeleteStringFormat(fmt: *mut c_void) -> i32;
    pub fn GdipSetStringFormatAlign(fmt: *mut c_void, align: i32) -> i32;
    pub fn GdipSetStringFormatLineAlign(fmt: *mut c_void, align: i32) -> i32;
    pub fn GdipSetStringFormatTrimming(fmt: *mut c_void, trim: i32) -> i32;
    pub fn GdipSetStringFormatFlags(fmt: *mut c_void, flags: i32) -> i32;
    pub fn GdipDrawString(
        g: *mut c_void,
        s: *const u16,
        len: i32,
        font: *const c_void,
        rect: *const RectF,
        fmt: *const c_void,
        brush: *const c_void,
    ) -> i32;
    pub fn GdipMeasureString(
        g: *mut c_void,
        s: *const u16,
        len: i32,
        font: *const c_void,
        rect: *const RectF,
        fmt: *const c_void,
        bbox: *mut RectF,
        fitted: *mut i32,
        lines: *mut i32,
    ) -> i32;
    pub fn GdipSetClipRect(g: *mut c_void, x: f32, y: f32, w: f32, h: f32, mode: i32) -> i32;
    pub fn GdipResetClip(g: *mut c_void) -> i32;
}

// ---------- Safe high-level Win32 helpers ----------

#[inline]
pub fn to_wide(s: &str) -> Vec<u16> {
    OsStr::new(s).encode_wide().chain(std::iter::once(0)).collect()
}

#[inline]
pub fn to_wide_no_null(s: &str) -> Vec<u16> {
    OsStr::new(s).encode_wide().collect()
}

#[inline]
pub fn loword(l: LPARAM) -> i16 {
    (l as usize & 0xFFFF) as i16
}

#[inline]
pub fn hiword(l: LPARAM) -> i16 {
    ((l as usize >> 16) & 0xFFFF) as i16
}

#[inline]
pub fn hiword_wparam(w: WPARAM) -> i16 {
    ((w >> 16) & 0xFFFF) as i16
}

#[inline]
pub fn is_key_down(vk: i32) -> bool {
    unsafe { (GetKeyState(vk) as u16 & 0x8000) != 0 }
}

pub fn enable_per_monitor_dpi() {
    unsafe {
        let user32_w = to_wide("user32.dll");
        let m = GetModuleHandleW(user32_w.as_ptr());
        if !m.is_null() {
            let proc = GetProcAddress(m, b"SetProcessDpiAwarenessContext\0".as_ptr());
            if !proc.is_null() {
                let f: unsafe extern "system" fn(isize) -> BOOL = std::mem::transmute(proc);
                f(-4);
            }
        }
    }
}

pub fn get_system_dpi() -> u32 {
    unsafe {
        let user32_w = to_wide("user32.dll");
        let m = GetModuleHandleW(user32_w.as_ptr());
        if !m.is_null() {
            let proc = GetProcAddress(m, b"GetDpiForSystem\0".as_ptr());
            if !proc.is_null() {
                let f: unsafe extern "system" fn() -> u32 = std::mem::transmute(proc);
                let dpi = f();
                if dpi >= 72 {
                    return dpi;
                }
            }
        }
    }
    96
}

pub fn get_window_dpi(hwnd: HWND) -> u32 {
    unsafe {
        let user32_w = to_wide("user32.dll");
        let m = GetModuleHandleW(user32_w.as_ptr());
        if !m.is_null() {
            let proc = GetProcAddress(m, b"GetDpiForWindow\0".as_ptr());
            if !proc.is_null() {
                let f: unsafe extern "system" fn(HWND) -> u32 = std::mem::transmute(proc);
                let dpi = f(hwnd);
                if dpi >= 72 {
                    return dpi;
                }
            }
        }
    }
    96
}

pub fn apply_dark_window_chrome(hwnd: HWND, caption_rgb: u32, text_rgb: u32) {
    unsafe {
        let dwm_w = to_wide("dwmapi.dll");
        let dwm = LoadLibraryW(dwm_w.as_ptr());
        if dwm.is_null() {
            return;
        }
        let proc = GetProcAddress(dwm, b"DwmSetWindowAttribute\0".as_ptr());
        if proc.is_null() {
            return;
        }
        let set_attr: unsafe extern "system" fn(HWND, u32, *const c_void, u32) -> i32 =
            std::mem::transmute(proc);
        let dark: BOOL = 1;
        let _ = set_attr(hwnd, DWMWA_USE_IMMERSIVE_DARK_MODE, &dark as *const _ as *const c_void, 4);
        let _ = set_attr(hwnd, DWMWA_USE_IMMERSIVE_DARK_MODE_PRE_20H1, &dark as *const _ as *const c_void, 4);
        let cap = rgb_to_colorref(caption_rgb);
        let txt = rgb_to_colorref(text_rgb);
        let _ = set_attr(hwnd, DWMWA_CAPTION_COLOR, &cap as *const _ as *const c_void, 4);
        let _ = set_attr(hwnd, DWMWA_TEXT_COLOR, &txt as *const _ as *const c_void, 4);
        let corner: u32 = 2;
        let _ = set_attr(hwnd, DWMWA_WINDOW_CORNER_PREFERENCE, &corner as *const _ as *const c_void, 4);
    }
}

#[inline]
fn rgb_to_colorref(rgb: u32) -> u32 {
    let r = (rgb >> 16) & 0xFF;
    let g = (rgb >> 8) & 0xFF;
    let b = rgb & 0xFF;
    (b << 16) | (g << 8) | r
}

/// Expands Windows `%ENV%` variables safely.
pub fn expand_env_string(input: &str) -> String {
    let src = to_wide(input);
    let mut dst = [0u16; 1024];
    let n = unsafe { ExpandEnvironmentStringsW(src.as_ptr(), dst.as_mut_ptr(), dst.len() as u32) };
    if n > 0 && (n as usize) <= dst.len() {
        let len = dst[..n as usize]
            .iter()
            .position(|&c| c == 0)
            .unwrap_or(n as usize - 1);
        String::from_utf16_lossy(&dst[..len])
    } else {
        input.to_string()
    }
}

/// Safe Windows Registry helpers (read-only).
pub fn reg_read_dword(root: HKEY, subkey: &str, value_name: &str) -> Option<u32> {
    let sk = to_wide(subkey);
    let vn = to_wide(value_name);
    let mut hk: HKEY = null_mut();
    unsafe {
        if RegOpenKeyExW(root, sk.as_ptr(), 0, KEY_READ | KEY_WOW64_64KEY, &mut hk) != ERROR_SUCCESS {
            return None;
        }
        let mut typ = 0u32;
        let mut data = 0u32;
        let mut sz = 4u32;
        let rc = RegQueryValueExW(
            hk,
            vn.as_ptr(),
            null_mut(),
            &mut typ,
            &mut data as *mut u32 as *mut u8,
            &mut sz,
        );
        RegCloseKey(hk);
        if rc == ERROR_SUCCESS && typ == REG_DWORD {
            Some(data)
        } else {
            None
        }
    }
}

pub fn reg_read_string(root: HKEY, subkey: &str, value_name: &str) -> Option<String> {
    let sk = to_wide(subkey);
    let vn = to_wide(value_name);
    let mut hk: HKEY = null_mut();
    unsafe {
        if RegOpenKeyExW(root, sk.as_ptr(), 0, KEY_READ | KEY_WOW64_64KEY, &mut hk) != ERROR_SUCCESS {
            return None;
        }
        let mut typ = 0u32;
        let mut sz = 0u32;
        if RegQueryValueExW(hk, vn.as_ptr(), null_mut(), &mut typ, null_mut(), &mut sz) != ERROR_SUCCESS
            || sz == 0
        {
            RegCloseKey(hk);
            return None;
        }
        let mut buf = vec![0u8; sz as usize + 4];
        let mut out_sz = buf.len() as u32;
        let rc = RegQueryValueExW(hk, vn.as_ptr(), null_mut(), &mut typ, buf.as_mut_ptr(), &mut out_sz);
        RegCloseKey(hk);
        if rc != ERROR_SUCCESS {
            return None;
        }
        decode_reg_wide_value(&buf[..out_sz as usize], typ)
    }
}

/// All values of a key as `(name, type, data)`.
///
/// Buffers grow to whatever Windows asks for: skipping oversized values would hide exactly the
/// kind of entry this tool looks for, such as a long encoded command.
pub fn reg_enum_values(root: HKEY, subkey: &str) -> Vec<(String, u32, Vec<u8>)> {
    const ERROR_MORE_DATA: i32 = 234;
    const MAX_NAME: usize = 16_384; // documented limit for value names, plus the terminator

    let mut out = Vec::new();
    let sk = to_wide(subkey);
    let mut hk: HKEY = null_mut();
    unsafe {
        if RegOpenKeyExW(root, sk.as_ptr(), 0, KEY_READ | KEY_WOW64_64KEY, &mut hk) != ERROR_SUCCESS {
            return out;
        }
        let mut idx = 0u32;
        let mut name_buf = vec![0u16; MAX_NAME];
        let mut data_buf = vec![0u8; 4096];
        loop {
            let mut nlen = name_buf.len() as u32;
            let mut dlen = data_buf.len() as u32;
            let mut typ = 0u32;
            let rc = RegEnumValueW(
                hk,
                idx,
                name_buf.as_mut_ptr(),
                &mut nlen,
                null_mut(),
                &mut typ,
                data_buf.as_mut_ptr(),
                &mut dlen,
            );
            if rc as i32 == ERROR_MORE_DATA && dlen as usize > data_buf.len() {
                data_buf.resize(dlen as usize, 0);
                continue; // same index again, now with room
            }
            if rc != ERROR_SUCCESS {
                break;
            }
            idx += 1;
            out.push((
                String::from_utf16_lossy(&name_buf[..nlen as usize]),
                typ,
                data_buf[..dlen as usize].to_vec(),
            ));
        }
        RegCloseKey(hk);
    }
    out
}

pub fn reg_enum_string_values(root: HKEY, subkey: &str) -> Vec<(String, String)> {
    reg_enum_values(root, subkey)
        .into_iter()
        .filter_map(|(name, typ, data)| Some((name, decode_reg_wide_value(&data, typ)?)))
        .filter(|(_, value)| !value.trim().is_empty())
        .collect()
}

pub fn reg_enum_subkeys(root: HKEY, subkey: &str) -> Vec<String> {
    let mut out = Vec::new();
    let sk = to_wide(subkey);
    let mut hk: HKEY = null_mut();
    unsafe {
        if RegOpenKeyExW(root, sk.as_ptr(), 0, KEY_READ | KEY_WOW64_64KEY, &mut hk) != ERROR_SUCCESS {
            return out;
        }
        let mut idx = 0u32;
        let mut name_buf = [0u16; 260];
        loop {
            let mut nlen = name_buf.len() as u32;
            let rc = RegEnumKeyExW(
                hk,
                idx,
                name_buf.as_mut_ptr(),
                &mut nlen,
                null_mut(),
                null_mut(),
                null_mut(),
                null_mut(),
            );
            if rc == ERROR_NO_MORE_ITEMS {
                break;
            }
            idx += 1;
            if rc == ERROR_SUCCESS && nlen > 0 {
                out.push(String::from_utf16_lossy(&name_buf[..nlen as usize]));
            }
            if idx > 4096 {
                break;
            }
        }
        RegCloseKey(hk);
    }
    out
}

fn decode_reg_wide_value(bytes: &[u8], typ: u32) -> Option<String> {
    if typ != REG_SZ && typ != REG_EXPAND_SZ && typ != REG_MULTI_SZ {
        return None;
    }
    let words: Vec<u16> = bytes
        .chunks_exact(2)
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .collect();
    if typ == REG_MULTI_SZ {
        let parts: Vec<String> = words
            .split(|&w| w == 0)
            .filter(|sl| !sl.is_empty())
            .map(String::from_utf16_lossy)
            .collect();
        Some(parts.join(" ; "))
    } else {
        let end = words.iter().position(|&c| c == 0).unwrap_or(words.len());
        Some(String::from_utf16_lossy(&words[..end]))
    }
}

pub fn copy_to_clipboard(hwnd: HWND, text: &str) -> bool {
    let wide = to_wide(text);
    let bytes = wide.len() * 2;
    unsafe {
        if OpenClipboard(hwnd) == 0 {
            return false;
        }
        EmptyClipboard();
        let hmem = GlobalAlloc(GMEM_MOVEABLE, bytes);
        if hmem.is_null() {
            CloseClipboard();
            return false;
        }
        let ptr = GlobalLock(hmem) as *mut u16;
        if !ptr.is_null() {
            std::ptr::copy_nonoverlapping(wide.as_ptr(), ptr, wide.len());
            GlobalUnlock(hmem);
            if SetClipboardData(CF_UNICODETEXT, hmem).is_null() {
                GlobalFree(hmem);
                CloseClipboard();
                return false;
            }
        } else {
            GlobalFree(hmem);
            CloseClipboard();
            return false;
        }
        CloseClipboard();
        true
    }
}

pub fn paste_from_clipboard(hwnd: HWND) -> Option<String> {
    unsafe {
        if OpenClipboard(hwnd) == 0 {
            return None;
        }
        let h = GetClipboardData(CF_UNICODETEXT);
        if h.is_null() {
            CloseClipboard();
            return None;
        }
        let ptr = GlobalLock(h) as *const u16;
        let out = if !ptr.is_null() {
            let mut len = 0usize;
            while len < 256 && *ptr.add(len) != 0 {
                len += 1;
            }
            let s = String::from_utf16_lossy(std::slice::from_raw_parts(ptr, len));
            GlobalUnlock(h);
            Some(s)
        } else {
            None
        };
        CloseClipboard();
        out
    }
}

pub fn reveal_in_explorer(hwnd: HWND, path: &str) {
    let op = to_wide("open");
    let exe = to_wide("explorer.exe");
    let params = to_wide(&format!("/select,\"{}\"", path));
    unsafe {
        ShellExecuteW(hwnd, op.as_ptr(), exe.as_ptr(), params.as_ptr(), null(), SW_SHOWNORMAL);
    }
}

pub fn open_url(hwnd: HWND, url: &str) {
    let op = to_wide("open");
    let target = to_wide(url);
    unsafe {
        ShellExecuteW(hwnd, op.as_ptr(), target.as_ptr(), null(), null(), SW_SHOWNORMAL);
    }
}

pub fn open_binary_dialog(hwnd: HWND) -> Option<String> {
    let filter: Vec<u16> = "PE Binaries (*.exe;*.dll;*.sys)\0*.exe;*.dll;*.sys\0All Files (*.*)\0*.*\0\0"
        .encode_utf16()
        .collect();
    let title = to_wide("Select Windows PE Binary for Forensic Inspection");
    let mut file_buf = vec![0u16; 1024];

    let mut ofn = OPENFILENAMEW {
        lStructSize: std::mem::size_of::<OPENFILENAMEW>() as u32,
        hwndOwner: hwnd,
        hInstance: null_mut(),
        lpstrFilter: filter.as_ptr(),
        lpstrCustomFilter: null_mut(),
        nMaxCustFilter: 0,
        nFilterIndex: 1,
        lpstrFile: file_buf.as_mut_ptr(),
        nMaxFile: file_buf.len() as u32,
        lpstrFileTitle: null_mut(),
        nMaxFileTitle: 0,
        lpstrInitialDir: null(),
        lpstrTitle: title.as_ptr(),
        Flags: OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST | OFN_NOCHANGEDIR,
        nFileOffset: 0,
        nFileExtension: 0,
        lpstrDefExt: null(),
        lCustData: 0,
        lpfnHook: null(),
        lpTemplateName: null(),
        pvReserved: null_mut(),
        dwReserved: 0,
        FlagsEx: 0,
    };

    unsafe {
        if GetOpenFileNameW(&mut ofn) != 0 {
            let len = file_buf.iter().position(|&c| c == 0).unwrap_or(0);
            if len > 0 {
                return Some(String::from_utf16_lossy(&file_buf[..len]));
            }
        }
    }
    None
}

pub fn save_report_dialog(hwnd: HWND, default_name: &str) -> Option<String> {
    let filter: Vec<u16> = "DFIR JSON Bundle (*.json)\0*.json\0CSV Triage Report (*.csv)\0*.csv\0All Files (*.*)\0*.*\0\0"
        .encode_utf16()
        .collect();
    let title = to_wide("Export AegisTriage DFIR Report");
    let def_ext = to_wide("json");

    let mut file_buf = vec![0u16; 1024];
    let dw = to_wide_no_null(default_name);
    let n = dw.len().min(file_buf.len() - 1);
    file_buf[..n].copy_from_slice(&dw[..n]);

    let mut ofn = OPENFILENAMEW {
        lStructSize: std::mem::size_of::<OPENFILENAMEW>() as u32,
        hwndOwner: hwnd,
        hInstance: null_mut(),
        lpstrFilter: filter.as_ptr(),
        lpstrCustomFilter: null_mut(),
        nMaxCustFilter: 0,
        nFilterIndex: 1,
        lpstrFile: file_buf.as_mut_ptr(),
        nMaxFile: file_buf.len() as u32,
        lpstrFileTitle: null_mut(),
        nMaxFileTitle: 0,
        lpstrInitialDir: null(),
        lpstrTitle: title.as_ptr(),
        Flags: OFN_OVERWRITEPROMPT | OFN_PATHMUSTEXIST | OFN_NOCHANGEDIR,
        nFileOffset: 0,
        nFileExtension: 0,
        lpstrDefExt: def_ext.as_ptr(),
        lCustData: 0,
        lpfnHook: null(),
        lpTemplateName: null(),
        pvReserved: null_mut(),
        dwReserved: 0,
        FlagsEx: 0,
    };

    unsafe {
        if GetSaveFileNameW(&mut ofn) != 0 {
            let len = file_buf.iter().position(|&c| c == 0).unwrap_or(0);
            if len > 0 {
                return Some(String::from_utf16_lossy(&file_buf[..len]));
            }
        }
    }
    None
}

pub fn open_ioc_file_dialog(hwnd: HWND) -> Option<String> {
    let filter: Vec<u16> = "IOC / Rule Lists (*.txt;*.yar;*.ioc)\0*.txt;*.yar;*.ioc\0All Files (*.*)\0*.*\0\0"
        .encode_utf16()
        .collect();
    let title = to_wide("Load Custom IOC Hash / Pattern List");
    let mut file_buf = vec![0u16; 1024];

    let mut ofn = OPENFILENAMEW {
        lStructSize: std::mem::size_of::<OPENFILENAMEW>() as u32,
        hwndOwner: hwnd,
        hInstance: null_mut(),
        lpstrFilter: filter.as_ptr(),
        lpstrCustomFilter: null_mut(),
        nMaxCustFilter: 0,
        nFilterIndex: 1,
        lpstrFile: file_buf.as_mut_ptr(),
        nMaxFile: file_buf.len() as u32,
        lpstrFileTitle: null_mut(),
        nMaxFileTitle: 0,
        lpstrInitialDir: null(),
        lpstrTitle: title.as_ptr(),
        Flags: OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST | OFN_NOCHANGEDIR,
        nFileOffset: 0,
        nFileExtension: 0,
        lpstrDefExt: null(),
        lCustData: 0,
        lpfnHook: null(),
        lpTemplateName: null(),
        pvReserved: null_mut(),
        dwReserved: 0,
        FlagsEx: 0,
    };

    unsafe {
        if GetOpenFileNameW(&mut ofn) != 0 {
            let len = file_buf.iter().position(|&c| c == 0).unwrap_or(0);
            if len > 0 {
                return Some(String::from_utf16_lossy(&file_buf[..len]));
            }
        }
    }
    None
}

pub fn browse_for_folder(hwnd: HWND, title: &str) -> Option<String> {
    let tw = to_wide(title);
    let mut disp = [0u16; 260];
    let mut bi = BROWSEINFOW {
        hwndOwner: hwnd,
        pidlRoot: null(),
        pszDisplayName: disp.as_mut_ptr(),
        lpszTitle: tw.as_ptr(),
        ulFlags: BIF_RETURNONLYFSDIRS | BIF_NEWDIALOGSTYLE | BIF_NONEWFOLDERBUTTON,
        lpfn: null(),
        lParam: 0,
        iImage: 0,
    };
    unsafe {
        let pidl = SHBrowseForFolderW(&mut bi);
        if pidl.is_null() {
            return None;
        }
        let mut pbuf = [0u16; 1024];
        let ok = SHGetPathFromIDListW(pidl, pbuf.as_mut_ptr());
        CoTaskMemFree(pidl);
        if ok != 0 {
            let len = pbuf.iter().position(|&c| c == 0).unwrap_or(0);
            if len > 0 {
                return Some(String::from_utf16_lossy(&pbuf[..len]));
            }
        }
        None
    }
}

/// Enumerates members of a local Windows group (e.g. `"Administrators"`) as `"DOMAIN\\Name"`.
pub fn enum_local_group_members(group_name: &str) -> Vec<String> {
    const MAX_PREFERRED_LENGTH: u32 = u32::MAX;
    const ERROR_MORE_DATA: u32 = 234;
    let group_w = to_wide(group_name);
    let mut out = Vec::new();
    let mut resume: usize = 0;

    unsafe {
        loop {
            let mut buf: *mut u8 = null_mut();
            let mut read = 0u32;
            let mut total = 0u32;
            let rc = NetLocalGroupGetMembers(
                null(),
                group_w.as_ptr(),
                3,
                &mut buf,
                MAX_PREFERRED_LENGTH,
                &mut read,
                &mut total,
                &mut resume,
            );
            if (rc == NO_ERROR || rc == ERROR_MORE_DATA) && !buf.is_null() {
                let rows = std::slice::from_raw_parts(
                    buf as *const LOCALGROUP_MEMBERS_INFO_3,
                    read as usize,
                );
                for row in rows {
                    if !row.lgrmi3_domainandname.is_null() {
                        let mut len = 0usize;
                        while len < 512 && *row.lgrmi3_domainandname.add(len) != 0 {
                            len += 1;
                        }
                        let s = String::from_utf16_lossy(std::slice::from_raw_parts(
                            row.lgrmi3_domainandname,
                            len,
                        ));
                        if !s.is_empty() {
                            out.push(s);
                        }
                    }
                }
                NetApiBufferFree(buf as *mut c_void);
            }
            if rc != ERROR_MORE_DATA {
                break;
            }
        }
    }
    out
}

pub fn extract_dropped_path(hdrop: HDROP) -> Option<String> {
    unsafe {
        let count = DragQueryFileW(hdrop, 0xFFFF_FFFF, null_mut(), 0);
        let result = if count > 0 {
            let needed = DragQueryFileW(hdrop, 0, null_mut(), 0);
            if needed > 0 {
                let mut buf = vec![0u16; needed as usize + 1];
                DragQueryFileW(hdrop, 0, buf.as_mut_ptr(), buf.len() as u32);
                Some(String::from_utf16_lossy(&buf[..needed as usize]))
            } else {
                None
            }
        } else {
            None
        };
        DragFinish(hdrop);
        result
    }
}
