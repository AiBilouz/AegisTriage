use std::fs::File;
use std::io::Read;
use std::path::Path;
use std::ptr::{null, null_mut};

use crate::theme;
use crate::win32::{
    to_wide, BCryptCloseAlgorithmProvider, BCryptCreateHash, BCryptDestroyHash, BCryptFinishHash,
    BCryptHashData, BCryptOpenAlgorithmProvider, CertCloseStore, CertEnumCertificatesInStore,
    CertGetNameStringW, CryptMsgClose, CryptQueryObject, WinVerifyTrust,
    CERT_NAME_SIMPLE_DISPLAY_TYPE, CERT_QUERY_CONTENT_FLAG_PKCS7_SIGNED_EMBED,
    CERT_QUERY_FORMAT_FLAG_BINARY, CERT_QUERY_OBJECT_FILE, CRYPT_E_SECURITY_SETTINGS, GUID, HANDLE,
    TRUST_E_EXPLICIT_DISTRUST, TRUST_E_NOSIGNATURE, TRUST_E_SUBJECT_NOT_TRUSTED,
    WINTRUST_DATA, WINTRUST_FILE_INFO, WTD_CACHE_ONLY_URL_RETRIEVAL, WTD_CHOICE_FILE,
    WTD_REVOKE_NONE, WTD_STATEACTION_CLOSE, WTD_STATEACTION_VERIFY, WTD_UI_NONE,
};

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum TrustStatus {
    Verified,
    Unsigned,
    Untrusted,
    Missing,
    AccessDenied,
}

impl TrustStatus {
    pub const fn label(self) -> &'static str {
        match self {
            TrustStatus::Verified => "SIGNED",
            TrustStatus::Unsigned => "UNSIGNED",
            TrustStatus::Untrusted => "INVALID SIG",
            TrustStatus::Missing => "MISSING",
            TrustStatus::AccessDenied => "PROTECTED",
        }
    }

    pub const fn accent(self) -> u32 {
        match self {
            TrustStatus::Verified => theme::ACCENT_EMERALD,
            TrustStatus::Unsigned => theme::ACCENT_AMBER,
            TrustStatus::Untrusted => theme::ACCENT_CRIMSON,
            TrustStatus::Missing => theme::ACCENT_CRIMSON,
            TrustStatus::AccessDenied => theme::ACCENT_SLATE,
        }
    }
}

#[derive(Clone, Debug)]
pub struct SignatureInfo {
    pub status: TrustStatus,
    pub signer: String,
}

/// Computes lowercase hex SHA-256 of an in-memory byte slice using Windows CNG (`bcrypt.dll`).
#[allow(dead_code)]
pub fn sha256_bytes(data: &[u8]) -> Option<String> {
    cng_hash_slice("SHA256", 32, data)
}

/// Computes lowercase hex MD5 of an in-memory byte slice using Windows CNG (`bcrypt.dll`).
#[allow(dead_code)]
pub fn md5_bytes(data: &[u8]) -> Option<String> {
    cng_hash_slice("MD5", 16, data)
}

/// Streams a file from disk in 64 KB chunks and returns `(sha256_hex, md5_hex)` via Windows CNG.
pub fn hash_file_sha256_md5(path: &str) -> Option<(String, String)> {
    let mut f = File::open(path).ok()?;
    let sha_alg = open_cng_alg("SHA256")?;
    let md5_alg = open_cng_alg("MD5")?;

    let mut h_sha: HANDLE = null_mut();
    let mut h_md5: HANDLE = null_mut();
    let ok = unsafe {
        BCryptCreateHash(sha_alg, &mut h_sha, null_mut(), 0, null(), 0, 0) == 0
            && BCryptCreateHash(md5_alg, &mut h_md5, null_mut(), 0, null(), 0, 0) == 0
    };
    if !ok {
        unsafe {
            if !h_sha.is_null() {
                BCryptDestroyHash(h_sha);
            }
            if !h_md5.is_null() {
                BCryptDestroyHash(h_md5);
            }
            BCryptCloseAlgorithmProvider(sha_alg, 0);
            BCryptCloseAlgorithmProvider(md5_alg, 0);
        }
        return None;
    }

    let mut buf = [0u8; 65536];
    let mut read_ok = true;
    loop {
        match f.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => unsafe {
                if BCryptHashData(h_sha, buf.as_ptr(), n as u32, 0) != 0
                    || BCryptHashData(h_md5, buf.as_ptr(), n as u32, 0) != 0
                {
                    read_ok = false;
                    break;
                }
            },
            Err(_) => {
                read_ok = false;
                break;
            }
        }
    }

    let mut sha_out = [0u8; 32];
    let mut md5_out = [0u8; 16];
    let fin_ok = read_ok
        && unsafe {
            BCryptFinishHash(h_sha, sha_out.as_mut_ptr(), 32, 0) == 0
                && BCryptFinishHash(h_md5, md5_out.as_mut_ptr(), 16, 0) == 0
        };

    unsafe {
        BCryptDestroyHash(h_sha);
        BCryptDestroyHash(h_md5);
        BCryptCloseAlgorithmProvider(sha_alg, 0);
        BCryptCloseAlgorithmProvider(md5_alg, 0);
    }

    if fin_ok {
        Some((bytes_to_hex(&sha_out), bytes_to_hex(&md5_out)))
    } else {
        None
    }
}

/// Fast SHA-256 only file stream helper (used during multi-item triage).
pub fn sha256_file(path: &str) -> Option<String> {
    let mut f = File::open(path).ok()?;
    let alg = open_cng_alg("SHA256")?;
    let mut h: HANDLE = null_mut();
    if unsafe { BCryptCreateHash(alg, &mut h, null_mut(), 0, null(), 0, 0) } != 0 {
        unsafe {
            BCryptCloseAlgorithmProvider(alg, 0);
        }
        return None;
    }

    let mut buf = [0u8; 65536];
    let mut ok = true;
    loop {
        match f.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                if unsafe { BCryptHashData(h, buf.as_ptr(), n as u32, 0) } != 0 {
                    ok = false;
                    break;
                }
            }
            Err(_) => {
                ok = false;
                break;
            }
        }
    }

    let mut digest = [0u8; 32];
    let fin = ok && unsafe { BCryptFinishHash(h, digest.as_mut_ptr(), 32, 0) } == 0;
    unsafe {
        BCryptDestroyHash(h);
        BCryptCloseAlgorithmProvider(alg, 0);
    }
    if fin {
        Some(bytes_to_hex(&digest))
    } else {
        None
    }
}

fn open_cng_alg(name: &str) -> Option<HANDLE> {
    let w = to_wide(name);
    let mut h: HANDLE = null_mut();
    if unsafe { BCryptOpenAlgorithmProvider(&mut h, w.as_ptr(), null(), 0) } == 0 && !h.is_null() {
        Some(h)
    } else {
        None
    }
}

#[allow(dead_code)]
fn cng_hash_slice(alg_name: &str, out_len: usize, data: &[u8]) -> Option<String> {
    let alg = open_cng_alg(alg_name)?;
    let mut h: HANDLE = null_mut();
    if unsafe { BCryptCreateHash(alg, &mut h, null_mut(), 0, null(), 0, 0) } != 0 {
        unsafe {
            BCryptCloseAlgorithmProvider(alg, 0);
        }
        return None;
    }
    let mut out = vec![0u8; out_len];
    let ok = unsafe {
        BCryptHashData(h, data.as_ptr(), data.len() as u32, 0) == 0
            && BCryptFinishHash(h, out.as_mut_ptr(), out_len as u32, 0) == 0
    };
    unsafe {
        BCryptDestroyHash(h);
        BCryptCloseAlgorithmProvider(alg, 0);
    }
    if ok {
        Some(bytes_to_hex(&out))
    } else {
        None
    }
}

fn bytes_to_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        s.push(HEX[(b >> 4) as usize] as char);
        s.push(HEX[(b & 0x0F) as usize] as char);
    }
    s
}

/// Performs offline/cached WinVerifyTrust Authenticode verification and extracts the signer publisher name.
pub fn verify_authenticode(path: &str) -> SignatureInfo {
    if path.is_empty() {
        return SignatureInfo {
            status: TrustStatus::AccessDenied,
            signer: String::new(),
        };
    }
    if !Path::new(path).exists() {
        return SignatureInfo {
            status: TrustStatus::Missing,
            signer: String::new(),
        };
    }

    let wide_path = to_wide(path);
    let mut file_info = WINTRUST_FILE_INFO {
        cbStruct: std::mem::size_of::<WINTRUST_FILE_INFO>() as u32,
        pcwszFilePath: wide_path.as_ptr(),
        hFile: null_mut(),
        pgKnownSubject: null(),
    };
    let mut wtd = WINTRUST_DATA {
        cbStruct: std::mem::size_of::<WINTRUST_DATA>() as u32,
        pPolicyCallbackData: null_mut(),
        pSIPClientData: null_mut(),
        dwUIChoice: WTD_UI_NONE,
        fdwRevocationChecks: WTD_REVOKE_NONE,
        dwUnionChoice: WTD_CHOICE_FILE,
        pFile: &mut file_info,
        dwStateAction: WTD_STATEACTION_VERIFY,
        hWVTStateData: null_mut(),
        pwszURLReference: null(),
        dwProvFlags: WTD_CACHE_ONLY_URL_RETRIEVAL,
        dwUIContext: 0,
        pSignatureSettings: null_mut(),
    };

    // WINTRUST_ACTION_GENERIC_VERIFY_V2 {00AAC56B-CD44-11d0-8CC2-00C04FC295EE}
    let mut action = GUID {
        data1: 0x00AA_C56B,
        data2: 0xCD44,
        data3: 0x11D0,
        data4: [0x8C, 0xC2, 0x00, 0xC0, 0x4F, 0xC2, 0x95, 0xEE],
    };

    let rc = unsafe { WinVerifyTrust(null_mut(), &mut action, &mut wtd as *mut _ as *mut _) };

    // Always close WVT state data to prevent memory/handle leaks
    wtd.dwStateAction = WTD_STATEACTION_CLOSE;
    unsafe {
        WinVerifyTrust(null_mut(), &mut action, &mut wtd as *mut _ as *mut _);
    }

    let mut signer = extract_embedded_signer(&wide_path).unwrap_or_default();

    let status = if rc == 0 {
        TrustStatus::Verified
    } else if rc == TRUST_E_NOSIGNATURE {
        // Fallback to Windows System Catalog verification (for catalog-signed OS binaries)
        if let Some(cat_signer) = verify_via_system_catalog(&wide_path) {
            if signer.is_empty() {
                signer = cat_signer;
            }
            TrustStatus::Verified
        } else {
            TrustStatus::Unsigned
        }
    } else if rc == TRUST_E_EXPLICIT_DISTRUST
        || rc == TRUST_E_SUBJECT_NOT_TRUSTED
        || rc == CRYPT_E_SECURITY_SETTINGS
    {
        TrustStatus::Untrusted
    } else if !signer.is_empty() {
        TrustStatus::Untrusted
    } else {
        TrustStatus::Unsigned
    };

    SignatureInfo { status, signer }
}

#[repr(C)]
struct CATALOG_INFO {
    cb_struct: u32,
    wsz_catalog_file: [u16; 260],
}

/// Checks if a binary's SHA-1/SHA-256 hash is trusted in the Windows OS Security Catalogs (`CatRoot`).
fn verify_via_system_catalog(wide_path: &[u16]) -> Option<String> {
    use crate::win32::{CloseHandle, GetProcAddress, LoadLibraryW, INVALID_HANDLE_VALUE};
    use std::ffi::c_void;

    // Open file read-only via CreateFileW
    #[link(name = "kernel32")]
    extern "system" {
        fn CreateFileW(
            lpFileName: *const u16,
            dwDesiredAccess: u32,
            dwShareMode: u32,
            lpSecurityAttributes: *mut c_void,
            dwCreationDisposition: u32,
            dwFlagsAndAttributes: u32,
            hTemplateFile: HANDLE,
        ) -> HANDLE;
    }

    let wt_name = to_wide("wintrust.dll");
    let wt = unsafe { LoadLibraryW(wt_name.as_ptr()) };
    if wt.is_null() {
        return None;
    }

    let p_acq = unsafe { GetProcAddress(wt, b"CryptCATAdminAcquireContext\0".as_ptr()) };
    let p_calc = unsafe { GetProcAddress(wt, b"CryptCATAdminCalcHashFromFileHandle\0".as_ptr()) };
    let p_enum = unsafe { GetProcAddress(wt, b"CryptCATAdminEnumCatalogFromHash\0".as_ptr()) };
    let p_info = unsafe { GetProcAddress(wt, b"CryptCATCatalogInfoFromContext\0".as_ptr()) };
    let p_rel_cat = unsafe { GetProcAddress(wt, b"CryptCATAdminReleaseCatalogContext\0".as_ptr()) };
    let p_rel_ctx = unsafe { GetProcAddress(wt, b"CryptCATAdminReleaseContext\0".as_ptr()) };
    if p_acq.is_null() || p_calc.is_null() || p_enum.is_null() || p_info.is_null() || p_rel_cat.is_null() || p_rel_ctx.is_null() {
        return None;
    }

    type FnAcq = unsafe extern "system" fn(*mut HANDLE, *const GUID, u32) -> i32;
    type FnCalc = unsafe extern "system" fn(HANDLE, *mut u32, *mut u8, u32) -> i32;
    type FnEnum = unsafe extern "system" fn(HANDLE, *const u8, u32, u32, *mut HANDLE) -> HANDLE;
    type FnInfo = unsafe extern "system" fn(HANDLE, *mut CATALOG_INFO, u32) -> i32;
    type FnRelCat = unsafe extern "system" fn(HANDLE, HANDLE, u32) -> i32;
    type FnRelCtx = unsafe extern "system" fn(HANDLE, u32) -> i32;

    let acq: FnAcq = unsafe { std::mem::transmute(p_acq) };
    let calc: FnCalc = unsafe { std::mem::transmute(p_calc) };
    let enum_cat: FnEnum = unsafe { std::mem::transmute(p_enum) };
    let cat_info: FnInfo = unsafe { std::mem::transmute(p_info) };
    let rel_cat: FnRelCat = unsafe { std::mem::transmute(p_rel_cat) };
    let rel_ctx: FnRelCtx = unsafe { std::mem::transmute(p_rel_ctx) };

    // GENERIC_READ = 0x80000000, FILE_SHARE_READ|WRITE|DELETE = 7, OPEN_EXISTING = 3
    let h_file = unsafe {
        CreateFileW(wide_path.as_ptr(), 0x8000_0000, 7, null_mut(), 3, 0, null_mut())
    };
    if h_file == INVALID_HANDLE_VALUE || h_file.is_null() {
        return None;
    }

    let mut h_admin: HANDLE = null_mut();
    let mut result = None;

    unsafe {
        if acq(&mut h_admin, null(), 0) != 0 && !h_admin.is_null() {
            let mut hash_len = 0u32;
            let _ = calc(h_file, &mut hash_len, null_mut(), 0);
            if hash_len > 0 && hash_len <= 128 {
                let mut hash_buf = vec![0u8; hash_len as usize];
                if calc(h_file, &mut hash_len, hash_buf.as_mut_ptr(), 0) != 0 {
                    let h_cat = enum_cat(h_admin, hash_buf.as_ptr(), hash_len, 0, null_mut());
                    if !h_cat.is_null() {
                        let mut ci = CATALOG_INFO {
                            cb_struct: std::mem::size_of::<CATALOG_INFO>() as u32,
                            wsz_catalog_file: [0u16; 260],
                        };
                        if cat_info(h_cat, &mut ci, 0) != 0 {
                            // Verify the matched .cat file itself with WinVerifyTrust
                            let mut fi = WINTRUST_FILE_INFO {
                                cbStruct: std::mem::size_of::<WINTRUST_FILE_INFO>() as u32,
                                pcwszFilePath: ci.wsz_catalog_file.as_ptr(),
                                hFile: null_mut(),
                                pgKnownSubject: null(),
                            };
                            let mut wtd = WINTRUST_DATA {
                                cbStruct: std::mem::size_of::<WINTRUST_DATA>() as u32,
                                pPolicyCallbackData: null_mut(),
                                pSIPClientData: null_mut(),
                                dwUIChoice: WTD_UI_NONE,
                                fdwRevocationChecks: WTD_REVOKE_NONE,
                                dwUnionChoice: WTD_CHOICE_FILE,
                                pFile: &mut fi,
                                dwStateAction: WTD_STATEACTION_VERIFY,
                                hWVTStateData: null_mut(),
                                pwszURLReference: null(),
                                dwProvFlags: WTD_CACHE_ONLY_URL_RETRIEVAL,
                                dwUIContext: 0,
                                pSignatureSettings: null_mut(),
                            };
                            let mut action = GUID {
                                data1: 0x00AA_C56B,
                                data2: 0xCD44,
                                data3: 0x11D0,
                                data4: [0x8C, 0xC2, 0x00, 0xC0, 0x4F, 0xC2, 0x95, 0xEE],
                            };
                            let cat_rc = WinVerifyTrust(null_mut(), &mut action, &mut wtd as *mut _ as *mut _);
                            wtd.dwStateAction = WTD_STATEACTION_CLOSE;
                            WinVerifyTrust(null_mut(), &mut action, &mut wtd as *mut _ as *mut _);
                            if cat_rc == 0 {
                                let signer = extract_embedded_signer(&ci.wsz_catalog_file)
                                    .unwrap_or_else(|| String::from("Microsoft Windows (Catalog)"));
                                result = Some(format!("{} (Catalog)", signer));
                            }
                        }
                        rel_cat(h_admin, h_cat, 0);
                    }
                }
            }
            rel_ctx(h_admin, 0);
        }
        CloseHandle(h_file);
    }

    result
}

/// Extracts the leaf publisher display name from an embedded Authenticode PKCS#7 signature.
fn extract_embedded_signer(wide_path: &[u16]) -> Option<String> {
    let mut h_store: HANDLE = null_mut();
    let mut h_msg: HANDLE = null_mut();
    let ok = unsafe {
        CryptQueryObject(
            CERT_QUERY_OBJECT_FILE,
            wide_path.as_ptr() as *const _,
            CERT_QUERY_CONTENT_FLAG_PKCS7_SIGNED_EMBED,
            CERT_QUERY_FORMAT_FLAG_BINARY,
            0,
            null_mut(),
            null_mut(),
            null_mut(),
            &mut h_store,
            &mut h_msg,
            null_mut(),
        )
    };
    if ok == 0 || h_store.is_null() {
        unsafe {
            if !h_msg.is_null() {
                CryptMsgClose(h_msg);
            }
        }
        return None;
    }

    let mut candidates = Vec::new();
    let mut prev: *const std::ffi::c_void = null();
    let mut name_buf = [0u16; 256];

    unsafe {
        loop {
            let cert = CertEnumCertificatesInStore(h_store, prev);
            if cert.is_null() {
                break;
            }
            let n = CertGetNameStringW(
                cert,
                CERT_NAME_SIMPLE_DISPLAY_TYPE,
                0,
                null(),
                name_buf.as_mut_ptr(),
                name_buf.len() as u32,
            );
            if n > 1 {
                let s = String::from_utf16_lossy(&name_buf[..(n as usize - 1)]);
                if !s.trim().is_empty() {
                    candidates.push(s);
                }
            }
            prev = cert;
        }
        CertCloseStore(h_store, 0);
        if !h_msg.is_null() {
            CryptMsgClose(h_msg);
        }
    }

    // Prefer end-entity publisher certificate over CA / Timestamp / Root certs
    for c in &candidates {
        let low = c.to_ascii_lowercase();
        if !low.contains("root")
            && !low.contains("authority")
            && !low.contains("timestamp")
            && !low.contains(" ca")
            && !low.contains("pca")
            && !low.contains("signing service")
        {
            return Some(c.clone());
        }
    }
    candidates.into_iter().next()
}

/// Computes exact Shannon entropy in bits/byte (`0.00` = uniform, `8.00` = pure random/encrypted/compressed).
pub fn shannon_entropy(bytes: &[u8]) -> f32 {
    if bytes.is_empty() {
        return 0.0;
    }
    let mut freq = [0u64; 256];
    for &b in bytes {
        freq[b as usize] += 1;
    }
    let total = bytes.len() as f64;
    let mut entropy = 0.0f64;
    for &count in &freq {
        if count > 0 {
            let p = count as f64 / total;
            entropy -= p * p.log2();
        }
    }
    entropy as f32
}
