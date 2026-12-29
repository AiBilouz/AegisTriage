use std::fs::File;
use std::io::Read;
use std::ptr::{null, null_mut};

use crate::theme;
use crate::win32::{
    to_wide, BCryptCloseAlgorithmProvider, BCryptCreateHash, BCryptDestroyHash, BCryptFinishHash,
    BCryptHashData, BCryptOpenAlgorithmProvider, CertCloseStore, CertFreeCertificateContext,
    CertGetNameStringW, CertGetSubjectCertificateFromStore, CryptMsgClose, CryptMsgGetParam,
    CryptQueryObject, WinVerifyTrust, CERT_NAME_SIMPLE_DISPLAY_TYPE,
    CERT_QUERY_CONTENT_FLAG_PKCS7_SIGNED, CERT_QUERY_CONTENT_FLAG_PKCS7_SIGNED_EMBED,
    CERT_QUERY_FORMAT_FLAG_BINARY, CERT_QUERY_OBJECT_FILE, CRYPT_E_SECURITY_SETTINGS, GUID, HANDLE, TRUST_E_BAD_DIGEST,
    TRUST_E_EXPLICIT_DISTRUST, TRUST_E_NOSIGNATURE, TRUST_E_SUBJECT_NOT_TRUSTED, WINTRUST_DATA,
    WINTRUST_FILE_INFO, WTD_CACHE_ONLY_URL_RETRIEVAL, WTD_CHOICE_FILE, WTD_REVOKE_NONE,
    WTD_STATEACTION_CLOSE, WTD_STATEACTION_VERIFY, WTD_UI_NONE,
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
#[cfg(test)]
pub fn sha256_bytes(data: &[u8]) -> Option<String> {
    cng_hash_slice("SHA256", 32, data)
}

/// Computes lowercase hex MD5 of an in-memory byte slice using Windows CNG (`bcrypt.dll`).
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

/// Verifies a file's Authenticode signature, embedded or through a Windows catalog, without going
/// online, and reads the publisher name.
pub fn verify_authenticode(path: &str) -> SignatureInfo {
    let unsigned_by = |status| SignatureInfo {
        status,
        signer: String::new(),
    };
    if path.is_empty() {
        return unsigned_by(TrustStatus::AccessDenied);
    }
    // "Not there" and "not allowed to look" are different findings.
    if let Err(e) = std::fs::metadata(path) {
        return unsigned_by(match e.kind() {
            std::io::ErrorKind::PermissionDenied => TrustStatus::AccessDenied,
            _ => TrustStatus::Missing,
        });
    }

    let wide_path = to_wide(path);
    let rc = win_verify_trust(&wide_path);
    let signer = embedded_signer(&wide_path);
    let status = match rc {
        0 => TrustStatus::Verified,
        TRUST_E_NOSIGNATURE => {
            if let Some(signer) = catalog_signer(&wide_path) {
                return SignatureInfo {
                    status: TrustStatus::Verified,
                    signer,
                };
            }
            TrustStatus::Unsigned
        }
        TRUST_E_BAD_DIGEST
        | TRUST_E_EXPLICIT_DISTRUST
        | TRUST_E_SUBJECT_NOT_TRUSTED
        | CRYPT_E_SECURITY_SETTINGS => TrustStatus::Untrusted,
        // Any other failure (untrusted root, expired, ...) still means a signature was present
        _ if signer.is_some() => TrustStatus::Untrusted,
        _ => TrustStatus::Unsigned,
    };
    SignatureInfo {
        status,
        signer: signer.unwrap_or_default(),
    }
}

fn win_verify_trust(wide_path: &[u16]) -> i32 {
    // WINTRUST_ACTION_GENERIC_VERIFY_V2 {00AAC56B-CD44-11d0-8CC2-00C04FC295EE}
    let mut action = GUID {
        data1: 0x00AA_C56B,
        data2: 0xCD44,
        data3: 0x11D0,
        data4: [0x8C, 0xC2, 0x00, 0xC0, 0x4F, 0xC2, 0x95, 0xEE],
    };
    let mut file_info = WINTRUST_FILE_INFO {
        cbStruct: std::mem::size_of::<WINTRUST_FILE_INFO>() as u32,
        pcwszFilePath: wide_path.as_ptr(),
        hFile: null_mut(),
        pgKnownSubject: null(),
    };
    let mut data = WINTRUST_DATA {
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
    unsafe {
        let rc = WinVerifyTrust(null_mut(), &mut action, &mut data as *mut _ as *mut _);
        // The state opened by VERIFY has to be closed whatever the outcome
        data.dwStateAction = WTD_STATEACTION_CLOSE;
        WinVerifyTrust(null_mut(), &mut action, &mut data as *mut _ as *mut _);
        rc
    }
}

#[repr(C)]
struct CATALOG_INFO {
    cb_struct: u32,
    wsz_catalog_file: [u16; 260],
}

/// Looks the file up in the Windows security catalogs, which is how most Windows files are signed.
/// Returns the publisher if a catalog lists the file and the catalog itself verifies.
fn catalog_signer(wide_path: &[u16]) -> Option<String> {
    // Catalogs list files by SHA-256, SHA-1 or both, so both have to be tried.
    ["SHA256", "SHA1"]
        .into_iter()
        .find_map(|algorithm| find_catalog(wide_path, algorithm))
        .filter(|catalog| win_verify_trust(catalog) == 0)
        .map(|catalog| {
            let signer = embedded_signer(&catalog).unwrap_or_else(|| "Unknown publisher".to_string());
            format!("{} (Catalog)", signer)
        })
}

fn find_catalog(wide_path: &[u16], algorithm: &str) -> Option<[u16; 260]> {
    use crate::win32::{CloseHandle, GetProcAddress, LoadLibraryW, INVALID_HANDLE_VALUE};
    use std::ffi::{c_void, CStr};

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
    const GENERIC_READ: u32 = 0x8000_0000;
    const SHARE_ALL: u32 = 7;
    const OPEN_EXISTING: u32 = 3;

    type AcquireContext2 =
        unsafe extern "system" fn(*mut HANDLE, *const GUID, *const u16, *const c_void, u32) -> i32;
    type CalcHash2 = unsafe extern "system" fn(HANDLE, HANDLE, *mut u32, *mut u8, u32) -> i32;
    type EnumCatalog = unsafe extern "system" fn(HANDLE, *const u8, u32, u32, *mut HANDLE) -> HANDLE;
    type CatalogInfo = unsafe extern "system" fn(HANDLE, *mut CATALOG_INFO, u32) -> i32;
    type ReleaseCatalog = unsafe extern "system" fn(HANDLE, HANDLE, u32) -> i32;
    type ReleaseContext = unsafe extern "system" fn(HANDLE, u32) -> i32;

    unsafe {
        let wintrust = LoadLibraryW(to_wide("wintrust.dll").as_ptr());
        if wintrust.is_null() {
            return None;
        }
        let load = |name: &CStr| {
            let address = GetProcAddress(wintrust, name.as_ptr().cast());
            (!address.is_null()).then_some(address)
        };
        let acquire: AcquireContext2 = std::mem::transmute(load(c"CryptCATAdminAcquireContext2")?);
        let calc_hash: CalcHash2 = std::mem::transmute(load(c"CryptCATAdminCalcHashFromFileHandle2")?);
        let enum_catalog: EnumCatalog = std::mem::transmute(load(c"CryptCATAdminEnumCatalogFromHash")?);
        let catalog_info: CatalogInfo = std::mem::transmute(load(c"CryptCATCatalogInfoFromContext")?);
        let release_catalog: ReleaseCatalog =
            std::mem::transmute(load(c"CryptCATAdminReleaseCatalogContext")?);
        let release_context: ReleaseContext = std::mem::transmute(load(c"CryptCATAdminReleaseContext")?);

        let file = CreateFileW(
            wide_path.as_ptr(),
            GENERIC_READ,
            SHARE_ALL,
            null_mut(),
            OPEN_EXISTING,
            0,
            null_mut(),
        );
        if file == INVALID_HANDLE_VALUE || file.is_null() {
            return None;
        }

        let mut found = None;
        let mut admin: HANDLE = null_mut();
        if acquire(&mut admin, null(), to_wide(algorithm).as_ptr(), null(), 0) != 0 {
            let mut hash = [0u8; 64];
            let mut hash_len = hash.len() as u32;
            if calc_hash(admin, file, &mut hash_len, hash.as_mut_ptr(), 0) != 0 {
                let catalog = enum_catalog(admin, hash.as_ptr(), hash_len, 0, null_mut());
                if !catalog.is_null() {
                    let mut info = CATALOG_INFO {
                        cb_struct: std::mem::size_of::<CATALOG_INFO>() as u32,
                        wsz_catalog_file: [0; 260],
                    };
                    if catalog_info(catalog, &mut info, 0) != 0 {
                        found = Some(info.wsz_catalog_file);
                    }
                    release_catalog(admin, catalog, 0);
                }
            }
            release_context(admin, 0);
        }
        CloseHandle(file);
        found
    }
}

/// Name on the certificate that signed the file.
///
/// A signature carries a bag of certificates and anyone can add unrelated ones to it, so the
/// signer is looked up through the message's signer info, never guessed from the names in the bag.
fn embedded_signer(wide_path: &[u16]) -> Option<String> {
    const CMSG_SIGNER_CERT_INFO_PARAM: u32 = 7;
    const X509_AND_PKCS7: u32 = 0x0001_0001;

    let mut store: HANDLE = null_mut();
    let mut message: HANDLE = null_mut();
    unsafe {
        let ok = CryptQueryObject(
            CERT_QUERY_OBJECT_FILE,
            wide_path.as_ptr() as *const _,
            CERT_QUERY_CONTENT_FLAG_PKCS7_SIGNED_EMBED | CERT_QUERY_CONTENT_FLAG_PKCS7_SIGNED,
            CERT_QUERY_FORMAT_FLAG_BINARY,
            0,
            null_mut(),
            null_mut(),
            null_mut(),
            &mut store,
            &mut message,
            null_mut(),
        );
        let mut name = None;
        if ok != 0 && !store.is_null() && !message.is_null() {
            let mut size = 0u32;
            CryptMsgGetParam(message, CMSG_SIGNER_CERT_INFO_PARAM, 0, null_mut(), &mut size);
            // u64 elements keep the CERT_INFO that Windows writes here properly aligned
            let mut info = vec![0u64; (size as usize).div_ceil(8)];
            if size > 0
                && CryptMsgGetParam(
                    message,
                    CMSG_SIGNER_CERT_INFO_PARAM,
                    0,
                    info.as_mut_ptr().cast(),
                    &mut size,
                ) != 0
            {
                let cert = CertGetSubjectCertificateFromStore(store, X509_AND_PKCS7, info.as_ptr().cast());
                if !cert.is_null() {
                    name = certificate_name(cert);
                    CertFreeCertificateContext(cert);
                }
            }
        }
        if !message.is_null() {
            CryptMsgClose(message);
        }
        if !store.is_null() {
            CertCloseStore(store, 0);
        }
        name
    }
}

unsafe fn certificate_name(cert: *const std::ffi::c_void) -> Option<String> {
    let mut buf = [0u16; 256];
    let len = CertGetNameStringW(
        cert,
        CERT_NAME_SIMPLE_DISPLAY_TYPE,
        0,
        null(),
        buf.as_mut_ptr(),
        buf.len() as u32,
    );
    // The length includes the terminator; 1 means empty
    let name = String::from_utf16_lossy(&buf[..(len as usize).saturating_sub(1)]);
    (!name.trim().is_empty()).then_some(name)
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
