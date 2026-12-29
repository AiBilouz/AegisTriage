//! `--redact`: removes names and public addresses from everything shown or exported.

use std::net::{IpAddr, SocketAddr};

pub const FAKE_HOST: &str = "WIN-DFIR-01";
const FAKE_USER: &str = "analyst";

pub struct Redactor {
    /// Text to replace, longest match first.
    names: Vec<(String, &'static str)>,
}

impl Redactor {
    pub fn from_environment() -> Self {
        let var = |name: &str| std::env::var(name).unwrap_or_default();
        Self::new(&var("USERPROFILE"), &var("USERNAME"), &var("COMPUTERNAME"), &var("USERDOMAIN"))
    }

    fn new(profile: &str, user: &str, host: &str, domain: &str) -> Self {
        let mut names = vec![
            (profile.to_string(), r"C:\Users\analyst"),
            (user.to_string(), FAKE_USER),
            (host.to_string(), FAKE_HOST),
            (domain.to_string(), "CORP"),
        ];
        // Replacing one- or two-letter names would garble everything else
        names.retain(|(name, _)| name.len() >= 3 && !name.eq_ignore_ascii_case("nt authority"));
        Self { names }
    }

    /// Masks user, host and domain names, and the user folder in any path.
    pub fn names(&self, text: &str) -> String {
        let mut out = text.to_string();
        for (name, replacement) in &self.names {
            out = replace_ci(&out, name, replacement);
        }
        mask_user_folders(&out)
    }

    /// Masks names and public IP addresses.
    pub fn text(&self, text: &str) -> String {
        mask_public_ips(&self.names(text))
    }
}

fn replace_ci(haystack: &str, needle: &str, replacement: &str) -> String {
    let (lower, needle) = (haystack.to_ascii_lowercase(), needle.to_ascii_lowercase());
    let mut out = String::with_capacity(haystack.len());
    let mut pos = 0;
    for (start, _) in lower.match_indices(&needle) {
        out.push_str(&haystack[pos..start]);
        out.push_str(replacement);
        pos = start + needle.len();
    }
    out.push_str(&haystack[pos..]);
    out
}

/// Replaces `<name>` in every `\Users\<name>`, so other accounts on the machine are covered too.
fn mask_user_folders(text: &str) -> String {
    const MARKER: &str = r"\users\";
    let lower = text.to_ascii_lowercase();
    let mut out = String::with_capacity(text.len());
    let mut pos = 0;
    for (start, _) in lower.match_indices(MARKER) {
        let name_start = start + MARKER.len();
        if name_start < pos {
            continue;
        }
        let name_end = text[name_start..]
            .find(['\\', '/', '"', '\'', '<', '>', '|', ';', ','])
            .map_or(text.len(), |i| name_start + i);
        let name = &lower[name_start..name_end];
        out.push_str(&text[pos..name_start]);
        let shared = matches!(name, "" | "public" | "default" | "default user" | "all users");
        out.push_str(if shared { &text[name_start..name_end] } else { FAKE_USER });
        pos = name_end;
    }
    out.push_str(&text[pos..]);
    out
}

fn mask_public_ips(text: &str) -> String {
    let is_address_char = |c: char| c.is_ascii_hexdigit() || matches!(c, '.' | ':');
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(start) = rest.find(is_address_char) {
        out.push_str(&rest[..start]);
        rest = &rest[start..];
        let end = rest.find(|c| !is_address_char(c)).unwrap_or(rest.len());
        out.push_str(&mask_token(&rest[..end]));
        rest = &rest[end..];
    }
    out.push_str(rest);
    out
}

fn mask_token(token: &str) -> String {
    // Sentences end in dots and labels in colons
    let core = token.trim_end_matches(['.', ':']);
    let tail = &token[core.len()..];
    if let Ok(ip) = core.parse::<IpAddr>() {
        if is_public(ip) {
            return format!("{}{}", stand_in(ip), tail);
        }
    } else if let Ok(SocketAddr::V4(addr)) = core.parse() {
        if is_public(IpAddr::V4(*addr.ip())) {
            return format!("{}:{}{}", stand_in(IpAddr::V4(*addr.ip())), addr.port(), tail);
        }
    }
    token.to_string()
}

fn is_public(ip: IpAddr) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(v4) => {
            !(v4.is_private()
                || v4.is_loopback()
                || v4.is_link_local()
                || v4.is_multicast()
                || v4.is_broadcast()
                || v4.octets()[0] == 0)
        }
        // Global unicast is 2000::/3; everything else is local, multicast or reserved
        IpAddr::V6(v6) => v6.segments()[0] & 0xE000 == 0x2000,
    }
}

/// An address from the ranges reserved for documentation. The same input always gives the same
/// output, so repeated contact with one server stays recognisable.
fn stand_in(ip: IpAddr) -> String {
    let hash = ip
        .to_string()
        .bytes()
        .fold(0x811C_9DC5u32, |h, b| (h ^ b as u32).wrapping_mul(0x0100_0193));
    match ip.to_canonical() {
        IpAddr::V4(_) => format!("198.51.100.{}", hash % 254 + 1),
        IpAddr::V6(_) => format!("2001:db8::{:x}", hash % 0xFFFF + 1),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn removes_names_and_public_addresses() {
        let r = Redactor::new(r"C:\Users\nabil", "nabil", "DESK-42", "DESK-42");
        assert_eq!(
            r.text(r"C:\Users\Nabil\a.exe on desk-42, D:\users\Élodie\b.exe, C:\Users\Public\c.exe"),
            r"C:\Users\analyst\a.exe on WIN-DFIR-01, D:\users\analyst\b.exe, C:\Users\Public\c.exe"
        );
        let masked = r.text("from 8.8.8.8. [2a00:1450::200e]:443 and 1.1.1.1:53 at 12:34:56");
        for secret in ["8.8.8.8", "2a00", "1.1.1.1"] {
            assert!(!masked.contains(secret), "{masked}");
        }
        assert!(masked.contains("]:443") && masked.contains(":53 at 12:34:56"), "{masked}");
        assert_eq!(r.text("10.0.0.4 fe80::1 127.0.0.1 10.0.26100.1"), "10.0.0.4 fe80::1 127.0.0.1 10.0.26100.1");
    }
}
