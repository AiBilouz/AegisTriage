//! Works out which file an auto-start command line really runs.

use std::path::Path;

use crate::win32::expand_env_string;

/// Signed Windows programs that run whatever file they are given. Judging the command by the
/// program's own signature would clear the payload, so the payload is inspected instead.
const LAUNCHERS: &[&str] = &[
    "rundll32", "regsvr32", "msiexec", "cmd", "powershell", "pwsh", "wscript", "cscript", "mshta",
];

const PROGRAM_EXTENSIONS: &[&str] = &[
    ".exe", ".dll", ".sys", ".com", ".bat", ".cmd", ".ps1", ".vbs", ".msi",
];

const PAYLOAD_EXTENSIONS: &[&str] = &[
    ".exe", ".dll", ".ocx", ".cpl", ".bat", ".cmd", ".ps1", ".vbs", ".vbe", ".js", ".jse", ".wsf",
    ".hta", ".msi", ".sct", ".scr",
];

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LaunchTarget {
    pub path: String,
    /// The launcher in between, such as `rundll32`.
    pub via: Option<&'static str>,
}

pub fn launch_target(command: &str) -> LaunchTarget {
    let (program, args) = split_command(command);
    if let Some(launcher) = launcher_name(&program) {
        if let Some(payload) = find_payload(args) {
            return LaunchTarget {
                path: resolve_path(&payload),
                via: Some(launcher),
            };
        }
    }
    LaunchTarget {
        path: resolve_path(&program),
        via: None,
    }
}

fn launcher_name(program: &str) -> Option<&'static str> {
    let name = program.rsplit(['\\', '/']).next()?.to_ascii_lowercase();
    let stem = name.strip_suffix(".exe").unwrap_or(&name);
    LAUNCHERS.iter().copied().find(|l| *l == stem)
}

/// Path of the program in a registry command line (quotes, `\??\`, `\SystemRoot\`, `%VARS%`, bare
/// names and unquoted paths with spaces).
pub fn resolve_executable_path(command: &str) -> String {
    resolve_path(&split_command(command).0)
}

/// Splits a command line into program and arguments.
fn split_command(command: &str) -> (String, &str) {
    let command = command.trim();
    if let Some(rest) = command.strip_prefix('"') {
        return match rest.split_once('"') {
            Some((program, args)) => (program.to_string(), args),
            None => (rest.to_string(), ""),
        };
    }

    let first_word_end = command.find(char::is_whitespace).unwrap_or(command.len());
    let (first_word, after_first_word) = command.split_at(first_word_end);
    if launcher_name(first_word).is_some() {
        return (first_word.to_string(), after_first_word);
    }

    // Unquoted: `C:\Program Files\App\run.exe -x` is ambiguous. Like Windows, prefer the shortest
    // reading that exists on disk.
    let ends = extension_ends(command, PROGRAM_EXTENSIONS, |next| next.is_ascii_whitespace());
    if let Some(&end) = ends
        .iter()
        .find(|&&end| Path::new(&resolve_path(&command[..end])).exists())
        .or(ends.first())
    {
        return (command[..end].to_string(), &command[end..]);
    }
    for end in command
        .match_indices(char::is_whitespace)
        .map(|(i, _)| i)
        .chain([command.len()])
    {
        let program = format!("{}.exe", &command[..end]);
        if Path::new(&resolve_path(&program)).exists() {
            return (program, &command[end..]);
        }
    }
    (first_word.to_string(), after_first_word)
}

/// Ascending end offsets of every known extension that is followed by a separator or the end.
fn extension_ends(text: &str, extensions: &[&str], is_separator: impl Fn(u8) -> bool) -> Vec<usize> {
    let lower = text.to_ascii_lowercase();
    let mut ends: Vec<usize> = extensions
        .iter()
        .flat_map(|ext| lower.match_indices(ext).map(move |(i, _)| i + ext.len()))
        .filter(|&end| lower.as_bytes().get(end).is_none_or(|&b| is_separator(b)))
        .collect();
    ends.sort_unstable();
    ends
}

fn find_payload(args: &str) -> Option<String> {
    let ends = extension_ends(args, PAYLOAD_EXTENSIONS, |b| {
        b.is_ascii_whitespace() || matches!(b, b'"' | b'\'' | b',' | b')' | b'&')
    });
    let end = *ends.first()?;
    let before = &args[..end];

    // A quoted path starts at its quote; an unquoted full path starts at its drive or share, which
    // keeps `C:\Program Files\x.dll,Run` in one piece; anything else starts at the last space.
    let open_quote = ['"', '\'']
        .into_iter()
        .filter(|&q| before.matches(q).count() % 2 == 1)
        .filter_map(|q| before.rfind(q).map(|i| i + 1))
        .max();
    let full_path = before
        .find(":\\")
        .and_then(|i| i.checked_sub(1))
        .or_else(|| before.find("\\\\"))
        .or_else(|| before.find('%'));
    let start = open_quote
        .or(full_path)
        .or_else(|| before.rfind(char::is_whitespace).map(|i| i + 1))
        .unwrap_or(0);
    let payload = args.get(start..end)?.trim();
    (!payload.is_empty()).then(|| payload.to_string())
}

fn resolve_path(path: &str) -> String {
    let path = expand_env_string(path.trim());
    if path.is_empty() {
        return path;
    }
    let lower = path.to_ascii_lowercase();
    if lower.starts_with(r"\??\") {
        return path[4..].to_string();
    }
    if lower.starts_with(r"\systemroot\") {
        return format!(r"C:\Windows\{}", &path[12..]);
    }
    if lower.starts_with(r"system32\") {
        return format!(r"C:\Windows\System32\{}", &path[9..]);
    }
    if !path.contains(['\\', ':']) {
        // Where Windows looks for a bare name, which may come without its extension
        let has_extension = PROGRAM_EXTENSIONS.iter().any(|ext| lower.ends_with(ext));
        let file = if has_extension { path.clone() } else { format!("{}.exe", path) };
        let folders = [
            r"C:\Windows\System32",
            r"C:\Windows",
            r"C:\Windows\System32\WindowsPowerShell\v1.0",
            r"C:\Windows\System32\wbem",
        ];
        for folder in folders {
            let candidate = format!(r"{}\{}", folder, file);
            if Path::new(&candidate).exists() {
                return candidate;
            }
        }
    }
    path
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum PowerShellUse {
    /// Encoded, hidden, policy-bypassing or downloading.
    Suspicious,
    Plain,
}

/// How a command uses PowerShell, if it does.
pub fn powershell_use(command: &str) -> Option<PowerShellUse> {
    let lower = command.to_ascii_lowercase();
    if !lower.contains("powershell") && !lower.contains("pwsh") {
        return None;
    }
    // PowerShell accepts any prefix of a parameter name, with `-` or `/`: -e, -enc, /EncodedCommand
    let encoded = lower
        .split_whitespace()
        .filter_map(|token| token.strip_prefix(['-', '/']))
        .any(|flag| !flag.is_empty() && (flag == "ec" || "encodedcommand".starts_with(flag)));
    let words = [
        "bypass", "hidden", "downloadstring", "downloadfile", "downloaddata", "invoke-webrequest",
        "invoke-expression", "frombase64string", "iex ", "iex(", "iwr ",
    ];
    Some(if encoded || words.iter().any(|w| lower.contains(w)) {
        PowerShellUse::Suspicious
    } else {
        PowerShellUse::Plain
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolves_program_paths() {
        let cases = [
            (r#""C:\Program Files\App\svc.exe" --run"#, r"C:\Program Files\App\svc.exe"),
            (r"C:\Program Files\App\svc.exe --run", r"C:\Program Files\App\svc.exe"),
            (r"\SystemRoot\System32\drivers\foo.sys", r"C:\Windows\System32\drivers\foo.sys"),
            (r"SYSTEM32\DRIVERS\foo.sys", r"C:\Windows\System32\DRIVERS\foo.sys"),
            (r"\??\C:\x\foo.sys", r"C:\x\foo.sys"),
            (r"C:\jobs\run.bat C:\data\app.exe", r"C:\jobs\run.bat"),
            ("", ""),
        ];
        for (command, expected) in cases {
            assert_eq!(resolve_executable_path(command), expected, "{command}");
        }
    }

    #[test]
    fn looks_through_signed_launchers() {
        let cases = [
            (r"rundll32.exe C:\Users\Public\evil.dll,Start", r"C:\Users\Public\evil.dll", "rundll32"),
            (r#"C:\Windows\System32\rundll32.exe "C:\A B\evil.dll",#1"#, r"C:\A B\evil.dll", "rundll32"),
            (r"rundll32 C:\Program Files\x\y.dll,Run", r"C:\Program Files\x\y.dll", "rundll32"),
            (r"cmd.exe /c start C:\Temp\a.bat", r"C:\Temp\a.bat", "cmd"),
            (r"powershell -File C:\Scripts\sync.ps1 -Quiet", r"C:\Scripts\sync.ps1", "powershell"),
        ];
        for (command, path, via) in cases {
            let target = launch_target(command);
            assert_eq!((target.path.as_str(), target.via), (path, Some(via)), "{command}");
        }
        assert_eq!(launch_target(r"C:\App\cmdr.exe C:\x.dll").via, None);
    }

    #[test]
    fn recognises_powershell_flags() {
        use PowerShellUse::*;
        for flag in ["-e", "-ec", "-Enc", "/EncodedCommand", "-ep bypass", "-w hidden"] {
            let command = format!("powershell.exe {flag} SQBFAFgA");
            assert_eq!(powershell_use(&command), Some(Suspicious), "{command}");
        }
        assert_eq!(powershell_use(r"powershell -File C:\encoder\x.ps1"), Some(Plain));
        assert_eq!(powershell_use(r"C:\App\run.exe -enc"), None);
    }
}
