use std::ptr::null_mut;

use crate::triage::Severity;
use crate::win32::{
    to_wide, EvtClose, EvtNext, EvtQuery, EvtRender, EVT_QUERY_CHANNEL_PATH,
    EVT_QUERY_REVERSE_DIRECTION, EVT_RENDER_EVENT_XML, HANDLE,
};

#[derive(Clone, Debug)]
pub struct EventAlert {
    pub timestamp: String,
    pub channel: &'static str,
    pub event_id: u32,
    pub severity: Severity,
    pub mitre: &'static str,
    pub title: String,
    pub summary: String,
    pub raw_excerpt: String,
}

/// Searches the event logs for signs of an attack. The second list names the logs Windows would not
/// let us read, so that "no events" is never mistaken for "nothing happened".
pub fn hunt_event_logs() -> (Vec<EventAlert>, Vec<&'static str>) {
    let mut alerts = Vec::with_capacity(128);
    let mut unreadable = Vec::new();

    // Channel, short name, event ids, how many of the newest events to look at. The noisy channels
    // get high limits because most of their events are discarded by `analyze_event_xml`.
    let sources: [(&str, &'static str, &[u32], usize); 5] = [
        ("System", "System", &[104, 7040, 7045], 400),
        ("Security", "Security", &[1102, 4625, 4648, 4697, 4698, 4720, 4732], 400),
        ("Microsoft-Windows-PowerShell/Operational", "PowerShell", &[4104], 1000),
        (
            "Microsoft-Windows-Windows Defender/Operational",
            "Defender",
            &[1116, 1117, 5001, 5007],
            200,
        ),
        ("Microsoft-Windows-TaskScheduler/Operational", "TaskSched", &[106, 140], 400),
    ];
    for (channel, short_name, ids, limit) in sources {
        let any_id: Vec<String> = ids.iter().map(|id| format!("EventID={}", id)).collect();
        let xpath = format!("*[System[({})]]", any_id.join(" or "));
        if !query_channel(channel, short_name, &xpath, limit, &mut alerts) {
            unreadable.push(short_name);
        }
    }

    alerts.sort_unstable_by(|a, b| {
        a.severity
            .cmp(&b.severity)
            .then_with(|| b.timestamp.cmp(&a.timestamp))
    });
    (alerts, unreadable)
}

/// Returns false if the channel cannot be opened.
fn query_channel(
    channel_path: &str,
    short_channel: &'static str,
    xpath: &str,
    max_events: usize,
    out: &mut Vec<EventAlert>,
) -> bool {
    let ch_w = to_wide(channel_path);
    let q_w = to_wide(xpath);
    let h_query = unsafe {
        EvtQuery(
            null_mut(),
            ch_w.as_ptr(),
            q_w.as_ptr(),
            EVT_QUERY_CHANNEL_PATH | EVT_QUERY_REVERSE_DIRECTION,
        )
    };
    if h_query.is_null() {
        return false;
    }

    let mut batch: [HANDLE; 16] = [null_mut(); 16];
    let mut fetched = 0usize;
    let mut xml_buf: Vec<u16> = vec![0u16; 16384];

    unsafe {
        while fetched < max_events {
            let mut returned = 0u32;
            let want = (max_events - fetched).min(batch.len()) as u32;
            let ok = EvtNext(h_query, want, batch.as_mut_ptr(), 1500, 0, &mut returned);
            if ok == 0 || returned == 0 {
                break;
            }
            for i in 0..returned as usize {
                let ev = batch[i];
                if !ev.is_null() {
                    if let Some(xml) = render_event_xml(ev, &mut xml_buf) {
                        if let Some(alert) = analyze_event_xml(short_channel, &xml) {
                            out.push(alert);
                        }
                    }
                    EvtClose(ev);
                }
                fetched += 1;
            }
        }
        EvtClose(h_query);
    }
    true
}

unsafe fn render_event_xml(ev: HANDLE, buf: &mut Vec<u16>) -> Option<String> {
    let mut used = 0u32;
    let mut prop_cnt = 0u32;
    let byte_cap = (buf.len() * 2) as u32;
    let ok = EvtRender(
        null_mut(),
        ev,
        EVT_RENDER_EVENT_XML,
        byte_cap,
        buf.as_mut_ptr() as *mut _,
        &mut used,
        &mut prop_cnt,
    );
    if ok == 0 && used > byte_cap && used < 256 * 1024 {
        buf.resize((used as usize / 2) + 8, 0);
        let ok2 = EvtRender(
            null_mut(),
            ev,
            EVT_RENDER_EVENT_XML,
            (buf.len() * 2) as u32,
            buf.as_mut_ptr() as *mut _,
            &mut used,
            &mut prop_cnt,
        );
        if ok2 == 0 {
            return None;
        }
    } else if ok == 0 {
        return None;
    }

    let words = (used as usize / 2).min(buf.len());
    let end = buf[..words].iter().position(|&c| c == 0).unwrap_or(words);
    Some(String::from_utf16_lossy(&buf[..end]))
}

pub fn analyze_event_xml(channel: &'static str, xml: &str) -> Option<EventAlert> {
    let event_id = extract_tag_text(xml, "EventID")?.parse::<u32>().ok()?;
    let raw_ts = extract_attr(xml, "TimeCreated", "SystemTime").unwrap_or_default();
    let timestamp = format_iso_short(&raw_ts);

    match (channel, event_id) {
        (_, 1102) | (_, 104) => Some(EventAlert {
            timestamp,
            channel,
            event_id,
            severity: Severity::Critical,
            mitre: "T1070.001",
            title: "Event Audit Log Cleared".into(),
            summary: format!("Channel {} cleared — high-priority anti-forensics indicator", channel),
            raw_excerpt: compact_xml_excerpt(xml),
        }),
        ("System", 7045) | ("Security", 4697) => {
            let svc = extract_event_data(xml, "ServiceName").unwrap_or_else(|| "Unknown".into());
            let img = extract_event_data(xml, "ImagePath").unwrap_or_default();
            let low = img.to_ascii_lowercase();
            let suspicious = low.contains("powershell")
                || low.contains("cmd.exe")
                || low.contains("\\temp\\")
                || low.contains("\\users\\")
                || low.contains("psexec");
            Some(EventAlert {
                timestamp,
                channel,
                event_id,
                severity: if suspicious { Severity::High } else { Severity::Low },
                mitre: "T1543.003",
                title: format!("Service Installed: {}", svc),
                summary: if img.is_empty() {
                    format!("New Windows service '{}' registered", svc)
                } else {
                    format!("ImagePath: {}", img)
                },
                raw_excerpt: compact_xml_excerpt(xml),
            })
        }
        ("System", 7040) => {
            let svc = extract_event_data(xml, "param1").unwrap_or_else(|| "Service".into());
            let to_state = extract_event_data(xml, "param3").unwrap_or_default();
            let low_s = svc.to_ascii_lowercase();
            let security_svc = low_s.contains("defender")
                || low_s.contains("event log")
                || low_s.contains("firewall")
                || low_s.contains("security");
            if !security_svc && !to_state.eq_ignore_ascii_case("disabled") {
                return None;
            }
            Some(EventAlert {
                timestamp,
                channel,
                event_id,
                severity: if security_svc { Severity::High } else { Severity::Medium },
                mitre: "T1562.001",
                title: format!("Service Start Mode Changed: {}", svc),
                summary: format!("Changed start type to '{}'", to_state),
                raw_excerpt: compact_xml_excerpt(xml),
            })
        }
        ("Security", 4625) => {
            let user = extract_event_data(xml, "TargetUserName").unwrap_or_else(|| "unknown".into());
            let ip = extract_event_data(xml, "IpAddress").unwrap_or_else(|| "-".into());
            Some(EventAlert {
                timestamp,
                channel,
                event_id,
                severity: Severity::Medium,
                mitre: "T1110",
                title: format!("Failed Logon: {}", user),
                summary: format!("Failed authentication attempt from source IP {}", ip),
                raw_excerpt: compact_xml_excerpt(xml),
            })
        }
        ("Security", 4648) => {
            let user = extract_event_data(xml, "TargetUserName").unwrap_or_else(|| "unknown".into());
            let srv = extract_event_data(xml, "TargetServerName").unwrap_or_else(|| "localhost".into());
            Some(EventAlert {
                timestamp,
                channel,
                event_id,
                severity: Severity::Low,
                mitre: "T1550",
                title: format!("Explicit Credential Logon: {}", user),
                summary: format!("Target server: {}", srv),
                raw_excerpt: compact_xml_excerpt(xml),
            })
        }
        ("Security", 4720) | ("Security", 4732) => {
            let user = extract_event_data(xml, "TargetUserName").unwrap_or_else(|| "Account".into());
            Some(EventAlert {
                timestamp,
                channel,
                event_id,
                severity: Severity::High,
                mitre: if event_id == 4720 { "T1136.001" } else { "T1098" },
                title: if event_id == 4720 {
                    format!("Local Account Created: {}", user)
                } else {
                    format!("Privileged Group Membership Changed: {}", user)
                },
                summary: "Verify authorized administrative change".into(),
                raw_excerpt: compact_xml_excerpt(xml),
            })
        }
        ("Security", 4698) | ("TaskSched", 106) | ("TaskSched", 140) => {
            let tname = extract_event_data(xml, "TaskName").unwrap_or_else(|| "Scheduled Task".into());
            // Windows updates its own tasks all the time, but malware also hides new ones there
            let in_windows_folder = tname.starts_with(r"\Microsoft\Windows\");
            if in_windows_folder && event_id == 140 {
                return None;
            }
            Some(EventAlert {
                timestamp,
                channel,
                event_id,
                severity: if in_windows_folder { Severity::Low } else { Severity::Medium },
                mitre: "T1053.005",
                title: format!(
                    "Scheduled Task {}: {}",
                    if event_id == 140 { "Updated" } else { "Registered" },
                    tname
                ),
                summary: "Check what the task runs in the Artifacts view".into(),
                raw_excerpt: compact_xml_excerpt(xml),
            })
        }
        ("PowerShell", 4104) => {
            let block = extract_event_data(xml, "ScriptBlockText").unwrap_or_default();
            let low = block.to_ascii_lowercase();
            let hit = if low.contains("amsiutils") || low.contains("amsiinitfailed") || low.contains("mimikatz") || low.contains("invoke-mimikatz") {
                Some((Severity::Critical, "AMSI Bypass / Credential Tooling Pattern in ScriptBlock"))
            } else if low.contains("frombase64string") || low.contains("downloadstring") || low.contains("invoke-expression") || low.contains("virtualalloc") || low.contains("-encodedcommand") {
                Some((Severity::High, "Suspicious Obfuscated / Cradle PowerShell ScriptBlock"))
            } else {
                None
            };
            let (sev, title) = hit?;
            let clean_snip: String = block.replace(['\r', '\n', '\t'], " ").chars().take(180).collect();
            Some(EventAlert {
                timestamp,
                channel,
                event_id,
                severity: sev,
                mitre: "T1059.001",
                title: title.into(),
                summary: clean_snip,
                raw_excerpt: compact_xml_excerpt(xml),
            })
        }
        ("Defender", 1116) | ("Defender", 1117) => {
            let threat = extract_event_data(xml, "Threat Name").unwrap_or_else(|| "Threat Detected".into());
            let path = extract_event_data(xml, "Path").unwrap_or_default();
            Some(EventAlert {
                timestamp,
                channel,
                event_id,
                severity: Severity::Critical,
                mitre: "T1204",
                title: format!("Defender Malware Alert: {}", threat),
                summary: if path.is_empty() { "Windows Defender detected malicious artifact".into() } else { path },
                raw_excerpt: compact_xml_excerpt(xml),
            })
        }
        ("Defender", 5001) | ("Defender", 5007) => Some(EventAlert {
            timestamp,
            channel,
            event_id,
            severity: if event_id == 5001 { Severity::Critical } else { Severity::Medium },
            mitre: "T1562.001",
            title: if event_id == 5001 {
                "Defender Real-Time Protection Disabled".into()
            } else {
                "Defender Configuration / Exclusion Modified".into()
            },
            summary: extract_event_data(xml, "New Value")
                .or_else(|| extract_event_data(xml, "Old Value"))
                .unwrap_or_else(|| "Inspect Defender exclusions and policy changes".into()),
            raw_excerpt: compact_xml_excerpt(xml),
        }),
        _ => None,
    }
}

fn extract_tag_text(xml: &str, tag: &str) -> Option<String> {
    let open = format!("<{}", tag);
    let pos = xml.find(&open)?;
    let after = &xml[pos + open.len()..];
    let gt = after.find('>')?;
    let content = &after[gt + 1..];
    let close = format!("</{}>", tag);
    let end = content.find(&close)?;
    Some(decode_xml_entities(content[..end].trim()))
}

fn extract_attr(xml: &str, tag: &str, attr: &str) -> Option<String> {
    let open = format!("<{}", tag);
    let pos = xml.find(&open)?;
    let after = &xml[pos..];
    let end_tag = after.find('>')?;
    let hdr = &after[..end_tag];
    let needle = format!("{}='", attr);
    if let Some(p) = hdr.find(&needle) {
        let rest = &hdr[p + needle.len()..];
        let q = rest.find('\'')?;
        return Some(rest[..q].to_string());
    }
    let needle2 = format!("{}=\"", attr);
    if let Some(p) = hdr.find(&needle2) {
        let rest = &hdr[p + needle2.len()..];
        let q = rest.find('"')?;
        return Some(rest[..q].to_string());
    }
    None
}

fn extract_event_data(xml: &str, name: &str) -> Option<String> {
    for pat in [
        format!("Name='{}'>", name),
        format!("Name=\"{}\">", name),
    ] {
        if let Some(p) = xml.find(&pat) {
            let rest = &xml[p + pat.len()..];
            if let Some(end) = rest.find("</Data>") {
                let v = decode_xml_entities(rest[..end].trim());
                if !v.is_empty() {
                    return Some(v);
                }
            }
        }
    }
    None
}

/// Decodes the predefined entities and character references in one pass, so that `&amp;quot;`
/// comes out as `&quot;`.
pub fn decode_xml_entities(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(start) = rest.find('&') {
        out.push_str(&rest[..start]);
        rest = &rest[start..];
        let decoded = rest.find(';').and_then(|end| {
            let ch = match &rest[1..end] {
                "lt" => '<',
                "gt" => '>',
                "amp" => '&',
                "quot" => '"',
                "apos" => '\'',
                name => {
                    let code = name.strip_prefix('#')?;
                    let value = match code.strip_prefix(['x', 'X']) {
                        Some(hex) => u32::from_str_radix(hex, 16).ok()?,
                        None => code.parse().ok()?,
                    };
                    char::from_u32(value)?
                }
            };
            Some((ch, end + 1))
        });
        let (ch, consumed) = decoded.unwrap_or(('&', 1));
        out.push(ch);
        rest = &rest[consumed..];
    }
    out.push_str(rest);
    out
}

fn format_iso_short(iso: &str) -> String {
    if iso.len() >= 19 {
        format!("{} {}", &iso[0..10], &iso[11..19])
    } else if iso.is_empty() {
        String::from("—")
    } else {
        iso.to_string()
    }
}

fn compact_xml_excerpt(xml: &str) -> String {
    xml.replace(['\r', '\n'], " ").chars().take(300).collect()
}
