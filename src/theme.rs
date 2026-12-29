/// Matte Forensic Carbon & Clinical Signal Teal DFIR palette + DPI helpers.

pub const BG_BASE: u32 = 0xFF111418;        // Matte forensic carbon canvas
pub const BG_CHROME: u32 = 0xFF0C0F12;      // Top command bar & status bar
pub const BG_NAV: u32 = 0xFF0D1014;         // Deepest left tactical rail
pub const BG_SURFACE: u32 = 0xFF161A20;     // Dossier cards & tables
pub const BG_SURFACE_ALT: u32 = 0xFF1A1F26; // Subtle alternating table rows
pub const BG_ELEVATED: u32 = 0xFF20262E;    // Hover surfaces & inputs
pub const BG_SELECTED: u32 = 0xFF19282A;    // Calm deep clinical-teal selection

pub const BORDER_SUBTLE: u32 = 0xFF232931;  // Quiet ~8% primary hairline
pub const BORDER_STRONG: u32 = 0xFF333B46;
pub const BORDER_FOCUS: u32 = 0xFF2AA198;   // Clinical Signal Teal focus ring

pub const TEXT_PRIMARY: u32 = 0xFFECEFF2;   // Crisp clinical off-white ink
pub const TEXT_SECONDARY: u32 = 0xFF98A2B0; // Cool slate secondary ink
pub const TEXT_MUTED: u32 = 0xFF6B7585;     // Quiet metadata ink
pub const TEXT_ON_LIGHT: u32 = 0xFF0D1014;  // Dark carbon ink on off-white primary buttons

pub const ACCENT_INDIGO: u32 = 0xFF2AA198;  // Clinical Signal Teal — single primary brand accent
pub const ACCENT_CYAN: u32 = 0xFF7CB4B8;    // Muted clinical frost-teal (secondary metadata)
pub const ACCENT_EMERALD: u32 = 0xFF3BA572; // Toned clinical sage (Pass / Signed / Read-only)
pub const ACCENT_AMBER: u32 = 0xFFC99A2E;   // Toned brass ochre (Medium risk)
pub const ACCENT_ORANGE: u32 = 0xFFD97736;  // Toned copper orange (High risk)
pub const ACCENT_CRIMSON: u32 = 0xFFE05252; // Toned forensic crimson (Critical / Fail)
pub const ACCENT_SLATE: u32 = 0xFF6B7585;

pub const CAPTION_RGB: u32 = 0x0C0F12;
pub const CAPTION_TEXT_RGB: u32 = 0xECEFF2;

#[inline]
pub fn dp(val: f32, scale: f32) -> f32 {
    (val * scale).round()
}

#[inline]
pub fn with_alpha(argb: u32, alpha: u8) -> u32 {
    ((alpha as u32) << 24) | (argb & 0x00FF_FFFF)
}
