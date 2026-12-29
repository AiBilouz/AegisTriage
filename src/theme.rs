/// Obsidian-Navy & Tactical Steel DFIR color palette & DPI helpers.

pub const BG_BASE: u32 = 0xFF090D16;        // Deep tactical obsidian-navy
pub const BG_CHROME: u32 = 0xFF0E1422;      // Top command bar & status bar
pub const BG_NAV: u32 = 0xFF0C111E;         // Sub-nav ribbon
pub const BG_SURFACE: u32 = 0xFF121A2B;     // Cards & tables
pub const BG_SURFACE_ALT: u32 = 0xFF162034; // Alternating table rows
pub const BG_ELEVATED: u32 = 0xFF1C2840;    // Hover surfaces & inputs
pub const BG_SELECTED: u32 = 0xFF1E2D54;    // Active tab / selected row

pub const BORDER_SUBTLE: u32 = 0xFF212E48;
pub const BORDER_STRONG: u32 = 0xFF33476D;
pub const BORDER_FOCUS: u32 = 0xFF6366F1;

pub const TEXT_PRIMARY: u32 = 0xFFF1F5F9;
pub const TEXT_SECONDARY: u32 = 0xFF94A3B8;
pub const TEXT_MUTED: u32 = 0xFF64748B;

pub const ACCENT_INDIGO: u32 = 0xFF818CF8;  // Primary DFIR brand accent
pub const ACCENT_CYAN: u32 = 0xFF38BDF8;    // Info / Telemetry / Verified
pub const ACCENT_EMERALD: u32 = 0xFF10B981; // Pass / Signed / Healthy
pub const ACCENT_AMBER: u32 = 0xFFF59E0B;   // Medium / Warning / Caution
pub const ACCENT_ORANGE: u32 = 0xFFFB923C;  // High risk
pub const ACCENT_CRIMSON: u32 = 0xFFEF4444; // Critical / Unsigned Tamper / Fail
pub const ACCENT_SLATE: u32 = 0xFF64748B;

pub const CAPTION_RGB: u32 = 0x0E1422;
pub const CAPTION_TEXT_RGB: u32 = 0xF1F5F9;

#[inline]
pub fn dp(val: f32, scale: f32) -> f32 {
    (val * scale).round()
}

#[inline]
pub fn with_alpha(argb: u32, alpha: u8) -> u32 {
    ((alpha as u32) << 24) | (argb & 0x00FF_FFFF)
}
