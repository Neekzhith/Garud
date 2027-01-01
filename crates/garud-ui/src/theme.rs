//! Theme presets, typography, status pills, and heat-mapped usage bars for the
//! Garud desktop interface.
//!
//! Every color, corner radius, and font lives here. Widgets must not hardcode
//! colors; they read from [`Palette`], [`SubsystemColors`], or [`Theme`].

use std::path::PathBuf;
use std::sync::Arc;

/// Roomier typography scale shared across `garud-ui` (hard floor: 11.5 px).
#[allow(dead_code)]
pub mod type_scale {
    pub const KPI: f32 = 24.0;
    pub const TITLE: f32 = 17.5;
    pub const SECTION: f32 = 14.5;
    pub const BODY: f32 = 13.5;
    pub const LABEL: f32 = 12.5;
    pub const MICRO: f32 = 11.5;
}

/// 4-point spacing and row-height tokens tuned for calm, effortless scanning.
#[allow(dead_code)]
pub mod space {
    pub const XS: f32 = 4.0;
    pub const SM: f32 = 8.0;
    pub const MD: f32 = 14.0;
    pub const LG: f32 = 20.0;
    pub const XL: f32 = 28.0;
    pub const CARD_PAD_BENTO: i8 = 14;
    pub const CARD_PAD_SHEET: i8 = 20;
    pub const ROW_MONITOR: f32 = 32.0;
    pub const ROW_EVENTS: f32 = 36.0;
    pub const ROW_APPS: f32 = 38.0;
}

/// Disciplined 4-token corner radius scale (replaces ad-hoc literals).
#[allow(dead_code)]
pub mod radius {
    pub const XS: u8 = 3;
    pub const SM: u8 = 6;
    pub const MD: u8 = 10;
    pub const PILL: u8 = 255;
}

/// Adaptive layout breakpoints in logical points (covers width, short laptop
/// viewports at 125%–150% DPI, and readable ultra-wide content caps).
#[allow(dead_code)]
pub mod breakpoints {
    pub const COMPACT_W: f32 = 720.0;
    pub const MEDIUM_W: f32 = 1100.0;
    pub const WIDE_W: f32 = 1600.0;

    pub const VERY_SHORT_H: f32 = 560.0;
    pub const SHORT_H: f32 = 660.0;

    pub const MAX_DASHBOARD_W: f32 = 1680.0;
    pub const MAX_APPS_W: f32 = 980.0;
    pub const MAX_EVENTS_W: f32 = 940.0;
    pub const MAX_CUSTOMIZE_W: f32 = 860.0;

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum WidthClass {
        Compact,
        Medium,
        Standard,
        Wide,
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum HeightClass {
        VeryShort,
        Short,
        Comfortable,
    }

    pub fn width_class(logical_w: f32) -> WidthClass {
        if logical_w < COMPACT_W {
            WidthClass::Compact
        } else if logical_w < MEDIUM_W {
            WidthClass::Medium
        } else if logical_w < WIDE_W {
            WidthClass::Standard
        } else {
            WidthClass::Wide
        }
    }

    pub fn height_class(logical_h: f32) -> HeightClass {
        if logical_h < VERY_SHORT_H {
            HeightClass::VeryShort
        } else if logical_h < SHORT_H {
            HeightClass::Short
        } else {
            HeightClass::Comfortable
        }
    }
}

/// Clamps manual UI scale percentage to `[80, 180]` for compact-to-TV readability.
pub fn clamp_ui_scale_pct(pct: u16) -> u16 {
    pct.clamp(80, 180)
}

/// Clamps the Monitor vertical graph/table split ratio percentage to `25..=72`.
pub fn clamp_monitor_split_pct(pct: u16) -> u16 {
    pct.clamp(25, 72)
}

/// Steps manual UI scale percentage by `delta_pct` (e.g. `+10` / `-10`).
pub fn step_ui_scale_pct(current: u16, delta_pct: i16) -> u16 {
    let next = (i32::from(current) + i32::from(delta_pct)).clamp(80, 180);
    next as u16
}

/// Applies the user's manual UI zoom factor via `egui::Context::set_zoom_factor`.
pub fn apply_ui_zoom(ctx: &egui::Context, scale_pct: u16) {
    let factor = f32::from(clamp_ui_scale_pct(scale_pct)) / 100.0;
    ctx.set_zoom_factor(factor);
}

/// Alpha-composites `fg` over `bg` at `alpha` (`0.0..=1.0`).
#[allow(dead_code)]
pub fn blend_over(fg: egui::Color32, bg: egui::Color32, alpha: f32) -> egui::Color32 {
    let a = alpha.clamp(0.0, 1.0);
    let mix = |c_fg: u8, c_bg: u8| -> u8 {
        ((f32::from(c_fg) * a) + (f32::from(c_bg) * (1.0 - a)))
            .round()
            .clamp(0.0, 255.0) as u8
    };
    egui::Color32::from_rgb(mix(fg.r(), bg.r()), mix(fg.g(), bg.g()), mix(fg.b(), bg.b()))
}

/// WCAG 2.1 contrast ratio between two opaque colors (`1.0..=21.0`).
#[allow(dead_code)]
pub fn contrast_ratio(a: egui::Color32, b: egui::Color32) -> f32 {
    fn channel_lum(c: u8) -> f32 {
        let s = f32::from(c) / 255.0;
        if s <= 0.03928 {
            s / 12.92
        } else {
            ((s + 0.055) / 1.055).powf(2.4)
        }
    }
    fn rel_lum(col: egui::Color32) -> f32 {
        0.2126 * channel_lum(col.r()) + 0.7152 * channel_lum(col.g()) + 0.0722 * channel_lum(col.b())
    }
    let la = rel_lum(a);
    let lb = rel_lum(b);
    let (hi, lo) = if la >= lb { (la, lb) } else { (lb, la) };
    (hi + 0.05) / (lo + 0.05)
}

/// Parses a `#RRGGBB` hex string at compile time.
const fn parse_hex(hex: &str) -> egui::Color32 {
    const fn nibble(byte: u8) -> u8 {
        match byte {
            b'0'..=b'9' => byte - b'0',
            b'a'..=b'f' => byte - b'a' + 10,
            b'A'..=b'F' => byte - b'A' + 10,
            _ => panic!("invalid hex digit"),
        }
    }

    const fn byte_at(bytes: &[u8], offset: usize) -> u8 {
        (nibble(bytes[offset]) << 4) | nibble(bytes[offset + 1])
    }

    let bytes = hex.as_bytes();
    assert!(bytes.len() == 7 && bytes[0] == b'#', "expected #RRGGBB");
    egui::Color32::from_rgb(
        byte_at(bytes, 1),
        byte_at(bytes, 3),
        byte_at(bytes, 5),
    )
}

/// Tokens shared by every preset (canvas -> card -> elevated -> hover).
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct ThemeTokens {
    /// Background of the whole window.
    pub canvas: egui::Color32,
    /// Surface of bento and table cards.
    pub card: egui::Color32,
    /// Elevated popovers, drawers, and active controls.
    pub elevated: egui::Color32,
    /// 1px border color.
    pub border: egui::Color32,
    /// Subtle 1px top-edge inner highlight on cards.
    pub top_highlight: egui::Color32,
    /// Corner radius in pixels.
    pub radius: f32,
}

/// One preset. Subsystem colors stay identical across presets so a color always
/// means the same subsystem.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Palette {
    pub name: &'static str,
    pub is_dark: bool,
    pub text: egui::Color32,
    pub text_secondary: egui::Color32,
    pub accent: egui::Color32,
    pub success: egui::Color32,
    pub danger: egui::Color32,
    pub tokens: ThemeTokens,
}

impl Palette {
    const fn hex(
        name: &'static str,
        is_dark: bool,
        canvas: &str,
        card: &str,
        elevated: &str,
        border: &str,
        top_highlight: egui::Color32,
        text: &str,
        text_secondary: &str,
        accent: &str,
        success: &str,
        danger: &str,
    ) -> Self {
        Self {
            name,
            is_dark,
            text: parse_hex(text),
            text_secondary: parse_hex(text_secondary),
            accent: parse_hex(accent),
            success: parse_hex(success),
            danger: parse_hex(danger),
            tokens: ThemeTokens {
                canvas: parse_hex(canvas),
                card: parse_hex(card),
                elevated: parse_hex(elevated),
                border: parse_hex(border),
                top_highlight,
                radius: 8.0,
            },
        }
    }

    /// Vibrant Obsidian, the default preset.
    pub const fn vibrant_obsidian() -> Self {
        Self::hex(
            "Vibrant Obsidian",
            true,
            "#0B0E14",
            "#111621",
            "#171E2C",
            "#222B3A",
            egui::Color32::from_rgba_unmultiplied_const(255, 255, 255, 16),
            "#E6EAF2",
            "#A5B0C2",
            "#38BDF8",
            "#10B981",
            "#EF4444",
        )
    }

    /// Synthwave Neon: a deep violet canvas with high-contrast neon accents.
    pub const fn synthwave_neon() -> Self {
        Self::hex(
            "Synthwave Neon",
            true,
            "#120A1F",
            "#19102C",
            "#23173F",
            "#3B2B63",
            egui::Color32::from_rgba_unmultiplied_const(242, 239, 255, 18),
            "#F2EFFF",
            "#C4B5E3",
            "#22D3EE",
            "#A3E635",
            "#F472B6",
        )
    }

    /// Crisp Light: a clean light canvas for daytime use.
    pub const fn crisp_light() -> Self {
        Self::hex(
            "Crisp Light",
            false,
            "#F2F5F8",
            "#FFFFFF",
            "#F8FAFC",
            "#CFD8E3",
            egui::Color32::from_rgba_unmultiplied_const(255, 255, 255, 220),
            "#1B2430",
            "#526071",
            "#0369A1",
            "#15803D",
            "#B91C1C",
        )
    }
}

/// The three presets, in the order the theme switcher shows them.
pub const PRESETS: [Palette; 3] = [
    Palette::vibrant_obsidian(),
    Palette::synthwave_neon(),
    Palette::crisp_light(),
];

/// Fixed subsystem colors from AGENTS.md Rule Set 2.3.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SubsystemColors {
    pub cpu: egui::Color32,
    pub temp: egui::Color32,
    pub ram: egui::Color32,
    pub gpu: egui::Color32,
    pub disk_read: egui::Color32,
    pub disk_write: egui::Color32,
    pub network_down: egui::Color32,
    pub network_up: egui::Color32,
    pub alert: egui::Color32,
}

impl SubsystemColors {
    /// Returns the fixed subsystem palette from Rule Set 2.3.
    pub const fn new() -> Self {
        Self {
            cpu: parse_hex("#38BDF8"),
            temp: parse_hex("#F59E0B"),
            ram: parse_hex("#A855F7"),
            gpu: parse_hex("#F43F5E"),
            disk_read: parse_hex("#FB923C"),
            disk_write: parse_hex("#FACC15"),
            network_down: parse_hex("#10B981"),
            network_up: parse_hex("#2DD4BF"),
            alert: parse_hex("#EF4444"),
        }
    }
}

impl Default for SubsystemColors {
    fn default() -> Self {
        Self::new()
    }
}

/// Status pill variants for restrained attention tags (`AGENTS.md` Rule Set 2.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StatusPillKind {
    Verified,
    Unknown,
    System,
    LanOnly,
    Blocked,
    EcoQos,
}

/// Visual styling for a single rounded status pill.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct PillStyle {
    pub label: &'static str,
    pub bg: egui::Color32,
    pub fg: egui::Color32,
    pub border: egui::Color32,
}

/// Dual-track chart base colors and Med/High heat-zone ramps per theme preset.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChartColors {
    pub cpu: egui::Color32,
    pub memory: egui::Color32,
    pub gpu0: egui::Color32,
    pub gpu1: egui::Color32,
    pub disk_read: egui::Color32,
    pub disk_write: egui::Color32,
    pub net_down: egui::Color32,
    pub net_up: egui::Color32,
    pub processes: egui::Color32,
    /// Track A (single-series & compound Series A): Base -> Med -> High
    pub med_a: egui::Color32,
    pub high_a: egui::Color32,
    /// Track B (compound Series B): Base -> Med -> High
    pub med_b: egui::Color32,
    pub high_b: egui::Color32,
}

impl ChartColors {
    pub const fn for_preset(index: usize) -> Self {
        match index % 3 {
            // Synthwave Neon
            1 => Self {
                cpu: parse_hex("#38BDF8"),
                memory: parse_hex("#C084FC"),
                gpu0: parse_hex("#22D3EE"),
                gpu1: parse_hex("#818CF8"),
                disk_read: parse_hex("#38BDF8"),
                disk_write: parse_hex("#C084FC"),
                net_down: parse_hex("#34D399"),
                net_up: parse_hex("#818CF8"),
                processes: parse_hex("#A5B4FC"),
                med_a: parse_hex("#FACC15"),
                high_a: parse_hex("#FF3B30"),
                med_b: parse_hex("#FF66C4"),
                high_b: parse_hex("#FF1F8F"),
            },
            // Crisp Light
            2 => Self {
                cpu: parse_hex("#0284C7"),
                memory: parse_hex("#7C3AED"),
                gpu0: parse_hex("#0F766E"),
                gpu1: parse_hex("#4338CA"),
                disk_read: parse_hex("#2563EB"),
                disk_write: parse_hex("#7C3AED"),
                net_down: parse_hex("#059669"),
                net_up: parse_hex("#1D4ED8"),
                processes: parse_hex("#475569"),
                med_a: parse_hex("#CA8A04"),
                high_a: parse_hex("#DC2626"),
                med_b: parse_hex("#DB2777"),
                high_b: parse_hex("#9D174D"),
            },
            // Vibrant Obsidian (default)
            _ => Self {
                cpu: parse_hex("#4CC9F0"),
                memory: parse_hex("#9B87F5"),
                gpu0: parse_hex("#2DD4BF"),
                gpu1: parse_hex("#5882FA"),
                disk_read: parse_hex("#60A5FA"),
                disk_write: parse_hex("#A78BFA"),
                net_down: parse_hex("#34D399"),
                net_up: parse_hex("#60A5FA"),
                processes: parse_hex("#94A3B8"),
                med_a: parse_hex("#FBBF24"),
                high_a: parse_hex("#FF453A"),
                med_b: parse_hex("#F472B6"),
                high_b: parse_hex("#E831A0"),
            },
        }
    }
}

/// The theme for one frame: a palette plus its subsystem & chart heat colors.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Theme {
    pub palette: Palette,
    pub subsystem: SubsystemColors,
    pub chart: ChartColors,
}

/// Parses `#RRGGBB` at runtime (returns `None` on invalid input).
pub fn parse_hex_color(hex: &str) -> Option<egui::Color32> {
    let s = hex.trim();
    let bytes = s.as_bytes();
    if bytes.len() != 7 || bytes[0] != b'#' {
        return None;
    }
    let r = u8::from_str_radix(&s[1..3], 16).ok()?;
    let g = u8::from_str_radix(&s[3..5], 16).ok()?;
    let b = u8::from_str_radix(&s[5..7], 16).ok()?;
    Some(egui::Color32::from_rgb(r, g, b))
}

/// Curated accent color presets selectable in Customize.
pub const ACCENT_PRESETS: [(&str, &str); 6] = [
    ("Sky", "#38BDF8"),
    ("Violet", "#A855F7"),
    ("Emerald", "#10B981"),
    ("Amber", "#F59E0B"),
    ("Rose", "#F43F5E"),
    ("Teal", "#2DD4BF"),
];

/// Display appearance mode (`Light` / `Dark` / `System`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ThemeMode {
    Light,
    #[default]
    Dark,
    System,
}

impl ThemeMode {
    pub const ITEMS: [(&'static str, ThemeMode); 3] = [
        ("Light", ThemeMode::Light),
        ("Dark", ThemeMode::Dark),
        ("System", ThemeMode::System),
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            ThemeMode::Light => "light",
            ThemeMode::Dark => "dark",
            ThemeMode::System => "system",
        }
    }

    pub fn from_str(s: &str) -> Self {
        match s.trim().to_ascii_lowercase().as_str() {
            "light" => ThemeMode::Light,
            "system" => ThemeMode::System,
            _ => ThemeMode::Dark,
        }
    }

    /// Resolves the active preset index (`0` Obsidian, `1` Synthwave, `2` Crisp Light).
    pub fn resolve_preset_index(
        self,
        stored_index: usize,
        system_theme: Option<egui::Theme>,
    ) -> usize {
        match self {
            ThemeMode::Light => 2,
            ThemeMode::Dark => {
                if stored_index % PRESETS.len() == 1 {
                    1
                } else {
                    0
                }
            }
            ThemeMode::System => match system_theme {
                Some(egui::Theme::Light) => 2,
                Some(egui::Theme::Dark) | None => {
                    if stored_index % PRESETS.len() == 1 {
                        1
                    } else {
                        0
                    }
                }
            },
        }
    }

    /// Flips between `Light` and `Dark` relative to the currently resolved appearance.
    pub fn toggled(self, system_theme: Option<egui::Theme>) -> Self {
        if self.resolve_preset_index(0, system_theme) == 2 {
            ThemeMode::Dark
        } else {
            ThemeMode::Light
        }
    }
}

pub const DEFAULT_CARD_ORDER: [&str; 6] = ["cpu", "memory", "gpu", "disk", "net", "events"];

/// Normalizes a saved card order to contain all 6 card IDs exactly once.
pub fn normalize_card_order(input: &[String]) -> Vec<String> {
    let mut out = Vec::with_capacity(DEFAULT_CARD_ORDER.len());
    for raw in input {
        let id = raw.trim().to_ascii_lowercase();
        if DEFAULT_CARD_ORDER.contains(&id.as_str()) && !out.contains(&id) {
            out.push(id);
        }
    }
    for &default_id in &DEFAULT_CARD_ORDER {
        if !out.iter().any(|s| s == default_id) {
            out.push(default_id.to_string());
        }
    }
    out
}

/// Clamps CPU/GPU and Disk critical temperature thresholds to sane ranges (°C).
pub fn clamp_cpu_gpu_temp(c: f32) -> f32 {
    if c.is_finite() { c.clamp(50.0, 115.0) } else { 85.0 }
}

pub fn clamp_disk_temp(c: f32) -> f32 {
    if c.is_finite() { c.clamp(35.0, 95.0) } else { 65.0 }
}

impl Theme {
    /// Builds a theme from `UiConfig`, applying `theme_mode` (using `system_theme`
    /// when set to `System`) and any valid custom accent hex.
    pub fn from_config_with_system(cfg: &UiConfig, system_theme: Option<egui::Theme>) -> Self {
        let resolved = cfg
            .theme_mode
            .resolve_preset_index(cfg.theme_index, system_theme);
        let mut theme = Self::from_index(resolved);
        if let Some(hex) = cfg.accent_hex.as_deref() {
            if let Some(col) = parse_hex_color(hex) {
                theme.palette.accent = col;
            }
        }
        theme
    }

    /// Builds a theme from `UiConfig`, applying any valid custom accent hex.
    pub fn from_config(cfg: &UiConfig) -> Self {
        Self::from_config_with_system(cfg, None)
    }
    /// Builds a preset and its subsystem colors.
    pub const fn from_index(index: usize) -> Self {
        let palette = PRESETS[index % PRESETS.len()];
        Self {
            palette,
            subsystem: SubsystemColors::new(),
            chart: ChartColors::for_preset(index),
        }
    }

    /// Applies palette visuals and spacing to the egui context.
    pub fn apply(&self, ctx: &egui::Context) {
        let egui_theme = if self.palette.is_dark {
            egui::Theme::Dark
        } else {
            egui::Theme::Light
        };
        ctx.set_theme(egui_theme);

        let palette = self.palette;
        let radius = palette.tokens.radius.round().clamp(0.0, u8::MAX as f32) as u8;
        let corner_radius = egui::CornerRadius::same(radius);
        let border_stroke = egui::Stroke::new(1.0, palette.tokens.border);
        let hover_bg = if palette.is_dark {
            palette.tokens.elevated.gamma_multiply(1.25)
        } else {
            palette.tokens.canvas
        };
        let active_bg = palette.accent.gamma_multiply(0.22);

        ctx.style_mut_of(egui_theme, |style| {
            let mut visuals = if palette.is_dark {
                egui::Visuals::dark()
            } else {
                egui::Visuals::light()
            };
            visuals.dark_mode = palette.is_dark;
            visuals.panel_fill = palette.tokens.canvas;
            visuals.window_fill = palette.tokens.elevated;
            visuals.extreme_bg_color = palette.tokens.canvas;
            visuals.faint_bg_color = if palette.is_dark {
                palette.tokens.elevated.gamma_multiply(0.85)
            } else {
                palette.tokens.canvas
            };
            visuals.window_stroke = border_stroke;
            visuals.window_corner_radius = corner_radius;
            visuals.menu_corner_radius = corner_radius;
            visuals.override_text_color = Some(palette.text);
            visuals.weak_text_color = Some(palette.text_secondary);
            visuals.hyperlink_color = palette.accent;
            visuals.warn_fg_color = self.subsystem.temp;
            visuals.error_fg_color = palette.danger;

            visuals.selection.bg_fill = palette.accent.gamma_multiply(0.32);
            visuals.selection.stroke = egui::Stroke::new(1.0, palette.accent);

            visuals.widgets.noninteractive.bg_fill = palette.tokens.elevated;
            visuals.widgets.noninteractive.weak_bg_fill = palette.tokens.elevated;
            visuals.widgets.noninteractive.bg_stroke = border_stroke;
            visuals.widgets.noninteractive.fg_stroke = egui::Stroke::new(1.0, palette.text);
            visuals.widgets.noninteractive.corner_radius = corner_radius;

            visuals.widgets.inactive.bg_fill = palette.tokens.elevated;
            visuals.widgets.inactive.weak_bg_fill = palette.tokens.elevated;
            visuals.widgets.inactive.bg_stroke = border_stroke;
            visuals.widgets.inactive.fg_stroke = egui::Stroke::new(1.0, palette.text);
            visuals.widgets.inactive.corner_radius = corner_radius;

            visuals.widgets.hovered.bg_fill = hover_bg;
            visuals.widgets.hovered.weak_bg_fill = hover_bg;
            visuals.widgets.hovered.bg_stroke = egui::Stroke::new(1.0, palette.accent);
            visuals.widgets.hovered.fg_stroke = egui::Stroke::new(1.0, palette.text);
            visuals.widgets.hovered.corner_radius = corner_radius;

            visuals.widgets.active.bg_fill = active_bg;
            visuals.widgets.active.weak_bg_fill = active_bg;
            visuals.widgets.active.bg_stroke = egui::Stroke::new(1.0, palette.accent);
            visuals.widgets.active.fg_stroke = egui::Stroke::new(1.0, palette.text);
            visuals.widgets.active.corner_radius = corner_radius;

            visuals.widgets.open.bg_fill = palette.tokens.elevated;
            visuals.widgets.open.weak_bg_fill = palette.tokens.elevated;
            visuals.widgets.open.bg_stroke = egui::Stroke::new(1.0, palette.accent);
            visuals.widgets.open.fg_stroke = egui::Stroke::new(1.0, palette.text);
            visuals.widgets.open.corner_radius = corner_radius;

            style.visuals = visuals;
        });

        ctx.all_styles_mut(|style| {
            style.spacing.item_spacing = egui::vec2(space::SM, space::SM);
            style.spacing.button_padding = egui::vec2(10.0, 5.0);
        });
    }

    /// Contrast-safe foreground color for danger text and destructive labels.
    #[allow(dead_code)]
    pub fn danger_text(&self) -> egui::Color32 {
        if self.palette.is_dark {
            if self.palette.name.eq_ignore_ascii_case("Synthwave Neon") {
                self.palette.danger // #F472B6 (6.88:1 on #19102C)
            } else {
                parse_hex("#F87171") // 6.54:1 on #111621
            }
        } else {
            self.palette.danger // #B91C1C (6.47:1 on #FFFFFF)
        }
    }

    /// Subtle secondary surface fill for nested sections and recessed tracks.
    #[allow(dead_code)]
    pub fn surface_subtle(&self) -> egui::Color32 {
        if self.palette.is_dark {
            blend_over(self.palette.tokens.elevated, self.palette.tokens.card, 0.72)
        } else {
            blend_over(self.palette.tokens.border, self.palette.tokens.card, 0.24)
        }
    }

    /// Hairline border token for cards, dividers, and quiet controls.
    #[allow(dead_code)]
    pub fn border_subtle(&self) -> egui::Color32 {
        self.palette
            .tokens
            .border
            .gamma_multiply(if self.palette.is_dark { 0.75 } else { 0.65 })
    }

    /// Stronger border token for focused controls and interactive menus.
    #[allow(dead_code)]
    pub fn border_strong(&self) -> egui::Color32 {
        self.palette.tokens.border
    }

    /// Soft semantic tint background for status chips and callouts.
    #[allow(dead_code)]
    pub fn tint_bg(&self, base: egui::Color32) -> egui::Color32 {
        base.gamma_multiply(if self.palette.is_dark { 0.14 } else { 0.10 })
    }

    /// Soft semantic tint border matching `tint_bg`.
    #[allow(dead_code)]
    pub fn tint_border(&self, base: egui::Color32) -> egui::Color32 {
        base.gamma_multiply(if self.palette.is_dark { 0.36 } else { 0.30 })
    }

    /// Returns WCAG AA+ verified color tokens for a rounded status pill across
    /// all three presets (`>= 6.3:1` foreground on composited pill fill).
    pub fn pill_style(&self, kind: StatusPillKind) -> PillStyle {
        let is_synthwave = self.palette.name.eq_ignore_ascii_case("Synthwave Neon");
        let (label, base, fg, fill_alpha) = if self.palette.is_dark {
            match kind {
                StatusPillKind::Verified if is_synthwave => {
                    ("Verified", self.palette.success, parse_hex("#BEF264"), 0.14)
                }
                StatusPillKind::Verified => {
                    ("Verified", self.palette.success, parse_hex("#34D399"), 0.14)
                }
                StatusPillKind::Unknown if is_synthwave => {
                    ("Unknown", self.subsystem.temp, parse_hex("#FCD34D"), 0.14)
                }
                StatusPillKind::Unknown => {
                    ("Unknown", self.subsystem.temp, parse_hex("#FBBF24"), 0.14)
                }
                StatusPillKind::System if is_synthwave => {
                    ("System", self.palette.text_secondary, parse_hex("#DDD6FE"), 0.14)
                }
                StatusPillKind::System => {
                    ("System", self.palette.text_secondary, parse_hex("#C2CBD9"), 0.14)
                }
                StatusPillKind::LanOnly => {
                    ("Local Only", self.subsystem.cpu, parse_hex("#7DD3FC"), 0.14)
                }
                StatusPillKind::Blocked => {
                    ("Blocked", self.subsystem.alert, parse_hex("#FCA5A5"), 0.16)
                }
                StatusPillKind::EcoQos => {
                    ("Power saver", self.subsystem.network_up, parse_hex("#5EEAD4"), 0.14)
                }
            }
        } else {
            match kind {
                StatusPillKind::Verified => {
                    ("Verified", parse_hex("#15803D"), parse_hex("#14532D"), 0.11)
                }
                StatusPillKind::Unknown => {
                    ("Unknown", parse_hex("#D97706"), parse_hex("#92400E"), 0.11)
                }
                StatusPillKind::System => {
                    ("System", parse_hex("#5B6675"), parse_hex("#334155"), 0.12)
                }
                StatusPillKind::LanOnly => {
                    ("Local Only", parse_hex("#0369A1"), parse_hex("#075985"), 0.10)
                }
                StatusPillKind::Blocked => {
                    ("Blocked", parse_hex("#B91C1C"), parse_hex("#991B1B"), 0.10)
                }
                StatusPillKind::EcoQos => {
                    ("Power saver", parse_hex("#0F766E"), parse_hex("#115E59"), 0.10)
                }
            }
        };
        let border_alpha = if self.palette.is_dark { 0.36 } else { 0.30 };
        PillStyle {
            label,
            bg: base.gamma_multiply(fill_alpha),
            fg,
            border: base.gamma_multiply(border_alpha),
        }
    }

    /// Faint inset horizontal row divider (~4.5% alpha).
    pub fn row_divider(&self) -> egui::Color32 {
        self.palette.text_secondary.gamma_multiply(0.045)
    }

    /// Dimmed text color (~55% alpha) for idle 0.0% rows.
    /// Neutral dimmed tint applied to icons on idle/exited app rows.
    pub fn idle_icon_tint(&self) -> egui::Color32 {
        self.palette.text.gamma_multiply(0.62)
    }

    pub fn idle_text(&self) -> egui::Color32 {
        self.palette.text.gamma_multiply(0.55)
    }

    /// Paints a subtle 1px top-edge inner highlight on a card rect.
    pub fn paint_card_highlight(&self, painter: &egui::Painter, rect: egui::Rect) {
        let inset = self.palette.tokens.radius * 0.75;
        painter.line_segment(
            [
                egui::pos2(rect.min.x + inset, rect.min.y + 1.0),
                egui::pos2(rect.max.x - inset, rect.min.y + 1.0),
            ],
            egui::Stroke::new(1.0, self.palette.tokens.top_highlight),
        );
    }

    /// Card frame with subtle 1px border on light preset and depth fill on dark.
    pub fn card_frame(&self, margin: egui::Margin) -> egui::Frame {
        let stroke = if self.palette.is_dark {
            egui::Stroke::NONE
        } else {
            egui::Stroke::new(1.0, self.palette.tokens.border.gamma_multiply(0.55))
        };
        egui::Frame::NONE
            .fill(self.palette.tokens.card)
            .stroke(stroke)
            .corner_radius(self.palette.tokens.radius)
            .inner_margin(margin)
    }

    /// Quiet green dot with publisher hover tooltip for Verified apps.
    pub fn verified_dot(&self, ui: &mut egui::Ui, publisher: Option<&str>) {
        let (rect, resp) = ui.allocate_exact_size(egui::vec2(10.0, 14.0), egui::Sense::hover());
        ui.painter()
            .circle_filled(rect.center(), 3.2, self.palette.success);
        let tip = match publisher {
            Some(pub_name) if !pub_name.trim().is_empty() && pub_name.trim() != "_" => {
                format!("Verified publisher: {}", pub_name.trim())
            }
            _ => "Verified digital signature".to_string(),
        };
        resp.on_hover_text(tip);
    }

    /// Soft pill container track fill.
    pub fn pill_track(&self) -> egui::Color32 {
        if self.palette.is_dark {
            self.palette.tokens.elevated
        } else {
            self.palette.tokens.border.gamma_multiply(0.45)
        }
    }

    /// Soft hover fill for list rows and tab buttons.
    pub fn hover_fill(&self) -> egui::Color32 {
        self.palette.accent.gamma_multiply(if self.palette.is_dark { 0.11 } else { 0.08 })
    }

    /// Soft faint horizontal gridline color (~10% alpha).
    pub fn grid_line(&self) -> egui::Color32 {
        self.palette.text_secondary.gamma_multiply(0.11)
    }

    /// Subtle monochrome neutral colors for system/service host glyph badges.
    pub fn system_glyph_colors(&self) -> (egui::Color32, egui::Color32) {
        let bg = if self.palette.is_dark {
            self.palette.tokens.elevated
        } else {
            self.palette.tokens.canvas
        };
        let fg = self.palette.text_secondary.gamma_multiply(0.85);
        (bg, fg)
    }

    /// Deterministic soft-tinted monogram badge colors for an app name.
    pub fn monogram_colors(&self, name: &str) -> (egui::Color32, egui::Color32) {
        let swatches = [
            self.subsystem.cpu,
            self.subsystem.ram,
            self.subsystem.network_down,
            self.subsystem.disk_read,
            self.subsystem.gpu,
            self.subsystem.network_up,
        ];
        let hash = name.bytes().fold(0usize, |acc, b| acc.wrapping_mul(31).wrapping_add(b as usize));
        let accent = swatches[hash % swatches.len()];
        let bg = accent.gamma_multiply(if self.palette.is_dark { 0.20 } else { 0.15 });
        let fg = if self.palette.is_dark { accent } else { self.palette.text };
        (bg, fg)
    }

    /// Renders a subtle rounded status pill using the active theme.
    pub fn status_pill(&self, ui: &mut egui::Ui, kind: StatusPillKind) {
        let style = self.pill_style(kind);
        egui::Frame::NONE
            .fill(style.bg)
            .corner_radius(egui::CornerRadius::same(10))
            .inner_margin(egui::Margin::symmetric(7, 2))
            .show(ui, |ui| {
                ui.label(
                    egui::RichText::new(style.label)
                        .size(11.5)
                        .color(style.fg)
                        .strong(),
                );
            });
    }

    /// Shared Track-A usage-color ramp (`base -> chart.med_a -> chart.high_a`).
    /// Returns `base` when `!heat_zones` or when `val` is non-finite / non-positive.
    pub fn usage_color(
        &self,
        val: f64,
        warn: f64,
        hot: f64,
        base: egui::Color32,
        heat_zones: bool,
    ) -> egui::Color32 {
        if !heat_zones {
            return base;
        }
        usage_ramp_color(val, warn, hot, base, self.chart.med_a, self.chart.high_a)
    }

    /// Maps a sensor temperature against `threshold_c` using the shared usage ramp
    /// (cool `base` below ~73%, smooth blend to amber, hot red at/above threshold).
    pub fn temp_color(&self, temp_c: f32, threshold_c: u16, base: egui::Color32) -> egui::Color32 {
        let thr = f64::from(threshold_c).max(1.0);
        usage_ramp_color(
            f64::from(temp_c),
            thr * 0.78,
            thr * 0.94,
            base,
            self.chart.med_a,
            self.chart.high_a,
        )
    }

    /// Maps a normalized load `[0.0, 1.0]` to a heat-map color via the shared ramp.
    #[cfg(test)]
    pub fn heat_color(&self, fraction: f32) -> egui::Color32 {
        self.usage_color(
            f64::from(fraction.clamp(0.0, 1.0)) * 100.0,
            60.0,
            85.0,
            self.chart.net_down,
            true,
        )
    }

    /// Renders a compact heat-mapped usage bar with a monospaced label.
    #[cfg(test)]
    pub fn usage_bar(&self, ui: &mut egui::Ui, fraction: f32, label: &str) {
        let clamped = fraction.clamp(0.0, 1.0);
        let color = self.heat_color(clamped);
        let desired = egui::vec2(ui.available_width().max(64.0), 18.0);
        let (rect, _response) = ui.allocate_exact_size(desired, egui::Sense::hover());

        if ui.is_rect_visible(rect) {
            let painter = ui.painter();
            let corner = egui::CornerRadius::same(4);
            painter.rect(
                rect,
                corner,
                self.palette.tokens.canvas,
                egui::Stroke::new(1.0, self.palette.tokens.border),
                egui::StrokeKind::Inside,
            );
            if clamped > 0.0 {
                let fill_width = (rect.width() * clamped).max(3.0);
                let fill_rect =
                    egui::Rect::from_min_size(rect.min, egui::vec2(fill_width, rect.height()));
                painter.rect_filled(fill_rect, corner, color.gamma_multiply(0.35));
            }
            painter.text(
                rect.center(),
                egui::Align2::CENTER_CENTER,
                label,
                egui::FontId::monospace(11.5),
                self.palette.text,
            );
        }
    }
}

fn smoothstep(edge0: f64, edge1: f64, x: f64) -> f32 {
    if edge1 <= edge0 {
        return if x >= edge0 { 1.0 } else { 0.0 };
    }
    let t = ((x - edge0) / (edge1 - edge0)).clamp(0.0, 1.0) as f32;
    t * t * (3.0 - 2.0 * t)
}

/// Shared smooth feathered usage-color ramp (`base -> med -> high`) with soft
/// transitions around `warn` and `hot` so digits, bars, and graphs shift together.
pub fn usage_ramp_color(
    val: f64,
    warn: f64,
    hot: f64,
    base: egui::Color32,
    med: egui::Color32,
    high: egui::Color32,
) -> egui::Color32 {
    if !val.is_finite() || val <= 0.0 || hot <= 0.0 {
        return base;
    }
    let band = ((hot - warn) * 0.28).min(warn * 0.5).max(1.0);
    let t_med = smoothstep(warn - band, warn + band, val);
    let t_high = smoothstep(hot - band, hot + band, val);
    let c = lerp_color(base, med, t_med);
    lerp_color(c, high, t_high)
}

/// Installs Segoe UI Variable (proportional) and Cascadia Mono / Consolas
/// (monospace) once at startup, falling back safely to egui's built-in fonts if absent.
pub fn install_fonts(ctx: &egui::Context) {
    let mut fonts = egui::FontDefinitions::default();

    match read_first_valid_font(&segoe_var_candidates()) {
        Some((path, bytes)) => {
            eprintln!("garud-ui: loaded proportional font {}", path.display());
            fonts.font_data.insert(
                "SegoeUIVariable".to_owned(),
                Arc::new(egui::FontData::from_owned(bytes)),
            );
            fonts
                .families
                .entry(egui::FontFamily::Proportional)
                .or_default()
                .insert(0, "SegoeUIVariable".to_owned());
        }
        None => {
            eprintln!("garud-ui: using built-in proportional font fallback");
        }
    }

    match read_first_valid_font(&mono_font_candidates()) {
        Some((path, bytes)) => {
            eprintln!("garud-ui: loaded monospace font {}", path.display());
            fonts.font_data.insert(
                "GarudMono".to_owned(),
                Arc::new(egui::FontData::from_owned(bytes)),
            );
            fonts
                .families
                .entry(egui::FontFamily::Monospace)
                .or_default()
                .insert(0, "GarudMono".to_owned());
        }
        None => {
            eprintln!("garud-ui: using built-in monospace font fallback");
        }
    }

    ctx.set_fonts(fonts);
}

fn read_first_valid_font(paths: &[PathBuf]) -> Option<(PathBuf, Vec<u8>)> {
    for path in paths {
        if let Ok(bytes) = std::fs::read(path) {
            if is_single_sfnt_font(&bytes) {
                return Some((path.clone(), bytes));
            }
        }
    }
    None
}

/// Checks for a single TTF/OTF SFNT header (skips TTC collections or corrupt files).
fn is_single_sfnt_font(bytes: &[u8]) -> bool {
    if bytes.len() < 12 {
        return false;
    }
    matches!(
        &bytes[0..4],
        [0x00, 0x01, 0x00, 0x00] | b"OTTO" | b"true"
    )
}

fn exe_fonts_dir() -> Option<PathBuf> {
    std::env::current_exe()
        .ok()
        .and_then(|exe| exe.parent().map(|dir| dir.join("fonts")))
}

fn windows_fonts_dir() -> Option<PathBuf> {
    std::env::var_os("WINDIR")
        .or_else(|| std::env::var_os("SystemRoot"))
        .map(|root| PathBuf::from(root).join("Fonts"))
}

fn segoe_var_candidates() -> Vec<PathBuf> {
    let mut paths = Vec::new();
    if let Some(local_fonts) = exe_fonts_dir() {
        paths.push(local_fonts.join("SegUIVar.ttf"));
        paths.push(local_fonts.join("segoeui.ttf"));
    }
    if let Some(sys_fonts) = windows_fonts_dir() {
        paths.push(sys_fonts.join("SegUIVar.ttf"));
        paths.push(sys_fonts.join("segoeui.ttf"));
    }
    paths
}

fn mono_font_candidates() -> Vec<PathBuf> {
    let mut paths = Vec::new();
    if let Some(local_fonts) = exe_fonts_dir() {
        paths.push(local_fonts.join("CascadiaMono.ttf"));
        paths.push(local_fonts.join("CascadiaCode.ttf"));
        paths.push(local_fonts.join("Consola.ttf"));
    }
    if let Some(local_app_data) = std::env::var_os("LOCALAPPDATA") {
        let user_fonts = PathBuf::from(local_app_data)
            .join("Microsoft")
            .join("Windows")
            .join("Fonts");
        paths.push(user_fonts.join("CascadiaMono.ttf"));
        paths.push(user_fonts.join("CascadiaCode.ttf"));
    }
    if let Some(sys_fonts) = windows_fonts_dir() {
        paths.push(sys_fonts.join("CascadiaMono.ttf"));
        paths.push(sys_fonts.join("CascadiaCode.ttf"));
        paths.push(sys_fonts.join("Consola.ttf"));
        paths.push(sys_fonts.join("consola.ttf"));
    }
    paths
}

pub fn lerp_color(a: egui::Color32, b: egui::Color32, t: f32) -> egui::Color32 {
    let t = t.clamp(0.0, 1.0);
    let mix = |x: u8, y: u8| -> u8 { ((x as f32) + ((y as f32) - (x as f32)) * t).round() as u8 };
    egui::Color32::from_rgb(mix(a.r(), b.r()), mix(a.g(), b.g()), mix(a.b(), b.b()))
}

/// Dashboard grid layout in `All` mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DashboardGrid {
    Grid3x2,
    Grid2x2,
}

/// Y-axis scale mode for dashboard cards and hero charts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChartScale {
    Full,
    Zoomed,
}

/// Fast aggregate telemetry cadence while `garud-ui` is open and focused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SamplingRate {
    Ms1000,
    Ms500,
    Ms250,
}

impl SamplingRate {
    pub const ALL: [SamplingRate; 3] = [
        SamplingRate::Ms1000,
        SamplingRate::Ms500,
        SamplingRate::Ms250,
    ];

    pub const fn as_ms(self) -> u32 {
        match self {
            SamplingRate::Ms1000 => 1000,
            SamplingRate::Ms500 => 500,
            SamplingRate::Ms250 => 250,
        }
    }

    pub const fn label(self) -> &'static str {
        match self {
            SamplingRate::Ms1000 => "1s",
            SamplingRate::Ms500 => "500ms",
            SamplingRate::Ms250 => "250ms",
        }
    }
}

/// Network Mbps heat-zone thresholds (toggleable in Customize).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NetHeatThresholds {
    Mbps25_100,
    Mbps100_500,
    Off,
}

impl NetHeatThresholds {
    pub const ALL: [NetHeatThresholds; 3] = [
        NetHeatThresholds::Mbps25_100,
        NetHeatThresholds::Mbps100_500,
        NetHeatThresholds::Off,
    ];

    pub const fn label(self) -> &'static str {
        match self {
            NetHeatThresholds::Mbps25_100 => "25/100",
            NetHeatThresholds::Mbps100_500 => "100/500",
            NetHeatThresholds::Off => "Off",
        }
    }

    pub const fn thresholds(self) -> Option<(f64, f64)> {
        match self {
            NetHeatThresholds::Mbps25_100 => Some((25.0, 100.0)),
            NetHeatThresholds::Mbps100_500 => Some((100.0, 500.0)),
            NetHeatThresholds::Off => None,
        }
    }
}

/// Screen corner where in-app alert toasts appear.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ToastCorner {
    TopLeft,
    TopRight,
    BottomLeft,
    BottomRight,
}

impl ToastCorner {
    pub const ALL: [ToastCorner; 4] = [
        ToastCorner::TopLeft,
        ToastCorner::TopRight,
        ToastCorner::BottomLeft,
        ToastCorner::BottomRight,
    ];

    pub fn label(self) -> &'static str {
        match self {
            ToastCorner::TopLeft => "Top L",
            ToastCorner::TopRight => "Top R",
            ToastCorner::BottomLeft => "Bot L",
            ToastCorner::BottomRight => "Bot R",
        }
    }

    fn as_str(self) -> &'static str {
        match self {
            ToastCorner::TopLeft => "top_left",
            ToastCorner::TopRight => "top_right",
            ToastCorner::BottomLeft => "bottom_left",
            ToastCorner::BottomRight => "bottom_right",
        }
    }

    fn from_str(s: &str) -> Self {
        match s {
            "top_left" => ToastCorner::TopLeft,
            "top_right" => ToastCorner::TopRight,
            "bottom_left" => ToastCorner::BottomLeft,
            _ => ToastCorner::BottomRight,
        }
    }
}

/// Auto-dismiss duration for in-app alert toasts (`0` = stay until dismissed).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ToastDurationSec(pub u16);

impl ToastDurationSec {
    pub const PRESETS: [u16; 5] = [3, 5, 8, 12, 0];

    pub fn label(secs: u16) -> &'static str {
        match secs {
            3 => "3s",
            5 => "5s",
            8 => "8s",
            12 => "12s",
            _ => "Manual",
        }
    }
}

/// Timed Do Not Disturb presets (`None` = Off, `Some(ms)` = snooze duration).
pub const DND_PRESETS: [(Option<u64>, &str); 6] = [
    (None, "Off"),
    (Some(30 * 60_000), "30m"),
    (Some(60 * 60_000), "1h"),
    (Some(2 * 60 * 60_000), "2h"),
    (Some(4 * 60 * 60_000), "4h"),
    (Some(24 * 60 * 60_000), "24h"),
];

/// Current Unix epoch time in milliseconds.
pub fn now_unix_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis().min(u128::from(u64::MAX)) as u64)
        .unwrap_or(0)
}

/// Formats a remaining DND duration concisely (e.g. `42s`, `18m`, `1h 25m`).
pub fn format_dnd_remaining(remaining_ms: u64) -> String {
    let total_secs = remaining_ms.div_ceil(1000);
    if total_secs < 60 {
        format!("{total_secs}s")
    } else if total_secs < 3600 {
        format!("{}m", total_secs.div_ceil(60))
    } else {
        let hours = total_secs / 3600;
        let mins = (total_secs % 3600) / 60;
        if mins == 0 {
            format!("{hours}h")
        } else {
            format!("{hours}h {mins}m")
        }
    }
}

/// Per-category notification toggles, toast behavior, and app exclusions.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NotificationConfig {
    pub enabled: bool,
    pub alert_camera: bool,
    pub alert_microphone: bool,
    pub alert_location: bool,
    pub alert_unsigned: bool,
    pub alert_tamper: bool,
    pub alert_firewall: bool,
    pub alert_spikes: bool,
    pub alert_launches: bool,
    pub alert_new_app_launched: bool,
    pub alert_driver_service: bool,
    pub show_launch_summaries: bool,
    pub alert_new_connection: bool,
    pub alert_critical_temp: bool,
    pub alert_app_updated: bool,
    pub cpu_gpu_temp_c: u16,
    pub disk_temp_c: u16,
    pub toast_duration_sec: u16,
    pub toast_corner: ToastCorner,
    /// Optional Unix epoch ms until which toasts and daemon alerts are snoozed (timed DND).
    pub dnd_until_ms: Option<u64>,
    /// Executable names or full paths whose alerts are muted (case-insensitive).
    pub excluded_apps: Vec<String>,
    /// Publisher names whose alerts are muted (case-insensitive).
    pub excluded_publishers: Vec<String>,
}

impl Default for NotificationConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            alert_camera: true,
            alert_microphone: true,
            alert_location: true,
            alert_unsigned: true,
            alert_tamper: true,
            alert_firewall: false,
            alert_spikes: false,
            alert_launches: false,
            alert_new_app_launched: true,
            alert_driver_service: true,
            show_launch_summaries: false,
            alert_new_connection: false,
            alert_critical_temp: true,
            alert_app_updated: true,
            cpu_gpu_temp_c: 85,
            disk_temp_c: 65,
            toast_duration_sec: 5,
            toast_corner: ToastCorner::BottomRight,
            dnd_until_ms: None,
            excluded_apps: Vec::new(),
            excluded_publishers: Vec::new(),
        }
    }
}

impl NotificationConfig {
    /// Returns remaining DND snooze milliseconds at `now_ms`, or `None` if off/expired.
    pub fn dnd_remaining_ms(&self, now_ms: u64) -> Option<u64> {
        self.dnd_until_ms
            .and_then(|until| until.checked_sub(now_ms).filter(|&rem| rem > 0))
    }

    /// Returns `true` while timed Do Not Disturb is active at `now_ms`.
    pub fn is_dnd_active_at(&self, now_ms: u64) -> bool {
        self.dnd_remaining_ms(now_ms).is_some()
    }

    /// Sets or clears timed Do Not Disturb relative to `now_ms`.
    pub fn set_dnd_duration(&mut self, duration_ms: Option<u64>, now_ms: u64) {
        self.dnd_until_ms = duration_ms.map(|d| now_ms.saturating_add(d));
    }
    /// Returns `true` if `subject` (exe name or full path) matches an exclusion.
    pub fn is_app_excluded(&self, subject: &str) -> bool {
        let trimmed = subject.trim();
        if trimmed.is_empty() {
            return false;
        }
        let subj_name = trimmed.rsplit(['\\', '/']).next().unwrap_or(trimmed);
        self.excluded_apps.iter().any(|entry| {
            let e = entry.trim();
            if e.is_empty() {
                return false;
            }
            if e.eq_ignore_ascii_case(trimmed) {
                return true;
            }
            let e_name = e.rsplit(['\\', '/']).next().unwrap_or(e);
            !e.contains(['\\', '/']) && e_name.eq_ignore_ascii_case(subj_name)
        })
    }

    /// Returns `true` if an event of `kind` for `subject` should emit an in-app toast.
    pub fn should_notify(&self, kind: core_ipc::EventKind, subject: &str) -> bool {
        if !self.enabled || self.is_app_excluded(subject) {
            return false;
        }
        match kind {
            core_ipc::EventKind::WebcamAccess => self.alert_camera,
            core_ipc::EventKind::MicrophoneAccess => self.alert_microphone,
            core_ipc::EventKind::LocationAccess => self.alert_location,
            core_ipc::EventKind::UnsignedLaunch => self.alert_unsigned,
            core_ipc::EventKind::HostsFileEdit
            | core_ipc::EventKind::StartupEntryEdit
            | core_ipc::EventKind::BrowserExtensionChange => self.alert_tamper,
            core_ipc::EventKind::FirewallBlock => self.alert_firewall,
            core_ipc::EventKind::ResourceSpike => self.alert_spikes,
            core_ipc::EventKind::AppLaunchSummary => self.alert_launches,
            core_ipc::EventKind::NewAppLaunched => self.alert_new_app_launched,
            core_ipc::EventKind::DriverServiceChange => self.alert_driver_service,
            core_ipc::EventKind::ManualPin => false,
            core_ipc::EventKind::NewConnection => self.alert_new_connection,
            core_ipc::EventKind::CriticalTemp => self.alert_critical_temp,
            core_ipc::EventKind::AppUpdated => self.alert_app_updated,
        }
    }

    /// Converts UI notification settings into daemon `AlertPrefs` for IPC sync.
    pub fn to_daemon_prefs(&self) -> core_ipc::AlertPrefs {
        core_ipc::AlertPrefs {
            enabled: self.enabled,
            camera: self.alert_camera,
            microphone: self.alert_microphone,
            location: self.alert_location,
            unsigned_launch: self.alert_unsigned,
            tamper: self.alert_tamper,
            firewall_block: self.alert_firewall,
            resource_spike: self.alert_spikes,
            app_launch: self.alert_launches,
            new_app_launched: self.alert_new_app_launched,
            driver_service: self.alert_driver_service,
            new_connection: self.alert_new_connection,
            critical_temp: self.alert_critical_temp,
            app_updated: self.alert_app_updated,
            cpu_gpu_temp_c: clamp_cpu_gpu_temp(f32::from(self.cpu_gpu_temp_c)),
            disk_temp_c: clamp_disk_temp(f32::from(self.disk_temp_c)),
            excluded_apps: self.excluded_apps.clone(),
            excluded_publishers: self.excluded_publishers.clone(),
            dnd_until_ms: self.dnd_until_ms.map(|u| u.min(i64::MAX as u64) as i64),
        }
    }

    /// Updates toggles, thresholds, exclusions, and timed DND from daemon `AlertPrefs`.
    pub fn apply_daemon_prefs(&mut self, prefs: &core_ipc::AlertPrefs) {
        self.enabled = prefs.enabled;
        self.alert_camera = prefs.camera;
        self.alert_microphone = prefs.microphone;
        self.alert_location = prefs.location;
        self.alert_unsigned = prefs.unsigned_launch;
        self.alert_tamper = prefs.tamper;
        self.alert_firewall = prefs.firewall_block;
        self.alert_spikes = prefs.resource_spike;
        self.alert_launches = prefs.app_launch;
        self.alert_new_app_launched = prefs.new_app_launched;
        self.alert_driver_service = prefs.driver_service;
        self.alert_new_connection = prefs.new_connection;
        self.alert_critical_temp = prefs.critical_temp;
        self.alert_app_updated = prefs.app_updated;
        self.cpu_gpu_temp_c = clamp_cpu_gpu_temp(prefs.cpu_gpu_temp_c).round() as u16;
        self.disk_temp_c = clamp_disk_temp(prefs.disk_temp_c).round() as u16;
        self.excluded_apps = prefs.excluded_apps.clone();
        self.excluded_publishers = prefs.excluded_publishers.clone();
        self.dnd_until_ms = prefs.dnd_until_ms.filter(|&v| v > 0).map(|v| v as u64);
    }

    /// Adds a publisher name to exclusions (deduped case-insensitively).
    pub fn add_publisher_exclusion(&mut self, value: &str) -> bool {
        let trimmed = value.trim();
        if trimmed.is_empty() {
            return false;
        }
        if self
            .excluded_publishers
            .iter()
            .any(|e| e.eq_ignore_ascii_case(trimmed))
        {
            return false;
        }
        self.excluded_publishers.push(trimmed.to_string());
        true
    }

    /// Adds an app name/path to exclusions (deduped case-insensitively).
    pub fn add_exclusion(&mut self, value: &str) -> bool {
        let trimmed = value.trim();
        if trimmed.is_empty() {
            return false;
        }
        if self
            .excluded_apps
            .iter()
            .any(|e| e.eq_ignore_ascii_case(trimmed))
        {
            return false;
        }
        self.excluded_apps.push(trimmed.to_string());
        true
    }
}

/// Portable UI preferences persisted in `data\garud-ui.json` beside
/// `garud-ui.exe`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UiConfig {
    pub theme_index: usize,
    pub theme_mode: ThemeMode,
    pub show_cpu: bool,
    pub show_memory: bool,
    pub show_gpu: bool,
    pub show_disk: bool,
    pub show_net: bool,
    pub show_events: bool,
    /// App Controls visibility in title bar / sub-bar (`Customize -> Monitors`).
    pub show_fw_toggle: bool,
    pub show_live_toggle: bool,
    pub show_pin_btn: bool,
    pub grid_layout: DashboardGrid,
    pub chart_scale: ChartScale,
    pub heat_zones: bool,
    pub sampling_rate: SamplingRate,
    pub net_heat: NetHeatThresholds,
    pub card_order: Vec<String>,
    pub accent_hex: Option<String>,
    pub tray_mini_gauge: bool,
    /// Selected system tray icon id (`"eagle"` default — kept for backwards compatibility).
    pub tray_metric: String,
    /// Multi-select enabled independent system tray icons (e.g. `["eagle", "cpu", "ram"]`).
    pub tray_metrics: Vec<String>,
    /// Per-metric tray icon style (`"heat"`, `"mono"`, `"accent"`).
    pub tray_icon_style: String,
    /// Optional `#RRGGBB` override color for per-metric tray icons.
    pub tray_icon_color_hex: Option<String>,
    /// Show subtle idle-time headroom overlay on the CPU graph.
    pub show_idle_overlay: bool,
    /// Optional explicit update-check choice (`None` defers to installer marker, else off).
    pub check_updates: Option<bool>,
    /// Optional UI-side cutoff timestamp; Events tab hides entries at or before this ms.
    pub events_cleared_before_ms: Option<i64>,
    /// Basenames of apps confirmed disabled (IFEO-blocked) via UI actions.
    pub disabled_apps: Vec<String>,
    /// Publisher names confirmed disabled (IFEO-blocked) via UI actions.
    pub disabled_publishers: Vec<String>,
    /// Manual UI scale percentage (`80..=160`, default `100`) for TV/large displays.
    pub ui_scale_pct: u16,
    /// Persisted Monitor graph-vs-table vertical split percentage (`25..=72`, default `48`).
    pub monitor_split_pct: u16,
    pub notifications: NotificationConfig,
}

impl Default for UiConfig {
    fn default() -> Self {
        Self {
            theme_index: 0,
            theme_mode: ThemeMode::Dark,
            show_cpu: true,
            show_memory: true,
            show_gpu: true,
            show_disk: true,
            show_net: true,
            show_events: true,
            show_fw_toggle: true,
            show_live_toggle: true,
            show_pin_btn: true,
            grid_layout: DashboardGrid::Grid3x2,
            chart_scale: ChartScale::Full,
            heat_zones: true,
            sampling_rate: SamplingRate::Ms500,
            net_heat: NetHeatThresholds::Mbps25_100,
            card_order: DEFAULT_CARD_ORDER.iter().map(|s| s.to_string()).collect(),
            accent_hex: None,
            tray_mini_gauge: false,
            tray_metric: "eagle".to_string(),
            tray_metrics: vec!["eagle".to_string()],
            tray_icon_style: "heat".to_string(),
            tray_icon_color_hex: None,
            show_idle_overlay: true,
            check_updates: None,
            events_cleared_before_ms: None,
            disabled_apps: Vec::new(),
            disabled_publishers: Vec::new(),
            ui_scale_pct: 100,
            monitor_split_pct: 48,
            notifications: NotificationConfig::default(),
        }
    }
}

fn config_path() -> Option<PathBuf> {
    core_ipc::ui_data_dir()
        .ok()
        .map(|dir| dir.join("garud-ui.json"))
}

/// Loads `UiConfig` from `garud-ui.json` (portable `data\` or installed `%LOCALAPPDATA%\Garud`).
pub fn load_ui_config() -> UiConfig {
    let Some(path) = config_path() else {
        return UiConfig::default();
    };
    let Ok(raw) = std::fs::read_to_string(path) else {
        return UiConfig::default();
    };
    parse_ui_config(&raw)
}

/// Saves `UiConfig` to `garud-ui.json` (portable `data\` or installed `%LOCALAPPDATA%\Garud`).
/// Silently falls back to in-memory state if the folder is read-only.
pub fn save_ui_config(cfg: &UiConfig) {
    let Some(path) = config_path() else {
        return;
    };
    let text = serialize_ui_config(cfg);
    if let Some(parent) = path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    let _ = std::fs::write(path, text);
}

fn serialize_ui_config(cfg: &UiConfig) -> String {
    let name = PRESETS[cfg.theme_index % PRESETS.len()].name;
    let grid = match cfg.grid_layout {
        DashboardGrid::Grid3x2 => "3x2",
        DashboardGrid::Grid2x2 => "2x2",
    };
    let scale = match cfg.chart_scale {
        ChartScale::Full => "full",
        ChartScale::Zoomed => "zoomed",
    };
    let net_heat = match cfg.net_heat {
        NetHeatThresholds::Mbps25_100 => "25_100",
        NetHeatThresholds::Mbps100_500 => "100_500",
        NetHeatThresholds::Off => "off",
    };
    let n = &cfg.notifications;
    let notifications = serde_json::json!({
        "enabled": n.enabled,
        "alert_camera": n.alert_camera,
        "alert_microphone": n.alert_microphone,
        "alert_location": n.alert_location,
        "alert_unsigned": n.alert_unsigned,
        "alert_tamper": n.alert_tamper,
        "alert_firewall": n.alert_firewall,
        "alert_spikes": n.alert_spikes,
        "alert_launches": n.alert_launches,
        "alert_new_app_launched": n.alert_new_app_launched,
        "alert_driver_service": n.alert_driver_service,
        "show_launch_summaries": n.show_launch_summaries,
        "alert_new_connection": n.alert_new_connection,
        "alert_critical_temp": n.alert_critical_temp,
        "alert_app_updated": n.alert_app_updated,
        "cpu_gpu_temp_c": n.cpu_gpu_temp_c,
        "disk_temp_c": n.disk_temp_c,
        "toast_duration_sec": n.toast_duration_sec,
        "toast_corner": n.toast_corner.as_str(),
        "dnd_until_ms": n.dnd_until_ms,
        "excluded_apps": n.excluded_apps,
        "excluded_publishers": n.excluded_publishers,
    });
    let body = serde_json::json!({
        "theme": name,
        "theme_mode": cfg.theme_mode.as_str(),
        "show_cpu": cfg.show_cpu,
        "show_memory": cfg.show_memory,
        "show_gpu": cfg.show_gpu,
        "show_disk": cfg.show_disk,
        "show_net": cfg.show_net,
        "show_events": cfg.show_events,
        "show_fw_toggle": cfg.show_fw_toggle,
        "show_live_toggle": cfg.show_live_toggle,
        "show_pin_btn": cfg.show_pin_btn,
        "grid_layout": grid,
        "chart_scale": scale,
        "heat_zones": cfg.heat_zones,
        "sampling_ms": cfg.sampling_rate.as_ms(),
        "net_heat": net_heat,
        "card_order": cfg.card_order,
        "accent_hex": cfg.accent_hex,
        "tray_mini_gauge": cfg.tray_mini_gauge,
        "tray_metric": cfg.tray_metric,
        "tray_metrics": cfg.tray_metrics,
        "tray_icon_style": cfg.tray_icon_style,
        "tray_icon_color_hex": cfg.tray_icon_color_hex,
        "show_idle_overlay": cfg.show_idle_overlay,
        "check_updates": cfg.check_updates,
        "events_cleared_before_ms": cfg.events_cleared_before_ms,
        "disabled_apps": cfg.disabled_apps,
        "disabled_publishers": cfg.disabled_publishers,
        "ui_scale_pct": clamp_ui_scale_pct(cfg.ui_scale_pct),
        "monitor_split_pct": clamp_monitor_split_pct(cfg.monitor_split_pct),
        "notifications": notifications,
    });
    serde_json::to_string_pretty(&body)
        .map(|s| format!("{s}\n"))
        .unwrap_or_default()
}

fn parse_ui_config(raw: &str) -> UiConfig {
    let mut cfg = UiConfig::default();
    let Ok(value) = serde_json::from_str::<serde_json::Value>(raw) else {
        return cfg;
    };
    if let Some(name) = value.get("theme").and_then(|v| v.as_str()) {
        if let Some(idx) = PRESETS
            .iter()
            .position(|preset| preset.name.eq_ignore_ascii_case(name))
        {
            cfg.theme_index = idx;
            cfg.theme_mode = if idx == 2 {
                ThemeMode::Light
            } else {
                ThemeMode::Dark
            };
        }
    }
    if let Some(mode) = value.get("theme_mode").and_then(|v| v.as_str()) {
        cfg.theme_mode = ThemeMode::from_str(mode);
    }
    if let Some(b) = value.get("show_cpu").and_then(|v| v.as_bool()) {
        cfg.show_cpu = b;
    }
    if let Some(b) = value.get("show_memory").and_then(|v| v.as_bool()) {
        cfg.show_memory = b;
    }
    if let Some(b) = value.get("show_gpu").and_then(|v| v.as_bool()) {
        cfg.show_gpu = b;
    }
    if let Some(b) = value.get("show_disk").and_then(|v| v.as_bool()) {
        cfg.show_disk = b;
    }
    if let Some(b) = value.get("show_net").and_then(|v| v.as_bool()) {
        cfg.show_net = b;
    }
    if let Some(b) = value.get("show_events").and_then(|v| v.as_bool()) {
        cfg.show_events = b;
    }
    if let Some(b) = value.get("show_fw_toggle").and_then(|v| v.as_bool()) {
        cfg.show_fw_toggle = b;
    }
    if let Some(b) = value.get("show_live_toggle").and_then(|v| v.as_bool()) {
        cfg.show_live_toggle = b;
    }
    if let Some(b) = value.get("show_pin_btn").and_then(|v| v.as_bool()) {
        cfg.show_pin_btn = b;
    }
    if let Some(grid) = value.get("grid_layout").and_then(|v| v.as_str()) {
        cfg.grid_layout = if grid == "2x2" {
            DashboardGrid::Grid2x2
        } else {
            DashboardGrid::Grid3x2
        };
    }
    if let Some(scale) = value.get("chart_scale").and_then(|v| v.as_str()) {
        cfg.chart_scale = if scale == "zoomed" {
            ChartScale::Zoomed
        } else {
            ChartScale::Full
        };
    }
    if let Some(b) = value.get("heat_zones").and_then(|v| v.as_bool()) {
        cfg.heat_zones = b;
    }
    if let Some(ms) = value.get("sampling_ms").and_then(|v| v.as_u64()) {
        cfg.sampling_rate = match ms {
            250 => SamplingRate::Ms250,
            1000 => SamplingRate::Ms1000,
            _ => SamplingRate::Ms500,
        };
    }
    if let Some(nh) = value.get("net_heat").and_then(|v| v.as_str()) {
        cfg.net_heat = match nh {
            "100_500" => NetHeatThresholds::Mbps100_500,
            "off" => NetHeatThresholds::Off,
            _ => NetHeatThresholds::Mbps25_100,
        };
    }
    if let Some(arr) = value.get("card_order").and_then(|v| v.as_array()) {
        let parsed: Vec<String> = arr
            .iter()
            .filter_map(|v| v.as_str().map(str::to_string))
            .collect();
        cfg.card_order = normalize_card_order(&parsed);
    }
    if let Some(hex) = value.get("accent_hex").and_then(|v| v.as_str()) {
        if parse_hex_color(hex).is_some() {
            cfg.accent_hex = Some(hex.trim().to_ascii_uppercase());
        }
    }
    if let Some(b) = value.get("tray_mini_gauge").and_then(|v| v.as_bool()) {
        cfg.tray_mini_gauge = b;
    }
    if let Some(m) = value.get("tray_metric").and_then(|v| v.as_str()) {
        let trimmed = m.trim().to_ascii_lowercase();
        if !trimmed.is_empty() {
            cfg.tray_metric = trimmed;
        }
    }
    if let Some(arr) = value.get("tray_metrics").and_then(|v| v.as_array()) {
        let list: Vec<String> = arr
            .iter()
            .filter_map(|v| v.as_str())
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty())
            .collect();
        if !list.is_empty() {
            cfg.tray_metrics = list;
        }
    } else if !cfg.tray_metric.is_empty() {
        cfg.tray_metrics = vec![cfg.tray_metric.clone()];
    }
    if let Some(st) = value.get("tray_icon_style").and_then(|v| v.as_str()) {
        cfg.tray_icon_style = st.trim().to_ascii_lowercase();
    }
    if let Some(hex) = value.get("tray_icon_color_hex").and_then(|v| v.as_str()) {
        if parse_hex_color(hex).is_some() {
            cfg.tray_icon_color_hex = Some(hex.trim().to_ascii_uppercase());
        }
    }
    if let Some(b) = value.get("show_idle_overlay").and_then(|v| v.as_bool()) {
        cfg.show_idle_overlay = b;
    }
    if let Some(b) = value.get("check_updates").and_then(|v| v.as_bool()) {
        cfg.check_updates = Some(b);
    }
    if let Some(ms) = value.get("events_cleared_before_ms").and_then(|v| v.as_i64()) {
        cfg.events_cleared_before_ms = (ms > 0).then_some(ms);
    }
    if let Some(pct) = value.get("ui_scale_pct").and_then(|v| v.as_u64()) {
        cfg.ui_scale_pct = clamp_ui_scale_pct(pct.min(u16::MAX as u64) as u16);
    }
    if let Some(pct) = value.get("monitor_split_pct").and_then(|v| v.as_u64()) {
        cfg.monitor_split_pct = clamp_monitor_split_pct(pct.min(u16::MAX as u64) as u16);
    }
    if let Some(arr) = value.get("disabled_apps").and_then(|v| v.as_array()) {
        cfg.disabled_apps = arr
            .iter()
            .filter_map(|v| v.as_str())
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty())
            .collect();
    }
    if let Some(arr) = value.get("disabled_publishers").and_then(|v| v.as_array()) {
        cfg.disabled_publishers = arr
            .iter()
            .filter_map(|v| v.as_str())
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty())
            .collect();
    }
    if let Some(nv) = value.get("notifications") {
        let n = &mut cfg.notifications;
        if let Some(b) = nv.get("enabled").and_then(|v| v.as_bool()) {
            n.enabled = b;
        }
        if let Some(b) = nv.get("alert_camera").and_then(|v| v.as_bool()) {
            n.alert_camera = b;
        }
        if let Some(b) = nv.get("alert_microphone").and_then(|v| v.as_bool()) {
            n.alert_microphone = b;
        }
        if let Some(b) = nv.get("alert_location").and_then(|v| v.as_bool()) {
            n.alert_location = b;
        }
        if let Some(b) = nv.get("alert_unsigned").and_then(|v| v.as_bool()) {
            n.alert_unsigned = b;
        }
        if let Some(b) = nv.get("alert_tamper").and_then(|v| v.as_bool()) {
            n.alert_tamper = b;
        }
        if let Some(b) = nv.get("alert_firewall").and_then(|v| v.as_bool()) {
            n.alert_firewall = b;
        }
        if let Some(b) = nv.get("alert_spikes").and_then(|v| v.as_bool()) {
            n.alert_spikes = b;
        }
        if let Some(b) = nv.get("alert_launches").and_then(|v| v.as_bool()) {
            n.alert_launches = b;
        }
        if let Some(b) = nv.get("alert_new_app_launched").and_then(|v| v.as_bool()) {
            n.alert_new_app_launched = b;
        }
        if let Some(b) = nv.get("alert_driver_service").and_then(|v| v.as_bool()) {
            n.alert_driver_service = b;
        }
        if let Some(b) = nv.get("show_launch_summaries").and_then(|v| v.as_bool()) {
            n.show_launch_summaries = b;
        }
        if let Some(b) = nv.get("alert_new_connection").and_then(|v| v.as_bool()) {
            n.alert_new_connection = b;
        }
        if let Some(b) = nv.get("alert_critical_temp").and_then(|v| v.as_bool()) {
            n.alert_critical_temp = b;
        }
        if let Some(b) = nv.get("alert_app_updated").and_then(|v| v.as_bool()) {
            n.alert_app_updated = b;
        }
        if let Some(c) = nv.get("cpu_gpu_temp_c").and_then(|v| v.as_f64()) {
            n.cpu_gpu_temp_c = clamp_cpu_gpu_temp(c as f32).round() as u16;
        }
        if let Some(c) = nv.get("disk_temp_c").and_then(|v| v.as_f64()) {
            n.disk_temp_c = clamp_disk_temp(c as f32).round() as u16;
        }
        if let Some(sec) = nv.get("toast_duration_sec").and_then(|v| v.as_u64()) {
            let sec = sec as u16;
            n.toast_duration_sec = if ToastDurationSec::PRESETS.contains(&sec) {
                sec
            } else {
                5
            };
        }
        if let Some(corner) = nv.get("toast_corner").and_then(|v| v.as_str()) {
            n.toast_corner = ToastCorner::from_str(corner);
        }
        if let Some(until) = nv.get("dnd_until_ms").and_then(|v| v.as_u64()) {
            n.dnd_until_ms = (until > 0).then_some(until);
        }
        if let Some(arr) = nv.get("excluded_apps").and_then(|v| v.as_array()) {
            n.excluded_apps = arr
                .iter()
                .filter_map(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
                .collect();
        }
        if let Some(arr) = nv.get("excluded_publishers").and_then(|v| v.as_array()) {
            n.excluded_publishers = arr
                .iter()
                .filter_map(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
                .collect();
        }
    }
    cfg
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn saved_config_roundtrip_matches_presets_and_options() {
        for (idx, _preset) in PRESETS.iter().enumerate() {
            let mut cfg = UiConfig::default();
            cfg.theme_index = idx;
            cfg.show_gpu = false;
            cfg.grid_layout = DashboardGrid::Grid2x2;
            cfg.chart_scale = ChartScale::Zoomed;
            cfg.heat_zones = false;
            cfg.sampling_rate = SamplingRate::Ms250;
            cfg.net_heat = NetHeatThresholds::Mbps100_500;
            let raw = serialize_ui_config(&cfg);
            assert_eq!(parse_ui_config(&raw), cfg);
        }
        assert_eq!(parse_ui_config("{}"), UiConfig::default());
    }

    #[test]
    fn notification_config_roundtrips_and_filters_correctly() {
        let mut cfg = UiConfig::default();
        cfg.notifications.alert_camera = false;
        cfg.notifications.alert_firewall = true;
        cfg.notifications.toast_duration_sec = 8;
        cfg.notifications.toast_corner = ToastCorner::TopRight;
        assert!(cfg.notifications.add_exclusion("obs64.exe"));
        assert!(!cfg.notifications.add_exclusion("OBS64.EXE"));
        assert!(cfg.notifications.add_exclusion(r"C:\Apps\tool.exe"));

        let parsed = parse_ui_config(&serialize_ui_config(&cfg));
        assert_eq!(parsed.notifications, cfg.notifications);

        // Category toggle
        assert!(!parsed
            .notifications
            .should_notify(core_ipc::EventKind::WebcamAccess, "zoom.exe"));
        assert!(parsed
            .notifications
            .should_notify(core_ipc::EventKind::MicrophoneAccess, "zoom.exe"));
        assert!(parsed
            .notifications
            .should_notify(core_ipc::EventKind::FirewallBlock, "curl.exe"));

        // Exclusions match bare exe name or full path case-insensitively
        assert!(!parsed
            .notifications
            .should_notify(core_ipc::EventKind::MicrophoneAccess, r"C:\Program Files\obs\OBS64.exe"));
        assert!(!parsed
            .notifications
            .should_notify(core_ipc::EventKind::UnsignedLaunch, r"c:\apps\tool.exe"));
        assert!(parsed
            .notifications
            .should_notify(core_ipc::EventKind::UnsignedLaunch, r"c:\other\tool.exe"));

        // Master switch disables all alerts
        let mut muted = parsed.notifications.clone();
        muted.enabled = false;
        assert!(!muted.should_notify(core_ipc::EventKind::MicrophoneAccess, "zoom.exe"));
    }

    #[test]
    fn card_order_accent_and_temp_thresholds_roundtrip_and_clamp() {
        let mut cfg = UiConfig::default();
        cfg.card_order = vec!["net".to_string(), "cpu".to_string(), "net".to_string(), "bad".to_string()];
        cfg.accent_hex = Some("#F43F5E".to_string());
        cfg.tray_mini_gauge = true;
        cfg.events_cleared_before_ms = Some(1_700_000_123_000);
        cfg.disabled_apps = vec!["badapp.exe".to_string()];
        cfg.disabled_publishers = vec!["untrusted corp".to_string()];
        cfg.notifications.cpu_gpu_temp_c = 200;
        cfg.notifications.disk_temp_c = 10;

        let parsed = parse_ui_config(&serialize_ui_config(&cfg));
        assert_eq!(parsed.card_order[0], "net");
        assert_eq!(parsed.card_order[1], "cpu");
        assert_eq!(parsed.card_order.len(), 6);
        assert_eq!(parsed.accent_hex.as_deref(), Some("#F43F5E"));
        assert!(parsed.tray_mini_gauge);
        assert_eq!(parsed.events_cleared_before_ms, Some(1_700_000_123_000));
        assert_eq!(parsed.disabled_apps, vec!["badapp.exe"]);
        assert_eq!(parsed.disabled_publishers, vec!["untrusted corp"]);
        assert_eq!(parsed.notifications.cpu_gpu_temp_c, 115);
        assert_eq!(parsed.notifications.disk_temp_c, 35);
        assert_eq!(parse_hex_color("#invalid"), None);
        assert!(parse_hex_color("#38BDF8").is_some());
        assert_eq!(Theme::from_config(&parsed).palette.accent, egui::Color32::from_rgb(0xF4, 0x3F, 0x5E));
    }

    #[test]
    fn theme_mode_resolves_toggles_and_persists() {
        assert_eq!(ThemeMode::Light.resolve_preset_index(0, None), 2);
        assert_eq!(ThemeMode::Dark.resolve_preset_index(1, None), 1);
        assert_eq!(ThemeMode::Dark.resolve_preset_index(2, None), 0);
        assert_eq!(
            ThemeMode::System.resolve_preset_index(0, Some(egui::Theme::Light)),
            2
        );
        assert_eq!(
            ThemeMode::System.resolve_preset_index(1, Some(egui::Theme::Dark)),
            1
        );
        assert_eq!(
            ThemeMode::System.toggled(Some(egui::Theme::Light)),
            ThemeMode::Dark
        );
        assert_eq!(
            ThemeMode::System.toggled(Some(egui::Theme::Dark)),
            ThemeMode::Light
        );

        let mut cfg = UiConfig::default();
        cfg.theme_mode = ThemeMode::System;
        let parsed = parse_ui_config(&serialize_ui_config(&cfg));
        assert_eq!(parsed.theme_mode, ThemeMode::System);
        assert_eq!(ACCENT_PRESETS.len(), 6);
    }

    #[test]
    fn dnd_snooze_tracks_active_expiry_and_persists_without_mutating_daemon_prefs() {
        let mut cfg = UiConfig::default();
        let now = 1_700_000_000_000_u64;
        assert!(!cfg.notifications.is_dnd_active_at(now));
        assert_eq!(cfg.notifications.dnd_remaining_ms(now), None);

        cfg.notifications.set_dnd_duration(Some(60 * 60_000), now);
        assert!(cfg.notifications.is_dnd_active_at(now));
        assert_eq!(cfg.notifications.dnd_remaining_ms(now), Some(3_600_000));
        assert_eq!(format_dnd_remaining(3_600_000), "1h");
        assert_eq!(format_dnd_remaining(5_100_000), "1h 25m");
        assert_eq!(format_dnd_remaining(90_000), "2m");
        assert_eq!(format_dnd_remaining(42_000), "42s");

        // Timed DND never mutates daemon AlertPrefs.enabled.
        assert!(cfg.notifications.to_daemon_prefs().enabled);

        // Round-trips cleanly in garud-ui.json.
        let parsed = parse_ui_config(&serialize_ui_config(&cfg));
        assert_eq!(parsed.notifications.dnd_until_ms, Some(now + 3_600_000));

        // Expires strictly once now >= until.
        assert!(!parsed.notifications.is_dnd_active_at(now + 3_600_000));
        assert_eq!(parsed.notifications.dnd_remaining_ms(now + 3_600_000), None);

        // Clearing DND persists None.
        let mut cleared = parsed;
        cleared.notifications.set_dnd_duration(None, now);
        assert_eq!(
            parse_ui_config(&serialize_ui_config(&cleared))
                .notifications
                .dnd_until_ms,
            None
        );
    }

    #[test]
    fn config_path_lives_in_portable_data_folder() {
        let Some(path) = config_path() else {
            return;
        };
        assert_eq!(path.file_name().and_then(|name| name.to_str()), Some("garud-ui.json"));
        assert_eq!(
            path.parent().and_then(|dir| dir.file_name()).and_then(|name| name.to_str()),
            Some(core_ipc::DATA_DIR)
        );
    }

    #[test]
    fn usage_color_ramps_smoothly_and_handles_edge_cases() {
        let theme = Theme::from_index(0);
        let base = theme.chart.cpu;

        assert_eq!(theme.usage_color(10.0, 60.0, 85.0, base, true), base);
        assert_eq!(theme.usage_color(95.0, 60.0, 85.0, base, true), theme.chart.high_a);
        let mid = theme.usage_color(60.0, 60.0, 85.0, base, true);
        assert_ne!(mid, base);
        assert_ne!(mid, theme.chart.high_a);

        // Disabled heat zones and non-finite / zero values stay calm at base.
        assert_eq!(theme.usage_color(95.0, 60.0, 85.0, base, false), base);
        assert_eq!(theme.usage_color(f64::NAN, 60.0, 85.0, base, true), base);
        assert_eq!(theme.usage_color(-5.0, 60.0, 85.0, base, true), base);

        // Temp color hits pure high_a right at threshold.
        assert_eq!(theme.temp_color(45.0, 85, base), base);
        assert_eq!(theme.temp_color(85.0, 85, base), theme.chart.high_a);
        let warm = theme.temp_color(70.0, 85, base);
        assert_ne!(warm, base);
        assert_ne!(warm, theme.chart.high_a);
    }

    #[test]
    fn presets_and_fonts_render_without_panic() {
        let ctx = egui::Context::default();
        install_fonts(&ctx);

        for index in 0..PRESETS.len() {
            let theme = Theme::from_index(index);
            theme.apply(&ctx);

            let mut full_output = ctx.run_ui(egui::RawInput::default(), |ui| {
                egui::Panel::top("test_top").show(ui, |ui| {
                    ui.label(egui::RichText::new("Garud").color(theme.palette.text));
                    ui.label(egui::RichText::new("123.4%").monospace());
                });
                egui::CentralPanel::default().show(ui, |ui| {
                    theme.status_pill(ui, StatusPillKind::Verified);
                    theme.usage_bar(ui, 0.5, "50.0%");
                });
            });

            let clipped = ctx.tessellate(full_output.shapes, full_output.pixels_per_point);
            full_output.textures_delta.clear();
            assert!(!clipped.is_empty());
        }
    }

    #[test]
    fn windows_mono_font_resolves_to_real_ttf() {
        let found = read_first_valid_font(&mono_font_candidates());
        #[cfg(target_os = "windows")]
        {
            let (path, bytes) = found.expect("expected Consolas or Cascadia Mono on Windows");
            assert!(is_single_sfnt_font(&bytes));
            let lower = path.to_string_lossy().to_ascii_lowercase();
            assert!(
                lower.contains("consola") || lower.contains("cascadia"),
                "unexpected mono font: {}",
                path.display()
            );
        }
        #[cfg(not(target_os = "windows"))]
        let _ = found;
    }

    #[test]
    fn gpu0_and_gpu1_meet_wcag_aa_and_are_distinct() {
        for idx in 0..3 {
            let theme = Theme::from_index(idx);
            let name = theme.palette.name;
            for (label, col) in [("gpu0", theme.chart.gpu0), ("gpu1", theme.chart.gpu1)] {
                let cr_card = contrast_ratio(col, theme.palette.tokens.card);
                let cr_elev = contrast_ratio(col, theme.palette.tokens.elevated);
                assert!(
                    cr_card >= 4.5 && cr_elev >= 4.5,
                    "{name} {label} contrast failed AA: card={cr_card:.2}:1 elevated={cr_elev:.2}:1"
                );
            }
            let rgb_dist = |a: egui::Color32, b: egui::Color32| {
                let dr = i32::from(a.r()) - i32::from(b.r());
                let dg = i32::from(a.g()) - i32::from(b.g());
                let db = i32::from(a.b()) - i32::from(b.b());
                ((dr * dr + dg * dg + db * db) as f32).sqrt()
            };
            let dist_g0 = rgb_dist(theme.chart.gpu0, theme.chart.gpu1);
            let dist_mem = rgb_dist(theme.chart.gpu1, theme.chart.memory);
            let dist_net = rgb_dist(theme.chart.gpu1, theme.chart.net_down);
            assert!(
                dist_g0 >= 105.0 && dist_mem >= 60.0 && dist_net >= 120.0,
                "{name} gpu1 separation too small: g0={dist_g0:.1} mem={dist_mem:.1} net={dist_net:.1}"
            );
        }
    }

    #[test]
    fn all_presets_and_tinted_pills_meet_wcag_aa_contrast() {
        let kinds = [
            StatusPillKind::Verified,
            StatusPillKind::Unknown,
            StatusPillKind::System,
            StatusPillKind::LanOnly,
            StatusPillKind::Blocked,
            StatusPillKind::EcoQos,
        ];
        for index in 0..PRESETS.len() {
            let theme = Theme::from_index(index);
            let card = theme.palette.tokens.card;
            for (name, fg) in [
                ("text", theme.palette.text),
                ("text_secondary", theme.palette.text_secondary),
                ("accent", theme.palette.accent),
                ("success", theme.palette.success),
                ("danger_text", theme.danger_text()),
            ] {
                let r = contrast_ratio(fg, card);
                assert!(
                    r >= 4.5,
                    "{} {name} contrast {r:.2}:1 fell below WCAG AA 4.5:1",
                    theme.palette.name
                );
            }
            for kind in kinds {
                let style = theme.pill_style(kind);
                let alpha = f32::from(style.bg.a()) / 255.0;
                let composited_bg = blend_over(style.bg, card, alpha);
                let r = contrast_ratio(style.fg, composited_bg);
                assert!(
                    r >= 4.5,
                    "{} pill {:?} contrast {r:.2}:1 fell below WCAG AA 4.5:1",
                    theme.palette.name,
                    kind
                );
            }
        }
    }

    #[test]
    fn ui_scale_and_breakpoints_behave_predictably() {
        let mut cfg = UiConfig::default();
        cfg.ui_scale_pct = 130;
        let json = serialize_ui_config(&cfg);
        let parsed = parse_ui_config(&json);
        assert_eq!(parsed.ui_scale_pct, 130);

        assert_eq!(clamp_ui_scale_pct(40), 80);
        assert_eq!(clamp_ui_scale_pct(250), 180);
        assert_eq!(step_ui_scale_pct(100, 10), 110);
        assert_eq!(step_ui_scale_pct(80, -10), 80);

        assert_eq!(breakpoints::width_class(520.0), breakpoints::WidthClass::Compact);
        assert_eq!(breakpoints::width_class(853.0), breakpoints::WidthClass::Medium);
        assert_eq!(breakpoints::width_class(1280.0), breakpoints::WidthClass::Standard);
        assert_eq!(breakpoints::width_class(1920.0), breakpoints::WidthClass::Wide);

        assert_eq!(breakpoints::height_class(520.0), breakpoints::HeightClass::VeryShort);
        assert_eq!(breakpoints::height_class(620.0), breakpoints::HeightClass::Short);
        assert_eq!(breakpoints::height_class(900.0), breakpoints::HeightClass::Comfortable);
    }
}
