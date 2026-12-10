use console::{measure_text_width, style, truncate_str};

pub const BOX_WIDTH: usize = 88;

#[derive(Debug, Clone, Copy)]
pub enum BorderTone {
    Cyan,
    Emerald,
    Amber,
    Slate,
}

impl BorderTone {
    pub fn paint(&self, s: &str) -> String {
        match self {
            BorderTone::Cyan => format!("{}", style(s).cyan()),
            BorderTone::Emerald => format!("{}", style(s).green()),
            BorderTone::Amber => format!("{}", style(s).yellow()),
            BorderTone::Slate => format!("{}", style(s).dim()),
        }
    }
}

/// Renders a rounded Unicode card (`╭───╮ ... ╰───╯`) with exact ANSI-aware column padding
/// so borders never misalign regardless of terminal colors or bold spans.
pub fn print_card(tone: BorderTone, title: Option<(&str, &str)>, lines: &[String]) {
    let inner = BOX_WIDTH - 2; // space between `│` and `│`

    // Top border (with optional left title & right badge)
    if let Some((left_title, right_badge)) = title {
        let left_plain = format!(" {} ", left_title);
        let right_plain = if right_badge.is_empty() {
            String::new()
        } else {
            format!(" {} ", right_badge)
        };

        let left_w = measure_text_width(&left_plain);
        let right_w = measure_text_width(&right_plain);
        let dashes = inner.saturating_sub(left_w + right_w + 2);

        let top = format!(
            "{}{}{}{}{}{}",
            tone.paint("╭─"),
            left_plain,
            tone.paint(&"─".repeat(dashes)),
            right_plain,
            tone.paint("─╮"),
            ""
        );
        println!("{top}");
    } else {
        println!(
            "{}{}{}",
            tone.paint("╭"),
            tone.paint(&"─".repeat(inner)),
            tone.paint("╮")
        );
    }

    let content_max = inner - 4; // 2 spaces padding on each side
    for line in lines {
        let visible_w = measure_text_width(line);
        let fitted = if visible_w > content_max {
            truncate_str(line, content_max, "..").into_owned()
        } else {
            line.clone()
        };
        let pad = content_max.saturating_sub(measure_text_width(&fitted));
        println!(
            "{}  {}{}  {}",
            tone.paint("│"),
            fitted,
            " ".repeat(pad),
            tone.paint("│")
        );
    }

    println!(
        "{}{}{}",
        tone.paint("╰"),
        tone.paint(&"─".repeat(inner)),
        tone.paint("╯")
    );
}

/// Builds a horizontal block meter (`████████░░░░`) of `width` cells for ratio in `0.0..=1.0`.
pub fn meter_bar(ratio: f64, width: usize, tone: BorderTone) -> String {
    let clamped = ratio.clamp(0.0, 1.0);
    let filled = ((clamped * width as f64).round() as usize).min(width);
    let empty = width.saturating_sub(filled);

    let filled_s = "█".repeat(filled);
    let empty_s = "░".repeat(empty);
    format!("{}{}", tone.paint(&filled_s), style(empty_s).dim())
}

/// Divider line matching `BOX_WIDTH` inner content width (`BOX_WIDTH - 6`).
pub fn card_divider() -> String {
    format!("{}", style("─".repeat(BOX_WIDTH - 6)).dim())
}
