//! Terminal palette colors, so the interface follows the user's color scheme.

use ratatui::{
    style::{Color, Style, Stylize},
    text::Span,
};

/// Navigation: section titles, the active tab, keys and the selected row.
pub(super) const ACCENT: Color = Color::Cyan;
pub(super) const BANDWIDTH: Color = Color::LightBlue;
pub(super) const PACKETS: Color = Color::LightMagenta;
pub(super) const GOOD: Color = Color::Green;
pub(super) const WARNING: Color = Color::Yellow;
pub(super) const BAD: Color = Color::Red;

pub(super) fn section(title: impl Into<String>) -> Span<'static> {
    title.into().fg(ACCENT).bold()
}

/// Highlights every `[Key]` in the text and applies `description` to the rest.
pub(super) fn shortcuts(text: &str, description: Style) -> Vec<Span<'static>> {
    let mut spans = Vec::new();
    let mut rest = text;
    while let Some((before, (key, after))) = rest
        .split_once('[')
        .and_then(|(before, tail)| Some((before, tail.split_once(']')?)))
    {
        if !before.is_empty() {
            spans.push(Span::styled(before.to_owned(), description));
        }
        spans.push(format!("[{key}]").fg(ACCENT));
        rest = after;
    }
    if !rest.is_empty() {
        spans.push(Span::styled(rest.to_owned(), description));
    }
    spans
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn colors_only_the_keys() {
        let dim = Style::new().dim();
        let text = "[?] or [Esc] Close help";
        let spans = shortcuts(text, dim);
        let keys: Vec<_> = spans
            .iter()
            .filter(|span| span.style.fg == Some(ACCENT))
            .map(|span| span.content.as_ref())
            .collect();
        assert_eq!(keys, ["[?]", "[Esc]"]);
        assert_eq!(
            spans
                .iter()
                .map(|span| span.content.as_ref())
                .collect::<String>(),
            text
        );
        assert_eq!(shortcuts("No keys", dim), [Span::styled("No keys", dim)]);
    }
}
