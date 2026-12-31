//! Maps keys to actions. A key can have a different action in each view.

use crossterm::event::{KeyCode, KeyEvent, KeyEventKind, KeyModifiers};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum View {
    Help,
    Overview,
    FlowList,
    /// The flow list, in either tab, while its filter is being typed.
    Filter,
    Inspector,
    Packets,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Action {
    Quit,
    Back,
    Pause,
    Reset,
    Help,
    NextTab,
    PreviousTab,
    Up,
    Down,
    Group,
    Sort,
    ToggleInactive,
    Open,
    EditFilter,
    Type(char),
    Erase,
    ApplyFilter,
    Capture,
    Save,
}

pub(super) fn action(key: KeyEvent, view: View) -> Option<Action> {
    if key.kind == KeyEventKind::Release {
        return None;
    }
    let shortcut = key
        .modifiers
        .intersects(KeyModifiers::CONTROL | KeyModifiers::ALT);
    match key.code {
        KeyCode::Char('c') if key.modifiers.contains(KeyModifiers::CONTROL) => {
            return Some(Action::Quit);
        }
        KeyCode::Up => return Some(Action::Up),
        KeyCode::Down => return Some(Action::Down),
        KeyCode::Char(character) if view == View::Filter && !shortcut => {
            return Some(Action::Type(character));
        }
        KeyCode::Backspace if view == View::Filter => return Some(Action::Erase),
        _ => {}
    }
    // Holding a key down must not toggle something many times.
    if shortcut || key.kind != KeyEventKind::Press {
        return None;
    }
    let code = match key.code {
        KeyCode::Char(character) => KeyCode::Char(character.to_ascii_lowercase()),
        code => code,
    };
    let action = match (code, view) {
        (KeyCode::Esc, _) => Action::Back,
        (KeyCode::Enter, View::Filter) => Action::ApplyFilter,
        (_, View::Filter) => return None,
        (KeyCode::Char('q'), _) => Action::Quit,
        (KeyCode::Char('p'), _) => Action::Pause,
        (KeyCode::Char('r'), _) => Action::Reset,
        (KeyCode::Char('?'), _) => Action::Help,
        (_, View::Help) => return None,
        (KeyCode::Tab | KeyCode::Right, _) => Action::NextTab,
        (KeyCode::BackTab | KeyCode::Left, _) => Action::PreviousTab,
        (KeyCode::Char('g'), View::FlowList) => Action::Group,
        (KeyCode::Char('s'), View::FlowList) => Action::Sort,
        (KeyCode::Char('a'), View::FlowList) => Action::ToggleInactive,
        (KeyCode::Char('/'), View::FlowList) => Action::EditFilter,
        (KeyCode::Enter, View::FlowList) => Action::Open,
        (KeyCode::Char('c'), View::Inspector) => Action::Capture,
        (KeyCode::Char('s'), View::Packets) => Action::Save,
        _ => return None,
    };
    Some(action)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn press(code: KeyCode, view: View) -> Option<Action> {
        action(KeyEvent::new(code, KeyModifiers::NONE), view)
    }

    #[test]
    fn a_key_depends_on_the_view() {
        let s = KeyCode::Char('s');
        assert_eq!(press(s, View::FlowList), Some(Action::Sort));
        assert_eq!(press(s, View::Packets), Some(Action::Save));
        assert_eq!(press(s, View::Overview), None);
        assert_eq!(press(KeyCode::Tab, View::Help), None);
        for (code, action) in [
            (KeyCode::Tab, Action::NextTab),
            (KeyCode::Right, Action::NextTab),
            (KeyCode::BackTab, Action::PreviousTab),
            (KeyCode::Left, Action::PreviousTab),
        ] {
            assert_eq!(press(code, View::Inspector), Some(action));
        }
        assert_eq!(
            press(KeyCode::Char('G'), View::FlowList),
            Some(Action::Group)
        );
    }

    #[test]
    fn typing_a_filter_does_not_trigger_shortcuts() {
        for character in ['q', 'p', '?', '/', ' ', 'A'] {
            assert_eq!(
                press(KeyCode::Char(character), View::Filter),
                Some(Action::Type(character))
            );
        }
        assert_eq!(press(KeyCode::Tab, View::Filter), None);
        assert_eq!(press(KeyCode::Esc, View::Filter), Some(Action::Back));
        let interrupt = KeyEvent::new(KeyCode::Char('c'), KeyModifiers::CONTROL);
        assert_eq!(action(interrupt, View::Filter), Some(Action::Quit));
    }

    #[test]
    fn only_movement_and_typing_repeat() {
        let held = |code| KeyEvent::new_with_kind(code, KeyModifiers::NONE, KeyEventKind::Repeat);
        assert_eq!(
            action(held(KeyCode::Down), View::FlowList),
            Some(Action::Down)
        );
        assert_eq!(
            action(held(KeyCode::Backspace), View::Filter),
            Some(Action::Erase)
        );
        assert_eq!(action(held(KeyCode::Char('p')), View::Overview), None);
        let released =
            KeyEvent::new_with_kind(KeyCode::Down, KeyModifiers::NONE, KeyEventKind::Release);
        assert_eq!(action(released, View::FlowList), None);
    }
}
