use std::{collections::VecDeque, time::Duration};

use ratatui::{
    Frame,
    layout::{Constraint, Layout, Rect},
    style::{Color, Style, Stylize},
    text::Line,
    widgets::{Cell, Paragraph, Row, Table},
};

use super::theme;
use crate::monitor::{Direction, FlowKey, Network, Packet, TcpHeader, protocol_name};

/// Packets kept for scrolling. Older ones are only counted.
const HISTORY: usize = 1000;

const TCP_FLAGS: [(u8, &str); 8] = [
    (0x02, "SYN"),
    (0x01, "FIN"),
    (0x04, "RST"),
    (0x08, "PSH"),
    (0x10, "ACK"),
    (0x20, "URG"),
    (0x40, "ECE"),
    (0x80, "CWR"),
];

/// Headers captured from one flow since the view was opened.
#[derive(Clone)]
pub(super) struct PacketLog {
    flow: FlowKey,
    started: Duration,
    /// Newest first.
    packets: VecDeque<Packet>,
    total: u64,
    missed: u64,
    /// Result of the last export, and whether it worked.
    notice: Option<(String, bool)>,
}

struct Column {
    title: &'static str,
    width: u16,
    left: bool,
    value: fn(&Packet, Duration) -> (String, Color),
}

const TIME: Column = column("TIME", 12, |packet, started| {
    let time = packet.timestamp.saturating_sub(started);
    (format!("{:.6}s", time.as_secs_f64()), Color::Reset)
});
const DIRECTION: Column = Column {
    title: "DIR",
    width: 3,
    left: true,
    value: |packet, _| {
        let color = match packet.direction {
            Direction::Ingress => Color::Reset,
            Direction::Egress => theme::ACCENT,
        };
        (packet.direction.label().to_owned(), color)
    },
};
const BYTES: Column = column("BYTES", 5, |packet, _| {
    (packet.length.to_string(), theme::BANDWIDTH)
});
const FLAGS: Column = Column {
    title: "FLAGS",
    width: 11,
    left: true,
    value: |packet, _| packet.tcp.map_or_else(empty, |tcp| flags(tcp.flags)),
};
const PAYLOAD: Column = column("DATA", 5, |packet, _| {
    (packet.payload.to_string(), theme::BANDWIDTH)
});
const TTL: Column = column("TTL", 3, |packet, _| (packet.ttl.to_string(), Color::Reset));
/// The hop limit, which is the IPv6 name of the TTL.
const HOPS: Column = Column {
    title: "HOP",
    ..TTL
};
const SEQUENCE: Column = column("SEQ", 10, |packet, _| {
    tcp_value(packet, |tcp| tcp.sequence.to_string())
});
const ACKNOWLEDGMENT: Column = column("ACK", 10, |packet, _| {
    tcp_value(packet, |tcp| tcp.acknowledgment.to_string())
});
const WINDOW: Column = column("WINDOW", 6, |packet, _| {
    tcp_value(packet, |tcp| tcp.window.to_string())
});
const IDENTIFICATION: Column = column("IP ID", 5, |packet, _| match packet.network {
    Network::V4 { identification, .. } => (identification.to_string(), Color::Reset),
    Network::V6 { .. } => empty(),
});
const DONT_FRAGMENT: Column = column("DF", 3, |packet, _| match packet.network {
    Network::V4 { dont_fragment, .. } => {
        let value = if dont_fragment { "yes" } else { "no" };
        (value.to_owned(), Color::Reset)
    }
    Network::V6 { .. } => empty(),
});
const FLOW_LABEL: Column = column("LABEL", 7, |packet, _| match packet.network {
    Network::V6 { flow_label } => (format!("{flow_label:#07x}"), Color::Reset),
    Network::V4 { .. } => empty(),
});

/// Ordered by importance. A narrow terminal shows only the first columns.
const fn tcp_columns(ttl: Column) -> [Column; 9] {
    [
        TIME,
        DIRECTION,
        BYTES,
        FLAGS,
        PAYLOAD,
        ttl,
        SEQUENCE,
        ACKNOWLEDGMENT,
        WINDOW,
    ]
}
const TCP_V4_COLUMNS: &[Column] = &tcp_columns(TTL);
const TCP_V6_COLUMNS: &[Column] = &tcp_columns(HOPS);
const UDP_V4_COLUMNS: &[Column] = &[
    TIME,
    DIRECTION,
    BYTES,
    PAYLOAD,
    TTL,
    IDENTIFICATION,
    DONT_FRAGMENT,
];
const UDP_V6_COLUMNS: &[Column] = &[TIME, DIRECTION, BYTES, PAYLOAD, HOPS, FLOW_LABEL];

const fn column(
    title: &'static str,
    width: u16,
    value: fn(&Packet, Duration) -> (String, Color),
) -> Column {
    Column {
        title,
        width,
        left: false,
        value,
    }
}

fn empty() -> (String, Color) {
    (String::new(), Color::Reset)
}

fn tcp_value(packet: &Packet, value: fn(TcpHeader) -> String) -> (String, Color) {
    packet
        .tcp
        .map_or_else(empty, |tcp| (value(tcp), Color::Reset))
}

fn flags(flags: u8) -> (String, Color) {
    let names: Vec<_> = TCP_FLAGS
        .iter()
        .filter(|(bit, _)| flags & bit != 0)
        .map(|(_, name)| *name)
        .collect();
    let color = match flags {
        flags if flags & 0x04 != 0 => theme::BAD,
        flags if flags & 0x01 != 0 => theme::WARNING,
        flags if flags & 0x02 != 0 => theme::GOOD,
        _ => Color::Reset,
    };
    (names.join(" "), color)
}

impl PacketLog {
    pub(super) fn new(flow: FlowKey, started: Duration) -> Self {
        Self {
            flow,
            started,
            packets: VecDeque::new(),
            total: 0,
            missed: 0,
            notice: None,
        }
    }

    pub(super) fn flow(&self) -> FlowKey {
        self.flow
    }

    pub(super) fn is_empty(&self) -> bool {
        self.packets.is_empty()
    }

    /// The packets in the list, oldest first.
    pub(super) fn packets(&self) -> impl Iterator<Item = &Packet> {
        self.packets.iter().rev()
    }

    pub(super) fn packet_count(&self) -> usize {
        self.packets.len()
    }

    pub(super) fn set_notice(&mut self, text: String, success: bool) {
        self.notice = Some((text, success));
    }

    /// Adds packets, oldest first. Returns whether the view changed.
    pub(super) fn record(&mut self, packets: &[Packet], missed: u64) -> bool {
        let changed = !packets.is_empty() || missed != self.missed;
        self.total += packets.len() as u64;
        self.missed = missed;
        for packet in packets {
            self.packets.push_front(*packet);
        }
        self.packets.truncate(HISTORY);
        changed
    }

    pub(super) fn render(&self, frame: &mut Frame, area: Rect, scroll: &mut usize) {
        let FlowKey {
            local,
            remote,
            protocol,
        } = self.flow;
        let protocol = protocol_name(protocol);
        let mut heading = vec![Line::from(theme::shortcuts(
            "[Esc] Stop capture and go back  [S] Save headers to a file",
            Style::new().dim(),
        ))];
        let title = format!("{protocol} {local} ↔ {remote}");
        if 9 + title.chars().count() <= usize::from(area.width) {
            heading.push(Line::from(vec![theme::section("PACKETS  "), title.bold()]));
        } else {
            heading.extend([
                Line::from(vec![
                    theme::section("PACKETS  "),
                    format!("{protocol} {local}").bold(),
                ]),
                Line::from(format!("↔ {remote}").bold()),
            ]);
        }
        let mut status = Line::from(vec![
            "Captured ".dim(),
            self.total.to_string().fg(theme::PACKETS),
        ]);
        if self.missed > 0 {
            status.extend([
                "  Missed ".dim(),
                self.missed.to_string().fg(theme::WARNING).bold(),
            ]);
        }
        if self.total > HISTORY as u64 {
            status.push_span(format!("  Showing the last {HISTORY}").dim());
        }
        heading.push(status);
        if let Some((text, success)) = &self.notice {
            let color = if *success { theme::GOOD } else { theme::BAD };
            heading.extend(
                wrap(text, area.width.into())
                    .into_iter()
                    .map(|line| Line::from(line.fg(color))),
            );
        }

        let [top, table] =
            Layout::vertical([Constraint::Length(heading.len() as u16), Constraint::Min(0)])
                .areas(area);
        frame.render_widget(Paragraph::new(heading), top);

        let columns = match (self.flow.protocol, self.flow.local.is_ipv4()) {
            (6, true) => TCP_V4_COLUMNS,
            (6, false) => TCP_V6_COLUMNS,
            (_, true) => UDP_V4_COLUMNS,
            (_, false) => UDP_V6_COLUMNS,
        };
        let mut used = 0;
        let fitting = columns
            .iter()
            .take_while(|column| {
                used += column.width + 1;
                used <= area.width + 1
            })
            .count();
        let columns = &columns[..fitting];

        let visible = usize::from(table.height.saturating_sub(1));
        *scroll = (*scroll).min(self.packets.len().saturating_sub(visible));
        let cell = |column: &Column, text: String| {
            let line = Line::raw(text);
            Cell::from(if column.left {
                line
            } else {
                line.right_aligned()
            })
        };
        let header = Row::new(
            columns
                .iter()
                .map(|column| cell(column, column.title.to_owned())),
        )
        .fg(theme::ACCENT)
        .bold();
        let rows = self
            .packets
            .iter()
            .skip(*scroll)
            .take(visible)
            .map(|packet| {
                Row::new(columns.iter().map(|column| {
                    let (text, color) = (column.value)(packet, self.started);
                    cell(column, text).fg(color)
                }))
            });
        frame.render_widget(
            Table::new(
                rows,
                columns
                    .iter()
                    .map(|column| Constraint::Length(column.width)),
            )
            .header(header),
            table,
        );
        if self.packets.is_empty() && table.height > 1 {
            let message = Rect {
                y: table.y + 1,
                height: 1,
                ..table
            };
            frame.render_widget(Paragraph::new("Waiting for packets").dim(), message);
        }
    }
}

/// Breaks a message between words, and inside a word only if it is longer than a line.
pub(super) fn wrap(text: &str, width: usize) -> Vec<String> {
    let width = width.max(1);
    let mut lines = vec![String::new()];
    for word in text.split(' ') {
        let line = lines.last_mut().expect("there is always a line");
        if line.is_empty() {
            line.push_str(word);
        } else if line.chars().count() + 1 + word.chars().count() <= width {
            line.push(' ');
            line.push_str(word);
        } else {
            lines.push(word.to_owned());
        }
    }
    lines
        .iter()
        .flat_map(|line| {
            let characters: Vec<_> = line.chars().collect();
            characters
                .chunks(width)
                .map(|part| part.iter().collect())
                .collect::<Vec<String>>()
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wraps_messages_between_words_when_possible() {
        assert_eq!(
            wrap("Saved 2 packets to a.pcap", 30),
            ["Saved 2 packets to a.pcap"]
        );
        assert_eq!(
            wrap("Saved 2 packets to a-long-name.pcap", 20),
            ["Saved 2 packets to", "a-long-name.pcap"]
        );
        assert_eq!(
            wrap("to a-long-name.pcap", 10),
            ["to", "a-long-nam", "e.pcap"]
        );
    }
}
