//! Draws the flow list and its controls.

use std::net::SocketAddr;

use ratatui::{
    Frame,
    layout::{Constraint, Layout, Rect},
    style::{Color, Style, Stylize},
    text::{Line, Span, Text},
    widgets::{Cell, Paragraph, Row, Table},
};

use super::{Activity, FlowList, FlowRow, FlowSample, Group, Label, Query, Sort};
use crate::{
    metrics::{calculate_rate, percentage},
    monitor::{Direction, FlowKey, protocol_name},
    overview::{HIGH_LOSS, UNAVAILABLE, capture::wrap, option_label, theme, units},
    sockets::Process,
};

#[derive(Clone, Copy)]
enum Metric {
    Process,
    Clients,
    Count,
    Bandwidth(Direction),
    Packets,
    Rtt,
    Retransmitted,
    Share,
    ShareBar,
}

impl Metric {
    /// The sorted column has a mark.
    fn title(self, sort: Sort) -> String {
        let (title, sorted) = match self {
            Self::Process => ("PROCESS", false),
            Self::Clients => ("CLIENTS", false),
            Self::Count => ("FLOWS", false),
            Self::Rtt => ("RTT", false),
            Self::Retransmitted => ("RETRANS", false),
            Self::Bandwidth(direction) => (
                direction.label(),
                match direction {
                    Direction::Ingress => matches!(sort, Sort::Bandwidth | Sort::Incoming),
                    Direction::Egress => matches!(sort, Sort::Bandwidth | Sort::Outgoing),
                },
            ),
            Self::Packets => ("PPS", sort == Sort::Packets),
            Self::Share => ("SHARE", false),
            Self::ShareBar => ("", false),
        };
        format!("{}{title}", if sorted { "▼" } else { "" })
    }

    fn width(self) -> u16 {
        match self {
            Self::Process => 16,
            Self::Clients | Self::Retransmitted => 7,
            Self::Count => 5,
            Self::Rtt => 8,
            Self::Bandwidth(_) => 9,
            Self::Packets => 8,
            Self::Share => 6,
            Self::ShareBar => 8,
        }
    }

    fn color(self) -> Color {
        match self {
            Self::Bandwidth(_) | Self::ShareBar => theme::BANDWIDTH,
            Self::Packets => theme::PACKETS,
            Self::Process
            | Self::Clients
            | Self::Count
            | Self::Rtt
            | Self::Retransmitted
            | Self::Share => Color::Reset,
        }
    }

    fn cell(self, row: &FlowRow, sample: &FlowSample) -> Line<'static> {
        let total = row.traffic.total();
        let share = percentage(total.bytes, sample.interval_bytes);
        let service = row.service.as_ref();
        let unavailable = || UNAVAILABLE.to_owned();
        let text = match self {
            Self::Process => {
                let name = row.process.as_ref().map_or(UNAVAILABLE, Process::name);
                return Line::raw(name.to_owned());
            }
            Self::Clients => {
                service.map_or_else(unavailable, |service| service.clients.to_string())
            }
            Self::Count => row.count.to_string(),
            Self::Rtt => service
                .and_then(|service| service.rtt)
                .map_or_else(unavailable, units::latency),
            Self::Retransmitted => {
                let Some(percentage) = service.and_then(|service| service.retransmitted) else {
                    return Line::raw(UNAVAILABLE).right_aligned();
                };
                let text = Line::raw(format!("{percentage:.1}%")).right_aligned();
                return if percentage > HIGH_LOSS {
                    text.fg(theme::WARNING)
                } else {
                    text
                };
            }
            Self::Bandwidth(direction) => {
                let rate = calculate_rate(row.traffic[direction], sample.elapsed);
                let (number, unit) = units::bandwidth(rate.mbps);
                format!("{number} {unit:<4}")
            }
            Self::Packets => format!("{:.0}", calculate_rate(total, sample.elapsed).pps),
            Self::Share => format!("{share:.1}%"),
            Self::ShareBar => return Line::raw(bar(share / 100.0, self.width())),
        };
        Line::raw(text).right_aligned()
    }
}

/// A horizontal bar with a resolution of an eighth of a column.
fn bar(fraction: f64, width: u16) -> String {
    const PARTS: [&str; 8] = ["", "▏", "▎", "▍", "▌", "▋", "▊", "▉"];
    let eighths = (fraction.clamp(0.0, 1.0) * f64::from(width) * 8.0).round() as usize;
    "█".repeat(eighths / 8) + PARTS[eighths % 8]
}

/// Longest `TCP address:port↔address:port`, which fits beside the metrics in 80 columns.
const COMPACT_FLOW_WIDTH: u16 = 47;
/// Longest IPv6 address.
const ADDRESS_WIDTH: u16 = 39;
/// The symbol of the state and a space.
const STATE_WIDTH: u16 = 2;
/// Enough for `TCP :8080 postgres (81234)`. The metrics of a service matter more than the end
/// of a long process name.
const SERVICE_WIDTH: u16 = 26;

/// Returns the width of the label and the columns that fit beside it.
fn columns(group: Group, sort: Sort, width: u16) -> Option<(u16, Vec<Metric>)> {
    let (minimum, comfortable) = match group {
        Group::Remote | Group::Local | Group::Process => (15, ADDRESS_WIDTH),
        Group::Flow => (25, COMPACT_FLOW_WIDTH),
        Group::Service => (18, SERVICE_WIDTH),
    };
    // Every row is a single flow in the Flow group, so a count would always be 1.
    let mut metrics = match group {
        Group::Remote | Group::Local | Group::Process | Group::Service => vec![Metric::Count],
        Group::Flow => vec![],
    };
    metrics.extend(Direction::BOTH.map(Metric::Bandwidth));
    let used: u16 = metrics.iter().map(|metric| metric.width() + 1).sum();
    let mut label = width
        .checked_sub(used + STATE_WIDTH)
        .filter(|&label| label >= minimum)?;

    let mut optional = |metric: Metric, minimum: u16| {
        let width = metric.width() + 1;
        let fits = label >= minimum + width;
        if fits {
            label -= width;
        }
        fits
    };
    // In a narrow terminal, the column that explains the order comes first.
    let by_packets = sort == Sort::Packets && optional(Metric::Packets, minimum);
    let share_minimum = if by_packets { comfortable } else { minimum };
    let is_service = matches!(group, Group::Service);
    let clients = is_service && optional(Metric::Clients, minimum);
    let rtt = is_service && optional(Metric::Rtt, minimum);
    let retransmitted = is_service && optional(Metric::Retransmitted, minimum);
    let share = optional(
        Metric::Share,
        if is_service {
            comfortable
        } else {
            share_minimum
        },
    );
    // The other groups can have several processes in a row.
    if matches!(group, Group::Flow) && optional(Metric::Process, comfortable) {
        metrics.insert(0, Metric::Process);
    }
    let bar = share && optional(Metric::ShareBar, comfortable);
    if by_packets || optional(Metric::Packets, comfortable) {
        metrics.push(Metric::Packets);
    }
    if clients {
        metrics.insert(0, Metric::Clients);
    }
    if rtt {
        metrics.push(Metric::Rtt);
    }
    if retransmitted {
        metrics.push(Metric::Retransmitted);
    }
    if share {
        metrics.push(Metric::Share);
    }
    if bar {
        metrics.push(Metric::ShareBar);
    }
    Some((label, metrics))
}

fn control_lines(list: &FlowList, width: usize) -> Vec<Line<'static>> {
    let dim = Style::new().dim();
    let Query {
        group,
        opened,
        show_inactive,
        sort,
        ref filter,
    } = list.query;
    let grouping = if let Some(label) = opened {
        let title = match group {
            Group::Local => "LOCAL",
            Group::Process => "PROCESS",
            Group::Service => "SERVICE",
            _ => "REMOTE",
        };
        let mut spans = vec![
            theme::section(format!("{title} ")),
            label.to_string().bold(),
            "  ".into(),
        ];
        spans.extend(theme::shortcuts("[Esc] Back  ", dim));
        spans
    } else if group == Group::Service {
        Vec::new()
    } else {
        let mut spans = theme::shortcuts("[G] Group by  ", dim);
        for (index, label) in ["Remote", "Local", "Process", "Flow"]
            .into_iter()
            .enumerate()
        {
            spans.push(option_label(label, group as usize == index));
            spans.push("  ".into());
        }
        spans
    };
    let mut order = theme::shortcuts("[S] Sort ", dim);
    order.extend([sort.label().fg(theme::ACCENT), "  ".into()]);
    let inactive = if show_inactive { "Hide" } else { "Show" };
    let enter = if list.selected.is_some() {
        "Open"
    } else {
        "Select"
    };
    let others = theme::shortcuts(
        &format!("[/] Filter  [A] {inactive} inactive  [Enter] {enter}"),
        dim,
    );

    let mut lines: Vec<Line> = Vec::new();
    for group in [grouping, order, others].map(Line::from) {
        match lines.last_mut() {
            Some(line) if line.width() + group.width() <= width => line.extend(group),
            _ => lines.push(group),
        }
    }
    if list.editing_filter {
        let mut line = Line::from(vec![
            theme::section("FILTER  "),
            filter.clone().bold(),
            " ".reversed(),
            "  ".into(),
        ]);
        line.extend(theme::shortcuts("[Enter] Apply  [Esc] Clear", dim));
        lines.push(line);
    } else if !filter.is_empty() {
        let mut line = Line::from(vec![
            theme::section("FILTER  "),
            filter.clone().fg(theme::WARNING).bold(),
            "  ".into(),
        ]);
        line.extend(theme::shortcuts("[/] Edit  [Esc] Clear", dim));
        lines.push(line);
    }
    lines
}

pub(in crate::overview) fn render(
    frame: &mut Frame,
    area: Rect,
    sample: Option<&FlowSample>,
    list: &mut FlowList,
    owners_error: Option<&str>,
) {
    let mut controls = control_lines(list, area.width.into());
    if let Some(error) = owners_error {
        let error = format!("Processes unavailable: {error}");
        controls.extend(
            wrap(&error, area.width.into())
                .into_iter()
                .map(|line| Line::from(line.fg(theme::WARNING))),
        );
    }
    let [selector, body] = Layout::vertical([
        Constraint::Length(controls.len() as u16),
        Constraint::Min(0),
    ])
    .areas(area);
    frame.render_widget(Paragraph::new(controls), selector);

    let Some(sample) = sample else {
        frame.render_widget(
            Paragraph::new("Flow metrics unavailable").fg(theme::WARNING),
            body,
        );
        return;
    };
    let group = list.query.visible_group();
    let Some((label_width, metrics)) = columns(group, list.query.sort, body.width) else {
        frame.render_widget(
            Paragraph::new("Widen the terminal to show flows").fg(theme::WARNING),
            body,
        );
        return;
    };
    let rows = list.rows(sample);
    let heights: Vec<_> = rows
        .iter()
        .map(|row| label_height(row.label, label_width))
        .collect();
    let available = body.height.saturating_sub(1);
    let selected = list.locate(&rows);
    list.scroll_to(selected, &heights, available);

    let title = match group {
        Group::Remote => "  REMOTE",
        Group::Local => "  LOCAL",
        Group::Process => "  PROCESS",
        Group::Flow => "  FLOW",
        Group::Service => "  SERVICE",
    };
    let header = Row::new(
        std::iter::once(Line::raw(title)).chain(metrics.iter().map(|metric| {
            let title = Line::raw(metric.title(list.query.sort));
            match metric {
                Metric::Process => title,
                _ => title.right_aligned(),
            }
        })),
    )
    .fg(theme::ACCENT)
    .bold();
    let mut used = 0;
    let visible = rows
        .iter()
        .enumerate()
        .skip(list.offset)
        .take_while(|(index, _)| {
            used += heights[*index];
            used <= available
        })
        .map(|(index, row)| {
            table_row(row, sample, &metrics, label_width, selected == Some(index))
                .height(heights[index])
        });
    let widths = std::iter::once(STATE_WIDTH + label_width)
        .chain(metrics.iter().map(|metric| metric.width()))
        .map(Constraint::Length);
    frame.render_widget(Table::new(visible, widths).header(header), body);

    if rows.is_empty() && body.height > 1 {
        let message = Rect {
            y: body.y + 1,
            height: 1,
            ..body
        };
        let is_service = group == Group::Service;
        let text = if is_service && sample.services.is_empty() {
            "No services found"
        } else if is_service {
            "No services match the filter"
        } else if sample.entries.is_empty() {
            "No TCP or UDP flows yet"
        } else if !list.query.filter.is_empty() {
            "No flows match the filter"
        } else if list.query.opened.is_some() {
            "No visible flows here"
        } else {
            "All sampled flows are inactive"
        };
        frame.render_widget(Paragraph::new(text).dim(), message);
    }
}

fn table_row(
    row: &FlowRow,
    sample: &FlowSample,
    metrics: &[Metric],
    label_width: u16,
    highlighted: bool,
) -> Row<'static> {
    // Cell colors would leave gaps in the highlight of the selected row.
    let color = |color| {
        if highlighted {
            Style::new()
        } else {
            Style::new().fg(color)
        }
    };
    let mut label = label_text(row.label, label_width);
    for (index, line) in label.lines.iter_mut().enumerate() {
        let state = match index {
            0 => Span::styled(row.activity.symbol(), color(row.activity.color())),
            _ => " ".into(),
        };
        line.spans.splice(0..0, [state, " ".into()]);
    }
    let quiet = |style: Style| {
        if highlighted || row.activity == Activity::Active {
            style
        } else {
            style.dim()
        }
    };
    // A service is still available without traffic, so only its metrics are dim.
    let label_style = match row.label {
        Label::Service(_) => Style::new(),
        Label::Address(_) | Label::Process(_) | Label::Flow(_) => quiet(Style::new()),
    };
    let label = Cell::from(label).style(label_style);
    let cells = metrics
        .iter()
        .map(|metric| Cell::from(metric.cell(row, sample)).style(quiet(color(metric.color()))));
    let display = Row::new(std::iter::once(label).chain(cells));
    if highlighted {
        display.fg(theme::ACCENT).bold().reversed()
    } else {
        display
    }
}

fn label_height(label: Label, width: u16) -> u16 {
    match label {
        Label::Flow(key) if key.local.is_ipv6() || width < COMPACT_FLOW_WIDTH => 2,
        _ => 1,
    }
}

fn label_text(label: Label, width: u16) -> Text<'static> {
    let height = label_height(label, width);
    let width = usize::from(width);
    match label {
        Label::Address(_) | Label::Process(_) => shorten(&label.to_string(), width).into(),
        Label::Service(service) => cut(&service.to_string(), width).into(),
        Label::Flow(FlowKey {
            local,
            remote,
            protocol,
        }) => {
            let protocol = protocol_name(protocol);
            if height == 1 {
                let text = format!("{protocol} {local} ↔ {remote}");
                if text.chars().count() > width {
                    format!("{protocol} {local}↔{remote}").into()
                } else {
                    text.into()
                }
            } else {
                Text::from(vec![
                    Line::from(format!("{protocol} {}", endpoint(local, width, 4))),
                    Line::from(format!("  ↔ {}", endpoint(remote, width, 4))),
                ])
            }
        }
    }
}

/// Formats an address and its port after `used` columns. Only the address is shortened.
fn endpoint(address: SocketAddr, width: usize, used: usize) -> String {
    let SocketAddr::V6(v6) = address else {
        return address.to_string();
    };
    let port = v6.port().to_string();
    let width = width.saturating_sub(used + port.len() + 3);
    format!("[{}]:{port}", shorten(&v6.ip().to_string(), width))
}

/// Replaces the end with an ellipsis if the text is too long.
fn cut(text: &str, width: usize) -> String {
    if text.chars().count() <= width {
        return text.to_owned();
    }
    let kept = width.saturating_sub(1);
    text.chars().take(kept).chain(['…']).collect()
}

/// Replaces the middle with an ellipsis if the text is too long.
fn shorten(text: &str, width: usize) -> String {
    let characters: Vec<_> = text.chars().collect();
    if characters.len() <= width {
        return text.to_owned();
    }
    let kept = width.saturating_sub(1);
    let end = kept / 2;
    let (first, last) = (
        &characters[..kept - end],
        &characters[characters.len() - end..],
    );
    first.iter().chain(&['…']).chain(last).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sockets::Service;

    #[test]
    fn shows_the_longest_flow_on_one_line_in_80_columns() {
        let short = "TCP 10.0.0.1:1001 ↔ 192.0.2.1:443";
        let flow = |local: &str, remote: &str| {
            Label::Flow(FlowKey {
                local: local.parse().unwrap(),
                remote: remote.parse().unwrap(),
                protocol: 6,
            })
        };
        let text = |label| label_text(label, COMPACT_FLOW_WIDTH).to_string();
        assert_eq!(text(flow("10.0.0.1:1001", "192.0.2.1:443")), short);

        let longest = flow("255.255.255.255:65535", "255.255.255.255:65535");
        let compact = text(longest);
        assert_eq!(compact, "TCP 255.255.255.255:65535↔255.255.255.255:65535");
        assert_eq!(compact.chars().count(), usize::from(COMPACT_FLOW_WIDTH));
    }

    #[test]
    fn shortens_only_long_ipv6_addresses_and_keeps_the_port() {
        let flow = |local: &str| {
            Label::Flow(FlowKey {
                local: local.parse().unwrap(),
                remote: "[2001:db8::1]:443".parse().unwrap(),
                protocol: 6,
            })
        };
        let text = |label| label_text(label, COMPACT_FLOW_WIDTH).to_string();
        assert_eq!(
            text(flow("[2001:db8::2]:40000")),
            "TCP [2001:db8::2]:40000\n  ↔ [2001:db8::1]:443"
        );
        let long = text(flow("[2804:14c:65a1:4f2a:8d3c:1f2e:9b7a:c4d1]:52344"));
        let first = long.lines().next().unwrap();
        assert_eq!(first, "TCP [2804:14c:65a1:4f2…3c:1f2e:9b7a:c4d1]:52344");
        assert_eq!(first.chars().count(), usize::from(COMPACT_FLOW_WIDTH));
    }

    #[test]
    fn wraps_the_controls_without_cutting_them() {
        let mut list = FlowList::default();
        (0..3).for_each(|_| list.next_sort());
        for (width, rows) in [(110, 1), (80, 2), (50, 3)] {
            let lines = control_lines(&list, width);
            assert_eq!(lines.len(), rows);
            assert!(lines.iter().all(|line| line.width() <= width));
        }
    }

    #[test]
    fn adds_columns_as_the_terminal_grows() {
        let names = |group, sort, width| {
            columns(group, sort, width).map(|(label, metrics)| {
                let titles: Vec<_> = metrics.iter().map(|metric| metric.title(sort)).collect();
                (label, titles.join(" "))
            })
        };
        assert_eq!(names(Group::Flow, Sort::Incoming, 40), None);
        assert_eq!(
            names(Group::Flow, Sort::Incoming, 50),
            Some((28, "▼IN OUT".into()))
        );
        assert_eq!(
            names(Group::Flow, Sort::Incoming, 80),
            Some((51, "▼IN OUT SHARE".into()))
        );
        assert_eq!(
            names(Group::Flow, Sort::Incoming, 85),
            Some((47, "▼IN OUT SHARE ".into()))
        );
        assert_eq!(
            names(Group::Flow, Sort::Packets, 80),
            Some((49, "IN OUT ▼PPS".into()))
        );
        assert_eq!(
            names(Group::Remote, Sort::Incoming, 100),
            Some((47, "FLOWS ▼IN OUT PPS SHARE ".into()))
        );
        for (width, expected) in [
            (43, None),
            (46, Some((18, "FLOWS ▼IN OUT".into()))),
            (60, Some((24, "CLIENTS FLOWS ▼IN OUT".into()))),
            (80, Some((27, "CLIENTS FLOWS ▼IN OUT RTT RETRANS".into()))),
        ] {
            assert_eq!(names(Group::Service, Sort::Incoming, width), expected);
        }
        let (_, wide) = names(Group::Service, Sort::Incoming, 120).unwrap();
        assert_eq!(wide, "CLIENTS FLOWS ▼IN OUT PPS RTT RETRANS SHARE ");
    }

    #[test]
    fn keeps_the_port_and_name_of_a_long_service() {
        let label = Label::Service(Service {
            protocol: 6,
            port: 8080,
            process: Process::new(1234567, "docker-proxy"),
        });
        let text = |width| label_text(label, width).to_string();
        assert_eq!(text(27), "TCP :8080 docker-proxy (12…");
        assert_eq!(text(32), "TCP :8080 docker-proxy (1234567)");
    }

    #[test]
    fn draws_a_bar_in_eighths_of_a_column() {
        for (fraction, expected) in [(0.0, ""), (0.01, "▏"), (0.5, "████"), (1.0, "████████")]
        {
            assert_eq!(bar(fraction, 8), expected);
        }
    }
}
