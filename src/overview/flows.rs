use std::{
    borrow::Cow,
    cell::OnceCell,
    cmp::Reverse,
    collections::HashMap,
    net::{IpAddr, SocketAddr},
    rc::Rc,
    time::{Duration, Instant},
};

use anyhow::{Context, Result, ensure};
use nix::time::{ClockId, clock_gettime};
use ratatui::{
    Frame,
    layout::{Constraint, Layout, Rect},
    style::{Color, Style, Stylize},
    text::{Line, Text},
    widgets::{Cell, Paragraph, Row, Table},
};

use super::theme;
use crate::{
    bpf::types::skarn_flow_stats,
    firewall::{FlowCounters, FlowKey, TrafficStats, protocol_name},
    metrics::{TrafficRate, calculate_rate, counter_delta, packet_share},
};

#[derive(Clone, Copy, Default)]
enum Group {
    #[default]
    Source,
    Destination,
    Flow,
}

impl Group {
    fn next(self) -> Self {
        match self {
            Self::Source => Self::Destination,
            Self::Destination => Self::Flow,
            Self::Flow => Self::Source,
        }
    }
}

#[derive(Clone, Copy)]
pub(super) struct ActivityLimits {
    active: Duration,
    idle: Duration,
}

impl ActivityLimits {
    pub(super) fn new(active_secs: u64, idle_secs: u64) -> Result<Self> {
        ensure!(
            active_secs < idle_secs,
            "--flow-active-secs must be less than --flow-idle-secs"
        );
        Ok(Self {
            active: Duration::from_secs(active_secs),
            idle: Duration::from_secs(idle_secs),
        })
    }

    fn classify(self, now: Duration, last_seen: u64) -> Activity {
        let age = now.saturating_sub(Duration::from_nanos(last_seen));
        if age <= self.active {
            Activity::Active
        } else if age <= self.idle {
            Activity::Idle
        } else {
            Activity::Inactive
        }
    }
}

pub(super) fn monotonic_now() -> Result<Duration> {
    // bpf_ktime_get_ns() uses the same clock as CLOCK_MONOTONIC.
    let now = clock_gettime(ClockId::CLOCK_MONOTONIC).context("Failed to read the flow clock")?;
    Ok(Duration::new(now.tv_sec() as u64, now.tv_nsec() as u32))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum Activity {
    Inactive,
    Idle,
    Active,
}

impl Activity {
    pub(super) fn label(self) -> &'static str {
        match self {
            Self::Inactive => "INACTIVE",
            Self::Idle => "IDLE",
            Self::Active => "ACTIVE",
        }
    }

    pub(super) fn color(self) -> Color {
        match self {
            Self::Active => theme::GOOD,
            Self::Idle => theme::WARNING,
            Self::Inactive => Color::Reset,
        }
    }
}

pub(super) struct FlowCollector {
    previous: Option<FlowCounters>,
    total_packets: u64,
    sampled_at: Instant,
    activity: ActivityLimits,
}

impl FlowCollector {
    pub(super) fn new(started: Instant, activity: ActivityLimits) -> Self {
        Self {
            previous: Some(FlowCounters::new()),
            total_packets: 0,
            sampled_at: started,
            activity,
        }
    }

    pub(super) fn reset(
        &mut self,
        counters: Option<FlowCounters>,
        total_packets: u64,
        now: Instant,
        monotonic_now: Duration,
    ) -> Option<Rc<FlowSample>> {
        self.previous = None;
        self.sample(counters, total_packets, now, monotonic_now)
    }

    pub(super) fn sample(
        &mut self,
        counters: Option<FlowCounters>,
        total_packets: u64,
        now: Instant,
        monotonic_now: Duration,
    ) -> Option<Rc<FlowSample>> {
        let counters = counters?;
        let elapsed = now.duration_since(self.sampled_at);
        let mut tracked_packets = 0u64;
        let entries = counters
            .iter()
            .map(|(&key, current)| {
                let delta = self
                    .previous
                    .as_ref()
                    .map_or(TrafficStats::default(), |previous| {
                        // An evicted and reinserted key starts a new counter series.
                        let baseline = previous
                            .get(&key)
                            .filter(|old| old.first_seen == current.first_seen)
                            .map(|old| TrafficStats {
                                packets: old.packets,
                                bytes: old.bytes,
                            })
                            .unwrap_or_default();
                        counter_delta(
                            TrafficStats {
                                packets: current.packets,
                                bytes: current.bytes,
                            },
                            baseline,
                        )
                    });
                tracked_packets = tracked_packets.saturating_add(delta.packets);
                FlowEntry {
                    key,
                    counters: *current,
                    traffic: delta,
                    activity: self.activity.classify(monotonic_now, current.last_seen),
                }
            })
            .collect();
        // The flow and ingress maps can observe concurrent updates at different times.
        let interval_packets = total_packets
            .saturating_sub(self.total_packets)
            .max(tracked_packets);
        self.previous = Some(counters);
        self.total_packets = total_packets;
        self.sampled_at = now;
        Some(Rc::new(FlowSample {
            sampled_at: monotonic_now,
            elapsed,
            interval_packets,
            entries,
            ..FlowSample::default()
        }))
    }
}

#[derive(Default)]
pub(super) struct FlowSample {
    sampled_at: Duration,
    elapsed: Duration,
    interval_packets: u64,
    entries: Vec<FlowEntry>,
    rows: [[OnceCell<Vec<FlowRow>>; 3]; 2],
}

struct FlowEntry {
    key: FlowKey,
    counters: skarn_flow_stats,
    traffic: TrafficStats,
    activity: Activity,
}

#[derive(Clone, Copy)]
pub(super) struct FlowDetail {
    pub(super) key: FlowKey,
    pub(super) counters: skarn_flow_stats,
    pub(super) packets: u64,
    pub(super) rate: TrafficRate,
    pub(super) share: f64,
    pub(super) activity: Activity,
    /// Monotonic time of the sample, comparable with the counter timestamps.
    pub(super) sampled_at: Duration,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Label {
    Address(IpAddr),
    Flow(FlowKey),
}

#[derive(Clone, Copy)]
struct FlowRow {
    label: Label,
    count: usize,
    traffic: TrafficStats,
    activity: Activity,
}

impl FlowSample {
    pub(super) fn sampled_at(&self) -> Duration {
        self.sampled_at
    }

    pub(super) fn detail(&self, key: FlowKey) -> Option<FlowDetail> {
        let entry = self.entries.iter().find(|entry| entry.key == key)?;
        Some(FlowDetail {
            key,
            counters: entry.counters,
            packets: entry.traffic.packets,
            rate: calculate_rate(entry.traffic, self.elapsed),
            share: packet_share(entry.traffic.packets, self.interval_packets),
            activity: entry.activity,
            sampled_at: self.sampled_at,
        })
    }

    fn rows(&self, group: Group, show_inactive: bool) -> &[FlowRow] {
        self.rows[usize::from(show_inactive)][group as usize].get_or_init(|| {
            let entries = self
                .entries
                .iter()
                .filter(|entry| show_inactive || entry.activity != Activity::Inactive);
            let mut rows = match group {
                Group::Flow => entries
                    .map(|entry| FlowRow {
                        label: Label::Flow(entry.key),
                        count: 1,
                        traffic: entry.traffic,
                        activity: entry.activity,
                    })
                    .collect::<Vec<_>>(),
                Group::Source | Group::Destination => {
                    let mut groups = HashMap::<IpAddr, FlowRow>::new();
                    for entry in entries {
                        let ip = match group {
                            Group::Source => entry.key.source.ip(),
                            _ => entry.key.destination.ip(),
                        };
                        let row = groups.entry(ip).or_insert(FlowRow {
                            label: Label::Address(ip),
                            count: 0,
                            traffic: TrafficStats::default(),
                            activity: entry.activity,
                        });
                        row.count += 1;
                        row.traffic.bytes = row.traffic.bytes.saturating_add(entry.traffic.bytes);
                        row.traffic.packets =
                            row.traffic.packets.saturating_add(entry.traffic.packets);
                        row.activity = row.activity.max(entry.activity);
                    }
                    groups.into_values().collect()
                }
            };
            rows.sort_unstable_by_key(|row| {
                (
                    Reverse(row.traffic.bytes),
                    Reverse(row.traffic.packets),
                    row.label,
                )
            });
            rows
        })
    }
}

/// The selection follows the flow or address, not its row, because every sample reorders the list.
#[derive(Default)]
pub(super) struct FlowList {
    group: Group,
    /// Limits the list to the flows of an address opened from the current group.
    address: Option<IpAddr>,
    show_inactive: bool,
    selected: Option<Label>,
    /// Last row of the selection. Its new occupant is selected if the entry disappears.
    position: usize,
    offset: usize,
}

impl FlowList {
    pub(super) fn next_group(&mut self) {
        self.group = self.group.next();
        self.address = None;
        self.selected = None;
    }

    /// Returns from the flows of an address to the grouped list.
    pub(super) fn close_address(&mut self) -> bool {
        let Some(ip) = self.address.take() else {
            return false;
        };
        self.selected = Some(Label::Address(ip));
        true
    }

    fn visible_group(&self) -> Group {
        match self.address {
            Some(_) => Group::Flow,
            None => self.group,
        }
    }

    fn rows<'a>(&self, sample: &'a FlowSample) -> Cow<'a, [FlowRow]> {
        let rows = sample.rows(self.visible_group(), self.show_inactive);
        let Some(ip) = self.address else {
            return Cow::Borrowed(rows);
        };
        rows.iter()
            .filter(|row| match (row.label, self.group) {
                (Label::Flow(key), Group::Destination) => key.destination.ip() == ip,
                (Label::Flow(key), _) => key.source.ip() == ip,
                (Label::Address(_), _) => false,
            })
            .copied()
            .collect()
    }

    pub(super) fn toggle_inactive(&mut self) {
        self.show_inactive = !self.show_inactive;
    }

    /// Moving up from the first row clears the selection and returns to the top.
    pub(super) fn select_previous(&mut self, sample: &FlowSample) {
        let rows = self.rows(sample);
        let row = self.locate(&rows).and_then(|row| row.checked_sub(1));
        self.select(&rows, row);
    }

    pub(super) fn select_next(&mut self, sample: &FlowSample) {
        let rows = self.rows(sample);
        let row = self
            .locate(&rows)
            .map_or(0, |row| (row + 1).min(rows.len() - 1));
        self.select(&rows, Some(row));
    }

    /// Returns the flow to inspect, or lists the flows of the selected address.
    /// Without a selection, selects the first row instead.
    pub(super) fn enter(&mut self, sample: &FlowSample) -> Option<FlowKey> {
        let rows = self.rows(sample);
        let Some(row) = self.locate(&rows) else {
            self.select(&rows, Some(0));
            return None;
        };
        match rows[row].label {
            Label::Flow(key) => Some(key),
            Label::Address(ip) => {
                self.address = Some(ip);
                self.selected = None;
                None
            }
        }
    }

    fn select(&mut self, rows: &[FlowRow], row: Option<usize>) {
        self.position = row.unwrap_or(0);
        self.selected = row.and_then(|row| rows.get(row)).map(|row| row.label);
    }

    fn locate(&mut self, rows: &[FlowRow]) -> Option<usize> {
        let selected = self.selected?;
        let last = rows.len().checked_sub(1)?;
        let row = rows
            .iter()
            .position(|row| row.label == selected)
            .unwrap_or(self.position.min(last));
        self.select(rows, Some(row));
        Some(row)
    }

    /// Scrolls as little as possible to show the selection, without blank space at the end.
    fn scroll_to(&mut self, selected: Option<usize>, heights: &[u16], available: u16) {
        // First row to draw so that `last` is the bottom one.
        let first_above = |last: usize| {
            let mut used = heights[last];
            (0..last)
                .rev()
                .take_while(|&row| {
                    used += heights[row];
                    used <= available
                })
                .last()
                .unwrap_or(last)
        };
        self.offset = match selected {
            Some(row) => self
                .offset
                .min(first_above(heights.len() - 1))
                .clamp(first_above(row), row),
            None => 0,
        };
    }
}

/// Longest `TCP address:port→address:port`, which fits beside the metrics in 80 columns.
const COMPACT_FLOW_WIDTH: u16 = 47;

pub(super) fn render(
    frame: &mut Frame,
    area: Rect,
    sample: Option<&FlowSample>,
    list: &mut FlowList,
) {
    let group = list.visible_group();
    let spans = if let Some(ip) = list.address {
        let title = match list.group {
            Group::Destination => "DESTINATION",
            _ => "SOURCE",
        };
        let mut spans = vec![
            theme::section(format!("{title} ")),
            ip.to_string().bold(),
            "  ".into(),
        ];
        spans.extend(theme::shortcuts("[Esc] Back  ", Style::new().dim()));
        spans
    } else {
        let mut spans = theme::shortcuts("[G] Group by  ", Style::new().dim());
        for (index, label) in ["Source", "Destination", "Flow"].into_iter().enumerate() {
            spans.push(super::option_label(label, group as usize == index));
            spans.push("  ".into());
        }
        spans
    };
    let toggle = if list.show_inactive {
        "[A] Hide inactive"
    } else {
        "[A] Show inactive"
    };
    let enter = if list.selected.is_some() {
        "[Enter] Open"
    } else {
        "[Enter] Select"
    };
    let toggle = Line::from(theme::shortcuts(
        &format!("{toggle}  {enter}"),
        Style::new().dim(),
    ));
    let mut grouping = Line::from(spans);
    let controls = if grouping.width() + toggle.width() <= usize::from(area.width) {
        grouping.spans.extend(toggle.spans);
        vec![grouping]
    } else {
        vec![grouping, toggle]
    };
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
    // Every row is a single flow in the Flow group, so a count would always be 1.
    let count_column = !matches!(group, Group::Flow);
    let widths = count_column
        .then_some(5)
        .into_iter()
        .chain(match (count_column, body.width) {
            (true, 82..) | (false, 86..) => [9, 10, 6],
            // Leaves room for a full IPv6 address.
            (true, 80..) => [8, 9, 6],
            _ => [7, 8, 6],
        });
    let (title, minimum) = match group {
        Group::Source => ("SOURCE", 15),
        Group::Destination => ("DESTINATION", 15),
        Group::Flow => ("FLOW", 25),
    };
    let mut label_width = body
        .width
        .saturating_sub(widths.clone().map(|width| width + 1).sum());
    let state_column = label_width >= minimum + 9;
    if state_column {
        label_width -= 9;
    }
    if label_width < minimum {
        frame.render_widget(
            Paragraph::new("Widen the terminal to show flows").fg(theme::WARNING),
            body,
        );
        return;
    }
    let rows = list.rows(sample);
    let heights: Vec<_> = rows
        .iter()
        .map(|row| label_height(row.label, label_width) + u16::from(!state_column))
        .collect();
    let available = body.height.saturating_sub(1);
    let selected = list.locate(&rows);
    list.scroll_to(selected, &heights, available);
    let mut used = 0;
    let header = Row::new(
        std::iter::once(Cell::from(title))
            .chain(count_column.then(|| right("FLOWS")))
            .chain([right("Mbps"), right("PPS"), right("SHARE")])
            .chain(state_column.then(|| right("STATE"))),
    )
    .fg(theme::ACCENT)
    .bold();
    let table = Table::new(
        rows.iter()
            .enumerate()
            .skip(list.offset)
            .take_while(|(index, _)| {
                used += heights[*index];
                used <= available
            })
            .map(|(index, row)| {
                let traffic = calculate_rate(row.traffic, sample.elapsed);
                let share = packet_share(row.traffic.packets, sample.interval_packets);
                // Cell colors would leave gaps in the highlight of the selected row.
                let highlighted = selected == Some(index);
                let color = |cell: Cell<'static>, color| {
                    if highlighted { cell } else { cell.fg(color) }
                };
                let state = || {
                    let style = if highlighted {
                        Style::new()
                    } else {
                        Style::new().fg(row.activity.color())
                    };
                    Line::styled(row.activity.label(), style)
                };
                let mut label = label_text(row.label, label_width);
                if !state_column {
                    label.lines.push(state());
                }
                let display = Row::new(
                    std::iter::once(Cell::from(label))
                        .chain(count_column.then(|| right(row.count.to_string())))
                        .chain([
                            color(right(format!("{:.2}", traffic.mbps)), theme::BANDWIDTH),
                            color(right(format!("{:.0}", traffic.pps)), theme::PACKETS),
                            right(format!("{share:.1}%")),
                        ])
                        .chain(state_column.then(|| Cell::from(state().right_aligned()))),
                )
                .height(heights[index]);
                if highlighted {
                    display.fg(theme::ACCENT).bold().reversed()
                } else if row.activity == Activity::Active {
                    display
                } else {
                    display.dim()
                }
            }),
        std::iter::once(label_width)
            .chain(widths)
            .chain(state_column.then_some(8))
            .map(Constraint::Length),
    )
    .header(header);
    frame.render_widget(table, body);

    if rows.is_empty() && body.height > 1 {
        let message = Rect {
            y: body.y + 1,
            height: 1,
            ..body
        };
        let text = if sample.entries.is_empty() {
            "No TCP or UDP flows yet"
        } else if list.address.is_some() {
            "No visible flows for this address"
        } else {
            "All sampled flows are inactive"
        };
        frame.render_widget(Paragraph::new(text).dim(), message);
    }
}

fn label_height(label: Label, width: u16) -> u16 {
    match label {
        Label::Flow(key) if key.source.is_ipv6() || width < COMPACT_FLOW_WIDTH => 2,
        _ => 1,
    }
}

fn label_text(label: Label, width: u16) -> Text<'static> {
    let height = label_height(label, width);
    let width = usize::from(width);
    match label {
        Label::Address(ip) => shorten(&ip.to_string(), width).into(),
        Label::Flow(FlowKey {
            source,
            destination,
            protocol,
        }) => {
            let protocol = protocol_name(protocol);
            if height == 1 {
                let text = format!("{protocol} {source} → {destination}");
                if text.chars().count() > width {
                    format!("{protocol} {source}→{destination}").into()
                } else {
                    text.into()
                }
            } else {
                Text::from(vec![
                    Line::from(format!("{protocol} {}", endpoint(source, width, 4))),
                    Line::from(format!("  → {}", endpoint(destination, width, 4))),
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

fn right(value: impl Into<String>) -> Cell<'static> {
    Cell::from(Line::raw(value.into()).right_aligned())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(source: u8, port: u16, destination: u8, protocol: u8) -> FlowKey {
        FlowKey {
            source: SocketAddr::from(([192, 0, 2, source], port)),
            destination: SocketAddr::from(([198, 51, 100, destination], 443)),
            protocol,
        }
    }

    fn counters(first_seen: u64, packets: u64, bytes: u64) -> skarn_flow_stats {
        skarn_flow_stats {
            packets,
            bytes,
            first_seen,
            last_seen: first_seen,
        }
    }

    #[test]
    fn groups_interval_deltas_and_keeps_the_full_ingress_as_the_share_base() {
        let started = Instant::now();
        let mut collector = FlowCollector::new(started, ActivityLimits::new(5, 30).unwrap());
        let first = key(1, 2000, 1, 6);
        let recreated = key(1, 3000, 2, 17);
        let new = key(2, 2000, 1, 6);
        let evicted = key(3, 2000, 3, 6);
        collector.sample(
            Some(
                [
                    (first, counters(1, 10, 20)),
                    (recreated, counters(2, 50, 500)),
                    (evicted, counters(3, 4, 400)),
                ]
                .into(),
            ),
            80,
            started + Duration::from_secs(1),
            Duration::from_secs(1),
        );
        let sample = collector
            .sample(
                Some(
                    [
                        (first, counters(1, 14, 250_020)),
                        (recreated, counters(4, 2, 125_000)),
                        (new, counters(5, 1, 50_000)),
                    ]
                    .into(),
                ),
                100,
                started + Duration::from_secs(3),
                Duration::from_secs(3),
            )
            .unwrap();

        let sources = sample.rows(Group::Source, false);
        assert_eq!(sources.len(), 2);
        assert!(sources[0].label == Label::Address(first.source.ip()));
        assert_eq!(
            (
                sources[0].count,
                sources[0].traffic.packets,
                sources[0].traffic.bytes
            ),
            (2, 6, 375_000)
        );
        let rate = calculate_rate(sources[0].traffic, sample.elapsed);
        assert_eq!((rate.mbps, rate.pps), (1.5, 3.0));
        assert_eq!(
            packet_share(sources[0].traffic.packets, sample.interval_packets),
            30.0
        );

        let destinations = sample.rows(Group::Destination, false);
        assert!(destinations[0].label == Label::Address(first.destination.ip()));
        assert_eq!(
            (destinations[0].count, destinations[0].traffic.packets),
            (2, 5)
        );
        let flows = sample.rows(Group::Flow, false);
        assert_eq!(flows.len(), 3);
        assert!(flows[1].label == Label::Flow(recreated));
        assert_eq!((flows[1].count, flows[1].traffic.packets), (1, 2));
    }

    #[test]
    fn measures_over_a_missing_sample_and_resets_against_live_counters() {
        let started = Instant::now();
        let mut collector = FlowCollector::new(started, ActivityLimits::new(5, 30).unwrap());
        let key = key(1, 2000, 1, 6);
        let input = |packets| Some([(key, counters(1, packets, packets * 100))].into());
        assert!(
            collector
                .sample(
                    None,
                    10,
                    started + Duration::from_secs(1),
                    Duration::from_secs(1)
                )
                .is_none()
        );
        let sample = collector
            .sample(
                input(10),
                40,
                started + Duration::from_secs(2),
                Duration::from_secs(2),
            )
            .unwrap();
        assert_eq!(sample.elapsed, Duration::from_secs(2));
        assert_eq!(sample.interval_packets, 40);
        let sample = collector
            .reset(
                input(12),
                45,
                started + Duration::from_secs(3),
                Duration::from_secs(3),
            )
            .unwrap();
        assert_eq!(sample.rows(Group::Source, false)[0].count, 1);
        assert_eq!(sample.rows(Group::Source, false)[0].traffic.packets, 0);
        let sample = collector
            .sample(
                input(13),
                50,
                started + Duration::from_secs(4),
                Duration::from_secs(4),
            )
            .unwrap();
        assert_eq!(sample.rows(Group::Source, false)[0].traffic.packets, 1);
        assert_eq!(sample.interval_packets, 5);
    }

    #[test]
    fn hides_inactive_entries_before_grouping_and_keeps_the_most_recent_state() {
        let started = Instant::now();
        let limits = ActivityLimits::new(5, 30).unwrap();
        let mut collector = FlowCollector::new(started, limits);
        let active = key(1, 2000, 1, 6);
        let idle = key(1, 3000, 1, 6);
        let inactive = key(1, 4000, 1, 17);
        let inactive_only = key(2, 2000, 2, 6);
        let idle_only = key(3, 2000, 3, 6);
        let at = |seconds| Duration::from_secs(seconds).as_nanos() as u64;
        let snapshot = [
            (active, counters(at(95), 10, 1_000)),
            (idle, counters(at(70), 5, 500)),
            (inactive, counters(at(70) - 1, 3, 300)),
            (inactive_only, counters(at(60), 1, 100)),
            (idle_only, counters(at(95) - 1, 1, 100)),
        ];

        let sample = collector
            .sample(
                Some(snapshot.into()),
                25,
                started + Duration::from_secs(1),
                Duration::from_secs(100),
            )
            .unwrap();
        for group in [Group::Source, Group::Destination] {
            let visible = sample.rows(group, false);
            assert_eq!(visible.len(), 2);
            assert_eq!(
                (
                    visible[0].count,
                    visible[0].activity,
                    visible[0].traffic.packets
                ),
                (2, Activity::Active, 15)
            );
            assert_eq!(visible[1].activity, Activity::Idle);
            let all = sample.rows(group, true);
            assert_eq!(all.len(), 3);
            assert_eq!(
                (all[0].count, all[0].activity, all[0].traffic.packets),
                (3, Activity::Active, 18)
            );
            assert!(all.iter().any(|row| row.activity == Activity::Inactive));
        }
        assert_eq!(sample.rows(Group::Flow, false).len(), 3);
        assert_eq!(sample.rows(Group::Flow, true).len(), 5);
        assert_eq!(sample.interval_packets, 25);

        let sample = collector
            .sample(
                Some(snapshot.into()),
                25,
                started + Duration::from_secs(27),
                Duration::from_secs(126),
            )
            .unwrap();
        assert!(sample.rows(Group::Flow, false).is_empty());
        let all = sample.rows(Group::Flow, true);
        assert_eq!(all.len(), 5);
        assert!(
            all.iter()
                .all(|row| row.activity == Activity::Inactive && row.traffic.packets == 0)
        );
    }

    #[test]
    fn scrolls_to_the_selection_and_fills_the_list_after_it_shrinks() {
        let mut list = FlowList::default();
        let mut offset = |selected, heights: &[u16], available| {
            list.scroll_to(selected, heights, available);
            list.offset
        };
        let rows = [1; 10];
        assert_eq!(offset(Some(9), &rows, 4), 6);
        assert_eq!(offset(Some(7), &rows, 4), 6);
        assert_eq!(offset(Some(2), &rows, 4), 2);
        assert_eq!(offset(Some(9), &rows, 4), 6);
        assert_eq!(offset(Some(4), &rows[..5], 4), 1);
        assert_eq!(offset(Some(1), &rows[..5], 0), 1);
        assert_eq!(offset(None, &rows, 4), 0);

        // IPv6 flows take two lines and IPv4 flows take one.
        let mixed = [2, 1, 2, 2, 1];
        assert_eq!(offset(Some(3), &mixed, 5), 1);
        assert_eq!(offset(Some(4), &mixed, 5), 2);
        assert_eq!(offset(Some(0), &mixed, 5), 0);
    }

    #[test]
    fn shows_the_longest_flow_on_one_line_in_80_columns() {
        let short = "TCP 10.0.0.1:1001 → 192.0.2.1:443";
        let flow = |source: &str, destination: &str| {
            Label::Flow(FlowKey {
                source: source.parse().unwrap(),
                destination: destination.parse().unwrap(),
                protocol: 6,
            })
        };
        let text = |label| label_text(label, COMPACT_FLOW_WIDTH).to_string();
        assert_eq!(text(flow("10.0.0.1:1001", "192.0.2.1:443")), short);

        let longest = flow("255.255.255.255:65535", "255.255.255.255:65535");
        let compact = text(longest);
        assert_eq!(compact, "TCP 255.255.255.255:65535→255.255.255.255:65535");
        assert_eq!(compact.chars().count(), usize::from(COMPACT_FLOW_WIDTH));
    }

    #[test]
    fn shortens_only_long_ipv6_addresses_and_keeps_the_port() {
        let flow = |source: &str| {
            Label::Flow(FlowKey {
                source: source.parse().unwrap(),
                destination: "[2001:db8::1]:443".parse().unwrap(),
                protocol: 6,
            })
        };
        let text = |label| label_text(label, COMPACT_FLOW_WIDTH).to_string();
        assert_eq!(
            text(flow("[2001:db8::2]:40000")),
            "TCP [2001:db8::2]:40000\n  → [2001:db8::1]:443"
        );
        let long = text(flow("[2804:14c:65a1:4f2a:8d3c:1f2e:9b7a:c4d1]:52344"));
        let first = long.lines().next().unwrap();
        assert_eq!(first, "TCP [2804:14c:65a1:4f2…3c:1f2e:9b7a:c4d1]:52344");
        assert_eq!(first.chars().count(), usize::from(COMPACT_FLOW_WIDTH));
    }
}
