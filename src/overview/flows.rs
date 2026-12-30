mod table;

use std::{
    cell::RefCell,
    cmp::Reverse,
    collections::HashMap,
    net::IpAddr,
    rc::Rc,
    time::{Duration, Instant},
};

use anyhow::{Context, Result, ensure};
use nix::time::{ClockId, clock_gettime};
use ratatui::style::Color;

pub(super) use self::table::render;
use super::theme;
use crate::{
    bpf::types::skarn_flow_stats,
    metrics::{TrafficRate, calculate_rate, counter_delta, percentage},
    monitor::{Direction, Directional, FlowCounters, FlowKey, TrafficStats, protocol_name},
};

#[derive(Clone, Copy, Default, PartialEq, Eq)]
enum Group {
    #[default]
    Remote,
    Local,
    Flow,
}

impl Group {
    fn next(self) -> Self {
        match self {
            Self::Remote => Self::Local,
            Self::Local => Self::Flow,
            Self::Flow => Self::Remote,
        }
    }
}

/// What the list is ordered by, from the highest value.
#[derive(Clone, Copy, Default, PartialEq, Eq)]
enum Sort {
    #[default]
    Bandwidth,
    Incoming,
    Outgoing,
    Packets,
}

impl Sort {
    fn next(self) -> Self {
        match self {
            Self::Bandwidth => Self::Incoming,
            Self::Incoming => Self::Outgoing,
            Self::Outgoing => Self::Packets,
            Self::Packets => Self::Bandwidth,
        }
    }

    fn label(self) -> &'static str {
        match self {
            Self::Bandwidth => "In+Out",
            Self::Incoming => "In",
            Self::Outgoing => "Out",
            Self::Packets => "Packets",
        }
    }

    /// The value to compare, and another one for rows where it is equal.
    fn key(self, traffic: Directional<TrafficStats>) -> (u64, u64) {
        let total = traffic.total();
        match self {
            Self::Bandwidth => (total.bytes, total.packets),
            Self::Incoming => (traffic.ingress.bytes, total.bytes),
            Self::Outgoing => (traffic.egress.bytes, total.bytes),
            Self::Packets => (total.packets, total.bytes),
        }
    }
}

/// Selects, groups and orders the rows of a sample.
#[derive(Clone, Default, PartialEq, Eq)]
struct Query {
    group: Group,
    /// Limits the list to the flows of an address opened from the current group.
    address: Option<IpAddr>,
    show_inactive: bool,
    sort: Sort,
    /// Words that a flow must contain, such as `tcp :443`.
    filter: String,
}

impl Query {
    fn visible_group(&self) -> Group {
        match self.address {
            Some(_) => Group::Flow,
            None => self.group,
        }
    }

    /// The end of a flow that the current group is about.
    fn end(&self, key: FlowKey) -> IpAddr {
        match self.group {
            Group::Local => key.local.ip(),
            _ => key.remote.ip(),
        }
    }

    fn matches(&self, entry: &FlowEntry, words: &[String]) -> bool {
        if !self.show_inactive && entry.activity == Activity::Inactive
            || self.address.is_some_and(|ip| self.end(entry.key) != ip)
        {
            return false;
        }
        if words.is_empty() {
            return true;
        }
        let FlowKey {
            local,
            remote,
            protocol,
        } = entry.key;
        let text = format!("{} {local} {remote}", protocol_name(protocol)).to_lowercase();
        words.iter().all(|word| text.contains(word))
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

    /// The shape also tells the states apart without color.
    fn symbol(self) -> &'static str {
        match self {
            Self::Active => "●",
            Self::Idle => "◐",
            Self::Inactive => "○",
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
    total_bytes: u64,
    sampled_at: Instant,
    activity: ActivityLimits,
}

impl FlowCollector {
    pub(super) fn new(started: Instant, activity: ActivityLimits) -> Self {
        Self {
            previous: Some(FlowCounters::new()),
            total_bytes: 0,
            sampled_at: started,
            activity,
        }
    }

    pub(super) fn reset(
        &mut self,
        counters: Option<FlowCounters>,
        total_bytes: u64,
        now: Instant,
        monotonic_now: Duration,
    ) -> Option<Rc<FlowSample>> {
        self.previous = None;
        self.sample(counters, total_bytes, now, monotonic_now)
    }

    pub(super) fn sample(
        &mut self,
        counters: Option<FlowCounters>,
        total_bytes: u64,
        now: Instant,
        monotonic_now: Duration,
    ) -> Option<Rc<FlowSample>> {
        let counters = counters?;
        let elapsed = now.duration_since(self.sampled_at);
        let mut tracked_bytes = 0u64;
        let entries = counters
            .iter()
            .map(|(&key, current)| {
                let traffic = match &self.previous {
                    Some(previous) => {
                        // An evicted and reinserted key starts a new counter series.
                        let baseline = previous
                            .get(&key)
                            .filter(|old| old.first_seen == current.first_seen)
                            .copied()
                            .unwrap_or_default();
                        Directional {
                            ingress: counter_delta(current.ingress, baseline.ingress),
                            egress: counter_delta(current.egress, baseline.egress),
                        }
                    }
                    None => Directional::default(),
                };
                tracked_bytes = tracked_bytes.saturating_add(traffic.total().bytes);
                FlowEntry {
                    key,
                    counters: *current,
                    traffic,
                    activity: self.activity.classify(monotonic_now, current.last_seen),
                }
            })
            .collect();
        // The flow and interface maps can observe concurrent updates at different times.
        let interval_bytes = total_bytes
            .saturating_sub(self.total_bytes)
            .max(tracked_bytes);
        self.previous = Some(counters);
        self.total_bytes = total_bytes;
        self.sampled_at = now;
        Some(Rc::new(FlowSample {
            sampled_at: monotonic_now,
            elapsed,
            interval_bytes,
            entries,
            ..FlowSample::default()
        }))
    }
}

#[derive(Default)]
pub(super) struct FlowSample {
    sampled_at: Duration,
    elapsed: Duration,
    interval_bytes: u64,
    entries: Vec<FlowEntry>,
    /// The rows of the last query, which is repeated on every draw and key.
    rows: RefCell<Option<(Query, Rc<[FlowRow]>)>>,
}

struct FlowEntry {
    key: FlowKey,
    counters: skarn_flow_stats,
    traffic: Directional<TrafficStats>,
    activity: Activity,
}

#[derive(Clone, Copy)]
pub(super) struct FlowDetail {
    pub(super) key: FlowKey,
    pub(super) counters: skarn_flow_stats,
    pub(super) packets: Directional<u64>,
    pub(super) rate: Directional<TrafficRate>,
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
    traffic: Directional<TrafficStats>,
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
            packets: Directional::from_fn(|direction| entry.traffic[direction].packets),
            rate: Directional::from_fn(|direction| {
                calculate_rate(entry.traffic[direction], self.elapsed)
            }),
            share: percentage(entry.traffic.total().bytes, self.interval_bytes),
            activity: entry.activity,
            sampled_at: self.sampled_at,
        })
    }

    fn rows(&self, query: &Query) -> Rc<[FlowRow]> {
        if let Some((cached, rows)) = &*self.rows.borrow()
            && cached == query
        {
            return Rc::clone(rows);
        }
        let rows = self.collect_rows(query);
        *self.rows.borrow_mut() = Some((query.clone(), Rc::clone(&rows)));
        rows
    }

    fn collect_rows(&self, query: &Query) -> Rc<[FlowRow]> {
        let words: Vec<_> = query
            .filter
            .split_whitespace()
            .map(str::to_lowercase)
            .collect();
        let entries = self
            .entries
            .iter()
            .filter(|entry| query.matches(entry, &words));
        let mut rows: Vec<_> = match query.visible_group() {
            Group::Flow => entries
                .map(|entry| FlowRow {
                    label: Label::Flow(entry.key),
                    count: 1,
                    traffic: entry.traffic,
                    activity: entry.activity,
                })
                .collect(),
            Group::Remote | Group::Local => {
                let mut groups = HashMap::<IpAddr, FlowRow>::new();
                for entry in entries {
                    let ip = query.end(entry.key);
                    let row = groups.entry(ip).or_insert(FlowRow {
                        label: Label::Address(ip),
                        count: 0,
                        traffic: Directional::default(),
                        activity: entry.activity,
                    });
                    row.count += 1;
                    for direction in Direction::BOTH {
                        let (total, traffic) =
                            (&mut row.traffic[direction], entry.traffic[direction]);
                        total.bytes = total.bytes.saturating_add(traffic.bytes);
                        total.packets = total.packets.saturating_add(traffic.packets);
                    }
                    row.activity = row.activity.max(entry.activity);
                }
                groups.into_values().collect()
            }
        };
        rows.sort_unstable_by_key(|row| (Reverse(query.sort.key(row.traffic)), row.label));
        rows.into()
    }
}

/// The selection follows the flow or address, not its row, because every sample reorders the list.
#[derive(Default)]
pub(super) struct FlowList {
    query: Query,
    editing_filter: bool,
    selected: Option<Label>,
    /// Last row of the selection. Its new occupant is selected if the entry disappears.
    position: usize,
    offset: usize,
}

impl FlowList {
    pub(super) fn next_group(&mut self) {
        self.query.group = self.query.group.next();
        self.query.address = None;
        self.selected = None;
    }

    pub(super) fn next_sort(&mut self) {
        self.query.sort = self.query.sort.next();
    }

    pub(super) fn address(&self) -> Option<IpAddr> {
        self.query.address
    }

    /// Returns from the flows of an address to the grouped list.
    pub(super) fn close_address(&mut self) -> bool {
        let Some(ip) = self.query.address.take() else {
            return false;
        };
        self.selected = Some(Label::Address(ip));
        true
    }

    pub(super) fn editing_filter(&self) -> bool {
        self.editing_filter
    }

    pub(super) fn edit_filter(&mut self) {
        self.editing_filter = true;
    }

    /// Keeps the filter and gives the keys back to the list.
    pub(super) fn apply_filter(&mut self) {
        self.editing_filter = false;
    }

    /// The list follows the filter while it is typed.
    pub(super) fn type_filter(&mut self, character: char) {
        self.query.filter.push(character);
        self.selected = None;
    }

    pub(super) fn erase_filter(&mut self) {
        self.query.filter.pop();
        self.selected = None;
    }

    /// Returns false if there was no filter to remove.
    pub(super) fn clear_filter(&mut self) -> bool {
        let editing = std::mem::take(&mut self.editing_filter);
        editing | !std::mem::take(&mut self.query.filter).is_empty()
    }

    fn rows(&self, sample: &FlowSample) -> Rc<[FlowRow]> {
        sample.rows(&self.query)
    }

    pub(super) fn toggle_inactive(&mut self) {
        self.query.show_inactive = !self.query.show_inactive;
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
                self.query.address = Some(ip);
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

#[cfg(test)]
mod tests {
    use std::net::SocketAddr;

    use super::*;

    fn key(remote: u8, port: u16, local: u8, protocol: u8) -> FlowKey {
        FlowKey {
            local: SocketAddr::from(([198, 51, 100, local], 443)),
            remote: SocketAddr::from(([192, 0, 2, remote], port)),
            protocol,
        }
    }

    fn counters(first_seen: u64, packets: u64, bytes: u64) -> skarn_flow_stats {
        skarn_flow_stats {
            ingress: TrafficStats { packets, bytes },
            egress: TrafficStats::default(),
            first_seen,
            last_seen: first_seen,
        }
    }

    fn rows(sample: &FlowSample, group: Group, show_inactive: bool) -> Rc<[FlowRow]> {
        sample.rows(&Query {
            group,
            show_inactive,
            ..Query::default()
        })
    }

    #[test]
    fn groups_interval_deltas_and_keeps_the_full_traffic_as_the_share_base() {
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
            1_000,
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
                1_251_000,
                started + Duration::from_secs(3),
                Duration::from_secs(3),
            )
            .unwrap();

        let remotes = rows(&sample, Group::Remote, false);
        assert_eq!(remotes.len(), 2);
        assert!(remotes[0].label == Label::Address(first.remote.ip()));
        assert_eq!(
            (
                remotes[0].count,
                remotes[0].traffic.total().packets,
                remotes[0].traffic.total().bytes
            ),
            (2, 6, 375_000)
        );
        let rate = calculate_rate(remotes[0].traffic.total(), sample.elapsed);
        assert_eq!((rate.mbps, rate.pps), (1.5, 3.0));
        assert_eq!(
            percentage(remotes[0].traffic.total().bytes, sample.interval_bytes),
            30.0
        );

        let locals = rows(&sample, Group::Local, false);
        assert!(locals[0].label == Label::Address(first.local.ip()));
        assert_eq!((locals[0].count, locals[0].traffic.total().packets), (2, 5));
        let flows = rows(&sample, Group::Flow, false);
        assert_eq!(flows.len(), 3);
        assert!(flows[1].label == Label::Flow(recreated));
        assert_eq!((flows[1].count, flows[1].traffic.total().packets), (1, 2));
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
                    1_000,
                    started + Duration::from_secs(1),
                    Duration::from_secs(1)
                )
                .is_none()
        );
        let sample = collector
            .sample(
                input(10),
                4_000,
                started + Duration::from_secs(2),
                Duration::from_secs(2),
            )
            .unwrap();
        assert_eq!(sample.elapsed, Duration::from_secs(2));
        assert_eq!(sample.interval_bytes, 4_000);
        let sample = collector
            .reset(
                input(12),
                4_500,
                started + Duration::from_secs(3),
                Duration::from_secs(3),
            )
            .unwrap();
        assert_eq!(rows(&sample, Group::Remote, false)[0].count, 1);
        assert_eq!(
            rows(&sample, Group::Remote, false)[0]
                .traffic
                .total()
                .packets,
            0
        );
        let sample = collector
            .sample(
                input(13),
                5_000,
                started + Duration::from_secs(4),
                Duration::from_secs(4),
            )
            .unwrap();
        assert_eq!(
            rows(&sample, Group::Remote, false)[0]
                .traffic
                .total()
                .packets,
            1
        );
        assert_eq!(sample.interval_bytes, 500);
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
                2_500,
                started + Duration::from_secs(1),
                Duration::from_secs(100),
            )
            .unwrap();
        for group in [Group::Remote, Group::Local] {
            let visible = rows(&sample, group, false);
            assert_eq!(visible.len(), 2);
            assert_eq!(
                (
                    visible[0].count,
                    visible[0].activity,
                    visible[0].traffic.total().packets
                ),
                (2, Activity::Active, 15)
            );
            assert_eq!(visible[1].activity, Activity::Idle);
            let all = rows(&sample, group, true);
            assert_eq!(all.len(), 3);
            assert_eq!(
                (
                    all[0].count,
                    all[0].activity,
                    all[0].traffic.total().packets
                ),
                (3, Activity::Active, 18)
            );
            assert!(all.iter().any(|row| row.activity == Activity::Inactive));
        }
        assert_eq!(rows(&sample, Group::Flow, false).len(), 3);
        assert_eq!(rows(&sample, Group::Flow, true).len(), 5);
        assert_eq!(sample.interval_bytes, 2_500);

        let sample = collector
            .sample(
                Some(snapshot.into()),
                2_500,
                started + Duration::from_secs(27),
                Duration::from_secs(126),
            )
            .unwrap();
        assert!(rows(&sample, Group::Flow, false).is_empty());
        let all = rows(&sample, Group::Flow, true);
        assert_eq!(all.len(), 5);
        assert!(
            all.iter()
                .all(|row| row.activity == Activity::Inactive && row.traffic.total().packets == 0)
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

    fn sample_of(flows: &[(FlowKey, TrafficStats, TrafficStats)]) -> Rc<FlowSample> {
        let started = Instant::now();
        let counters = flows
            .iter()
            .map(|&(key, ingress, egress)| {
                let stats = skarn_flow_stats {
                    ingress,
                    egress,
                    first_seen: 1,
                    last_seen: 1,
                };
                (key, stats)
            })
            .collect();
        FlowCollector::new(started, ActivityLimits::new(5, 30).unwrap())
            .sample(
                Some(counters),
                0,
                started + Duration::from_secs(1),
                Duration::from_secs(1),
            )
            .unwrap()
    }

    #[test]
    fn sorts_by_each_direction_and_by_packets() {
        let stats = |packets, bytes| TrafficStats { packets, bytes };
        let (download, upload, small) = (key(1, 1, 1, 6), key(2, 2, 1, 6), key(3, 3, 1, 17));
        let sample = sample_of(&[
            (download, stats(5, 5000), stats(1, 10)),
            (upload, stats(1, 20), stats(4, 4000)),
            (small, stats(90, 900), stats(0, 0)),
        ]);
        let mut list = FlowList {
            query: Query {
                group: Group::Flow,
                ..Query::default()
            },
            ..FlowList::default()
        };
        for expected in [
            [download, upload, small],
            [download, small, upload],
            [upload, download, small],
            [small, download, upload],
            [download, upload, small],
        ] {
            let labels: Vec<_> = list.rows(&sample).iter().map(|row| row.label).collect();
            assert_eq!(labels, expected.map(Label::Flow));
            list.next_sort();
        }
    }

    #[test]
    fn filters_flows_before_grouping_them() {
        let stats = TrafficStats {
            packets: 1,
            bytes: 100,
        };
        let sample = sample_of(&[
            (key(1, 2000, 1, 6), stats, stats),
            (key(1, 3000, 1, 17), stats, stats),
            (key(2, 2000, 2, 6), stats, stats),
        ]);
        let mut list = FlowList::default();
        let mut counts = |filter: &str| -> Vec<_> {
            list.clear_filter();
            filter.chars().for_each(|c| list.type_filter(c));
            list.rows(&sample).iter().map(|row| row.count).collect()
        };
        assert_eq!(counts(""), [2, 1]);
        assert_eq!(counts(":2000"), [1, 1]);
        assert_eq!(counts("TCP 192.0.2.1:"), [1]);
        assert_eq!(counts("udp 198.51.100.1"), [1]);
        assert!(counts("udp :2000").is_empty());
    }
}
