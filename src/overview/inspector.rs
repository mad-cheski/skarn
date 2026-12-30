use std::time::Duration;

use anyhow::Result;
use ratatui::{
    style::{Style, Stylize},
    text::{Line, Span},
};

use super::{
    UNAVAILABLE,
    capture::wrap,
    charts::{self, TrafficHistory, TrafficSample},
    flows::{FlowDetail, FlowSample},
    theme, traffic,
};
use crate::{
    metrics::{TrafficRate, calculate_rate, percentage},
    monitor::{Directional, FlowKey, protocol_name},
    sockets::{TcpInfo, TcpMetrics},
};

const TCP: u8 = 6;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Status {
    Tracked,
    /// The LRU map dropped the entry to make room for another flow.
    Evicted,
    Unavailable,
}

/// The TCP connection of the flow, from the socket of this machine.
#[derive(Clone)]
enum Connection {
    Unknown,
    /// Traffic of another machine or container.
    NotLocal,
    Open(TcpInfo),
    /// Has the last data from before the socket closed.
    Closed(TcpInfo),
    Unavailable(String),
}

/// Follows one flow and keeps its last known data after it leaves the map.
#[derive(Clone)]
pub(super) struct Inspector {
    flow: FlowDetail,
    status: Status,
    now: Duration,
    /// The peak and history start when the flow is opened.
    peak: Directional<TrafficRate>,
    history: Directional<TrafficHistory>,
    connection: Connection,
}

impl Inspector {
    pub(super) fn flow(&self) -> FlowKey {
        self.flow.key
    }

    pub(super) fn open(sample: &FlowSample, key: FlowKey) -> Option<Self> {
        let flow = sample.detail(key)?;
        Some(Self {
            flow,
            status: Status::Tracked,
            now: flow.sampled_at,
            peak: flow.rate,
            history: Directional::default(),
            connection: Connection::Unknown,
        })
    }

    pub(super) fn is_tcp(&self) -> bool {
        self.flow.key.protocol == TCP
    }

    /// Whether the connection has not been read since the flow was opened.
    pub(super) fn needs_connection(&self) -> bool {
        matches!(self.connection, Connection::Unknown)
    }

    pub(super) fn set_connection(&mut self, info: &Result<Option<TcpInfo>>) {
        self.connection = match (info, &self.connection) {
            (Ok(Some(info)), previous) => {
                // The kernel drops the metrics before the end of the connection.
                let last = match previous {
                    Connection::Open(last) => last.metrics.clone(),
                    _ => None,
                };
                Connection::Open(TcpInfo {
                    state: info.state,
                    metrics: info.metrics.clone().or(last),
                })
            }
            (Ok(None), Connection::Open(last) | Connection::Closed(last)) => {
                Connection::Closed(last.clone())
            }
            (Ok(None), _) => Connection::NotLocal,
            (Err(error), _) => Connection::Unavailable(format!("{error:#}")),
        };
    }

    /// Clears the peak and graphs. The flow totals come from the kernel and are kept.
    pub(super) fn reset(&mut self, sample: Option<&FlowSample>) {
        self.peak = Directional::default();
        self.history = Directional::default();
        self.refresh(sample);
    }

    pub(super) fn observe(&mut self, sample: Option<&FlowSample>, elapsed: Duration) {
        self.refresh(sample);
        let traffic = (self.status == Status::Tracked).then(|| {
            Directional::from_fn(|direction| TrafficSample {
                mbps: self.flow.rate[direction].mbps,
                packets: self.flow.packets[direction],
            })
        });
        TrafficHistory::record_both(&mut self.history, elapsed, traffic);
    }

    pub(super) fn refresh(&mut self, sample: Option<&FlowSample>) {
        let Some(sample) = sample else {
            self.status = Status::Unavailable;
            return;
        };
        self.now = sample.sampled_at();
        let Some(flow) = sample.detail(self.flow.key) else {
            self.status = Status::Evicted;
            return;
        };
        if flow.counters.first_seen != self.flow.counters.first_seen {
            // The map evicted the flow and then tracked it again from zero.
            self.peak = Directional::default();
            self.history = Directional::default();
            self.connection = Connection::Unknown;
        }
        self.peak = Directional::from_fn(|direction| {
            let (peak, rate) = (self.peak[direction], flow.rate[direction]);
            TrafficRate {
                mbps: peak.mbps.max(rate.mbps),
                pps: peak.pps.max(rate.pps),
            }
        });
        self.flow = flow;
        self.status = Status::Tracked;
    }

    pub(super) fn lines(
        &self,
        elapsed: Duration,
        width: usize,
        spare: usize,
    ) -> Vec<Line<'static>> {
        let FlowDetail { key, counters, .. } = self.flow;
        let tracked = self.status == Status::Tracked;
        let (state, state_color) = match self.status {
            Status::Tracked => (self.flow.activity.label(), self.flow.activity.color()),
            Status::Evicted => ("EVICTED", theme::BAD),
            Status::Unavailable => ("UNAVAILABLE", theme::BAD),
        };
        let state_span = state.fg(state_color).bold();
        let protocol = protocol_name(key.protocol);
        let title = format!("{protocol} {} ↔ {}", key.local, key.remote);
        let mut lines = if 8 + title.chars().count() + state.len() <= width {
            vec![Line::from(vec![
                theme::section("FLOW  "),
                title.bold(),
                "  ".into(),
                state_span,
            ])]
        } else {
            vec![
                Line::from(vec![theme::section("FLOW  "), state_span]),
                Line::from(format!("{protocol} {}", key.local)).bold(),
                Line::from(format!("↔ {}", key.remote)).bold(),
            ]
        };
        lines.insert(
            0,
            Line::from(theme::shortcuts(
                "[Esc] Back  [C] Capture packets",
                Style::new().dim(),
            )),
        );
        match self.status {
            Status::Tracked => {}
            Status::Evicted => {
                lines.push(Line::from("Left the flow map. Last known data:").fg(theme::WARNING))
            }
            Status::Unavailable => {
                lines.push(
                    Line::from("Flow metrics unavailable. Last known data:").fg(theme::WARNING),
                );
            }
        }
        lines.push(Line::default());

        let age = |timestamp| format_age(self.now.saturating_sub(Duration::from_nanos(timestamp)));
        let share = if tracked {
            format!("{:.1}%", self.flow.share)
        } else {
            UNAVAILABLE.to_owned()
        };
        let process = self
            .flow
            .process
            .map_or_else(|| UNAVAILABLE.to_owned(), |process| process.to_string());
        lines.extend(field_lines(
            [
                ("Process", process.into()),
                ("First seen", age(counters.first_seen).into()),
                ("Last seen", age(counters.last_seen).into()),
                ("Share", share.into()),
            ],
            width,
        ));
        if self.is_tcp() {
            lines.extend(self.connection_lines(width));
        }
        lines.push(Line::default());

        let totals = Directional {
            ingress: counters.ingress,
            egress: counters.egress,
        };
        lines.extend(traffic::table(
            "TRAFFIC",
            &[
                traffic::Row::rates("Current", tracked.then_some(self.flow.rate)),
                traffic::Row::rates("Average", Some(self.average())),
                traffic::Row::rates("Peak", Some(self.peak)),
                traffic::Row::totals("Total", Some(totals)),
                traffic::Row::packet_size("Avg packet", totals),
            ],
            width,
        ));
        lines.push(Line::default());
        lines.extend(charts::lines(&self.history, elapsed, width, spare));
        lines
    }

    fn connection_lines(&self, width: usize) -> Vec<Line<'static>> {
        let title = theme::section("CONNECTION  ");
        let (info, state) = match &self.connection {
            Connection::Unknown => return vec![Line::from(vec![title, UNAVAILABLE.into()])],
            Connection::NotLocal => {
                return vec![Line::from(vec![title, "No socket on this machine".dim()])];
            }
            Connection::Unavailable(error) => {
                let error = format!("CONNECTION  {error}");
                return wrap(&error, width)
                    .into_iter()
                    .map(|line| Line::from(line.fg(theme::WARNING)))
                    .collect();
            }
            Connection::Open(info) => (info, info.state),
            Connection::Closed(info) => (info, "CLOSED"),
        };
        let color = match state {
            "ESTABLISHED" => theme::GOOD,
            _ => theme::WARNING,
        };
        let mut heading = Line::from(vec![title, state.fg(color).bold()]);
        let Some(metrics) = &info.metrics else {
            return vec![heading];
        };
        if !metrics.algorithm.is_empty() {
            heading.extend(["  ".into(), metrics.algorithm.clone().dim()]);
        }
        let mut lines = vec![heading];
        lines.extend(field_lines(metric_fields(metrics), width));
        lines
    }

    /// Average since the flow was first seen.
    fn average(&self) -> Directional<TrafficRate> {
        let counters = self.flow.counters;
        let lifetime = self
            .flow
            .sampled_at
            .saturating_sub(Duration::from_nanos(counters.first_seen));
        // A flow that just started would otherwise report an inflated rate.
        let lifetime = lifetime.max(Duration::from_secs(1));
        Directional {
            ingress: calculate_rate(counters.ingress, lifetime),
            egress: calculate_rate(counters.egress, lifetime),
        }
    }
}

fn metric_fields(metrics: &TcpMetrics) -> [(&'static str, Span<'static>); 4] {
    /// Loss above this percentage usually slows a connection down.
    const HIGH_LOSS: f64 = 1.0;

    let rtt = metrics.rtt.map_or_else(
        || UNAVAILABLE.to_owned(),
        |rtt| {
            format!(
                "{} ± {}",
                format_latency(rtt),
                format_latency(metrics.rtt_variation)
            )
        },
    );
    let minimum = metrics
        .minimum_rtt
        .map_or_else(|| UNAVAILABLE.to_owned(), format_latency);
    let loss = percentage(
        metrics.retransmitted.into(),
        metrics.data_segments_sent.into(),
    );
    let retransmitted = Span::from(format!("{} ({loss:.1}%)", metrics.retransmitted));
    [
        ("RTT", rtt.into()),
        ("Min RTT", minimum.into()),
        (
            "Retransmitted",
            if loss > HIGH_LOSS {
                retransmitted.fg(theme::WARNING).bold()
            } else {
                retransmitted
            },
        ),
        (
            "Window",
            format!("{} × {} B", metrics.congestion_window, metrics.segment_size).into(),
        ),
    ]
}

/// Puts as many fields in each line as fit.
fn field_lines<const N: usize>(
    fields: [(&'static str, Span<'static>); N],
    width: usize,
) -> Vec<Line<'static>> {
    const GAP: &str = "    ";

    let mut lines: Vec<Line> = Vec::new();
    for (label, value) in fields {
        let field = Line::from(vec![format!("{label} ").dim(), value]);
        match lines.last_mut() {
            Some(line) if line.width() + GAP.len() + field.width() <= width => {
                line.push_span(GAP);
                line.extend(field);
            }
            _ => lines.push(field),
        }
    }
    lines
}

fn format_latency(latency: Duration) -> String {
    let microseconds = latency.as_micros();
    match microseconds {
        0..1000 => format!("{microseconds} µs"),
        1000..1_000_000 => format!("{:.1} ms", latency.as_secs_f64() * 1e3),
        _ => format!("{:.2} s", latency.as_secs_f64()),
    }
}

fn format_age(age: Duration) -> String {
    let seconds = age.as_secs();
    match seconds {
        0..60 => format!("{seconds}s ago"),
        60..3600 => format!("{}m {:02}s ago", seconds / 60, seconds % 60),
        _ => format!("{}h {:02}m ago", seconds / 3600, seconds / 60 % 60),
    }
}
