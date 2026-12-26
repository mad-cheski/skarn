use std::time::Duration;

use ratatui::{
    style::{Style, Stylize},
    text::{Line, Span},
};

use super::{
    UNAVAILABLE,
    charts::{self, TrafficHistory, TrafficSample},
    flows::{FlowDetail, FlowSample, protocol_name},
    theme,
};
use crate::{
    firewall::{FlowKey, TrafficStats},
    metrics::{TrafficRate, calculate_rate},
};

const TWO_COLUMN_WIDTH: usize = 62;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Status {
    Tracked,
    /// The LRU map dropped the entry to make room for another flow.
    Evicted,
    Unavailable,
}

/// Follows one flow and keeps its last known data after it leaves the map.
#[derive(Clone)]
pub(super) struct Inspector {
    flow: FlowDetail,
    status: Status,
    now: Duration,
    /// The peak and history start when the flow is opened.
    peak: TrafficRate,
    history: TrafficHistory,
}

impl Inspector {
    pub(super) fn open(sample: &FlowSample, key: FlowKey) -> Option<Self> {
        let flow = sample.detail(key)?;
        Some(Self {
            flow,
            status: Status::Tracked,
            now: flow.sampled_at,
            peak: flow.rate,
            history: TrafficHistory::default(),
        })
    }

    /// Clears the peak and graphs. The flow totals come from the kernel and are kept.
    pub(super) fn reset(&mut self, sample: Option<&FlowSample>) {
        self.peak = TrafficRate::default();
        self.history = TrafficHistory::default();
        self.refresh(sample);
    }

    pub(super) fn observe(&mut self, sample: Option<&FlowSample>, elapsed: Duration) {
        self.refresh(sample);
        let traffic = (self.status == Status::Tracked).then_some(TrafficSample {
            mbps: self.flow.rate.mbps,
            packets: self.flow.packets,
        });
        self.history.record(elapsed, traffic);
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
            self.peak = TrafficRate::default();
            self.history = TrafficHistory::default();
        }
        self.peak.mbps = self.peak.mbps.max(flow.rate.mbps);
        self.peak.pps = self.peak.pps.max(flow.rate.pps);
        self.flow = flow;
        self.status = Status::Tracked;
    }

    pub(super) fn lines(&self, elapsed: Duration, width: usize) -> Vec<Line<'static>> {
        let FlowDetail { key, counters, .. } = self.flow;
        let tracked = self.status == Status::Tracked;
        let (state, state_color) = match self.status {
            Status::Tracked => (self.flow.activity.label(), self.flow.activity.color()),
            Status::Evicted => ("EVICTED", theme::BAD),
            Status::Unavailable => ("UNAVAILABLE", theme::BAD),
        };
        let state_span = state.fg(state_color).bold();
        let protocol = protocol_name(key.protocol);
        let title = format!("{protocol} {} → {}", key.source, key.destination);
        let back = "[Esc] Back";
        let mut lines = if 10 + title.chars().count() + state.len() + back.len() <= width {
            vec![Line::from(vec![
                theme::section("FLOW  "),
                title.bold(),
                "  ".into(),
                state_span,
                "  ".into(),
            ])]
        } else {
            vec![
                Line::from(vec![theme::section("FLOW  "), state_span, "  ".into()]),
                Line::from(format!("{protocol} {}", key.source)).bold(),
                Line::from(format!("→ {}", key.destination)).bold(),
            ]
        };
        lines[0]
            .spans
            .extend(theme::shortcuts(back, Style::new().dim()));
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
        let totals = [
            ("First seen", age(counters.first_seen)),
            ("Last seen", age(counters.last_seen)),
            ("Packets", counters.packets.to_string()),
            ("Bytes", format_bytes(counters.bytes)),
            (
                "Avg packet",
                format!("{} B", counters.bytes / counters.packets.max(1)),
            ),
        ];
        let share = if tracked {
            format!("{:.1}%", self.flow.share)
        } else {
            UNAVAILABLE.to_owned()
        };
        let current = if tracked {
            rate_spans(self.flow.rate)
        } else {
            vec![UNAVAILABLE.into()]
        };
        let rates = [
            ("Current", current),
            ("Average", rate_spans(self.average())),
            ("Peak", rate_spans(self.peak)),
            ("Share", vec![share.into()]),
        ];

        let label = |label: &str| format!("{label:<13}").dim();
        if width >= TWO_COLUMN_WIDTH {
            let mut rates = rates.into_iter();
            lines.extend(totals.into_iter().map(|(name, value)| {
                let mut spans = vec![label(name), format!("{value:<19}").into()];
                if let Some((name, value)) = rates.next() {
                    spans.push(format!("{name:<10}").dim());
                    spans.extend(value);
                }
                Line::from(spans)
            }));
        } else {
            lines.extend(
                totals
                    .into_iter()
                    .map(|(name, value)| Line::from(vec![label(name), value.into()])),
            );
            lines.push(Line::default());
            lines.extend(rates.into_iter().map(|(name, value)| {
                let mut spans = vec![label(name)];
                spans.extend(value);
                Line::from(spans)
            }));
        }
        lines.push(Line::default());
        lines.extend(charts::lines(&self.history, elapsed, width));
        lines
    }

    /// Average since the flow was first seen.
    fn average(&self) -> TrafficRate {
        let counters = self.flow.counters;
        let lifetime = self
            .flow
            .sampled_at
            .saturating_sub(Duration::from_nanos(counters.first_seen));
        calculate_rate(
            TrafficStats {
                packets: counters.packets,
                bytes: counters.bytes,
            },
            // A flow that just started would otherwise report an inflated rate.
            lifetime.max(Duration::from_secs(1)),
        )
    }
}

fn rate_spans(rate: TrafficRate) -> Vec<Span<'static>> {
    vec![
        format!("{:.2} Mbps", rate.mbps).fg(theme::BANDWIDTH),
        "  ".into(),
        format!("{:.0} pps", rate.pps).fg(theme::PACKETS),
    ]
}

fn format_age(age: Duration) -> String {
    let seconds = age.as_secs();
    match seconds {
        0..60 => format!("{seconds}s ago"),
        60..3600 => format!("{}m {:02}s ago", seconds / 60, seconds % 60),
        _ => format!("{}h {:02}m ago", seconds / 3600, seconds / 60 % 60),
    }
}

fn format_bytes(bytes: u64) -> String {
    let mut value = bytes as f64;
    let mut unit = "B";
    for next in ["KiB", "MiB", "GiB", "TiB"] {
        if value < 1024.0 {
            break;
        }
        value /= 1024.0;
        unit = next;
    }
    if unit == "B" {
        format!("{bytes} B")
    } else {
        format!("{value:.2} {unit}")
    }
}
