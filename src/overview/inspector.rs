use std::time::Duration;

use ratatui::{style::Stylize, text::Line};

use super::{
    UNAVAILABLE,
    charts::{self, TrafficHistory, TrafficSample},
    flows::{FlowDetail, FlowSample, protocol_name},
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
        let state = match self.status {
            Status::Tracked => self.flow.activity.label(),
            Status::Evicted => "EVICTED",
            Status::Unavailable => "UNAVAILABLE",
        };
        let protocol = protocol_name(key.protocol);
        let title = format!("{protocol} {} → {}", key.source, key.destination);
        let back = "[Esc] Back";
        let mut lines = if 10 + title.chars().count() + state.len() + back.len() <= width {
            vec![Line::from(vec![
                "FLOW  ".bold(),
                title.into(),
                "  ".into(),
                state.bold(),
                "  ".into(),
                back.dim(),
            ])]
        } else {
            vec![
                Line::from(vec!["FLOW  ".bold(), state.bold(), "  ".into(), back.dim()]),
                Line::from(format!("{protocol} {}", key.source)),
                Line::from(format!("→ {}", key.destination)),
            ]
        };
        match self.status {
            Status::Tracked => {}
            Status::Evicted => lines.push(Line::from("Left the flow map. Last known data:").dim()),
            Status::Unavailable => {
                lines.push(Line::from("Flow metrics unavailable. Last known data:").dim());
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
        let current = if tracked {
            format_rate(self.flow.rate)
        } else {
            UNAVAILABLE.to_owned()
        };
        let share = if tracked {
            format!("{:.1}%", self.flow.share)
        } else {
            UNAVAILABLE.to_owned()
        };
        let rates = [
            ("Current", current),
            ("Average", format_rate(self.average())),
            ("Peak", format_rate(self.peak)),
            ("Share", share),
        ];

        let field = |(label, value): &(&str, String)| format!("{label:<13}{value}");
        if width >= TWO_COLUMN_WIDTH {
            lines.extend(totals.iter().enumerate().map(|(index, total)| {
                let right = rates
                    .get(index)
                    .map(|(label, value)| format!("{label:<10}{value}"))
                    .unwrap_or_default();
                Line::from(format!("{:<32}{right}", field(total)))
            }));
        } else {
            lines.extend(totals.iter().map(|total| Line::from(field(total))));
            lines.push(Line::default());
            lines.extend(rates.iter().map(|rate| Line::from(field(rate))));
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

fn format_rate(rate: TrafficRate) -> String {
    format!("{:.2} Mbps  {:.0} pps", rate.mbps, rate.pps)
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
