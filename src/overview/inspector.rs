use std::time::Duration;

use ratatui::{
    style::{Style, Stylize},
    text::Line,
};

use super::{
    UNAVAILABLE,
    charts::{self, TrafficHistory, TrafficSample},
    flows::{FlowDetail, FlowSample},
    theme, traffic,
};
use crate::{
    metrics::{TrafficRate, calculate_rate},
    monitor::{Direction, Directional, FlowKey, protocol_name},
};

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
    peak: Directional<TrafficRate>,
    history: Directional<TrafficHistory>,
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
        })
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
        directions: &[Direction],
        elapsed: Duration,
        width: usize,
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
        let mut row = Line::default();
        for (label, value) in [
            ("First seen", age(counters.first_seen)),
            ("Last seen", age(counters.last_seen)),
            ("Share", share),
        ] {
            let gap = if row.width() == 0 { "" } else { "    " };
            let field = Line::from(vec![format!("{gap}{label} ").dim(), value.into()]);
            if row.width() + field.width() > width {
                lines.push(std::mem::replace(
                    &mut row,
                    Line::from(field.to_string().trim_start().to_owned()),
                ));
            } else {
                row.extend(field);
            }
        }
        lines.extend([row, Line::default()]);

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
            directions,
            width,
        ));
        lines.push(Line::default());
        lines.extend(charts::lines(&self.history, directions, elapsed, width));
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

fn format_age(age: Duration) -> String {
    let seconds = age.as_secs();
    match seconds {
        0..60 => format!("{seconds}s ago"),
        60..3600 => format!("{}m {:02}s ago", seconds / 60, seconds % 60),
        _ => format!("{}h {:02}m ago", seconds / 3600, seconds / 60 % 60),
    }
}
