use std::{collections::VecDeque, time::Duration};

use ratatui::{
    style::{Color, Stylize},
    text::Line,
};

use super::theme;
use crate::{
    metrics::Snapshot,
    monitor::{Direction, Directional},
};

const WINDOW_SECONDS: usize = 60;
const BANDWIDTH_HEIGHT: usize = 4;
const COLUMN_GAP: usize = 4;

#[derive(Clone, Copy)]
pub(super) struct TrafficSample {
    pub(super) mbps: f64,
    pub(super) packets: u64,
}

impl From<Snapshot> for TrafficSample {
    fn from(stats: Snapshot) -> Self {
        Self {
            mbps: stats.current.mbps,
            packets: stats.interval_packets,
        }
    }
}

#[derive(Clone, Default)]
pub(super) struct TrafficHistory {
    samples: VecDeque<(u64, TrafficSample)>,
}

impl TrafficHistory {
    fn record(&mut self, elapsed: Duration, sample: Option<TrafficSample>) {
        let second = elapsed.as_secs();
        while self
            .samples
            .front()
            .is_some_and(|(time, _)| second - time >= WINDOW_SECONDS as u64)
        {
            self.samples.pop_front();
        }

        let Some(sample) = sample else { return };
        if let Some((time, previous)) = self.samples.back_mut()
            && *time == second
        {
            previous.mbps = previous.mbps.max(sample.mbps);
            previous.packets = previous.packets.saturating_add(sample.packets);
        } else {
            self.samples.push_back((second, sample));
        }
    }

    pub(super) fn record_both(
        history: &mut Directional<Self>,
        elapsed: Duration,
        sample: Option<Directional<TrafficSample>>,
    ) {
        for direction in Direction::BOTH {
            history[direction].record(elapsed, sample.map(|sample| sample[direction]));
        }
    }

    fn window(&self, elapsed: Duration) -> [Option<TrafficSample>; WINDOW_SECONDS] {
        let mut window = [None; WINDOW_SECONDS];
        for &(second, sample) in &self.samples {
            let age = elapsed.as_secs().saturating_sub(second);
            if age < WINDOW_SECONDS as u64 {
                window[WINDOW_SECONDS - 1 - age as usize] = Some(sample);
            }
        }
        window
    }
}

/// Where the second direction starts when both are side by side.
pub(super) fn second_column(width: usize) -> usize {
    width.saturating_sub(COLUMN_GAP) / 2 + COLUMN_GAP
}

/// The directions share the width if each graph stays readable.
pub(super) fn lines(
    history: &Directional<TrafficHistory>,
    directions: &[Direction],
    elapsed: Duration,
    width: usize,
) -> Vec<Line<'static>> {
    const MINIMUM_WIDTH: usize = 30;

    let start = second_column(width);
    let half = start - COLUMN_GAP;
    if let &[left, right] = directions
        && half >= MINIMUM_WIDTH
    {
        let left = direction_lines(history, left, elapsed, half);
        let right = direction_lines(history, right, elapsed, half);
        return left
            .into_iter()
            .zip(right)
            .map(|(mut left, right)| {
                if !left.spans.is_empty() {
                    left.push_span(" ".repeat(start - left.width()));
                }
                left.extend(right);
                left
            })
            .collect();
    }
    let charts: Vec<_> = directions
        .iter()
        .map(|&direction| direction_lines(history, direction, elapsed, width).to_vec())
        .collect();
    charts.join(&Line::default())
}

fn direction_lines(
    history: &Directional<TrafficHistory>,
    direction: Direction,
    elapsed: Duration,
    width: usize,
) -> [Line<'static>; 8] {
    let window = history[direction].window(elapsed);
    let [top, upper, lower, bottom] = bandwidth_plot(&window, width);
    let title = |name, color| chart_title(format!("{name} {}", direction.label()), color, width);

    [
        title("BANDWIDTH", theme::BANDWIDTH),
        top,
        upper,
        lower,
        bottom,
        Line::default(),
        title("PACKETS", theme::PACKETS),
        packet_plot(&window, width),
    ]
}

fn chart_title(title: String, color: Color, width: usize) -> Line<'static> {
    let period = "Last 60s";
    let spacing = width.saturating_sub(title.len() + period.len());
    if spacing == 0 {
        return Line::from(title.fg(color).bold());
    }
    Line::from(vec![
        title.fg(color).bold(),
        " ".repeat(spacing).into(),
        period.dim(),
    ])
}

fn columns(
    window: &[Option<TrafficSample>],
    width: usize,
) -> impl Iterator<Item = &[Option<TrafficSample>]> {
    let width = width.min(window.len());
    (0..width).map(move |x| {
        let start = x * window.len() / width;
        let end = (x + 1) * window.len() / width;
        &window[start..end]
    })
}

fn bandwidth_plot(
    window: &[Option<TrafficSample>],
    width: usize,
) -> [Line<'static>; BANDWIDTH_HEIGHT] {
    let peak = window
        .iter()
        .flatten()
        .map(|sample| sample.mbps)
        .fold(0.0, f64::max);
    let ceiling = bandwidth_ceiling(peak);
    let top_label = bandwidth_label(ceiling);
    let label_width = top_label.len();
    let plot_width = width.saturating_sub(label_width + 2).min(window.len());
    let mut plot: [Vec<char>; BANDWIDTH_HEIGHT] = std::array::from_fn(|_| vec![' '; plot_width]);
    let bottom = BANDWIDTH_HEIGHT - 1;
    let mut previous_row: Option<usize> = None;

    for (x, bucket) in columns(window, plot_width).enumerate() {
        let row = bucket
            .iter()
            .flatten()
            .map(|sample| sample.mbps)
            .reduce(f64::max)
            .map(|mbps| {
                let level = (mbps / ceiling * bottom as f64).round() as usize;
                bottom.saturating_sub(level)
            });

        if let Some(row) = row {
            plot[row][x] = '─';
            if let Some(previous) = previous_row
                && previous != row
            {
                let (upper, lower) = (previous.min(row), previous.max(row));
                for line in &mut plot[upper + 1..lower] {
                    line[x] = '│';
                }
                if row < previous {
                    plot[previous][x] = '╯';
                    plot[row][x] = '╭';
                } else {
                    plot[previous][x] = '╮';
                    plot[row][x] = '╰';
                }
            }
        }
        previous_row = row;
    }

    std::array::from_fn(|row| {
        let (label, axis) = match row {
            0 => (top_label.as_str(), '┤'),
            row if row == bottom => ("0", '┼'),
            _ => ("", '│'),
        };
        let axis = format!("{label:>label_width$} {axis}");
        Line::from(vec![
            axis.dim(),
            plot[row].iter().collect::<String>().fg(theme::BANDWIDTH),
        ])
    })
}

fn bandwidth_ceiling(peak: f64) -> f64 {
    if peak == 0.0 {
        return 1.0;
    }
    let peak = peak.max(0.001);
    let magnitude = 10_f64.powf(peak.log10().floor());
    [1.0, 2.0, 5.0, 10.0]
        .map(|factor| factor * magnitude)
        .into_iter()
        .find(|ceiling| *ceiling >= peak)
        .unwrap_or(peak)
}

fn bandwidth_label(ceiling: f64) -> String {
    if ceiling >= 1000.0 {
        format!("{:.0}G", ceiling / 1000.0)
    } else if ceiling >= 1.0 {
        format!("{ceiling:.0}M")
    } else {
        format!("{:.0}K", ceiling * 1000.0)
    }
}

fn packet_plot(window: &[Option<TrafficSample>], width: usize) -> Line<'static> {
    const BARS: [char; 9] = [' ', '▁', '▂', '▃', '▄', '▅', '▆', '▇', '█'];
    let peak = window
        .iter()
        .flatten()
        .map(|sample| sample.packets)
        .max()
        .unwrap_or(1)
        .max(1);
    let bars: String = columns(window, width.saturating_sub(1))
        .map(|bucket| {
            let packets = bucket
                .iter()
                .flatten()
                .map(|sample| sample.packets)
                .max()
                .unwrap_or(0);
            let level = (u128::from(packets) * 8).div_ceil(u128::from(peak));
            BARS[level as usize]
        })
        .collect();

    Line::from(format!(" {bars}").fg(theme::PACKETS))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn retains_the_last_minute_of_interval_samples_and_preserves_gaps() {
        let mut history = TrafficHistory::default();
        for second in [1, 2, 61] {
            history.record(
                Duration::from_secs(second),
                Some(TrafficSample {
                    mbps: second as f64,
                    packets: second,
                }),
            );
        }

        let window = history.window(Duration::from_secs(61));
        assert_eq!(history.samples.len(), 2);
        assert_eq!(window[0].unwrap().packets, 2);
        assert_eq!(window[59].unwrap().packets, 61);
        assert!(window[1..59].iter().all(Option::is_none));

        let history = Directional {
            ingress: history,
            egress: TrafficHistory::default(),
        };
        let visible = lines(&history, &[Direction::Ingress], Duration::from_secs(61), 20);
        let packets = visible.last().unwrap().to_string();
        assert!(packets.starts_with(" ▁"));
        assert!(packets.ends_with('█'));
    }
}
