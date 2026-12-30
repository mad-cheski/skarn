use std::{collections::VecDeque, time::Duration};

use ratatui::{
    style::{Color, Stylize},
    text::Line,
};

use super::{theme, units};
use crate::{
    metrics::Snapshot,
    monitor::{Direction, Directional},
};

const HISTORY_SECONDS: usize = 600;
const COLUMN_GAP: usize = 4;
const LABEL_WIDTH: usize = 4;
/// The label, a space and the axis.
const GUTTER: usize = LABEL_WIDTH + 2;
/// Every character holds two samples, side by side.
const SAMPLES_PER_COLUMN: usize = 2;
const DOTS_PER_ROW: usize = 4;
/// Dots of a braille character for each sample, from the bottom up.
const DOTS: [[u32; DOTS_PER_ROW]; SAMPLES_PER_COLUMN] =
    [[0x40, 0x04, 0x02, 0x01], [0x80, 0x20, 0x10, 0x08]];

const BANDWIDTH_ROWS: usize = 4;
const PACKET_ROWS: usize = 1;
/// The smallest graphs, with two titles and a blank line.
const MINIMUM_HEIGHT: usize = BANDWIDTH_ROWS + PACKET_ROWS + 3;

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
            .is_some_and(|(time, _)| second - time >= HISTORY_SECONDS as u64)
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

    /// The last `seconds`, oldest first.
    fn window(&self, elapsed: Duration, seconds: usize) -> Vec<Option<TrafficSample>> {
        let mut window = vec![None; seconds];
        for &(second, sample) in &self.samples {
            let age = elapsed.as_secs().saturating_sub(second) as usize;
            if age < seconds {
                window[seconds - 1 - age] = Some(sample);
            }
        }
        window
    }
}

/// Where the second direction starts when both are side by side.
pub(super) fn second_column(width: usize) -> usize {
    width.saturating_sub(COLUMN_GAP) / 2 + COLUMN_GAP
}

/// The directions share the width if each graph stays readable. `spare` is the number of
/// lines that the graphs can use beyond their smallest size.
pub(super) fn lines(
    history: &Directional<TrafficHistory>,
    elapsed: Duration,
    width: usize,
    spare: usize,
) -> Vec<Line<'static>> {
    const MINIMUM_WIDTH: usize = 30;

    let start = second_column(width);
    let half = start - COLUMN_GAP;
    if half >= MINIMUM_WIDTH {
        let [left, right] = Direction::BOTH
            .map(|direction| direction_lines(history, direction, elapsed, half, spare));
        return left
            .into_iter()
            .zip(right)
            .map(|(mut left, right)| {
                if !left.spans.is_empty() {
                    left.push_span(" ".repeat(start.saturating_sub(left.width())));
                }
                left.extend(right);
                left
            })
            .collect();
    }
    Direction::BOTH
        .map(|direction| direction_lines(history, direction, elapsed, width, spare / 2))
        .join(&Line::default())
}

fn direction_lines(
    history: &Directional<TrafficHistory>,
    direction: Direction,
    elapsed: Duration,
    width: usize,
    spare: usize,
) -> Vec<Line<'static>> {
    let seconds = (width.saturating_sub(GUTTER) * SAMPLES_PER_COLUMN)
        .clamp(SAMPLES_PER_COLUMN, HISTORY_SECONDS);
    let window = history[direction].window(elapsed, seconds);
    let packet_rows = PACKET_ROWS + spare / 4;
    let bandwidth_rows = MINIMUM_HEIGHT + spare - 3 - packet_rows;
    let title = |name, color| {
        let title = format!("{name} {}", direction.label());
        chart_title(title, seconds, color, width)
    };
    let values = |value: fn(TrafficSample) -> f64| -> Vec<_> {
        window.iter().map(|sample| sample.map(value)).collect()
    };
    let bandwidth = values(|sample| sample.mbps * 1e6);
    let packets = values(|sample| sample.packets as f64);

    let mut lines = vec![title("BANDWIDTH", theme::BANDWIDTH)];
    lines.extend(plot(&bandwidth, 1000.0, bandwidth_rows, theme::BANDWIDTH));
    lines.extend([Line::default(), title("PACKETS", theme::PACKETS)]);
    lines.extend(plot(&packets, 10.0, packet_rows, theme::PACKETS));
    lines
}

fn chart_title(title: String, seconds: usize, color: Color, width: usize) -> Line<'static> {
    let period = match (seconds / 60, seconds % 60) {
        (0, seconds) => format!("Last {seconds}s"),
        (minutes, 0) => format!("Last {minutes}m"),
        (minutes, seconds) => format!("Last {minutes}m {seconds:02}s"),
    };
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

/// Fills the area below the values. A sample always has a dot, so only missing data is blank.
fn plot(
    values: &[Option<f64>],
    minimum: f64,
    rows: usize,
    color: Color,
) -> impl Iterator<Item = Line<'static>> {
    let peak = values.iter().flatten().copied().fold(minimum, f64::max);
    let ceiling = round_up(peak);
    let dots = rows * DOTS_PER_ROW;
    let levels: Vec<_> = values
        .iter()
        .map(|value| {
            value.map_or(0, |value| {
                ((value / ceiling * dots as f64).ceil() as usize).clamp(1, dots)
            })
        })
        .collect();

    (0..rows).map(move |row| {
        let below = (rows - 1 - row) * DOTS_PER_ROW;
        let graph: String = levels
            .chunks(SAMPLES_PER_COLUMN)
            .map(|levels| {
                let pattern: u32 = levels
                    .iter()
                    .zip(DOTS)
                    .flat_map(|(level, dots)| dots.into_iter().take(level.saturating_sub(below)))
                    .sum();
                match pattern {
                    0 => ' ',
                    pattern => char::from_u32(0x2800 + pattern).unwrap_or(' '),
                }
            })
            .collect();
        let (label, axis) = match row {
            0 => (units::axis_label(ceiling), '┤'),
            row if row == rows - 1 => ("0".to_owned(), '┼'),
            _ => (String::new(), '│'),
        };
        Line::from(vec![
            format!("{label:>LABEL_WIDTH$} {axis}").dim(),
            graph.fg(color),
        ])
    })
}

/// Rounds a positive value up to 1, 2 or 5 times a power of ten.
fn round_up(value: f64) -> f64 {
    let magnitude = 10_f64.powf(value.log10().floor());
    [1.0, 2.0, 5.0, 10.0]
        .map(|factor| factor * magnitude)
        .into_iter()
        .find(|ceiling| *ceiling >= value)
        .unwrap_or(value)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn retains_recent_samples_and_preserves_gaps() {
        let mut history = TrafficHistory::default();
        for second in [1, 2, 601] {
            history.record(
                Duration::from_secs(second),
                Some(TrafficSample {
                    mbps: second as f64,
                    packets: second,
                }),
            );
        }
        let window = history.window(Duration::from_secs(601), HISTORY_SECONDS);
        assert_eq!(history.samples.len(), 2);
        assert_eq!(window[0].unwrap().packets, 2);
        assert_eq!(window[599].unwrap().packets, 601);
        assert!(window[1..599].iter().all(Option::is_none));
        // A narrow graph shows a shorter period.
        let window = history.window(Duration::from_secs(601), 60);
        assert_eq!((window.len(), window.iter().flatten().count()), (60, 1));
    }

    #[test]
    fn fills_the_graph_from_the_bottom() {
        let values = [None, None, Some(0.0), Some(50.0), Some(100.0), Some(100.0)];
        let lines: Vec<_> = plot(&values, 10.0, 2, Color::Reset)
            .map(|line| line.to_string())
            .collect();
        // Blank without data, one dot for zero, half of the height, and all of it.
        assert_eq!(lines, [" 100 ┤  ⣿", "   0 ┼ ⣸⣿"]);
    }

    #[test]
    fn spare_lines_and_columns_make_the_graphs_larger() {
        let history = Directional::default();
        let size = |width, spare| {
            let lines = lines(&history, Duration::ZERO, width, spare);
            (lines.len(), lines[0].to_string())
        };
        let (height, title) = size(80, 0);
        assert_eq!(height, MINIMUM_HEIGHT);
        assert!(title.starts_with("BANDWIDTH IN") && title.ends_with("Last 1m 04s"));
        let (height, title) = size(200, 9);
        assert_eq!(height, MINIMUM_HEIGHT + 9);
        assert!(title.contains("Last 3m 04s"));
        // Stacked in a narrow terminal.
        assert_eq!(size(40, 6).0, 2 * MINIMUM_HEIGHT + 1 + 6);
    }

    #[test]
    fn rounds_the_axis_up() {
        for (value, expected) in [(10.0, 10.0), (11.0, 20.0), (209e6, 500e6), (1e9, 1e9)] {
            assert_eq!(round_up(value), expected);
        }
    }
}
