//! Tables that put incoming and outgoing traffic side by side.

use ratatui::{
    style::{Color, Style, Stylize},
    text::{Line, Span},
};

use super::{UNAVAILABLE, charts, format_bytes, theme};
use crate::{
    metrics::{ProtocolRate, ProtocolRates, Snapshot, TrafficRate, packet_share},
    monitor::{Direction, Directional, TrafficStats},
};

const LABEL_WIDTH: usize = 11;

/// A number and its unit, which are aligned separately.
#[derive(Clone, Default)]
struct Quantity {
    number: String,
    unit: String,
    color: Color,
}

/// Bandwidth or bytes, then packets.
type Quantities = [Quantity; 2];

pub(super) struct Row {
    label: Span<'static>,
    /// Nothing while the metrics are unavailable.
    values: Option<Directional<Quantities>>,
    /// Percentage of the packets in both directions.
    share: Option<String>,
}

impl Row {
    fn new(label: &'static str, values: Option<Directional<Quantities>>) -> Self {
        Self {
            label: label.dim(),
            values,
            share: None,
        }
    }

    pub(super) fn rates(label: &'static str, rates: Option<Directional<TrafficRate>>) -> Self {
        let values = |rates: Directional<TrafficRate>| {
            Directional::from_fn(|direction| rate_quantities(rates[direction]))
        };
        Self::new(label, rates.map(values))
    }

    pub(super) fn totals(label: &'static str, totals: Option<Directional<TrafficStats>>) -> Self {
        let values = |totals: Directional<TrafficStats>| {
            Directional::from_fn(|direction| {
                let TrafficStats { packets, bytes } = totals[direction];
                [
                    bytes_quantity(bytes),
                    Quantity {
                        number: packets.to_string(),
                        unit: "packets".to_owned(),
                        color: Color::Reset,
                    },
                ]
            })
        };
        Self::new(label, totals.map(values))
    }

    /// The average size of a packet.
    pub(super) fn packet_size(label: &'static str, totals: Directional<TrafficStats>) -> Self {
        let values = Directional::from_fn(|direction| {
            let TrafficStats { packets, bytes } = totals[direction];
            let size = match bytes.checked_div(packets) {
                Some(size) => Quantity {
                    number: size.to_string(),
                    unit: "B".to_owned(),
                    color: Color::Reset,
                },
                None => unavailable(),
            };
            [size, Quantity::default()]
        });
        Self::new(label, Some(values))
    }
}

fn rate_quantities(rate: TrafficRate) -> Quantities {
    [
        Quantity {
            number: format!("{:.2}", rate.mbps),
            unit: "Mbps".to_owned(),
            color: theme::BANDWIDTH,
        },
        Quantity {
            number: format!("{:.0}", rate.pps),
            unit: "pps".to_owned(),
            color: theme::PACKETS,
        },
    ]
}

fn bytes_quantity(bytes: u64) -> Quantity {
    let text = format_bytes(bytes);
    let (number, unit) = text.split_once(' ').unwrap_or((&text, ""));
    Quantity {
        number: number.to_owned(),
        unit: unit.to_owned(),
        color: Color::Reset,
    }
}

fn unavailable() -> Quantity {
    Quantity {
        number: UNAVAILABLE.to_owned(),
        ..Quantity::default()
    }
}

pub(super) fn interface_lines(
    stats: Option<Directional<Snapshot>>,
    directions: &[Direction],
    width: usize,
) -> Vec<Line<'static>> {
    let rates = |rate: fn(&Snapshot) -> TrafficRate| {
        stats.map(|stats| Directional::from_fn(|direction| rate(&stats[direction])))
    };
    let totals = stats.map(|stats| {
        Directional::from_fn(|direction| TrafficStats {
            packets: stats[direction].packets,
            bytes: stats[direction].bytes,
        })
    });
    table(
        "TRAFFIC",
        &[
            Row::rates("Current", rates(|stats| stats.current)),
            Row::rates("Average", rates(|stats| stats.average)),
            Row::rates("Peak", rates(|stats| stats.peak)),
            Row::totals("Total", totals),
        ],
        directions,
        width,
    )
}

pub(super) fn protocol_lines(
    stats: Option<Directional<Snapshot>>,
    directions: &[Direction],
    width: usize,
) -> Vec<Line<'static>> {
    let row = |name: &'static str, protocol: fn(ProtocolRates) -> ProtocolRate| {
        let rates = stats
            .map(|stats| Directional::from_fn(|direction| protocol(stats[direction].protocols)));
        let share = stats.zip(rates).map(|(stats, rates)| {
            let share = packet_share(
                rates.ingress.packets + rates.egress.packets,
                stats.ingress.interval_packets + stats.egress.interval_packets,
            );
            format!("{share:.1}%")
        });
        Row {
            label: name.into(),
            share: Some(share.unwrap_or_else(|| UNAVAILABLE.to_owned())),
            ..Row::rates(
                name,
                rates.map(|rates| Directional::from_fn(|direction| rates[direction].rate)),
            )
        }
    };
    let rows = [
        row("TCP", |rates| rates.tcp),
        row("UDP", |rates| rates.udp),
        row("ICMP", |rates| rates.icmp),
        row("OTHER", |rates| rates.other),
    ];
    table("PROTOCOL", &rows, directions, width)
}

/// Shows one direction below the other if they do not fit side by side.
pub(super) fn table(
    title: &str,
    rows: &[Row],
    directions: &[Direction],
    width: usize,
) -> Vec<Line<'static>> {
    // Aligned with the graphs, the second direction does not move when a number grows.
    for second_column in [charts::second_column(width), 0] {
        let lines = side_by_side(title, rows, directions, second_column);
        if directions.len() == 1 || lines.iter().all(|line| line.width() <= width) {
            return lines;
        }
    }
    directions
        .iter()
        .flat_map(|&direction| side_by_side(title, rows, &[direction], 0))
        .collect()
}

/// `second_column` is the first column where the second direction can start.
fn side_by_side(
    title: &str,
    rows: &[Row],
    directions: &[Direction],
    second_column: usize,
) -> Vec<Line<'static>> {
    let cells: Vec<Vec<Quantities>> = rows
        .iter()
        .map(|row| {
            directions
                .iter()
                .map(|&direction| match &row.values {
                    Some(values) => values[direction].clone(),
                    None => [unavailable(), unavailable()],
                })
                .collect()
        })
        .collect();
    let widest = |column: usize, quantity: usize, text: fn(&Quantity) -> &str| {
        cells
            .iter()
            .map(|row| text(&row[column][quantity]).chars().count())
            .max()
            .unwrap_or(0)
    };

    let mut header = format!("{title:<LABEL_WIDTH$}");
    let mut lines: Vec<_> = rows
        .iter()
        .map(|row| {
            let padding = LABEL_WIDTH.saturating_sub(row.label.width());
            Line::from(vec![row.label.clone(), " ".repeat(padding).into()])
        })
        .collect();
    for (column, direction) in directions.iter().enumerate() {
        let gap = match column {
            0 => String::new(),
            _ => " ".repeat(second_column.saturating_sub(header.chars().count()).max(4)),
        };
        let mut column_width = 0;
        for quantity in 0..2 {
            let number_width = widest(column, quantity, |quantity| &quantity.number);
            let unit_width = widest(column, quantity, |quantity| &quantity.unit);
            let gap = if quantity > 0 { "   " } else { &gap };
            for (line, row) in lines.iter_mut().zip(&cells) {
                let Quantity {
                    number,
                    unit,
                    color,
                } = &row[column][quantity];
                let text = format!("{gap}{number:>number_width$} {unit:<unit_width$}");
                line.push_span(Span::styled(text, Style::new().fg(*color)));
            }
            column_width += gap.len() + number_width + 1 + unit_width;
        }
        let label_width = column_width - gap.len();
        header += &format!("{gap}{:<label_width$}", direction.label());
    }
    if rows.iter().any(|row| row.share.is_some()) {
        header += "    SHARE";
        for (line, row) in lines.iter_mut().zip(rows) {
            let share = row.share.as_deref().unwrap_or_default();
            line.push_span(format!("   {share:>6}"));
        }
    }
    lines.insert(0, Line::from(theme::section(header)));
    lines
}
