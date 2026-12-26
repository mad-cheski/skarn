use ratatui::{style::Stylize, text::Line};

use super::{UNAVAILABLE, theme};
use crate::metrics::{ProtocolRate, Snapshot};

pub(super) fn lines(stats: Option<Snapshot>, width: usize) -> [Line<'static>; 5] {
    let rate_row = |name: &str, rate: Option<ProtocolRate>| {
        let (pps, bandwidth, share) = match rate {
            Some(rate) => (
                format!("{:.0}", rate.traffic.pps),
                format!("{:.2} Mbps", rate.traffic.mbps),
                format!("{:.1}%", rate.share),
            ),
            None => (
                UNAVAILABLE.to_owned(),
                UNAVAILABLE.to_owned(),
                UNAVAILABLE.to_owned(),
            ),
        };
        [name.to_owned(), pps, bandwidth, share]
    };
    let rows = [
        ["PROTOCOL", "PPS", "BANDWIDTH", "SHARE"].map(str::to_owned),
        rate_row("TCP", stats.map(|stats| stats.protocols.tcp)),
        rate_row("UDP", stats.map(|stats| stats.protocols.udp)),
        rate_row("ICMP", stats.map(|stats| stats.protocols.icmp)),
        rate_row("OTHER", stats.map(|stats| stats.protocols.other)),
    ];
    let [protocol_width, pps_width, bandwidth_width, share_width] = std::array::from_fn(|column| {
        rows.iter()
            .map(|row| row[column].chars().count())
            .max()
            .unwrap_or(0)
    });
    let table_width = protocol_width + pps_width + bandwidth_width + share_width;
    let gap = if table_width + 6 <= width { "  " } else { " " };

    let [header, tcp, udp, icmp, other] = rows.map(|[protocol, pps, bandwidth, share]| {
        Line::from(vec![
            format!("{protocol:<protocol_width$}{gap}").into(),
            format!("{pps:>pps_width$}{gap}").fg(theme::PACKETS),
            format!("{bandwidth:>bandwidth_width$}{gap}").fg(theme::BANDWIDTH),
            format!("{share:>share_width$}").into(),
        ])
    });
    [
        Line::from(theme::section(header.to_string())),
        tcp,
        udp,
        icmp,
        other,
    ]
}
