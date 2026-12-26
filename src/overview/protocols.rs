use ratatui::{style::Stylize, text::Line};

use super::UNAVAILABLE;
use crate::metrics::{ProtocolRate, Snapshot};

pub(super) fn lines(stats: Option<Snapshot>, width: usize) -> [Line<'static>; 4] {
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
    ];
    let [protocol_width, pps_width, bandwidth_width, share_width] = std::array::from_fn(|column| {
        rows.iter()
            .map(|row| row[column].chars().count())
            .max()
            .unwrap_or(0)
    });
    let table_width = protocol_width + pps_width + bandwidth_width + share_width;
    let gap = if table_width + 6 <= width { "  " } else { " " };

    let [header, tcp, udp, icmp] = rows.map(|[protocol, pps, bandwidth, share]| {
        Line::from(format!(
            "{protocol:<protocol_width$}{gap}{pps:>pps_width$}{gap}{bandwidth:>bandwidth_width$}{gap}{share:>share_width$}"
        ))
    });
    [header.bold(), tcp, udp, icmp]
}
