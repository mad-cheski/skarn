//! The services of this machine, which wait for traffic from any remote end.

use std::{fmt, fs, ops::RangeInclusive, time::Duration};

use super::{Process, TcpMetrics};
use crate::monitor::protocol_name;

/// The kernel default, for a machine that does not tell its own.
const TEMPORARY_PORTS: RangeInclusive<u16> = 32768..=60999;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) struct Service {
    pub(crate) protocol: u8,
    pub(crate) port: u16,
    pub(crate) process: Process,
}

impl fmt::Display for Service {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let Self {
            protocol,
            port,
            process,
        } = self;
        write!(f, "{} :{port} {process}", protocol_name(*protocol))
    }
}

/// What the kernel measured in a TCP connection since it opened.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct ConnectionHealth {
    /// Nothing until the first measurement.
    pub(crate) rtt: Option<Duration>,
    pub(crate) retransmitted: u32,
    /// Segments with data.
    pub(crate) sent: u32,
}

impl From<&TcpMetrics> for ConnectionHealth {
    fn from(metrics: &TcpMetrics) -> Self {
        Self {
            rtt: metrics.rtt,
            retransmitted: metrics.retransmitted,
            sent: metrics.data_segments_sent,
        }
    }
}

/// Ports that the kernel gives to clients.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct TemporaryPorts(RangeInclusive<u16>);

impl Default for TemporaryPorts {
    fn default() -> Self {
        Self(TEMPORARY_PORTS)
    }
}

impl TemporaryPorts {
    pub(super) fn read() -> Self {
        fs::read_to_string("/proc/sys/net/ipv4/ip_local_port_range")
            .ok()
            .and_then(|range| Self::parse(&range))
            .unwrap_or_default()
    }

    fn parse(range: &str) -> Option<Self> {
        let mut ports = range.split_whitespace().map(str::parse);
        Some(Self(ports.next()?.ok()?..=ports.next()?.ok()?))
    }

    pub(super) fn contains(&self, port: u16) -> bool {
        self.0.contains(&port)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_the_range_of_temporary_ports() {
        let ports = TemporaryPorts::parse("1024\t2000\n").unwrap();
        assert!(ports.contains(1024) && ports.contains(2000));
        assert!(!ports.contains(1023) && !ports.contains(2001));
        assert_eq!(TemporaryPorts::parse("1024"), None);
        assert_eq!(TemporaryPorts::parse("a b"), None);
    }

    #[test]
    fn names_a_service_by_its_port_and_process() {
        let service = Service {
            protocol: 6,
            port: 443,
            process: Process::new(812, "nginx"),
        };
        assert_eq!(service.to_string(), "TCP :443 nginx (812)");
    }
}
