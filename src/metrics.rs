mod collector;

pub(crate) use self::collector::{Collector, calculate_rate, counter_delta, packet_share};

#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct TrafficRate {
    pub(crate) mbps: f64,
    pub(crate) pps: f64,
}

#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct ProtocolRate {
    pub(crate) rate: TrafficRate,
    pub(crate) packets: u64,
}

#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct ProtocolRates {
    pub(crate) tcp: ProtocolRate,
    pub(crate) udp: ProtocolRate,
    pub(crate) icmp: ProtocolRate,
    /// Every packet that is not TCP, UDP or ICMP, such as ARP.
    pub(crate) other: ProtocolRate,
}

/// Traffic in one direction.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct Snapshot {
    pub(crate) packets: u64,
    pub(crate) bytes: u64,
    /// Packets since the previous sample.
    pub(crate) interval_packets: u64,
    pub(crate) current: TrafficRate,
    pub(crate) average: TrafficRate,
    pub(crate) peak: TrafficRate,
    pub(crate) protocols: ProtocolRates,
}
