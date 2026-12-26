use std::time::{Duration, Instant};

use super::{ProtocolRate, ProtocolRates, Snapshot, TrafficRate};
use crate::monitor::{IngressStats, TrafficStats};

pub(crate) struct Collector {
    initial: TrafficStats,
    totals_base: TrafficStats,
    previous: IngressStats,
    started: Instant,
    last_sample: Instant,
    peak: TrafficRate,
}

impl Collector {
    pub(crate) fn new(initial: IngressStats, started: Instant) -> Self {
        Self {
            initial: initial.total,
            totals_base: TrafficStats::default(),
            previous: initial,
            started,
            last_sample: started,
            peak: TrafficRate::default(),
        }
    }

    pub(crate) fn reset(&mut self, baseline: IngressStats, now: Instant) {
        *self = Self::new(baseline, now);
        self.totals_base = baseline.total;
    }

    pub(crate) fn sample(&mut self, stats: IngressStats) -> Snapshot {
        self.sample_at(stats, Instant::now())
    }

    fn sample_at(&mut self, stats: IngressStats, now: Instant) -> Snapshot {
        let elapsed = now.duration_since(self.last_sample);
        let interval = counter_delta(stats.total, self.previous.total);
        let tcp = counter_delta(stats.tcp, self.previous.tcp);
        let udp = counter_delta(stats.udp, self.previous.udp);
        let icmp = counter_delta(stats.icmp, self.previous.icmp);
        // A lookup can overlap a packet update on another CPU.
        let classified = TrafficStats {
            packets: tcp.packets + udp.packets + icmp.packets,
            bytes: tcp.bytes + udp.bytes + icmp.bytes,
        };
        let other = counter_delta(interval, classified);
        let total_packets = interval.packets.max(classified.packets);
        let current = calculate_rate(interval, elapsed);
        let average = calculate_rate(
            counter_delta(stats.total, self.initial),
            now.duration_since(self.started),
        );
        self.peak.mbps = self.peak.mbps.max(current.mbps);
        self.peak.pps = self.peak.pps.max(current.pps);
        self.last_sample = now;
        self.previous = stats;

        let totals = counter_delta(stats.total, self.totals_base);
        Snapshot {
            packets: totals.packets,
            bytes: totals.bytes,
            interval_packets: interval.packets,
            current,
            average,
            peak: self.peak,
            protocols: ProtocolRates {
                tcp: protocol_rate(tcp, total_packets, elapsed),
                udp: protocol_rate(udp, total_packets, elapsed),
                icmp: protocol_rate(icmp, total_packets, elapsed),
                other: protocol_rate(other, total_packets, elapsed),
            },
        }
    }
}

fn protocol_rate(stats: TrafficStats, total_packets: u64, elapsed: Duration) -> ProtocolRate {
    ProtocolRate {
        traffic: calculate_rate(stats, elapsed),
        share: packet_share(stats.packets, total_packets),
    }
}

pub(crate) fn packet_share(packets: u64, total_packets: u64) -> f64 {
    if total_packets == 0 {
        0.0
    } else {
        packets as f64 * 100.0 / total_packets as f64
    }
}

pub(crate) fn counter_delta(current: TrafficStats, previous: TrafficStats) -> TrafficStats {
    TrafficStats {
        packets: current.packets.saturating_sub(previous.packets),
        bytes: current.bytes.saturating_sub(previous.bytes),
    }
}

pub(crate) fn calculate_rate(stats: TrafficStats, elapsed: Duration) -> TrafficRate {
    if elapsed.is_zero() {
        return TrafficRate::default();
    }

    let seconds = elapsed.as_secs_f64();
    TrafficRate {
        mbps: stats.bytes as f64 * 8.0 / (seconds * 1_000_000.0),
        pps: stats.packets as f64 / seconds,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn totals(packets: u64, bytes: u64) -> IngressStats {
        IngressStats {
            total: TrafficStats { packets, bytes },
            ..IngressStats::default()
        }
    }

    #[test]
    fn calculates_pps() {
        let mut collector = Collector::new(totals(100, 0), Instant::now());
        let now = collector.started + Duration::from_secs(1);
        let snapshot = collector.sample_at(totals(200, 0), now);

        assert_eq!(snapshot.current.pps, 100.0);
    }

    #[test]
    fn calculates_fractional_interval() {
        let mut collector = Collector::new(totals(100, 0), Instant::now());
        let now = collector.started + Duration::from_millis(500);
        let snapshot = collector.sample_at(totals(200, 125_000), now);

        assert_eq!(snapshot.current.pps, 200.0);
        assert_eq!(snapshot.current.mbps, 2.0);
    }

    #[test]
    fn tracks_session_average_and_independent_peaks_through_an_idle_interval() {
        let started = Instant::now();
        let mut collector = Collector::new(IngressStats::default(), started);
        collector.sample_at(totals(400, 1_000_000), started + Duration::from_secs(2));
        let totals = totals(450, 2_000_000);
        let active = collector.sample_at(totals, started + Duration::from_secs(3));
        let idle = collector.sample_at(totals, started + Duration::from_secs(4));

        assert_eq!(active.current.mbps, 8.0);
        assert_eq!(active.current.pps, 50.0);
        assert_eq!(active.interval_packets, 50);
        assert_eq!(idle.current.mbps, 0.0);
        assert_eq!(idle.current.pps, 0.0);
        assert_eq!(idle.interval_packets, 0);
        assert_eq!(idle.average.mbps, 4.0);
        assert_eq!(idle.average.pps, 112.5);
        assert_eq!(idle.peak.mbps, 8.0);
        assert_eq!(idle.peak.pps, 200.0);
        assert_eq!(idle.bytes, 2_000_000);
        assert_eq!(idle.packets, 450);
    }

    #[test]
    fn reports_protocol_rates_and_restarts_the_session_from_live_counters() {
        let started = Instant::now();
        let baseline = IngressStats {
            total: TrafficStats {
                packets: 100,
                bytes: 1_000_000,
            },
            tcp: TrafficStats {
                packets: 25,
                bytes: 500_000,
            },
            udp: TrafficStats {
                packets: 10,
                bytes: 50_000,
            },
            icmp: TrafficStats {
                packets: 5,
                bytes: 100_000,
            },
        };
        let mut collector = Collector::new(IngressStats::default(), started);
        collector.sample_at(baseline, started + Duration::from_secs(1));
        collector.reset(baseline, started + Duration::from_secs(2));

        let next = IngressStats {
            total: TrafficStats {
                packets: 120,
                bytes: 1_500_000,
            },
            tcp: TrafficStats {
                packets: 30,
                bytes: 750_000,
            },
            udp: TrafficStats {
                packets: 16,
                bytes: 150_000,
            },
            icmp: TrafficStats {
                packets: 6,
                bytes: 200_000,
            },
        };
        let snapshot = collector.sample_at(next, started + Duration::from_secs(3));
        assert_eq!((snapshot.packets, snapshot.bytes), (20, 500_000));
        assert_eq!(snapshot.average.pps, 20.0);
        assert_eq!(snapshot.peak.pps, 20.0);
        assert_eq!(snapshot.protocols.tcp.traffic.pps, 5.0);
        assert_eq!(snapshot.protocols.tcp.traffic.mbps, 2.0);
        assert_eq!(snapshot.protocols.tcp.share, 25.0);
        assert_eq!(snapshot.protocols.udp.share, 30.0);
        assert_eq!(snapshot.protocols.icmp.share, 5.0);
        assert_eq!(snapshot.protocols.other.share, 40.0);
        assert_eq!(snapshot.protocols.other.traffic.pps, 8.0);
        assert_eq!(snapshot.protocols.other.traffic.mbps, 0.4);
    }
}
