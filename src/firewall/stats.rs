use super::{Firewall, IngressStats, TrafficStats};
use anyhow::{Context, Result, bail};
use libbpf_rs::{MapCore, MapFlags, MapHandle};

pub(crate) struct TrafficCounter {
    map: MapHandle,
}

impl TrafficCounter {
    pub(crate) fn read(&self) -> Result<IngressStats> {
        let key: u32 = 0;
        let key_bytes = key.to_ne_bytes();
        let values = self
            .map
            .lookup_percpu(&key_bytes, MapFlags::ANY)
            .context("Failed to lookup traffic stats")?
            .context("Traffic stats not found")?;

        sum_per_cpu(&values)
    }
}

impl Firewall<'_> {
    pub(crate) fn traffic_counter(&self) -> Result<TrafficCounter> {
        let map = MapHandle::try_from(&self.packet_count)
            .context("Failed to duplicate traffic stats map")?;
        Ok(TrafficCounter { map })
    }
}

fn sum_per_cpu(values: &[Vec<u8>]) -> Result<IngressStats> {
    let mut totals = IngressStats::default();

    for value in values {
        let (
            [
                packets,
                bytes,
                tcp_packets,
                tcp_bytes,
                udp_packets,
                udp_bytes,
                icmp_packets,
                icmp_bytes,
            ],
            [],
        ) = value.as_chunks::<8>()
        else {
            bail!("Invalid traffic stats size");
        };

        add_counts(&mut totals.total, packets, bytes);
        add_counts(&mut totals.tcp, tcp_packets, tcp_bytes);
        add_counts(&mut totals.udp, udp_packets, udp_bytes);
        add_counts(&mut totals.icmp, icmp_packets, icmp_bytes);
    }

    Ok(totals)
}

fn add_counts(stats: &mut TrafficStats, packets: &[u8; 8], bytes: &[u8; 8]) {
    stats.packets = stats.packets.wrapping_add(u64::from_ne_bytes(*packets));
    stats.bytes = stats.bytes.wrapping_add(u64::from_ne_bytes(*bytes));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sums_packets_and_bytes_across_cpus() -> Result<()> {
        let first_cpu = [3u64, 300, 1, 100, 2, 200, 0, 0]
            .map(u64::to_ne_bytes)
            .concat();
        let second_cpu = [6u64, 600, 3, 300, 1, 100, 2, 200]
            .map(u64::to_ne_bytes)
            .concat();

        let totals = sum_per_cpu(&[first_cpu, second_cpu])?;

        assert_eq!((totals.total.packets, totals.total.bytes), (9, 900));
        assert_eq!((totals.tcp.packets, totals.tcp.bytes), (4, 400));
        assert_eq!((totals.udp.packets, totals.udp.bytes), (3, 300));
        assert_eq!((totals.icmp.packets, totals.icmp.bytes), (2, 200));
        Ok(())
    }
}
