use std::time::{Duration, Instant};

use super::Snapshot;

pub(crate) struct Collector {
    previous_packets: u64,
    last_sample: Instant,
}

impl Collector {
    pub(crate) fn new(packets: u64) -> Self {
        Self {
            previous_packets: packets,
            last_sample: Instant::now(),
        }
    }

    pub(crate) fn sample(&mut self, packets: u64) -> Snapshot {
        let now = Instant::now();
        let elapsed = now.duration_since(self.last_sample);

        let pps = calculate_pps(self.previous_packets, packets, elapsed);

        self.last_sample = now;
        self.previous_packets = packets;

        Snapshot { packets, pps }
    }
}

fn calculate_pps(previous: u64, current: u64, elapsed: Duration) -> f64 {
    if elapsed.is_zero() {
        return 0.00;
    }

    let delta_packets = current.saturating_sub(previous);
    delta_packets as f64 / elapsed.as_secs_f64()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn calculates_pps() {
        let elapsed = Duration::from_secs(1);
        let pps = calculate_pps(100, 200, elapsed);

        assert_eq!(pps, 100.0);
    }

    #[test]
    fn calculates_fractional_interval() {
        let elapsed = Duration::from_millis(500);
        let pps = calculate_pps(100, 200, elapsed);

        assert_eq!(pps, 200.0);
    }
}
