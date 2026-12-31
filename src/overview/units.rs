//! Decimal units, so small and large rates are both readable.

use std::time::Duration;

const RATE_UNITS: [&str; 5] = ["bps", "Kbps", "Mbps", "Gbps", "Tbps"];

/// Returns a number with three significant digits and its unit.
pub(super) fn bandwidth(mbps: f64) -> (String, &'static str) {
    let mut value = mbps * 1_000_000.0;
    let mut unit = 0;
    // From this value on, rounding would show 1000.
    while value >= 999.5 && unit < RATE_UNITS.len() - 1 {
        value /= 1000.0;
        unit += 1;
    }
    let decimals = match value {
        _ if unit == 0 => 0,
        ..9.995 => 2,
        ..99.95 => 1,
        _ => 0,
    };
    (format!("{value:.decimals$}"), RATE_UNITS[unit])
}

/// A short label for a round number, such as `500M`.
pub(super) fn axis_label(value: f64) -> String {
    let (divisor, suffix) = match value {
        1e12.. => (1e12, "T"),
        1e9.. => (1e9, "G"),
        1e6.. => (1e6, "M"),
        1e3.. => (1e3, "K"),
        _ => (1.0, ""),
    };
    format!("{:.0}{suffix}", value / divisor)
}

pub(super) fn latency(latency: Duration) -> String {
    let microseconds = latency.as_micros();
    match microseconds {
        0..1000 => format!("{microseconds} µs"),
        1000..1_000_000 => format!("{:.1} ms", latency.as_secs_f64() * 1e3),
        _ => format!("{:.2} s", latency.as_secs_f64()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keeps_three_digits_in_every_unit() {
        for (mbps, expected) in [
            (0.0, "0 bps"),
            (0.000_512, "512 bps"),
            (0.003, "3.00 Kbps"),
            (0.9994, "999 Kbps"),
            (0.9996, "1.00 Mbps"),
            (9.996, "10.0 Mbps"),
            (42.31, "42.3 Mbps"),
            (99.96, "100 Mbps"),
            (9_999.99, "10.0 Gbps"),
            (2_000_000.0, "2.00 Tbps"),
        ] {
            let (number, unit) = bandwidth(mbps);
            assert_eq!(format!("{number} {unit}"), expected);
        }
    }

    #[test]
    fn labels_an_axis_with_a_suffix() {
        for (value, expected) in [(50.0, "50"), (2e3, "2K"), (5e8, "500M"), (1e9, "1G")] {
            assert_eq!(axis_label(value), expected);
        }
    }
}
