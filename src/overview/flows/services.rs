//! Adds up the flows of each service of this machine.

use std::{
    collections::HashSet,
    net::{IpAddr, Ipv4Addr},
    time::Duration,
};

use super::{FlowEntry, FlowRow, Label};
use crate::{metrics::percentage, sockets::Service};

/// The clients of a service and the health of their open TCP connections.
#[derive(Debug, Clone, Copy, PartialEq)]
pub(super) struct ServiceStats {
    pub(super) clients: usize,
    /// The median, so one slow client does not hide the others.
    pub(super) rtt: Option<Duration>,
    /// Percentage of the segments with data. Nothing before the first one.
    pub(super) retransmitted: Option<f64>,
}

pub(super) struct ServiceTotals {
    row: FlowRow,
    clients: HashSet<IpAddr>,
    rtts: Vec<Duration>,
    retransmitted: u64,
    sent: u64,
}

impl ServiceTotals {
    pub(super) fn new(service: Service) -> Self {
        Self {
            row: FlowRow::empty(Label::Service(service)),
            clients: HashSet::new(),
            rtts: Vec::new(),
            retransmitted: 0,
            sent: 0,
        }
    }

    pub(super) fn add(&mut self, entry: &FlowEntry) {
        self.row.add(entry);
        let remote = entry.key.remote.ip();
        if !remote.is_multicast() && remote != Ipv4Addr::BROADCAST {
            self.clients.insert(remote);
        }
        if let Some(health) = entry.health {
            self.rtts.extend(health.rtt);
            self.retransmitted += u64::from(health.retransmitted);
            self.sent += u64::from(health.sent);
        }
    }

    pub(super) fn into_row(mut self) -> FlowRow {
        let stats = ServiceStats {
            clients: self.clients.len(),
            rtt: median(&mut self.rtts),
            retransmitted: (self.sent > 0).then(|| percentage(self.retransmitted, self.sent)),
        };
        FlowRow {
            service: Some(stats),
            ..self.row
        }
    }
}

/// The lower of the two middle values if there is an even number of them.
fn median(values: &mut [Duration]) -> Option<Duration> {
    let middle = values.len().checked_sub(1)? / 2;
    Some(*values.select_nth_unstable(middle).1)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_the_median_latency() {
        let mut values = [9, 1, 500, 3].map(Duration::from_millis);
        assert_eq!(median(&mut values), Some(Duration::from_millis(3)));
        assert_eq!(median(&mut values[..1]), Some(values[0]));
        assert_eq!(median(&mut []), None);
    }
}
