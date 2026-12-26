mod collector;

use anyhow::{Result, anyhow};
use std::{
    sync::{
        Arc, RwLock,
        mpsc::{Receiver, RecvTimeoutError},
    },
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};

use crate::firewall::IngressStats;

pub(crate) use self::collector::{Collector, calculate_rate, counter_delta, packet_share};

#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct TrafficRate {
    pub(crate) mbps: f64,
    pub(crate) pps: f64,
}

#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct ProtocolRate {
    pub(crate) traffic: TrafficRate,
    pub(crate) share: f64,
}

#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct ProtocolRates {
    pub(crate) tcp: ProtocolRate,
    pub(crate) udp: ProtocolRate,
    pub(crate) icmp: ProtocolRate,
}

#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct Snapshot {
    pub(crate) packets: u64,
    pub(crate) bytes: u64,
    pub(crate) interval_packets: u64,
    pub(crate) current: TrafficRate,
    pub(crate) average: TrafficRate,
    pub(crate) peak: TrafficRate,
    pub(crate) protocols: ProtocolRates,
}

#[derive(Clone)]
pub(crate) struct Metrics {
    snapshot: Arc<RwLock<Snapshot>>,
}

impl Metrics {
    pub(crate) fn new() -> Self {
        Self {
            snapshot: Arc::new(RwLock::new(Snapshot::default())),
        }
    }

    pub(crate) fn start<F>(
        &self,
        mut read_stats: F,
        shutdown: Receiver<()>,
        mut on_sample: impl FnMut(&Self) -> Result<()> + Send + 'static,
    ) -> JoinHandle<Result<()>>
    where
        F: FnMut() -> Result<IngressStats> + Send + 'static,
    {
        let metrics = self.clone();

        thread::spawn(move || {
            let mut collector = Collector::new(read_stats()?, Instant::now());

            loop {
                match shutdown.recv_timeout(Duration::from_secs(1)) {
                    Ok(()) | Err(RecvTimeoutError::Disconnected) => return Ok(()),

                    Err(RecvTimeoutError::Timeout) => {
                        let stats = read_stats()?;
                        let snapshot = collector.sample(stats);

                        metrics.update(snapshot)?;
                        on_sample(&metrics)?;
                    }
                }
            }
        })
    }

    pub(crate) fn snapshot(&self) -> Result<Snapshot> {
        let guard = self
            .snapshot
            .read()
            .map_err(|_| anyhow!("Snapshot lock poisoned"))?;

        Ok(*guard)
    }

    pub(crate) fn update(&self, snapshot: Snapshot) -> Result<()> {
        let mut guard = self
            .snapshot
            .write()
            .map_err(|_| anyhow!("Snapshot lock poisoned"))?;

        *guard = snapshot;

        Ok(())
    }
}
