use anyhow::{Result, anyhow};
use std::sync::{Arc, RwLock};
mod collector;

#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct Snapshot {
    pub(crate) packets: u64,
    pub(crate) pps: f64,
}

pub(crate) struct Metrics {
    snapshot: Arc<RwLock<Snapshot>>,
}

impl Metrics {
    pub(crate) fn new() -> Self {
        Self {
            snapshot: Arc::new(RwLock::new(Snapshot::default())),
        }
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
