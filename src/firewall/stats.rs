use super::Firewall;
use anyhow::{Context, Result};
use libbpf_rs::{MapCore, MapFlags};

impl Firewall<'_> {
    pub(crate) fn packet_count(&self) -> Result<u64> {
        let key: u32 = 0;
        let key_bytes = key.to_ne_bytes();
        let values = self
            .packet_count
            .lookup_percpu(&key_bytes, MapFlags::ANY)
            .context("Failed to lookup packet counter")?
            .context("Packet counter not found")?;

        values.iter().try_fold(0u64, |acc, value| {
            let bytes: [u8; 8] = value
                .as_slice()
                .try_into()
                .context("Invalid packet counter size")?;
            let counter = u64::from_ne_bytes(bytes);

            Ok(acc + counter)
        })
    }
}
