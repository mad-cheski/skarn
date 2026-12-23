use super::Firewall;
use anyhow::Result;
use libbpf_rs::{MapCore, MapFlags};
use std::net::Ipv4Addr;

#[repr(u8)]
#[derive(Debug, Clone, Copy)]
pub(crate) enum Action {
    Pass = 0,
    Drop = 1,
}

impl Firewall<'_> {
    pub(crate) fn add_ipv4_src_rule(&self, ip: Ipv4Addr, action: Action) -> Result<()> {
        let key = ip.octets();
        let action_bytes = [action as u8];

        self.ipv4_src_rules
            .update(&key, &action_bytes, MapFlags::ANY)?;

        Ok(())
    }

    #[allow(dead_code)]
    pub(crate) fn remove_ipv4_src_rule(&self, ip: Ipv4Addr) -> Result<()> {
        let key = ip.octets();

        self.ipv4_src_rules.delete(&key)?;
        Ok(())
    }
}
