use super::Firewall;
use anyhow::Result;
use libbpf_rs::{MapCore, MapFlags};
use std::net::Ipv4Addr;

pub(crate) struct Rule {}

/// Values must match `enum skarn_action` in `bpf/include/common.h`.
#[repr(u8)]
#[derive(Debug, Clone, Copy)]
pub(crate) enum Action {
    Drop = 0,
    Pass = 1,
}

impl Firewall<'_> {
    pub(crate) fn add_ipv4_src_rule(&self, ip: Ipv4Addr, action: Action) -> Result<()> {
        let key = ip.octets();
        let action_bytes = [action as u8];

        self.skel
            .maps
            .ipv4_src_rules
            .update(&key, &action_bytes, MapFlags::ANY)?;

        Ok(())
    }

    #[allow(dead_code)]
    pub(crate) fn remove_ipv4_src_rule(&self, ip: Ipv4Addr) -> Result<()> {
        let key = ip.octets();

        self.skel.maps.ipv4_src_rules.delete(&key)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::mem::MaybeUninit;

    use libbpf_rs::ProgramInput;

    use super::*;

    const XDP_DROP: u32 = 1;
    const XDP_PASS: u32 = 2;

    fn verdict(firewall: &Firewall, source: Ipv4Addr) -> Result<u32> {
        // Ethernet, then a 20-byte IPv4 header and an 8-byte UDP header.
        let mut frame = [0u8; 64];
        frame[12..14].copy_from_slice(&0x0800u16.to_be_bytes());
        frame[14] = 0x45;
        frame[16..18].copy_from_slice(&28u16.to_be_bytes());
        frame[22] = 64;
        frame[23] = 17;
        frame[26..30].copy_from_slice(&source.octets());
        frame[30..34].copy_from_slice(&[192, 0, 2, 1]);
        frame[38..40].copy_from_slice(&8u16.to_be_bytes());

        let output = firewall.skel.progs.filter_xdp.test_run(ProgramInput {
            data_in: Some(&frame),
            ..ProgramInput::default()
        })?;
        Ok(output.return_value)
    }

    #[test]
    #[ignore = "requires root to load the BPF program"]
    fn kernel_applies_source_rules() -> Result<()> {
        let mut object = MaybeUninit::uninit();
        let firewall = Firewall::load(&mut object)?;
        let blocked = Ipv4Addr::new(192, 0, 2, 2);
        let allowed = Ipv4Addr::new(192, 0, 2, 3);
        let unlisted = Ipv4Addr::new(192, 0, 2, 4);

        firewall.add_ipv4_src_rule(blocked, Action::Drop)?;
        firewall.add_ipv4_src_rule(allowed, Action::Pass)?;
        assert_eq!(verdict(&firewall, blocked)?, XDP_DROP);
        assert_eq!(verdict(&firewall, allowed)?, XDP_PASS);
        assert_eq!(verdict(&firewall, unlisted)?, XDP_PASS);

        firewall.remove_ipv4_src_rule(blocked)?;
        assert_eq!(verdict(&firewall, blocked)?, XDP_PASS);
        Ok(())
    }
}
