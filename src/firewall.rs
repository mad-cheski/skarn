mod capture;
mod flows;
mod rules;
mod stats;

use anyhow::Context;
use anyhow::Result;
use libbpf_rs::Link;
use libbpf_rs::MapHandle;
use libbpf_rs::OpenObject;
use libbpf_rs::skel::{OpenSkel, SkelBuilder};
use nix::net::if_::if_nametoindex;
use std::{ffi::OsStr, mem::MaybeUninit};

use crate::bpf;

#[cfg(test)]
pub(crate) use self::capture::sample_packet;
pub(crate) use self::capture::{CAPTURE_BYTES, Capture, Network, Packet, TcpHeader};
pub(crate) use self::flows::{FlowCounters, FlowKey, protocol_name};
pub(crate) use self::rules::Action;
pub(crate) use crate::bpf::types::{ingress_stats as IngressStats, traffic_stats as TrafficStats};

pub(crate) struct Firewall<'obj> {
    _link: Option<Link>,
    skel: bpf::XdpSkel<'obj>,
    packet_count: MapHandle,
    ipv4_src_rules: MapHandle,
}

impl<'obj> Firewall<'obj> {
    pub(crate) fn load(object: &'obj mut MaybeUninit<OpenObject>) -> Result<Self> {
        let builder = bpf::XdpSkelBuilder::default();

        let open_skel = builder.open(object).context("Cant open BPF object")?;

        let skel = open_skel.load().context("Cant load BPF object")?;

        let packet_count = MapHandle::try_from(&skel.maps.packet_count)?;

        let ipv4_src_rules = MapHandle::try_from(&skel.maps.ipv4_src_rules)?;

        Ok(Self {
            _link: None,
            skel,
            packet_count,
            ipv4_src_rules,
        })
    }

    pub(crate) fn attach(&mut self, interface: &OsStr) -> Result<()> {
        let ifindex = if_nametoindex(interface).context("Cant get ifindex")?;
        self.attach_at(ifindex)
    }

    pub(crate) fn attach_at(&mut self, ifindex: u32) -> Result<()> {
        let ifindex = i32::try_from(ifindex).context("Cant convert ifindex to i32")?;

        self._link = Some(
            self.skel
                .progs
                .xdp_ingress
                .attach_xdp(ifindex)
                .context("Cant attach XDP object")?,
        );

        Ok(())
    }
}
