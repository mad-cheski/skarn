mod capture;
mod flows;
mod stats;

use std::mem::MaybeUninit;

use anyhow::{Context, Result};
use libbpf_rs::{
    Link, OpenObject,
    skel::{OpenSkel, SkelBuilder},
};

use crate::bpf::{self, default_xdp};

#[cfg(test)]
pub(crate) use self::capture::sample_packet;
pub(crate) use self::capture::{CAPTURE_BYTES, Capture, Network, Packet, TcpHeader};
pub(crate) use self::flows::{FlowCounters, FlowKey, FlowReader, protocol_name};
pub(crate) use self::stats::TrafficCounter;
pub(crate) use crate::bpf::types::{ingress_stats as IngressStats, traffic_stats as TrafficStats};

/// Counts traffic, tracks flows and captures headers with the default XDP program.
pub(crate) struct Monitor<'obj> {
    _link: Option<Link>,
    skel: default_xdp::DefaultXdpSkel<'obj>,
}

impl<'obj> Monitor<'obj> {
    pub(crate) fn load(object: &'obj mut MaybeUninit<OpenObject>) -> Result<Self> {
        let skel = default_xdp::DefaultXdpSkelBuilder::default()
            .open(object)
            .context("Cant open the default XDP program")?
            .load()
            .context("Cant load the default XDP program")?;
        Ok(Self { _link: None, skel })
    }

    pub(crate) fn attach_at(&mut self, ifindex: u32) -> Result<()> {
        self._link = Some(bpf::attach_xdp(&self.skel.progs.default_xdp, ifindex)?);
        Ok(())
    }

    pub(crate) fn traffic_counter(&self) -> Result<TrafficCounter> {
        TrafficCounter::new(&self.skel.maps.packet_count)
    }

    pub(crate) fn flow_reader(&self) -> Result<FlowReader> {
        FlowReader::new(&self.skel.maps.flow_stats_v4, &self.skel.maps.flow_stats_v6)
    }

    pub(crate) fn capture(&self) -> Result<Capture> {
        Capture::new(&self.skel.maps.capture_state, &self.skel.maps.capture_ring)
    }
}
