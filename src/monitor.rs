mod capture;
mod flows;
mod stats;

use std::{
    mem::MaybeUninit,
    ops::{Index, IndexMut},
};

use anyhow::Result;
use libbpf_rs::{
    Link, OpenObject,
    skel::{OpenSkel, SkelBuilder},
};

use crate::bpf::{self, default};

#[cfg(test)]
pub(crate) use self::capture::sample_packet;
pub(crate) use self::capture::{CAPTURE_BYTES, Capture, Network, Packet, TcpHeader};
pub(crate) use self::flows::{FlowCounters, FlowKey, FlowReader, protocol_name};
pub(crate) use self::stats::TrafficCounter;
pub(crate) use crate::bpf::types::{
    interface_stats as InterfaceStats, traffic_stats as TrafficStats,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Direction {
    Ingress,
    Egress,
}

impl Direction {
    pub(crate) const BOTH: [Self; 2] = [Self::Ingress, Self::Egress];

    pub(crate) fn label(self) -> &'static str {
        match self {
            Self::Ingress => "IN",
            Self::Egress => "OUT",
        }
    }
}

/// The same value for incoming and outgoing traffic.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct Directional<T> {
    pub(crate) ingress: T,
    pub(crate) egress: T,
}

impl<T> Directional<T> {
    pub(crate) fn from_fn(mut value: impl FnMut(Direction) -> T) -> Self {
        Self {
            ingress: value(Direction::Ingress),
            egress: value(Direction::Egress),
        }
    }
}

impl Directional<TrafficStats> {
    pub(crate) fn total(self) -> TrafficStats {
        TrafficStats {
            packets: self.ingress.packets.saturating_add(self.egress.packets),
            bytes: self.ingress.bytes.saturating_add(self.egress.bytes),
        }
    }
}

impl<T> Index<Direction> for Directional<T> {
    type Output = T;

    fn index(&self, direction: Direction) -> &T {
        match direction {
            Direction::Ingress => &self.ingress,
            Direction::Egress => &self.egress,
        }
    }
}

impl<T> IndexMut<Direction> for Directional<T> {
    fn index_mut(&mut self, direction: Direction) -> &mut T {
        match direction {
            Direction::Ingress => &mut self.ingress,
            Direction::Egress => &mut self.egress,
        }
    }
}

/// Counts traffic, tracks flows and captures headers. XDP reads incoming packets, and TCX
/// reads outgoing ones.
pub(crate) struct Monitor<'obj> {
    links: Vec<Link>,
    skel: default::DefaultSkel<'obj>,
}

impl<'obj> Monitor<'obj> {
    pub(crate) fn load(object: &'obj mut MaybeUninit<OpenObject>) -> Result<Self> {
        bpf::collect_log();
        let skel = default::DefaultSkelBuilder::default()
            .open(object)
            .and_then(|skel| skel.load())
            .map_err(bpf::load_error)?;
        Ok(Self {
            links: Vec::new(),
            skel,
        })
    }

    pub(crate) fn attach_ingress(&mut self, ifindex: u32) -> Result<()> {
        let link = bpf::attach_xdp(&self.skel.progs.default_xdp, ifindex)?;
        self.links.push(link);
        Ok(())
    }

    pub(crate) fn attach_egress(&mut self, ifindex: u32) -> Result<()> {
        let link = bpf::attach_egress(&self.skel.progs.default_egress, ifindex)?;
        self.links.push(link);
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
