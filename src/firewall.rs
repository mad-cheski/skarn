mod rules;

use std::{ffi::OsStr, mem::MaybeUninit};

use anyhow::{Context, Result};
use libbpf_rs::{
    Link, OpenObject,
    skel::{OpenSkel, SkelBuilder},
};
use nix::net::if_::if_nametoindex;

use crate::{
    bpf::{self, filter_xdp},
    monitor::TrafficCounter,
};

pub(crate) use self::rules::Action;

/// Counts traffic and applies source rules with the filter XDP program.
pub(crate) struct Firewall<'obj> {
    _link: Option<Link>,
    skel: filter_xdp::FilterXdpSkel<'obj>,
}

impl<'obj> Firewall<'obj> {
    pub(crate) fn load(object: &'obj mut MaybeUninit<OpenObject>) -> Result<Self> {
        let skel = filter_xdp::FilterXdpSkelBuilder::default()
            .open(object)
            .context("Cant open the filter XDP program")?
            .load()
            .context("Cant load the filter XDP program")?;
        Ok(Self { _link: None, skel })
    }

    pub(crate) fn attach(&mut self, interface: &OsStr) -> Result<()> {
        let ifindex = if_nametoindex(interface).context("Cant get ifindex")?;
        self._link = Some(bpf::attach_xdp(&self.skel.progs.filter_xdp, ifindex)?);
        Ok(())
    }

    /// Counts only the totals, not each protocol.
    pub(crate) fn traffic_counter(&self) -> Result<TrafficCounter> {
        TrafficCounter::new(&self.skel.maps.packet_count)
    }
}
