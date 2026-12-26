use std::{
    collections::HashMap,
    net::SocketAddrV4,
    os::fd::{AsFd, AsRawFd},
    ptr,
};

use anyhow::{Context, Result, ensure};
use libbpf_rs::{MapCore, MapHandle, libbpf_sys};
use nix::errno::Errno;

use super::Firewall;
use crate::bpf::types::{flow_key_v4, skarn_flow_stats};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) struct FlowKey {
    pub(crate) source: SocketAddrV4,
    pub(crate) destination: SocketAddrV4,
    pub(crate) protocol: u8,
}

impl From<flow_key_v4> for FlowKey {
    fn from(key: flow_key_v4) -> Self {
        Self {
            source: SocketAddrV4::new(key.src_ip.to_ne_bytes().into(), u16::from_be(key.src_port)),
            destination: SocketAddrV4::new(
                key.dst_ip.to_ne_bytes().into(),
                u16::from_be(key.dst_port),
            ),
            protocol: key.protocol,
        }
    }
}

pub(crate) fn protocol_name(protocol: u8) -> &'static str {
    match protocol {
        6 => "TCP",
        17 => "UDP",
        _ => "IP",
    }
}

pub(crate) type FlowCounters = HashMap<FlowKey, skarn_flow_stats>;

pub(crate) struct FlowReader {
    map: MapHandle,
    limit: usize,
    keys: Vec<flow_key_v4>,
    values: Vec<skarn_flow_stats>,
}

impl Firewall<'_> {
    pub(crate) fn flow_reader(&self) -> Result<FlowReader> {
        let map = &self.skel.maps.flow_stats_v4;
        let limit = map.max_entries() as usize;
        let batch_size = limit.min(256);
        Ok(FlowReader {
            map: MapHandle::try_from(map).context("Failed to duplicate the IPv4 flow map")?,
            limit,
            keys: vec![flow_key_v4::default(); batch_size],
            values: vec![skarn_flow_stats::default(); batch_size],
        })
    }
}

impl FlowReader {
    pub(crate) fn read(&mut self) -> Result<FlowCounters> {
        let mut flows = FlowCounters::new();
        let mut cursor = None::<u32>;

        loop {
            let mut count = self.keys.len() as u32;
            let mut next = 0u32;
            let input = cursor.as_mut().map_or(ptr::null_mut(), ptr::from_mut);
            // Hash maps use a u32 batch cursor. Both typed buffers have room for count entries.
            let result = unsafe {
                libbpf_sys::bpf_map_lookup_batch(
                    self.map.as_fd().as_raw_fd(),
                    input.cast(),
                    ptr::from_mut(&mut next).cast(),
                    self.keys.as_mut_ptr().cast(),
                    self.values.as_mut_ptr().cast(),
                    &mut count,
                    ptr::null(),
                )
            };

            match result {
                result if result == -(Errno::ENOSPC as i32) && self.keys.len() < self.limit => {
                    let size = (self.keys.len() * 2).min(self.limit);
                    self.keys.resize_with(size, Default::default);
                    self.values.resize_with(size, Default::default);
                    continue;
                }
                result if result == -(Errno::EINTR as i32) => continue,
                0 => ensure!(
                    cursor.is_none_or(|cursor| next > cursor),
                    "Flow map cursor stalled"
                ),
                result if result == -(Errno::ENOENT as i32) => {}
                result => {
                    return Err(Errno::from_raw(-result))
                        .context("Failed to read the IPv4 flow map");
                }
            }

            let count = count as usize;
            flows.extend(
                self.keys[..count]
                    .iter()
                    .copied()
                    .map(FlowKey::from)
                    .zip(self.values[..count].iter().copied()),
            );
            if result == -(Errno::ENOENT as i32) {
                return Ok(flows);
            }
            cursor = Some(next);
        }
    }
}
