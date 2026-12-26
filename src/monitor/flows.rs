use std::{
    collections::HashMap,
    net::{IpAddr, SocketAddr},
    os::fd::{AsFd, AsRawFd},
    ptr,
};

use anyhow::{Context, Result, ensure};
use libbpf_rs::{MapCore, MapHandle, MapMut, libbpf_sys};
use nix::errno::Errno;

use crate::bpf::types::{flow_key_v4, flow_key_v6, skarn_flow_stats};

/// Both directions of a flow share one key.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) struct FlowKey {
    /// Destination of incoming packets and source of outgoing ones.
    pub(crate) local: SocketAddr,
    pub(crate) remote: SocketAddr,
    pub(crate) protocol: u8,
}

impl From<flow_key_v4> for FlowKey {
    fn from(key: flow_key_v4) -> Self {
        let address =
            |ip: u32, port| SocketAddr::new(IpAddr::from(ip.to_ne_bytes()), u16::from_be(port));
        Self {
            local: address(key.local_ip, key.local_port),
            remote: address(key.remote_ip, key.remote_port),
            protocol: key.protocol,
        }
    }
}

impl From<flow_key_v6> for FlowKey {
    fn from(key: flow_key_v6) -> Self {
        let address = |ip: [u8; 16], port| SocketAddr::new(IpAddr::from(ip), u16::from_be(port));
        Self {
            local: address(key.local_ip, key.local_port),
            remote: address(key.remote_ip, key.remote_port),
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
    v4: MapReader<flow_key_v4>,
    v6: MapReader<flow_key_v6>,
}

impl FlowReader {
    pub(super) fn new(v4: &MapMut, v6: &MapMut) -> Result<Self> {
        let duplicate = "Failed to duplicate a flow map";
        Ok(Self {
            v4: MapReader::new(MapHandle::try_from(v4).context(duplicate)?),
            v6: MapReader::new(MapHandle::try_from(v6).context(duplicate)?),
        })
    }

    pub(crate) fn read(&mut self) -> Result<FlowCounters> {
        let mut flows = FlowCounters::new();
        self.v4
            .read_into(&mut flows)
            .context("Failed to read the IPv4 flow map")?;
        self.v6
            .read_into(&mut flows)
            .context("Failed to read the IPv6 flow map")?;
        Ok(flows)
    }
}

struct MapReader<K> {
    map: MapHandle,
    limit: usize,
    keys: Vec<K>,
    values: Vec<skarn_flow_stats>,
}

impl<K: Copy + Default + Into<FlowKey>> MapReader<K> {
    fn new(map: MapHandle) -> Self {
        let limit = map.max_entries() as usize;
        let batch_size = limit.min(256);
        Self {
            map,
            limit,
            keys: vec![K::default(); batch_size],
            values: vec![skarn_flow_stats::default(); batch_size],
        }
    }

    fn read_into(&mut self, flows: &mut FlowCounters) -> Result<()> {
        debug_assert_eq!(self.map.key_size() as usize, size_of::<K>());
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
                    return Err(Errno::from_raw(-result).into());
                }
            }

            let count = count as usize;
            flows.extend(
                self.keys[..count]
                    .iter()
                    .copied()
                    .map(K::into)
                    .zip(self.values[..count].iter().copied()),
            );
            if result == -(Errno::ENOENT as i32) {
                return Ok(());
            }
            cursor = Some(next);
        }
    }
}
