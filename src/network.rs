use std::net::{IpAddr, Ipv4Addr};

use anyhow::{Context, Result};
use futures_util::TryStreamExt;
use rtnetlink::{
    Handle,
    packet_route::{
        AddressFamily,
        address::AddressAttribute,
        link::{LinkAttribute, LinkFlags, LinkXdp, XdpAttached},
    },
};

#[derive(Clone)]
pub(crate) struct NetworkInterface {
    pub(crate) index: u32,
    pub(crate) ipv4_addresses: Option<Vec<(Ipv4Addr, u8)>>,
    pub(crate) mtu: Option<u32>,
    pub(crate) is_up: bool,
    pub(crate) xdp: Option<XdpMode>,
}

#[derive(Clone, Copy)]
pub(crate) enum XdpMode {
    Native,
    Generic,
    Offload,
    Detached,
    Multiple,
}

impl NetworkInterface {
    pub(crate) async fn read(handle: &Handle, name: &str) -> Result<Self> {
        let link = handle
            .link()
            .get()
            .match_name(name)
            .execute()
            .try_next()
            .await
            .with_context(|| format!("Failed to query interface {name}"))?
            .with_context(|| format!("Interface {name} not found"))?;

        let index = link.header.index;
        let mut interface = Self {
            index,
            ipv4_addresses: read_ipv4_addresses(handle, index).await.ok(),
            mtu: None,
            is_up: link.header.flags.contains(LinkFlags::Up),
            xdp: None,
        };

        for attribute in link.attributes {
            match attribute {
                LinkAttribute::Mtu(mtu) => interface.mtu = Some(mtu),
                LinkAttribute::Xdp(attributes) => {
                    interface.xdp = attributes
                        .into_iter()
                        .find_map(|attribute| match attribute {
                            LinkXdp::Attached(XdpAttached::Driver) => Some(XdpMode::Native),
                            LinkXdp::Attached(XdpAttached::SocketBuffer) => Some(XdpMode::Generic),
                            LinkXdp::Attached(XdpAttached::Hardware) => Some(XdpMode::Offload),
                            LinkXdp::Attached(XdpAttached::None) => Some(XdpMode::Detached),
                            LinkXdp::Attached(XdpAttached::Multiple) => Some(XdpMode::Multiple),
                            _ => None,
                        });
                }
                _ => {}
            }
        }

        Ok(interface)
    }
}

async fn read_ipv4_addresses(handle: &Handle, index: u32) -> Result<Vec<(Ipv4Addr, u8)>> {
    let mut request = handle.address().get().set_link_index_filter(index);
    request.message_mut().header.family = AddressFamily::Inet;

    let mut messages = request.execute();
    let mut addresses = Vec::new();

    while let Some(message) = messages.try_next().await? {
        let mut local = None;
        let mut address = None;
        for attribute in message.attributes {
            match attribute {
                AddressAttribute::Local(IpAddr::V4(ip)) => local = Some(ip),
                AddressAttribute::Address(IpAddr::V4(ip)) => address = Some(ip),
                _ => {}
            }
        }
        if let Some(ip) = local.or(address) {
            addresses.push((ip, message.header.prefix_len));
        }
    }

    addresses.sort_unstable();
    addresses.dedup();
    Ok(addresses)
}
