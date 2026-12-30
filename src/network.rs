use std::net::IpAddr;

use anyhow::{Context, Result, anyhow};
use futures_util::TryStreamExt;
use nix::errno::Errno;
use rtnetlink::{
    Error, Handle,
    packet_route::{
        address::AddressAttribute,
        link::{LinkAttribute, LinkFlags},
    },
};

#[derive(Clone)]
pub(crate) struct NetworkInterface {
    pub(crate) index: u32,
    pub(crate) addresses: Option<Vec<(IpAddr, u8)>>,
    pub(crate) mtu: Option<u32>,
    pub(crate) is_up: bool,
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
            .or_else(|error| match &error {
                // The kernel rejects names over 15 bytes with ERANGE.
                Error::NetlinkError(message)
                    if [Errno::ENODEV, Errno::ERANGE]
                        .contains(&Errno::from_raw(-message.raw_code())) =>
                {
                    Ok(None)
                }
                _ => Err(error),
            })
            .with_context(|| format!("Failed to query interface {name}"))?
            .ok_or_else(|| {
                anyhow!("Interface {name} not found. Run `ip link` to list the interfaces.")
            })?;

        let index = link.header.index;
        let mut interface = Self {
            index,
            addresses: read_addresses(handle, index).await.ok(),
            mtu: None,
            is_up: link.header.flags.contains(LinkFlags::Up),
        };

        for attribute in link.attributes {
            if let LinkAttribute::Mtu(mtu) = attribute {
                interface.mtu = Some(mtu);
            }
        }

        Ok(interface)
    }
}

/// IPv4 comes first, and link-local IPv6 comes last.
async fn read_addresses(handle: &Handle, index: u32) -> Result<Vec<(IpAddr, u8)>> {
    let mut messages = handle
        .address()
        .get()
        .set_link_index_filter(index)
        .execute();
    let mut addresses = Vec::new();

    while let Some(message) = messages.try_next().await? {
        let mut local = None;
        let mut address = None;
        for attribute in message.attributes {
            match attribute {
                AddressAttribute::Local(ip) => local = Some(ip),
                AddressAttribute::Address(ip) => address = Some(ip),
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
