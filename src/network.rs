use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use anyhow::{Context, Result, anyhow, bail};
use futures_util::TryStreamExt;
use nix::errno::Errno;
use rtnetlink::{
    Error, Handle, RouteMessageBuilder,
    packet_route::{
        address::AddressAttribute,
        link::{LinkAttribute, LinkFlags, LinkLayerType},
        route::{RouteAttribute, RouteHeader, RouteMessage, RouteType},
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

/// The interface that leads to the internet. IPv6 counts only without an IPv4 default route.
/// The eBPF programs expect Ethernet headers, so a tunnel such as `tun0` is left out.
pub(crate) async fn default_interface(handle: &Handle) -> Result<String> {
    let requests = [
        RouteMessageBuilder::<Ipv4Addr>::new().build(),
        RouteMessageBuilder::<Ipv6Addr>::new().build(),
    ];
    for request in requests {
        let messages: Vec<_> = handle
            .route()
            .get(request)
            .execute()
            .try_collect()
            .await
            .context("Failed to read the routes")?;
        let mut routes: Vec<_> = messages.iter().filter_map(default_route).collect();
        routes.sort_unstable();
        for (_, index) in routes {
            if let Some(name) = ethernet_name(handle, index).await? {
                return Ok(name);
            }
        }
    }
    bail!(
        "No default route through an Ethernet or Wi-Fi interface. Choose an interface with -i. \
         Run `ip link` to list the interfaces."
    )
}

/// Returns the metric and the interface of a default route of the main table.
fn default_route(route: &RouteMessage) -> Option<(u32, u32)> {
    let header = &route.header;
    if header.destination_prefix_length != 0
        || header.table != RouteHeader::RT_TABLE_MAIN
        || header.kind != RouteType::Unicast
    {
        return None;
    }
    let mut metric = 0;
    let mut index = None;
    for attribute in &route.attributes {
        match attribute {
            RouteAttribute::Priority(priority) => metric = *priority,
            RouteAttribute::Oif(interface) => index = Some(*interface),
            RouteAttribute::MultiPath(hops) => {
                index = index.or(hops.first().map(|hop| hop.interface_index));
            }
            _ => {}
        }
    }
    Some((metric, index?))
}

/// Returns nothing if the packets of the interface have no Ethernet header.
async fn ethernet_name(handle: &Handle, index: u32) -> Result<Option<String>> {
    let link = handle
        .link()
        .get()
        .match_index(index)
        .execute()
        .try_next()
        .await
        .context("Failed to query the interface of the default route")?;
    Ok(link
        .filter(|link| link.header.link_layer_type == LinkLayerType::Ether)
        .into_iter()
        .flat_map(|link| link.attributes)
        .find_map(|attribute| match attribute {
            LinkAttribute::IfName(name) => Some(name),
            _ => None,
        }))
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

#[cfg(test)]
mod tests {
    use rtnetlink::packet_route::route::RouteNextHop;

    use super::*;

    fn route(prefix: u8, table: u8, attributes: Vec<RouteAttribute>) -> RouteMessage {
        let mut route = RouteMessageBuilder::<Ipv4Addr>::new().build();
        route.header.destination_prefix_length = prefix;
        route.header.table = table;
        route.header.kind = RouteType::Unicast;
        route.attributes = attributes;
        route
    }

    #[test]
    fn finds_the_default_route_with_the_lowest_metric() {
        const MAIN: u8 = RouteHeader::RT_TABLE_MAIN;
        let to = |index, metric| vec![RouteAttribute::Oif(index), RouteAttribute::Priority(metric)];
        let mut unreachable = route(0, MAIN, to(1, 0));
        unreachable.header.kind = RouteType::Unreachable;
        let routes = [
            route(24, MAIN, to(5, 0)),
            route(0, 100, to(6, 0)),
            unreachable,
            route(0, MAIN, to(3, 600)),
            route(0, MAIN, to(2, 100)),
        ];
        let best = routes.iter().filter_map(default_route).min();
        assert_eq!(best, Some((100, 2)));
    }

    #[test]
    fn uses_the_first_hop_of_a_route_with_many() {
        let hop = |interface_index| {
            let mut hop = RouteNextHop::default();
            hop.interface_index = interface_index;
            hop
        };
        let hops = RouteAttribute::MultiPath(vec![hop(4), hop(7)]);
        let route = route(0, RouteHeader::RT_TABLE_MAIN, vec![hops]);
        assert_eq!(default_route(&route), Some((0, 4)));
    }
}
