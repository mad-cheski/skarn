//! Finds the process and the TCP state behind a flow, from the sockets of this machine.

mod diag;
mod process;
mod service;

use std::{
    collections::{HashMap, HashSet},
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::mpsc::{self, Receiver, TryRecvError},
    thread,
    time::{Duration, Instant},
};

use anyhow::{Context, Result, anyhow};
use nix::ifaddrs::getifaddrs;

pub(crate) use self::diag::{TcpInfo, TcpMetrics};
pub(crate) use self::process::Process;
pub(crate) use self::service::{ConnectionHealth, Service};
use self::{
    diag::{Socket, SocketDiag, UDP},
    process::ProcessFinder,
    service::TemporaryPorts,
};
use crate::monitor::FlowKey;

const REFRESH_INTERVAL: Duration = Duration::from_secs(1);
/// A read takes long with thousands of processes and sockets. The pause after it lasts this
/// many times longer, so that the thread uses up to a tenth of a processor.
const PAUSE_FACTOR: u32 = 9;

/// The processes that own the sockets of this machine.
#[derive(Default)]
pub(crate) struct SocketOwners {
    connected: HashMap<FlowKey, Process>,
    /// Sockets without a remote end: TCP listeners, and most UDP servers.
    bound: HashMap<(u8, SocketAddr), Process>,
    addresses: HashSet<IpAddr>,
    health: HashMap<FlowKey, ConnectionHealth>,
    temporary_ports: TemporaryPorts,
}

impl SocketOwners {
    fn new(
        sockets: &[Socket],
        processes: &HashMap<u32, Process>,
        addresses: HashSet<IpAddr>,
        temporary_ports: TemporaryPorts,
    ) -> Self {
        let mut owners = Self {
            addresses,
            temporary_ports,
            ..Self::default()
        };
        for socket in sockets {
            if let Some(metrics) = &socket.metrics
                && socket.flow.remote.port() != 0
            {
                owners.health.insert(socket.flow, metrics.into());
            }
            let Some(&process) = processes.get(&socket.inode) else {
                continue;
            };
            let FlowKey {
                local,
                remote,
                protocol,
            } = socket.flow;
            if remote.port() != 0 {
                owners.connected.insert(socket.flow, process);
                continue;
            }
            owners.bound.entry((protocol, local)).or_insert(process);
            if local.ip() == Ipv6Addr::UNSPECIFIED && !socket.v6_only {
                // The socket also receives IPv4 traffic.
                let local = SocketAddr::from((Ipv4Addr::UNSPECIFIED, local.port()));
                owners.bound.entry((protocol, local)).or_insert(process);
            }
        }
        owners
    }

    #[cfg(test)]
    pub(crate) fn listening(
        bound: impl IntoIterator<Item = (u8, SocketAddr, Process)>,
        health: impl IntoIterator<Item = (FlowKey, ConnectionHealth)>,
    ) -> Self {
        let bound = bound.into_iter();
        Self {
            bound: bound
                .map(|(protocol, local, process)| ((protocol, local), process))
                .collect(),
            health: health.into_iter().collect(),
            ..Self::default()
        }
    }

    #[cfg(test)]
    pub(crate) fn of(connected: impl IntoIterator<Item = (FlowKey, Process)>) -> Self {
        Self {
            connected: connected.into_iter().collect(),
            ..Self::default()
        }
    }

    /// Every service that other machines can use, even without traffic.
    pub(crate) fn services(&self) -> Vec<Service> {
        let services: HashSet<_> = self
            .bound
            .iter()
            .filter(|((_, local), _)| !local.ip().is_loopback())
            .filter_map(|(&(protocol, local), &process)| {
                self.service_at(protocol, local.port(), process)
            })
            .collect();
        services.into_iter().collect()
    }

    /// The service that receives the traffic of the flow. The process of an accepted
    /// connection can be another one, such as a child of the server.
    pub(crate) fn service(&self, flow: FlowKey) -> Option<Service> {
        self.service_at(flow.protocol, flow.local.port(), self.bound(flow)?)
    }

    fn service_at(&self, protocol: u8, port: u16, process: Process) -> Option<Service> {
        // A UDP client also waits for answers from any remote end, on a temporary port.
        let is_client = protocol == UDP && self.temporary_ports.contains(port);
        (!is_client).then_some(Service {
            protocol,
            port,
            process,
        })
    }

    /// Nothing without an open TCP connection of this machine.
    pub(crate) fn health(&self, flow: FlowKey) -> Option<ConnectionHealth> {
        self.health.get(&flow).copied()
    }

    /// The owner of the socket with both ends of the flow.
    pub(crate) fn connected(&self, flow: FlowKey) -> Option<Process> {
        self.connected.get(&flow).copied()
    }

    /// The owner of the socket that receives the traffic of any remote end.
    pub(crate) fn bound(&self, flow: FlowKey) -> Option<Process> {
        let FlowKey {
            local, protocol, ..
        } = flow;
        if let Some(process) = self.bound.get(&(protocol, local)) {
            return Some(*process);
        }
        // Traffic that this machine only forwards can use the port of a local server.
        let ip = local.ip();
        let broadcast = ip == Ipv4Addr::BROADCAST;
        if !self.addresses.contains(&ip) && !ip.is_multicast() && !broadcast {
            return None;
        }
        let any = match ip {
            IpAddr::V4(_) => IpAddr::from(Ipv4Addr::UNSPECIFIED),
            IpAddr::V6(_) => IpAddr::from(Ipv6Addr::UNSPECIFIED),
        };
        let any = SocketAddr::new(any, local.port());
        self.bound.get(&(protocol, any)).copied()
    }
}

pub(crate) struct Sockets {
    diag: SocketDiag,
    owners: Receiver<Result<SocketOwners>>,
}

impl Sockets {
    /// Looks for the owners in another thread, because reading every process can be slow.
    pub(crate) fn watch(ifindex: u32) -> Result<Self> {
        let (sender, owners) = mpsc::channel();
        let mut diag = SocketDiag::open(ifindex)?;
        let mut finder = ProcessFinder::default();
        thread::Builder::new()
            .name("sockets".to_owned())
            .spawn(move || {
                // The thread ends when nothing receives the owners.
                loop {
                    let started = Instant::now();
                    let owners = read_owners(&mut diag, &mut finder);
                    let pause = started.elapsed() * PAUSE_FACTOR;
                    if sender.send(owners).is_err() {
                        return;
                    }
                    thread::sleep(pause.max(REFRESH_INTERVAL));
                }
            })
            .context("Failed to start the socket thread")?;
        Ok(Self {
            diag: SocketDiag::open(ifindex)?,
            owners,
        })
    }

    /// The owners read since the last call, if any.
    pub(crate) fn owners(&self) -> Option<Result<SocketOwners>> {
        let mut latest = None;
        loop {
            match self.owners.try_recv() {
                Ok(owners) => latest = Some(owners),
                Err(TryRecvError::Empty) => return latest,
                Err(TryRecvError::Disconnected) => {
                    return Some(Err(anyhow!("The socket thread stopped")));
                }
            }
        }
    }

    /// Returns nothing if the connection does not belong to this machine or has ended.
    pub(crate) fn tcp_info(&mut self, flow: FlowKey) -> Result<Option<TcpInfo>> {
        self.diag.tcp_info(flow)
    }
}

fn read_owners(diag: &mut SocketDiag, finder: &mut ProcessFinder) -> Result<SocketOwners> {
    let sockets = diag.sockets()?;
    let inodes = sockets.iter().map(|socket| socket.inode).collect();
    let processes = finder.find(&inodes)?;
    let addresses = getifaddrs()
        .context("Failed to read the addresses of this machine")?
        .filter_map(|interface| interface.address)
        .filter_map(|address| {
            let v4 = address.as_sockaddr_in().map(|v4| IpAddr::from(v4.ip()));
            v4.or_else(|| address.as_sockaddr_in6().map(|v6| IpAddr::from(v6.ip())))
        })
        .collect();
    Ok(SocketOwners::new(
        &sockets,
        processes,
        addresses,
        TemporaryPorts::read(),
    ))
}

#[cfg(test)]
mod tests {
    use std::net::{TcpListener, TcpStream, UdpSocket};

    use super::*;

    fn flow(local: &str, remote: &str, protocol: u8) -> FlowKey {
        FlowKey {
            local: local.parse().unwrap(),
            remote: remote.parse().unwrap(),
            protocol,
        }
    }

    fn socket(local: &str, remote: &str, protocol: u8, inode: u32) -> Socket {
        Socket {
            flow: flow(local, remote, protocol),
            inode,
            v6_only: false,
            metrics: None,
        }
    }

    #[test]
    fn matches_connected_and_bound_sockets() {
        let process = |pid| Process::new(pid, "test");
        let only_v6 = Socket {
            v6_only: true,
            ..socket("[::]:80", "[::]:0", 6, 4)
        };
        let owners = SocketOwners::new(
            &[
                socket("192.0.2.1:443", "192.0.2.9:5000", 6, 1),
                socket("[::]:443", "[::]:0", 6, 2),
                socket("192.0.2.1:53", "0.0.0.0:0", 17, 3),
                only_v6,
                socket("0.0.0.0:22", "0.0.0.0:0", 6, 99),
            ],
            &(1..=4).map(|inode| (inode, process(inode))).collect(),
            ["192.0.2.1".parse().unwrap(), "2001:db8::1".parse().unwrap()].into(),
            TemporaryPorts::default(),
        );
        let connected = flow("192.0.2.1:443", "192.0.2.9:5000", 6);
        assert_eq!(owners.connected(connected), Some(process(1)));
        for (local, remote, protocol, expected) in [
            // A socket for any IPv6 address also receives IPv4.
            ("192.0.2.1:443", "192.0.2.9:5001", 6, Some(2)),
            ("[2001:db8::1]:443", "[2001:db8::2]:1", 6, Some(2)),
            ("192.0.2.1:53", "192.0.2.9:5000", 17, Some(3)),
            ("192.0.2.1:80", "192.0.2.9:5000", 6, None),
            ("[2001:db8::1]:80", "[2001:db8::2]:1", 6, Some(4)),
            // Forwarded, another protocol, and a socket without a known process.
            ("198.51.100.7:443", "192.0.2.9:5000", 6, None),
            ("192.0.2.1:443", "192.0.2.9:5000", 17, None),
            ("192.0.2.1:22", "192.0.2.9:5000", 6, None),
        ] {
            let found = owners.bound(flow(local, remote, protocol));
            assert_eq!(found, expected.map(process), "{local} {remote}");
        }
    }

    #[test]
    fn lists_services_and_leaves_out_clients_and_local_ones() {
        let process = |pid| Process::new(pid, "test");
        let health = TcpMetrics {
            rtt: Some(Duration::from_millis(3)),
            rtt_variation: Duration::ZERO,
            minimum_rtt: None,
            retransmitted: 2,
            data_segments_sent: 50,
            congestion_window: 10,
            segment_size: 1448,
            algorithm: String::new(),
        };
        let mut accepted = socket("192.0.2.1:22", "192.0.2.9:5000", 6, 7);
        accepted.metrics = Some(health);
        let owners = SocketOwners::new(
            &[
                // The same service for each IP version.
                socket("0.0.0.0:22", "0.0.0.0:0", 6, 1),
                socket("[::]:22", "[::]:0", 6, 1),
                socket("0.0.0.0:53", "0.0.0.0:0", 17, 2),
                // A UDP client, but TCP can listen on any port.
                socket("0.0.0.0:40000", "0.0.0.0:0", 17, 3),
                socket("0.0.0.0:40000", "0.0.0.0:0", 6, 4),
                socket("127.0.0.1:631", "0.0.0.0:0", 6, 5),
                accepted,
            ],
            &(1..=7).map(|inode| (inode, process(inode))).collect(),
            ["192.0.2.1".parse().unwrap()].into(),
            TemporaryPorts::default(),
        );
        let service = |protocol, port, pid| Service {
            protocol,
            port,
            process: process(pid),
        };
        let mut services = owners.services();
        services.sort_unstable();
        assert_eq!(
            services,
            [service(6, 22, 1), service(6, 40000, 4), service(17, 53, 2)]
        );

        // The connection belongs to a child of the server.
        let ssh = flow("192.0.2.1:22", "192.0.2.9:5000", 6);
        assert_eq!(owners.connected(ssh), Some(process(7)));
        assert_eq!(owners.service(ssh), Some(service(6, 22, 1)));
        let health = owners.health(ssh).unwrap();
        assert_eq!((health.retransmitted, health.sent), (2, 50));
        assert_eq!(health.rtt, Some(Duration::from_millis(3)));
        let client = flow("192.0.2.1:40000", "192.0.2.9:53", 17);
        assert_eq!(owners.service(client), None);
        assert_eq!(owners.health(client), None);
    }

    #[test]
    fn finds_the_sockets_of_this_process() -> Result<()> {
        let listener = TcpListener::bind("127.0.0.1:0")?;
        let client = TcpStream::connect(listener.local_addr()?)?;
        let udp = UdpSocket::bind("127.0.0.1:0")?;
        let mut diag = SocketDiag::open(0)?;
        let owners = read_owners(&mut diag, &mut ProcessFinder::default())?;

        let connection = FlowKey {
            local: client.local_addr()?,
            remote: client.peer_addr()?,
            protocol: 6,
        };
        let pid = std::process::id();
        assert_eq!(owners.connected(connection).unwrap().pid(), pid);
        let datagrams = FlowKey {
            local: udp.local_addr()?,
            remote: "127.0.0.1:9".parse()?,
            protocol: 17,
        };
        assert_eq!(owners.connected(datagrams), None);
        assert_eq!(owners.bound(datagrams).unwrap().pid(), pid);
        let accepted = FlowKey {
            local: connection.remote,
            remote: connection.local,
            protocol: 6,
        };
        let service = owners.service(accepted).unwrap();
        assert_eq!(
            (service.port, service.process.pid()),
            (accepted.local.port(), pid)
        );
        assert!(owners.health(connection).unwrap().rtt.is_some());

        let info = diag.tcp_info(connection)?.unwrap();
        assert_eq!(info.state, "ESTABLISHED");
        assert!(info.metrics.unwrap().congestion_window > 0);
        // The kernel answers with the listener here, which is not this connection.
        let unknown = FlowKey {
            local: listener.local_addr()?,
            remote: "127.0.0.1:9".parse()?,
            protocol: 6,
        };
        assert_eq!(diag.tcp_info(unknown)?, None);
        Ok(())
    }
}
