//! Finds the process and the TCP state behind a flow, from the sockets of this machine.

mod diag;
mod process;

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
use self::{
    diag::{Socket, SocketDiag},
    process::ProcessFinder,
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
}

impl SocketOwners {
    fn new(
        sockets: &[Socket],
        processes: &HashMap<u32, Process>,
        addresses: HashSet<IpAddr>,
    ) -> Self {
        let mut owners = Self {
            addresses,
            ..Self::default()
        };
        for socket in sockets {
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
    pub(crate) fn of(connected: impl IntoIterator<Item = (FlowKey, Process)>) -> Self {
        Self {
            connected: connected.into_iter().collect(),
            ..Self::default()
        }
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
    Ok(SocketOwners::new(&sockets, processes, addresses))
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
