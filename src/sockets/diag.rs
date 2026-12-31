//! Reads sockets with the `sock_diag` protocol of Netlink. The structures are in
//! `linux/inet_diag.h` and `linux/tcp.h`.

use std::{
    net::{IpAddr, SocketAddr},
    time::Duration,
};

use anyhow::{Context, Result, bail, ensure};
use netlink_sys::{Socket as NetlinkSocket, SocketAddr as NetlinkAddress, protocols};
use nix::{
    errno::Errno,
    sys::{
        socket::{setsockopt, sockopt::ReceiveTimeout},
        time::TimeVal,
    },
};

use crate::monitor::FlowKey;

const SOCK_DIAG_BY_FAMILY: u16 = 20;
const NLMSG_ERROR: u16 = 2;
const NLMSG_DONE: u16 = 3;
const NLM_F_REQUEST: u16 = 1;
const NLM_F_DUMP: u16 = 0x300;
/// Every Netlink message and attribute starts at a multiple of this.
const ALIGNMENT: usize = 4;

const AF_INET: u8 = 2;
const AF_INET6: u8 = 10;
const TCP: u8 = 6;
pub(super) const UDP: u8 = 17;

const HEADER_BYTES: usize = 16;
const REQUEST_BYTES: usize = 56;
/// `struct inet_diag_msg`, before the attributes.
const RESPONSE_BYTES: usize = 72;
const INODE_OFFSET: usize = 68;

const INET_DIAG_INFO: u16 = 2;
const INET_DIAG_CONG: u16 = 4;
const INET_DIAG_SKV6ONLY: u16 = 11;

/// A TCP socket that has a port but does not listen, so it receives nothing.
const TCP_BOUND_INACTIVE: u32 = 13;
/// The kernel answers at once. This only keeps the interface alive if it does not.
const ANSWER_TIMEOUT: TimeVal = TimeVal::new(1, 0);

/// Names of the TCP states, from 1.
const TCP_STATES: [&str; 12] = [
    "ESTABLISHED",
    "SYN SENT",
    "SYN RECEIVED",
    "FIN WAIT 1",
    "FIN WAIT 2",
    "TIME WAIT",
    "CLOSED",
    "CLOSE WAIT",
    "LAST ACK",
    "LISTEN",
    "CLOSING",
    "SYN RECEIVED",
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Socket {
    /// A socket without a remote end has port 0 there.
    pub(super) flow: FlowKey,
    pub(super) inode: u32,
    pub(super) v6_only: bool,
    /// Only for a TCP connection.
    pub(super) metrics: Option<TcpMetrics>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct TcpInfo {
    pub(crate) state: &'static str,
    /// A connection that is about to end no longer has them.
    pub(crate) metrics: Option<TcpMetrics>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct TcpMetrics {
    /// Nothing until the first measurement.
    pub(crate) rtt: Option<Duration>,
    pub(crate) rtt_variation: Duration,
    pub(crate) minimum_rtt: Option<Duration>,
    pub(crate) retransmitted: u32,
    /// Without the segments that only acknowledge data.
    pub(crate) data_segments_sent: u32,
    /// In segments.
    pub(crate) congestion_window: u32,
    pub(crate) segment_size: u32,
    pub(crate) algorithm: String,
}

pub(super) struct SocketDiag {
    socket: NetlinkSocket,
    /// Needed to find the connections of link-local addresses.
    ifindex: u32,
    sequence: u32,
}

impl SocketDiag {
    pub(super) fn open(ifindex: u32) -> Result<Self> {
        let connect = || {
            let mut socket = NetlinkSocket::new(protocols::NETLINK_SOCK_DIAG)?;
            socket.bind_auto()?;
            socket.connect(&NetlinkAddress::new(0, 0))?;
            setsockopt(&socket, ReceiveTimeout, &ANSWER_TIMEOUT)?;
            std::io::Result::Ok(socket)
        };
        Ok(Self {
            socket: connect().context("Failed to open the socket diagnostics")?,
            ifindex,
            sequence: 0,
        })
    }

    /// Every TCP and UDP socket that belongs to a process.
    pub(super) fn sockets(&mut self) -> Result<Vec<Socket>> {
        let mut sockets = Vec::new();
        for protocol in [TCP, UDP] {
            for family in [AF_INET, AF_INET6] {
                let mut request = [0; REQUEST_BYTES];
                request[0] = family;
                request[1] = protocol;
                request[2] = 1 << (INET_DIAG_INFO - 1);
                let states = !(1u32 << TCP_BOUND_INACTIVE);
                request[4..8].copy_from_slice(&states.to_ne_bytes());
                self.request(&request, NLM_F_DUMP, |message| {
                    sockets
                        .extend(parse_socket(message, protocol).filter(|socket| socket.inode != 0));
                })?;
            }
        }
        Ok(sockets)
    }

    pub(super) fn tcp_info(&mut self, flow: FlowKey) -> Result<Option<TcpInfo>> {
        let request = connection_request(flow, self.ifindex);
        let mut info = None;
        self.request(&request, 0, |message| {
            // Without the connection, the kernel answers with its listener.
            if parse_socket(message, TCP).is_some_and(|socket| socket.flow == flow) {
                info = parse_tcp_info(message);
            }
        })?;
        Ok(info)
    }

    /// Passes every response to `receive`. A missing socket has no response.
    fn request(
        &mut self,
        request: &[u8],
        flags: u16,
        mut receive: impl FnMut(&[u8]),
    ) -> Result<()> {
        self.sequence = self.sequence.wrapping_add(1);
        let length = HEADER_BYTES + request.len();
        let mut message = Vec::with_capacity(length);
        message.extend((length as u32).to_ne_bytes());
        message.extend(SOCK_DIAG_BY_FAMILY.to_ne_bytes());
        message.extend((NLM_F_REQUEST | flags).to_ne_bytes());
        message.extend(self.sequence.to_ne_bytes());
        message.extend(0u32.to_ne_bytes());
        message.extend(request);
        self.socket
            .send(&message, 0)
            .context("Failed to request the sockets")?;

        loop {
            let (bytes, _) = self
                .socket
                .recv_from_full()
                .context("Failed to read the sockets")?;
            let mut rest = &bytes[..];
            while !rest.is_empty() {
                let (kind, sequence, body, next) =
                    split_message(rest).context("Received an invalid Netlink message")?;
                rest = next;
                if sequence != self.sequence {
                    // The end of a request that failed.
                    continue;
                }
                match kind {
                    // The end of a list also reports whether it failed.
                    NLMSG_DONE | NLMSG_ERROR => {
                        let code = field(body, 0).map_or(0, i32::from_ne_bytes);
                        return check_status(code, flags & NLM_F_DUMP != 0);
                    }
                    SOCK_DIAG_BY_FAMILY => receive(body),
                    _ => {}
                }
                if flags & NLM_F_DUMP == 0 {
                    return Ok(());
                }
            }
            ensure!(!bytes.is_empty(), "The socket diagnostics ended early");
        }
    }
}

/// `code` is a negative error number, or 0.
fn check_status(code: i32, list: bool) -> Result<()> {
    if code == 0 {
        return Ok(());
    }
    match Errno::from_raw(code.saturating_neg()) {
        Errno::ENOENT if list => bail!("This kernel does not support socket diagnostics"),
        // The socket does not exist.
        Errno::ENOENT => Ok(()),
        error => Err(error).context("The kernel refused to read the sockets"),
    }
}

/// Returns the type, sequence number and content of the first message, and what follows it.
fn split_message(bytes: &[u8]) -> Option<(u16, u32, &[u8], &[u8])> {
    let length = u32::from_ne_bytes(field(bytes, 0)?) as usize;
    let kind = u16::from_ne_bytes(field(bytes, 4)?);
    let sequence = u32::from_ne_bytes(field(bytes, 8)?);
    let body = bytes.get(HEADER_BYTES..length)?;
    let next = length.next_multiple_of(ALIGNMENT).min(bytes.len());
    Some((kind, sequence, body, &bytes[next..]))
}

fn connection_request(flow: FlowKey, ifindex: u32) -> [u8; REQUEST_BYTES] {
    let mut request = [0; REQUEST_BYTES];
    request[0] = if flow.local.is_ipv4() {
        AF_INET
    } else {
        AF_INET6
    };
    request[1] = flow.protocol;
    request[2] = 1 << (INET_DIAG_INFO - 1) | 1 << (INET_DIAG_CONG - 1);
    request[4..8].fill(0xff);
    for (address, port_at, ip_at) in [(flow.local, 8, 12), (flow.remote, 10, 28)] {
        request[port_at..port_at + 2].copy_from_slice(&address.port().to_be_bytes());
        match address.ip() {
            IpAddr::V4(ip) => request[ip_at..ip_at + 4].copy_from_slice(&ip.octets()),
            IpAddr::V6(ip) => request[ip_at..ip_at + 16].copy_from_slice(&ip.octets()),
        }
    }
    request[44..48].copy_from_slice(&ifindex.to_ne_bytes());
    // Any cookie.
    request[48..56].fill(0xff);
    request
}

fn field<const N: usize>(bytes: &[u8], at: usize) -> Option<[u8; N]> {
    bytes.get(at..)?.first_chunk().copied()
}

fn parse_socket(message: &[u8], protocol: u8) -> Option<Socket> {
    let family = *message.first()?;
    let address = |port_at, ip_at| {
        let ip = match family {
            AF_INET => IpAddr::from(field::<4>(message, ip_at)?),
            // An IPv6 socket can hold an IPv4 connection.
            AF_INET6 => IpAddr::from(field::<16>(message, ip_at)?).to_canonical(),
            _ => return None,
        };
        let port = u16::from_be_bytes(field(message, port_at)?);
        Some(SocketAddr::new(ip, port))
    };
    Some(Socket {
        flow: FlowKey {
            local: address(4, 8)?,
            remote: address(6, 24)?,
            protocol,
        },
        inode: u32::from_ne_bytes(field(message, INODE_OFFSET)?),
        v6_only: attribute(message, INET_DIAG_SKV6ONLY).is_some_and(|value| value != [0]),
        metrics: (protocol == TCP)
            .then(|| parse_metrics(attribute(message, INET_DIAG_INFO)?, None))
            .flatten(),
    })
}

fn attribute(message: &[u8], wanted: u16) -> Option<&[u8]> {
    let mut rest = message.get(RESPONSE_BYTES..)?;
    loop {
        let length = usize::from(u16::from_ne_bytes(field(rest, 0)?));
        let kind = u16::from_ne_bytes(field(rest, 2)?);
        let value = rest.get(4..length)?;
        if kind == wanted {
            return Some(value);
        }
        rest = rest.get(length.next_multiple_of(ALIGNMENT)..)?;
    }
}

fn parse_tcp_info(message: &[u8]) -> Option<TcpInfo> {
    let state = usize::from(*message.get(1)?);
    Some(TcpInfo {
        state: TCP_STATES
            .get(state.wrapping_sub(1))
            .copied()
            .unwrap_or("UNKNOWN"),
        metrics: attribute(message, INET_DIAG_INFO)
            .and_then(|info| parse_metrics(info, attribute(message, INET_DIAG_CONG))),
    })
}

/// Reads `struct tcp_info`.
fn parse_metrics(info: &[u8], algorithm: Option<&[u8]>) -> Option<TcpMetrics> {
    let value = |at| field(info, at).map(u32::from_ne_bytes);
    let microseconds = |value: u32| Duration::from_micros(value.into());
    let measured = |value: u32| (value != 0 && value != u32::MAX).then(|| microseconds(value));
    Some(TcpMetrics {
        segment_size: value(16)?,
        rtt: measured(value(68)?),
        rtt_variation: microseconds(value(72)?),
        congestion_window: value(80)?,
        retransmitted: value(100)?,
        data_segments_sent: value(156)?,
        minimum_rtt: measured(value(148)?),
        algorithm: algorithm
            .map(|name| String::from_utf8_lossy(name))
            .unwrap_or_default()
            .trim_end_matches('\0')
            .to_owned(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn response(state: u8, attributes: &[(u16, &[u8])]) -> Vec<u8> {
        let mut message = vec![0; RESPONSE_BYTES];
        message[0] = AF_INET6;
        message[1] = state;
        message[4..6].copy_from_slice(&443u16.to_be_bytes());
        message[6..8].copy_from_slice(&5000u16.to_be_bytes());
        for (at, last) in [(8, 1), (24, 9)] {
            message[at + 10..at + 16].copy_from_slice(&[0xff, 0xff, 192, 0, 2, last]);
        }
        message[INODE_OFFSET..].copy_from_slice(&77u32.to_ne_bytes());
        for (kind, value) in attributes {
            message.extend((4 + value.len() as u16).to_ne_bytes());
            message.extend(kind.to_ne_bytes());
            message.extend(*value);
            message.resize(message.len().next_multiple_of(ALIGNMENT), 0);
        }
        message
    }

    #[test]
    fn parses_an_ipv4_connection_of_an_ipv6_socket() {
        let socket = parse_socket(&response(1, &[(INET_DIAG_SKV6ONLY, &[0])]), TCP).unwrap();
        assert_eq!(
            socket,
            Socket {
                flow: FlowKey {
                    local: "192.0.2.1:443".parse().unwrap(),
                    remote: "192.0.2.9:5000".parse().unwrap(),
                    protocol: TCP,
                },
                inode: 77,
                v6_only: false,
                metrics: None,
            }
        );
        let v6_only = response(10, &[(1, &[0; 5]), (INET_DIAG_SKV6ONLY, &[1])]);
        assert!(parse_socket(&v6_only, TCP).unwrap().v6_only);
        assert_eq!(parse_socket(&v6_only[..70], TCP), None);
    }

    #[test]
    fn parses_the_metrics_of_a_connection() {
        let mut info = [0; 232];
        for (at, value) in [
            (16, 1448u32),
            (68, 12_300),
            (72, 1_200),
            (80, 10),
            (100, 3),
            (156, 1000),
            (148, u32::MAX),
        ] {
            info[at..at + 4].copy_from_slice(&value.to_ne_bytes());
        }
        let message = response(1, &[(INET_DIAG_CONG, b"cubic\0"), (INET_DIAG_INFO, &info)]);
        let parsed = parse_tcp_info(&message).unwrap();
        assert_eq!(parsed.state, "ESTABLISHED");
        assert_eq!(
            parsed.metrics.unwrap(),
            TcpMetrics {
                rtt: Some(Duration::from_micros(12_300)),
                rtt_variation: Duration::from_micros(1_200),
                minimum_rtt: None,
                retransmitted: 3,
                data_segments_sent: 1000,
                congestion_window: 10,
                segment_size: 1448,
                algorithm: "cubic".to_owned(),
            }
        );
        // A connection in TIME WAIT has no metrics.
        let ending = parse_tcp_info(&response(6, &[])).unwrap();
        assert_eq!((ending.state, ending.metrics), ("TIME WAIT", None));
    }

    #[test]
    fn reports_a_failed_request() {
        assert!(check_status(0, true).is_ok());
        assert!(check_status(-(Errno::ENOENT as i32), false).is_ok());
        assert!(check_status(-(Errno::ENOENT as i32), true).is_err());
        assert!(check_status(-(Errno::EPERM as i32), false).is_err());
    }

    #[test]
    fn rejects_messages_with_an_invalid_size() {
        for length in [0u32, 15, 100] {
            let mut message = [0; 20];
            message[..4].copy_from_slice(&length.to_ne_bytes());
            assert!(split_message(&message).is_none());
        }
        assert!(attribute(&response(1, &[]), INET_DIAG_INFO).is_none());
        let mut endless = response(1, &[(9, &[1])]);
        endless[RESPONSE_BYTES] = 0;
        assert!(attribute(&endless, INET_DIAG_INFO).is_none());
    }
}
