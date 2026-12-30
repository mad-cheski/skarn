use std::{
    cell::RefCell,
    net::{IpAddr, SocketAddr},
    rc::Rc,
    time::Duration,
};

use anyhow::{Context, Result, ensure};
use libbpf_rs::{MapCore, MapFlags, MapHandle, MapMut, RingBuffer, RingBufferBuilder};

use super::{Direction, FlowKey};

// Layout of `struct capture_state`.
const V6_KEY_OFFSET: usize = 16;
const VERSION_OFFSET: usize = 56;
const MISSED_OFFSET: usize = 64;
const STATE_BYTES: usize = 72;
const RECORD_HEADER_BYTES: usize = 16;
/// Must match `CAPTURE_BYTES` in `bpf/include/maps/capture.h`.
pub(crate) const CAPTURE_BYTES: usize = 142;
const DIRECTION_OFFSET: usize = RECORD_HEADER_BYTES + CAPTURE_BYTES;
const ETHERNET_BYTES: usize = 14;
/// More records than the ring holds, so one read cannot chase a fast sender forever.
const RECORDS_PER_READ: usize = 8192;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Packet {
    /// `CLOCK_MONOTONIC` time at which the eBPF program saw the packet.
    pub(crate) timestamp: Duration,
    pub(crate) direction: Direction,
    /// Frame length, including the Ethernet header.
    pub(crate) length: u32,
    pub(crate) payload: u32,
    /// Time to live in IPv4 and hop limit in IPv6.
    pub(crate) ttl: u8,
    pub(crate) network: Network,
    pub(crate) tcp: Option<TcpHeader>,
    headers: [u8; CAPTURE_BYTES],
    headers_length: usize,
}

impl Packet {
    /// The Ethernet, VLAN, IP and transport headers, without any payload.
    pub(crate) fn headers(&self) -> &[u8] {
        &self.headers[..self.headers_length]
    }
}

/// Fields that exist in only one version of IP.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Network {
    V4 {
        identification: u16,
        dont_fragment: bool,
    },
    V6 {
        flow_label: u32,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct TcpHeader {
    pub(crate) sequence: u32,
    pub(crate) acknowledgment: u32,
    pub(crate) flags: u8,
    pub(crate) window: u16,
}

/// Captures the headers of one flow at a time. Dropping it does not stop the BPF program.
pub(crate) struct Capture {
    state: MapHandle,
    ring: RingBuffer<'static>,
    received: Rc<RefCell<Received>>,
    flow: Option<FlowKey>,
    unreadable: u64,
}

#[derive(Default)]
struct Received {
    packets: Vec<(FlowKey, Packet)>,
    /// Records whose headers did not fit, such as IPv6 with long extensions.
    unreadable: u64,
}

impl Capture {
    pub(super) fn new(state: &MapMut, ring: &MapMut) -> Result<Self> {
        let state =
            MapHandle::try_from(state).context("Failed to duplicate the capture state map")?;
        let received = Rc::new(RefCell::new(Received::default()));
        let sink = Rc::clone(&received);
        let mut builder = RingBufferBuilder::new();
        builder
            .add(ring, move |record| {
                let mut received = sink.borrow_mut();
                match parse_record(record) {
                    Some(packet) => received.packets.push(packet),
                    None => received.unreadable += 1,
                }
                0
            })
            .context("Failed to read the capture ring buffer")?;
        Ok(Self {
            state,
            ring: builder
                .build()
                .context("Failed to open the capture ring buffer")?,
            received,
            flow: None,
            unreadable: 0,
        })
    }

    pub(crate) fn flow(&self) -> Option<FlowKey> {
        self.flow
    }

    /// Captures only `flow` and discards every packet captured before. `None` stops the capture.
    pub(crate) fn select(&mut self, flow: Option<FlowKey>) -> Result<()> {
        self.write_state([0; STATE_BYTES])?;
        self.flow = None;
        self.consume()?;
        self.received.take();
        self.unreadable = 0;
        if let Some(flow) = flow {
            self.write_state(encode_state(flow))?;
            self.flow = Some(flow);
        }
        Ok(())
    }

    /// Returns the new packets, oldest first, and how many were missed since the selection.
    pub(crate) fn read(&mut self) -> Result<(Vec<Packet>, u64)> {
        self.consume()?;
        let received = self.received.take();
        self.unreadable += received.unreadable;
        let packets = received
            .packets
            .into_iter()
            .filter(|(flow, _)| Some(*flow) == self.flow)
            .map(|(_, packet)| packet)
            .collect();
        let state = self
            .state
            .lookup(&0u32.to_ne_bytes(), MapFlags::ANY)
            .context("Failed to read the capture state")?
            .context("Capture state not found")?;
        let missed = state
            .get(MISSED_OFFSET..)
            .and_then(|bytes| bytes.first_chunk())
            .context("Invalid capture state size")?;
        Ok((packets, u64::from_ne_bytes(*missed) + self.unreadable))
    }

    fn consume(&self) -> Result<()> {
        let result = self.ring.consume_raw_n(RECORDS_PER_READ);
        ensure!(
            result >= 0,
            "Failed to read captured packets: {}",
            std::io::Error::from_raw_os_error(-result)
        );
        Ok(())
    }

    fn write_state(&self, state: [u8; STATE_BYTES]) -> Result<()> {
        self.state
            .update(&0u32.to_ne_bytes(), &state, MapFlags::ANY)
            .context("Failed to select the captured flow")
    }
}

/// Encodes `struct capture_state` with an active capture and no missed packets.
fn encode_state(flow: FlowKey) -> [u8; STATE_BYTES] {
    let mut state = [0; STATE_BYTES];
    let (key, version): (Vec<u8>, u64) = match (flow.remote.ip(), flow.local.ip()) {
        (IpAddr::V4(remote), IpAddr::V4(local)) => ([remote.octets(), local.octets()].concat(), 4),
        (remote, local) => {
            let octets = |ip| match ip {
                IpAddr::V4(ip) => ip.to_ipv6_mapped().octets(),
                IpAddr::V6(ip) => ip.octets(),
            };
            ([octets(remote), octets(local)].concat(), 6)
        }
    };
    let start = if version == 4 { 0 } else { V6_KEY_OFFSET };
    let (addresses, rest) = state[start..].split_at_mut(key.len());
    addresses.copy_from_slice(&key);
    rest[0..2].copy_from_slice(&flow.remote.port().to_be_bytes());
    rest[2..4].copy_from_slice(&flow.local.port().to_be_bytes());
    rest[4] = flow.protocol;
    state[VERSION_OFFSET..MISSED_OFFSET].copy_from_slice(&version.to_ne_bytes());
    state
}

/// Parses `struct captured_packet`. Returns nothing if the headers are incomplete.
fn parse_record(record: &[u8]) -> Option<(FlowKey, Packet)> {
    let timestamp = u64::from_ne_bytes(*record.first_chunk()?);
    let length = u32::from_ne_bytes(*record.get(8..)?.first_chunk()?);
    let captured = u32::from_ne_bytes(*record.get(12..)?.first_chunk()?) as usize;
    let frame = record
        .get(RECORD_HEADER_BYTES..DIRECTION_OFFSET)?
        .get(..captured)?;
    let direction = match record.get(DIRECTION_OFFSET)? {
        0 => Direction::Ingress,
        1 => Direction::Egress,
        _ => return None,
    };

    let mut ether_type = word(frame, 12)?;
    let mut link_bytes = ETHERNET_BYTES;
    // The BPF program also skips at most two VLAN tags.
    for _ in 0..2 {
        if !matches!(ether_type, 0x8100 | 0x88a8) {
            break;
        }
        ether_type = word(frame, link_bytes + 2)?;
        link_bytes += 4;
    }
    let ip = frame.get(link_bytes..)?;
    let header = match ether_type {
        0x0800 => parse_ipv4(ip)?,
        0x86dd => parse_ipv6(ip)?,
        _ => return None,
    };
    let transport = ip.get(header.length..)?;
    let (transport_bytes, tcp) = match header.protocol {
        6 => {
            let tcp = transport.first_chunk::<20>()?;
            (
                usize::from(tcp[12] >> 4) * 4,
                Some(TcpHeader {
                    sequence: long(tcp, 4)?,
                    acknowledgment: long(tcp, 8)?,
                    flags: tcp[13],
                    window: word(tcp, 14)?,
                }),
            )
        }
        17 => (8, None),
        _ => return None,
    };

    let source = SocketAddr::new(header.source, word(transport, 0)?);
    let destination = SocketAddr::new(header.destination, word(transport, 2)?);
    let (local, remote) = match direction {
        Direction::Ingress => (destination, source),
        Direction::Egress => (source, destination),
    };
    // IP cannot store the size of a packet over 64 KiB, which exists only inside the kernel.
    let ip_bytes = match header.total {
        Some(total) => total,
        None => (length as usize).checked_sub(link_bytes)?,
    };
    let headers_length = link_bytes + header.length + transport_bytes;
    let mut headers = [0; CAPTURE_BYTES];
    headers
        .get_mut(..headers_length)?
        .copy_from_slice(frame.get(..headers_length)?);
    Some((
        FlowKey {
            local,
            remote,
            protocol: header.protocol,
        },
        Packet {
            timestamp: Duration::from_nanos(timestamp),
            direction,
            length,
            payload: ip_bytes
                .saturating_sub(header.length + transport_bytes)
                .try_into()
                .ok()?,
            ttl: header.ttl,
            network: header.network,
            tcp,
            headers,
            headers_length,
        },
    ))
}

struct IpHeader {
    source: IpAddr,
    destination: IpAddr,
    protocol: u8,
    ttl: u8,
    network: Network,
    /// Bytes before the transport header.
    length: usize,
    /// Bytes of the whole IP packet, if the header can store them.
    total: Option<usize>,
}

fn parse_ipv4(ip: &[u8]) -> Option<IpHeader> {
    let header = ip.first_chunk::<20>()?;
    Some(IpHeader {
        source: address::<4>(header, 12)?,
        destination: address::<4>(header, 16)?,
        protocol: header[9],
        ttl: header[8],
        network: Network::V4 {
            identification: word(header, 4)?,
            dont_fragment: header[6] & 0x40 != 0,
        },
        length: usize::from(header[0] & 0x0f) * 4,
        total: Some(word(header, 2)?.into()).filter(|&total| total > 0),
    })
}

fn parse_ipv6(ip: &[u8]) -> Option<IpHeader> {
    let header = ip.first_chunk::<40>()?;
    let mut protocol = header[6];
    let mut length = header.len();
    loop {
        let extension = ip.get(length..)?;
        let bytes = match protocol {
            // Hop-by-hop options, routing and destination options.
            0 | 43 | 60 => (usize::from(*extension.get(1)?) + 1) * 8,
            // Fragment header of a packet sent in one piece.
            44 => 8,
            // Authentication header.
            51 => (usize::from(*extension.get(1)?) + 2) * 4,
            _ => break,
        };
        protocol = *extension.first()?;
        length += bytes;
    }
    Some(IpHeader {
        source: address::<16>(header, 8)?,
        destination: address::<16>(header, 24)?,
        protocol,
        ttl: header[7],
        network: Network::V6 {
            flow_label: long(header, 0)? & 0x000f_ffff,
        },
        length,
        total: Some(usize::from(word(header, 4)?))
            .filter(|&payload| payload > 0)
            .map(|payload| header.len() + payload),
    })
}

fn word(bytes: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_be_bytes(*bytes.get(at..)?.first_chunk()?))
}

fn long(bytes: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_be_bytes(*bytes.get(at..)?.first_chunk()?))
}

fn address<const N: usize>(bytes: &[u8], at: usize) -> Option<IpAddr>
where
    IpAddr: From<[u8; N]>,
{
    Some(IpAddr::from(*bytes.get(at..)?.first_chunk::<N>()?))
}

/// A TCP packet without options, for tests of code that uses captured packets.
#[cfg(test)]
pub(crate) fn sample_packet(timestamp: Duration, payload: u32) -> Packet {
    let mut headers = [0; CAPTURE_BYTES];
    headers[12..14].copy_from_slice(&0x0800u16.to_be_bytes());
    headers[14] = 0x45;
    headers[23] = 6;
    headers[46] = 0x50;
    Packet {
        timestamp,
        direction: Direction::Ingress,
        length: 54 + payload,
        payload,
        ttl: 63,
        network: Network::V4 {
            identification: 7,
            dont_fragment: true,
        },
        tcp: Some(TcpHeader {
            sequence: 4_000_000_000,
            acknowledgment: 3_000_000_000,
            flags: 0x10,
            window: 64_240,
        }),
        headers,
        headers_length: 54,
    }
}

#[cfg(test)]
mod tests {
    use std::mem::MaybeUninit;

    use libbpf_rs::ProgramInput;

    use super::*;
    use crate::monitor::Monitor;

    fn flow(source_port: u16, protocol: u8) -> FlowKey {
        FlowKey {
            remote: SocketAddr::from(([192, 0, 2, 2], source_port)),
            local: SocketAddr::from(([192, 0, 2, 1], 443)),
            protocol,
        }
    }

    fn flow_v6(source_port: u16, protocol: u8) -> FlowKey {
        FlowKey {
            remote: format!("[2001:db8::2]:{source_port}").parse().unwrap(),
            local: "[2001:db8::1]:443".parse().unwrap(),
            protocol,
        }
    }

    /// Builds an IPv6 frame from the transport part of the IPv4 one, after a
    /// destination options header of `extension` bytes.
    fn frame_v6(flow: FlowKey, extension: usize, payload: usize) -> Vec<u8> {
        let (IpAddr::V6(remote), IpAddr::V6(local)) = (flow.remote.ip(), flow.local.ip()) else {
            panic!("not an IPv6 flow");
        };
        let v4 = FlowKey {
            remote: SocketAddr::from(([0; 4], flow.remote.port())),
            local: SocketAddr::from(([0; 4], flow.local.port())),
            ..flow
        };
        let segment = &frame(v4, payload)[14 + 24..];
        let mut frame = vec![0; 14 + 40 + extension];
        frame[12..14].copy_from_slice(&0x86ddu16.to_be_bytes());
        let ip = &mut frame[14..];
        ip[0..4].copy_from_slice(&0x600a_bcdeu32.to_be_bytes());
        ip[4..6].copy_from_slice(&((extension + segment.len()) as u16).to_be_bytes());
        ip[6] = flow.protocol;
        ip[7] = 63;
        ip[8..24].copy_from_slice(&remote.octets());
        ip[24..40].copy_from_slice(&local.octets());
        if extension > 0 {
            ip[6] = 60;
            ip[40] = flow.protocol;
            ip[41] = (extension / 8 - 1) as u8;
        }
        frame.extend(segment);
        frame
    }

    /// An incoming TCP or UDP frame with IPv4 options, TCP options and `payload` bytes of data.
    fn frame(flow: FlowKey, payload: usize) -> Vec<u8> {
        let transport = if flow.protocol == 6 { 32 } else { 8 };
        let mut frame = vec![0; 14 + 24 + transport + payload];
        frame[12..14].copy_from_slice(&0x0800u16.to_be_bytes());
        let ip = &mut frame[14..];
        ip[0] = 0x46;
        ip[2..4].copy_from_slice(&((24 + transport + payload) as u16).to_be_bytes());
        ip[4..6].copy_from_slice(&0xabcdu16.to_be_bytes());
        ip[6] = 0x40;
        ip[8] = 63;
        ip[9] = flow.protocol;
        if let (IpAddr::V4(remote), IpAddr::V4(local)) = (flow.remote.ip(), flow.local.ip()) {
            ip[12..16].copy_from_slice(&remote.octets());
            ip[16..20].copy_from_slice(&local.octets());
        }
        let segment = &mut ip[24..];
        segment[0..2].copy_from_slice(&flow.remote.port().to_be_bytes());
        segment[2..4].copy_from_slice(&flow.local.port().to_be_bytes());
        if flow.protocol == 6 {
            segment[4..8].copy_from_slice(&0x0102_0304u32.to_be_bytes());
            segment[8..12].copy_from_slice(&0x0506_0708u32.to_be_bytes());
            segment[12] = 8 << 4;
            segment[13] = 0x18;
            segment[14..16].copy_from_slice(&512u16.to_be_bytes());
        } else {
            segment[4..6].copy_from_slice(&((8 + payload) as u16).to_be_bytes());
        }
        // Payload bytes must never reach the captured headers.
        segment[transport..].fill(0xee);
        frame
    }

    /// Adds VLAN tags to a frame, outermost first.
    fn tagged(mut frame: Vec<u8>, tags: &[u16]) -> Vec<u8> {
        let tags = tags.iter().flat_map(|tag| {
            let [high, low] = tag.to_be_bytes();
            [high, low, 0, 42]
        });
        frame.splice(12..12, tags);
        frame
    }

    /// Swaps the ends of a flow. The incoming frame of the result is an outgoing
    /// frame of the original.
    fn reversed(flow: FlowKey) -> FlowKey {
        FlowKey {
            local: flow.remote,
            remote: flow.local,
            ..flow
        }
    }

    fn record(frame: &[u8], captured: usize) -> Vec<u8> {
        let mut record = 5_000_000_000u64.to_ne_bytes().to_vec();
        record.extend((frame.len() as u32).to_ne_bytes());
        record.extend((captured as u32).to_ne_bytes());
        record.extend(&frame[..captured]);
        record.resize(160, 0);
        record
    }

    fn expected(flow: FlowKey, length: u32, payload: u32) -> Packet {
        let headers_length = (length - payload) as usize;
        let mut headers = [0; CAPTURE_BYTES];
        headers[..headers_length].copy_from_slice(&frame(flow, payload as usize)[..headers_length]);
        Packet {
            timestamp: Duration::from_secs(5),
            direction: Direction::Ingress,
            length,
            payload,
            ttl: 63,
            network: Network::V4 {
                identification: 0xabcd,
                dont_fragment: true,
            },
            tcp: (flow.protocol == 6).then_some(TcpHeader {
                sequence: 0x0102_0304,
                acknowledgment: 0x0506_0708,
                flags: 0x18,
                window: 512,
            }),
            headers,
            headers_length,
        }
    }

    #[test]
    fn parses_headers_with_options_from_a_truncated_frame() {
        let tcp = flow(1001, 6);
        let bytes = record(&frame(tcp, 1000), CAPTURE_BYTES);
        assert_eq!(parse_record(&bytes), Some((tcp, expected(tcp, 1070, 1000))));

        let udp = flow(1002, 17);
        let bytes = record(&frame(udp, 0), 46);
        assert_eq!(parse_record(&bytes), Some((udp, expected(udp, 46, 0))));
    }

    #[test]
    fn parses_ipv6_after_extension_headers() {
        let tcp = flow_v6(1001, 6);
        for extension in [0, 16] {
            let frame = frame_v6(tcp, extension, 1000);
            let headers = 14 + 40 + extension + 32;
            let (flow, packet) = parse_record(&record(&frame, CAPTURE_BYTES)).unwrap();
            assert_eq!(flow, tcp);
            assert_eq!(packet.headers(), &frame[..headers]);
            assert_eq!((packet.payload, packet.ttl), (1000, 63));
            assert_eq!(
                packet.network,
                Network::V6 {
                    flow_label: 0xabcde
                }
            );
            assert_eq!(packet.tcp.unwrap().sequence, 0x0102_0304);
        }
        // The TCP header starts beyond the captured bytes.
        assert!(parse_record(&record(&frame_v6(tcp, 104, 0), CAPTURE_BYTES)).is_none());
    }

    #[test]
    fn parses_headers_after_vlan_tags() {
        for tags in [&[0x8100][..], &[0x88a8, 0x8100]] {
            let link = 14 + 4 * tags.len();
            for (key, frame, headers) in [
                (flow(1001, 6), frame(flow(1001, 6), 1000), link + 24 + 32),
                (
                    flow_v6(1001, 17),
                    frame_v6(flow_v6(1001, 17), 0, 1000),
                    link + 40 + 8,
                ),
            ] {
                let frame = tagged(frame, tags);
                let (flow, packet) = parse_record(&record(&frame, CAPTURE_BYTES)).unwrap();
                assert_eq!(flow, key);
                assert_eq!(packet.headers(), &frame[..headers]);
                assert_eq!(packet.payload, 1000);
            }
        }
        let frame = tagged(frame(flow(1001, 6), 0), &[0x8100; 3]);
        assert!(parse_record(&record(&frame, frame.len())).is_none());
    }

    #[test]
    fn reads_the_ends_and_size_of_a_large_outgoing_packet() {
        for (key, mut frame, size_at) in [
            (
                flow(1001, 6),
                frame(reversed(flow(1001, 6)), 70_000),
                14 + 2,
            ),
            (
                flow_v6(1001, 6),
                frame_v6(reversed(flow_v6(1001, 6)), 0, 70_000),
                14 + 4,
            ),
        ] {
            // IP cannot store this size, so the kernel leaves it as zero.
            frame[size_at..size_at + 2].fill(0);
            let mut bytes = record(&frame, CAPTURE_BYTES);
            bytes[DIRECTION_OFFSET] = 1;
            let (flow, packet) = parse_record(&bytes).unwrap();
            assert_eq!(flow, key);
            assert_eq!(packet.direction, Direction::Egress);
            assert_eq!(packet.payload, 70_000);
        }
    }

    #[test]
    fn rejects_incomplete_records() {
        let frame = frame(flow(1001, 6), 0);
        assert!(parse_record(&[]).is_none());
        // Each length cuts a different header.
        for captured in [0, 13, 30, 40, 57, 69] {
            assert!(parse_record(&record(&frame, captured)).is_none());
        }
        let mut unknown_direction = record(&frame, 70);
        unknown_direction[DIRECTION_OFFSET] = 2;
        assert!(parse_record(&unknown_direction).is_none());
        let mut oversized = record(&frame, 70);
        oversized[12..16].copy_from_slice(&u32::MAX.to_ne_bytes());
        assert!(parse_record(&oversized).is_none());
    }

    #[test]
    #[ignore = "requires root to load the BPF program"]
    fn kernel_captures_only_the_selected_flow() -> Result<()> {
        let mut object = MaybeUninit::uninit();
        let monitor = Monitor::load(&mut object)?;
        let mut capture = monitor.capture()?;
        let send_frame = |frame: Vec<u8>, repeat| {
            let input = ProgramInput {
                data_in: Some(&frame),
                repeat,
                ..ProgramInput::default()
            };
            monitor
                .skel
                .progs
                .default_ingress
                .test_run(input)
                .map(|_| ())
        };
        let send = |flow, payload, repeat| send_frame(frame(flow, payload), repeat);
        let selected = flow(1001, 6);

        send(selected, 1000, 1)?;
        assert_eq!(capture.read()?, (vec![], 0));

        capture.select(Some(selected))?;
        send(flow(1002, 6), 1000, 1)?;
        send(flow(1001, 17), 1000, 1)?;
        send(selected, 1000, 1)?;
        send(selected, 0, 1)?;
        let (packets, missed) = capture.read()?;
        assert_eq!(missed, 0);
        assert!(packets[0].timestamp <= packets[1].timestamp);
        let packets: Vec<_> = packets
            .into_iter()
            .map(|packet| Packet {
                timestamp: Duration::from_secs(5),
                ..packet
            })
            .collect();
        assert_eq!(
            packets,
            [expected(selected, 1070, 1000), expected(selected, 70, 0)]
        );

        // A full ring loses packets, counts them and works again after a read.
        send(selected, 0, 10_000)?;
        let (packets, missed) = capture.read()?;
        assert!(missed > 0);
        assert_eq!(packets.len() as u64 + missed, 10_000);

        let udp = flow(1001, 17);
        send(selected, 0, 1)?;
        capture.select(Some(udp))?;
        send(udp, 5, 1)?;
        let (packets, missed) = capture.read()?;
        assert_eq!((packets.len(), missed), (1, 0));
        assert_eq!((packets[0].payload, packets[0].tcp), (5, None));

        capture.select(None)?;
        send(udp, 5, 1)?;
        assert_eq!(capture.read()?, (vec![], 0));
        Ok(())
    }

    #[test]
    #[ignore = "requires root to load the BPF program"]
    fn kernel_tracks_and_captures_ipv6_flows() -> Result<()> {
        let mut object = MaybeUninit::uninit();
        let monitor = Monitor::load(&mut object)?;
        let mut capture = monitor.capture()?;
        let mut reader = monitor.flow_reader()?;
        let send = |frame: &[u8]| {
            let input = ProgramInput {
                data_in: Some(frame),
                ..ProgramInput::default()
            };
            monitor
                .skel
                .progs
                .default_ingress
                .test_run(input)
                .map(|_| ())
        };

        let (v4, tcp, udp) = (flow(1001, 6), flow_v6(1001, 6), flow_v6(1001, 17));
        capture.select(Some(tcp))?;
        send(&frame(v4, 0))?;
        send(&frame_v6(udp, 0, 5))?;
        send(&frame_v6(flow_v6(1002, 6), 0, 0))?;
        send(&frame_v6(tcp, 0, 1000))?;
        send(&frame_v6(tcp, 16, 0))?;
        // These headers are too long to capture, but the flow still counts them.
        send(&frame_v6(tcp, 104, 0))?;

        let (packets, missed) = capture.read()?;
        assert_eq!(missed, 1);
        let sizes: Vec<_> = packets.iter().map(|p| (p.length, p.payload)).collect();
        assert_eq!(sizes, [(1086, 1000), (102, 0)]);
        capture.select(Some(v4))?;
        send(&frame_v6(tcp, 0, 0))?;
        send(&frame(v4, 0))?;
        assert_eq!(capture.read()?.0.len(), 1);

        // Fragments and truncated headers do not become flows.
        let mut fragment = frame_v6(tcp, 8, 100);
        fragment[14 + 6] = 44;
        fragment[14 + 41..14 + 44].copy_from_slice(&[0, 0, 1]);
        send(&fragment)?;
        fragment[14 + 43] = 8;
        send(&fragment)?;
        send(&frame_v6(tcp, 0, 0)[..14 + 40 + 10])?;

        let flows = reader.read()?;
        assert_eq!(flows.len(), 4);
        assert_eq!(
            (flows[&tcp].ingress.packets, flows[&tcp].ingress.bytes),
            (4, 1086 + 102 + 190 + 86)
        );
        assert_eq!(
            (flows[&udp].ingress.packets, flows[&udp].ingress.bytes),
            (1, 67)
        );
        assert_eq!(flows[&v4].ingress.packets, 2);
        Ok(())
    }
    #[test]
    #[ignore = "requires root to load the BPF program"]
    fn kernel_reads_frames_with_vlan_tags() -> Result<()> {
        let mut object = MaybeUninit::uninit();
        let monitor = Monitor::load(&mut object)?;
        let mut capture = monitor.capture()?;
        let mut reader = monitor.flow_reader()?;
        let counter = monitor.traffic_counter()?;
        let send = |frame: &[u8]| {
            let input = ProgramInput {
                data_in: Some(frame),
                ..ProgramInput::default()
            };
            monitor
                .skel
                .progs
                .default_ingress
                .test_run(input)
                .map(|_| ())
        };

        let (v4, v6) = (flow(1001, 6), flow_v6(1001, 17));
        capture.select(Some(v4))?;
        for tags in [&[][..], &[0x8100], &[0x88a8, 0x8100]] {
            send(&tagged(frame(v4, 1000), tags))?;
            send(&tagged(frame_v6(v6, 0, 1000), tags))?;
        }
        let (packets, missed) = capture.read()?;
        assert_eq!(missed, 0);
        let sizes: Vec<_> = packets
            .iter()
            .map(|p| (p.length, p.headers().len(), p.payload))
            .collect();
        assert_eq!(
            sizes,
            [(1070, 70, 1000), (1074, 74, 1000), (1078, 78, 1000)]
        );

        // Too many tags, and a frame that ends inside a tag.
        send(&tagged(frame(v4, 0), &[0x8100; 3]))?;
        send(&tagged(frame(v4, 0), &[0x8100, 0x8100])[..20])?;

        let flows = reader.read()?;
        assert_eq!(flows.len(), 2);
        assert_eq!(
            (flows[&v4].ingress.packets, flows[&v6].ingress.packets),
            (3, 3)
        );
        let stats = counter.read()?.ingress;
        assert_eq!(
            (stats.total.packets, stats.tcp.packets, stats.udp.packets),
            (8, 3, 3)
        );
        Ok(())
    }
    #[test]
    #[ignore = "requires root to load the BPF program"]
    fn kernel_joins_both_directions_of_a_flow() -> Result<()> {
        // Offsets in `struct __sk_buff`.
        const CONTEXT_BYTES: usize = 192;
        const WIRE_LENGTH: usize = 160;
        const SEGMENTS: usize = 164;
        const SEGMENT_SIZE: usize = 176;
        const NEXT: u32 = -1i32 as u32;

        let mut object = MaybeUninit::uninit();
        let monitor = Monitor::load(&mut object)?;
        let mut capture = monitor.capture()?;
        let mut reader = monitor.flow_reader()?;
        let counter = monitor.traffic_counter()?;
        let receive = |frame: &[u8]| {
            let input = ProgramInput {
                data_in: Some(frame),
                ..ProgramInput::default()
            };
            monitor
                .skel
                .progs
                .default_ingress
                .test_run(input)
                .map(|_| ())
        };
        let send = |frame: &[u8], fields: &[(usize, u32)]| -> Result<()> {
            let mut context = [0; CONTEXT_BYTES];
            for &(offset, value) in fields {
                context[offset..offset + 4].copy_from_slice(&value.to_ne_bytes());
            }
            let input = ProgramInput {
                context_in: Some(&mut context),
                data_in: Some(frame),
                ..ProgramInput::default()
            };
            let output = monitor.skel.progs.default_egress.test_run(input)?;
            // Other programs and the packet itself must always continue.
            assert_eq!(output.return_value, NEXT);
            Ok(())
        };

        for (key, request, response) in [
            (
                flow(1001, 6),
                frame(flow(1001, 6), 0),
                frame(reversed(flow(1001, 6)), 3000),
            ),
            (
                flow_v6(1001, 6),
                frame_v6(flow_v6(1001, 6), 0, 0),
                frame_v6(reversed(flow_v6(1001, 6)), 0, 3000),
            ),
        ] {
            capture.select(Some(key))?;
            receive(&request)?;
            send(&response, &[])?;
            // The card will split this packet in three.
            send(&response, &[(WIRE_LENGTH, 5000), (SEGMENTS, 3)])?;
            send(&response, &[(WIRE_LENGTH, 5000), (SEGMENT_SIZE, 1000)])?;

            let (packets, missed) = capture.read()?;
            assert_eq!(missed, 0);
            assert_eq!(
                packets.iter().map(|p| p.direction).collect::<Vec<_>>(),
                [
                    Direction::Ingress,
                    Direction::Egress,
                    Direction::Egress,
                    Direction::Egress
                ]
            );
            let headers = response.len() - 3000;
            assert_eq!(packets[1].headers(), &response[..headers]);
            assert_eq!(packets[1].payload, 3000);

            let flows = reader.read()?;
            let stats = flows[&key];
            assert_eq!(
                (stats.ingress.packets, stats.ingress.bytes),
                (1, request.len() as u64)
            );
            assert_eq!(
                (stats.egress.packets, stats.egress.bytes),
                (1 + 3 + 3, response.len() as u64 + 10_000)
            );
        }
        assert_eq!(reader.read()?.len(), 2);
        let stats = counter.read()?;
        assert_eq!(
            (stats.ingress.tcp.packets, stats.egress.tcp.packets),
            (2, 14)
        );
        assert_eq!(stats.ingress.total.packets, 2);
        assert_eq!(stats.egress.total.packets, 14);
        Ok(())
    }

    #[test]
    #[ignore = "requires root to load the BPF program"]
    fn kernel_counts_every_packet_of_a_merged_one() -> Result<()> {
        // Offsets in `struct __sk_buff`.
        const CONTEXT_BYTES: usize = 192;
        const SEGMENTS: usize = 164;
        const SEGMENT_SIZE: usize = 176;

        let mut object = MaybeUninit::uninit();
        let monitor = Monitor::load(&mut object)?;
        let mut reader = monitor.flow_reader()?;
        let counter = monitor.traffic_counter()?;
        let mut expected_bytes = 0;

        for (key, frame) in [
            (flow(1001, 6), frame(flow(1001, 6), 3000)),
            (flow(1001, 17), frame(flow(1001, 17), 3000)),
            (flow_v6(1001, 6), frame_v6(flow_v6(1001, 6), 16, 3000)),
            (flow_v6(1001, 17), frame_v6(flow_v6(1001, 17), 0, 3000)),
        ] {
            for (offset, value) in [(SEGMENTS, 3u32), (SEGMENT_SIZE, 1000)] {
                let mut context = [0; CONTEXT_BYTES];
                context[offset..offset + 4].copy_from_slice(&value.to_ne_bytes());
                let input = ProgramInput {
                    context_in: Some(&mut context),
                    data_in: Some(&frame),
                    ..ProgramInput::default()
                };
                monitor.skel.progs.default_ingress.test_run(input)?;
            }
            // Three packets of 1000 bytes, so the merge removed the headers of two.
            let headers = frame.len() - 3000;
            let bytes = 2 * (frame.len() + 2 * headers) as u64;
            let ingress = reader.read()?[&key].ingress;
            assert_eq!((ingress.packets, ingress.bytes), (6, bytes));
            expected_bytes += bytes;
        }
        let total = counter.read()?.ingress.total;
        assert_eq!((total.packets, total.bytes), (24, expected_bytes));
        Ok(())
    }
}
