use std::{cell::RefCell, mem, net::SocketAddrV4, rc::Rc, time::Duration};

use anyhow::{Context, Result, ensure};
use libbpf_rs::{MapCore, MapFlags, MapHandle, RingBuffer, RingBufferBuilder};

use super::{Firewall, FlowKey};

const STATE_BYTES: usize = 32;
const MISSED_OFFSET: usize = 24;
const RECORD_HEADER_BYTES: usize = 16;
const ETHERNET_BYTES: usize = 14;
/// Must match `CAPTURE_BYTES` in `bpf/include/maps/capture.h`.
pub(crate) const CAPTURE_BYTES: usize = 134;
/// More records than the ring holds, so one read cannot chase a fast sender forever.
const RECORDS_PER_READ: usize = 8192;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Packet {
    /// `CLOCK_MONOTONIC` time at which XDP received the packet.
    pub(crate) timestamp: Duration,
    /// Frame length, including the Ethernet header.
    pub(crate) length: u32,
    pub(crate) payload: u16,
    pub(crate) ttl: u8,
    pub(crate) identification: u16,
    pub(crate) dont_fragment: bool,
    pub(crate) tcp: Option<TcpHeader>,
    headers: [u8; CAPTURE_BYTES],
    headers_length: usize,
}

impl Packet {
    /// The Ethernet, IPv4 and transport headers, without any payload.
    pub(crate) fn headers(&self) -> &[u8] {
        &self.headers[..self.headers_length]
    }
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
    received: Rc<RefCell<Vec<(FlowKey, Packet)>>>,
    flow: Option<FlowKey>,
}

impl Firewall<'_> {
    pub(crate) fn capture(&self) -> Result<Capture> {
        let state = MapHandle::try_from(&self.skel.maps.capture_state)
            .context("Failed to duplicate the capture state map")?;
        let received = Rc::new(RefCell::new(Vec::new()));
        let sink = Rc::clone(&received);
        let mut builder = RingBufferBuilder::new();
        builder
            .add(&self.skel.maps.capture_ring, move |record| {
                sink.borrow_mut().extend(parse_record(record));
                0
            })
            .context("Failed to read the capture ring buffer")?;
        Ok(Capture {
            state,
            ring: builder
                .build()
                .context("Failed to open the capture ring buffer")?,
            received,
            flow: None,
        })
    }
}

impl Capture {
    pub(crate) fn flow(&self) -> Option<FlowKey> {
        self.flow
    }

    /// Captures only `flow` and discards every packet captured before. `None` stops the capture.
    pub(crate) fn select(&mut self, flow: Option<FlowKey>) -> Result<()> {
        self.write_state([0; STATE_BYTES])?;
        self.flow = None;
        self.consume()?;
        self.received.borrow_mut().clear();
        if let Some(flow) = flow {
            self.write_state(encode_state(flow))?;
            self.flow = Some(flow);
        }
        Ok(())
    }

    /// Returns the new packets, oldest first, and how many were missed since the selection.
    pub(crate) fn read(&mut self) -> Result<(Vec<Packet>, u64)> {
        self.consume()?;
        let packets = mem::take(&mut *self.received.borrow_mut())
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
        Ok((packets, u64::from_ne_bytes(*missed)))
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
    state[0..4].copy_from_slice(&flow.source.ip().octets());
    state[4..8].copy_from_slice(&flow.destination.ip().octets());
    state[8..10].copy_from_slice(&flow.source.port().to_be_bytes());
    state[10..12].copy_from_slice(&flow.destination.port().to_be_bytes());
    state[12] = flow.protocol;
    state[16..24].copy_from_slice(&1u64.to_ne_bytes());
    state
}

/// Parses `struct captured_packet`. Returns nothing if the headers are incomplete.
fn parse_record(record: &[u8]) -> Option<(FlowKey, Packet)> {
    let timestamp = u64::from_ne_bytes(*record.first_chunk()?);
    let length = u32::from_ne_bytes(*record.get(8..)?.first_chunk()?);
    let captured = u32::from_ne_bytes(*record.get(12..)?.first_chunk()?) as usize;
    let frame = record.get(RECORD_HEADER_BYTES..)?.get(..captured)?;

    let ip = frame.get(ETHERNET_BYTES..)?;
    let ip_header = ip.first_chunk::<20>()?;
    let word = |bytes: &[u8], at: usize| u16::from_be_bytes([bytes[at], bytes[at + 1]]);
    let ip_bytes = usize::from(ip_header[0] & 0x0f) * 4;
    let address = |at: usize| [0, 1, 2, 3].map(|index| ip_header[at + index]).into();
    let protocol = ip_header[9];

    let transport = ip.get(ip_bytes..)?;
    let ports = transport.first_chunk::<4>()?;
    let (transport_bytes, tcp) = match protocol {
        6 => {
            let tcp = transport.first_chunk::<20>()?;
            let long = |at: usize| u32::from_be_bytes([0, 1, 2, 3].map(|index| tcp[at + index]));
            (
                usize::from(tcp[12] >> 4) * 4,
                Some(TcpHeader {
                    sequence: long(4),
                    acknowledgment: long(8),
                    flags: tcp[13],
                    window: word(tcp, 14),
                }),
            )
        }
        17 => (8, None),
        _ => return None,
    };

    let flow = FlowKey {
        source: SocketAddrV4::new(address(12), word(ports, 0)),
        destination: SocketAddrV4::new(address(16), word(ports, 2)),
        protocol,
    };
    let headers_length = ETHERNET_BYTES + ip_bytes + transport_bytes;
    let mut headers = [0; CAPTURE_BYTES];
    headers
        .get_mut(..headers_length)?
        .copy_from_slice(frame.get(..headers_length)?);
    Some((
        flow,
        Packet {
            timestamp: Duration::from_nanos(timestamp),
            length,
            payload: word(ip_header, 2).saturating_sub((ip_bytes + transport_bytes) as u16),
            ttl: ip_header[8],
            identification: word(ip_header, 4),
            dont_fragment: ip_header[6] & 0x40 != 0,
            tcp,
            headers,
            headers_length,
        },
    ))
}

/// A TCP packet without options, for tests of code that uses captured packets.
#[cfg(test)]
pub(crate) fn sample_packet(timestamp: Duration, payload: u16) -> Packet {
    let mut headers = [0; CAPTURE_BYTES];
    headers[12..14].copy_from_slice(&0x0800u16.to_be_bytes());
    headers[14] = 0x45;
    headers[23] = 6;
    headers[46] = 0x50;
    Packet {
        timestamp,
        length: 54 + u32::from(payload),
        payload,
        ttl: 63,
        identification: 7,
        dont_fragment: true,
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

    fn flow(source_port: u16, protocol: u8) -> FlowKey {
        FlowKey {
            source: SocketAddrV4::new([192, 0, 2, 2].into(), source_port),
            destination: SocketAddrV4::new([192, 0, 2, 1].into(), 443),
            protocol,
        }
    }

    /// A TCP or UDP frame with IPv4 options, TCP options and `payload` bytes of data.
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
        ip[12..16].copy_from_slice(&flow.source.ip().octets());
        ip[16..20].copy_from_slice(&flow.destination.ip().octets());
        let segment = &mut ip[24..];
        segment[0..2].copy_from_slice(&flow.source.port().to_be_bytes());
        segment[2..4].copy_from_slice(&flow.destination.port().to_be_bytes());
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

    fn record(frame: &[u8], captured: usize) -> Vec<u8> {
        let mut record = 5_000_000_000u64.to_ne_bytes().to_vec();
        record.extend((frame.len() as u32).to_ne_bytes());
        record.extend((captured as u32).to_ne_bytes());
        record.extend(&frame[..captured]);
        record.resize(152, 0xff);
        record
    }

    fn expected(flow: FlowKey, length: u32, payload: u16) -> Packet {
        let headers_length = length as usize - usize::from(payload);
        let mut headers = [0; CAPTURE_BYTES];
        headers[..headers_length]
            .copy_from_slice(&frame(flow, usize::from(payload))[..headers_length]);
        Packet {
            timestamp: Duration::from_secs(5),
            length,
            payload,
            ttl: 63,
            identification: 0xabcd,
            dont_fragment: true,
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
        let bytes = record(&frame(tcp, 1000), 134);
        assert_eq!(parse_record(&bytes), Some((tcp, expected(tcp, 1070, 1000))));

        let udp = flow(1002, 17);
        let bytes = record(&frame(udp, 0), 46);
        assert_eq!(parse_record(&bytes), Some((udp, expected(udp, 46, 0))));
    }

    #[test]
    fn rejects_incomplete_records() {
        let frame = frame(flow(1001, 6), 0);
        assert!(parse_record(&[]).is_none());
        // Each length cuts a different header.
        for captured in [0, 13, 30, 40, 57, 69] {
            assert!(parse_record(&record(&frame, captured)).is_none());
        }
        let mut oversized = record(&frame, 70);
        oversized[12..16].copy_from_slice(&u32::MAX.to_ne_bytes());
        assert!(parse_record(&oversized).is_none());
    }

    #[test]
    #[ignore = "requires root to load the BPF program"]
    fn kernel_captures_only_the_selected_flow() -> Result<()> {
        let mut object = MaybeUninit::uninit();
        let firewall = Firewall::load(&mut object)?;
        let mut capture = firewall.capture()?;
        let send = |flow, payload, repeat| {
            let frame = frame(flow, payload);
            let input = ProgramInput {
                data_in: Some(&frame),
                repeat,
                ..ProgramInput::default()
            };
            firewall.skel.progs.xdp_ingress.test_run(input).map(|_| ())
        };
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
}
