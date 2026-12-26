# Skarn

**Real-time network traffic analysis for Linux, powered by eBPF and XDP.**

Skarn is a terminal-based network diagnostics tool designed to help developers, network engineers, and system administrators understand what is happening on a network interface. It provides live traffic metrics and flow-level visibility through a unified terminal interface.

Think of it as `htop` for network traffic.

## Features

- **Interface overview** — IP address, MTU, interface state, and XDP attachment information.
- **Live traffic metrics** — packets per second (PPS), bandwidth (Mbps), and cumulative packet and byte counters.
- **Protocol distribution** — observe how incoming traffic is distributed across protocols in real time.
- **Flow tracking** — identify IPv4 and IPv6 TCP and UDP flows using their source and destination addresses, ports, and transport protocol.
- **Traffic aggregation** — group flows by source, destination, or individual flow to investigate where traffic comes from and where it goes.
- **Flow inspection** — open a flow to see its totals, age, rates, and 60-second graphs. Inactive flows are hidden by default.
- **Packet header capture** — follow the packets of one flow live, with TCP flags, sequence numbers, TTL, and sizes.
- **PCAP export** — save the captured headers to a file for Wireshark or `tcpdump`.
- **Interactive terminal UI** — navigate between views without interrupting traffic collection.

Skarn focuses on ingress observability at this stage of development. Flow tracking uses a bounded kernel map, so historical flow entries may be evicted as new flows arrive.

## Getting started

### Requirements

- Linux 5.18 or later with eBPF and XDP support, including kernel BTF support for CO-RE.
- Rust and Cargo.
- Clang/LLVM with BPF target support.
- The native build dependencies required by `libbpf-rs` and `libbpf-cargo`.
- Sufficient privileges to load and attach eBPF programs.

### Build

From the project root, build the application with Cargo.

```bash
cargo build --release
```

The build script compiles the eBPF programs and generates their Rust skeletons using `libbpf-cargo`.

### Monitor an interface

```bash
sudo ./target/release/skarn overview -i eth0
```

Replace `eth0` with the interface you want to monitor. Use `ip link show` to list the available interfaces.

### Terminal interface

The application includes an **Overview** tab for interface-wide statistics and a **Flows** tab for traffic analysis. The following is an example of the flow view during a UDP throughput test.

```text
 SKARN / OVERVIEW                                                veth0 | 00:00:07
 --------------------------------------------------------------------------------

 Overview      [Flows]   [Tab]

 [G] Group by  [Source]  Destination  Flow  [A] Show inactive  [Enter] Select
 SOURCE                                FLOWS      Mbps        PPS  SHARE    STATE
 192.0.2.2                                 2     11.64       4882 100.0%   ACTIVE

 --------------------------------------------------------------------------------
 [Q] Quit   [P] Pause   [R] Reset stats   [?] Help
```

Traffic rates represent the most recent measurement interval and return to zero when traffic stops. Cumulative counters remain available until the applicable statistics are reset. By default, a flow without packets for more than 5 seconds is shown as idle, and it is hidden after 30 seconds. Press `[A]` to show inactive flows, or change these limits with `--flow-active-secs` and `--flow-idle-secs`.

Select a row with the arrow keys and press `[Enter]` to open it. An address lists its flows, and a flow opens its details. From there, `[C]` captures the packet headers of that flow, and `[Esc]` stops the capture and goes back.

While capturing, press `[S]` to save the listed packets, up to the last 1,000, to a new `.pcap` file in the current directory. The file contains only the headers and records the original size of each packet, so Wireshark shows the packets as truncated. Only the user who started Skarn can read it, including when it runs through `sudo`.

## Architecture

Skarn combines a lightweight kernel datapath written in C with a userspace application written in Rust.

```mermaid
flowchart TD
    NIC[Network interface] --> XDP[Default XDP program]
    XDP --> Parser[Packet parsing]
    Parser --> Global[Global and protocol counters]
    Parser --> Flows[IPv4 and IPv6 flow tracking]
    Parser --> Capture[Header capture of the selected flow]
    Global --> Collector[Rust metrics collector]
    Flows --> Collector
    Capture --> FlowView
    XDP --> Stack[Linux network stack]
    Collector --> Overview[Overview]
    Collector --> FlowView[Flows]
```

| Component         | Responsibility                                        |
| ----------------- | ----------------------------------------------------- |
| C / XDP           | Packet parsing, accounting, and flow identification   |
| BPF maps          | Share counters and flow records with userspace        |
| Rust / libbpf-rs  | Load and manage eBPF programs and read maps           |
| Metrics collector | Calculate traffic rates and aggregate flow statistics |
| Terminal UI       | Present live metrics and interactive views            |

Each eBPF program serves one use, so a command loads only the code and maps it needs.

| Program             | Used by          | Purpose                                                           |
| ------------------- | ---------------- | ----------------------------------------------------------------- |
| `default_xdp.bpf.c` | `skarn overview` | Counters, flow tracking, and header capture. Never drops packets. |
| `filter_xdp.bpf.c`  | `skarn run`      | Packet totals and IPv4 source rules.                              |

Global and protocol counters use per-CPU storage to reduce contention. Flow records use one bounded `BPF_MAP_TYPE_LRU_HASH` for IPv4 and another for IPv6, each with a capacity of 65,536 entries, so traffic of one version does not evict flows of the other. Each record contains packet and byte counters along with first-seen and last-seen timestamps.

The collector calculates rates in userspace from counter differences and elapsed time, keeping periodic aggregation out of the ingress packet-processing path. Global counters are maintained independently of flow records, so LRU eviction does not erase total traffic accounting.

Header capture is off until a flow is selected. While it is active, the XDP program copies at most the first 134 bytes of each packet of that flow to a 1 MiB ring buffer. Userspace extracts the header fields and discards the rest, so payloads are neither displayed nor stored. If packets arrive faster than they can be read, the view reports how many were missed.

## Local testing

An isolated veth pair is useful for testing Skarn without attaching XDP to a physical network interface. With `veth0` in the `skarn-server` network namespace and `veth1` in `skarn-client`, assigned `192.0.2.1/30` and `192.0.2.2/30` respectively, and `2001:db8::1/64` and `2001:db8::2/64` for IPv6, start the application on the receiving interface.

```bash
sudo ip netns exec skarn-server ./target/release/skarn overview -i veth0
```

Generate ICMP traffic from a separate terminal.

```bash
sudo ip netns exec skarn-client ping -c 5 192.0.2.1
```

To test flow tracking and bandwidth accounting, install `iperf3` and start its server in another terminal.

```bash
sudo ip netns exec skarn-server iperf3 -s
```

Run a controlled UDP test in the client namespace.

```bash
sudo ip netns exec skarn-client \
    iperf3 -c 192.0.2.1 -u -b 10M -l 256 -t 10
```

The test should produce approximately 4,883 UDP datagrams per second at the requested payload rate. Skarn's observed bandwidth can be higher than the application payload rate because it also accounts for network headers. The iperf3 control connection may appear as a separate TCP flow.

To test IPv6 flows, use the IPv6 address of the server.

```bash
sudo ip netns exec skarn-client iperf3 -c 2001:db8::1 -u -b 10M -l 256 -t 10
```

The `scripts/veth-up.sh` script creates this environment, and `scripts/veth-down.sh` removes it.

For development, run the standard Rust checks from the project root.

```bash
cargo fmt --check
cargo check
cargo clippy
cargo test
```

## Roadmap

- [x] Live interface overview and traffic metrics
- [x] Protocol distribution
- [x] IPv4 TCP/UDP flow tracking and aggregation
- [x] Individual flow inspection and activity filtering
- [x] Selective packet capture and header inspection
- [x] PCAP export
- [x] IPv6 flow tracking
- [ ] Bidirectional traffic visibility
- [ ] Passive monitoring of existing services
- [ ] A TCP/UDP diagnostic server and client for connectivity testing, with support for conventional clients

## Project status

Skarn is under active development. Its initial goal is practical network observability and diagnostics, with an emphasis on predictable resource usage and a minimal packet-processing path.

The current flow view describes observed traffic. It does not yet provide full connection tracking or deep application-layer inspection. Long-idle flows may remain in the map until capacity pressure causes eviction, and an evicted 5-tuple starts a new record when observed again.
