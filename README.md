# Skarn

**`htop` for network traffic, powered by eBPF.**

Skarn shows the traffic of a Linux network interface, live and in the terminal. It counts packets inside the kernel and reads only the totals, instead of copying every packet to userspace.

```text
 SKARN / FLOWS                                                 enp4s0 | 00:02:30
 ───────────────────────────────────────────────────────────────────────────────

 Overview      [Flows]   [Tab]

 [G] Group by  Remote  Local  [Flow]  [S] Sort In+Out
 [/] Filter  [A] Show inactive  [Enter] Select
   FLOW                                                     ▼IN      ▼OUT  SHARE
 ● TCP 192.0.2.1:51544 ↔ 198.51.100.7:443              132 Mbps 2.76 Mbps  84.1%
 ● UDP [2001:db8::1]:40000                            23.8 Mbps  495 Kbps  15.1%
     ↔ [2001:db8::2]:443
 ◐ TCP 192.0.2.1:22 ↔ 192.0.2.20:52344                 758 Kbps 15.8 Kbps   0.5%

 ───────────────────────────────────────────────────────────────────────────────
 [Q] Quit  [P] Pause  [R] Reset stats  [?] Help
```

## Features

- **Overview:** incoming and outgoing bandwidth, packet rate, and protocol share, with graphs that fill the terminal and cover up to 10 minutes.
- **Flows:** IPv4 and IPv6 TCP and UDP traffic, by remote address, local address, or flow. Both directions of a connection share one row. The list can be filtered and sorted.
- **Inspector:** totals, age, rates, and graphs of a single flow.
- **Header capture:** the packets of one flow, live, with an export to PCAP. Payloads are never displayed or saved.

## Usage

Skarn needs Linux 6.6 or later with BTF, and root privileges. To build it, you also need Rust, Clang, and the native dependencies of [`libbpf-rs`](https://github.com/libbpf/libbpf-rs).

```bash
cargo build --release
sudo ./target/release/skarn overview -i eth0
```

| Key             | Action                                      |
| --------------- | ------------------------------------------- |
| `Tab`           | Switch between Overview and Flows           |
| `↑` `↓` `Enter` | Select and open an address or a flow        |
| `G`             | Change the grouping                         |
| `S`             | Change the order of the list                |
| `/`             | Filter the list                             |
| `C`             | Capture the headers of the open flow        |
| `S`             | Save the captured headers to a `.pcap` file |
| `Esc`           | Go back                                     |
| `?`             | Show all keys                               |

A filter is a list of words that a flow must contain, such as `tcp :443` or `udp 192.0.2.7`. It applies before the grouping, so the totals of an address include only the matching flows.

Flows without packets for 30 seconds are hidden. Press `A` to show them.

## How it works

Two eBPF programs, attached with TCX, read the incoming and the outgoing packets. They count each packet, update its flow, and let it pass. Skarn reads those counters once per second to calculate the rates. Header capture is off until you ask for it, and it copies only packets of the selected flow.

The kernel keeps up to 65,536 flows for each IP version and replaces the least recently used ones when it runs out of space. The interface totals are counted separately, so they stay correct.

To save work, the kernel merges incoming packets of a flow, and lets the network card split large outgoing ones. Skarn counts the packets on the wire, but a header capture shows each large packet once.

**Current limits:** flows are not separated by VLAN. The kernel removes the VLAN tag of an incoming packet before Skarn reads it, so byte counts and captures do not include it. The byte count of incoming tunnel traffic can be slightly low, because Skarn reads only the outer headers of merged packets.

## Development

Two network namespaces are enough to test Skarn without touching a real interface:

```bash
sudo ./scripts/veth-up.sh
sudo ip netns exec skarn-server ./target/release/skarn overview -i veth0

# In another terminal
sudo ip netns exec skarn-client ping 192.0.2.1
sudo ip netns exec skarn-client ping 2001:db8::1
```

Pings do not appear in the Flows tab, so use `iperf3` to create TCP and UDP flows. When you finish, remove the namespaces with `sudo ./scripts/veth-down.sh`.

Run the tests with `cargo test`. Those that load the eBPF program need root and are ignored by default.

## Roadmap

- [x] Interface overview and protocol share
- [x] IPv4 and IPv6 flow tracking
- [x] Flow inspection
- [x] Header capture and PCAP export
- [x] Bidirectional traffic visibility
- [ ] Passive monitoring of existing services
- [ ] TCP and UDP diagnostic server and client for connectivity testing
