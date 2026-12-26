# Skarn

**`htop` for network traffic, powered by eBPF and XDP.**

Skarn shows what is arriving at a Linux network interface, live and in the terminal. It counts packets inside the kernel and reads only the totals, instead of copying every packet to userspace.

```text
 SKARN / OVERVIEW                                                veth0 | 00:00:04
 --------------------------------------------------------------------------------

 Overview      [Flows]   [Tab]

 [G] Group by  Source  Destination  [Flow]  [A] Show inactive  [Enter] Select
 FLOW                                               Mbps      PPS  SHARE    STATE
 UDP [2001:db8::2]:40000                            1.76      392  66.7%   ACTIVE
   → [2001:db8::1]:9001
 UDP 192.0.2.2:40000 → 192.0.2.1:9001               0.42       98  16.7%   ACTIVE

 --------------------------------------------------------------------------------
 [Q] Quit  [P] Pause  [R] Reset stats  [?] Help
```

## Features

- **Overview:** bandwidth, packet rate, and protocol share, with 60-second graphs.
- **Flows:** IPv4 and IPv6 TCP and UDP traffic, by source, destination, or flow.
- **Inspector:** totals, age, rates, and graphs of a single flow.
- **Header capture:** the packets of one flow, live, with an export to PCAP. Payloads are never displayed or saved.

## Usage

Skarn needs Linux 5.18 or later with BTF, and root privileges. To build it, you also need Rust, Clang, and the native dependencies of [`libbpf-rs`](https://github.com/libbpf/libbpf-rs).

```bash
cargo build --release
sudo ./target/release/skarn overview -i eth0
```

| Key             | Action                                      |
| --------------- | ------------------------------------------- |
| `Tab`           | Switch between Overview and Flows           |
| `↑` `↓` `Enter` | Select and open an address or a flow        |
| `G`             | Change the grouping                         |
| `C`             | Capture the headers of the open flow        |
| `S`             | Save the captured headers to a `.pcap` file |
| `Esc`           | Go back                                     |
| `?`             | Show all keys                               |

Flows without packets for 30 seconds are hidden. Press `A` to show them.

## How it works

An XDP program counts each packet, updates its flow, and lets it pass. Skarn reads those counters once per second to calculate the rates. Header capture is off until you ask for it, and it copies only packets of the selected flow.

The kernel keeps up to 65,536 flows for each IP version and replaces the least recently used ones when it runs out of space. The interface totals are counted separately, so they stay correct.

**Current limits:** only incoming traffic is visible, and VLAN-tagged frames count only toward the totals.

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
- [ ] Bidirectional traffic visibility
- [ ] Passive monitoring of existing services
- [ ] TCP and UDP diagnostic server and client for connectivity testing
