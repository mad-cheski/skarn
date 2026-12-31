# Skarn

**`htop` for network traffic, powered by eBPF.**

Skarn shows the traffic of a Linux network interface, live and in the terminal. It counts packets inside the kernel and reads only the totals, instead of copying every packet to userspace.

![The Overview tab, with bandwidth and packet graphs in both directions](docs/images/overview.png)

![The Services tab, with the clients, bandwidth and latency of each local service](docs/images/services.png)

## Features

- **Overview:** incoming and outgoing bandwidth, packet rate, and protocol share, with graphs that fill the terminal and cover up to 10 minutes.
- **Flows:** IPv4 and IPv6 TCP and UDP traffic, by remote address, local address, process, or flow. Both directions of a connection share one row. The list can be filtered and sorted.
- **Services:** the programs of this machine that wait for clients, such as a web server or a database, even without traffic. Each one shows its clients, bandwidth, latency, and retransmissions.
- **Inspector:** totals, age, rates, and graphs of a single flow. For a TCP connection of this machine, also its state, latency, retransmissions, and congestion window.
- **Header capture:** the packets of one flow, live, with an export to PCAP. Payloads are never displayed or saved.

## Usage

Skarn needs Linux 6.6 or later with BTF, and root privileges. To build it, you also need Rust, Clang, and the native dependencies of [`libbpf-rs`](https://github.com/libbpf/libbpf-rs).

```bash
cargo build --release
sudo ./target/release/skarn overview
```

Skarn watches the Ethernet or Wi-Fi interface of the default route. To choose another one, use `-i`, such as `-i wlan0`.

| Key             | Action                                      |
| --------------- | ------------------------------------------- |
| `Tab`           | Switch between Overview, Flows and Services |
| `↑` `↓` `Enter` | Select and open a row                       |
| `G`             | Change the grouping of the flows            |
| `S`             | Change the order of the list                |
| `/`             | Filter the list                             |
| `C`             | Capture the headers of the open flow        |
| `S`             | Save the captured headers to a `.pcap` file |
| `Esc`           | Go back                                     |
| `?`             | Show all keys                               |

A filter is a list of words that a flow must contain, such as `tcp :443` or `firefox udp`. It applies before the grouping, so the totals of a row include only the matching flows.

Flows without packets for 30 seconds are hidden. Press `A` to show them.

## How it works

Two eBPF programs, attached with TCX, read the incoming and the outgoing packets. They count each packet, update its flow, and let it pass. Skarn reads those counters once per second to calculate the rates. Header capture is off until you ask for it, and it copies only packets of the selected flow.

The kernel keeps up to 65,536 flows for each IP version and replaces the least recently used ones when it runs out of space. The interface totals are counted separately, so they stay correct.

To save work, the kernel merges incoming packets of a flow, and lets the network card split large outgoing ones. Skarn counts the packets on the wire, but a header capture shows each large packet once.

The processes and the state of TCP connections come from the sockets of this machine, not from the packets. Skarn reads the sockets once per second, or less often on a machine with thousands of processes, so it can miss the process of a very short connection. Traffic that this machine only forwards, such as that of most containers, has no process. If a local program listens on the same address and port, such as `docker-proxy`, the traffic can appear under it.

The Services tab lists the programs that listen on a TCP port, or on a UDP port outside the range that the kernel gives to clients. Its clients are the ones with traffic since Skarn started that are still connected or sent something in the last 30 seconds. A program that listens only on a loopback address appears when it has traffic on the interface. The latency is the median of the open connections, and the retransmissions are a percentage of the segments sent in them, so a service with only short connections can have neither. The services of a container are not in the list, except for the ports that a local program such as `docker-proxy` publishes.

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

Run the tests with `cargo test`. Those that load the eBPF program need root and are ignored by default. To run them:

```bash
CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUNNER=sudo cargo test -- --ignored
```

## Roadmap

- [x] Interface overview and protocol share
- [x] IPv4 and IPv6 flow tracking
- [x] Flow inspection
- [x] Header capture and PCAP export
- [x] Bidirectional traffic visibility
- [x] Passive monitoring of existing services
- [ ] TCP and UDP diagnostic server and client for connectivity testing

## License

Skarn is distributed under the [GNU General Public License, version 2](LICENSE).
