#pragma once

#include "vmlinux.h"
#include <bpf/bpf_endian.h>
#include <bpf/bpf_helpers.h>

struct flow_ports {
  __be16 source;
  __be16 destination;
};

// Reads the ports of a TCP or UDP header that is valid for payload_len bytes.
static __always_inline bool parse_ports(__u8 protocol, const void *transport,
                                        __u32 payload_len, const void *data_end,
                                        struct flow_ports *ports) {
  switch (protocol) {
  case IPPROTO_TCP: {
    const struct tcphdr *tcp = transport;
    if (payload_len < sizeof(*tcp) || (const void *)(tcp + 1) > data_end)
      return false;

    __u32 tcp_header_len = tcp->doff * 4;
    if (tcp_header_len < sizeof(*tcp) || tcp_header_len > payload_len)
      return false;

    ports->source = tcp->source;
    ports->destination = tcp->dest;
    return true;
  }
  case IPPROTO_UDP: {
    const struct udphdr *udp = transport;
    if (payload_len < sizeof(*udp) || (const void *)(udp + 1) > data_end)
      return false;

    __u16 udp_len = bpf_ntohs(udp->len);
    if (udp_len < sizeof(*udp) || udp_len > payload_len)
      return false;

    ports->source = udp->source;
    ports->destination = udp->dest;
    return true;
  }
  default:
    return false;
  }
}
