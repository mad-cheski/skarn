#pragma once

#include "vmlinux.h"
#include <bpf/bpf_helpers.h>

#include "common.h"
#include "traffic.h"

#include "parser/ethernet.h"
#include "parser/ipv4.h"
#include "parser/ipv6.h"

// Returns the size of the Ethernet, IP and transport headers, which each packet
// has on the wire. Returns 0 if they cannot be read.
static __always_inline __u32 headers_length(const struct frame *frame) {
  __u16 ether_type;
  void *network = parse_eth(frame->data, frame->data_end, &ether_type);
  if (!network)
    return 0;
  __u32 available = frame->length - (__u32)(network - frame->data);

  __u8 protocol;
  void *transport = NULL;
  __u32 transport_len = 0;
  if (ether_type == ETH_P_IP) {
    struct iphdr *ip =
        parse_ipv4(network, frame->data_end, available, &transport_len);
    if (!ip)
      return 0;
    protocol = ip->protocol;
    transport = (void *)ip + ip->ihl * 4;
  } else if (ether_type == ETH_P_IPV6) {
    protocol = parse_ipv6(network, frame->data_end, available, &transport,
                          &transport_len);
  }
  if (!transport)
    return 0;

  __u32 transport_header = sizeof(struct udphdr);
  if (protocol == IPPROTO_TCP) {
    struct tcphdr *tcp = transport;
    if ((void *)(tcp + 1) > frame->data_end)
      return 0;
    transport_header = tcp->doff * 4;
  } else if (protocol != IPPROTO_UDP) {
    return 0;
  }
  if (transport_header > transport_len)
    return 0;
  return (__u32)(transport - frame->data) + transport_header;
}

// Returns how many packets on the wire a large packet stands for.
static __always_inline __u32 packet_segments(const struct __sk_buff *skb,
                                             __u32 headers) {
  if (skb->gso_segs)
    return skb->gso_segs;
  __u32 size = skb->gso_size;
  __u32 length = skb->len;
  // Packets sent by a virtual machine carry only the segment size.
  if (!size || length <= headers)
    return 1;
  return (length - headers + size - 1) / size;
}
