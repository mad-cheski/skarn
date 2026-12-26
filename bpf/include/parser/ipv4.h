#pragma once

#include "vmlinux.h"
#include <bpf/bpf_endian.h>
#include <bpf/bpf_helpers.h>

#include "flow.h"

#define IPV4_MORE_FRAGMENTS 0x2000
#define IPV4_FRAGMENT_OFFSET_MASK 0x1fff

static __always_inline struct iphdr *parse_ipv4(void *data, void *data_end) {
  struct iphdr *iph = data;

  if ((void *)(iph + 1) > data_end)
    return NULL;

  if (iph->version != 4 || iph->ihl < 5)
    return NULL;

  __u32 ip_header_len = iph->ihl * 4;

  if (((void *)iph + ip_header_len) > data_end)
    return NULL;

  __u16 total_len = bpf_ntohs(iph->tot_len);

  if (total_len < ip_header_len)
    return NULL;

  if ((void *)iph + total_len > data_end)
    return NULL;

  return iph;
}

// iph has been validated by parse_ipv4().
static __always_inline bool parse_flow_key_v4(const struct iphdr *iph,
                                              const void *data_end,
                                              struct flow_key_v4 *key) {
  if (bpf_ntohs(iph->frag_off) &
      (IPV4_MORE_FRAGMENTS | IPV4_FRAGMENT_OFFSET_MASK))
    return false;

  __u32 ip_header_len = iph->ihl * 4;
  __u32 payload_len = bpf_ntohs(iph->tot_len) - ip_header_len;
  const void *transport = (const void *)iph + ip_header_len;

  switch (iph->protocol) {
  case IPPROTO_TCP: {
    const struct tcphdr *tcp = transport;
    if (payload_len < sizeof(*tcp) || (const void *)(tcp + 1) > data_end)
      return false;

    __u32 tcp_header_len = tcp->doff * 4;
    if (tcp_header_len < sizeof(*tcp) || tcp_header_len > payload_len)
      return false;

    key->src_port = tcp->source;
    key->dst_port = tcp->dest;
    break;
  }
  case IPPROTO_UDP: {
    const struct udphdr *udp = transport;
    if (payload_len < sizeof(*udp) || (const void *)(udp + 1) > data_end)
      return false;

    __u16 udp_len = bpf_ntohs(udp->len);
    if (udp_len < sizeof(*udp) || udp_len > payload_len)
      return false;

    key->src_port = udp->source;
    key->dst_port = udp->dest;
    break;
  }
  default:
    return false;
  }

  key->src_ip = iph->saddr;
  key->dst_ip = iph->daddr;
  key->protocol = iph->protocol;
  return true;
}
