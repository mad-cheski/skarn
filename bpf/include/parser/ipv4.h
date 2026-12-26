#pragma once

#include "vmlinux.h"
#include <bpf/bpf_endian.h>
#include <bpf/bpf_helpers.h>

#include "common.h"
#include "flow.h"
#include "parser/transport.h"
#include "traffic.h"

#define IPV4_MORE_FRAGMENTS 0x2000
#define IPV4_FRAGMENT_OFFSET_MASK 0x1fff

// available is the length of the packet from data, which can go past data_end.
static __always_inline struct iphdr *
parse_ipv4(void *data, void *data_end, __u32 available, __u32 *transport_len) {
  struct iphdr *iph = data;

  if ((void *)(iph + 1) > data_end)
    return NULL;

  if (iph->version != 4 || iph->ihl < 5)
    return NULL;

  __u32 ip_header_len = iph->ihl * 4;

  if (((void *)iph + ip_header_len) > data_end)
    return NULL;

  __u32 total_len = bpf_ntohs(iph->tot_len);
  // The field cannot hold the size of a larger packet before its split.
  if (total_len == 0 && available > IP_MAX_LENGTH)
    total_len = available;

  if (total_len < ip_header_len || total_len > available)
    return NULL;

  *transport_len = total_len - ip_header_len;
  return iph;
}

// iph has been validated by parse_ipv4().
static __always_inline bool parse_flow_key_v4(const struct iphdr *iph,
                                              __u32 transport_len,
                                              const void *data_end,
                                              enum direction direction,
                                              struct flow_key_v4 *key) {
  if (bpf_ntohs(iph->frag_off) &
      (IPV4_MORE_FRAGMENTS | IPV4_FRAGMENT_OFFSET_MASK))
    return false;

  const void *transport = (const void *)iph + iph->ihl * 4;

  struct flow_ports ports;
  if (!parse_ports(iph->protocol, transport, transport_len, data_end, &ports))
    return false;

  bool egress = direction == EGRESS;
  key->remote_port = egress ? ports.destination : ports.source;
  key->local_port = egress ? ports.source : ports.destination;
  key->remote_ip = egress ? iph->daddr : iph->saddr;
  key->local_ip = egress ? iph->saddr : iph->daddr;
  key->protocol = iph->protocol;
  return true;
}
