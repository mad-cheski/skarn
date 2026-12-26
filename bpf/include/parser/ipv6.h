#pragma once

#include "vmlinux.h"
#include <bpf/bpf_endian.h>
#include <bpf/bpf_helpers.h>

#include "flow.h"
#include "parser/transport.h"

#define IPV6_FRAGMENT_OFFSET_MASK 0xfff8
#define IPV6_MORE_FRAGMENTS 0x0001

enum ipv6_extension_header {
  IPV6_HOP_OPTIONS = 0,
  IPV6_ROUTING = 43,
  IPV6_FRAGMENT = 44,
  IPV6_DESTINATION_OPTIONS = 60,
};

// Returns the transport protocol. Sets transport and transport_len only when
// the packet holds the whole transport header, so not for fragments.
static __always_inline __u8 parse_ipv6(struct ipv6hdr *ip, void *data_end,
                                       void **transport, __u32 *transport_len) {
  *transport = NULL;
  if ((void *)(ip + 1) > data_end || ip->version != 6)
    return IPPROTO_RAW;

  void *cursor = ip + 1;
  __u8 protocol = ip->nexthdr;
  __u32 remaining = bpf_ntohs(ip->payload_len);
  if (cursor + remaining > data_end)
    return IPPROTO_RAW;

  bool fragmented = false;
  for (int i = 0; i < 6; i++) {
    switch (protocol) {
    case IPV6_FRAGMENT: {
      struct frag_hdr *fragment = cursor;
      if (remaining < sizeof(*fragment) || (void *)(fragment + 1) > data_end)
        return IPPROTO_RAW;
      protocol = fragment->nexthdr;
      __u16 offset = bpf_ntohs(fragment->frag_off);
      if (offset & IPV6_FRAGMENT_OFFSET_MASK)
        return protocol;
      if (offset & IPV6_MORE_FRAGMENTS)
        fragmented = true;
      cursor = fragment + 1;
      remaining -= sizeof(*fragment);
      break;
    }
    case IPV6_HOP_OPTIONS:
    case IPV6_ROUTING:
    case IPV6_DESTINATION_OPTIONS:
    case IPPROTO_AH: {
      struct ipv6_opt_hdr *extension = cursor;
      if (remaining < sizeof(*extension) || (void *)(extension + 1) > data_end)
        return IPPROTO_RAW;
      __u32 length = protocol == IPPROTO_AH ? (extension->hdrlen + 2) * 4
                                            : (extension->hdrlen + 1) * 8;
      if (length > remaining || cursor + length > data_end)
        return IPPROTO_RAW;
      protocol = extension->nexthdr;
      cursor += length;
      remaining -= length;
      break;
    }
    default:
      if (!fragmented) {
        *transport = cursor;
        *transport_len = remaining;
      }
      return protocol;
    }
  }

  return protocol;
}

// ip and transport have been validated by parse_ipv6().
static __always_inline bool parse_flow_key_v6(const struct ipv6hdr *ip,
                                              __u8 protocol,
                                              const void *transport,
                                              __u32 transport_len,
                                              const void *data_end,
                                              struct flow_key_v6 *key) {
  struct flow_ports ports;
  if (!parse_ports(protocol, transport, transport_len, data_end, &ports))
    return false;

  __builtin_memcpy(key->src_ip, &ip->saddr, sizeof(key->src_ip));
  __builtin_memcpy(key->dst_ip, &ip->daddr, sizeof(key->dst_ip));
  key->src_port = ports.source;
  key->dst_port = ports.destination;
  key->protocol = protocol;
  return true;
}
