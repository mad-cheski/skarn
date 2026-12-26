#pragma once

#include "vmlinux.h"
#include <bpf/bpf_endian.h>
#include <bpf/bpf_helpers.h>

enum ipv6_extension_header {
  IPV6_HOP_OPTIONS = 0,
  IPV6_ROUTING = 43,
  IPV6_FRAGMENT = 44,
  IPV6_DESTINATION_OPTIONS = 60,
};

static __always_inline __u8 parse_ipv6_protocol(struct ipv6hdr *ip,
                                                void *data_end) {
  if ((void *)(ip + 1) > data_end || ip->version != 6)
    return IPPROTO_RAW;

  void *cursor = ip + 1;
  __u8 protocol = ip->nexthdr;
  __u32 remaining = bpf_ntohs(ip->payload_len);
  if (cursor + remaining > data_end)
    return IPPROTO_RAW;

  for (int i = 0; i < 6; i++) {
    switch (protocol) {
    case IPV6_FRAGMENT: {
      struct frag_hdr *fragment = cursor;
      if (remaining < sizeof(*fragment) || (void *)(fragment + 1) > data_end)
        return IPPROTO_RAW;
      protocol = fragment->nexthdr;
      if (bpf_ntohs(fragment->frag_off) & 0xfff8)
        return protocol;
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
      return protocol;
    }
  }

  return protocol;
}
