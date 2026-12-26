#pragma once

#include "vmlinux.h"
#include <bpf/bpf_helpers.h>

#include "common.h"
#include "maps/stats.h"

static __always_inline struct ingress_stats *
stats_record_packet(__u64 packet_bytes) {
  __u32 key = 0;
  struct ingress_stats *stats = bpf_map_lookup_elem(&packet_count, &key);

  if (stats) {
    stats->total.packets++;
    stats->total.bytes += packet_bytes;
  }
  return stats;
}

static __always_inline void stats_record_protocol(struct ingress_stats *stats,
                                                  __u8 protocol,
                                                  __u64 packet_bytes) {
  if (!stats)
    return;

  struct traffic_stats *protocol_stats;
  switch (protocol) {
  case IPPROTO_TCP:
    protocol_stats = &stats->tcp;
    break;
  case IPPROTO_UDP:
    protocol_stats = &stats->udp;
    break;
  case IPPROTO_ICMP:
  case IPPROTO_ICMPV6:
    protocol_stats = &stats->icmp;
    break;
  default:
    return;
  }

  protocol_stats->packets++;
  protocol_stats->bytes += packet_bytes;
}
