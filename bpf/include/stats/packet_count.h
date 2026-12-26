#pragma once

#include "vmlinux.h"
#include <bpf/bpf_helpers.h>

#include "common.h"
#include "maps/stats.h"

static __always_inline struct interface_stats *
stats_record_packet(const struct frame *frame) {
  __u32 key = frame->direction;
  struct interface_stats *stats = bpf_map_lookup_elem(&packet_count, &key);

  if (stats) {
    stats->total.packets += frame->traffic.packets;
    stats->total.bytes += frame->traffic.bytes;
  }
  return stats;
}

static __always_inline void stats_record_protocol(struct interface_stats *stats,
                                                  __u8 protocol,
                                                  const struct frame *frame) {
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

  protocol_stats->packets += frame->traffic.packets;
  protocol_stats->bytes += frame->traffic.bytes;
}
