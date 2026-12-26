#pragma once

#include "vmlinux.h"
#include <bpf/bpf_helpers.h>

#include "capture.h"
#include "common.h"
#include "traffic.h"

#include "parser/ethernet.h"
#include "parser/ipv4.h"
#include "parser/ipv6.h"
#include "stats/flow_count.h"
#include "stats/packet_count.h"

// Counts a frame, tracks its flow and captures its headers. ctx is the context
// of the program that runs in the direction of the frame.
static __always_inline void observe_frame(void *ctx,
                                          const struct frame *frame) {
  // Count every frame even when its flow cannot be tracked.
  struct interface_stats *stats = stats_record_packet(frame);

  __u16 ether_type;
  void *network = parse_eth(frame->data, frame->data_end, &ether_type);
  if (!network)
    return;
  __u32 available = frame->length - (__u32)(network - frame->data);

  if (ether_type == ETH_P_IPV6) {
    struct ipv6hdr *ip = network;
    void *transport;
    __u32 transport_len = 0;
    __u8 protocol =
        parse_ipv6(ip, frame->data_end, available, &transport, &transport_len);
    stats_record_protocol(stats, protocol, frame);

    struct flow_key_v6 key = {0};
    if (transport &&
        parse_flow_key_v6(ip, protocol, transport, transport_len,
                          frame->data_end, frame->direction, &key)) {
      flow_record_packet(&flow_stats_v6, &key, frame);
      capture_packet_v6(ctx, &key, frame);
    }
    return;
  }
  if (ether_type != ETH_P_IP)
    return;

  __u32 transport_len = 0;
  struct iphdr *ip =
      parse_ipv4(network, frame->data_end, available, &transport_len);
  if (!ip)
    return;

  stats_record_protocol(stats, ip->protocol, frame);

  struct flow_key_v4 key = {0};
  if (parse_flow_key_v4(ip, transport_len, frame->data_end, frame->direction,
                        &key)) {
    flow_record_packet(&flow_stats_v4, &key, frame);
    capture_packet_v4(ctx, &key, frame);
  }
}
