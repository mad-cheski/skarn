#include "vmlinux.h"
#include <bpf/bpf_endian.h>
#include <bpf/bpf_helpers.h>

#include "capture.h"
#include "common.h"

#include "parser/ethernet.h"
#include "parser/ipv4.h"
#include "parser/ipv6.h"
#include "rules/ipv4.h"
#include "stats/flow_count.h"
#include "stats/packet_count.h"

SEC("xdp")
int xdp_ingress(struct xdp_md *ctx) {
  void *data = (void *)(long)ctx->data;
  void *data_end = (void *)(long)ctx->data_end;

  __u64 packet_bytes = (const char *)data_end - (const char *)data;
  // Count every frame even when its flow cannot be tracked.
  struct ingress_stats *stats = stats_record_packet(packet_bytes);

  struct ethhdr *eth = parse_eth(data, data_end);
  if (!eth)
    return XDP_PASS;

  __u16 ether_type = bpf_ntohs(eth->h_proto);
  if (ether_type == ETH_P_IPV6) {
    __u8 protocol = parse_ipv6_protocol((void *)(eth + 1), data_end);
    stats_record_protocol(stats, protocol, packet_bytes);
    return XDP_PASS;
  }
  if (ether_type != ETH_P_IP)
    return XDP_PASS;

  struct iphdr *iph = parse_ipv4(eth + 1, data_end);
  if (!iph)
    return XDP_PASS;

  stats_record_protocol(stats, iph->protocol, packet_bytes);

  struct flow_key_v4 key = {0};
  if (parse_flow_key_v4(iph, data_end, &key)) {
    flow_record_packet(&key, packet_bytes);
    capture_packet(ctx, &key, packet_bytes);
  }

  enum skarn_action action = evaluate_ipv4_src(iph->saddr);
  return action == SKARN_DROP ? XDP_DROP : XDP_PASS;
}

char LICENSE[] SEC("license") = "GPL";
