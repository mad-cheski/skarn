// Used by `skarn run`: counts the ingress traffic and applies source rules.

#include "vmlinux.h"
#include <bpf/bpf_endian.h>
#include <bpf/bpf_helpers.h>

#include "common.h"

#include "parser/ethernet.h"
#include "parser/ipv4.h"
#include "rules/ipv4.h"
#include "stats/packet_count.h"

SEC("xdp")
int filter_xdp(struct xdp_md *ctx) {
  void *data = (void *)(long)ctx->data;
  void *data_end = (void *)(long)ctx->data_end;

  stats_record_packet((const char *)data_end - (const char *)data);

  struct ethhdr *eth = parse_eth(data, data_end);
  if (!eth || bpf_ntohs(eth->h_proto) != ETH_P_IP)
    return XDP_PASS;

  struct iphdr *iph = parse_ipv4(eth + 1, data_end);
  if (!iph)
    return XDP_PASS;

  enum skarn_action action = evaluate_ipv4_src(iph->saddr);
  return action == SKARN_DROP ? XDP_DROP : XDP_PASS;
}

char LICENSE[] SEC("license") = "GPL";
