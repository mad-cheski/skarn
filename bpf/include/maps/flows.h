#pragma once

#include "vmlinux.h"
#include <bpf/bpf_helpers.h>

#include "flow.h"
#include "traffic.h"

struct skarn_flow_stats {
  struct traffic_stats ingress;
  struct traffic_stats egress;
  __u64 first_seen;
  __u64 last_seen;
};

_Static_assert(sizeof(struct skarn_flow_stats) == 48,
               "Invalid flow stats size");

struct {
  __uint(type, BPF_MAP_TYPE_LRU_HASH);
  __uint(max_entries, 65536);
  __type(key, struct flow_key_v4);
  __type(value, struct skarn_flow_stats);
} flow_stats_v4 SEC(".maps");

struct {
  __uint(type, BPF_MAP_TYPE_LRU_HASH);
  __uint(max_entries, 65536);
  __type(key, struct flow_key_v6);
  __type(value, struct skarn_flow_stats);
} flow_stats_v6 SEC(".maps");
