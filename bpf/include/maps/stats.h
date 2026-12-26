#pragma once

#include "vmlinux.h"
#include <bpf/bpf_helpers.h>

struct traffic_stats {
  __u64 packets;
  __u64 bytes;
};

struct ingress_stats {
  struct traffic_stats total;
  struct traffic_stats tcp;
  struct traffic_stats udp;
  struct traffic_stats icmp;
};

struct {
  __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
  __uint(max_entries, 1);
  __type(key, __u32);
  __type(value, struct ingress_stats);
} packet_count SEC(".maps");
