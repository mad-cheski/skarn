#pragma once

#include "vmlinux.h"
#include <bpf/bpf_helpers.h>

#include "traffic.h"

struct interface_stats {
  struct traffic_stats total;
  struct traffic_stats tcp;
  struct traffic_stats udp;
  struct traffic_stats icmp;
};

struct {
  __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
  // One entry for each direction.
  __uint(max_entries, 2);
  __type(key, __u32);
  __type(value, struct interface_stats);
} packet_count SEC(".maps");
