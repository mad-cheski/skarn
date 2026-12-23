#pragma once

#include "vmlinux.h"
#include <bpf/bpf_endian.h>
#include <bpf/bpf_helpers.h>

#include "maps/stats.h"

static __always_inline void stats_record_packet() {
  __u32 key = 0;
  __u64 *counter = bpf_map_lookup_elem(&packet_count, &key);

  if (counter) {
    (*counter)++;
  }
}