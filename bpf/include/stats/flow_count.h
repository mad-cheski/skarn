#pragma once

#include "maps/flows.h"

static __always_inline void
flow_record_last_seen(struct skarn_flow_stats *stats, __u64 now) {
  __u64 seen = *(volatile __u64 *)&stats->last_seen;

  // Bound retries in the packet path. Only replace an older timestamp.
#pragma unroll
  for (int attempt = 0; attempt < 8 && seen < now; attempt++) {
    __u64 previous = __sync_val_compare_and_swap(&stats->last_seen, seen, now);
    if (previous == seen)
      return;
    seen = previous;
  }
}

static __always_inline void flow_record_packet(const struct flow_key_v4 *key,
                                               __u64 packet_bytes) {
  __u64 now = bpf_ktime_get_ns();
  struct skarn_flow_stats *stats = bpf_map_lookup_elem(&flow_stats_v4, key);

  if (!stats) {
    struct skarn_flow_stats initial = {
        .packets = 1,
        .bytes = packet_bytes,
        .first_seen = now,
        .last_seen = now,
    };
    if (bpf_map_update_elem(&flow_stats_v4, key, &initial, BPF_NOEXIST) == 0)
      return;

    // Another CPU may have inserted the flow since the first lookup.
    stats = bpf_map_lookup_elem(&flow_stats_v4, key);
    if (!stats)
      return;
  }

  __sync_fetch_and_add(&stats->packets, 1);
  __sync_fetch_and_add(&stats->bytes, packet_bytes);
  flow_record_last_seen(stats, now);
}
