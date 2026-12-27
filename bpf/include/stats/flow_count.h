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

static __always_inline void flow_record_packet(void *flows, const void *key,
                                               const struct frame *frame) {
  // Activity is measured in seconds, so a clock that advances every few
  // milliseconds is enough. It is much cheaper to read, and most packets of a
  // busy flow then leave last_seen unchanged.
  __u64 now = bpf_ktime_get_coarse_ns();
  struct skarn_flow_stats *stats = bpf_map_lookup_elem(flows, key);

  if (!stats) {
    struct skarn_flow_stats initial = {
        .first_seen = now,
        .last_seen = now,
    };
    *traffic_in(frame->direction, &initial.ingress, &initial.egress) =
        frame->traffic;
    if (bpf_map_update_elem(flows, key, &initial, BPF_NOEXIST) == 0)
      return;

    // Another CPU may have inserted the flow since the first lookup.
    stats = bpf_map_lookup_elem(flows, key);
    if (!stats)
      return;
  }

  struct traffic_stats *traffic =
      traffic_in(frame->direction, &stats->ingress, &stats->egress);
  __sync_fetch_and_add(&traffic->packets, frame->traffic.packets);
  __sync_fetch_and_add(&traffic->bytes, frame->traffic.bytes);
  flow_record_last_seen(stats, now);
}
