#pragma once

#include "vmlinux.h"
#include <bpf/bpf_helpers.h>

#include "maps/capture.h"

// Copies the headers of the selected flow. Userspace checks the flow again,
// because it can change the selection while a packet is being compared.
static __always_inline void capture_packet(struct xdp_md *ctx,
                                           const struct flow_key_v4 *flow,
                                           __u32 packet_bytes) {
  __u32 index = 0;
  struct capture_state *state = bpf_map_lookup_elem(&capture_state, &index);
  if (!state || !*(volatile __u64 *)&state->active)
    return;

  if (state->flow.src_ip != flow->src_ip ||
      state->flow.dst_ip != flow->dst_ip ||
      state->flow.src_port != flow->src_port ||
      state->flow.dst_port != flow->dst_port ||
      state->flow.protocol != flow->protocol)
    return;

  struct captured_packet *packet =
      bpf_ringbuf_reserve(&capture_ring, sizeof(*packet), 0);
  if (!packet) {
    __sync_fetch_and_add(&state->missed, 1);
    return;
  }

  __u32 captured = packet_bytes;
  if (captured > CAPTURE_BYTES)
    captured = CAPTURE_BYTES;
  // The verifier needs both bounds on the value passed to the helper. Without
  // the barriers, the compiler merges the checks into another register.
  barrier_var(captured);
  if (captured > CAPTURE_BYTES)
    goto discard;
  barrier_var(captured);
  if (captured == 0 || bpf_xdp_load_bytes(ctx, 0, packet->data, captured))
    goto discard;

  packet->timestamp = bpf_ktime_get_ns();
  packet->length = packet_bytes;
  packet->captured = captured;
  // Userspace reads on a timer, so it does not need a wakeup per packet.
  bpf_ringbuf_submit(packet, BPF_RB_NO_WAKEUP);
  return;

discard:
  bpf_ringbuf_discard(packet, BPF_RB_NO_WAKEUP);
}
