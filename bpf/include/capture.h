#pragma once

#include "vmlinux.h"
#include <bpf/bpf_helpers.h>

#include "maps/capture.h"

static __always_inline struct capture_state *capture_selected(__u64 version) {
  __u32 index = 0;
  struct capture_state *state = bpf_map_lookup_elem(&capture_state, &index);
  if (!state || *(volatile __u64 *)&state->version != version)
    return NULL;
  return state;
}

// Copies the headers of a packet of the selected flow.
static __always_inline void capture_copy(struct xdp_md *ctx,
                                         struct capture_state *state,
                                         __u32 packet_bytes) {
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

// Userspace checks the flow again, because it can change the selection while a
// packet is being compared.
static __always_inline void capture_packet_v4(struct xdp_md *ctx,
                                              const struct flow_key_v4 *flow,
                                              __u32 packet_bytes) {
  struct capture_state *state = capture_selected(4);
  if (!state)
    return;

  const struct flow_key_v4 *selected = &state->flow_v4;
  if (selected->src_ip != flow->src_ip || selected->dst_ip != flow->dst_ip ||
      selected->src_port != flow->src_port ||
      selected->dst_port != flow->dst_port ||
      selected->protocol != flow->protocol)
    return;

  capture_copy(ctx, state, packet_bytes);
}

static __always_inline void capture_packet_v6(struct xdp_md *ctx,
                                              const struct flow_key_v6 *flow,
                                              __u32 packet_bytes) {
  struct capture_state *state = capture_selected(6);
  if (!state)
    return;

  const struct flow_key_v6 *selected = &state->flow_v6;
  if (selected->src_port != flow->src_port ||
      selected->dst_port != flow->dst_port ||
      selected->protocol != flow->protocol ||
      __builtin_memcmp(selected->src_ip, flow->src_ip, sizeof(flow->src_ip)) ||
      __builtin_memcmp(selected->dst_ip, flow->dst_ip, sizeof(flow->dst_ip)))
    return;

  capture_copy(ctx, state, packet_bytes);
}
