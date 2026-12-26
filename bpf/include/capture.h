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
static __always_inline void capture_copy(void *ctx, struct capture_state *state,
                                         const struct frame *frame) {
  struct captured_packet *packet =
      bpf_ringbuf_reserve(&capture_ring, sizeof(*packet), 0);
  if (!packet) {
    __sync_fetch_and_add(&state->missed, 1);
    return;
  }

  __u32 captured = frame->length;
  if (captured > CAPTURE_BYTES)
    captured = CAPTURE_BYTES;
  // The verifier needs both bounds on the value passed to the helper. In
  // older kernels it learns nothing from a comparison with zero, so one check
  // on the last index sets both. The barrier keeps the compiler from removing
  // it.
  __u32 last = captured - 1;
  barrier_var(last);
  if (last >= CAPTURE_BYTES)
    goto discard;
  captured = last + 1;

  // The direction is a constant in each program, so only one call remains.
  long result = frame->direction == EGRESS
                    ? bpf_skb_load_bytes(ctx, 0, packet->data, captured)
                    : bpf_xdp_load_bytes(ctx, 0, packet->data, captured);
  if (result)
    goto discard;

  packet->timestamp = bpf_ktime_get_ns();
  packet->length = frame->length;
  packet->captured = captured;
  packet->direction = frame->direction;
  // Userspace reads on a timer, so it does not need a wakeup per packet.
  bpf_ringbuf_submit(packet, BPF_RB_NO_WAKEUP);
  return;

discard:
  bpf_ringbuf_discard(packet, BPF_RB_NO_WAKEUP);
}

// Userspace checks the flow again, because it can change the selection while a
// packet is being compared.
static __always_inline void capture_packet_v4(void *ctx,
                                              const struct flow_key_v4 *flow,
                                              const struct frame *frame) {
  struct capture_state *state = capture_selected(4);
  if (!state)
    return;

  const struct flow_key_v4 *selected = &state->flow_v4;
  if (selected->remote_ip != flow->remote_ip ||
      selected->local_ip != flow->local_ip ||
      selected->remote_port != flow->remote_port ||
      selected->local_port != flow->local_port ||
      selected->protocol != flow->protocol)
    return;

  capture_copy(ctx, state, frame);
}

static __always_inline void capture_packet_v6(void *ctx,
                                              const struct flow_key_v6 *flow,
                                              const struct frame *frame) {
  struct capture_state *state = capture_selected(6);
  if (!state)
    return;

  const struct flow_key_v6 *selected = &state->flow_v6;
  if (selected->remote_port != flow->remote_port ||
      selected->local_port != flow->local_port ||
      selected->protocol != flow->protocol ||
      __builtin_memcmp(selected->remote_ip, flow->remote_ip,
                       sizeof(flow->remote_ip)) ||
      __builtin_memcmp(selected->local_ip, flow->local_ip,
                       sizeof(flow->local_ip)))
    return;

  capture_copy(ctx, state, frame);
}
