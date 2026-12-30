#pragma once

#include "vmlinux.h"
#include <bpf/bpf_helpers.h>

#include "flow.h"
#include "traffic.h"

// The longest Ethernet, IPv4 and TCP headers, with two VLAN tags:
// 14 + 8 + 60 + 60 bytes. With IPv6, this leaves room for 20 bytes of extension
// headers.
#define CAPTURE_BYTES 142

struct capture_state {
  struct flow_key_v4 flow_v4;
  struct flow_key_v6 flow_v6;
  // 4 or 6 selects the flow to compare. 0 stops the capture.
  __u64 version;
  // Packets of the flow that did not fit in the ring buffer.
  __u64 missed;
};

struct captured_packet {
  __u64 timestamp;
  // A packet can be larger than the MTU, before a split or after a merge.
  __u32 length;
  __u32 captured;
  __u8 data[CAPTURE_BYTES];
  __u8 direction;
  __u8 padding;
};

_Static_assert(sizeof(struct capture_state) == 72,
               "Invalid capture state size");
_Static_assert(sizeof(struct captured_packet) == 160,
               "Invalid captured packet size");

struct {
  __uint(type, BPF_MAP_TYPE_ARRAY);
  __uint(max_entries, 1);
  __type(key, __u32);
  __type(value, struct capture_state);
} capture_state SEC(".maps");

struct {
  __uint(type, BPF_MAP_TYPE_RINGBUF);
  __uint(max_entries, 1 << 20);
} capture_ring SEC(".maps");
