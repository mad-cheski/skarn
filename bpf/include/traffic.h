#pragma once

#include "vmlinux.h"

// Also the index of the direction in packet_count and in captured packets.
enum direction {
  INGRESS = 0,
  EGRESS = 1,
};

struct traffic_stats {
  __u64 packets;
  __u64 bytes;
};

// A frame seen by a program. It can hold several packets of a flow: incoming ones
// that the kernel merged, or outgoing ones that the network card will split.
struct frame {
  void *data;
  // The payload can continue in fragments after data_end.
  void *data_end;
  __u32 length;
  enum direction direction;
  // Packets and bytes on the wire.
  struct traffic_stats traffic;
};

static __always_inline struct traffic_stats *
traffic_in(enum direction direction, struct traffic_stats *ingress,
           struct traffic_stats *egress) {
  return direction == EGRESS ? egress : ingress;
}
