#pragma once

#include "vmlinux.h"

// Both directions of a flow share one key. The local end is the destination of
// incoming packets and the source of outgoing ones.
struct flow_key_v4 {
  __be32 remote_ip;
  __be32 local_ip;
  __be16 remote_port;
  __be16 local_port;
  __u8 protocol;
  __u8 padding[3];
};

struct flow_key_v6 {
  __u8 remote_ip[16];
  __u8 local_ip[16];
  __be16 remote_port;
  __be16 local_port;
  __u8 protocol;
  __u8 padding[3];
};

_Static_assert(sizeof(struct flow_key_v4) == 16, "Invalid IPv4 flow key size");
_Static_assert(sizeof(struct flow_key_v6) == 40, "Invalid IPv6 flow key size");
