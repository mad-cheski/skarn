#pragma once

#include "vmlinux.h"

struct flow_key_v4 {
  __be32 src_ip;
  __be32 dst_ip;
  __be16 src_port;
  __be16 dst_port;
  __u8 protocol;
  __u8 padding[3];
};

struct flow_key_v6 {
  __u8 src_ip[16];
  __u8 dst_ip[16];
  __be16 src_port;
  __be16 dst_port;
  __u8 protocol;
  __u8 padding[3];
};

_Static_assert(sizeof(struct flow_key_v4) == 16, "Invalid IPv4 flow key size");
_Static_assert(sizeof(struct flow_key_v6) == 40, "Invalid IPv6 flow key size");
