#pragma once

#include "vmlinux.h"
#include <bpf/bpf_helpers.h>

struct {
  __uint(type, BPF_MAP_TYPE_HASH);
  __uint(max_entries, 65536);
  __type(key, __be32);
  __type(value, __u8);
} ipv4_src_rules SEC(".maps");
