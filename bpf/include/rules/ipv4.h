#pragma once
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>

#include "common.h"
#include "maps/rules.h"

static __always_inline enum skarn_action evaluate_ipv4_src(__be32 src_ip) {
  __u8 *action = bpf_map_lookup_elem(&ipv4_src_rules, &src_ip);
  if (action && *action == SKARN_DROP)
    return SKARN_DROP;

  return SKARN_PASS;
}