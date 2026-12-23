#pragma once

#include "vmlinux.h"
#include <bpf/bpf_endian.h>
#include <bpf/bpf_helpers.h>

static __always_inline struct ethhdr *parse_eth(void *data, void *data_end) {
  struct ethhdr *eth = data;

  if ((void *)(eth + 1) > data_end)
    return NULL;

  return eth;
}