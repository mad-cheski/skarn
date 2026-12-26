#pragma once

#include "vmlinux.h"
#include <bpf/bpf_endian.h>
#include <bpf/bpf_helpers.h>

#include "common.h"

// A frame can have a provider tag and a customer tag.
#define VLAN_MAX_TAGS 2

// Returns the header after Ethernet and any VLAN tags, and sets its type.
static __always_inline void *parse_eth(void *data, void *data_end,
                                       __u16 *ether_type) {
  struct ethhdr *eth = data;
  if ((void *)(eth + 1) > data_end)
    return NULL;

  void *cursor = eth + 1;
  *ether_type = bpf_ntohs(eth->h_proto);
  for (int i = 0; i < VLAN_MAX_TAGS; i++) {
    if (*ether_type != ETH_P_8021Q && *ether_type != ETH_P_8021AD)
      break;
    struct vlan_hdr *tag = cursor;
    if ((void *)(tag + 1) > data_end)
      return NULL;
    *ether_type = bpf_ntohs(tag->h_vlan_encapsulated_proto);
    cursor = tag + 1;
  }
  return cursor;
}
