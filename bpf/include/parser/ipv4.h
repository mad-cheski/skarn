#pragma once

#include "vmlinux.h"
#include <bpf/bpf_endian.h>
#include <bpf/bpf_helpers.h>

static __always_inline struct iphdr *parse_ipv4(void *data, void *data_end) {
  struct iphdr *iph = data;

  if ((void *)(iph + 1) > data_end)
    return NULL;

  if (iph->version != 4 || iph->ihl < 5)
    return NULL;

  __u32 ip_header_len = iph->ihl * 4;

  if (((void *)iph + ip_header_len) > data_end)
    return NULL;

  __u16 total_len = bpf_ntohs(iph->tot_len);

  if (total_len < ip_header_len)
    return NULL;

  if ((void *)iph + total_len > data_end)
    return NULL;

  return iph;
}