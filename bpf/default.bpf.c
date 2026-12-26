// Used by `skarn overview`: counts traffic, tracks flows and captures headers.
// It only observes, so every packet continues on its way.

#include "vmlinux.h"
#include <bpf/bpf_helpers.h>

#include "observe.h"

SEC("xdp")
int default_xdp(struct xdp_md *ctx) {
  void *data = (void *)(long)ctx->data;
  void *data_end = (void *)(long)ctx->data_end;
  __u32 length = (const char *)data_end - (const char *)data;

  struct frame frame = {
      .data = data,
      .data_end = data_end,
      .length = length,
      .direction = INGRESS,
      .traffic = {.packets = 1, .bytes = length},
  };
  observe_frame(ctx, &frame);
  return XDP_PASS;
}

// XDP has no egress hook, so outgoing packets are read here. Needs Linux 6.6.
SEC("tcx/egress")
int default_egress(struct __sk_buff *skb) {
  __u32 packets = skb->gso_segs;
  // Packets sent by a virtual machine carry only the segment size.
  if (!packets && skb->gso_size)
    packets = (skb->len + skb->gso_size - 1) / skb->gso_size;
  if (!packets)
    packets = 1;

  struct frame frame = {
      .data = (void *)(long)skb->data,
      .data_end = (void *)(long)skb->data_end,
      .length = skb->len,
      .direction = EGRESS,
      // wire_len includes the headers that each packet will get after a split.
      .traffic = {.packets = packets, .bytes = skb->wire_len},
  };
  observe_frame(skb, &frame);
  return TCX_NEXT;
}

char LICENSE[] SEC("license") = "GPL";
