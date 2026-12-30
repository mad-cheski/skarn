// Used by `skarn overview`: counts traffic, tracks flows and captures headers.
// It only observes, so every packet continues on its way.

#include "vmlinux.h"
#include <bpf/bpf_helpers.h>

#include "observe.h"
#include "segments.h"

// Ethernet, IPv6 and TCP headers without options.
#define MINIMUM_HEADERS 74

SEC("tcx/ingress")
int default_ingress(struct __sk_buff *skb) {
  // Some drivers leave the headers in fragments, where they cannot be parsed.
  // If the pull fails, the frame is still counted.
  __u32 needed = skb->len < MINIMUM_HEADERS ? skb->len : MINIMUM_HEADERS;
  if (skb->data_end - skb->data < needed)
    bpf_skb_pull_data(skb, needed);
  // Keeps the compiler from sharing field offsets with the reads above, which
  // the verifier rejects.
  barrier_var(skb);

  struct frame frame = {
      .data = (void *)(long)skb->data,
      .data_end = (void *)(long)skb->data_end,
      .length = skb->len,
      .direction = INGRESS,
      .traffic = {.packets = 1, .bytes = skb->len},
  };
  // The kernel merges packets of a flow before this program runs, and keeps the
  // headers of only one. wire_len does not include the others.
  if (skb->gso_segs > 1 || skb->gso_size) {
    __u32 headers = headers_length(&frame);
    __u32 packets = packet_segments(skb, headers);
    frame.traffic.packets = packets;
    if (packets > 1)
      frame.traffic.bytes += (__u64)(packets - 1) * headers;
  }
  observe_frame(skb, &frame);
  return TCX_NEXT;
}

SEC("tcx/egress")
int default_egress(struct __sk_buff *skb) {
  struct frame frame = {
      .data = (void *)(long)skb->data,
      .data_end = (void *)(long)skb->data_end,
      .length = skb->len,
      .direction = EGRESS,
      // The network card will split a large packet. wire_len includes the
      // headers that each part will get.
      .traffic = {.packets = 1, .bytes = skb->wire_len},
  };
  if (skb->gso_segs)
    frame.traffic.packets = skb->gso_segs;
  else if (skb->gso_size)
    frame.traffic.packets = packet_segments(skb, headers_length(&frame));
  observe_frame(skb, &frame);
  return TCX_NEXT;
}

char LICENSE[] SEC("license") = "GPL";
