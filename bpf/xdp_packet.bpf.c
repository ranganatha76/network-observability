#include "vmlinux.h"
#include <bpf/bpf_endian.h>
#include <bpf/bpf_helpers.h>

#define ETH_P_IP 0x0800
#define ETH_P_IPV6 0x86DD
#define ETH_P_8021Q 0x8100
#define ETH_P_8021AD 0x88A8
#define ETH_P_VLAN 0x9100

struct packet_event {
	__u64 timestamp_ns;
	__u32 ifindex;
	__u16 eth_protocol;
	__u8 ip_version;
	__u8 protocol;
	__u8 src_addr[16];
	__u8 dst_addr[16];
};

/*
 * Shared kernel-to-userspace event queue. Each event contains packet metadata,
 * not a copy of the packet payload. The 16 MiB buffer is allocated by the
 * kernel when the map is created and is read by the Go ring-buffer reader.
 */
struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 1 << 24);
} packet_events SEC(".maps");

/* Per-CPU count of metadata events that could not fit in the ring buffer. */
struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, __u64);
} dropped_events SEC(".maps");

char __license[] SEC("license") = "Dual MIT/GPL";

static __always_inline void count_dropped_event(void)
{
	__u32 key = 0;
	__u64 *count = bpf_map_lookup_elem(&dropped_events, &key);
	if (count)
		(*count)++;
}

SEC("xdp")
int detect_packets(struct xdp_md *ctx)
{
	/*
	 * The XDP hook calls this for each frame arriving on the attached
	 * interface. data and data_end refer to the driver's packet buffer; this
	 * program reads from it directly and does not allocate or copy the frame.
	 */
	void *data = (void *)(long)ctx->data;
	void *data_end = (void *)(long)ctx->data_end;
	struct ethhdr *eth = data;
	if ((void *)(eth + 1) > data_end)
		return XDP_PASS;

	__u16 protocol = bpf_ntohs(eth->h_proto);
	void *cursor = (void *)(eth + 1);

	/* Handle one 802.1Q/802.1ad VLAN header before the network header. */
	if (protocol == ETH_P_8021Q || protocol == ETH_P_8021AD || protocol == ETH_P_VLAN) {
		struct vlan_hdr {
			__be16 tci;
			__be16 encapsulated_proto;
		} *vlan = cursor;
		if ((void *)(vlan + 1) > data_end)
			return XDP_PASS;
		protocol = bpf_ntohs(vlan->encapsulated_proto);
		cursor = (void *)(vlan + 1);
	}

	/*
	 * Reserve a fixed-size metadata record in the shared ring buffer. This is
	 * where event storage is allocated for this packet; if the buffer is full,
	 * count the missed report and let the original frame continue unchanged.
	 */
	struct packet_event *event = bpf_ringbuf_reserve(&packet_events, sizeof(*event), 0);
	if (!event) {
		count_dropped_event();
		return XDP_PASS;
	}

	__builtin_memset(event, 0, sizeof(*event));
	event->timestamp_ns = bpf_ktime_get_ns();
	event->ifindex = ctx->ingress_ifindex;
	event->eth_protocol = protocol;

	/* Parse IP headers only after checking their bounds against data_end. */
	if (protocol == ETH_P_IP) {
		struct iphdr *ip = cursor;
		if ((void *)(ip + 1) <= data_end && ip->ihl >= 5) {
			void *ip_end = (void *)ip + (ip->ihl * 4);
			if (ip_end <= data_end) {
				event->ip_version = 4;
				event->protocol = ip->protocol;
				__builtin_memcpy(event->src_addr, &ip->saddr, 4);
				__builtin_memcpy(event->dst_addr, &ip->daddr, 4);
			}
		}
	} else if (protocol == ETH_P_IPV6) {
		struct ipv6hdr *ip6 = cursor;
		if ((void *)(ip6 + 1) <= data_end) {
			event->ip_version = 6;
			event->protocol = ip6->nexthdr;
			__builtin_memcpy(event->src_addr, &ip6->saddr, 16);
			__builtin_memcpy(event->dst_addr, &ip6->daddr, 16);
		}
	}

	/*
	 * Submit publishes the filled metadata record to the ring buffer. The Go
	 * process can now read it. XDP_PASS independently returns the original
	 * packet to the normal Linux networking stack.
	 */
	bpf_ringbuf_submit(event, 0);
	return XDP_PASS;
}
