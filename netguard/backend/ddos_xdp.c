
#include <linux/bpf.h>
#include <linux/types.h>
#include <linux/if_ether.h>
#include <linux/ip.h>
#include <linux/tcp.h>
#include <linux/udp.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>

#include "model/ddos_dt_integer.h"

// Identify a network flow
struct flow_key {
    __u32 src_ip;
    __u32 dst_ip;
    __u16 src_port;
    __u16 dst_port;
    __u8 protocol;
    __u8 pad[3];
};

// Store the 20 encoded features
struct flow_features {
    __u32 features[DT_NUM_FEATURES];
};

// BPF hash map: flow key -> 20 features
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 1024);
    __type(key, struct flow_key);
    __type(value, struct flow_features);
} flow_map SEC(".maps");
// Statistics counters
enum {
    STAT_NO_MATCH = 0,
    STAT_BENIGN   = 1,
    STAT_DDOS     = 2,
    STAT_MAX      = 3
};

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, STAT_MAX);
    __type(key, __u32);
    __type(value, __u64);
} stats_map SEC(".maps");
// Store the latest prediction for each flow
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 1024);
    __type(key, struct flow_key);
    __type(value, __u32);
} prediction_map SEC(".maps");
SEC("xdp")
int ddos_xdp(struct xdp_md *ctx)
{
    void *data = (void *)(long)ctx->data;
    void *data_end = (void *)(long)ctx->data_end;

    // Parse Ethernet header
    struct ethhdr *eth = data;

    if ((void *)(eth + 1) > data_end)
        return XDP_PASS;

    // Only process IPv4
    if (eth->h_proto != bpf_htons(ETH_P_IP))
        return XDP_PASS;

    // Parse IPv4 header
    struct iphdr *ip = (void *)(eth + 1);

    if ((void *)(ip + 1) > data_end)
        return XDP_PASS;

    if (ip->version != 4 || ip->ihl < 5)
        return XDP_PASS;

    __u32 ip_header_length = ip->ihl * 4;

    if ((void *)ip + ip_header_length > data_end)
        return XDP_PASS;

    // Ignore fragmented packets for this initial implementation
    if (ip->frag_off & bpf_htons (0x3FFF))
        return XDP_PASS;

    // Build flow key
    struct flow_key key = {};

    key.src_ip = ip->saddr;
    key.dst_ip = ip->daddr;
    key.protocol = ip->protocol;

    void *transport = (void *)ip + ip_header_length;

    // TCP
    if (ip->protocol == 6) {
        struct tcphdr *tcp = transport;

        if ((void *)(tcp + 1) > data_end)
            return XDP_PASS;

        key.src_port = tcp->source;
        key.dst_port = tcp->dest;
    }
    // UDP
    else if (ip->protocol == 17) {
        struct udphdr *udp = transport;

        if ((void *)(udp + 1) > data_end)
            return XDP_PASS;

        key.src_port = udp->source;
        key.dst_port = udp->dest;
    }
    else {
        return XDP_PASS;
    }

    // Retrieve the features associated with this flow
    struct flow_features *flow =
        bpf_map_lookup_elem(&flow_map, &key);

// No matching flow in the map
if (!flow) {
    __u32 key = STAT_NO_MATCH;
    __u64 *count = bpf_map_lookup_elem(&stats_map, &key);

    if (count)
        __sync_fetch_and_add(count, 1);

    return XDP_PASS;
}

// Run the integer Decision Tree
int prediction = ddos_dt_predict_integer(flow->features);
// Store the prediction for userspace monitoring
__u32 prediction_value = prediction;

bpf_map_update_elem(
    &prediction_map,
    &key,
    &prediction_value,
    BPF_ANY
);
// Update statistics
__u32 stat_key = prediction == 1 ? STAT_DDOS : STAT_BENIGN;
__u64 *count = bpf_map_lookup_elem(&stats_map, &stat_key);

if (count)
    __sync_fetch_and_add(count, 1);

// 1 = DDoS, 0 = BENIGN
if (prediction == 1)
    return XDP_DROP;

return XDP_PASS;
}
char LICENSE[] SEC("license") = "GPL";
