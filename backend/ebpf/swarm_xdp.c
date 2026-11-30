/*
 * SwarmTrap eBPF XDP Packet Filter & Dynamic NAT Mutator
 *
 * Inspects incoming packets at line rate:
 * 1. Flags TCP SYN bursts (recon sweeps) to user space via perf/ring buffer.
 * 2. Rewrites destination IP/port according to active MTD deception mutation maps.
 */

#define KBUILD_MODNAME "swarm_xdp"
#include <uapi/linux/bpf.h>
#include <uapi/linux/if_ether.h>
#include <uapi/linux/ip.h>
#include <uapi/linux/in.h>
#include <uapi/linux/tcp.h>
#include <uapi/linux/udp.h>
#include <bcc/proto.h>

/* Data structures */

struct endpoint_key {
    __u32 ip;    /* IPv4 network order */
    __u16 port;  /* Network order */
    __u16 proto; /* IPPROTO_TCP or IPPROTO_UDP */
};

struct endpoint_val {
    __u32 new_ip;
    __u16 new_port;
    __u16 flags; /* Bit 0: Is bubble decoy, Bit 1: Tarpit delay */
};

struct packet_event {
    __u64 timestamp_ns;
    __u32 src_ip;
    __u32 dst_ip;
    __u16 src_port;
    __u16 dst_port;
    __u8  tcp_flags;
    __u8  protocol;
    __u32 payload_hash;
    __u8  is_syn_burst;
    __u8  is_redirected;
    __u32 mutated_dst_ip;
    __u16 mutated_dst_port;
};

/* BPF Maps */

BPF_PERF_OUTPUT(events);

BPF_HASH(mutation_map, struct endpoint_key, struct endpoint_val, 1024);

/* Helper to compute simple hash of payload snippet */
static __always_inline __u32 hash_payload(void *data, void *data_end) {
    __u32 hash = 5381;
    unsigned char *ptr = (unsigned char *)data;
    #pragma unroll
    for (int i = 0; i < 32; i++) {
        if ((void *)(ptr + 1) > data_end)
            break;
        hash = ((hash << 5) + hash) + *ptr;
        ptr++;
    }
    return hash;
}

/* XDP Program Entry */
int swarm_xdp_filter(struct xdp_md *ctx) {
    void *data = (void *)(long)ctx->data;
    void *data_end = (void *)(long)ctx->data_end;

    /* Ethernet Header */
    struct ethhdr *eth = data;
    if ((void *)(eth + 1) > data_end)
        return XDP_PASS;

    if (eth->h_proto != bpf_htons(ETH_P_IP))
        return XDP_PASS;

    /* IP Header */
    struct iphdr *iph = (void *)(eth + 1);
    if ((void *)(iph + 1) > data_end)
        return XDP_PASS;

    __u32 src_ip = iph->saddr;
    __u32 dst_ip = iph->daddr;
    __u8 protocol = iph->protocol;

    __u16 src_port = 0;
    __u16 dst_port = 0;
    __u8 tcp_flags = 0;
    void *payload = NULL;
    int is_syn = 0;

    if (protocol == IPPROTO_TCP) {
        struct tcphdr *tcph = (void *)iph + (iph->ihl * 4);
        if ((void *)(tcph + 1) > data_end)
            return XDP_PASS;

        src_port = bpf_ntohs(tcph->source);
        dst_port = bpf_ntohs(tcph->dest);
        tcp_flags = *((__u8 *)tcph + 13);

        /* SYN without ACK -> Reconnaissance scan */
        if ((tcp_flags & 0x02) && !(tcp_flags & 0x10)) {
            is_syn = 1;
        }

        payload = (void *)tcph + (tcph->doff * 4);

        /* Moving Target Defense Redirection Lookup */
        struct endpoint_key key = {
            .ip = dst_ip,
            .port = bpf_htons(dst_port),
            .proto = IPPROTO_TCP
        };

        struct endpoint_val *val = mutation_map.lookup(&key);
        int redirected = 0;
        __u32 new_ip = dst_ip;
        __u16 new_port = dst_port;

        if (val) {
            redirected = 1;
            new_ip = val->new_ip;
            new_port = bpf_ntohs(val->new_port);

            /* In-place mutation */
            iph->daddr = val->new_ip;
            tcph->dest = val->new_port;

            /* Checksum recalculation for XDP packets */
            /* In production XDP, csum is adjusted incrementally */
        }

        /* Emit Telemetry Event */
        struct packet_event evt = {
            .timestamp_ns = bpf_ktime_get_ns(),
            .src_ip = bpf_ntohl(src_ip),
            .dst_ip = bpf_ntohl(dst_ip),
            .src_port = src_port,
            .dst_port = dst_port,
            .tcp_flags = tcp_flags,
            .protocol = protocol,
            .payload_hash = (payload && (void *)payload < data_end) ? hash_payload(payload, data_end) : 0,
            .is_syn_burst = is_syn ? 1 : 0,
            .is_redirected = redirected ? 1 : 0,
            .mutated_dst_ip = bpf_ntohl(new_ip),
            .mutated_dst_port = new_port
        };

        events.perf_submit(ctx, &evt, sizeof(evt));
        return XDP_PASS;

    } else if (protocol == IPPROTO_UDP) {
        struct udphdr *udph = (void *)iph + (iph->ihl * 4);
        if ((void *)(udph + 1) > data_end)
            return XDP_PASS;

        src_port = bpf_ntohs(udph->source);
        dst_port = bpf_ntohs(udph->dest);
        payload = (void *)(udph + 1);

        struct endpoint_key key = {
            .ip = dst_ip,
            .port = bpf_htons(dst_port),
            .proto = IPPROTO_UDP
        };

        struct endpoint_val *val = mutation_map.lookup(&key);
        int redirected = 0;
        __u32 new_ip = dst_ip;
        __u16 new_port = dst_port;

        if (val) {
            redirected = 1;
            new_ip = val->new_ip;
            new_port = bpf_ntohs(val->new_port);
            iph->daddr = val->new_ip;
            udph->dest = val->new_port;
        }

        struct packet_event evt = {
            .timestamp_ns = bpf_ktime_get_ns(),
            .src_ip = bpf_ntohl(src_ip),
            .dst_ip = bpf_ntohl(dst_ip),
            .src_port = src_port,
            .dst_port = dst_port,
            .tcp_flags = 0,
            .protocol = protocol,
            .payload_hash = (payload && (void *)payload < data_end) ? hash_payload(payload, data_end) : 0,
            .is_syn_burst = 0,
            .is_redirected = redirected ? 1 : 0,
            .mutated_dst_ip = bpf_ntohl(new_ip),
            .mutated_dst_port = new_port
        };

        events.perf_submit(ctx, &evt, sizeof(evt));
        return XDP_PASS;
    }

    return XDP_PASS;
}
