//go:build ignore
#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/ip.h>
#include <linux/tcp.h>
#include <linux/udp.h>
#include <linux/in.h>
#include <linux/pkt_cls.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>

struct flow_key {
    __u32 src_ip;
    __u16 src_port;
    __u8  proto;
    __u8  pad;
};

struct orig_dst {
    __u32 dst_ip;
    __u16 dst_port;
    __u16 pad;
};

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 4);
    __type(key, __u32);
    __type(value, __u32);
} cfg_map SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 65536);
    __type(key, struct flow_key);
    __type(value, struct orig_dst);
} orig_dst_map SEC(".maps");

static __always_inline int is_private_ipv4(__u32 ip_be) {
    __u32 ip = bpf_ntohl(ip_be);
    if ((ip & 0xff000000) == 0x0a000000) return 1; // 10.0.0.0/8
    if ((ip & 0xfff00000) == 0xac100000) return 1; // 172.16.0.0/12
    if ((ip & 0xffff0000) == 0xc0a80000) return 1; // 192.168.0.0/16
    if ((ip & 0xff000000) == 0x7f000000) return 1; // 127.0.0.0/8
    if ((ip & 0xf0000000) == 0xe0000000) return 1; // 224.0.0.0/4
    return 0;
}

#ifndef AF_INET
#define AF_INET 2
#endif

SEC("cgroup/connect4")
int xbox_cgroup_connect4(struct bpf_sock_addr *ctx) {
    if (ctx->protocol != IPPROTO_TCP) return 1;
    if (ctx->sk && ctx->sk->mark == 0x29a) return 1;

    __u32 one = 1;
    __u32 *sb_pid = bpf_map_lookup_elem(&cfg_map, &one);
    __u32 cur_pid = (__u32)(bpf_get_current_pid_tgid() >> 32);
    if (sb_pid && *sb_pid != 0 && cur_pid == *sb_pid) return 1;

    __u32 zero = 0;
    __u32 *proxy_port = bpf_map_lookup_elem(&cfg_map, &zero);
    if (!proxy_port || *proxy_port == 0) return 1;
    if (is_private_ipv4(ctx->user_ip4)) return 1;

    struct sockaddr_in sa = {};
    sa.sin_family = AF_INET;
    sa.sin_port = bpf_htons((__u16)(*proxy_port));
    sa.sin_addr.s_addr = bpf_htonl(0x7f000001);

    struct flow_key fk = {};
    fk.src_ip = bpf_htonl(0x7f000001);
    fk.src_port = 0;
    fk.proto = IPPROTO_TCP;

    struct orig_dst od = {};
    od.dst_ip = ctx->user_ip4;
    od.dst_port = ctx->user_port;
    bpf_map_update_elem(&orig_dst_map, &fk, &od, BPF_ANY);

    ctx->user_ip4 = sa.sin_addr.s_addr;
    ctx->user_port = sa.sin_port;
    return 1;
}

SEC("tc/ingress")
int xbox_tc_ingress(struct __sk_buff *skb) {
    void *data_end = (void *)(long)skb->data_end;
    void *data = (void *)(long)skb->data;

    struct ethhdr *eth = data;
    if ((void *)(eth + 1) > data_end) return TC_ACT_OK;
    if (eth->h_proto != bpf_htons(ETH_P_IP)) return TC_ACT_OK;

    struct iphdr *ip = (void *)(eth + 1);
    if ((void *)(ip + 1) > data_end) return TC_ACT_OK;
    if (ip->ihl < 5) return TC_ACT_OK;
    if (is_private_ipv4(ip->daddr)) return TC_ACT_OK;

    __u32 zero = 0;
    __u32 *proxy_port = bpf_map_lookup_elem(&cfg_map, &zero);
    if (!proxy_port || *proxy_port == 0) return TC_ACT_OK;

    __u32 ip_hdr_len = ip->ihl * 4;
    if ((void *)ip + ip_hdr_len > data_end) return TC_ACT_OK;

    __u8 proto = ip->protocol;
    __u32 old_saddr = ip->saddr;
    __u32 old_daddr = ip->daddr;
    __u16 sport = 0, dport = 0;

    if (proto == IPPROTO_TCP) {
        struct tcphdr *tcp = (void *)ip + ip_hdr_len;
        if ((void *)(tcp + 1) > data_end) return TC_ACT_OK;
        sport = tcp->source;
        dport = tcp->dest;
    } else if (proto == IPPROTO_UDP) {
        struct udphdr *udp = (void *)ip + ip_hdr_len;
        if ((void *)(udp + 1) > data_end) return TC_ACT_OK;
        sport = udp->source;
        dport = udp->dest;
    } else {
        return TC_ACT_OK;
    }

    struct flow_key fk = {};
    fk.src_ip = old_saddr;
    fk.src_port = sport;
    fk.proto = proto;

    struct orig_dst od = {};
    od.dst_ip = old_daddr;
    od.dst_port = dport;
    bpf_map_update_elem(&orig_dst_map, &fk, &od, BPF_ANY);

    __u32 new_daddr = bpf_htonl(0x7f000001);
    __u16 new_dport = bpf_htons((__u16)(*proxy_port));

    __u32 l3_off = sizeof(struct ethhdr);
    __u32 l4_off = l3_off + ip_hdr_len;

    bpf_skb_store_bytes(skb, l3_off + offsetof(struct iphdr, daddr), &new_daddr, sizeof(new_daddr), 0);
    bpf_l3_csum_replace(skb, l3_off + offsetof(struct iphdr, check), old_daddr, new_daddr, sizeof(new_daddr));

    if (proto == IPPROTO_TCP) {
        bpf_skb_store_bytes(skb, l4_off + offsetof(struct tcphdr, dest), &new_dport, sizeof(new_dport), 0);
        bpf_l4_csum_replace(skb, l4_off + offsetof(struct tcphdr, check), old_daddr, new_daddr, BPF_F_PSEUDO_HDR | sizeof(new_daddr));
        bpf_l4_csum_replace(skb, l4_off + offsetof(struct tcphdr, check), dport, new_dport, sizeof(new_dport));
    } else {
        bpf_skb_store_bytes(skb, l4_off + offsetof(struct udphdr, dest), &new_dport, sizeof(new_dport), 0);
        bpf_l4_csum_replace(skb, l4_off + offsetof(struct udphdr, check), old_daddr, new_daddr, BPF_F_PSEUDO_HDR | sizeof(new_daddr));
        bpf_l4_csum_replace(skb, l4_off + offsetof(struct udphdr, check), dport, new_dport, sizeof(new_dport));
    }

    __u8 zero_mac[6] = {0, 0, 0, 0, 0, 0};
    bpf_skb_store_bytes(skb, 0, zero_mac, 6, 0);
    return bpf_redirect(1, BPF_F_INGRESS);
}

SEC("tc/egress")
int xbox_tc_egress(struct __sk_buff *skb) {
    void *data_end = (void *)(long)skb->data_end;
    void *data = (void *)(long)skb->data;

    struct ethhdr *eth = data;
    if ((void *)(eth + 1) > data_end) return TC_ACT_OK;
    if (eth->h_proto != bpf_htons(ETH_P_IP)) return TC_ACT_OK;

    struct iphdr *ip = (void *)(eth + 1);
    if ((void *)(ip + 1) > data_end) return TC_ACT_OK;
    if (ip->ihl < 5) return TC_ACT_OK;
    if (ip->saddr != bpf_htonl(0x7f000001)) return TC_ACT_OK;

    __u32 ip_hdr_len = ip->ihl * 4;
    if ((void *)ip + ip_hdr_len > data_end) return TC_ACT_OK;

    __u8 proto = ip->protocol;
    __u32 dst_ip = ip->daddr;
    __u16 sport = 0, dport = 0;

    if (proto == IPPROTO_TCP) {
        struct tcphdr *tcp = (void *)ip + ip_hdr_len;
        if ((void *)(tcp + 1) > data_end) return TC_ACT_OK;
        sport = tcp->source;
        dport = tcp->dest;
    } else if (proto == IPPROTO_UDP) {
        struct udphdr *udp = (void *)ip + ip_hdr_len;
        if ((void *)(udp + 1) > data_end) return TC_ACT_OK;
        sport = udp->source;
        dport = udp->dest;
    } else {
        return TC_ACT_OK;
    }

    __u32 zero = 0;
    __u32 *proxy_port = bpf_map_lookup_elem(&cfg_map, &zero);
    if (!proxy_port || sport != bpf_htons((__u16)(*proxy_port))) return TC_ACT_OK;

    struct flow_key fk = {};
    fk.src_ip = dst_ip;
    fk.src_port = dport;
    fk.proto = proto;

    struct orig_dst *od = bpf_map_lookup_elem(&orig_dst_map, &fk);
    if (!od) return TC_ACT_OK;

    __u32 orig_ip = od->dst_ip;
    __u16 orig_port = od->dst_port;
    __u32 old_saddr = ip->saddr;

    __u32 l3_off = sizeof(struct ethhdr);
    __u32 l4_off = l3_off + ip_hdr_len;

    bpf_skb_store_bytes(skb, l3_off + offsetof(struct iphdr, saddr), &orig_ip, sizeof(orig_ip), 0);
    bpf_l3_csum_replace(skb, l3_off + offsetof(struct iphdr, check), old_saddr, orig_ip, sizeof(orig_ip));

    if (proto == IPPROTO_TCP) {
        bpf_skb_store_bytes(skb, l4_off + offsetof(struct tcphdr, source), &orig_port, sizeof(orig_port), 0);
        bpf_l4_csum_replace(skb, l4_off + offsetof(struct tcphdr, check), old_saddr, orig_ip, BPF_F_PSEUDO_HDR | sizeof(orig_ip));
        bpf_l4_csum_replace(skb, l4_off + offsetof(struct tcphdr, check), sport, orig_port, sizeof(orig_port));
    } else {
        bpf_skb_store_bytes(skb, l4_off + offsetof(struct udphdr, source), &orig_port, sizeof(orig_port), 0);
        bpf_l4_csum_replace(skb, l4_off + offsetof(struct udphdr, check), old_saddr, orig_ip, BPF_F_PSEUDO_HDR | sizeof(orig_ip));
        bpf_l4_csum_replace(skb, l4_off + offsetof(struct udphdr, check), sport, orig_port, sizeof(orig_port));
    }
    return TC_ACT_OK;
}

char _license[] SEC("license") = "GPL";
