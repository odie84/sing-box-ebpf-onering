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

    struct bpf_sock_tuple tuple = {};
    tuple.ipv4.saddr = ip->saddr;
    tuple.ipv4.daddr = bpf_htonl(0x7f000001);
    tuple.ipv4.dport = bpf_htons((__u16)(*proxy_port));

    struct bpf_sock *sk = NULL;
    if (ip->protocol == IPPROTO_TCP) {
        struct tcphdr *tcp = (void *)ip + ip_hdr_len;
        if ((void *)(tcp + 1) > data_end) return TC_ACT_OK;
        tuple.ipv4.sport = tcp->source;
        sk = bpf_sk_lookup_tcp(skb, &tuple, sizeof(tuple.ipv4), BPF_F_CURRENT_NETNS, 0);
    } else if (ip->protocol == IPPROTO_UDP) {
        struct udphdr *udp = (void *)ip + ip_hdr_len;
        if ((void *)(udp + 1) > data_end) return TC_ACT_OK;
        tuple.ipv4.sport = udp->source;
        sk = bpf_sk_lookup_udp(skb, &tuple, sizeof(tuple.ipv4), BPF_F_CURRENT_NETNS, 0);
    } else {
        return TC_ACT_OK;
    }

    if (sk) {
        bpf_sk_assign(skb, sk, 0);
        bpf_sk_release(sk);
    }
    return TC_ACT_OK;
}
char _license[] SEC("license") = "GPL";
