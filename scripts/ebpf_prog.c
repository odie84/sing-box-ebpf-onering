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

    return TC_ACT_OK;
}
