#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>
struct key { __u64 id; __u32 daddr; __u16 dport; __u16 pad; };
struct val { __u32 action; __u32 policy_class; __u64 hits; };
struct { __uint(type, BPF_MAP_TYPE_HASH); __uint(max_entries, 1048576); __type(key, struct key); __type(value, struct val); } m SEC(".maps");
const volatile __u32 nkeys = 65536;
SEC("xdp") int lookup(struct xdp_md *ctx)
{
	__u32 i = bpf_get_prandom_u32() % nkeys;
	struct key k = { .id = i, .daddr = i * 2654435761u, .dport = (__u16)i, .pad = 0 };
	struct val *v = bpf_map_lookup_elem(&m, &k);
	return v ? XDP_PASS : XDP_DROP;
}
SEC("xdp") int baseline(struct xdp_md *ctx)
{
	__u32 i = bpf_get_prandom_u32() % nkeys;
	return (i & 1) ? XDP_PASS : XDP_DROP;
}
char LICENSE[] SEC("license") = "GPL";
