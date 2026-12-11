// Default-deny egress policy for a confined agent cgroup: the agent may talk ONLY to allowlisted
// TCP endpoints (the AINEB gateway). Everything else (UDP, QUIC, raw, IPv6, v4-mapped, ...) is denied.
#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>

#define IPPROTO_TCP 6
#define AF_UNIX_ 1
#define AF_INET_ 2
#define AF_INET6_ 10
#define SOCK_STREAM_ 1

struct k4 { __u32 ip; __u32 port; };               // ip in network order, port in host order
struct k6 { __u32 ip6[4]; __u32 port; };

struct { __uint(type, BPF_MAP_TYPE_HASH); __uint(max_entries, 1024); __type(key, struct k4); __type(value, __u8); } allow4 SEC(".maps");
struct { __uint(type, BPF_MAP_TYPE_HASH); __uint(max_entries, 1024); __type(key, struct k6); __type(value, __u8); } allow6 SEC(".maps");

static __always_inline int decide4(__u32 proto, __u32 ip, __u16 port)
{
	if (proto != IPPROTO_TCP) return 0;
	struct k4 k = { .ip = ip, .port = port };
	return bpf_map_lookup_elem(&allow4, &k) != 0;
}
// IPv4-mapped IPv6 (::ffff:a.b.c.d) is really an IPv4 connection: apply the IPv4 allowlist to it.
static __always_inline int decide6(__u32 proto, __u32 a, __u32 b, __u32 c, __u32 d, __u16 port)
{
	if (proto != IPPROTO_TCP) return 0;
	if (a == 0 && b == 0 && c == bpf_htonl(0x0000ffff)) return decide4(proto, d, port);
	struct k6 k = { .ip6 = { a, b, c, d }, .port = port };
	return bpf_map_lookup_elem(&allow6, &k) != 0;
}

/* ORIGINAL design (Phase 5/6B): connect4 only, non-TCP waved through. Kept as the "before" baseline. */
SEC("cgroup/connect4") int c4_orig(struct bpf_sock_addr *ctx)
{
	if (ctx->protocol != IPPROTO_TCP) return 1;
	return decide4(IPPROTO_TCP, ctx->user_ip4, bpf_ntohs((__u16)ctx->user_port));
}
SEC("cgroup/connect4") int c4(struct bpf_sock_addr *ctx)
{
	return decide4(ctx->protocol, ctx->user_ip4, bpf_ntohs((__u16)ctx->user_port));
}
SEC("cgroup/connect6") int c6(struct bpf_sock_addr *ctx)
{
	return decide6(ctx->protocol, ctx->user_ip6[0], ctx->user_ip6[1], ctx->user_ip6[2], ctx->user_ip6[3],
		       bpf_ntohs((__u16)ctx->user_port));
}
/* unconnected UDP (sendto/sendmsg) never calls connect(): it needs its own hook */
SEC("cgroup/sendmsg4") int s4(struct bpf_sock_addr *ctx) { return 0; }
SEC("cgroup/sendmsg6") int s6(struct bpf_sock_addr *ctx) { return 0; }
/* the agent may only create TCP-stream sockets (and local unix sockets): no UDP, raw, packet, netlink */
SEC("cgroup/sock_create") int sc(struct bpf_sock *sk)
{
	if (sk->family == AF_UNIX_) return 1;
	if ((sk->family == AF_INET_ || sk->family == AF_INET6_) && sk->type == SOCK_STREAM_) return 1;
	return 0;
}


/* ---- task-aware design: attach at the cgroup root; confine by the calling TASK's cgroup, not the socket's ---- */
struct { __uint(type, BPF_MAP_TYPE_HASH); __uint(max_entries, 1024); __type(key, __u64); __type(value, __u8); } confined SEC(".maps");
static __always_inline int is_confined(void)
{
	__u64 id = bpf_get_current_ancestor_cgroup_id(1);   /* level-1 ancestor: the agent cgroup (and any child of it) */
	return id && bpf_map_lookup_elem(&confined, &id) != 0;
}
static __always_inline int sc_logic(struct bpf_sock *sk)
{
	if (sk->family == AF_UNIX_) return 1;
	if ((sk->family == AF_INET_ || sk->family == AF_INET6_) && sk->type == SOCK_STREAM_) return 1;
	return 0;
}
SEC("cgroup/connect4") int c4t(struct bpf_sock_addr *ctx)
{
	if (!is_confined()) return 1;
	return decide4(ctx->protocol, ctx->user_ip4, bpf_ntohs((__u16)ctx->user_port));
}
SEC("cgroup/connect6") int c6t(struct bpf_sock_addr *ctx)
{
	if (!is_confined()) return 1;
	return decide6(ctx->protocol, ctx->user_ip6[0], ctx->user_ip6[1], ctx->user_ip6[2], ctx->user_ip6[3], bpf_ntohs((__u16)ctx->user_port));
}
SEC("cgroup/sendmsg4") int s4t(struct bpf_sock_addr *ctx) { return is_confined() ? 0 : 1; }
SEC("cgroup/sendmsg6") int s6t(struct bpf_sock_addr *ctx) { return is_confined() ? 0 : 1; }
SEC("cgroup/sock_create") int sct(struct bpf_sock *sk) { return is_confined() ? sc_logic(sk) : 1; }

/* ---- ingress (phase 22 finding: the hooks above see only what the agent SENDS; a confined agent that listens could
 * be reached from another host). The agent may not accept connections: a TCP packet for a LISTENING socket of the agent
 * cgroup is dropped, so no handshake completes. Replies on its outbound connections (only allowlisted peers, see
 * connect4/6) are not listener traffic and pass. cgroup_skb runs in softirq context, so it decides by the SOCKET's
 * cgroup, not the task's: a listener created before confinement is not covered here; agent_lsm.bpf.c (BPF LSM,
 * task-aware socket_listen/socket_accept) covers that case where the kernel runs the bpf LSM. */
#define BPF_TCP_LISTEN_ 10
static __always_inline int ing_logic(struct __sk_buff *skb)
{
	struct bpf_sock *sk = skb->sk;
	if (!sk) return 1;
	sk = bpf_sk_fullsock(sk);
	if (!sk) return 1;                       /* request/timewait minisocks: never the agent's own listener */
	if (sk->protocol != IPPROTO_TCP) return 1; /* the agent has no other INET sockets (sock_create) */
	return sk->state == BPF_TCP_LISTEN_ ? 0 : 1;
}
/* socket-cgroup design: attach at the agent cgroup */
SEC("cgroup_skb/ingress") int ing(struct __sk_buff *skb) { return ing_logic(skb); }
/* task-aware design: attach at the cgroup root, confine by the socket's level-1 cgroup ancestor */
SEC("cgroup_skb/ingress") int ingt(struct __sk_buff *skb)
{
	__u64 id = bpf_skb_ancestor_cgroup_id(skb, 1);
	if (!id || !bpf_map_lookup_elem(&confined, &id)) return 1;
	return ing_logic(skb);
}

/* SYSCALL programs: run the SAME decision logic through BPF_PROG_TEST_RUN with synthetic addresses */
struct tctx { __u32 proto; __u32 ip[4]; __u32 port; };
SEC("syscall") int t_decide4(struct tctx *c) { return decide4(c->proto, c->ip[0], (__u16)c->port); }
SEC("syscall") int t_decide6(struct tctx *c) { return decide6(c->proto, c->ip[0], c->ip[1], c->ip[2], c->ip[3], (__u16)c->port); }

char LICENSE[] SEC("license") = "GPL";
