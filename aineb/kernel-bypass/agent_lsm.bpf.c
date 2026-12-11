// Ingress for the task-aware design, with the BPF LSM: a confined TASK may not listen() or accept(), whatever cgroup
// the socket was created in (a listener created before confinement and used after is the case cgroup_skb cannot
// see). Needs a kernel with CONFIG_BPF_LSM=y and "bpf" in the active LSM list (/sys/kernel/security/lsm).
#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>

#define EPERM_ 1
struct { __uint(type, BPF_MAP_TYPE_HASH); __uint(max_entries, 1024); __type(key, __u64); __type(value, __u8); } confined SEC(".maps");
static __always_inline int is_confined(void)
{
	__u64 id = bpf_get_current_ancestor_cgroup_id(1);
	return id && bpf_map_lookup_elem(&confined, &id) != 0;
}
/* int security_socket_listen(struct socket *sock, int backlog) */
SEC("lsm/socket_listen") int lsn(unsigned long long *ctx) { return is_confined() ? -EPERM_ : 0; }
/* int security_socket_accept(struct socket *sock, struct socket *newsock) */
SEC("lsm/socket_accept") int lacc(unsigned long long *ctx) { return is_confined() ? -EPERM_ : 0; }

char LICENSE[] SEC("license") = "GPL";
