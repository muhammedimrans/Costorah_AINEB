// bench <prealloc|noprealloc> <max_entries> <fill> <repeat> -> avg in-kernel ns per lookup (BPF_PROG_TEST_RUN), baseline subtracted
#include <bpf/libbpf.h>
#include <bpf/bpf.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
struct key { __u64 id; __u32 daddr; __u16 dport; __u16 pad; };
struct val { __u32 action; __u32 policy_class; __u64 hits; };
static unsigned run(int fd, unsigned rep) { unsigned char pkt[64] = {0};
	LIBBPF_OPTS(bpf_test_run_opts, o, .data_in = pkt, .data_size_in = sizeof pkt, .repeat = rep);
	if (bpf_prog_test_run_opts(fd, &o)) return 0; return o.duration; }
int main(int argc, char **argv)
{
	int nopre = !strcmp(argv[1], "noprealloc"); unsigned max = atoi(argv[2]), fill = atoi(argv[3]), rep = atoi(argv[4]);
	libbpf_set_print(NULL);
	struct bpf_object *obj = bpf_object__open_file("bench.bpf.o", NULL);
	struct bpf_map *m = bpf_object__find_map_by_name(obj, "m");
	bpf_map__set_max_entries(m, max); bpf_map__set_map_flags(m, nopre ? BPF_F_NO_PREALLOC : 0);
	unsigned nk = fill; bpf_map__set_initial_value(bpf_object__find_map_by_name(obj, ".rodata"), &nk, sizeof nk);
	if (bpf_object__load(obj)) { printf("{\"error\":\"load\"}\n"); return 1; }
	int mfd = bpf_map__fd(m); struct val v = { 1, 0, 0 };
	for (unsigned i = 0; i < fill; i++) { struct key k = { i, i * 2654435761u, (unsigned short)i, 0 }; bpf_map_update_elem(mfd, &k, &v, BPF_ANY); }
	int lf = bpf_program__fd(bpf_object__find_program_by_name(obj, "lookup")), bf = bpf_program__fd(bpf_object__find_program_by_name(obj, "baseline"));
	run(lf, rep / 10); run(bf, rep / 10);                         /* warm up */
	unsigned best_l = ~0u, best_b = ~0u;
	for (int r = 0; r < 5; r++) { unsigned l = run(lf, rep), b = run(bf, rep); if (l < best_l) best_l = l; if (b < best_b) best_b = b; }
	printf("{\"mode\":\"%s\",\"max_entries\":%u,\"fill\":%u,\"ns_per_run_with_lookup\":%u,\"ns_per_run_baseline\":%u,\"net_ns_per_lookup\":%d}\n",
	       argv[1], max, fill, best_l, best_b, (int)best_l - (int)best_b);
	return 0;
}
