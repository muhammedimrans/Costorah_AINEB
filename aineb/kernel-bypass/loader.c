// loader attach <obj> <cgroup> <prog,prog,...> <allowfile>   : load, fill allowlists, attach to cgroup (LSM programs:
//                                                               to their hook), print READY, wait
// loader testrun <obj> <allowfile>                           : run the decision logic via BPF_PROG_TEST_RUN (stdin cases)
#include <bpf/libbpf.h>
#include <bpf/bpf.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <fcntl.h>
#include <unistd.h>
struct k4 { __u32 ip; __u32 port; };
struct k6 { __u32 ip6[4]; __u32 port; };
struct tctx { __u32 proto; __u32 ip[4]; __u32 port; };

static int load_allow(struct bpf_object *o, const char *file)
{
	FILE *f = fopen(file, "r"); char kind; __u8 v = 1;
	if (!f) return -1;
	int fd4 = bpf_map__fd(bpf_object__find_map_by_name(o, "allow4"));
	int fd6 = bpf_map__fd(bpf_object__find_map_by_name(o, "allow6"));
	int fdc = bpf_map__fd(bpf_object__find_map_by_name(o, "confined"));
	while (fscanf(f, " %c", &kind) == 1) {
		if (kind == 'c') { unsigned long long id; if (fscanf(f, "%llu", &id) != 1) break; bpf_map_update_elem(fdc, &id, &v, BPF_ANY); }
		else if (kind == '4') { unsigned ip, port; if (fscanf(f, "%x %u", &ip, &port) != 2) break; struct k4 k = { ip, port }; bpf_map_update_elem(fd4, &k, &v, BPF_ANY); }
		else { unsigned w[4], port; if (fscanf(f, "%x %x %x %x %u", &w[0], &w[1], &w[2], &w[3], &port) != 5) break; struct k6 k = { { w[0], w[1], w[2], w[3] }, port }; bpf_map_update_elem(fd6, &k, &v, BPF_ANY); }
	}
	fclose(f); return 0;
}

int main(int argc, char **argv)
{
	if (argc < 4) { fprintf(stderr, "usage\n"); return 1; }
	if (!getenv("LOADER_DEBUG")) libbpf_set_print(NULL);
	struct bpf_object *o = bpf_object__open_file(argv[2], NULL);
	if (!o) { printf("OPEN_FAIL\n"); return 2; }
	int err = bpf_object__load(o);
	if (err) { printf("LOAD_FAIL %d\n", err); return 2; }
	struct bpf_program *p; int n = 0;
	bpf_object__for_each_program(p, o) n++;
	printf("LOADED %d programs (all passed the kernel verifier)\n", n);

	if (!strcmp(argv[1], "attach")) {
		if (argc < 6) return 1;
		load_allow(o, argv[5]);
		int cgfd = open(argv[3], O_RDONLY);
		if (cgfd < 0) { printf("CG_OPEN_FAIL\n"); return 2; }
		char *csv = strdup(argv[4]), *save, *tok;
		for (tok = strtok_r(csv, ",", &save); tok; tok = strtok_r(NULL, ",", &save)) {
			struct bpf_program *pr = bpf_object__find_program_by_name(o, tok);
			if (!pr) { printf("NO_PROG %s\n", tok); continue; }
			struct bpf_link *l = bpf_program__type(pr) == BPF_PROG_TYPE_LSM ? bpf_program__attach_lsm(pr) : bpf_program__attach_cgroup(pr, cgfd);
			if (!l || libbpf_get_error(l)) printf("ATTACH_FAIL %s\n", tok); else printf("ATTACHED %s\n", tok);
		}
		printf("READY\n"); fflush(stdout);
		pause();
	} else {
		load_allow(o, argv[3]);
		if (!bpf_object__find_program_by_name(o, "t_decide4")) return 0;
		int fd4 = bpf_program__fd(bpf_object__find_program_by_name(o, "t_decide4"));
		int fd6 = bpf_program__fd(bpf_object__find_program_by_name(o, "t_decide6"));
		char kind; unsigned proto, w[4], port;
		while (scanf(" %c %u %x %x %x %x %u", &kind, &proto, &w[0], &w[1], &w[2], &w[3], &port) == 7) {
			struct tctx c = { proto, { w[0], w[1], w[2], w[3] }, port };
			LIBBPF_OPTS(bpf_test_run_opts, opts, .ctx_in = &c, .ctx_size_in = sizeof(c));
			int r = bpf_prog_test_run_opts(kind == '4' ? fd4 : fd6, &opts);
			printf("%d\n", r ? -1 : (int)opts.retval); fflush(stdout);
		}
	}
	return 0;
}
