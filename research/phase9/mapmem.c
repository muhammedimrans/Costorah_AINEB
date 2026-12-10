// mapmem <prealloc|noprealloc> <max_entries> <fill>  -> one JSON line. Key/value sizes are the repo's real ones (16 B / 16 B).
#include <bpf/bpf.h>
#include <linux/bpf.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
struct key { __u64 id; __u32 daddr; __u16 dport; __u16 pad; };
struct val { __u32 action; __u32 policy_class; __u64 hits; };
static double now_ms(void) { struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t); return t.tv_sec * 1e3 + t.tv_nsec / 1e6; }
static long meminfo_kb(const char *k) { FILE *f = fopen("/proc/meminfo", "r"); char l[256]; long v = -1; size_t n = strlen(k);
	while (fgets(l, sizeof l, f)) if (!strncmp(l, k, n)) { sscanf(l + n, " %ld", &v); break; } fclose(f); return v; }
static long memlock(int fd) { char p[64], l[256]; snprintf(p, sizeof p, "/proc/self/fdinfo/%d", fd); FILE *f = fopen(p, "r"); long v = -1;
	while (f && fgets(l, sizeof l, f)) if (!strncmp(l, "memlock:", 8)) { sscanf(l + 8, " %ld", &v); break; } if (f) fclose(f); return v; }
int main(int argc, char **argv)
{
	int nopre = !strcmp(argv[1], "noprealloc"); unsigned max = atoi(argv[2]), fill = atoi(argv[3]);
	long avail0 = meminfo_kb("MemAvailable:");
	LIBBPF_OPTS(bpf_map_create_opts, o, .map_flags = nopre ? BPF_F_NO_PREALLOC : 0);
	double t0 = now_ms();
	int fd = bpf_map_create(BPF_MAP_TYPE_HASH, "pol", sizeof(struct key), sizeof(struct val), max, &o);
	double t1 = now_ms();
	if (fd < 0) { printf("{\"error\":\"create failed\"}\n"); return 1; }
	long avail1 = meminfo_kb("MemAvailable:"), ml1 = memlock(fd);
	struct val v = { 1, 0, 0 }; unsigned failed = 0;
	for (unsigned i = 0; i < fill; i++) { struct key k = { i, i * 2654435761u, (unsigned short)i, 0 }; if (bpf_map_update_elem(fd, &k, &v, BPF_ANY)) failed++; }
	double t2 = now_ms();
	long avail2 = meminfo_kb("MemAvailable:"), ml2 = memlock(fd);
	printf("{\"mode\":\"%s\",\"max_entries\":%u,\"fill\":%u,\"insert_failures\":%u,"
	       "\"memlock_after_create_mb\":%.1f,\"memlock_after_fill_mb\":%.1f,"
	       "\"memavailable_drop_after_create_mb\":%.1f,\"memavailable_drop_after_fill_mb\":%.1f,"
	       "\"create_ms\":%.1f,\"fill_ms\":%.1f}\n", argv[1], max, fill, failed,
	       ml1 / 1048576.0, ml2 / 1048576.0, (avail0 - avail1) / 1024.0, (avail0 - avail2) / 1024.0, t1 - t0, t2 - t1);
	return 0;
}
