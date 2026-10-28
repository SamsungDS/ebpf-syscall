// SPDX-License-Identifier: GPL-2.0
/*
 * syscall_monitor -- capture file-related system calls as one joined
 * record per call, streamed as JSON lines a replayer can consume.
 *
 *   sudo ./syscall_monitor --jsonl-out cap.jsonl --exec -- python3 load.py
 *   sudo ./syscall_monitor --jsonl-out cap.jsonl --pid 1234 --duration 60
 *   sudo ./syscall_monitor --jsonl-out cap.jsonl --duration 10      (all)
 *
 * The record schema is documented in syscall_monitor(1).  The legacy
 * summary export (--json-out) is kept for syscall_visualizer.py and
 * carries the same joined records under the old field names.
 */
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <sys/utsname.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
#include <dirent.h>
#include <bpf/bpf.h>
#include <bpf/libbpf.h>
#include "syscall_table.h"
#include "syscall_monitor.skel.h"

#ifndef EBPF_SYSCALL_COMMIT
#define EBPF_SYSCALL_COMMIT "unknown"
#endif

#define SCHEMA "syscall-capture-v2"
#define MAX_LEGACY_EVENTS 1000000

struct sc_name {
	const char *name;
	int nr;
	int kind;
};

#define SC_ENTRY(name, x86, a64, kind) { #name, SC_##name, kind },
static const struct sc_name sc_names[] = { SYSCALL_LIST(SC_ENTRY) };
#undef SC_ENTRY

static const char *sc_name(int nr)
{
	for (size_t i = 0; i < sizeof(sc_names) / sizeof(sc_names[0]); i++)
		if (sc_names[i].nr == nr)
			return sc_names[i].name;
	return "unknown";
}

static const char *kind_name(int kind)
{
	switch (kind) {
	case SC_RW: return "rw";
	case SC_RWV: return "rwv";
	case SC_OPEN: return "open";
	case SC_OPEN2: return "open";
	case SC_PATH: return "path";
	case SC_PATH2: return "path2";
	case SC_FD: return "fd";
	case SC_MAP: return "map";
	case SC_MEM: return "mem";
	case SC_PROC: return "proc";
	case SC_OPAQUE: return "opaque";
	default: return "?";
	}
}

static const char *ftype_name(int t)
{
	switch (t) {
	case SC_FT_REG: return "reg";
	case SC_FT_DIR: return "dir";
	case SC_FT_CHR: return "chr";
	case SC_FT_BLK: return "blk";
	case SC_FT_FIFO: return "fifo";
	case SC_FT_SOCK: return "sock";
	case SC_FT_LNK: return "lnk";
	case SC_FT_OTHER: return "other";
	default: return NULL;
	}
}

/* ---- options ---------------------------------------------------------- */
static const char *opt_jsonl = NULL;
static const char *opt_json = NULL;
static const char *opt_label = NULL;
static unsigned int opt_pid = 0;
static bool opt_follow = true;
static int opt_duration = -1;
static bool opt_quiet = false;
static int opt_max_legacy = MAX_LEGACY_EVENTS;
static char **opt_exec = NULL;

static volatile sig_atomic_t stop_flag;
static void on_sig(int s) { (void)s; stop_flag = 1; }

static uint64_t now_mono_ns(void)
{
	struct timespec ts;
	clock_gettime(CLOCK_MONOTONIC, &ts);
	return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

/* ---- JSON helpers ----------------------------------------------------- */
static void json_escape(char *dst, size_t dst_sz, const char *src, size_t src_max)
{
	size_t o = 0;
	for (size_t i = 0; i < src_max && src[i] && o + 7 < dst_sz; i++) {
		unsigned char c = (unsigned char)src[i];
		if (c == '"' || c == '\\') {
			dst[o++] = '\\';
			dst[o++] = (char)c;
		} else if (c < 0x20 || c == 0x7f) {
			o += (size_t)snprintf(dst + o, dst_sz - o, "\\u%04x", c);
		} else {
			dst[o++] = (char)c;
		}
	}
	dst[o] = '\0';
}

static void read_first_line(const char *path, char *buf, size_t n)
{
	buf[0] = '\0';
	FILE *f = fopen(path, "r");
	if (!f)
		return;
	if (fgets(buf, (int)n, f)) {
		size_t l = strlen(buf);
		while (l && (buf[l - 1] == '\n' || buf[l - 1] == '\r'))
			buf[--l] = '\0';
	}
	fclose(f);
}

/* ---- capture state ---------------------------------------------------- */
struct capture {
	FILE *out;                 /* JSON lines, or NULL */
	uint64_t seq;
	uint64_t records;
	uint64_t bytes_requested;  /* read/write family, requested */
	uint64_t bytes_returned;   /* read/write family, ret > 0 */
	uint64_t per_nr_count[512];
	uint64_t per_nr_bytes[512];
	/* legacy array for --json-out / interactive summaries */
	struct call_rec *legacy;
	int legacy_n;
	int legacy_dropped;
};

static struct capture cap;

static void write_json_string(FILE *f, const char *key, const char *val, size_t max)
{
	char esc[4 * SC_PATH_MAX + 8];
	json_escape(esc, sizeof(esc), val, max);
	fprintf(f, ",\"%s\":\"%s\"", key, esc);
}

static void emit_record(const struct call_rec *r)
{
	FILE *f = cap.out;
	char buf[PATH_MAX];
	ssize_t n;

	if (!f)
		return;
	fprintf(f, "{\"type\":\"call\",\"seq\":%llu,\"ts_enter_ns\":%llu,\"ts_exit_ns\":%llu,"
		   "\"tgid\":%u,\"tid\":%u",
		(unsigned long long)cap.seq, r->ts_enter, r->ts_exit, r->tgid, r->tid);
	write_json_string(f, "comm", r->comm, SC_COMM_LEN);
	fprintf(f, ",\"nr\":%d,\"name\":\"%s\",\"kind\":\"%s\"", r->nr, sc_name(r->nr), kind_name(r->kind));
	if (r->fd != -1)
		fprintf(f, ",\"fd\":%d", r->fd);
	if (r->fd2 != -1)
		fprintf(f, ",\"fd2\":%d", r->fd2);
	if (r->ftype) {
		fprintf(f, ",\"ftype\":\"%s\",\"dev\":\"%u:%u\",\"ino\":%llu,\"fpos\":%llu,"
			   "\"isize\":%llu,\"fflags\":%u",
			ftype_name(r->ftype), r->dev >> 20, r->dev & 0xfffff, r->ino,
			r->fpos, r->isize, r->fflags);
	}
	switch (r->kind) {
	case SC_RW:
	case SC_RWV:
		fprintf(f, ",\"count\":%llu,\"offset\":%lld,\"offset_known\":%s",
			r->count, r->offset, r->offset_known ? "true" : "false");
		if (r->kind == SC_RWV)
			fprintf(f, ",\"iovcnt\":%u,\"iov_truncated\":%s", r->iovcnt,
				r->iov_truncated ? "true" : "false");
		if (r->flags)
			fprintf(f, ",\"flags\":%u", r->flags);
		break;
	case SC_OPEN:
	case SC_OPEN2:
		write_json_string(f, "path", r->path, SC_PATH_MAX);
		fprintf(f, ",\"flags\":%u,\"mode\":%u", r->flags, r->mode);
		if (r->kind == SC_OPEN2)
			fprintf(f, ",\"resolve\":%llu", r->arg);
		/* the kernel's view of the opened file, while the fd is live */
		if (r->ret >= 0) {
			snprintf(buf, sizeof(buf), "/proc/%u/fd/%lld", r->tgid, r->ret);
			char link[PATH_MAX];
			n = readlink(buf, link, sizeof(link) - 1);
			if (n > 0) {
				link[n] = '\0';
				write_json_string(f, "path_resolved", link, sizeof(link));
			}
		}
		if (r->path[0] != '/' && r->fd == -100) {
			snprintf(buf, sizeof(buf), "/proc/%u/cwd", r->tgid);
			char link[PATH_MAX];
			n = readlink(buf, link, sizeof(link) - 1);
			if (n > 0) {
				link[n] = '\0';
				write_json_string(f, "cwd", link, sizeof(link));
			}
		}
		break;
	case SC_PATH:
		write_json_string(f, "path", r->path, SC_PATH_MAX);
		fprintf(f, ",\"flags\":%u,\"mode\":%u", r->flags, r->mode);
		break;
	case SC_PATH2:
		write_json_string(f, "path", r->path, SC_PATH_MAX);
		write_json_string(f, "path2", r->path2, SC_PATH_MAX);
		fprintf(f, ",\"flags\":%u", r->flags);
		break;
	case SC_FD:
		if (r->nr == SC_lseek || r->nr == SC_fallocate || r->nr == SC_readahead || r->nr == SC_fadvise64)
			fprintf(f, ",\"offset\":%lld", r->offset);
		if (r->count || r->nr == SC_getdents64 || r->nr == SC_ftruncate || r->nr == SC_readahead ||
		    r->nr == SC_fadvise64 || r->nr == SC_fallocate)
			fprintf(f, ",\"count\":%llu", r->count);
		if (r->nr == SC_lseek || r->nr == SC_dup3 || r->nr == SC_fcntl || r->nr == SC_fadvise64 ||
		    r->nr == SC_close_range)
			fprintf(f, ",\"flags\":%u", r->flags);
		if (r->nr == SC_fcntl || r->nr == SC_fallocate)
			fprintf(f, ",\"arg\":%llu", r->arg);
		break;
	case SC_MAP:
		fprintf(f, ",\"addr\":%llu,\"count\":%llu,\"prot\":%u,\"flags\":%u,\"offset\":%lld",
			r->addr, r->count, r->mode, r->flags, r->offset);
		break;
	case SC_MEM:
		fprintf(f, ",\"addr\":%llu,\"count\":%llu", r->addr, r->count);
		if (r->nr != SC_munmap)
			fprintf(f, ",\"flags\":%u", r->flags);
		break;
	case SC_PROC:
		if (r->path[0])
			write_json_string(f, "path", r->path, SC_PATH_MAX);
		fprintf(f, ",\"flags\":%llu", r->arg ? r->arg : (unsigned long long)r->flags);
		break;
	case SC_OPAQUE:
		fprintf(f, ",\"count\":%llu,\"flags\":%u,\"arg\":%llu", r->count, r->flags, r->arg);
		break;
	}
	fprintf(f, ",\"ret\":%lld,\"errno\":%d}\n", r->ret, r->ret < 0 ? (int)-r->ret : 0);
}

static int on_event(void *ctx, void *data, size_t sz)
{
	const struct call_rec *r = data;
	(void)ctx;
	if (sz < sizeof(*r))
		return 0;
	cap.seq++;
	cap.records++;
	if (r->nr >= 0 && r->nr < 512) {
		cap.per_nr_count[r->nr]++;
		if (r->kind == SC_RW || r->kind == SC_RWV) {
			cap.bytes_requested += r->count;
			if (r->ret > 0) {
				cap.bytes_returned += (uint64_t)r->ret;
				cap.per_nr_bytes[r->nr] += (uint64_t)r->ret;
			}
		}
	}
	emit_record(r);
	if (cap.legacy) {
		if (cap.legacy_n < opt_max_legacy)
			cap.legacy[cap.legacy_n++] = *r;
		else
			cap.legacy_dropped++;
	}
	return 0;
}

/* ---- descriptors already open in a --pid target --------------------- */
static void emit_inherited(unsigned int tgid)
{
	char dir[64], p[PATH_MAX], link[PATH_MAX], info[PATH_MAX];
	snprintf(dir, sizeof(dir), "/proc/%u/fd", tgid);
	DIR *d = opendir(dir);
	if (!d || !cap.out)
		return;
	struct dirent *e;
	while ((e = readdir(d))) {
		if (e->d_name[0] == '.')
			continue;
		int fd = atoi(e->d_name);
		snprintf(p, sizeof(p), "%s/%s", dir, e->d_name);
		ssize_t n = readlink(p, link, sizeof(link) - 1);
		if (n <= 0)
			continue;
		link[n] = '\0';
		if (link[0] != '/')
			continue;        /* pipes, sockets, anon inodes */
		struct stat st;
		if (stat(p, &st) != 0 || !(S_ISREG(st.st_mode) || S_ISDIR(st.st_mode) || S_ISBLK(st.st_mode)))
			continue;
		unsigned long long pos = 0;
		unsigned int flags = 0;
		snprintf(info, sizeof(info), "/proc/%u/fdinfo/%d", tgid, fd);
		FILE *f = fopen(info, "r");
		if (f) {
			char line[256];
			while (fgets(line, sizeof(line), f)) {
				if (!strncmp(line, "pos:", 4))
					pos = strtoull(line + 4, NULL, 10);
				else if (!strncmp(line, "flags:", 6))
					flags = (unsigned int)strtoul(line + 6, NULL, 8);
			}
			fclose(f);
		}
		char esc[4 * PATH_MAX];
		json_escape(esc, sizeof(esc), link, sizeof(link));
		fprintf(cap.out, "{\"type\":\"inherited\",\"tgid\":%u,\"fd\":%d,\"path\":\"%s\","
				 "\"ftype\":\"%s\",\"dev\":\"%u:%u\",\"ino\":%llu,\"pos\":%llu,\"flags\":%u}\n",
			tgid, fd, esc, S_ISDIR(st.st_mode) ? "dir" : S_ISBLK(st.st_mode) ? "blk" : "reg",
			major(st.st_dev), minor(st.st_dev), (unsigned long long)st.st_ino, pos, flags);
	}
	closedir(d);
}

/* ---- legacy summary (syscall_visualizer.py input) --------------------- */
static void export_legacy(const char *path, double duration_s)
{
	FILE *fp = fopen(path, "w");
	if (!fp) {
		fprintf(stderr, "cannot write %s: %s\n", path, strerror(errno));
		return;
	}
	char ts[64];
	time_t t = time(NULL);
	strftime(ts, sizeof(ts), "%Y-%m-%dT%H:%M:%S", localtime(&t));
	int uniq = 0;
	for (int nr = 0; nr < 512; nr++)
		if (cap.per_nr_count[nr])
			uniq++;
	fprintf(fp, "{\n  \"metadata\": {\n    \"timestamp\": \"%s\",\n    \"schema\": \"%s\",\n"
		    "    \"total_events\": %llu,\n    \"monitoring_duration\": %.3f,\n"
		    "    \"unique_syscalls\": %d,\n",
		ts, SCHEMA, (unsigned long long)cap.records, duration_s, uniq);
	if (opt_label) {
		char esc[512];
		json_escape(esc, sizeof(esc), opt_label, 255);
		fprintf(fp, "    \"workload_label\": \"%s\",\n", esc);
	}
	fprintf(fp, "    \"detailed_logging\": true\n  },\n");
	fprintf(fp, "  \"summary\": {\n    \"total_io_bytes\": %llu,\n    \"requested_io_bytes\": %llu\n  },\n",
		(unsigned long long)cap.bytes_returned, (unsigned long long)cap.bytes_requested);
	fprintf(fp, "  \"aggregated_stats\": {\n    \"all_syscalls\": [\n");
	bool first = true;
	for (int nr = 0; nr < 512; nr++) {
		if (!cap.per_nr_count[nr])
			continue;
		fprintf(fp, "%s      {\"syscall_nr\": %d, \"syscall_name\": \"%s\", \"total_size\": %llu, "
			    "\"count\": %llu, \"avg_size\": %.2f}",
			first ? "" : ",\n", nr, sc_name(nr), (unsigned long long)cap.per_nr_bytes[nr],
			(unsigned long long)cap.per_nr_count[nr],
			(double)cap.per_nr_bytes[nr] / (double)cap.per_nr_count[nr]);
		first = false;
	}
	fprintf(fp, "\n    ]\n  },\n  \"raw_events\": [\n");
	for (int i = 0; i < cap.legacy_n; i++) {
		const struct call_rec *r = &cap.legacy[i];
		char comm[64], fn[4 * SC_PATH_MAX + 8], fl[64];
		json_escape(comm, sizeof(comm), r->comm, SC_COMM_LEN);
		json_escape(fn, sizeof(fn), r->path, SC_PATH_MAX);
		fl[0] = '\0';
		if (r->kind == SC_MAP)
			snprintf(fl, sizeof(fl), "0x%08x:0x%08x", r->mode, r->flags);
		const char *dir = "";
		if (r->nr == SC_read || r->nr == SC_pread64) dir = "READ";
		else if (r->nr == SC_write || r->nr == SC_pwrite64) dir = "WRITE";
		else if (r->kind == SC_RWV) dir = (r->nr == SC_readv || r->nr == SC_preadv || r->nr == SC_preadv2) ? "VREAD" : "VWRITE";
		fprintf(fp, "    {\"timestamp_ns\": %llu, \"timestamp_ms\": %.3f, \"pid\": %u, \"tid\": %u, "
			    "\"process_name\": \"%s\", \"syscall_nr\": %d, \"syscall_name\": \"%s\", \"fd\": %d, "
			    "\"size\": %llu, \"offset\": %lld, \"filename\": \"%s\", \"open_flags_hex\": %u, "
			    "\"open_flags_str\": \"%s\", \"io_direction\": \"%s\", \"ret\": %lld, \"error_code\": %d}%s\n",
			r->ts_enter, r->ts_enter / 1e6, r->tgid, r->tid, comm, r->nr, sc_name(r->nr), r->fd,
			r->count, r->offset, fn, r->flags, fl, dir, r->ret, r->ret < 0 ? (int)-r->ret : 0,
			i + 1 < cap.legacy_n ? "," : "");
	}
	fprintf(fp, "  ]\n}\n");
	fclose(fp);
	fprintf(stderr, "legacy summary written to %s (%d events%s)\n", path, cap.legacy_n,
		cap.legacy_dropped ? ", truncated" : "");
}

static void usage(const char *argv0)
{
	fprintf(stderr,
		"Usage: %s [options] [--exec -- command args...]\n"
		"  --jsonl-out PATH   replayable capture, one JSON object per line\n"
		"  --json-out PATH    legacy summary with raw_events (visualizer input)\n"
		"  --pid TGID         record only this thread group and its children\n"
		"  --no-follow        do not follow forked children of --pid/--exec\n"
		"  --exec -- CMD...   start CMD after attach and record it until it exits\n"
		"  --duration SEC     stop after SEC seconds (default: until Ctrl-C or CMD exit)\n"
		"  --label NAME       workload label stored in the capture header\n"
		"  --max-events N     cap on events kept for the legacy summary (default %d)\n"
		"  --quiet            no per-capture summary on stderr\n"
		"  --no-prompt, --detailed, --no-detailed   accepted for compatibility\n",
		argv0, MAX_LEGACY_EVENTS);
}

int main(int argc, char **argv)
{
	for (int i = 1; i < argc; i++) {
		if (!strcmp(argv[i], "--jsonl-out") && i + 1 < argc) opt_jsonl = argv[++i];
		else if (!strcmp(argv[i], "--json-out") && i + 1 < argc) opt_json = argv[++i];
		else if (!strcmp(argv[i], "--pid") && i + 1 < argc) opt_pid = (unsigned int)atoi(argv[++i]);
		else if (!strcmp(argv[i], "--no-follow")) opt_follow = false;
		else if (!strcmp(argv[i], "--duration") && i + 1 < argc) opt_duration = atoi(argv[++i]);
		else if (!strcmp(argv[i], "--label") && i + 1 < argc) opt_label = argv[++i];
		else if (!strcmp(argv[i], "--max-events") && i + 1 < argc) opt_max_legacy = atoi(argv[++i]);
		else if (!strcmp(argv[i], "--quiet")) opt_quiet = true;
		else if (!strcmp(argv[i], "--no-prompt") || !strcmp(argv[i], "--detailed") ||
			 !strcmp(argv[i], "--no-detailed")) continue;
		else if (!strcmp(argv[i], "--exec")) {
			if (i + 1 < argc && !strcmp(argv[i + 1], "--"))
				i++;
			if (i + 1 >= argc) {
				usage(argv[0]);
				return 2;
			}
			opt_exec = &argv[i + 1];
			break;
		} else if (!strcmp(argv[i], "-h") || !strcmp(argv[i], "--help")) {
			usage(argv[0]);
			return 0;
		} else {
			fprintf(stderr, "unknown option %s\n", argv[i]);
			usage(argv[0]);
			return 2;
		}
	}
	if (opt_exec && opt_pid) {
		fprintf(stderr, "--exec and --pid are exclusive\n");
		return 2;
	}

	/* the workload waits on a pipe until the probes are attached */
	int gate[2] = {-1, -1};
	pid_t child = 0;
	if (opt_exec) {
		if (pipe(gate) < 0) {
			perror("pipe");
			return 1;
		}
		child = fork();
		if (child < 0) {
			perror("fork");
			return 1;
		}
		if (child == 0) {
			char c;
			close(gate[1]);
			if (read(gate[0], &c, 1) != 1)
				_exit(127);
			close(gate[0]);
			execvp(opt_exec[0], opt_exec);
			perror("execvp");
			_exit(127);
		}
		close(gate[0]);
		opt_pid = (unsigned int)child;
	}

	struct syscall_monitor_bpf *skel = syscall_monitor_bpf__open();
	if (!skel) {
		fprintf(stderr, "failed to open BPF skeleton\n");
		return 1;
	}
	skel->rodata->target_tgid = opt_pid;
	skel->rodata->self_tgid = (unsigned int)getpid();
	skel->rodata->follow_children = opt_follow;
	if (syscall_monitor_bpf__load(skel)) {
		fprintf(stderr, "failed to load BPF program (root? BTF? verifier log above)\n");
		return 1;
	}

	if (opt_jsonl) {
		cap.out = fopen(opt_jsonl, "w");
		if (!cap.out) {
			fprintf(stderr, "cannot write %s: %s\n", opt_jsonl, strerror(errno));
			return 1;
		}
		setvbuf(cap.out, NULL, _IOFBF, 1 << 20);
	}
	if (opt_json)
		cap.legacy = calloc((size_t)opt_max_legacy, sizeof(struct call_rec));

	struct ring_buffer *rb = ring_buffer__new(bpf_map__fd(skel->maps.events), on_event, NULL, NULL);
	if (!rb) {
		fprintf(stderr, "failed to create ring buffer\n");
		return 1;
	}
	if (syscall_monitor_bpf__attach(skel)) {
		fprintf(stderr, "failed to attach (raw_syscalls and sched tracepoints)\n");
		return 1;
	}
	uint64_t t_start = now_mono_ns();

	if (cap.out) {
		struct utsname un;
		char boot_id[80], esc[512];
		uname(&un);
		read_first_line("/proc/sys/kernel/random/boot_id", boot_id, sizeof(boot_id));
		fprintf(cap.out, "{\"type\":\"meta\",\"schema\":\"%s\",\"tool\":\"syscall_monitor\","
				 "\"tool_commit\":\"%s\",\"arch\":\"%s\",\"kernel\":\"%s\",\"boot_id\":\"%s\","
				 "\"clock\":\"CLOCK_MONOTONIC\",\"start_ns\":%llu,\"target_tgid\":%u,"
				 "\"follow_children\":%s,\"page_size\":%ld",
			SCHEMA, EBPF_SYSCALL_COMMIT, SC_ARCH_NAME, un.release, boot_id,
			(unsigned long long)t_start, opt_pid, opt_follow ? "true" : "false", sysconf(_SC_PAGESIZE));
		if (opt_label) {
			json_escape(esc, sizeof(esc), opt_label, 255);
			fprintf(cap.out, ",\"label\":\"%s\"", esc);
		}
		if (opt_exec) {
			fprintf(cap.out, ",\"command\":[");
			for (char **a = opt_exec; *a; a++) {
				json_escape(esc, sizeof(esc), *a, 511);
				fprintf(cap.out, "%s\"%s\"", a == opt_exec ? "" : ",", esc);
			}
			fprintf(cap.out, "]");
		}
		fprintf(cap.out, "}\n");
		if (opt_pid && !opt_exec)
			emit_inherited(opt_pid);
		fflush(cap.out);
	}

	signal(SIGINT, on_sig);
	signal(SIGTERM, on_sig);
	/* the readiness line a wrapper waits for before releasing its workload;
	 * printed under --quiet as well */
	fprintf(stderr, "attached%s%u; recording%s\n", opt_pid ? " to tgid " : "", opt_pid,
		cap.out ? " to JSON lines" : "");
	fflush(stderr);
	if (opt_exec) {
		/* probes are attached: release the workload */
		if (write(gate[1], "g", 1) != 1)
			perror("gate");
		close(gate[1]);
	}

	uint64_t deadline = opt_duration > 0 ? t_start + (uint64_t)opt_duration * 1000000000ULL : 0;
	int child_status = -1;
	bool child_done = false;
	uint64_t drain_until = 0;
	while (!stop_flag) {
		int err = ring_buffer__poll(rb, 100);
		if (err < 0 && err != -EINTR)
			break;
		if (cap.out)
			fflush(cap.out);
		uint64_t now = now_mono_ns();
		if (deadline && now >= deadline)
			break;
		if (opt_exec && !child_done) {
			int st;
			pid_t w = waitpid(child, &st, WNOHANG);
			if (w == child) {
				child_done = true;
				child_status = st;
				drain_until = now + 500000000ULL;   /* half a second for late completions */
			}
		}
		if (child_done && now >= drain_until)
			break;
	}
	ring_buffer__consume(rb);
	uint64_t t_end = now_mono_ns();

	/* loss counters from the kernel */
	uint64_t cnt[SC_CNT_MAX] = {0};
	int cfd = bpf_map__fd(skel->maps.counters);
	for (uint32_t i = 0; i < SC_CNT_MAX; i++)
		bpf_map_lookup_elem(cfd, &i, &cnt[i]);

	if (cap.out) {
		fprintf(cap.out, "{\"type\":\"loss\",\"end_ns\":%llu,\"records\":%llu,"
				 "\"ringbuf_drops\":%llu,\"join_miss\":%llu,\"stash_fail\":%llu,"
				 "\"iov_truncated\":%llu,\"filtered_calls\":%llu,\"legacy_truncated\":%d",
			(unsigned long long)t_end, (unsigned long long)cap.records,
			(unsigned long long)cnt[SC_CNT_RINGBUF_DROP], (unsigned long long)cnt[SC_CNT_JOIN_MISS],
			(unsigned long long)cnt[SC_CNT_STASH_FAIL], (unsigned long long)cnt[SC_CNT_IOV_TRUNC],
			(unsigned long long)cnt[SC_CNT_FILTERED], cap.legacy_dropped);
		if (opt_exec && child_done)
			fprintf(cap.out, ",\"command_exit\":%d",
				WIFEXITED(child_status) ? WEXITSTATUS(child_status) : -WTERMSIG(child_status));
		fprintf(cap.out, "}\n");
		fclose(cap.out);
	}
	if (opt_json)
		export_legacy(opt_json, (double)(t_end - t_start) / 1e9);

	if (!opt_quiet) {
		fprintf(stderr, "records %llu, requested %llu B, returned %llu B, %.3f s\n",
			(unsigned long long)cap.records, (unsigned long long)cap.bytes_requested,
			(unsigned long long)cap.bytes_returned, (double)(t_end - t_start) / 1e9);
		fprintf(stderr, "loss: ringbuf_drops %llu, join_miss %llu, stash_fail %llu, iov_truncated %llu\n",
			(unsigned long long)cnt[SC_CNT_RINGBUF_DROP], (unsigned long long)cnt[SC_CNT_JOIN_MISS],
			(unsigned long long)cnt[SC_CNT_STASH_FAIL], (unsigned long long)cnt[SC_CNT_IOV_TRUNC]);
		for (int nr = 0; nr < 512; nr++)
			if (cap.per_nr_count[nr])
				fprintf(stderr, "  %-16s %10llu calls %14llu B\n", sc_name(nr),
					(unsigned long long)cap.per_nr_count[nr],
					(unsigned long long)cap.per_nr_bytes[nr]);
	}

	ring_buffer__free(rb);
	syscall_monitor_bpf__destroy(skel);
	free(cap.legacy);
	if (opt_exec && !child_done) {
		kill(child, SIGTERM);
		waitpid(child, &child_status, 0);
	}
	if (opt_exec && WIFEXITED(child_status))
		return WEXITSTATUS(child_status);
	return (cnt[SC_CNT_RINGBUF_DROP] || cnt[SC_CNT_STASH_FAIL]) ? 3 : 0;
}
