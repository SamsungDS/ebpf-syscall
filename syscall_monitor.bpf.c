//go:build ignore
// SPDX-License-Identifier: GPL-2.0
/*
 * syscall_monitor.bpf.c -- one joined record per file-related system call.
 *
 * Every tracked call is stashed at raw_syscalls/sys_enter, keyed by the
 * calling thread, with its arguments, the identity of the file behind
 * its descriptor (device, inode, type, position, flags at entry) and
 * any path argument.  raw_syscalls/sys_exit joins the stash with the
 * result and emits the record.  The record therefore carries what the
 * application asked for and what the kernel returned, in one line, and
 * no post-processing has to pair entry and exit events.
 *
 * Filtering: when target_tgid is set, only that thread group and (with
 * follow_children) the thread groups it forks are recorded.  The
 * tracer's own thread group is always excluded, since it writes the
 * capture with write(2).
 *
 * Loss accounting: every ring buffer reservation failure, join miss,
 * full inflight map and truncated iovec sum is counted; the loader
 * writes the counters as the capture's trailer.
 */
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>
#include "syscall_table.h"

#ifndef memcpy
#define memcpy(dst, src, n) __builtin_memcpy((dst), (src), (n))
#endif

#define MAX_INFLIGHT 16384
#define MAX_TRACKED 4096
#define MAX_IOV 32

#define S_IFMT 00170000
#define S_IFSOCK 0140000
#define S_IFLNK 0120000
#define S_IFREG 0100000
#define S_IFBLK 0060000
#define S_IFDIR 0040000
#define S_IFCHR 0020000
#define S_IFIFO 0010000

#define CLONE_THREAD 0x00010000

volatile const unsigned int target_tgid = 0;   /* 0 = every thread group */
volatile const unsigned int self_tgid = 0;     /* the loader; never recorded */
volatile const bool follow_children = true;

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, MAX_INFLIGHT);
	__type(key, u64);              /* pid_tgid of the calling thread */
	__type(value, struct call_rec);
} inflight SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, MAX_TRACKED);
	__type(key, u32);              /* tgid */
	__type(value, u8);
} tracked SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 1);
	__type(key, u32);
	__type(value, struct call_rec);
} scratch SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, SC_CNT_MAX);
	__type(key, u32);
	__type(value, u64);
} counters SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 64 * 1024 * 1024);
} events SEC(".maps");

static __always_inline void count(u32 idx)
{
	u64 *v = bpf_map_lookup_elem(&counters, &idx);
	if (v)
		__sync_fetch_and_add(v, 1);
}

static __always_inline bool is_tracked(u32 tgid)
{
	if (tgid == self_tgid)
		return false;
	if (target_tgid == 0)
		return true;
	if (tgid == target_tgid)
		return true;
	return bpf_map_lookup_elem(&tracked, &tgid) != NULL;
}

static __always_inline int kind_of(long nr)
{
	switch (nr) {
#define SC_CASE(name, x86, a64, kind) case SC_##name: return kind;
	SYSCALL_LIST(SC_CASE)
#undef SC_CASE
	default:
		return 0;
	}
}

/* Identity of the file behind fd in the current task: device, inode,
 * type, size, position and open flags at the time of the call. */
static __always_inline void fd_identity(int fd, struct call_rec *r)
{
	struct task_struct *task;
	struct files_struct *files;
	struct fdtable *fdt;
	struct file **farr;
	struct file *f = NULL;
	struct inode *inode;
	unsigned int max_fds, imode;

	if (fd < 0)
		return;
	task = (struct task_struct *)bpf_get_current_task_btf();
	files = BPF_CORE_READ(task, files);
	if (!files)
		return;
	fdt = BPF_CORE_READ(files, fdt);
	if (!fdt)
		return;
	max_fds = BPF_CORE_READ(fdt, max_fds);
	if ((unsigned int)fd >= max_fds)
		return;
	farr = BPF_CORE_READ(fdt, fd);
	if (!farr)
		return;
	if (bpf_probe_read_kernel(&f, sizeof(f), &farr[fd]) < 0 || !f)
		return;
	inode = BPF_CORE_READ(f, f_inode);
	if (!inode)
		return;
	r->ino = BPF_CORE_READ(inode, i_ino);
	r->dev = BPF_CORE_READ(inode, i_sb, s_dev);
	r->isize = BPF_CORE_READ(inode, i_size);
	r->fpos = BPF_CORE_READ(f, f_pos);
	r->fflags = BPF_CORE_READ(f, f_flags);
	imode = BPF_CORE_READ(inode, i_mode);
	switch (imode & S_IFMT) {
	case S_IFREG: r->ftype = SC_FT_REG; break;
	case S_IFDIR: r->ftype = SC_FT_DIR; break;
	case S_IFCHR: r->ftype = SC_FT_CHR; break;
	case S_IFBLK: r->ftype = SC_FT_BLK; break;
	case S_IFIFO: r->ftype = SC_FT_FIFO; break;
	case S_IFSOCK: r->ftype = SC_FT_SOCK; break;
	case S_IFLNK: r->ftype = SC_FT_LNK; break;
	default: r->ftype = SC_FT_OTHER; break;
	}
}

/* A path argument may live in a page the task has not touched yet, and
 * a tracepoint cannot fault it in; the pointer is kept so sys_exit can
 * read the string again after the kernel has used it. */
static __always_inline void read_path(char *dst, const char *user, unsigned long long *keep)
{
	long n = bpf_probe_read_user_str(dst, SC_PATH_MAX, user);
	if (n < 0)
		dst[0] = '\0';
	*keep = (unsigned long long)user;
}

/* Sum the lengths of up to MAX_IOV iovecs; mark truncation beyond that. */
static __always_inline u64 iov_total(const void *iov_user, u32 iovcnt, struct call_rec *r)
{
	u64 total = 0;
	struct iovec iov;
	u32 i;

	for (i = 0; i < MAX_IOV; i++) {
		if (i >= iovcnt)
			break;
		if (bpf_probe_read_user(&iov, sizeof(iov), (const char *)iov_user + i * sizeof(iov)) < 0)
			break;
		total += iov.iov_len;
	}
	if (iovcnt > MAX_IOV) {
		r->iov_truncated = 1;
		count(SC_CNT_IOV_TRUNC);
	}
	return total;
}

SEC("tracepoint/raw_syscalls/sys_enter")
int sc_enter(struct trace_event_raw_sys_enter *ctx)
{
	u64 pid_tgid = bpf_get_current_pid_tgid();
	u32 tgid = pid_tgid >> 32;
	long nr = ctx->id;
	int kind = kind_of(nr);
	struct call_rec *r;
	u32 zero = 0;
	unsigned long a0 = ctx->args[0], a1 = ctx->args[1], a2 = ctx->args[2];
	unsigned long a3 = ctx->args[3], a4 = ctx->args[4], a5 = ctx->args[5];

	if (!kind)
		return 0;
	if (!is_tracked(tgid)) {
		count(SC_CNT_FILTERED);
		return 0;
	}
	r = bpf_map_lookup_elem(&scratch, &zero);
	if (!r)
		return 0;
	__builtin_memset(r, 0, sizeof(*r));
	r->ts_enter = bpf_ktime_get_ns();
	r->tgid = tgid;
	r->tid = (u32)pid_tgid;
	r->nr = (int)nr;
	r->kind = kind;
	r->fd = -1;
	r->fd2 = -1;
	r->offset = -1;
	bpf_get_current_comm(r->comm, sizeof(r->comm));

	switch (kind) {
	case SC_RW:
		r->fd = (int)a0;
		r->count = a2;
		fd_identity(r->fd, r);
		if (nr == SC_pread64 || nr == SC_pwrite64) {
			r->offset = (long long)a3;
			r->offset_known = 1;
		} else if (r->ftype == SC_FT_REG || r->ftype == SC_FT_BLK) {
			r->offset = (long long)r->fpos;
			r->offset_known = 1;
		}
		break;
	case SC_RWV:
		r->fd = (int)a0;
		r->iovcnt = (u32)a2;
		r->count = iov_total((const void *)a1, (u32)a2, r);
		fd_identity(r->fd, r);
		if (nr == SC_preadv || nr == SC_pwritev || nr == SC_preadv2 || nr == SC_pwritev2) {
			/* pos_l/pos_h split on 32-bit; on 64-bit the offset is arg 3 */
			r->offset = (long long)a3;
			r->offset_known = 1;
			if (nr == SC_preadv2 || nr == SC_pwritev2)
				r->flags = (u32)a5;
			if (r->offset == -1 && (r->ftype == SC_FT_REG || r->ftype == SC_FT_BLK)) {
				/* preadv2 with -1 uses and updates the file position */
				r->offset = (long long)r->fpos;
			}
		} else if (r->ftype == SC_FT_REG || r->ftype == SC_FT_BLK) {
			r->offset = (long long)r->fpos;
			r->offset_known = 1;
		}
		break;
	case SC_OPEN:
		if (nr == SC_open) {
			read_path(r->path, (const char *)a0, &r->upath);
			r->flags = (u32)a1;
			r->mode = (u32)a2;
		} else {
			r->fd = (int)a0;
			read_path(r->path, (const char *)a1, &r->upath);
			r->flags = (u32)a2;
			r->mode = (u32)a3;
			fd_identity(r->fd, r);
		}
		break;
	case SC_OPEN2: {
		struct { u64 flags, mode, resolve; } how = {};
		r->fd = (int)a0;
		read_path(r->path, (const char *)a1, &r->upath);
		bpf_probe_read_user(&how, sizeof(how), (const void *)a2);
		r->flags = (u32)how.flags;
		r->mode = (u32)how.mode;
		r->arg = how.resolve;
		fd_identity(r->fd, r);
		break;
	}
	case SC_PATH:
		if (nr == SC_stat || nr == SC_lstat || nr == SC_access ||
		    nr == SC_unlink || nr == SC_mkdir) {
			read_path(r->path, (const char *)a0, &r->upath);
			r->mode = (u32)a1;
		} else if (nr == SC_statx) {
			r->fd = (int)a0;
			read_path(r->path, (const char *)a1, &r->upath);
			r->flags = (u32)a2;
			r->mode = (u32)a3;       /* mask */
			fd_identity(r->fd, r);
		} else if (nr == SC_newfstatat) {
			r->fd = (int)a0;
			read_path(r->path, (const char *)a1, &r->upath);
			r->flags = (u32)a3;
			fd_identity(r->fd, r);
		} else if (nr == SC_unlinkat || nr == SC_mkdirat) {
			r->fd = (int)a0;
			read_path(r->path, (const char *)a1, &r->upath);
			r->flags = (u32)a2;      /* AT_REMOVEDIR or mode */
			fd_identity(r->fd, r);
		} else { /* faccessat, faccessat2 */
			r->fd = (int)a0;
			read_path(r->path, (const char *)a1, &r->upath);
			r->mode = (u32)a2;
			r->flags = (u32)a3;
			fd_identity(r->fd, r);
		}
		break;
	case SC_PATH2:
		if (nr == SC_rename) {
			read_path(r->path, (const char *)a0, &r->upath);
			read_path(r->path2, (const char *)a1, &r->upath2);
		} else {
			r->fd = (int)a0;
			read_path(r->path, (const char *)a1, &r->upath);
			r->fd2 = (int)a2;
			read_path(r->path2, (const char *)a3, &r->upath2);
			if (nr == SC_renameat2)
				r->flags = (u32)a4;
		}
		break;
	case SC_FD:
		r->fd = (int)a0;
		fd_identity(r->fd, r);
		if (nr == SC_lseek) {
			r->offset = (long long)a1;
			r->offset_known = 1;
			r->flags = (u32)a2;      /* whence */
		} else if (nr == SC_dup2 || nr == SC_dup3) {
			r->fd2 = (int)a1;
			r->flags = (nr == SC_dup3) ? (u32)a2 : 0;
		} else if (nr == SC_fcntl) {
			r->flags = (u32)a1;      /* cmd */
			r->arg = a2;
		} else if (nr == SC_ftruncate) {
			r->count = a1;
		} else if (nr == SC_fallocate) {
			r->arg = a1;             /* mode */
			r->offset = (long long)a2;
			r->offset_known = 1;
			r->count = a3;
		} else if (nr == SC_readahead) {
			r->offset = (long long)a1;
			r->offset_known = 1;
			r->count = a2;
		} else if (nr == SC_fadvise64) {
			r->offset = (long long)a1;
			r->offset_known = 1;
			r->count = a2;
			r->flags = (u32)a3;      /* advice */
		} else if (nr == SC_getdents64) {
			r->count = a2;
		} else if (nr == SC_close_range) {
			r->fd2 = (int)a1;
			r->flags = (u32)a2;
		}
		break;
	case SC_MAP:
		r->addr = a0;
		r->count = a1;
		r->mode = (u32)a2;           /* prot */
		r->flags = (u32)a3;
		r->fd = (int)a4;
		r->offset = (long long)a5;
		r->offset_known = 1;
		if (r->fd >= 0)
			fd_identity(r->fd, r);
		break;
	case SC_MEM:
		r->addr = a0;
		r->count = a1;
		if (nr != SC_munmap)
			r->flags = (u32)a2;      /* advice or msync flags */
		break;
	case SC_PROC:
		if (nr == SC_clone) {
			r->flags = (u32)a0;
			r->arg = a0;
		} else if (nr == SC_clone3) {
			u64 cflags = 0;
			bpf_probe_read_user(&cflags, sizeof(cflags), (const void *)a0);
			r->flags = (u32)cflags;
			r->arg = cflags;
		} else if (nr == SC_execve) {
			read_path(r->path, (const char *)a0, &r->upath);
		} else if (nr == SC_execveat) {
			r->fd = (int)a0;
			read_path(r->path, (const char *)a1, &r->upath);
			r->flags = (u32)a4;
			fd_identity(r->fd, r);
		}
		break;
	case SC_OPAQUE:
		r->fd = (int)a0;
		fd_identity(r->fd, r);
		if (nr == SC_io_uring_enter) {
			r->count = a1;           /* to_submit */
			r->arg = a2;             /* min_complete */
			r->flags = (u32)a3;
		} else if (nr == SC_sendfile) {
			r->fd2 = (int)a1;
			r->count = a3;
		} else if (nr == SC_splice) {
			r->fd2 = (int)a2;
			r->count = a4;
			r->flags = (u32)a5;
		} else if (nr == SC_copy_file_range) {
			r->fd2 = (int)a2;
			r->count = a4;
			r->flags = (u32)a5;
		}
		break;
	}

	if (bpf_map_update_elem(&inflight, &pid_tgid, r, BPF_ANY) < 0)
		count(SC_CNT_STASH_FAIL);
	return 0;
}

SEC("tracepoint/raw_syscalls/sys_exit")
int sc_exit(struct trace_event_raw_sys_exit *ctx)
{
	u64 pid_tgid = bpf_get_current_pid_tgid();
	u32 tgid = pid_tgid >> 32;
	long nr = ctx->id;
	struct call_rec *r, *out;

	if (!kind_of(nr))
		return 0;
	if (!is_tracked(tgid))
		return 0;
	r = bpf_map_lookup_elem(&inflight, &pid_tgid);
	if (!r || r->nr != (int)nr) {
		/* A child returns from clone in a thread that never entered it,
		 * and a call entered before attach has no stash: neither is a
		 * loss of a tracked call. */
		if (!(kind_of(nr) == SC_PROC && ctx->ret == 0))
			count(SC_CNT_JOIN_MISS);
		if (r)
			bpf_map_delete_elem(&inflight, &pid_tgid);
		return 0;
	}
	out = bpf_ringbuf_reserve(&events, sizeof(*out), 0);
	if (!out) {
		count(SC_CNT_RINGBUF_DROP);
		bpf_map_delete_elem(&inflight, &pid_tgid);
		return 0;
	}
	memcpy(out, r, sizeof(*out));
	if (out->upath && out->path[0] == '\0')
		read_path(out->path, (const char *)out->upath, &out->upath);
	if (out->upath2 && out->path2[0] == '\0')
		read_path(out->path2, (const char *)out->upath2, &out->upath2);
	out->ts_exit = bpf_ktime_get_ns();
	out->ret = ctx->ret;
	if (out->kind == SC_MAP)
		out->addr = (unsigned long long)ctx->ret;  /* mapping address replaces the hint */
	bpf_ringbuf_submit(out, 0);
	count(SC_CNT_RECORDS);
	bpf_map_delete_elem(&inflight, &pid_tgid);
	return 0;
}

/* Follow forked thread groups of the tracked set. */
SEC("tracepoint/sched/sched_process_fork")
int sc_fork(struct trace_event_raw_sched_process_fork *ctx)
{
	u32 parent_tgid = bpf_get_current_pid_tgid() >> 32;
	u32 child = (u32)ctx->child_pid;
	u8 one = 1;

	if (!follow_children || target_tgid == 0)
		return 0;
	if (!is_tracked(parent_tgid))
		return 0;
	bpf_map_update_elem(&tracked, &child, &one, BPF_ANY);
	return 0;
}

SEC("tracepoint/sched/sched_process_exit")
int sc_exit_group(struct trace_event_raw_sched_process_template *ctx)
{
	u64 pid_tgid = bpf_get_current_pid_tgid();
	u32 tgid = pid_tgid >> 32;
	u32 tid = (u32)pid_tgid;

	/* drop a stale stash of an exiting thread; forget an exited group */
	bpf_map_delete_elem(&inflight, &pid_tgid);
	if (tid == tgid && target_tgid != 0)
		bpf_map_delete_elem(&tracked, &tgid);
	return 0;
}

char _license[] SEC("license") = "GPL";
