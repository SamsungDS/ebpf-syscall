// SPDX-License-Identifier: GPL-2.0
/*
 * syscall_replayer -- re-issue the file system calls of a syscall_monitor
 * capture (schema syscall-capture-v2, one JSON object per line).
 *
 *   ./syscall_replayer cap.jsonl --map /data/models=/mnt/scratch/models
 *   ./syscall_replayer cap.jsonl --dry-run
 *   ./syscall_replayer cap.jsonl --paced --summary replay.json
 *
 * Each captured thread group gets a worker; records of one thread group
 * replay in capture order, different thread groups run concurrently
 * (--serial collapses everything onto one worker, --paced follows the
 * captured timestamps).  Descriptor numbers are mapped from the capture
 * to the replay per thread group; a clone without CLONE_FILES copies the
 * parent's table, with CLONE_FILES shares it, and a successful execve
 * closes the close-on-exec entries.  Addresses returned by mmap are
 * mapped the same way for munmap and madvise.
 *
 * Replay is read-only unless --allow-writes is given: opens are
 * downgraded to O_RDONLY, and write, truncate, allocate, unlink, rename
 * and mkdir records are counted as skipped.  Paths are rewritten by
 * --root and --map before anything is opened, so a capture can be
 * replayed against a copy of its tree.
 *
 * What is verified: a read-family call must return the captured byte
 * count; an open, stat, lseek and getdents call must succeed where the
 * capture succeeded (and fail where it failed).  Replay does not
 * reproduce page faults of memory mappings (no fault records exist in
 * this capture), io_uring submissions, splice or sendfile; they are
 * counted as unsupported.
 */
#define _GNU_SOURCE
#include <cjson/cJSON.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <pthread.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <time.h>
#include <unistd.h>
#include "syscall_table.h"

#define MAX_WORKERS 256
#define MAX_FDS 65536
#define MAX_MAPS 65536
#define QUEUE_SIZE 8192
#define MAX_PATHMAPS 32

#ifndef F_DUPFD_CLOEXEC
#define F_DUPFD_CLOEXEC 1030
#endif
#ifndef CLONE_FILES
#define CLONE_FILES 0x00000400
#endif
#ifndef CLONE_THREAD
#define CLONE_THREAD 0x00010000
#endif

/* ---- options ---------------------------------------------------------- */
static bool opt_paced, opt_serial, opt_dry, opt_allow_writes, opt_verbose;
static const char *opt_summary;
static const char *opt_root;
static struct { const char *from; size_t from_len; const char *to; } pathmaps[MAX_PATHMAPS];
static int n_pathmaps;

/* ---- one capture record ------------------------------------------------ */
struct rec {
	uint64_t seq, ts_enter, ts_exit;
	uint32_t tgid, tid;
	int nr, kind;
	int fd, fd2;
	int64_t count, offset;
	bool offset_known;
	uint32_t flags, mode, iovcnt;
	uint64_t addr, arg;
	int64_t ret;
	int ftype;
	char name[32];
	char path[PATH_MAX];
	char path2[PATH_MAX];
	char path_resolved[PATH_MAX];
	char cwd[PATH_MAX];
};

/* ---- per thread group state ------------------------------------------- */
struct fdtab {
	int *fds;             /* captured fd -> replay fd, -1 when unmapped */
	unsigned char *cloexec;
	int refs;
	pthread_mutex_t lock;
};

struct maptab {
	struct { uint64_t cap; void *rep; size_t len; } *e;
	int n;
	pthread_mutex_t lock;
};

struct queue {
	struct rec *items;
	int head, tail, count, shutdown;
	pthread_mutex_t lock;
	pthread_cond_t not_empty, not_full;
};

struct counters {
	uint64_t total, ok, mismatch, failed, skipped_fd, skipped_write, unsupported;
	uint64_t bytes_read, bytes_expected;
	uint64_t per_nr[512];
};

struct worker {
	uint32_t tgid;
	pthread_t thread;
	struct queue q;
	struct fdtab *fdt;
	struct maptab maps;
	struct counters c;
	/* fd table inheritance: set by the parent's worker when it replays the clone */
	pthread_mutex_t inherit_lock;
	pthread_cond_t inherit_cv;
	int inherit_pending;      /* 1 while a clone record naming this tgid is unreplayed */
	bool started;
};

static struct worker workers[MAX_WORKERS];
static int n_workers;
static pthread_mutex_t workers_lock = PTHREAD_MUTEX_INITIALIZER;
static uint64_t capture_start_ns, replay_start_ns;

static uint64_t now_ns(void)
{
	struct timespec ts;
	clock_gettime(CLOCK_MONOTONIC, &ts);
	return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

/* ---- fd tables --------------------------------------------------------- */
static struct fdtab *fdtab_new(void)
{
	struct fdtab *t = calloc(1, sizeof(*t));
	t->fds = malloc(sizeof(int) * MAX_FDS);
	t->cloexec = calloc(MAX_FDS, 1);
	for (int i = 0; i < MAX_FDS; i++)
		t->fds[i] = -1;
	t->refs = 1;
	pthread_mutex_init(&t->lock, NULL);
	return t;
}

static struct fdtab *fdtab_copy(struct fdtab *src)
{
	struct fdtab *t = fdtab_new();
	pthread_mutex_lock(&src->lock);
	for (int i = 0; i < MAX_FDS; i++) {
		if (src->fds[i] >= 0) {
			t->fds[i] = dup(src->fds[i]);
			t->cloexec[i] = src->cloexec[i];
		}
	}
	pthread_mutex_unlock(&src->lock);
	return t;
}

static int fd_get(struct fdtab *t, int cap)
{
	if (cap < 0 || cap >= MAX_FDS)
		return -1;
	pthread_mutex_lock(&t->lock);
	int r = t->fds[cap];
	pthread_mutex_unlock(&t->lock);
	return r;
}

static void fd_set_entry(struct fdtab *t, int cap, int rep, bool cloexec)
{
	if (cap < 0 || cap >= MAX_FDS)
		return;
	pthread_mutex_lock(&t->lock);
	if (t->fds[cap] >= 0 && t->fds[cap] != rep)
		close(t->fds[cap]);
	t->fds[cap] = rep;
	t->cloexec[cap] = cloexec;
	pthread_mutex_unlock(&t->lock);
}

static int fd_close(struct fdtab *t, int cap)
{
	if (cap < 0 || cap >= MAX_FDS)
		return -1;
	pthread_mutex_lock(&t->lock);
	int r = -1;
	if (t->fds[cap] >= 0) {
		r = close(t->fds[cap]);
		t->fds[cap] = -1;
		t->cloexec[cap] = 0;
	}
	pthread_mutex_unlock(&t->lock);
	return r;
}

static void fd_close_on_exec(struct fdtab *t)
{
	pthread_mutex_lock(&t->lock);
	for (int i = 0; i < MAX_FDS; i++)
		if (t->fds[i] >= 0 && t->cloexec[i]) {
			close(t->fds[i]);
			t->fds[i] = -1;
			t->cloexec[i] = 0;
		}
	pthread_mutex_unlock(&t->lock);
}

/* ---- mmap address table ----------------------------------------------- */
static void map_set(struct maptab *m, uint64_t cap, void *rep, size_t len)
{
	pthread_mutex_lock(&m->lock);
	if (!m->e)
		m->e = calloc(MAX_MAPS, sizeof(*m->e));
	if (m->n < MAX_MAPS) {
		m->e[m->n].cap = cap;
		m->e[m->n].rep = rep;
		m->e[m->n].len = len;
		m->n++;
	}
	pthread_mutex_unlock(&m->lock);
}

/* find the mapping that contains [cap, cap+len) and return the replay address */
static void *map_translate(struct maptab *m, uint64_t cap, size_t len, int *idx)
{
	void *r = NULL;
	pthread_mutex_lock(&m->lock);
	for (int i = m->n - 1; i >= 0; i--) {
		if (m->e[i].rep && cap >= m->e[i].cap && cap + len <= m->e[i].cap + m->e[i].len) {
			r = (char *)m->e[i].rep + (cap - m->e[i].cap);
			if (idx)
				*idx = i;
			break;
		}
	}
	pthread_mutex_unlock(&m->lock);
	return r;
}

static void map_forget(struct maptab *m, int idx)
{
	pthread_mutex_lock(&m->lock);
	if (idx >= 0 && idx < m->n)
		m->e[idx].rep = NULL;
	pthread_mutex_unlock(&m->lock);
}

/* ---- queues ------------------------------------------------------------ */
static void queue_init(struct queue *q)
{
	memset(q, 0, sizeof(*q));
	q->items = calloc(QUEUE_SIZE, sizeof(struct rec));
	pthread_mutex_init(&q->lock, NULL);
	pthread_cond_init(&q->not_empty, NULL);
	pthread_cond_init(&q->not_full, NULL);
}

static void queue_push(struct queue *q, const struct rec *r)
{
	pthread_mutex_lock(&q->lock);
	while (q->count == QUEUE_SIZE && !q->shutdown)
		pthread_cond_wait(&q->not_full, &q->lock);
	if (!q->shutdown) {
		q->items[q->tail] = *r;
		q->tail = (q->tail + 1) % QUEUE_SIZE;
		q->count++;
		pthread_cond_signal(&q->not_empty);
	}
	pthread_mutex_unlock(&q->lock);
}

static int queue_pop(struct queue *q, struct rec *r)
{
	pthread_mutex_lock(&q->lock);
	while (q->count == 0 && !q->shutdown)
		pthread_cond_wait(&q->not_empty, &q->lock);
	if (q->count == 0) {
		pthread_mutex_unlock(&q->lock);
		return -1;
	}
	*r = q->items[q->head];
	q->head = (q->head + 1) % QUEUE_SIZE;
	q->count--;
	pthread_cond_signal(&q->not_full);
	pthread_mutex_unlock(&q->lock);
	return 0;
}

static void queue_shutdown(struct queue *q)
{
	pthread_mutex_lock(&q->lock);
	q->shutdown = 1;
	pthread_cond_broadcast(&q->not_empty);
	pthread_cond_broadcast(&q->not_full);
	pthread_mutex_unlock(&q->lock);
}

/* ---- path rewriting ---------------------------------------------------- */
static void rewrite_path(const char *in, char *out, size_t n)
{
	for (int i = 0; i < n_pathmaps; i++) {
		if (!strncmp(in, pathmaps[i].from, pathmaps[i].from_len) &&
		    (in[pathmaps[i].from_len] == '/' || in[pathmaps[i].from_len] == '\0')) {
			snprintf(out, n, "%s%s", pathmaps[i].to, in + pathmaps[i].from_len);
			return;
		}
	}
	if (opt_root && in[0] == '/') {
		snprintf(out, n, "%s%s", opt_root, in);
		return;
	}
	snprintf(out, n, "%s", in);
}

/* The path a record names, absolute where the capture allows it. */
static bool resolve_path(const struct rec *r, const char *path, char *out, size_t n, int *dirfd, struct fdtab *t)
{
	char abs[2 * PATH_MAX];
	*dirfd = AT_FDCWD;
	if (path[0] == '/') {
		rewrite_path(path, out, n);
		return true;
	}
	if (r->fd == AT_FDCWD || r->nr == SC_open || r->nr == SC_stat || r->nr == SC_lstat ||
	    r->nr == SC_access || r->nr == SC_unlink || r->nr == SC_mkdir || r->nr == SC_rename ||
	    r->nr == SC_execve) {
		if (r->cwd[0]) {
			snprintf(abs, sizeof(abs), "%s/%s", r->cwd, path);
			rewrite_path(abs, out, n);
			return true;
		}
		rewrite_path(path, out, n);     /* relative to the replayer's cwd */
		return true;
	}
	/* relative to a captured directory fd */
	int d = fd_get(t, r->fd);
	if (d < 0)
		return false;
	*dirfd = d;
	snprintf(out, n, "%s", path);
	return true;
}

static int open_flags_for_replay(uint32_t flags)
{
	int f = (int)flags;
	if (!opt_allow_writes) {
		f &= ~(O_WRONLY | O_RDWR | O_CREAT | O_TRUNC | O_APPEND | O_EXCL);
		f |= O_RDONLY;
	}
	return f;
}

/* ---- the replay of one record ------------------------------------------ */
enum outcome { OUT_OK, OUT_MISMATCH, OUT_FAILED, OUT_SKIP_FD, OUT_SKIP_WRITE, OUT_UNSUPPORTED };

static enum outcome verify_ret(const struct rec *r, long got)
{
	if (r->ret < 0 && got < 0)
		return OUT_OK;
	if (r->ret >= 0 && got < 0)
		return OUT_FAILED;
	if (r->ret < 0 && got >= 0)
		return OUT_MISMATCH;
	if (r->kind == SC_RW || r->kind == SC_RWV || r->nr == SC_lseek)
		return got == r->ret ? OUT_OK : OUT_MISMATCH;
	return OUT_OK;
}

static bool is_write_call(const struct rec *r)
{
	switch (r->nr) {
	case SC_write: case SC_pwrite64: case SC_writev: case SC_pwritev: case SC_pwritev2:
	case SC_ftruncate: case SC_fallocate: case SC_unlink: case SC_unlinkat:
	case SC_rename: case SC_renameat: case SC_renameat2: case SC_mkdir: case SC_mkdirat:
	case SC_msync:
		return true;
	default:
		return false;
	}
}

static enum outcome replay_one(struct worker *w, const struct rec *r)
{
	struct fdtab *t = w->fdt;
	char path[PATH_MAX], path2[PATH_MAX];
	int dirfd, dirfd2;
	long got = -1;
	int fd;

	if (!opt_allow_writes && is_write_call(r))
		return OUT_SKIP_WRITE;

	switch (r->nr) {
	/* ---- open family ---- */
	case SC_open:
	case SC_openat:
	case SC_openat2: {
		const char *p = r->path_resolved[0] ? r->path_resolved : r->path;
		if (!resolve_path(r, p, path, sizeof(path), &dirfd, t))
			return OUT_SKIP_FD;
		int flags = open_flags_for_replay(r->flags);
		if (r->ret < 0) {
			/* the capture failed (ENOENT probing is common): mirror the failure cheaply */
			got = openat(dirfd, path, flags, r->mode);
			if (got >= 0) {
				close((int)got);
				return OUT_MISMATCH;
			}
			return OUT_OK;
		}
		got = openat(dirfd, path, flags, r->mode);
		if (got < 0)
			return OUT_FAILED;
		fd_set_entry(t, (int)r->ret, (int)got, (r->flags & O_CLOEXEC) != 0);
		return OUT_OK;
	}
	case SC_close:
		if (fd_close(t, r->fd) < 0 && r->ret == 0)
			return OUT_SKIP_FD;
		return OUT_OK;
	case SC_close_range:
		for (int i = r->fd; i <= r->fd2 && i < MAX_FDS; i++)
			fd_close(t, i);
		return OUT_OK;
	case SC_dup:
		fd = fd_get(t, r->fd);
		if (fd < 0)
			return OUT_SKIP_FD;
		got = dup(fd);
		if (got < 0)
			return OUT_FAILED;
		if (r->ret >= 0)
			fd_set_entry(t, (int)r->ret, (int)got, false);
		else
			close((int)got);
		return OUT_OK;
	case SC_dup2:
	case SC_dup3:
		fd = fd_get(t, r->fd);
		if (fd < 0)
			return OUT_SKIP_FD;
		got = dup(fd);
		if (got < 0)
			return OUT_FAILED;
		if (r->ret >= 0)
			fd_set_entry(t, r->fd2, (int)got, (r->flags & O_CLOEXEC) != 0);
		else
			close((int)got);
		return OUT_OK;
	case SC_fcntl:
		fd = fd_get(t, r->fd);
		if (fd < 0)
			return OUT_SKIP_FD;
		if (r->flags == F_DUPFD || r->flags == F_DUPFD_CLOEXEC) {
			got = fcntl(fd, (int)r->flags, 0);
			if (got < 0)
				return OUT_FAILED;
			if (r->ret >= 0)
				fd_set_entry(t, (int)r->ret, (int)got, r->flags == F_DUPFD_CLOEXEC);
			else
				close((int)got);
			return OUT_OK;
		}
		if (r->flags == F_SETFD) {
			pthread_mutex_lock(&t->lock);
			t->cloexec[r->fd] = (r->arg & FD_CLOEXEC) != 0;
			pthread_mutex_unlock(&t->lock);
			return OUT_OK;
		}
		if (r->flags == F_SETFL) {
			int fl = (int)r->arg;
			if (!opt_allow_writes)
				fl &= ~(O_APPEND);
			got = fcntl(fd, F_SETFL, fl);
			return got < 0 ? OUT_FAILED : OUT_OK;
		}
		return OUT_OK;   /* F_GETFL, F_GETFD, locks: nothing to reproduce */
	case SC_lseek:
		fd = fd_get(t, r->fd);
		if (fd < 0)
			return OUT_SKIP_FD;
		got = lseek(fd, (off_t)r->offset, (int)r->flags);
		return verify_ret(r, got);
	/* ---- read family ---- */
	case SC_read:
	case SC_pread64:
	case SC_readv:
	case SC_preadv:
	case SC_preadv2: {
		fd = fd_get(t, r->fd);
		if (fd < 0)
			return OUT_SKIP_FD;
		size_t n = r->count > 0 ? (size_t)r->count : 0;
		void *buf = NULL;
		if (n && posix_memalign(&buf, 4096, n))
			return OUT_FAILED;
		if (r->nr == SC_read)
			got = read(fd, buf, n);
		else if (r->nr == SC_pread64)
			got = pread(fd, buf, n, (off_t)r->offset);
		else {
			struct iovec iov = { buf, n };
			if (r->nr == SC_readv)
				got = readv(fd, &iov, 1);
			else
				got = preadv(fd, &iov, 1, (off_t)r->offset);
		}
		free(buf);
		if (got > 0)
			w->c.bytes_read += (uint64_t)got;
		if (r->ret > 0)
			w->c.bytes_expected += (uint64_t)r->ret;
		return verify_ret(r, got);
	}
	case SC_write:
	case SC_pwrite64:
	case SC_writev:
	case SC_pwritev:
	case SC_pwritev2: {
		fd = fd_get(t, r->fd);
		if (fd < 0)
			return OUT_SKIP_FD;
		size_t n = r->count > 0 ? (size_t)r->count : 0;
		void *buf = NULL;
		if (n && posix_memalign(&buf, 4096, n))
			return OUT_FAILED;
		if (buf)
			memset(buf, 0, n);
		if (r->nr == SC_write)
			got = write(fd, buf, n);
		else if (r->nr == SC_pwrite64)
			got = pwrite(fd, buf, n, (off_t)r->offset);
		else {
			struct iovec iov = { buf, n };
			if (r->nr == SC_writev)
				got = writev(fd, &iov, 1);
			else
				got = pwritev(fd, &iov, 1, (off_t)r->offset);
		}
		free(buf);
		return verify_ret(r, got);
	}
	/* ---- metadata ---- */
	case SC_fstat: {
		struct stat st;
		fd = fd_get(t, r->fd);
		if (fd < 0)
			return OUT_SKIP_FD;
		got = fstat(fd, &st);
		return verify_ret(r, got);
	}
	case SC_stat:
	case SC_lstat:
	case SC_newfstatat:
	case SC_statx:
	case SC_access:
	case SC_faccessat:
	case SC_faccessat2: {
		struct stat st;
		if (!resolve_path(r, r->path, path, sizeof(path), &dirfd, t))
			return OUT_SKIP_FD;
		if (r->nr == SC_access || r->nr == SC_faccessat || r->nr == SC_faccessat2)
			got = faccessat(dirfd, path, (int)r->mode, 0);
		else
			got = fstatat(dirfd, path, &st, r->nr == SC_lstat ? AT_SYMLINK_NOFOLLOW : (int)(r->flags & AT_SYMLINK_NOFOLLOW));
		return verify_ret(r, got);
	}
	case SC_getdents64: {
		fd = fd_get(t, r->fd);
		if (fd < 0)
			return OUT_SKIP_FD;
		size_t n = r->count > 0 ? (size_t)r->count : 4096;
		void *buf = malloc(n);
		got = syscall(SYS_getdents64, fd, buf, n);
		free(buf);
		return (got < 0) == (r->ret < 0) ? OUT_OK : OUT_MISMATCH;
	}
	/* ---- cache and allocation hints ---- */
	case SC_fadvise64:
		fd = fd_get(t, r->fd);
		if (fd < 0)
			return OUT_SKIP_FD;
		got = posix_fadvise(fd, (off_t)r->offset, (off_t)r->count, (int)r->flags) == 0 ? 0 : -1;
		return verify_ret(r, got);
	case SC_readahead:
		fd = fd_get(t, r->fd);
		if (fd < 0)
			return OUT_SKIP_FD;
		got = readahead(fd, (off64_t)r->offset, (size_t)r->count);
		return verify_ret(r, got);
	case SC_fsync:
	case SC_fdatasync:
		fd = fd_get(t, r->fd);
		if (fd < 0)
			return OUT_SKIP_FD;
		got = r->nr == SC_fsync ? fsync(fd) : fdatasync(fd);
		return verify_ret(r, got);
	case SC_ftruncate:
		fd = fd_get(t, r->fd);
		if (fd < 0)
			return OUT_SKIP_FD;
		got = ftruncate(fd, (off_t)r->count);
		return verify_ret(r, got);
	case SC_fallocate:
		fd = fd_get(t, r->fd);
		if (fd < 0)
			return OUT_SKIP_FD;
		got = fallocate(fd, (int)r->arg, (off_t)r->offset, (off_t)r->count);
		return verify_ret(r, got);
	/* ---- namespace changes (writes) ---- */
	case SC_unlink:
	case SC_unlinkat:
		if (!resolve_path(r, r->path, path, sizeof(path), &dirfd, t))
			return OUT_SKIP_FD;
		got = unlinkat(dirfd, path, r->nr == SC_unlinkat ? (int)r->flags : 0);
		return verify_ret(r, got);
	case SC_mkdir:
	case SC_mkdirat:
		if (!resolve_path(r, r->path, path, sizeof(path), &dirfd, t))
			return OUT_SKIP_FD;
		got = mkdirat(dirfd, path, r->nr == SC_mkdir ? r->mode : r->flags);
		return verify_ret(r, got);
	case SC_rename:
	case SC_renameat:
	case SC_renameat2: {
		struct rec r2 = *r;
		if (!resolve_path(r, r->path, path, sizeof(path), &dirfd, t))
			return OUT_SKIP_FD;
		r2.fd = r->fd2;
		if (!resolve_path(&r2, r->path2, path2, sizeof(path2), &dirfd2, t))
			return OUT_SKIP_FD;
		got = renameat(dirfd, path, dirfd2, path2);
		return verify_ret(r, got);
	}
	/* ---- memory mappings ---- */
	case SC_mmap: {
		int flags = (int)r->flags & ~(MAP_FIXED | MAP_FIXED_NOREPLACE);
		int prot = (int)r->mode;
		fd = -1;
		if (!(flags & MAP_ANONYMOUS)) {
			fd = fd_get(t, r->fd);
			if (fd < 0)
				return OUT_SKIP_FD;
			if (!opt_allow_writes && (flags & MAP_SHARED) && (prot & PROT_WRITE)) {
				flags = (flags & ~MAP_SHARED) | MAP_PRIVATE;
			}
		}
		if (r->ret < 0)
			return OUT_OK;      /* a failed mapping leaves nothing to reproduce */
		void *p = mmap(NULL, (size_t)r->count, prot, flags, fd, (off_t)r->offset);
		if (p == MAP_FAILED)
			return OUT_FAILED;
		map_set(&w->maps, r->addr, p, (size_t)r->count);
		return OUT_OK;
	}
	case SC_munmap: {
		int idx = -1;
		void *p = map_translate(&w->maps, r->addr, (size_t)r->count, &idx);
		if (!p)
			return OUT_SKIP_FD;   /* a mapping made before the capture */
		got = munmap(p, (size_t)r->count);
		if (got == 0)
			map_forget(&w->maps, idx);
		return verify_ret(r, got);
	}
	case SC_madvise: {
		void *p = map_translate(&w->maps, r->addr, (size_t)r->count, NULL);
		if (!p)
			return OUT_SKIP_FD;
		got = madvise(p, (size_t)r->count, (int)r->flags);
		return verify_ret(r, got);
	}
	case SC_msync: {
		void *p = map_translate(&w->maps, r->addr, (size_t)r->count, NULL);
		if (!p)
			return OUT_SKIP_FD;
		got = msync(p, (size_t)r->count, (int)r->flags);
		return verify_ret(r, got);
	}
	/* ---- processes ---- */
	case SC_execve:
	case SC_execveat:
		if (r->ret == 0)
			fd_close_on_exec(t);
		return OUT_OK;
	case SC_clone:
	case SC_clone3:
	case SC_fork:
	case SC_vfork:
		/* handled by the dispatcher (fd table inheritance) */
		return OUT_OK;
	default:
		return OUT_UNSUPPORTED;
	}
}

/* ---- workers ----------------------------------------------------------- */
static struct worker *worker_for(uint32_t tgid)
{
	uint32_t key = opt_serial ? 0 : tgid;
	pthread_mutex_lock(&workers_lock);
	for (int i = 0; i < n_workers; i++)
		if (workers[i].tgid == key) {
			pthread_mutex_unlock(&workers_lock);
			return &workers[i];
		}
	if (n_workers >= MAX_WORKERS) {
		pthread_mutex_unlock(&workers_lock);
		return &workers[0];
	}
	struct worker *w = &workers[n_workers++];
	w->tgid = key;
	queue_init(&w->q);
	w->fdt = fdtab_new();
	pthread_mutex_init(&w->maps.lock, NULL);
	pthread_mutex_init(&w->inherit_lock, NULL);
	pthread_cond_init(&w->inherit_cv, NULL);
	pthread_mutex_unlock(&workers_lock);
	return w;
}

static void inherit_fds(struct worker *parent, const struct rec *r)
{
	if (r->ret <= 0 || (r->arg & CLONE_THREAD) || opt_serial)
		return;
	struct worker *child = worker_for((uint32_t)r->ret);
	if (child == parent)
		return;
	pthread_mutex_lock(&child->inherit_lock);
	if (r->arg & CLONE_FILES) {
		struct fdtab *old = child->fdt;
		child->fdt = parent->fdt;
		parent->fdt->refs++;
		if (old && --old->refs == 0) {
			free(old->fds);
			free(old->cloexec);
			free(old);
		}
	} else {
		struct fdtab *copy = fdtab_copy(parent->fdt);
		struct fdtab *old = child->fdt;
		child->fdt = copy;
		if (old && --old->refs == 0) {
			free(old->fds);
			free(old->cloexec);
			free(old);
		}
	}
	child->inherit_pending = 0;
	pthread_cond_broadcast(&child->inherit_cv);
	pthread_mutex_unlock(&child->inherit_lock);
}

static void wait_inherit(struct worker *w)
{
	pthread_mutex_lock(&w->inherit_lock);
	if (w->inherit_pending) {
		struct timespec dl;
		clock_gettime(CLOCK_REALTIME, &dl);
		dl.tv_sec += 10;
		while (w->inherit_pending)
			if (pthread_cond_timedwait(&w->inherit_cv, &w->inherit_lock, &dl) == ETIMEDOUT) {
				fprintf(stderr, "[replayer] tgid %u: clone record never replayed; continuing with an empty fd table\n", w->tgid);
				w->inherit_pending = 0;
			}
	}
	pthread_mutex_unlock(&w->inherit_lock);
}

static void pace(const struct rec *r)
{
	if (!opt_paced)
		return;
	uint64_t cap_el = r->ts_enter > capture_start_ns ? r->ts_enter - capture_start_ns : 0;
	uint64_t rep_el = now_ns() - replay_start_ns;
	if (cap_el > rep_el) {
		uint64_t s = cap_el - rep_el;
		struct timespec ts = { (time_t)(s / 1000000000ULL), (long)(s % 1000000000ULL) };
		nanosleep(&ts, NULL);
	}
}

static void *worker_main(void *arg)
{
	struct worker *w = arg;
	struct rec r;
	bool first = true;
	while (queue_pop(&w->q, &r) == 0) {
		if (first) {
			wait_inherit(w);
			first = false;
		}
		pace(&r);
		w->c.total++;
		if (r.nr >= 0 && r.nr < 512)
			w->c.per_nr[r.nr]++;
		enum outcome o;
		if (opt_dry)
			o = OUT_OK;
		else
			o = replay_one(w, &r);
		if (!opt_dry && r.kind == SC_PROC && r.nr != SC_execve && r.nr != SC_execveat)
			inherit_fds(w, &r);
		switch (o) {
		case OUT_OK: w->c.ok++; break;
		case OUT_MISMATCH: w->c.mismatch++; break;
		case OUT_FAILED: w->c.failed++; break;
		case OUT_SKIP_FD: w->c.skipped_fd++; break;
		case OUT_SKIP_WRITE: w->c.skipped_write++; break;
		case OUT_UNSUPPORTED: w->c.unsupported++; break;
		}
		if (opt_verbose || o == OUT_MISMATCH || o == OUT_FAILED) {
			static const char *names[] = { "ok", "MISMATCH", "FAILED", "skip-fd", "skip-write", "unsupported" };
			fprintf(stderr, "[replayer] %-11s seq=%llu tgid=%u %-12s fd=%d count=%lld offset=%lld ret=%lld %s%s\n",
				names[o], (unsigned long long)r.seq, r.tgid, r.name, r.fd, (long long)r.count,
				(long long)r.offset, (long long)r.ret, r.path[0] ? "path=" : "", r.path);
		}
	}
	return NULL;
}

/* ---- parsing ----------------------------------------------------------- */
static int64_t jint(cJSON *o, const char *k, int64_t dflt)
{
	cJSON *n = cJSON_GetObjectItemCaseSensitive(o, k);
	return cJSON_IsNumber(n) ? (int64_t)n->valuedouble : dflt;
}

static uint64_t juint(cJSON *o, const char *k)
{
	cJSON *n = cJSON_GetObjectItemCaseSensitive(o, k);
	return cJSON_IsNumber(n) ? (uint64_t)n->valuedouble : 0;
}

static void jstr(cJSON *o, const char *k, char *dst, size_t n)
{
	cJSON *s = cJSON_GetObjectItemCaseSensitive(o, k);
	if (cJSON_IsString(s) && s->valuestring)
		snprintf(dst, n, "%s", s->valuestring);
	else
		dst[0] = '\0';
}

static int kind_of_name(const char *kind)
{
	if (!strcmp(kind, "rw")) return SC_RW;
	if (!strcmp(kind, "rwv")) return SC_RWV;
	if (!strcmp(kind, "open")) return SC_OPEN;
	if (!strcmp(kind, "path")) return SC_PATH;
	if (!strcmp(kind, "path2")) return SC_PATH2;
	if (!strcmp(kind, "fd")) return SC_FD;
	if (!strcmp(kind, "map")) return SC_MAP;
	if (!strcmp(kind, "mem")) return SC_MEM;
	if (!strcmp(kind, "proc")) return SC_PROC;
	return SC_OPAQUE;
}

static int parse_call(cJSON *o, struct rec *r)
{
	char kind[16];
	memset(r, 0, sizeof(*r));
	r->seq = juint(o, "seq");
	r->ts_enter = juint(o, "ts_enter_ns");
	r->ts_exit = juint(o, "ts_exit_ns");
	r->tgid = (uint32_t)juint(o, "tgid");
	r->tid = (uint32_t)juint(o, "tid");
	r->nr = (int)jint(o, "nr", -1);
	jstr(o, "kind", kind, sizeof(kind));
	r->kind = kind_of_name(kind);
	jstr(o, "name", r->name, sizeof(r->name));
	r->fd = (int)jint(o, "fd", -1);
	r->fd2 = (int)jint(o, "fd2", -1);
	r->count = jint(o, "count", 0);
	r->offset = jint(o, "offset", -1);
	r->offset_known = cJSON_IsTrue(cJSON_GetObjectItemCaseSensitive(o, "offset_known"));
	r->flags = (uint32_t)juint(o, "flags");
	r->mode = r->kind == SC_MAP ? (uint32_t)juint(o, "prot") : (uint32_t)juint(o, "mode");
	r->iovcnt = (uint32_t)juint(o, "iovcnt");
	r->addr = juint(o, "addr");
	r->arg = r->kind == SC_PROC ? juint(o, "flags") : juint(o, "arg");
	r->ret = jint(o, "ret", -1);
	jstr(o, "path", r->path, sizeof(r->path));
	jstr(o, "path2", r->path2, sizeof(r->path2));
	jstr(o, "path_resolved", r->path_resolved, sizeof(r->path_resolved));
	jstr(o, "cwd", r->cwd, sizeof(r->cwd));
	return r->nr < 0 ? -1 : 0;
}

/* an inherited descriptor: open it now and map it */
static void open_inherited(cJSON *o)
{
	char path[PATH_MAX], out[PATH_MAX];
	uint32_t tgid = (uint32_t)juint(o, "tgid");
	int fd = (int)jint(o, "fd", -1);
	uint32_t flags = (uint32_t)juint(o, "flags");
	int64_t pos = jint(o, "pos", 0);
	jstr(o, "path", path, sizeof(path));
	if (fd < 0 || !path[0])
		return;
	struct worker *w = worker_for(tgid);
	if (opt_dry)
		return;
	rewrite_path(path, out, sizeof(out));
	int rfd = open(out, open_flags_for_replay(flags & ~O_CREAT & ~O_TRUNC));
	if (rfd < 0) {
		fprintf(stderr, "[replayer] inherited fd %d of tgid %u: cannot open %s: %s\n", fd, tgid, out, strerror(errno));
		return;
	}
	if (pos)
		lseek(rfd, (off_t)pos, SEEK_SET);
	fd_set_entry(w->fdt, fd, rfd, (flags & O_CLOEXEC) != 0);
}

static void usage(const char *a0)
{
	fprintf(stderr,
		"Usage: %s CAPTURE.jsonl [options]\n"
		"  --map FROM=TO     rewrite captured paths under FROM to TO (repeatable)\n"
		"  --root DIR        prefix every absolute captured path with DIR\n"
		"  --allow-writes    replay writes, truncates, allocations, unlinks, renames\n"
		"  --paced           follow the captured timestamps\n"
		"  --serial          one worker for every thread group (capture order)\n"
		"  --per-process     one worker per thread group (default)\n"
		"  --dry-run         parse and count; issue no system call\n"
		"  --summary PATH    write counters as JSON\n"
		"  --verbose         print every replayed record\n", a0);
}

int main(int argc, char **argv)
{
	const char *file = NULL;
	for (int i = 1; i < argc; i++) {
		if (!strcmp(argv[i], "--paced")) opt_paced = true;
		else if (!strcmp(argv[i], "--serial")) opt_serial = true;
		else if (!strcmp(argv[i], "--per-process")) opt_serial = false;
		else if (!strcmp(argv[i], "--dry-run")) opt_dry = true;
		else if (!strcmp(argv[i], "--allow-writes")) opt_allow_writes = true;
		else if (!strcmp(argv[i], "--verbose")) opt_verbose = true;
		else if (!strcmp(argv[i], "--summary") && i + 1 < argc) opt_summary = argv[++i];
		else if (!strcmp(argv[i], "--root") && i + 1 < argc) opt_root = argv[++i];
		else if (!strcmp(argv[i], "--map") && i + 1 < argc) {
			char *eq = strchr(argv[++i], '=');
			if (!eq || n_pathmaps == MAX_PATHMAPS) {
				usage(argv[0]);
				return 2;
			}
			*eq = '\0';
			pathmaps[n_pathmaps].from = argv[i];
			pathmaps[n_pathmaps].from_len = strlen(argv[i]);
			pathmaps[n_pathmaps].to = eq + 1;
			n_pathmaps++;
		} else if (!strcmp(argv[i], "-h") || !strcmp(argv[i], "--help")) {
			usage(argv[0]);
			return 0;
		} else if (argv[i][0] != '-') file = argv[i];
		else {
			usage(argv[0]);
			return 2;
		}
	}
	if (!file) {
		usage(argv[0]);
		return 2;
	}
	FILE *fp = fopen(file, "r");
	if (!fp) {
		fprintf(stderr, "cannot open %s: %s\n", file, strerror(errno));
		return 1;
	}

	char *line = NULL;
	size_t cap = 0;
	ssize_t len;
	uint64_t n_records = 0, n_errors = 0;
	bool have_meta = false, have_loss = false;
	replay_start_ns = now_ns();
	while ((len = getline(&line, &cap, fp)) > 0) {
		if (len < 2 || line[0] != '{')
			continue;
		cJSON *o = cJSON_Parse(line);
		if (!o) {
			n_errors++;
			continue;
		}
		char type[16];
		jstr(o, "type", type, sizeof(type));
		if (!strcmp(type, "meta")) {
			char schema[32];
			jstr(o, "schema", schema, sizeof(schema));
			if (strcmp(schema, "syscall-capture-v2")) {
				fprintf(stderr, "unsupported capture schema '%s'\n", schema);
				cJSON_Delete(o);
				return 1;
			}
			capture_start_ns = juint(o, "start_ns");
			have_meta = true;
		} else if (!strcmp(type, "inherited")) {
			open_inherited(o);
		} else if (!strcmp(type, "call")) {
			struct rec r;
			if (parse_call(o, &r) == 0) {
				n_records++;
				struct worker *w = worker_for(r.tgid);
				if (!w->started) {
					pthread_create(&w->thread, NULL, worker_main, w);
					w->started = true;
				}
				/* a clone naming a new thread group: that group waits for its fd table */
				if (!opt_serial && !opt_dry && r.kind == SC_PROC && r.ret > 0 &&
				    r.nr != SC_execve && r.nr != SC_execveat && !(r.arg & CLONE_THREAD)) {
					struct worker *c = worker_for((uint32_t)r.ret);
					if (c != w && !c->started) {
						pthread_mutex_lock(&c->inherit_lock);
						c->inherit_pending = 1;
						pthread_mutex_unlock(&c->inherit_lock);
					}
				}
				queue_push(&w->q, &r);
			} else {
				n_errors++;
			}
		} else if (!strcmp(type, "loss")) {
			have_loss = true;
			if (juint(o, "ringbuf_drops") || juint(o, "stash_fail"))
				fprintf(stderr, "[replayer] warning: the capture reports loss (ringbuf_drops=%llu stash_fail=%llu)\n",
					(unsigned long long)juint(o, "ringbuf_drops"), (unsigned long long)juint(o, "stash_fail"));
		}
		cJSON_Delete(o);
	}
	free(line);
	fclose(fp);
	if (!have_meta)
		fprintf(stderr, "[replayer] warning: no meta header; is this a syscall-capture-v2 file?\n");
	if (!have_loss)
		fprintf(stderr, "[replayer] warning: no loss trailer; the capture may be truncated\n");

	struct counters tot = {0};
	for (int i = 0; i < n_workers; i++)
		queue_shutdown(&workers[i].q);
	for (int i = 0; i < n_workers; i++) {
		if (!workers[i].started)
			continue;
		pthread_join(workers[i].thread, NULL);
		struct counters *c = &workers[i].c;
		tot.total += c->total;
		tot.ok += c->ok;
		tot.mismatch += c->mismatch;
		tot.failed += c->failed;
		tot.skipped_fd += c->skipped_fd;
		tot.skipped_write += c->skipped_write;
		tot.unsupported += c->unsupported;
		tot.bytes_read += c->bytes_read;
		tot.bytes_expected += c->bytes_expected;
		for (int nr = 0; nr < 512; nr++)
			tot.per_nr[nr] += c->per_nr[nr];
	}
	uint64_t elapsed = now_ns() - replay_start_ns;
	fprintf(stderr, "[replayer] %s%llu records, %d thread groups: ok %llu, mismatch %llu, failed %llu, "
			"skipped (no fd) %llu, skipped (writes) %llu, unsupported %llu, parse errors %llu; "
			"read %llu of %llu expected bytes in %.3f s\n",
		opt_dry ? "dry run: " : "", (unsigned long long)n_records, n_workers, (unsigned long long)tot.ok,
		(unsigned long long)tot.mismatch, (unsigned long long)tot.failed, (unsigned long long)tot.skipped_fd,
		(unsigned long long)tot.skipped_write, (unsigned long long)tot.unsupported,
		(unsigned long long)n_errors, (unsigned long long)tot.bytes_read,
		(unsigned long long)tot.bytes_expected, elapsed / 1e9);

	if (opt_summary) {
		FILE *s = fopen(opt_summary, "w");
		if (s) {
			fprintf(s, "{\"capture\":\"%s\",\"dry_run\":%s,\"paced\":%s,\"serial\":%s,\"allow_writes\":%s,"
				   "\"records\":%llu,\"thread_groups\":%d,\"ok\":%llu,\"mismatch\":%llu,\"failed\":%llu,"
				   "\"skipped_no_fd\":%llu,\"skipped_writes\":%llu,\"unsupported\":%llu,\"parse_errors\":%llu,"
				   "\"bytes_read\":%llu,\"bytes_expected\":%llu,\"elapsed_ns\":%llu,\"per_syscall\":{",
				file, opt_dry ? "true" : "false", opt_paced ? "true" : "false", opt_serial ? "true" : "false",
				opt_allow_writes ? "true" : "false", (unsigned long long)n_records, n_workers,
				(unsigned long long)tot.ok, (unsigned long long)tot.mismatch, (unsigned long long)tot.failed,
				(unsigned long long)tot.skipped_fd, (unsigned long long)tot.skipped_write,
				(unsigned long long)tot.unsupported, (unsigned long long)n_errors,
				(unsigned long long)tot.bytes_read, (unsigned long long)tot.bytes_expected,
				(unsigned long long)elapsed);
			bool first = true;
			for (int nr = 0; nr < 512; nr++) {
				if (!tot.per_nr[nr])
					continue;
				const char *nm = "unknown";
#define SC_NM(name, x86, a64, kind) if (nr == SC_##name) nm = #name;
				SYSCALL_LIST(SC_NM)
#undef SC_NM
				fprintf(s, "%s\"%s\":%llu", first ? "" : ",", nm, (unsigned long long)tot.per_nr[nr]);
				first = false;
			}
			fprintf(s, "}}\n");
			fclose(s);
		}
	}
	return (tot.mismatch || tot.failed || n_errors) ? 1 : 0;
}
