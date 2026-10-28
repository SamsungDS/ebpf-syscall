/* SPDX-License-Identifier: GPL-2.0 */
/*
 * syscall_table.h -- the system calls syscall_monitor records, with their
 * numbers on x86_64 and the generic (arm64) table, and the argument
 * layout the capture stores for each.
 *
 * The same list drives the BPF program (which number to stash at
 * sys_enter and how to read its arguments), the loader (number to name)
 * and the replayer (name to action).  A call missing from this list is
 * not captured; the man page's supported-syscall matrix is generated
 * from the KIND column.
 *
 * KIND tells the capture what the arguments mean:
 *   RW      fd, count, [offset]        read/write family
 *   RWV     fd, iov, iovcnt, [offset]  vectored family (count = sum iov_len)
 *   OPEN    dfd, path, flags, mode     open family (path recorded)
 *   OPEN2   dfd, path, open_how        openat2 (how read from user memory)
 *   PATH    [dfd,] path, flags         stat/access/unlink/mkdir on a path
 *   PATH2   dfd, path, dfd2, path2     rename family (two paths)
 *   FD      fd [, arg, flags]          close/fsync/fstat/dup/fcntl/lseek...
 *   MAP     addr, len, prot, flags, fd, off   mmap
 *   MEM     addr, len [, advice]       munmap/madvise/msync
 *   PROC    flags / path               clone/fork/execve family
 *   OPAQUE  recorded for accounting, not replayable (io_uring_enter, splice)
 *
 * The number columns are the arch's syscall table.  -1 means the call
 * does not exist on that arch.  The arm64 column follows the generic
 * unistd table; it has not been exercised on arm64 hardware.
 */
#ifndef SYSCALL_TABLE_H
#define SYSCALL_TABLE_H

enum sc_kind {
	SC_RW = 1,
	SC_RWV,
	SC_OPEN,
	SC_OPEN2,
	SC_PATH,
	SC_PATH2,
	SC_FD,
	SC_MAP,
	SC_MEM,
	SC_PROC,
	SC_OPAQUE,
};

/*            name            x86_64  arm64  kind      */
#define SYSCALL_LIST(X) \
	X(read,            0,     63,   SC_RW)     \
	X(write,           1,     64,   SC_RW)     \
	X(open,            2,     -1,   SC_OPEN)   \
	X(close,           3,     57,   SC_FD)     \
	X(stat,            4,     -1,   SC_PATH)   \
	X(fstat,           5,     80,   SC_FD)     \
	X(lstat,           6,     -1,   SC_PATH)   \
	X(lseek,           8,     62,   SC_FD)     \
	X(mmap,            9,    222,   SC_MAP)    \
	X(munmap,         11,    215,   SC_MEM)    \
	X(pread64,        17,     67,   SC_RW)     \
	X(pwrite64,       18,     68,   SC_RW)     \
	X(readv,          19,     65,   SC_RWV)    \
	X(writev,         20,     66,   SC_RWV)    \
	X(access,         21,     -1,   SC_PATH)   \
	X(madvise,        28,    233,   SC_MEM)    \
	X(msync,          26,    227,   SC_MEM)    \
	X(dup,            32,     23,   SC_FD)     \
	X(dup2,           33,     -1,   SC_FD)     \
	X(sendfile,       40,     71,   SC_OPAQUE) \
	X(clone,          56,    220,   SC_PROC)   \
	X(fork,           57,     -1,   SC_PROC)   \
	X(vfork,          58,     -1,   SC_PROC)   \
	X(execve,         59,    221,   SC_PROC)   \
	X(fcntl,          72,     25,   SC_FD)     \
	X(fsync,          74,     82,   SC_FD)     \
	X(fdatasync,      75,     83,   SC_FD)     \
	X(ftruncate,      77,     46,   SC_FD)     \
	X(rename,         82,     -1,   SC_PATH2)  \
	X(mkdir,          83,     -1,   SC_PATH)   \
	X(unlink,         87,     -1,   SC_PATH)   \
	X(readahead,     187,    213,   SC_FD)     \
	X(getdents64,    217,     61,   SC_FD)     \
	X(fadvise64,     221,    223,   SC_FD)     \
	X(openat,        257,     56,   SC_OPEN)   \
	X(mkdirat,       258,     34,   SC_PATH)   \
	X(newfstatat,    262,     79,   SC_PATH)   \
	X(unlinkat,      263,     35,   SC_PATH)   \
	X(renameat,      264,     38,   SC_PATH2)  \
	X(faccessat,     269,     48,   SC_PATH)   \
	X(splice,        275,     76,   SC_OPAQUE) \
	X(fallocate,     285,     47,   SC_FD)     \
	X(dup3,          292,     24,   SC_FD)     \
	X(preadv,        295,     69,   SC_RWV)    \
	X(pwritev,       296,     70,   SC_RWV)    \
	X(renameat2,     316,    276,   SC_PATH2)  \
	X(execveat,      322,    281,   SC_PROC)   \
	X(copy_file_range, 326,  285,   SC_OPAQUE) \
	X(preadv2,       327,    286,   SC_RWV)    \
	X(pwritev2,      328,    287,   SC_RWV)    \
	X(statx,         332,    291,   SC_PATH)   \
	X(io_uring_enter, 426,   426,   SC_OPAQUE) \
	X(clone3,        435,    435,   SC_PROC)   \
	X(close_range,   436,    436,   SC_FD)     \
	X(openat2,       437,    437,   SC_OPEN2)  \
	X(faccessat2,    439,    439,   SC_PATH)

#if defined(__TARGET_ARCH_x86) || defined(__x86_64__)
#define SC_NR(name, x86, a64, kind) SC_##name = x86,
#define SC_ARCH_NAME "x86_64"
#elif defined(__TARGET_ARCH_arm64) || defined(__aarch64__)
#define SC_NR(name, x86, a64, kind) SC_##name = a64,
#define SC_ARCH_NAME "aarch64"
#else
#error "syscall_table.h: add this architecture's syscall numbers"
#endif

enum sc_number { SYSCALL_LIST(SC_NR) };

/* Record layout shared by the BPF program and the loader.  One record is
 * emitted per completed call: the arguments read at sys_enter and the
 * result read at sys_exit, joined in the kernel by thread id. */
#define SC_PATH_MAX 256
#define SC_COMM_LEN 16

/* ftype values (from the fd's inode at entry) */
enum sc_ftype {
	SC_FT_NONE = 0, /* no fd argument, or fd not open */
	SC_FT_REG,
	SC_FT_DIR,
	SC_FT_CHR,
	SC_FT_BLK,
	SC_FT_FIFO,
	SC_FT_SOCK,
	SC_FT_LNK,
	SC_FT_OTHER,
};

struct call_rec {
	unsigned long long ts_enter;
	unsigned long long ts_exit;
	unsigned int tgid;
	unsigned int tid;
	int nr;
	int kind;
	int fd;            /* primary fd argument, dfd for path calls, -1 none */
	int fd2;           /* second fd: dup2/dup3 newfd, renameat newdfd, splice out */
	unsigned long long count;  /* bytes, length, iov total, to_submit */
	long long offset;  /* explicit offset argument; f_pos for read/write when known */
	unsigned char offset_known;
	unsigned char ftype;
	unsigned char iov_truncated;
	unsigned char path_truncated;
	unsigned int flags;    /* open flags, mmap flags, whence, fcntl cmd, advice, clone flags (low) */
	unsigned int mode;     /* open mode, prot for mmap, access mode */
	unsigned long long addr;   /* mmap hint or result, munmap/madvise addr */
	unsigned long long arg;    /* fcntl arg, clone3 flags (full), fallocate mode, open_how.resolve */
	unsigned int iovcnt;
	unsigned int dev;          /* kernel dev_t of the fd's inode (MAJOR<<20|MINOR) */
	unsigned long long ino;
	unsigned long long fpos;   /* f_pos at entry when the fd was open */
	unsigned long long isize;  /* i_size at entry */
	unsigned int fflags;       /* file->f_flags at entry (O_DIRECT etc.) */
	long long ret;
	unsigned long long upath;  /* user pointers of the path arguments, for a retry at exit */
	unsigned long long upath2;
	char comm[SC_COMM_LEN];
	char path[SC_PATH_MAX];
	char path2[SC_PATH_MAX];
};

/* loss counters shared with the loader (indices into the counters map) */
enum sc_counter {
	SC_CNT_RINGBUF_DROP = 0,  /* bpf_ringbuf_reserve failed */
	SC_CNT_JOIN_MISS,         /* sys_exit of a tracked call with no stashed entry */
	SC_CNT_STASH_FAIL,        /* inflight map update failed (map full) */
	SC_CNT_FILTERED,          /* calls seen but outside the tracked set */
	SC_CNT_RECORDS,           /* records emitted */
	SC_CNT_IOV_TRUNC,         /* vectored calls whose iov sum was truncated */
	SC_CNT_MAX
};

#endif /* SYSCALL_TABLE_H */
