# Setting up and Running Syscall Monitor

## 1. Verify System Requirements
```
# Check Kernel Version (need 4.18+)
uname -r

# Check if BTF is available
ls -al /sys/kernel/btf/vmlinux

# Check current user
whoami

# Verify you can use sudo
sudo -v
```

**Custom kernels need `CONFIG_DEBUG_INFO_BTF=y`.** Every tracer here
attaches via BTF-typed programs (fentry/tp_btf), so the running kernel
must provide `/sys/kernel/btf/vmlinux` — and the NVMe monitors also
need module BTF (`CONFIG_DEBUG_INFO_BTF_MODULES=y`, default y) for
nvme_core attach points. Stock Debian/Ubuntu/Fedora kernels ship both.
Self-built kernels frequently lose them: enabling BTF requires
`pahole` (package `dwarves`) at build time, and `make olddefconfig`
**silently drops** `DEBUG_INFO_BTF` when pahole is missing; build
scripts that strip debug info for speed take BTF with it. Keep DWARF
generation on (`CONFIG_DEBUG_INFO_DWARF_TOOLCHAIN_DEFAULT=y`) and use
`INSTALL_MOD_STRIP=1` at install — stripping keeps `.BTF` sections, so
modules stay small without losing attachability.
## 2. Clone repository
```
git clone https://github.com/SamsungDS/ebpf-syscall.git
cd ebpf-syscall

# Update package list
sudo apt-get update

# Install all dependencies at once
sudo apt-get install -y \
    clang \
    llvm \
    libelf-dev \
    zlib1g-dev \
    linux-tools-common \
    linux-tools-generic \
    linux-tools-$(uname -r) \
    build-essential \
    git \
    curl \
    libcjson-dev

# Verify installations
clang --version
bpftool version

```
### Expected Output
```
ssgroot@test82:~/ProfilingTools/syscall_tool$ clang --version
Ubuntu clang version 14.0.0-1ubuntu1.1
Target: x86_64-pc-linux-gnu
Thread model: posix
InstalledDir: /usr/bin

```
```
ssgroot@test82:~/ProfilingTools/syscall_tool$ bpftool --version
bpftool v7.4.0
using libbpf v1.4
features: libbpfd, libbpf, skeleton

```

## 3. Build the tool
```
make all

```
Check all the files that are generated:
```
ls -lh

```
Final output is as below:
```
ssgroot@test82:~/ProfilingTools/syscall_tool$ make all
Setting up libbpf...
Cloning into './libbpf'...
remote: Enumerating objects: 156, done.
remote: Counting objects: 100% (156/156), done.
remote: Compressing objects: 100% (142/142), done.
remote: Total 156 (delta 1), reused 85 (delta 0), pack-reused 0 (from 0)
Receiving objects: 100% (156/156), 2.37 MiB | 7.19 MiB/s, done.
Resolving deltas: 100% (1/1), done.
make[1]: Entering directory '/home/ssgroot/ProfilingTools/syscall_tool/libbpf/src'
  MKDIR    staticobjs
  CC       staticobjs/bpf.o
  CC       staticobjs/btf.o
  CC       staticobjs/libbpf.o
  CC       staticobjs/libbpf_errno.o
  CC       staticobjs/netlink.o
  CC       staticobjs/nlattr.o
  CC       staticobjs/str_error.o
  CC       staticobjs/libbpf_probes.o
  CC       staticobjs/bpf_prog_linfo.o
  CC       staticobjs/btf_dump.o
  CC       staticobjs/hashmap.o
  CC       staticobjs/ringbuf.o
  CC       staticobjs/strset.o
  CC       staticobjs/linker.o
  CC       staticobjs/gen_loader.o
  CC       staticobjs/relo_core.o
  CC       staticobjs/usdt.o
  CC       staticobjs/zip.o
  CC       staticobjs/elf.o
  CC       staticobjs/features.o
  CC       staticobjs/btf_iter.o
  CC       staticobjs/btf_relocate.o
  AR       libbpf.a
  MKDIR    sharedobjs
  CC       sharedobjs/bpf.o
  CC       sharedobjs/btf.o
  CC       sharedobjs/libbpf.o
  CC       sharedobjs/libbpf_errno.o
  CC       sharedobjs/netlink.o
  CC       sharedobjs/nlattr.o
  CC       sharedobjs/str_error.o
  CC       sharedobjs/libbpf_probes.o
  CC       sharedobjs/bpf_prog_linfo.o
  CC       sharedobjs/btf_dump.o
  CC       sharedobjs/hashmap.o
  CC       sharedobjs/ringbuf.o
  CC       sharedobjs/strset.o
  CC       sharedobjs/linker.o
  CC       sharedobjs/gen_loader.o
  CC       sharedobjs/relo_core.o
  CC       sharedobjs/usdt.o
  CC       sharedobjs/zip.o
  CC       sharedobjs/elf.o
  CC       sharedobjs/features.o
  CC       sharedobjs/btf_iter.o
  CC       sharedobjs/btf_relocate.o
  CC       libbpf.so.1.7.0
make[1]: Leaving directory '/home/ssgroot/ProfilingTools/syscall_tool/libbpf/src'
Checking for bpftool...
Generating vmlinux.h...
clang -g -O2 -target bpf -D__TARGET_ARCH_x86 -I./libbpf/src -I. -c syscall_monitor.bpf.c -o syscall_monitor.bpf.o
bpftool gen skeleton syscall_monitor.bpf.o > syscall_monitor.skel.h
gcc -g -O2 -Wall -Wextra -I./libbpf/src -I. syscall_monitor.c -L./libbpf/src -lbpf -lelf -lz -o syscall_monitor
syscall_monitor.c: In function ‘handle_event’:
syscall_monitor.c:92:31: warning: unused parameter ‘ctx’ [-Wunused-parameter]
   92 | static int handle_event(void *ctx, void *data, size_t data_sz) {
      |                         ~~~~~~^~~
syscall_monitor.c:92:55: warning: unused parameter ‘data_sz’ [-Wunused-parameter]
   92 | static int handle_event(void *ctx, void *data, size_t data_sz) {
      |                                                ~~~~~~~^~~~~~~
At top level:
syscall_monitor.c:118:12: warning: ‘compare_syscall_stats_by_count’ defined but not used [-Wunused-function]
  118 | static int compare_syscall_stats_by_count(const void *a, const void *b) {
      |            ^~~~~~~~~~~~~~~~~~~~~~~~~~~~~~
syscall_monitor.c: In function ‘main’:
syscall_monitor.c:210:47: warning: ‘%u’ directive output may be truncated writing between 1 and 10 bytes into a region of size 8 [-Wformat-truncation=]
  210 |             snprintf(fd_str, sizeof(fd_str), "%u", e->fd);
      |                                               ^~
syscall_monitor.c:210:46: note: directive argument in the range [0, 4294967294]
  210 |             snprintf(fd_str, sizeof(fd_str), "%u", e->fd);
      |                                              ^~~~
In file included from /usr/include/stdio.h:894,
                 from syscall_monitor.c:1:
/usr/include/x86_64-linux-gnu/bits/stdio2.h:71:10: note: ‘__builtin___snprintf_chk’ output between 2 and 11 bytes into a destination of size 8
   71 |   return __builtin___snprintf_chk (__s, __n, __USE_FORTIFY_LEVEL - 1,
      |          ^~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~
   72 |                                    __glibc_objsize (__s), __fmt,
      |                                    ~~~~~~~~~~~~~~~~~~~~~~~~~~~~~
   73 |                                    __va_arg_pack ());
      |                                    ~~~~~~~~~~~~~~~~~
syscall_monitor.c:217:55: warning: ‘%lu’ directive output may be truncated writing between 1 and 20 bytes into a region of size 12 [-Wformat-truncation=]
  217 |             snprintf(offset_str, sizeof(offset_str), "%lu", e->offset);
      |                                                       ^~~
syscall_monitor.c:217:54: note: directive argument in the range [1, 18446744073709551615]
  217 |             snprintf(offset_str, sizeof(offset_str), "%lu", e->offset);
      |                                                      ^~~~~
In file included from /usr/include/stdio.h:894,
                 from syscall_monitor.c:1:
/usr/include/x86_64-linux-gnu/bits/stdio2.h:71:10: note: ‘__builtin___snprintf_chk’ output between 2 and 21 bytes into a destination of size 12
   71 |   return __builtin___snprintf_chk (__s, __n, __USE_FORTIFY_LEVEL - 1,
      |          ^~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~
   72 |                                    __glibc_objsize (__s), __fmt,
      |                                    ~~~~~~~~~~~~~~~~~~~~~~~~~~~~~
   73 |                                    __va_arg_pack ());
      |                                    ~~~~~~~~~~~~~~~~~
syscall_monitor.c:803:9: warning: ‘processes’ may be used uninitialized in this function [-Wmaybe-uninitialized]
  803 |         free(processes);
      |         ^~~~~~~~~~~~~~~
ssgroot@test82:~/ProfilingTools/syscall_tool$ ls -al
total 3388
drwxrwxr-x  3 ssgroot ssgroot    4096 Oct  2 04:28 .
drwxrwxr-x  4 ssgroot ssgroot    4096 Oct  2 04:22 ..
-rw-rw-r--  1 ssgroot ssgroot    2866 Oct  2 04:23 Makefile
drwxrwxr-x 11 ssgroot ssgroot    4096 Oct  2 04:27 libbpf
-rwxrwxr-x  1 ssgroot ssgroot  122536 Oct  2 04:28 syscall_monitor
-rw-rw-r--  1 ssgroot ssgroot    4689 Oct  2 04:23 syscall_monitor.bpf.c
-rw-rw-r--  1 ssgroot ssgroot   34496 Oct  2 04:28 syscall_monitor.bpf.o
-rw-rw-r--  1 ssgroot ssgroot   27139 Oct  2 04:25 syscall_monitor.c
-rw-rw-r--  1 ssgroot ssgroot  108771 Oct  2 04:28 syscall_monitor.skel.h
-rw-rw-r--  1 ssgroot ssgroot 3143612 Oct  2 04:28 vmlinux.h

```
## 4. Capture a workload

`syscall_monitor` records the file-related system calls of a process tree
as one JSON object per call, with the arguments read at entry, the file
behind the descriptor (device, inode, type, position, flags), any path
argument and the result read at exit.  Start the workload from the
tracer so the probes are attached before its first call:

```
sudo ./syscall_monitor --jsonl-out capture.jsonl --exec -- python3 load.py
```

A running process is captured with `--pid TGID` (forked children follow,
descriptors it already holds are listed first), and the whole system
with neither option.  The capture is schema `syscall-capture-v2`; its
first line is the header, its last line the loss trailer:

```
{"type":"meta","schema":"syscall-capture-v2","tool":"syscall_monitor","tool_commit":"...","arch":"x86_64","kernel":"6.19.14","clock":"CLOCK_MONOTONIC","start_ns":927658153913366,"target_tgid":592928,...}
{"type":"call","seq":38,"ts_enter_ns":927658154311023,"ts_exit_ns":927658154311546,"tgid":592928,"tid":592928,"comm":"python3","nr":17,"name":"pread64","kind":"rw","fd":3,"ftype":"reg","dev":"259:3","ino":3438675,"fpos":832,"isize":2014248,"fflags":32768,"count":840,"offset":64,"offset_known":true,"ret":840,"errno":0}
{"type":"loss","end_ns":927658769854360,"records":377,"ringbuf_drops":0,"join_miss":1,"stash_fail":0,"iov_truncated":0,"filtered_calls":1635,"command_exit":0}
```

The record fields, the supported-syscall matrix and the meaning of each
loss counter are in `man/syscall_monitor.1`.  `--json-out` additionally
writes the legacy summary document that `syscall_visualizer.py` reads.

### Do not treat syscall counts as NVMe command counts

`syscall_monitor` records the application-facing call boundary. It does not
record every io_uring SQE or every NVMe command. An application can queue 64
SQEs in shared memory and submit them with one call:

```text
userspace:  SQE 0 ... SQE 63
                      |
            one io_uring_enter(fd, 64, ...)
                      v
kernel:     nvme_ns_chr_uring_cmd() x 64
            nvme_setup_cmd          x 64
                      v
completion: 64 NVMe completions
```

A generic syscall tracer that hooks `io_uring_enter()` contains one enter call;
it cannot infer the 64 commands. This repository's `syscall_monitor` does not
hook `io_uring_enter()`, so it records none of those SQEs or commands. With
`IORING_SETUP_SQPOLL`, the kernel poll thread can consume SQEs without another
system call while it remains awake.

Choose the observation point explicitly:

- Use `syscall_monitor` for the selected read/write and filesystem syscalls it
  supports, not io_uring activity.
- Use `iouring_monitor` for accepted io_uring read/write intent and its
  completions; it does not cover `IORING_OP_URING_CMD`.
- Use `nvme_uring_cmd_monitor` for NVMe passthrough commands and correlation
  through the SQE's `user_data` field.
- Use `nvme_tp_monitor` or `kvio record` for requests built and completed by
  the Linux NVMe driver, independent of whether they began as POSIX I/O,
  ordinary io_uring I/O, or passthrough.

The NVMe monitors observe Linux-driver requests, not traffic on the PCIe wire.
They do not see firmware execution, FTL/NAND operations, SPDK/VFIO controller
ownership, or other paths that bypass the Linux NVMe driver. They record
metadata rather than I/O payloads. Every io_uring SQE has `user_data`, but that
cookie is returned to the application in the CQE and is never sent to the
device.

## Sample output from a capture

The per-capture summary on standard error lists the calls recorded and
the loss counters; the capture itself goes to the JSON-lines file.

```
$ sudo ./syscall_monitor --jsonl-out cap.jsonl --exec -- python3 work.py
attached to tgid 592928; recording to JSON lines
records 377, requested 2187261 B, returned 1258689 B, 0.616 s
loss: ringbuf_drops 0, join_miss 1, stash_fail 0, iov_truncated 0
  read                     43 calls         204037 B
  write                     1 calls        1048576 B
  close                    40 calls              0 B
  fstat                    42 calls              0 B
  lseek                    39 calls              0 B
  mmap                     36 calls              0 B
  pread64                   3 calls           5776 B
  readv                     1 calls            300 B
  clone                     1 calls              0 B
  openat                   44 calls              0 B
  newfstatat               87 calls              0 B
```

The one `join_miss` is the workload's `read` on the start gate, entered
before the probes attached.

## Visualizing per process Syscall Stats

```
python syscall_visualizer.py <raw-json-output>
```
```
Example Output:

Loading data from syscall_analysis_20251009_050718.json...
Loaded 4171320 events from 270 processes

Generating visualizations with prefix: syscall_analysis_20251009_050718_viz
============================================================
Saved comprehensive dashboard to syscall_analysis_20251009_050718_viz_dashboard.png
/home/ssgroot/ProfilingTools/syscall_tool/syscall_visualizer.py:175: UserWarning: Data has no positive values, and therefore cannot be log-scaled.
Saved I/O size bucket analysis to syscall_analysis_20251009_050718_viz_size_buckets.png
Saved FD analysis to syscall_analysis_20251009_050718_viz_fd_analysis.png
Saved offset pattern analysis to syscall_analysis_20251009_050718_viz_offset_patterns.png
============================================================
All visualizations saved with prefix: syscall_analysis_20251009_050718_viz

Generated files:
  - syscall_analysis_20251009_050718_viz_dashboard.png (comprehensive overview)
  - syscall_analysis_20251009_050718_viz_timeseries.png (I/O time series)
  - syscall_analysis_20251009_050718_viz_size_buckets.png (size distribution)
  - syscall_analysis_20251009_050718_viz_fd_analysis.png (file descriptor usage)
  - syscall_analysis_20251009_050718_viz_offset_patterns.png (access patterns)

Visualization complete!
```

## 5. Replaying a capture with syscall_replayer

`syscall_replayer` reads the JSON-lines capture and issues the recorded
calls again: one worker per captured thread group, descriptor numbers
mapped per thread group (open, dup, fcntl, close, clone and execve
lifetimes), mmap addresses mapped for munmap and madvise, inherited
descriptors opened and positioned first.  No post-processing of the
capture is needed.

```
make syscall_replayer
./syscall_replayer capture.jsonl --dry-run                      # count what would run
./syscall_replayer capture.jsonl --map /data/models=/mnt/copy   # replay reads against a copy
./syscall_replayer capture.jsonl --paced --summary replay.json  # follow the captured timing
```

Replay is read-only unless `--allow-writes` is given.  A read must return
the captured byte count and an open, stat or lseek must succeed or fail
as captured; mismatches and failures are printed and counted, and the
summary JSON carries the counters:

```
[replayer] 377 records, 2 thread groups: ok 326, mismatch 0, failed 7, skipped (no fd) 43, skipped (writes) 1, unsupported 0, parse errors 0; read 203817 of 203817 expected bytes in 0.003 s
```

The failures above are opens of `/proc/self/...` paths that name another
process; the skipped records are the reads and closes on those
descriptors.  Page faults of memory mappings are not in the capture and
are not reproduced; `mmap_readamp` records them.  Device fidelity is
checked by tracing the replay with `nvme_tp_monitor` and comparing the
command streams.  `make syscall-test` captures and replays a small file
workload end to end (it needs root).
