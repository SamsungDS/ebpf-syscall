#!/usr/bin/env python3
"""
filter_syscall_log.py — filter and correlate syscall entry/exit pairs.

Fix in this version:
  - Does NOT rewrite write/pwrite records across PIDs.
  - Deferred writes are keyed by (pid, fd), not just fd.
  - Look-ahead only accepts a future openat exit from the same pid returning
    the same fd. This preserves process/thread ownership for concurrent replay.

Why:
  Cross-PID write rewriting destroys the original worker ownership, which is
  exactly the signal needed by a process/thread-aware replayer to reproduce
  block-layer plugging, merge windows, and queued write size behavior.

Page-fault readahead:
    A readahead record (1026) carries fd=-1 and, from the current monitor,
    the basename of the file being read; its `ret` is the faulting file
    offset. Older captures leave the name empty, so it is taken from the
    same fault's major-fault record (1025), matched on pid, file offset,
    and readahead page count. The basename is then resolved against the
    pid's openat history so the replayer can call readahead(2) on the same
    file: through the captured fd when it is still open, otherwise by path.
    Ambiguous and unmatched basenames are left unresolved, since the
    replayer could otherwise open the wrong file. The fault, bio, and request
    completion records (1025/1027/1028) have nothing to replay and are
    dropped from the replay stream.

Scope: capture, filter, and replay run on the same host. The filter
consults this machine's filesystem (realpath, exists, isfile, isdir) to
follow symlinks and tell regular files from directories, so it must run
on the capture host while the traced files are still in place. Running
it elsewhere can resolve the same trace differently.
"""

import argparse
import bisect
import json
import os
import sys
from collections import defaultdict, deque

EXIT_FD = 4294967295       # -1 cast to uint32
EXIT_SIZE = 1              # generic exit tracepoint size marker
DEFAULT_LOOKAHEAD = 250
OPENAT_NR = 257
CLOSE_NR = 3
WRITE_NRS = {1, 18}        # write, pwrite64
AT_FDCWD = -100
AT_FDCWD_U32 = 4294967196  # AT_FDCWD as the monitor prints it (%u)
O_DIRECTORY = 0o200000     # x86-64 open(2) flag values, as in the monitor
O_PATH = 0o10000000
O_ACCMODE = 0o3
O_WRONLY = 0o1
FAULT_MAJOR_NR = 1025      # major file-backed fault; carries the basename
FAULT_READAHEAD_NR = 1026  # pages a fault read ahead; replayable
FAULT_WITNESS_NRS = {1025, 1027, 1028}  # capture-only records


def rec_pid(r):
    """Return the stable process owner used by the existing trace format."""
    return r.get("pid", r.get("tgid", r.get("tid")))


def is_generic_exit(r):
    """Non-openat exit tracepoint records carrying no useful payload."""
    return (
        r.get("syscall_nr") != OPENAT_NR
        and (r.get("fd", 0) == -1 or r.get("fd", 0) == EXIT_FD)
        and r.get("size", 0) == EXIT_SIZE
    )


def is_openat_exit(r):
    """openat EXIT records have an empty filename field in this monitor format."""
    return r.get("syscall_nr") == OPENAT_NR and r.get("filename", "") == ""


def is_openat_entry(r):
    return r.get("syscall_nr") == OPENAT_NR and r.get("filename", "") != ""


def same_owner_openat_exit_for_fd(rec, owner_pid, cap_fd):
    return (
        is_openat_exit(rec)
        and rec_pid(rec) == owner_pid
        and rec.get("ret") == cap_fd
    )


def fault_key(pid, file_offset, ra_pages):
    return (pid, file_offset, ra_pages)


def index_major_faults(data):
    """(pid, file_offset, ra_pages) -> ([record index ...], [basename ...]).

    A major-fault record carries the fault's file offset in `offset` and
    its first readahead run's page count in `error_code`; that readahead
    record carries the same offset in `ret` and the count in
    `open_flags_hex`.
    """
    index = defaultdict(lambda: ([], []))
    for i, r in enumerate(data):
        if r.get("syscall_nr") == FAULT_MAJOR_NR and r.get("filename"):
            key = fault_key(rec_pid(r), r.get("offset"), r.get("error_code"))
            positions, names = index[key]
            positions.append(i)
            names.append(r["filename"])
    return index


def major_fault_basename(fault_index, r, at):
    """Basename from the major fault owning readahead record `r` at `at`.

    The fault record is emitted at handle_mm_fault exit, after its
    readahead, so prefer the first match that follows `at`; fall back to
    the nearest preceding one in case the ring buffer reordered them.
    """
    key = fault_key(rec_pid(r), r.get("ret"), r.get("open_flags_hex"))
    entry = fault_index.get(key)
    if not entry:
        return None
    positions, names = entry
    pos = bisect.bisect_right(positions, at)
    return names[pos] if pos < len(names) else names[pos - 1]


def path_names(path):
    """Basenames a dentry name can match for an opened path."""
    names = {os.path.basename(path)}
    if path.startswith("/"):
        # the dentry is the symlink target's, not the link's
        names.add(os.path.basename(os.path.realpath(path)))
    return names


def replayable_path(r, dir_fds):
    """Return a reopenable path, joining a captured directory path if needed."""
    path = r.get("filename", "")
    if not path:
        return None
    dir_fd = r.get("fd")
    if path.startswith("/") or dir_fd in (AT_FDCWD, AT_FDCWD_U32):
        return path
    directory = dir_fds.get(dir_fd)
    return os.path.join(directory, path) if directory else None


def can_back_mapping(r, path):
    """Whether an openat could be the file a later fault reads ahead.

    A directory or O_PATH fd cannot be mmap'd, yet it can share a
    basename with a mapped file (Python opens /usr/lib/python3.12 while
    running /usr/bin/python3.12).  Reject those by their open flags, and
    reject a path that exists here but is not a regular file.
    """
    if (r.get("open_flags_hex") or 0) & (O_DIRECTORY | O_PATH):
        return False
    if path and path.startswith("/") and os.path.exists(path):
        return os.path.isfile(path)
    return True


def filter_log(input_file, output_file, target_process=None, target_pid=None,
               lookahead=DEFAULT_LOOKAHEAD):
    with open(input_file, "r", encoding="utf-8") as f:
        data = json.load(f)

    # Process / PID filters.
    if target_process:
        process_set = set(target_process)
        data = [r for r in data if r.get("process_name") in process_set]
    if target_pid is not None:
        data = [r for r in data if rec_pid(r) == target_pid]

    print(f"[filter] records after process/pid filter: {len(data)}")

    # Pass 1: collect openat exit return values in FIFO order per pid.
    openat_exit_queue = defaultdict(deque)
    for r in data:
        if is_openat_exit(r):
            pid = rec_pid(r)
            openat_exit_queue[pid].append(r.get("ret", -1))

    print("[filter] openat exit records found:   "
          f"{sum(len(q) for q in openat_exit_queue.values())}")

    kept = []
    skipped_exit = 0
    skipped_openat_exit = 0
    openat_patched = 0

    # pid_registered[pid] = set of capture fds currently open for that pid.
    pid_registered = defaultdict(set)

    # IMPORTANT: key by (pid, fd). Never key only by fd and never flush a
    # write into another pid's fd namespace.
    deferred_writes = defaultdict(list)
    deferred_count = 0
    flushed_count = 0
    emitted_unregistered = 0

    # Readahead file resolution, built from openat/close as they stream
    # past so a readahead resolves against what was open at that point.
    fault_index = index_major_faults(data)
    open_fds = defaultdict(dict)       # pid -> {cap_fd: (names, path, readable)}
    dir_fds = defaultdict(dict)        # pid -> {cap_fd: directory path}
    opened_paths = defaultdict(dict)   # pid -> {basename: set of paths}
    opened_any = defaultdict(set)      # basename -> set of paths, any pid
    ra_named = 0
    ra_joined = 0
    ra_no_name = 0
    ra_by_fd = 0
    ra_by_path = 0
    ra_unresolved = 0
    ra_ambiguous = 0
    witness_dropped = 0
    major_faults = 0

    for idx, r in enumerate(data):
        nr = r.get("syscall_nr")
        pid = rec_pid(r)

        if nr in FAULT_WITNESS_NRS:
            witness_dropped += 1
            if nr == FAULT_MAJOR_NR:
                major_faults += 1
            continue

        if nr == FAULT_READAHEAD_NR:
            r = dict(r)
            name = os.path.basename(r.get("filename", ""))
            if name:
                ra_named += 1
            else:
                name = major_fault_basename(fault_index, r, idx)
                if name:
                    ra_joined += 1
            r["filename"] = ""
            r["fd"] = -1
            if not name:
                ra_no_name += 1
                kept.append(r)
                continue
            r["fault_filename"] = name
            # A basename can't identify a file, so resolve only when it
            # matches exactly one candidate. Paths opened earlier stay
            # candidates after their fd closes: an mmap outlives close(),
            # so the fault may still be on that file.
            live_matches = [(cap_fd, path, readable)
                            for cap_fd, (names, path, readable)
                            in open_fds[pid].items() if name in names]
            fd_cands = [(cap_fd, path) for cap_fd, path, readable
                        in live_matches if readable]
            candidates = {path or ("fd", cap_fd)
                          for cap_fd, path, _readable in live_matches}
            candidates.update(opened_paths[pid].get(name, ()))
            if not candidates:
                candidates = opened_any.get(name, set())

            candidate = next(iter(candidates), None)
            if len(candidates) > 1:
                ra_ambiguous += 1
            elif fd_cands:
                cap_fd, path = fd_cands[-1]
                r["fd"] = cap_fd
                r["filename"] = path or ""
                ra_by_fd += 1
            elif isinstance(candidate, str):
                r["filename"] = candidate
                ra_by_path += 1
            else:
                ra_unresolved += 1
            kept.append(r)
            continue

        # Drop openat exit records after their ret values have been used.
        if is_openat_exit(r):
            skipped_openat_exit += 1
            continue

        # Drop generic syscall exit records.
        if is_generic_exit(r):
            skipped_exit += 1
            continue

        # Patch openat entry with the matching openat exit return fd.
        if is_openat_entry(r):
            queue = openat_exit_queue.get(pid)
            if queue:
                exit_ret = queue.popleft()
                if exit_ret is not None and exit_ret >= 0:
                    r = dict(r)
                    r["ret"] = exit_ret
                    openat_patched += 1

            cap_fd = r.get("ret", -1)
            if cap_fd is not None and cap_fd >= 0:
                pid_registered[pid].add(cap_fd)
                path = replayable_path(r, dir_fds[pid])
                dir_fds[pid].pop(cap_fd, None)
                # only successful opens of mappable files can back a
                # later readahead
                open_fds[pid].pop(cap_fd, None)   # fd reused; re-insert
                if path and ((r.get("open_flags_hex") or 0) & O_DIRECTORY
                             or (path.startswith("/") and os.path.isdir(path))):
                    dir_fds[pid][cap_fd] = path
                elif can_back_mapping(r, path):
                    names = path_names(path or r.get("filename", ""))
                    access_mode = (r.get("open_flags_hex") or 0) & O_ACCMODE
                    open_fds[pid][cap_fd] = (names, path, access_mode != O_WRONLY)
                    if path:
                        for name in names:
                            opened_paths[pid].setdefault(name, set()).add(path)
                            opened_any[name].add(path)

            kept.append(r)

            # Flush only writes from the same pid/fd namespace.
            key = (pid, cap_fd)
            pending = deferred_writes.pop(key, [])
            for dw in pending:
                dw.pop("_deferred_reason", None)
                kept.append(dw)
                flushed_count += 1
            continue

        # close entry: fd is no longer valid for this pid. This lets a later
        # recycled fd trigger the same-pid look-ahead path.
        if nr == CLOSE_NR:
            cap_fd = r.get("fd", -1)
            if cap_fd not in (-1, EXIT_FD):
                pid_registered[pid].discard(cap_fd)
                open_fds[pid].pop(cap_fd, None)
                dir_fds[pid].pop(cap_fd, None)
            kept.append(r)
            continue

        # write / pwrite64 entry.
        if nr in WRITE_NRS:
            cap_fd = r.get("fd", -1)

            if cap_fd not in pid_registered[pid]:
                # Same-pid look-ahead only. This handles per-CPU ring-buffer
                # reordering without corrupting inter-process concurrency.
                window = data[idx + 1: idx + 1 + lookahead]
                has_same_pid_openat = any(
                    same_owner_openat_exit_for_fd(rec, pid, cap_fd)
                    for rec in window
                )

                if has_same_pid_openat:
                    dw = dict(r)
                    dw["_deferred_reason"] = "same-pid-openat-exit-lookahead"
                    deferred_writes[(pid, cap_fd)].append(dw)
                    deferred_count += 1
                    continue

                # Pre-capture fd or genuinely missing openat. Emit unchanged;
                # the replayer can skip it if no fd_map entry exists.
                emitted_unregistered += 1

            kept.append(r)
            continue

        kept.append(r)

    # Do not drop deferred writes that never found an openat. Emit unchanged at
    # the end so the failure mode is visible in replay logs instead of hidden.
    late_deferred = 0
    for key in sorted(deferred_writes):
        pending = deferred_writes[key]
        late_deferred += len(pending)
        for dw in pending:
            dw.pop("_deferred_reason", None)
            kept.append(dw)

    with open(output_file, "w", encoding="utf-8") as f:
        json.dump(kept, f, indent=2)

    print(f"[filter] total input              : {len(data)}")
    print(f"[filter] kept                     : {len(kept)}")
    print(f"[filter] generic exits dropped    : {skipped_exit}")
    print(f"[filter] openat exits dropped     : {skipped_openat_exit}")
    print(f"[filter] openat entries patched   : {openat_patched}")
    print(f"[filter] writes deferred same-pid : {deferred_count}")
    print(f"[filter] writes flushed same-pid  : {flushed_count}")
    print(f"[filter] writes emitted unreg fd  : {emitted_unregistered}")
    print(f"[filter] late deferred emitted    : {late_deferred}")
    print(f"[filter] fault witnesses dropped  : {witness_dropped}")
    if major_faults and not (ra_named or ra_joined or ra_no_name):
        print(f"[filter] warning: {major_faults} major fault record(s) (1025) "
              "but no readahead records (1026); replay will not reproduce "
              "fault-driven reads. This can happen on XFS, where the "
              "readahead hook is disabled.", file=sys.stderr)
    print(f"[filter] readahead named by record: {ra_named}")
    print(f"[filter] readahead named by fault : {ra_joined}")
    print(f"[filter] readahead with no name   : {ra_no_name}")
    print(f"[filter] readahead via open fd    : {ra_by_fd}")
    print(f"[filter] readahead via path       : {ra_by_path}")
    print(f"[filter] readahead file not opened: {ra_unresolved}")
    print(f"[filter] readahead ambiguous name : {ra_ambiguous} (skipped)")
    print(f"[filter] lookahead records        : {lookahead}")
    if target_process:
        print(f"[filter] process filter           : {', '.join(target_process)}")
    if target_pid is not None:
        print(f"[filter] pid filter               : {target_pid}")


def main():
    parser = argparse.ArgumentParser(
        description="Filter eBPF syscall JSON while preserving process ownership."
    )
    parser.add_argument("input", help="Raw syscall JSON from eBPF monitor")
    parser.add_argument("output", help="Filtered JSON for syscall_replayer")
    parser.add_argument(
        "--process", "-p", nargs="+",
        help="Filter by process name(s), e.g. --process python3 VLLM::Worker_TP"
    )
    parser.add_argument("--pid", type=int, help="Filter by one pid/tgid")
    parser.add_argument(
        "--lookahead", type=int, default=DEFAULT_LOOKAHEAD,
        help=f"Same-pid openat-exit lookahead window; default {DEFAULT_LOOKAHEAD}"
    )
    args = parser.parse_args()
    filter_log(args.input, args.output, args.process, args.pid, args.lookahead)


if __name__ == "__main__":
    main()
