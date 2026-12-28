import mmap
import os
import re
import shutil
import subprocess
from pathlib import Path

import pytest

SIZE = 4 << 20


def _of(events, kind):
    return [e for e in events if e["event_type"] == kind]


def _tags(e):
    """The marker fields an event carries: (idx, worker_id, in_getitem, in_op, src_rank)."""
    return (e["idx"], e["worker_id"], e["in_getitem"], e["in_op"], e["src_rank"])


def _make_file(d, name, size=SIZE):
    f = d / name
    f.write_bytes(os.urandom(size))
    os.sync()                       # nothing dirty is left to be written back during the test
    return f


def test_direct_read_bytes_are_exact(hla, scratch):
    # workload
    size = SIZE
    f = _make_file(scratch, "data.bin", size)

    events = hla(f"""
fd = os.open({str(f)!r}, os.O_RDONLY | os.O_DIRECT)
lib.so_getitem_enter(42, 0)
read_direct(fd, {size})
lib.so_getitem_exit(42, 0)
os.close(fd)
""")
    bios = [e for e in events if e["event_type"] == "block_io" and e.get("idx") == 42]
    assert bios and all(e["in_getitem"] == 1 for e in bios)
    assert sum(e["bytes"] for e in bios) == size        # the request count depends on max_sectors_kb, so do not assert it

def test_capture_health_balances(hla, scratch):
    # workload
    size = SIZE
    f = _make_file(scratch, "data.bin", size)

    events = hla(f"""
fd = os.open({str(f)!r}, os.O_RDONLY | os.O_DIRECT)
buf = mmap.mmap(-1, {size})
lib.so_getitem_enter(42, 0)
os.preadv(fd, [buf], 0)
lib.so_getitem_exit(42, 0)
os.close(fd)
""")
    h = [e for e in events if e["event_type"] == "capture_health"][-1]
    assert h["block_rq_issue_unstamped"] == 0
    assert h["errstr_dropped"] == 0
    assert h["block_rq_issue_seen"] == (h["block_rq_complete_emitted"]
                                        + h["keys_issue"] + h["expired_issue_cnt"])


def test_capture_info_reports_system_page_size(hla, scratch):
    events = hla("pass\n")
    info = _of(events, "capture_info")
    assert len(info) == 1
    assert info[0]["page_size"] == os.sysconf("SC_PAGE_SIZE")


def test_untracked_process_io_is_not_captured(hla, scratch):
    mine = _make_file(scratch, "mine.bin")
    other = _make_file(scratch, "other.bin")

    def untracked_read():           # runs in the pytest process, which is not tracked
        fd = os.open(other, os.O_RDONLY | os.O_DIRECT)
        try:
            os.preadv(fd, [mmap.mmap(-1, SIZE)], 0)
        finally:
            os.close(fd)

    events = hla(f"""
fd = os.open({str(mine)!r}, os.O_RDONLY | os.O_DIRECT)
lib.so_getitem_enter(42, 0)
read_direct(fd, {SIZE})
lib.so_getitem_exit(42, 0)
os.close(fd)
hold()
""", during=untracked_read)

    bios = _of(events, "block_io")
    # The kernel's tgid is not always the pid the test sees (WSL2 has its own PID
    # namespace), so take the child's tgid from its own marked events.
    child_tgids = {e["tgid"] for e in bios if e["idx"] == 42}
    assert len(child_tgids) == 1
    assert {e["tgid"] for e in bios} == child_tgids          # no event from the pytest process or any other pid
    assert sum(e["bytes"] for e in bios if e["idx"] == 42) == SIZE


def test_op_markers_split_block_io_by_op(hla, scratch):
    f = _make_file(scratch, "ops.bin")
    events = hla(f"""
fd = os.open({str(f)!r}, os.O_RDONLY | os.O_DIRECT)
lib.so_op_enter(100)
read_direct(fd, {SIZE})
lib.so_op_exit(100)
read_direct(fd, {SIZE})
os.close(fd)
""")
    bios = _of(events, "block_io")
    inside = [e for e in bios if e["in_op"] == 1]
    child_tgids = {e["tgid"] for e in inside}                # the kernel's tgid, see the test above
    outside = [e for e in bios if e["in_op"] == 0 and e["tgid"] in child_tgids]
    assert inside and all(e["op_id"] == 100 for e in inside)
    assert sum(e["bytes"] for e in inside) == SIZE
    assert sum(e["bytes"] for e in outside) >= SIZE          # the second read, plus any unrelated child IO


def test_scope_dev_filters_block_io(hla, scratch):
    f = _make_file(scratch, "scoped.bin")

    def workload(scope_call: str) -> str:
        return f"""
fd = os.open({str(f)!r}, os.O_RDONLY | os.O_DIRECT)
{scope_call}
lib.so_getitem_enter(42, 0)
read_direct(fd, {SIZE})
lib.so_getitem_exit(42, 0)
os.close(fd)
"""

    def read_bytes(events):
        return sum(e["bytes"] for e in _of(events, "block_io") if e["idx"] == 42)

    # 1. No scope: take the device the tracepoint reports. On NVMe multipath this
    #    is not necessarily the major of st_dev, so read it from the events.
    base = hla(workload("pass"))
    assert read_bytes(base) == SIZE
    major, minor = next(e["dev"] for e in _of(base, "block_io") if e["idx"] == 42).split(":")

    # 2. Scope to that device: same bytes.
    seen = (int(major) << 20) | int(minor)
    assert read_bytes(hla(workload(f"lib.so_scope_dev({seen})"))) == SIZE

    # 3. Scope to a device major that does not exist: every block_io is filtered out.
    absent_major = 4000 if int(major) != 4000 else 4001
    assert _of(hla(workload(f"lib.so_scope_dev({absent_major << 20})")), "block_io") == []


def test_child_processes_are_tracked(hla, scratch):
    if not shutil.which("dd"):
        pytest.skip("dd not installed")
    f = _make_file(scratch, "dd.bin")
    events = hla(f"""
import subprocess
subprocess.run(["dd", "if={str(f)}", "of=/dev/null", "bs=1M", "iflag=direct",
                "status=none"], check=True)
""")
    by_dd = [e for e in _of(events, "block_io") if e["tgid"] != hla.child_pid]
    assert sum(e["bytes"] for e in by_dd) >= SIZE


def _cold_buffered_read(hla, f):
    return hla(f"""
fd = os.open({str(f)!r}, os.O_RDONLY)
os.posix_fadvise(fd, 0, 0, os.POSIX_FADV_DONTNEED)       # start with no cached pages
lib.so_getitem_enter(7, 0)
while os.read(fd, 1 << 20):
    pass
lib.so_getitem_exit(7, 0)
os.close(fd)
""")


def test_cold_buffered_read_reports_page_cache_fills(hla, scratch):
    f = _make_file(scratch, "cold.bin")
    events = _cold_buffered_read(hla, f)
    ino = os.stat(f).st_ino
    page = _of(events, "capture_info")[0]["page_size"]

    fills = [e for e in _of(events, "mmap_fill") if e["i_ino"] == ino]
    assert fills
    assert all(e["idx"] == 7 and e["in_getitem"] == 1 for e in fills)
    for e in fills:                                          # bytes = page_size << order
        pages, rest = divmod(e["bytes"], page)
        assert rest == 0 and pages & (pages - 1) == 0
    assert sum(e["bytes"] for e in fills) == SIZE            # every page of the file entered the cache once


def test_cold_buffered_read_reports_readahead(hla, scratch):
    f = _make_file(scratch, "ra.bin")
    events = _cold_buffered_read(hla, f)
    ino = os.stat(f).st_ino
    ra = [e for e in _of(events, "readahead") if e["i_ino"] == ino]
    assert ra
    assert all(e["idx"] == 7 for e in ra)
    assert sum(e["nr_pages"] for e in ra) > 0


def test_buffered_write_reports_dirty_pages(hla, scratch):
    target = scratch / "dirty.bin"
    events = hla(f"""
fd = os.open({str(target)!r}, os.O_WRONLY | os.O_CREAT, 0o644)
lib.so_getitem_enter(9, 0)
os.write(fd, b"x" * 8192)
lib.so_getitem_exit(9, 0)
os.close(fd)
""")
    ino = os.stat(target).st_ino
    dirty = [e for e in _of(events, "writeback_dirty") if e["i_ino"] == ino]
    assert dirty
    assert all(e["idx"] == 9 for e in dirty)
    # Large folios may cover more than the 8 KiB written, so compare with >=.
    assert sum(e["bytes"] for e in dirty) >= 8192


def test_large_read_may_lose_requests_issued_by_other_tasks(hla, scratch):
    """Documents a limit of the monitor, not a bug.

    block_rq_issue is attributed to the task that is running when the request is
    issued. When a large read leaves requests queued, a kernel thread (for
    example kblockd) can issue some of them later. Those requests have no
    issue record, so the monitor does not report them for this process. The
    reported bytes are therefore at most the bytes read, and can be less.
    Tests that need exact bytes read one small request at a time
    (read_direct); do not change them to a single large read.
    """
    f = _make_file(scratch, "large.bin")
    events = hla(f"""
fd = os.open({str(f)!r}, os.O_RDONLY | os.O_DIRECT)
buf = mmap.mmap(-1, {SIZE})
lib.so_getitem_enter(42, 0)
os.preadv(fd, [buf], 0)
lib.so_getitem_exit(42, 0)
os.close(fd)
""")
    reported = sum(e["bytes"] for e in _of(events, "block_io") if e["idx"] == 42)
    assert 0 < reported <= SIZE


def _tracked_pids_at_exit(stderr_path):
    """PIDs the monitor still held in tracked_pids when it stopped (from its stderr)."""
    m = re.search(r"tracked_pids at exit:(.*?)\((\d+) entries\)", stderr_path.read_text())
    assert m, f"monitor did not print its tracked_pids dump; see {stderr_path}"
    pids = [int(x) for x in m.group(1).split()]
    assert len(pids) == int(m.group(2))
    return pids


def test_exited_children_and_threads_leave_no_tracked_pids(hla, on_wsl):
    # 30 short-lived child processes and 20 threads. Each process is added to
    # tracked_pids on fork and must be removed on exit; a thread must not leave
    # an entry at all. The root process is removed when it exits, which is
    # before the monitor notices that it is gone.
    hla("""
import subprocess, threading
for _ in range(30):
    subprocess.run(["true"], check=True)
threads = [threading.Thread(target=lambda: None) for _ in range(20)]
for t in threads:
    t.start()
for t in threads:
    t.join()
""")
    leftover = _tracked_pids_at_exit(hla.stderr_path)
    if on_wsl:
        # On WSL --root_pid names a PID the kernel never reports (see conftest), so
        # that one entry is never matched and never removed. Everything else must go.
        leftover = [p for p in leftover if p != hla.child_pid]
    assert leftover == [], f"tracked_pids was not cleaned up: {leftover}"


def test_rank_is_reported_on_block_io(hla, scratch):
    f = _make_file(scratch, "rank.bin")
    events = hla(f"""
fd = os.open({str(f)!r}, os.O_RDONLY | os.O_DIRECT)
lib.so_set_rank(3)
lib.so_getitem_enter(42, 0)
read_direct(fd, {SIZE})
lib.so_getitem_exit(42, 0)
os.close(fd)
""")
    bios = [e for e in _of(events, "block_io") if e["idx"] == 42]
    assert bios
    assert {e["src_rank"] for e in bios} == {3}             # stored as rank + 1 in the map, reported as rank


def test_rank_is_minus_one_when_not_set(hla, scratch):
    f = _make_file(scratch, "norank.bin")
    events = hla(f"""
fd = os.open({str(f)!r}, os.O_RDONLY | os.O_DIRECT)
lib.so_getitem_enter(42, 0)
read_direct(fd, {SIZE})
lib.so_getitem_exit(42, 0)
os.close(fd)
""")
    bios = [e for e in _of(events, "block_io") if e["idx"] == 42]
    assert bios
    assert {e["src_rank"] for e in bios} == {-1}


def test_rank_is_inherited_by_child_processes(hla, scratch):
    # on_sched_process_fork copies the parent's rank to the new process.
    if not shutil.which("dd"):
        pytest.skip("dd not installed")
    f = _make_file(scratch, "rank_dd.bin")
    events = hla(f"""
import subprocess
lib.so_set_rank(3)
subprocess.run(["dd", "if={str(f)}", "of=/dev/null", "bs=64k", "iflag=direct",
                "status=none"], check=True)
""")
    by_dd = [e for e in _of(events, "block_io") if e["tgid"] != hla.child_pid]
    assert by_dd
    assert {e["src_rank"] for e in by_dd} == {3}


def test_write_and_fsync_report_fills_dirties_and_block_io(hla, scratch):
    # A 64 KiB buffered write puts folios into the page cache (mmap_fill) and marks
    # them dirty (writeback_dirty). Both events report the size of the same folios,
    # so their totals must be equal. writeback_dirty has no page index, so the
    # comparison is by inode, not by page. The fsync makes the tracked task itself
    # submit the write, so its block_io is attributed to this process.
    target = scratch / "write_fsync.bin"
    size = 64 << 10
    events = hla(f"""
fd = os.open({str(target)!r}, os.O_WRONLY | os.O_CREAT, 0o644)
lib.so_getitem_enter(11, 0)
os.write(fd, b"x" * {size})
os.fsync(fd)
lib.so_getitem_exit(11, 0)
os.close(fd)
""")
    ino = os.stat(target).st_ino
    fills = [e for e in _of(events, "mmap_fill") if e["i_ino"] == ino]
    dirties = [e for e in _of(events, "writeback_dirty") if e["i_ino"] == ino]
    assert fills and dirties
    assert all(e["idx"] == 11 for e in fills + dirties)

    filled = sum(e["bytes"] for e in fills)
    dirtied = sum(e["bytes"] for e in dirties)
    assert filled >= size
    assert filled == dirtied                                 # the same folios, counted twice

    writes = [e for e in _of(events, "block_io") if e["idx"] == 11 and "W" in e["rwbs"]]
    assert writes
    assert all(e["in_getitem"] == 1 for e in writes)
    assert sum(e["bytes"] for e in writes) >= size           # data blocks only; journal IO is issued by jbd2


_VIRTUAL_MARKERS = ("qemu", "vmware", "virtualbox", "virtual", "amazon", "google",
                    "microsoft", "xen", "kvm")


def _require_physical_nvme(path):
    """Skip unless `path` is on a physical NVMe device."""
    st = os.stat(path)
    sysdev = Path(f"/sys/dev/block/{os.major(st.st_dev)}:{os.minor(st.st_dev)}")
    if "nvme" not in os.path.realpath(sysdev):
        pytest.skip(f"{path} is not on an NVMe device")
    if shutil.which("systemd-detect-virt"):
        if subprocess.run(["systemd-detect-virt", "--vm", "--quiet"]).returncode == 0:
            pytest.skip("running in a virtual machine")
    else:
        product = Path("/sys/class/dmi/id/product_name")
        if product.exists() and any(m in product.read_text().lower() for m in _VIRTUAL_MARKERS):
            pytest.skip("running in a virtual machine")
    for model in Path("/sys/class/nvme").glob("nvme*/model"):
        if any(m in model.read_text().lower() for m in _VIRTUAL_MARKERS):
            pytest.skip(f"virtual NVMe controller: {model.read_text().strip()}")


def test_nvme_write_matches_block_io_by_sector(hla, scratch):
    # nvme_setup_cmd has no process filter, so events of other processes can
    # appear; take the ones issued by this process inside the marked region.
    _require_physical_nvme(scratch)
    size = 64 << 10
    f = _make_file(scratch, "nvme_write.bin", 1 << 20)       # blocks already allocated: no metadata IO
    events = hla(f"""
fd = os.open({str(f)!r}, os.O_WRONLY | os.O_DIRECT)
buf = mmap.mmap(-1, {size})
buf.write(b"\\xa5" * {size})
lib.so_getitem_enter(21, 0)
os.pwritev(fd, [buf], 0)
lib.so_getitem_exit(21, 0)
os.close(fd)
""")
    cmds = [e for e in _of(events, "nvme_io")
            if e["tgid"] == hla.child_pid and e["idx"] == 21 and e["opcode"] == 1]
    bios = [e for e in _of(events, "block_io") if e["idx"] == 21 and "W" in e["rwbs"]]
    assert cmds and bios

    # block_io reports the whole disk. Its logical block size converts the
    # command's LBA to the 512-byte sectors that block_io uses.
    lba = int(Path(f"/sys/dev/block/{bios[0]['dev']}/queue/logical_block_size").read_text())
    by_sector = {b["sector"]: b for b in bios}
    for c in cmds:
        blocks = c["nlb"] + 1                                # NVMe stores the block count minus one
        match = by_sector.get(c["slba"] * lba // 512)
        assert match is not None, f"no block_io at sector {c['slba'] * lba // 512} for {c}"
        assert match["bytes"] == blocks * lba
    assert sum((c["nlb"] + 1) * lba for c in cmds) == size

def test_markers_tag_buffered_write_events(hla, scratch_any):
    # test rank, get_item/get_item_exit and op_enter/op_exit .so calls
    # no dev or inode filtering
    target = scratch_any / "outt.txt"
    events = hla(f"""
lib.so_set_rank(1)
lib.so_getitem_enter(2, 3)
lib.so_op_enter(100)
f = open({str(target)!r}, "w", encoding="utf-8")
f.write("hello\\n")
f.write("second line\\n")
f.flush()
f.close()
lib.so_op_exit(100)
lib.so_getitem_exit(2, 3)
""")
    ino = os.stat(target).st_ino
    mine = [e for e in events
            if e["event_type"] in ("mmap_fill", "writeback_dirty") and e["i_ino"] == ino]
    fs = subprocess.run(["stat", "-f", "-c", "%T", str(target.parent)],
                        capture_output=True, text=True).stdout.strip()
    assert mine, (f"no mmap_fill or writeback_dirty for inode {ino} on a {fs} filesystem; "
                  f"events seen: {sorted({e['event'] for e in events})}")
    kinds = {e["event_type"] for e in mine}
    assert kinds == {"mmap_fill", "writeback_dirty"}, f"saw only {sorted(kinds)}"
    for e in mine:
        assert (e["idx"], e["worker_id"], e["op_id"], e["in_op"], e["src_rank"]) == (2, 3, 100, 1, 1)


def test_scoped_write_is_captured(hla, scratch):
    # rank 2, getitem (3, 4), scope the file's device and inode, 
    # then write, fsync and drop the cached pages. Page-cache
    # events and the block write must be captured and carry the markers
    target = scratch / "outt.txt"
    events = hla(f"""
lib.so_set_rank(2)
lib.so_getitem_enter(3, 4)
f = open({str(target)!r}, "w", encoding="utf-8")
st = os.fstat(f.fileno())
lib.so_scope_dev((os.major(st.st_dev) << 20) | os.minor(st.st_dev))
lib.so_scope_inode(st.st_dev, st.st_ino)
f.write("hello\\n")
f.write("second line\\n")
f.flush()
os.fsync(f.fileno()) # write to disk now
os.posix_fadvise(f.fileno(), 0, 0, os.POSIX_FADV_DONTNEED) # drop cached pages
f.close()
lib.so_getitem_exit(3, 4)
""")
    ino = os.stat(target).st_ino
    pages = [e for e in events
             if e["event_type"] in ("mmap_fill", "writeback_dirty") and e["i_ino"] == ino]
    assert {e["event_type"] for e in pages} == {"mmap_fill", "writeback_dirty"}
    assert {_tags(e) for e in pages} == {(3, 4, 1, 0, 2)}

    writes = [e for e in _of(events, "block_io") if e["idx"] == 3 and "W" in e["rwbs"]]
    assert writes, ("no block write captured; the scoped device major may differ from the "
                    "one block_io reports (see test_scope_dev_filters_block_io)")
    assert {_tags(e) for e in writes} == {(3, 4, 1, 0, 2)}


def test_scoped_cold_read_is_captured(hla, scratch):
    # rank 2, getitem (3, 4), scope the file's device and inode, a read of 
    # a file that is not cached, after an op that has already ended 
    # (so in_op must be 0)
    f = _make_file(scratch, "outt_read.bin")
    events = hla(f"""
lib.so_set_rank(2)
lib.so_getitem_enter(3, 4)
lib.so_op_enter(100)
lib.so_op_exit(100)
fd = os.open({str(f)!r}, os.O_RDONLY)
st = os.fstat(fd)
lib.so_scope_dev((os.major(st.st_dev) << 20) | os.minor(st.st_dev))
lib.so_scope_inode(st.st_dev, st.st_ino)
os.posix_fadvise(fd, 0, 0, os.POSIX_FADV_DONTNEED) # drop cached pages
while os.read(fd, 1 << 20):
    pass
os.close(fd)
lib.so_getitem_exit(3, 4)
""")
    ino = os.stat(f).st_ino
    fills = [e for e in _of(events, "mmap_fill") if e["i_ino"] == ino]
    readahead = [e for e in _of(events, "readahead") if e["i_ino"] == ino]
    assert sum(e["bytes"] for e in fills) == SIZE
    assert readahead
    assert {_tags(e) for e in fills + readahead} == {(3, 4, 1, 0, 2)}

    reads = [e for e in _of(events, "block_io") if e["idx"] == 3 and "R" in e["rwbs"]]
    assert reads, ("no block read captured; the scoped device major may differ from the "
                   "one block_io reports (see test_scope_dev_filters_block_io)")
    assert {_tags(e) for e in reads} == {(3, 4, 1, 0, 2)}


def _two_file_read(a, b, scope_lines):
    """Workload: rank 3, getitem (4, 5), scope as given, then read two cold files inside op 101."""
    return f"""
lib.so_set_rank(3)
lib.so_getitem_enter(4, 5)
fa = os.open({str(a)!r}, os.O_RDONLY)
fb = os.open({str(b)!r}, os.O_RDONLY)
st = os.fstat(fa)
{scope_lines}
os.posix_fadvise(fa, 0, 0, os.POSIX_FADV_DONTNEED)
os.posix_fadvise(fb, 0, 0, os.POSIX_FADV_DONTNEED)
lib.so_op_enter(101)
for fd in (fa, fb):
    while os.read(fd, 1 << 20):
        pass
lib.so_op_exit(101)
lib.so_getitem_exit(4, 5)
"""


def test_inode_scope_filters_out_other_files(hla, scratch_any):
    # Scoping one inode, without scoping its device, leaves only that file visible: 
    # the other file on the same device is not reported, 
    # and no block_io is reported at all, because no device is scoped
    a = _make_file(scratch_any, "scoped.bin")
    b = _make_file(scratch_any, "other.bin")
    events = hla(_two_file_read(a, b, "lib.so_scope_inode(st.st_dev, st.st_ino)"))

    ino_a, ino_b = os.stat(a).st_ino, os.stat(b).st_ino
    page_events = _of(events, "mmap_fill") + _of(events, "readahead")
    assert sum(e["bytes"] for e in _of(events, "mmap_fill") if e["i_ino"] == ino_a) == SIZE
    assert [e for e in page_events if e["i_ino"] == ino_b] == []
    assert {_tags(e) for e in page_events if e["i_ino"] == ino_a} == {(4, 5, 1, 1, 3)}
    assert _of(events, "block_io") == []


def test_device_scope_covers_every_file_on_the_device(hla, scratch_any):
    # scope device only to check it admits every file on it
    a = _make_file(scratch_any, "first.bin")
    b = _make_file(scratch_any, "second.bin")
    scope = "lib.so_scope_dev((os.major(st.st_dev) << 20) | os.minor(st.st_dev))"
    events = hla(_two_file_read(a, b, scope))

    for f in (a, b):
        ino = os.stat(f).st_ino
        fills = [e for e in _of(events, "mmap_fill") if e["i_ino"] == ino]
        assert sum(e["bytes"] for e in fills) == SIZE
        assert {_tags(e) for e in fills} == {(4, 5, 1, 1, 3)}


def _nvme_disk_of(path):
    """Name of the whole NVMe disk (for example nvme0n1) that holds `path`."""
    st = os.stat(path)
    sysdev = Path(os.path.realpath(f"/sys/dev/block/{os.major(st.st_dev)}:{os.minor(st.st_dev)}"))
    if (sysdev / "partition").exists():
        sysdev = sysdev.parent
    return sysdev.name


def test_nvme_error_status_is_reported(hla, scratch):
    # A read past the end of the namespace is rejected by the controller with
    # "LBA Out of Range" (NVMe base specification, generic status 0x80). nvme-cli
    # sends it through the driver's ioctl path, which has no block-layer range
    # check. nvme_setup_cmd has no process filter, so the monitor records the
    # command although nvme-cli is not a tracked process.
    _require_physical_nvme(scratch)
    nvme = shutil.which("nvme")
    if nvme is None:
        pytest.skip("nvme-cli not installed")
    disk = _nvme_disk_of(scratch)
    lba = int(Path(f"/sys/block/{disk}/queue/logical_block_size").read_text())
    nsze = int(Path(f"/sys/block/{disk}/size").read_text()) * 512 // lba    # namespace size in blocks
    start = nsze + 1000                                      # first block after the end, plus a margin
    nblocks = 8
    sudo = [] if os.geteuid() == 0 else ["sudo", "-n"]
    sent = {}

    def send():
        sent["cp"] = subprocess.run(
            sudo + [nvme, "read", f"/dev/{disk}", f"--start-block={start}",
                    f"--block-count={nblocks - 1}",          # nvme-cli counts blocks from zero
                    f"--data-size={nblocks * lba}", f"--data={scratch / 'nvme_read_out.bin'}"],
            capture_output=True, text=True)

    events = hla("hold()\n", during=send)

    cp = sent["cp"]
    assert cp.returncode != 0, f"the controller accepted a read past the end: {cp.stdout}{cp.stderr}"
    cmds = [e for e in _of(events, "nvme_io")
            if e["disk"] == disk and e["opcode"] == 2 and e["slba"] == start]
    assert len(cmds) == 1, f"expected one failed read at block {start}, got {cmds}"
    c = cmds[0]
    assert c["status"] != 0
    assert (c["status"] >> 8) & 0x7 == 0 and c["status"] & 0xff == 0x80, \
        f"expected generic status 0x80 (LBA Out of Range), got {c['status']:#x}"
    assert c["nlb"] == nblocks - 1
    assert c["qid"] >= 1                                     # an IO queue, not the admin queue
    assert c["retries"] == 0                                 # a passthrough command is not retried
    assert c["lat_ns"] > 0 and c["ts_complete"] - c["ts_setup"] == c["lat_ns"]


def _last_health(events):
    return _of(events, "capture_health")[-1]


def test_nvme_health_counters_cover_the_commands(hla, scratch):
    # NVMe commands have no process filter, so other processes add to the
    # counters; compare with inequalities. nvme_setup_cmd_stored counts only the
    # commands that were stored at setup, so a failed store shows up only as an
    # error message (errstr_logged).
    _require_physical_nvme(scratch)
    size = 64 << 10
    f = _make_file(scratch, "nvme_count.bin", 1 << 20)
    events = hla(f"""
fd = os.open({str(f)!r}, os.O_WRONLY | os.O_DIRECT)
buf = mmap.mmap(-1, {size})
buf.write(b"\\x5a" * {size})
lib.so_getitem_enter(31, 0)
os.pwritev(fd, [buf], 0)
lib.so_getitem_exit(31, 0)
os.close(fd)
""")
    ours = [e for e in _of(events, "nvme_io")
            if e["tgid"] == hla.child_pid and e["idx"] == 31 and e["opcode"] == 1]
    assert ours
    h = _last_health(events)
    printed = len(_of(events, "nvme_io"))
    assert h["errstr_logged"] == 0 and h["errstr_dropped"] == 0
    assert h["nvme_complete_rq_emitted"] >= printed >= len(ours)
    assert h["nvme_setup_cmd_stored"] >= h["nvme_complete_rq_emitted"]

def test_capture_health_reports_nvme_counters(hla, scratch_any):
    h = _last_health(hla("pass\n"))
    for key in ("nvme_setup_cmd_stored", "nvme_complete_rq_emitted"):
        assert isinstance(h[key], int) and h[key] >= 0, key


def test_process_gated_health_counters_start_at_zero(hla, scratch_any):
    # These counters count only tracked processes, and the workload does no IO.
    h = _last_health(hla("pass\n"))
    assert (h["block_rq_issue_seen"], h["block_rq_issue_unstamped"],
            h["block_rq_complete_emitted"], h["block_rq_requeue_seen"]) == (0, 0, 0, 0)