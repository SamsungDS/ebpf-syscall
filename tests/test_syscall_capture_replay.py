# SPDX-License-Identifier: Apache-2.0
"""Capture a small file workload with syscall_monitor and replay it.

The test needs root (the tracer attaches BPF programs) and the built
binaries next to the sources; it is skipped otherwise:

    make syscall_monitor syscall_replayer
    sudo python3 -m unittest tests.test_syscall_capture_replay -v

The workload opens a one MiB file, reads it by pread, read after lseek,
readv, a memory mapping, a duplicated descriptor and from a forked
child, then opens it by a relative path.  The checks are the ones the
capture exists for: every record carries its result, the requested and
returned byte counts of every read agree, the position of a plain read
is known, the descriptor's device and inode identify the file, the
child's reads are attributed to the child, the loss trailer reports no
drop, and a replay against a copy of the directory re-reads exactly the
captured bytes with no mismatch.
"""
import json
import os
import shutil
import subprocess
import sys
import tempfile
import textwrap
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
MONITOR = ROOT / "syscall_monitor"
REPLAYER = ROOT / "syscall_replayer"

WORKLOAD = textwrap.dedent(
    """
    import mmap, os, sys
    d = sys.argv[1]
    p = os.path.join(d, "data.bin")
    fd = os.open(p, os.O_RDONLY)
    assert len(os.pread(fd, 4096, 8192)) == 4096
    os.lseek(fd, 65536, os.SEEK_SET)
    assert len(os.read(fd, 12345)) == 12345
    m = mmap.mmap(fd, 1 << 20, prot=mmap.PROT_READ)
    m[0]
    m[500000]
    m.close()
    fd2 = os.dup(fd)
    assert os.readv(fd2, [bytearray(100), bytearray(200)]) == 300
    pid = os.fork()
    if pid == 0:
        os.read(fd, 10)
        os._exit(0)
    os.waitpid(pid, 0)
    os.close(fd2)
    os.close(fd)
    os.chdir(d)
    fd = os.open("data.bin", os.O_RDONLY)
    os.fstat(fd)
    os.close(fd)
    os.stat(p)
    """
)


def load_capture(path):
    rows = [json.loads(l) for l in open(path) if l.strip()]
    meta = next(r for r in rows if r["type"] == "meta")
    loss = next(r for r in rows if r["type"] == "loss")
    calls = [r for r in rows if r["type"] == "call"]
    return meta, calls, loss


@unittest.skipUnless(os.geteuid() == 0, "needs root to attach BPF programs")
@unittest.skipUnless(MONITOR.exists() and REPLAYER.exists(), "build syscall_monitor and syscall_replayer first")
class CaptureReplayTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = Path(tempfile.mkdtemp(prefix="sc-capture-"))
        cls.data = cls.tmp / "data.bin"
        cls.data.write_bytes(os.urandom(1 << 20))
        cls.work = cls.tmp / "work.py"
        cls.work.write_text(WORKLOAD)
        cls.capture = cls.tmp / "capture.jsonl"
        cmd = [
            str(MONITOR),
            "--jsonl-out",
            str(cls.capture),
            "--label",
            "unit",
            "--quiet",
            "--exec",
            "--",
            sys.executable,
            str(cls.work),
            str(cls.tmp),
        ]
        cls.proc = subprocess.run(cmd, capture_output=True, text=True)
        cls.meta, cls.calls, cls.loss = load_capture(cls.capture)
        st = os.stat(cls.data)
        cls.ino = st.st_ino
        cls.dev = f"{os.major(st.st_dev)}:{os.minor(st.st_dev)}"
        cls.file_calls = [c for c in cls.calls if c.get("ino") == cls.ino]

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def test_workload_ran_under_capture(self):
        self.assertEqual(self.proc.returncode, 0, self.proc.stderr)
        self.assertEqual(self.meta["schema"], "syscall-capture-v2")
        self.assertEqual(self.loss["command_exit"], 0)

    def test_no_loss(self):
        self.assertEqual(self.loss["ringbuf_drops"], 0)
        self.assertEqual(self.loss["stash_fail"], 0)
        self.assertEqual(self.loss["iov_truncated"], 0)
        self.assertEqual(self.loss["records"], len(self.calls))

    def test_every_record_is_joined(self):
        for c in self.calls:
            self.assertIn("ret", c, c)
            self.assertGreaterEqual(c["ts_exit_ns"], c["ts_enter_ns"], c)

    def test_reads_carry_identity_and_bytes(self):
        reads = [c for c in self.file_calls if c["name"] in ("pread64", "read", "readv")]
        names = {c["name"] for c in reads}
        self.assertEqual(names, {"pread64", "read", "readv"})
        for c in reads:
            self.assertEqual(c["dev"], self.dev)
            self.assertEqual(c["ftype"], "reg")
            self.assertEqual(c["ret"], c["count"], c)
            self.assertTrue(c["offset_known"], c)
        pread = next(c for c in reads if c["name"] == "pread64")
        self.assertEqual((pread["offset"], pread["count"]), (8192, 4096))
        read = next(c for c in reads if c["name"] == "read" and c["count"] == 12345)
        self.assertEqual(read["offset"], 65536, "plain read records the file position")
        readv = next(c for c in reads if c["name"] == "readv")
        self.assertEqual((readv["count"], readv["iovcnt"]), (300, 2))

    def test_mapping_and_duplicate(self):
        maps = [c for c in self.file_calls if c["name"] == "mmap"]
        self.assertEqual(len(maps), 1)
        self.assertEqual(maps[0]["count"], 1 << 20)
        self.assertEqual(maps[0]["addr"], maps[0]["ret"])
        unmaps = [c for c in self.calls if c["name"] == "munmap" and c["addr"] == maps[0]["addr"]]
        self.assertEqual(len(unmaps), 1)
        dups = [c for c in self.file_calls if c["name"] == "fcntl" and c["flags"] in (0, 1030)]
        self.assertTrue(dups, "python's os.dup is an F_DUPFD_CLOEXEC fcntl")

    def test_child_is_followed(self):
        clone = next(c for c in self.calls if c["name"] in ("clone", "clone3") and c["ret"] > 0)
        child = clone["ret"]
        child_reads = [c for c in self.file_calls if c["tgid"] == child and c["name"] == "read"]
        self.assertEqual([c["count"] for c in child_reads], [10])

    def test_paths_are_recorded(self):
        opens = [c for c in self.calls if c["name"] == "openat" and c["path"].endswith("data.bin")]
        self.assertEqual(len(opens), 2)
        absolute = next(c for c in opens if c["path"].startswith("/"))
        self.assertEqual(absolute["path"], str(self.data))
        relative = next(c for c in opens if not c["path"].startswith("/"))
        self.assertEqual(relative["cwd"], str(self.tmp))
        stats = [c for c in self.calls if c["name"] in ("newfstatat", "statx") and c["path"] == str(self.data)]
        self.assertTrue(stats)

    def test_replay_rereads_the_capture(self):
        copy = self.tmp / "copy"
        copy.mkdir()
        shutil.copy(self.data, copy / "data.bin")
        summary = self.tmp / "replay.json"
        cmd = [
            str(REPLAYER),
            str(self.capture),
            "--map",
            f"{self.tmp}={copy}",
            "--summary",
            str(summary),
        ]
        subprocess.run(cmd, capture_output=True, text=True)
        s = json.loads(summary.read_text())
        self.assertEqual(s["mismatch"], 0, s)
        self.assertEqual(s["bytes_read"], s["bytes_expected"], s)
        # the data file's reads are in the copy; reads of the interpreter's
        # own files outside the mapped directory replay from the originals
        file_bytes = sum(c["ret"] for c in self.file_calls if c["name"] in ("read", "pread64", "readv"))
        self.assertEqual(file_bytes, 4096 + 12345 + 300 + 10)
        self.assertGreaterEqual(s["bytes_expected"], file_bytes)
        self.assertEqual(s["records"], len(self.calls))
        self.assertEqual(s["thread_groups"], 2)
        self.assertEqual(s["unsupported"], 0)

    def test_dry_run_counts_only(self):
        summary = self.tmp / "dry.json"
        subprocess.run([str(REPLAYER), str(self.capture), "--dry-run", "--summary", str(summary)], capture_output=True)
        s = json.loads(summary.read_text())
        self.assertTrue(s["dry_run"])
        self.assertEqual(s["records"], len(self.calls))
        self.assertEqual(s["bytes_read"], 0)


if __name__ == "__main__":
    unittest.main()
