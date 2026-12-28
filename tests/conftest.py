import itertools, json, os, select, shutil, subprocess, sys, tempfile, time
from pathlib import Path
import pytest

ROOT = Path(__file__).resolve().parent.parent
MONITOR = ROOT / "build" / "hla_monitor"
MARKER_SO = ROOT / "build" / "libstorage_overlay_marker.so"
MON_START_TIMEOUT_SEC = 5
MON_STOP_TIMEOUT_SEC = 10

def _is_wsl() -> bool:
    try:
        return "microsoft" in Path("/proc/version").read_text().lower()
    except OSError:
        return False

# On WSL2 the test runs in its own PID namespace, but the kernel reports PIDs of the
# initial namespace. --root_pid names a number the kernel never reports, so the
# monitor cannot find the workload through it. On WSL the workload therefore
# registers itself with a marker call: so_set_rank(-1) stores rank 0, which is
# reported as src_rank -1, the same as no rank. Elsewhere nothing is added, so the
# --root_pid path stays under test.
SELF_REGISTER = "lib.so_set_rank(-1)\n" if _is_wsl() else ""

# Code that runs first in the workload child (python -c PRELUDE + workload).
# argv[1]: pipe the child waits on until the monitor is attached.
# argv[2]: pipe that hold() waits on, so a test can keep the child (and with it
#          the monitor) alive while the test itself does something else.
PRELUDE = f"""
import ctypes, mmap, os, sys
lib = ctypes.CDLL({str(MARKER_SO)!r})
for n in ("so_getitem_enter", "so_getitem_exit", "so_scope_inode"):
    getattr(lib, n).argtypes = [ctypes.c_long, ctypes.c_long]
for n in ("so_op_enter", "so_op_exit", "so_set_rank", "so_scope_dev"):
    getattr(lib, n).argtypes = [ctypes.c_long]
def hold():
    os.read(int(sys.argv[2]), 1)
def read_direct(fd, size, chunk=65536):
    # One small read at a time: each request is issued by this thread. A single
    # large read can leave requests queued, and a kernel thread then issues them,
    # which the monitor does not attribute to this process.
    buf = mmap.mmap(-1, chunk)
    for off in range(0, size, chunk):
        os.preadv(fd, [buf], off)
os.read(int(sys.argv[1]), 1)          # wait until the monitor is attached
{SELF_REGISTER}"""

_run_ids = itertools.count()

@pytest.fixture
def on_wsl():
    return _is_wsl()

@pytest.fixture
def test_dir():
    d = os.environ.get("HLA_TEST_DIR")
    if not d:
        pytest.skip("set HLA_TEST_DIR to a directory on a real block device")
    st = os.stat(d)
    if not Path(f"/sys/dev/block/{os.major(st.st_dev)}:{os.minor(st.st_dev)}").exists():
        pytest.skip(f"{d} is not on a block device")
    return Path(d)

@pytest.fixture
def scratch(test_dir):
    """A private directory under HLA_TEST_DIR, removed after the test."""
    d = Path(tempfile.mkdtemp(dir=test_dir, prefix="hla_"))
    yield d
    shutil.rmtree(d, ignore_errors=True)

@pytest.fixture
def scratch_any():
    """A private directory for tests that need no block device.

    Use it for tests that check only page-cache events and tags. It works on
    HLA_TEST_DIR when that is set, otherwise on the system temp directory. It
    skips on tmpfs/ramfs and on 9p (v9fs, such as /mnt/c on WSL), where
    page-cache events are not expected, so set HLA_TEST_DIR to a directory on
    the Linux disk if the temp directory or the current one is such a mount.
    """
    d = Path(tempfile.mkdtemp(dir=os.environ.get("HLA_TEST_DIR") or None, prefix="hla_"))
    try:
        fs = subprocess.run(["stat", "-f", "-c", "%T", str(d)],
                            capture_output=True, text=True).stdout.strip()
        if fs in ("tmpfs", "ramfs", "v9fs", "9p"):
            pytest.skip(f"{d} is on {fs} (memory or network filesystem, e.g. /mnt/c on WSL); "
                        "set HLA_TEST_DIR to a directory on the Linux disk")
        yield d
    finally:
        shutil.rmtree(d, ignore_errors=True)

@pytest.fixture
def hla(tmp_path):
    if sys.platform != "linux" or not MONITOR.exists() or not MARKER_SO.exists():
        pytest.skip("Linux and built hla_monitor + marker .so required")
    sudo = [] if os.geteuid() == 0 else ["sudo", "-n"]
    if sudo and subprocess.run(sudo + ["true"]).returncode != 0:
        pytest.skip("needs root or passwordless sudo")

    def run(workload: str, timeout: float = 60.0, during=None) -> list[dict]:
        """Run `workload` (python source) in a child tracked by hla_monitor.

        during: optional callable. It runs in the test process after the monitor
        is attached and while the child is alive, if the workload ends with
        hold(). Use it to generate IO from a process the monitor does not track.
        The child's pid is available as run.child_pid afterwards.
        """
        n = next(_run_ids)
        out = tmp_path / f"ev{n}.jsonl"
        run.stderr_path = tmp_path / f"mon{n}.err"      # the monitor's stderr, kept for the test
        r, w = os.pipe()
        r2, w2 = os.pipe()
        child = subprocess.Popen(
            [sys.executable, "-c", PRELUDE + workload, str(r), str(r2)],
            pass_fds=(r, r2))
        os.close(r); os.close(r2)
        run.child_pid = child.pid
        mon = subprocess.Popen(
            sudo + [str(MONITOR), "--root_pid", str(child.pid),
                    "--jsonl", str(out), "--marker_so", str(MARKER_SO)],
            stdout=subprocess.PIPE, stderr=open(run.stderr_path, "wb"),
            text=True)
        try:
            deadline = time.time() + MON_START_TIMEOUT_SEC
            while time.time() < deadline:
                if select.select([mon.stdout], [], [], 0.2)[0] and \
                        "sidecar_ready" in mon.stdout.readline():
                    break
            else:
                pytest.fail("hla_monitor never became ready")
            os.write(w, b"go")
            if during is not None:
                during()
            os.write(w2, b"x")
            assert child.wait(timeout) == 0
            mon.wait(timeout=MON_STOP_TIMEOUT_SEC)
        finally:
            os.close(w); os.close(w2)
            for p in (child, mon):
                if p.poll() is None:
                    p.kill()
        return [json.loads(l) for l in out.read_text().splitlines() if l.strip()]
    run.child_pid = None
    run.stderr_path = None
    return run
