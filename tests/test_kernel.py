"""Tests that load the real probe. Skipped, not passed, unless run as root with --kernel.

sudo /opt/tracerecheck/bin/pip install pytest==9.0.3
sudo /opt/tracerecheck/bin/python -m pytest -p no:cacheprovider tests/test_kernel.py --kernel
"""

import multiprocessing
import os
import pwd
import shutil
import socket
import subprocess
import tempfile
import time
from pathlib import Path

import pytest

from tracerecheck.audit import Untouched, Verdict, audit
from tracerecheck.collector import CollectorError, DrainOutcome, record, summarize
from tracerecheck.collector.bpftrace import PROBE, require_trusted_install
from tracerecheck.collector.model import Connect, Exec, FileChange
from tracerecheck.collector.summary import Alarm, Status

USER = "nobody"
PROGRAMS = 200


@pytest.fixture(autouse=True)
def kernel_only(request):
    if not request.config.getoption("--kernel"):
        pytest.skip("loads a kernel probe: needs root, bpftrace 0.20.2 and --kernel")


@pytest.fixture
def work(tmp_path_factory):
    """A directory the command's user can write to and reach."""
    path = tmp_path_factory.mktemp("work")
    os.chown(path, pwd.getpwnam(USER).pw_uid, -1)
    path.parent.chmod(0o711)
    path.parent.parent.chmod(0o711)
    return path


def run(tmp_path, *command):
    recording = record(command, USER, tmp_path / "state")
    return recording, summarize(recording)


def test_events_of_a_command(tmp_path, work):
    recording, summary = run(tmp_path, "cp", "/etc/hostname", str(work / "copy.txt"))
    assert (summary.status, summary.alarms) == (Status.COMPLETE, [])
    assert recording.command_exit == 0
    assert recording.report.check.outcome is DrainOutcome.SEEN
    assert any(isinstance(e, Exec) and e.argv[0] == "cp" for e in summary.events)
    assert any(isinstance(e, FileChange) and e.path.endswith("/copy.txt") for e in summary.events)
    assert isinstance(summary.events[0], Exec), "the recorder's own work shows up in the recording"


def test_non_ascii_name(tmp_path, work):
    name = "€™-café.json"
    _, summary = run(tmp_path, "touch", str(work / name))
    assert (summary.status, summary.bad_names) == (Status.COMPLETE, 0)
    assert [e.path for e in summary.events if isinstance(e, FileChange) and e.path.endswith(name)]


def test_long_non_ascii_name_is_cut_not_invalid(tmp_path, work):
    _, summary = run(tmp_path, "touch", str(work / ("\u53d1" * 19)))
    assert summary.status is Status.COMPLETE
    cut = [e.path for e in summary.events if isinstance(e, FileChange) and e.name_trunc]
    assert [path for path in cut if path.endswith("/" + "\u53d1" * 15)]


def test_path_lacks_the_mount_point(tmp_path):
    """/dev is a file system of its own. So a change that seems to be elsewhere may be in the folder."""
    _, summary = run(tmp_path, "sh", "-c", "echo x > /dev/null")
    assert summary.status is Status.COMPLETE
    paths = [event.path for event in summary.events if isinstance(event, FileChange)]
    assert "/null" in paths
    assert "/dev/null" not in paths
    answers = audit([Untouched("file", ["/dev/null"]), Untouched("folder", ["/dev/"])], summary)
    assert [answer.verdict for answer in answers] == [Verdict.UNKNOWN, Verdict.UNKNOWN]


@pytest.mark.parametrize("attempt", range(20))
def test_last_events_of_a_burst(tmp_path, work, attempt):
    """Four workers at once, stopped right after the last one."""
    script = f"for w in 1 2 3 4; do (for i in 1 2 3; do /usr/bin/touch {work}/$w-$i; done) & done; wait"
    _, summary = run(tmp_path, "sh", "-c", script)
    assert summary.alarms == []
    opened = {e.path.rsplit("/", 1)[-1] for e in summary.events if isinstance(e, FileChange)}
    assert opened >= {f"{w}-{i}" for w in range(1, 5) for i in range(1, 4)}


def test_nothing_is_left_behind(tmp_path):
    recording, _ = run(tmp_path, "true")
    assert not list(Path("/sys/fs/cgroup").glob("tracerecheck-*"))
    assert sorted(path.name.split("-")[0] for path in recording.directory.iterdir()) == [
        "collector.log",
        "recording.json",
        "session",
    ]
    found = subprocess.run(["pgrep", "-x", "bpftrace"], capture_output=True, check=False)
    assert found.returncode == 1


def make_and_remove(folders, stop):
    while not stop.is_set():
        for folder in folders:
            folder.mkdir()
        for folder in folders:
            folder.rmdir()


def start_programs(started, stop):
    """Once the recorded command runs, start programs next to it, each in a new cgroup of its own."""
    script = 'echo $$ > "$1/cgroup.procs" && exec /usr/bin/true'
    while not stop.is_set() and started.value < PROGRAMS:
        for command in Path("/sys/fs/cgroup").glob("tracerecheck-*/command"):
            if (command / "cgroup.procs").read_text():
                folder = command / f"p{started.value}"
                folder.mkdir()
                subprocess.run(["sh", "-c", script, "sh", str(folder)], check=True)
                folder.rmdir()
                started.value += 1
        time.sleep(0.02)


@pytest.fixture
def busy_cgroups():
    """Other cgroups come and go all the time. The value counts the programs started in the recorded one."""
    top = Path("/sys/fs/cgroup") / f"tr-test-{os.getpid()}"
    top.mkdir()
    stop = multiprocessing.Event()
    started = multiprocessing.Value("i", 0)
    workers = [multiprocessing.Process(target=start_programs, args=(started, stop))]
    for number in range(4):
        folders = [top / f"w{number}-{i}" for i in range(10)]
        workers.append(multiprocessing.Process(target=make_and_remove, args=(folders, stop)))
    for worker in workers:
        worker.start()
    yield started
    stop.set()
    for worker in workers:
        worker.join()
    top.rmdir()


@pytest.mark.parametrize("attempt", range(3))
def test_cgroups_that_come_and_go_do_not_break_the_recording(tmp_path, busy_cgroups, attempt):
    """bpftrace 0.20.2 aborted here while the probe asked it for cgroup paths."""
    recording, summary = run(tmp_path, "sleep", "7")
    assert busy_cgroups.value == PROGRAMS
    assert (recording.command_exit, summary.status, summary.alarms) == (0, Status.COMPLETE, [])
    assert sum(isinstance(e, Exec) and e.argv == ["/usr/bin/true"] for e in summary.events) == PROGRAMS


@pytest.fixture
def root_dir():
    """A directory with nothing but root's directories above it, unlike those of pytest below /tmp."""
    path = Path(tempfile.mkdtemp(prefix="tr-", dir="/var/lib"))
    path.chmod(0o755)
    yield path
    shutil.rmtree(path)


def test_copy_somebody_else_can_change_is_refused(root_dir):
    """The same check as in test_trust.py, with real owners."""
    package = Path(shutil.copytree(PROBE.parent.parent, root_dir / "tracerecheck"))
    probe = package / "collector" / "probe.bt"
    os.system(f"chown -R root:root {root_dir} && chmod -R go-w {root_dir}")  # noqa: S605
    require_trusted_install(probe)
    somebody = pwd.getpwnam(USER).pw_uid
    for path in (root_dir, package, package / "collector", package / "cli.py", probe):
        os.chown(path, somebody, -1)
        with pytest.raises(CollectorError, match="can change"):
            require_trusted_install(probe)
        os.chown(path, 0, -1)
        mode = path.stat().st_mode & 0o777
        path.chmod(mode | 0o020)
        with pytest.raises(CollectorError, match="can change"):
            require_trusted_install(probe)
        path.chmod(mode)
    require_trusted_install(probe)


@pytest.mark.parametrize(("name", "expected"), [("docker.sock", [Alarm.HANDED_OVER]), ("other.sock", [])])
def test_connection_to_a_container_daemon_is_noticed(tmp_path, root_dir, name, expected):
    path = root_dir / name
    with socket.socket(socket.AF_UNIX) as daemon:
        daemon.bind(str(path))
        path.chmod(0o777)
        daemon.listen()
        _, summary = run(tmp_path, *connect_to(path))
    assert [event.dest for event in summary.events if isinstance(event, Connect)] == [str(path)]
    assert summary.alarms == expected


def test_long_address_is_whole_or_marked_as_cut(tmp_path, root_dir):
    path = root_dir / ("s" * 60)
    _, summary = run(tmp_path, *connect_to(path))
    [event] = [event for event in summary.events if isinstance(event, Connect)]
    assert str(path).startswith(event.dest)
    assert event.dest_trunc == (event.dest != str(path))


def connect_to(path):
    code = "import socket, sys; socket.socket(socket.AF_UNIX).connect_ex(sys.argv[1])"
    return ["/usr/bin/python3", "-I", "-c", code, str(path)]


def test_long_names_are_marked_in_every_kind_of_line(tmp_path, work):
    whole, cut = "w" * 47, "c" * 60
    script = f"touch {whole} {cut}; mv {cut} {cut}2; rm {cut}2"
    _, summary = run(tmp_path, "sh", "-c", f"cd {work} && {script}")
    changes = [event for event in summary.events if isinstance(event, FileChange)]
    seen = {(str(event.op), event.path.rsplit("/", 1)[-1][0], event.name_trunc) for event in changes}
    assert seen == {("open", "w", False), ("open", "c", True), ("rename", "c", True), ("unlink", "c", True)}
