import json
import os
from itertools import count
from pathlib import Path

import pytest

from tracerecheck.collector import drain
from tracerecheck.collector.drain import Drain, DrainPolicy, KernelHost, SessionReader
from tracerecheck.collector.model import DrainOutcome


class Clock:
    now = 0.0

    def __call__(self):
        return self.now

    def sleep(self, seconds):
        self.now += seconds


class FakeHost:
    """Four CPUs. ``deliver(round, cpu)`` says whether a marker's events reach the session file."""

    def __init__(self, session, deliver=lambda number, cpu: True):
        self.session, self.deliver = session, deliver
        self.usable = [0, 1, 2, 3]
        self.online, self.cpuset = [0, 1, 2, 3], None
        self.ids = count(7000)
        self.markers, self.removed, self.reaped, self.killed, self.work_dirs = [], [], [], [], []
        self.unreapable = set()

    def usable_cpus(self):
        return self.usable

    def cpu_sets(self):
        return self.online, self.cpuset

    def make_work_dir(self, path):
        self.work_dirs.append(path)

    def create_cgroup(self, name):
        return Path("/cg") / name, next(self.ids)

    def spawn_marker(self, cgroup, cpu, target):
        _, number, _ = cgroup.name.split("-")
        cgroup_id = next(self.ids) - 1
        pid = 100 * int(number) + cpu
        self.markers.append((int(number), cpu, cgroup_id, pid))
        if self.deliver(int(number), cpu):
            self.emit(cgroup_id, pid)
        return pid

    def emit(self, cgroup_id, pid, kinds=("write", "exec")):
        exec_fields = {"ppid": 1, "file": "/usr/bin/true", "argv": [], "argv_len": 0, "argv_trunc": False}
        fields = {
            "write": {"op": "open", "path": "/x", "abs": True, "name_trunc": False},
            "unlink": {"op": "unlink", "path": "/x", "abs": True, "name_trunc": False},
            "exec": exec_fields | {"file_trunc": False},
        }
        with self.session.open("a") as handle:
            for kind in kinds:
                event = {
                    "type": "exec" if kind == "exec" else "write",
                    "ts": 1,
                    "cg": cgroup_id,
                    "pid": pid,
                    "comm": "x",
                }
                handle.write(json.dumps({"kind": "event", "recv": 1, "ev": event | fields[kind]}) + "\n")

    def reap(self, pid):
        self.reaped.append(pid)
        return pid not in self.unreapable

    def kill(self, pid):
        self.killed.append(pid)
        self.unreapable.discard(pid)

    def remove_cgroup(self, path):
        self.removed.append(path.name)
        return True

    def remove_work_dir(self, path):
        self.work_dirs.remove(path)


def run(host, clock=None, **policy):
    clock = clock or Clock()
    drain = Drain(host, host.session, Path("/work"), policy=DrainPolicy(**policy), clock=clock, sleep=clock.sleep)
    return drain.run()


def test_seen_in_the_first_round(session_file):
    host = FakeHost(session_file)
    result = run(host)
    assert (result.outcome, result.rounds, result.missing_cpus) == (DrainOutcome.SEEN, 1, [])
    assert result.cgroups == [marker[2] for marker in host.markers]
    assert host.removed == ["drain-1-0", "drain-1-1", "drain-1-2", "drain-1-3"]
    assert sorted(host.reaped) == [100, 101, 102, 103]
    assert host.work_dirs == []


def test_later_rounds_push_the_first_one_through(session_file):
    host = FakeHost(session_file, deliver=lambda number, cpu: cpu != 2)
    original = host.spawn_marker

    def spawn(cgroup, cpu, target):
        pid = original(cgroup, cpu, target)
        if pid == 402:
            _, _, cgroup_id, first_pid = host.markers[2]
            host.emit(cgroup_id, first_pid)
        return pid

    host.spawn_marker = spawn
    result = run(host)
    assert (result.outcome, result.rounds) == (DrainOutcome.SEEN, 4)
    assert result.seconds == pytest.approx(0.3, abs=0.05)
    assert len(host.removed) == 16


def test_a_later_round_does_not_stand_in_for_the_first(session_file):
    result = run(FakeHost(session_file, deliver=lambda number, cpu: (number, cpu) != (1, 0)))
    assert (result.outcome, result.missing_cpus) == (DrainOutcome.TIMEOUT, [0])


def test_timeout_is_bounded(session_file):
    clock = Clock()
    result = run(FakeHost(session_file, deliver=lambda number, cpu: False), clock)
    assert (result.outcome, result.seconds, result.missing_cpus) == (DrainOutcome.TIMEOUT, None, [0, 1, 2, 3])
    assert 5.0 <= clock.now < 5.1
    assert result.rounds <= 50


def test_rounds_are_capped(session_file):
    host = FakeHost(session_file, deliver=lambda number, cpu: False)
    assert run(host, max_rounds=3).rounds == 3
    assert len(host.markers) == len(host.removed) == 12


@pytest.mark.parametrize(
    "forge",
    [
        lambda host, cgroup_id, pid: host.emit(cgroup_id + 1000, pid),
        lambda host, cgroup_id, pid: host.emit(cgroup_id, pid + 1000),
        lambda host, cgroup_id, pid: host.emit(cgroup_id, pid, ["exec"]),
        lambda host, cgroup_id, pid: host.emit(cgroup_id, pid, ["write"]),
        lambda host, cgroup_id, pid: host.emit(cgroup_id, pid, ["exec", "unlink"]),
    ],
    ids=["other cgroup", "other pid", "exec only", "write only", "not an open"],
)
def test_only_the_markers_own_two_events_count(session_file, forge):
    host = FakeHost(session_file, deliver=lambda number, cpu: False)
    original = host.spawn_marker

    def spawn(cgroup, cpu, target):
        pid = original(cgroup, cpu, target)
        forge(host, host.markers[-1][2], pid)
        return pid

    host.spawn_marker = spawn
    assert run(host, timeout_s=0.3).outcome is DrainOutcome.TIMEOUT


@pytest.mark.parametrize(
    ("online", "cpuset", "expected"),
    [
        ([0, 1, 2, 3], [0, 1, 2, 3], DrainOutcome.SEEN),
        ([0, 1, 2, 3, 4], None, DrainOutcome.CPU_MISMATCH),
        ([0, 1, 2, 3], [0, 1], DrainOutcome.CPU_MISMATCH),
        (None, None, DrainOutcome.CPU_MISMATCH),
    ],
)
def test_every_cpu_has_to_be_covered(session_file, online, cpuset, expected):
    host = FakeHost(session_file)
    host.online, host.cpuset = online, cpuset
    assert run(host).outcome is expected


def test_a_marker_that_cannot_start_is_not_seen(session_file):
    host = FakeHost(session_file)
    original = host.spawn_marker

    def spawn(cgroup, cpu, target):
        if cgroup.name == "drain-1-3":
            raise OSError("fork")
        return original(cgroup, cpu, target)

    host.spawn_marker = spawn
    result = run(host)
    assert (result.outcome, result.spawn_failed, result.missing_cpus) == (DrainOutcome.TIMEOUT, 1, [3])
    assert "drain-1-3" in host.removed


def test_system_error_is_an_outcome(session_file):
    host = FakeHost(session_file)
    host.make_work_dir = lambda path: Path("/nonexistent/x").mkdir()
    host.remove_work_dir = lambda path: None
    result = run(host)
    assert (result.outcome, result.why) == (DrainOutcome.ERROR, "FileNotFoundError")


def test_no_cpu(session_file):
    host = FakeHost(session_file)
    host.usable = []
    host.remove_work_dir = lambda path: None
    assert run(host).outcome is DrainOutcome.ERROR


def test_stuck_marker_is_killed(session_file):
    host = FakeHost(session_file)
    host.unreapable = {101}
    run(host)
    assert host.killed == [101]


def test_half_written_line_is_read_later(session_file):
    reader = SessionReader(session_file)
    line = json.dumps({"kind": "event", "ev": {"type": "fork", "ts": 1, "cg": 2, "pid": 3, "child": 4}}) + "\n"
    session_file.write_text(line[:20])
    assert reader.new_events() == []
    with session_file.open("a") as handle:
        handle.write(line[20:] + "garbage\n[1]\n" + '{"kind": "lost", "n": 1}\n')
    assert [event.child for event in reader.new_events()] == [4]
    assert reader.new_events() == []


def test_real_marker_process_writes_execs_and_is_cleaned_up(tmp_path):
    """The real host on a plain directory: everything but the kernel's cgroup files."""
    host = KernelHost(tmp_path)
    work = tmp_path / "work"
    host.make_work_dir(work)
    cgroup, cgroup_id = host.create_cgroup("drain-1-0")
    assert cgroup_id == cgroup.stat().st_ino
    (cgroup / "cgroup.procs").touch()
    pid = host.spawn_marker(cgroup, host.usable_cpus()[0], work / "1-0")
    while not host.reap(pid):
        pass
    assert (cgroup / "cgroup.procs").read_text() == str(pid)
    assert (work / "1-0").exists()
    host.remove_work_dir(work)
    assert not work.exists()


def test_marker_runs_on_its_own_cpu_and_writes_its_file(tmp_path, monkeypatch):
    program = tmp_path / "program"
    program.write_text(f"#!/bin/sh\ngrep Cpus_allowed_list /proc/self/status > {tmp_path}/seen\n")
    program.chmod(0o755)
    monkeypatch.setattr(drain, "MARKER_PROGRAM", str(program))
    (tmp_path / "cgroup.procs").touch()
    for cpu in {min(os.sched_getaffinity(0)), max(os.sched_getaffinity(0))}:
        target = tmp_path / f"1-{cpu}"
        pid = KernelHost(tmp_path).spawn_marker(tmp_path, cpu, target)
        assert os.waitpid(pid, 0)[1] == 0
        assert (tmp_path / "seen").read_text().split() == ["Cpus_allowed_list:", str(cpu)]
        assert target.exists()
        assert (tmp_path / "cgroup.procs").read_text() == str(pid)
