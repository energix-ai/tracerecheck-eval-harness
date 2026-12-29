"""Make sure the collector has read everything before it is told to stop.

A signal sent right after the workload races with the last events: they may still be in a buffer when bpftrace exits,
and its loss count is about events it had no room for. So on every CPU a marker process, pinned there, writes one file
and runs one program inside the traced subtree. Whether the CPUs share a buffer or each has its own, bpftrace reads the
events of one CPU in the order in which they were put in. Once the marker's two events are in the session file, so is
everything that CPU emitted before them.

Only events with the marker's own cgroup id and pid count, and only the first round decides. Later rounds just push
the first one through.
"""

from __future__ import annotations

import contextlib
import json
import os
import secrets
import shutil
import signal
import time
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Protocol

from . import cgroups
from .model import DrainOutcome, DrainResult, Event, Exec, FileChange, FileOp, event_from_json

MARKER_PROGRAM = "/usr/bin/true"
MARKER_ENV = {"PATH": "/usr/bin:/bin", "LANG": "C"}
REAP_TRIES = 200
REAP_PAUSE_S = 0.005


@dataclass(frozen=True, slots=True)
class DrainPolicy:
    push_every_s: float = 0.1
    timeout_s: float = 5.0
    max_rounds: int = 50
    poll_s: float = 0.01


class Host(Protocol):
    """The system calls a drain needs; tests replace them."""

    def usable_cpus(self) -> list[int]: ...
    def cpu_sets(self) -> tuple[list[int] | None, list[int] | None]:
        """The online CPUs and the traced subtree's cpuset; None when unreadable."""
        ...

    def make_work_dir(self, path: Path) -> None: ...
    def create_cgroup(self, name: str) -> tuple[Path, int]: ...
    def spawn_marker(self, cgroup: Path, cpu: int, target: Path) -> int: ...
    def reap(self, pid: int) -> bool: ...
    def kill(self, pid: int) -> None: ...
    def remove_cgroup(self, path: Path) -> bool: ...
    def remove_work_dir(self, path: Path) -> None: ...


class KernelHost:
    def __init__(self, traced: Path) -> None:
        self._traced = traced

    def usable_cpus(self) -> list[int]:
        return sorted(os.sched_getaffinity(0))

    def cpu_sets(self) -> tuple[list[int] | None, list[int] | None]:
        online = cgroups.cpu_list(Path("/sys/devices/system/cpu/online"))
        return online, cgroups.cpu_list(self._traced / "cpuset.cpus.effective")

    def make_work_dir(self, path: Path) -> None:
        path.mkdir(mode=0o700)

    def create_cgroup(self, name: str) -> tuple[Path, int]:
        path = self._traced / name
        return path, cgroups.create(path)

    def spawn_marker(self, cgroup: Path, cpu: int, target: Path) -> int:
        def body() -> None:
            os.sched_setaffinity(0, {cpu})
            cgroups.join(cgroup)
            os.close(os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600))
            os.execve(MARKER_PROGRAM, ["true"], MARKER_ENV)

        return cgroups.fork_child(body)

    def reap(self, pid: int) -> bool:
        try:
            return os.waitpid(pid, os.WNOHANG)[0] != 0
        except ChildProcessError:
            return True

    def kill(self, pid: int) -> None:
        with contextlib.suppress(ProcessLookupError):
            os.kill(pid, signal.SIGKILL)

    def remove_cgroup(self, path: Path) -> bool:
        return cgroups.remove(path)

    def remove_work_dir(self, path: Path) -> None:
        shutil.rmtree(path, ignore_errors=True)


class SessionReader:
    """Reads events from a session file that is still growing; a half-written last line waits for the next read."""

    def __init__(self, path: Path) -> None:
        self._path, self._position, self._partial = path, 0, b""

    def new_events(self) -> list[Event]:
        try:
            with self._path.open("rb") as handle:
                handle.seek(self._position)
                data = handle.read()
        except OSError:
            return []
        self._position += len(data)
        *lines, self._partial = (self._partial + data).split(b"\n")
        return [event for line in lines if (event := _event_in(line)) is not None]


def _event_in(line: bytes) -> Event | None:
    try:
        record = json.loads(line)
    except (ValueError, RecursionError):
        return None
    if not isinstance(record, dict) or record.get("kind") != "event":
        return None
    return event_from_json(record.get("ev"))


@dataclass(frozen=True, slots=True)
class _Marker:
    cpu: int
    cgroup_id: int | None = None
    pid: int | None = None


class Drain:
    """One drain of one session. Call ``run`` once."""

    def __init__(
        self,
        host: Host,
        session: Path,
        work_root: Path,
        *,
        prefix: str = "drain",
        policy: DrainPolicy | None = None,
        clock: Callable[[], float] = time.monotonic,
        sleep: Callable[[float], None] = time.sleep,
    ) -> None:
        self._host, self._prefix, self._policy = host, prefix, policy or DrainPolicy()
        self._clock, self._sleep = clock, sleep
        self._reader = SessionReader(session)
        self._work_dir = work_root / secrets.token_hex(8)
        self._exec_seen: set[tuple[int, int]] = set()
        self._write_seen: set[tuple[int, int]] = set()
        self._children: list[int] = []
        self._cgroups: list[Path] = []
        self._result = DrainResult()

    def run(self) -> DrainResult:
        """Never raises for a system error: that is outcome ``error``. Always reaps and removes what it made."""
        try:
            self._wait_for_first_round()
        except OSError as error:
            self._result.outcome, self._result.why = DrainOutcome.ERROR, type(error).__name__
        finally:
            self._clean_up()
        return self._result

    def _wait_for_first_round(self) -> None:
        result, policy = self._result, self._policy
        result.cpus = self._host.usable_cpus()
        if not result.cpus:
            result.why = "no usable CPU"
            return
        covers_all = self._covers_every_cpu(result.cpus)
        self._host.make_work_dir(self._work_dir)
        started = last_push = self._clock()
        first = self._fire()
        while True:
            self._note_new_events()
            result.missing_cpus = [m.cpu for m in first if not self._seen(m)]
            now = self._clock()
            if not result.missing_cpus:
                result.outcome = DrainOutcome.SEEN if covers_all else DrainOutcome.CPU_MISMATCH
                result.seconds = round(now - started, 6)
                return
            if now - started >= policy.timeout_s:
                result.outcome = DrainOutcome.TIMEOUT
                return
            if now - last_push >= policy.push_every_s and result.rounds < policy.max_rounds:
                self._fire()
                last_push = now
            self._sleep(policy.poll_s)

    def _covers_every_cpu(self, cpus: list[int]) -> bool:
        # A CPU without a marker proves nothing. The cpuset file is absent when that controller is off.
        online, cpuset = self._host.cpu_sets()
        return online == cpus and cpuset in (None, cpus)

    def _fire(self) -> list[_Marker]:
        self._result.rounds += 1
        return [self._start_marker(cpu) for cpu in self._result.cpus]

    def _start_marker(self, cpu: int) -> _Marker:
        number = self._result.rounds
        try:
            cgroup, cgroup_id = self._host.create_cgroup(f"{self._prefix}-{number}-{cpu}")
            self._cgroups.append(cgroup)
            self._result.cgroups.append(cgroup_id)
            pid = self._host.spawn_marker(cgroup, cpu, self._work_dir / f"{number}-{cpu}")
        except OSError:
            self._result.spawn_failed += 1
            return _Marker(cpu)
        self._children.append(pid)
        return _Marker(cpu, cgroup_id, pid)

    def _note_new_events(self) -> None:
        for event in self._reader.new_events():
            if isinstance(event, Exec):
                self._exec_seen.add((event.cg, event.pid))
            elif isinstance(event, FileChange) and event.op == FileOp.OPEN:
                self._write_seen.add((event.cg, event.pid))

    def _seen(self, marker: _Marker) -> bool:
        if marker.cgroup_id is None or marker.pid is None:
            return False
        key = (marker.cgroup_id, marker.pid)
        return key in self._exec_seen and key in self._write_seen

    def _clean_up(self) -> None:
        for pid in self._children:
            if not self._reaped(pid):
                self._host.kill(pid)
                self._reaped(pid)
        self._result.cgroups_left = sum(not self._host.remove_cgroup(path) for path in self._cgroups)
        self._host.remove_work_dir(self._work_dir)

    def _reaped(self, pid: int) -> bool:
        for _ in range(REAP_TRIES):
            if self._host.reap(pid):
                return True
            self._sleep(REAP_PAUSE_S)
        return False
