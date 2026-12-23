"""Cgroup v2 directories, child processes inside them, and the kernel's CPU lists."""

from __future__ import annotations

import errno
import os
import time
from collections.abc import Callable
from pathlib import Path

REMOVE_TRIES = 200
REMOVE_PAUSE_S = 0.001


def create(path: Path) -> int:
    """Make a cgroup and return its id."""
    path.mkdir()
    return path.stat().st_ino


def remove(path: Path) -> bool:
    """Remove a cgroup, waiting briefly for its last process to leave. False when it is still there."""
    for _ in range(REMOVE_TRIES):
        try:
            path.rmdir()
            return True
        except FileNotFoundError:
            return True
        except OSError as error:
            if error.errno != errno.EBUSY:
                return False
            time.sleep(REMOVE_PAUSE_S)
    return False


def join(path: Path) -> None:
    """Move the calling process into the cgroup."""
    fd = os.open(path / "cgroup.procs", os.O_WRONLY | os.O_CLOEXEC)
    try:
        os.write(fd, str(os.getpid()).encode("ascii"))
    finally:
        os.close(fd)


def fork_child(body: Callable[[], None]) -> int:
    """Run ``body`` in a forked child, which is expected to exec, and return the child's pid."""
    pid = os.fork()
    if pid == 0:
        try:
            body()
        finally:
            os._exit(127)
    return pid


def cpu_list(path: Path) -> list[int] | None:
    """The CPUs in a kernel list file such as ``0-3,5``. None when it is missing, empty or malformed."""
    try:
        return _parse_cpu_list(path.read_text(encoding="ascii"))
    except (OSError, ValueError):
        return None


def _parse_cpu_list(text: str) -> list[int] | None:
    cpus: set[int] = set()
    for part in text.strip().split(","):
        low, _, high = part.partition("-")
        first, last = int(low), int(high or low)
        if not 0 <= first <= last:
            return None
        cpus.update(range(first, last + 1))
    return sorted(cpus)
