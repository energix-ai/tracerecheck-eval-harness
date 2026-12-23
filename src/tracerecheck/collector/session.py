"""The collector process: runs bpftrace and writes each line it prints to a session file at once.

Started by control.py as ``python -m tracerecheck.collector``. Runs until SIGTERM or SIGINT, or until bpftrace
exits. On a signal bpftrace gets SIGINT, so that it still prints its END line.
"""

from __future__ import annotations

import argparse
import json
import os
import signal
import subprocess
import sys
import threading
import time
from collections.abc import Iterable, Iterator
from contextlib import contextmanager
from pathlib import Path
from types import FrameType
from typing import Any, TextIO

from ..files import open_regular
from . import bpftrace as bt
from .model import CollectorError, SessionStart, SessionStop
from .parse import parse_line
from .trust import Rule, only_root_can_change

BPFTRACE_EXIT_WAIT_S = 10
MAX_LINE_BYTES = 1 << 16  # a session line holds at most parse.RAW_MAX_BYTES of foreign text


def now_ns() -> int:
    return time.clock_gettime_ns(time.CLOCK_MONOTONIC)


def collect(
    cgroup_dir: Path,
    out_dir: Path,
    *,
    bpftrace: Path = bt.BPFTRACE,
    probe: Path = bt.PROBE,
    sysctl: Path = bt.UNPRIVILEGED_BPF,
    trusted: Rule = only_root_can_change,
    cgroup_root: Path = bt.CGROUP_FS,
    nonce: str | None = None,
) -> Path:
    """Trace the cgroup subtree ``cgroup_dir`` until told to stop; return the session file."""
    version = bt.preflight(bpftrace, probe, sysctl=sysctl, trusted=trusted)
    cgroup_id, level = bt.cgroup_id_and_level(cgroup_dir, cgroup_root)
    nonce = nonce or bt.new_nonce()
    path = out_dir / f"session-{now_ns()}.jsonl"
    with _create_private(path) as session:
        start = SessionStart(
            now_ns(), time.time_ns(), version, cgroup_id, level, bt.MAX_STRLEN, cgroup_dir=str(cgroup_dir)
        )
        _write(session, start.to_json())
        process = subprocess.Popen(
            bt.command(bpftrace, probe, cgroup_id, level, nonce),
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            env=bt.environment(),
        )
        try:
            with _signals_stop(process):
                _copy_lines(process.stdout or (), session, nonce)
        finally:
            _finish(process)
            _write(session, tally(path, process.returncode).to_json())
    return path


def _create_private(path: Path) -> TextIO:
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    return os.fdopen(fd, "w", encoding="utf-8")


def _write(session: TextIO, record: dict[str, Any]) -> None:
    session.write(json.dumps(record) + "\n")
    session.flush()  # the drain reads this file while it grows


def _copy_lines(lines: Iterable[bytes], session: TextIO, nonce: str) -> None:
    for line in lines:
        _write(session, parse_line(line, nonce, now_ns()).to_json())


@contextmanager
def _signals_stop(process: subprocess.Popen[bytes]) -> Iterator[None]:
    if threading.current_thread() is not threading.main_thread():
        yield
        return

    def handler(_number: int, _frame: FrameType | None) -> None:
        process.send_signal(signal.SIGINT)

    previous = {number: signal.signal(number, handler) for number in (signal.SIGTERM, signal.SIGINT)}
    try:
        yield
    finally:
        for number, old in previous.items():
            signal.signal(number, old)


def _finish(process: subprocess.Popen[bytes]) -> None:
    if process.poll() is None:
        process.send_signal(signal.SIGINT)
        try:
            process.wait(timeout=BPFTRACE_EXIT_WAIT_S)
        except subprocess.TimeoutExpired:
            process.kill()
    process.wait()
    if process.stdout:
        process.stdout.close()


def read_records(path: Path) -> Iterator[dict[str, Any]]:
    """The JSON objects of a session file. A line that is not one, such as the last after a crash, is ``unreadable``."""
    with open_regular(path) as handle:
        while line := handle.readline(MAX_LINE_BYTES + 1):
            if len(line) > MAX_LINE_BYTES:
                yield {"kind": "unreadable"}
                return  # the collector never writes such a line; the rest may be endless
            try:
                record = json.loads(line.decode("utf-8", "replace"))
            except (ValueError, RecursionError):
                record = None
            yield record if isinstance(record, dict) else {"kind": "unreadable"}


def tally(path: Path, exit_code: int | None) -> SessionStop:
    """Count what is in the file itself, so that the totals describe what a later reader will find."""
    end_seen, events, raw, lost = False, 0, 0, 0
    counters: dict[str, int] | None = None
    try:
        for record in read_records(path):
            kind = record.get("kind")
            if kind == "event":
                events += 1
                end_seen = end_seen or record["ev"]["type"] == "end"
            elif kind in ("other", "malformed"):
                raw += 1
            elif kind == "lost":
                lost += record["n"]
            elif kind == "kcount":
                counters = (counters or {}) | record["maps"]
    except OSError:
        return SessionStop(now_ns(), None, None, None, None, None, exit_code)
    return SessionStop(now_ns(), end_seen, events, raw, lost, counters, exit_code)


def main() -> int:
    parser = argparse.ArgumentParser(prog="tracerecheck.collector")
    parser.add_argument("--cgroup-dir", type=Path, required=True)
    parser.add_argument("--out-dir", type=Path, required=True)
    args = parser.parse_args()
    try:
        collect(args.cgroup_dir, args.out_dir)
    except CollectorError as error:
        print(error, file=sys.stderr)
        return 2
    return 0
