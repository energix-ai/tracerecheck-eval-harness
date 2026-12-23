"""Start and stop the collector process, in the order that keeps the last events.

start: launch it, wait until every probe is attached, then drain once. If that drain is not seen the workload must not
run, because the stop could not be trusted either.
stop: drain, read the kernel's counts, and only then send SIGTERM. A failed drain is reported but does not
block the stop.
"""

from __future__ import annotations

import contextlib
import os
import signal
import subprocess
import sys
import time
from collections.abc import Callable, Sequence
from pathlib import Path

from .counters import read_emitted
from .drain import Drain, KernelHost
from .model import CollectorError, DrainOutcome, DrainResult, EmittedCounts, StopOutcome, StopReport
from .session import read_records

ATTACH_WAIT_S = 45.0
STOP_WAIT_S = 20.0
POLL_S = 0.05
ENV = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LANG": "C.UTF-8"}

DrainFunction = Callable[[Path, str], DrainResult]


class Collector:
    """The collector of one recording. ``state_dir`` is a new directory only root can enter."""

    def __init__(
        self,
        traced: Path,
        state_dir: Path,
        *,
        command: Sequence[str] | None = None,
        drain: DrainFunction | None = None,
        emitted: Callable[[], EmittedCounts] = read_emitted,
    ) -> None:
        self._traced, self._state_dir = traced, state_dir
        self._command = command or _session_command(traced, state_dir)
        self._drain = drain or self._drain_kernel
        self._emitted = emitted
        self._process: subprocess.Popen[bytes] | None = None
        self._check = DrainResult()
        self.log = state_dir / "collector.log"

    def start(self) -> Path:
        """Return the session file once events are recorded. On failure nothing is left running."""
        with self.log.open("xb") as log:
            self._process = subprocess.Popen(
                self._command,
                stdin=subprocess.DEVNULL,
                stdout=log,
                stderr=log,
                cwd="/",
                env=ENV,
                start_new_session=True,  # Ctrl-C at the terminal must not stop it before the drain
            )
        try:
            session = self._wait_until_attached(self._process)
            self._check = self._drain(session, "check")
            if self._check.outcome is not DrainOutcome.SEEN:
                raise CollectorError(_drain_refusal(self._check))
        except BaseException:
            self.kill()
            raise
        return session

    def stop(self, session: Path) -> StopReport:
        if self._process is None:
            raise RuntimeError("stop() before start()")
        drained = self._drain(session, "drain")
        emitted = self._emitted()
        return StopReport(self._check, drained, emitted, self._terminate(self._process))

    def kill(self) -> None:
        """Kill the collector and bpftrace, if they are still there."""
        if self._process is not None:
            with contextlib.suppress(ProcessLookupError):
                os.killpg(self._process.pid, signal.SIGKILL)
            self._process.wait()

    def _wait_until_attached(self, process: subprocess.Popen[bytes]) -> Path:
        deadline = time.monotonic() + ATTACH_WAIT_S
        while time.monotonic() < deadline:
            for session in self._sessions():
                if _has_event(session, "begin"):
                    return session
            if process.poll() is not None:
                raise CollectorError(f"The probe did not start: {self._last_words()}")
            time.sleep(POLL_S)
        raise CollectorError(f"The probe was not ready within {ATTACH_WAIT_S:.0f} s: {self._last_words()}")

    def _last_words(self) -> str:
        """What bpftrace said that was not an event, its error first; else the end of the collector's own log."""
        said = [str(r["raw"]).strip() for path in self._sessions() for r in read_records(path) if r.get("raw")]
        said = said or self.log.read_text(errors="replace").strip().splitlines()
        errors = [line for line in said if "ERROR" in line]
        return (errors or said)[-1] if said else f"no message; see {self._state_dir}"

    def _sessions(self) -> list[Path]:
        return list(self._state_dir.glob("session-*.jsonl"))

    def _drain_kernel(self, session: Path, prefix: str) -> DrainResult:
        return Drain(KernelHost(self._traced), session, self._state_dir, prefix=prefix).run()

    def _terminate(self, process: subprocess.Popen[bytes]) -> StopOutcome:
        if process.poll() is not None:
            self.kill()  # bpftrace may have outlived it
            return StopOutcome.GONE
        process.terminate()
        try:
            process.wait(timeout=STOP_WAIT_S)
        except subprocess.TimeoutExpired:
            self.kill()
            return StopOutcome.KILLED
        return StopOutcome.STOPPED


def _session_command(traced: Path, state_dir: Path) -> list[str]:
    # -I: root must not import from the caller's directory or PYTHONPATH.
    python = [sys.executable, "-I", "-B", "-m", "tracerecheck.collector"]
    return [*python, "--cgroup-dir", str(traced), "--out-dir", str(state_dir)]


def _has_event(session: Path, event_type: str) -> bool:
    return any(r.get("kind") == "event" and r["ev"].get("type") == event_type for r in read_records(session))


def _drain_refusal(check: DrainResult) -> str:
    if check.outcome is DrainOutcome.CPU_MISMATCH:
        return "This process may not use every online CPU, so events could be missed. Run it without a CPU limit."
    detail = check.why or f"no event from CPU {check.missing_cpus}"
    return f"The test events did not reach the session file ({check.outcome}: {detail}); nothing was run."
