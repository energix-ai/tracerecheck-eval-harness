"""The collector process and its start and stop order, with a fake bpftrace. No root, no kernel probe."""

import os
import signal
import sys
import threading
import time

import pytest

from tracerecheck.collector import control
from tracerecheck.collector.bpftrace import EXPECTED_VERSION, cgroup_id_and_level, new_nonce, preflight
from tracerecheck.collector.cgroups import cpu_list
from tracerecheck.collector.control import Collector
from tracerecheck.collector.model import CollectorError, DrainOutcome, DrainResult, EmittedCounts, StopOutcome
from tracerecheck.collector.session import collect, read_records

RUN_COLLECT = """
import sys
from pathlib import Path
from tracerecheck.collector.session import collect
paths = [Path(p) for p in sys.argv[1:7]]
names = ["cgroup_dir", "out_dir", "bpftrace", "probe", "sysctl", "cgroup_root"]
collect(**dict(zip(names, paths)), trusted=lambda _: True)
"""


@pytest.fixture(autouse=True)
def short_wait(monkeypatch):
    monkeypatch.setattr(control, "ATTACH_WAIT_S", 5)


def collector(setup, outcomes=(DrainOutcome.SEEN, DrainOutcome.SEEN), calls=None):
    calls = [] if calls is None else calls
    names = ["cgroup_dir", "out_dir", "bpftrace", "probe", "sysctl", "cgroup_root"]
    results = iter(outcomes)

    def drain(session, prefix):
        calls.append((prefix, {r["ev"]["type"] for r in read_records(session) if r["kind"] == "event"}))
        return DrainResult(next(results))

    def emitted():
        calls.append("counts")
        return EmittedCounts(1, 1)

    command = [sys.executable, "-I", "-B", "-c", RUN_COLLECT, *(str(setup[name]) for name in names)]
    return Collector(setup["cgroup_dir"], setup["out_dir"], command=command, drain=drain, emitted=emitted)


def kinds(session):
    return [r["ev"]["type"] if r["kind"] == "event" else r["kind"] for r in read_records(session)]


def test_drain_and_counts_come_before_the_stop(trace_setup):
    calls = []
    subject = collector(trace_setup(), calls=calls)
    session = subject.start()
    report = subject.stop(session)
    assert [c if isinstance(c, str) else c[0] for c in calls] == ["check", "drain", "counts"]
    assert "end" not in calls[1][1]
    assert report.stop is StopOutcome.STOPPED
    assert kinds(session) == ["start", "begin", "exec", "write", "end", "kcount", "kcount", "stop"]
    last = list(read_records(session))[-1]
    assert (last["end_seen"], last["events"], last["kcount"]) == (True, 4, {"sent_e": 1, "sent_w": 1})
    assert last["bpftrace_rc"] == 0


def test_stop_goes_on_after_a_failed_drain(trace_setup):
    subject = collector(trace_setup(), [DrainOutcome.SEEN, DrainOutcome.TIMEOUT])
    report = subject.stop(subject.start())
    assert (report.drain.outcome, report.stop) == (DrainOutcome.TIMEOUT, StopOutcome.STOPPED)


@pytest.mark.parametrize("outcome", [DrainOutcome.TIMEOUT, DrainOutcome.CPU_MISMATCH, DrainOutcome.ERROR])
def test_start_refuses_when_the_check_drain_is_not_seen(trace_setup, outcome):
    setup = trace_setup()
    subject = collector(setup, [outcome])
    with pytest.raises(CollectorError):
        subject.start()
    assert subject._process.poll() is not None


def test_probe_that_cannot_attach(trace_setup):
    setup = trace_setup('print("ERROR: Could not attach probe", flush=True); sys.exit(1)')
    with pytest.raises(CollectorError, match="Could not attach probe"):
        collector(setup).start()


def test_the_error_is_shown_rather_than_the_marks_under_it(trace_setup):
    setup = trace_setup('print("probe.bt:3: ERROR: no BTF data\\nkfunc:x\\n~~~~~~", flush=True); sys.exit(1)')
    with pytest.raises(CollectorError, match="ERROR: no BTF data"):
        collector(setup).start()


def test_refusal_of_the_collector_process_is_passed_on(trace_setup):
    setup = trace_setup()
    setup["sysctl"].write_text("0\n")
    with pytest.raises(CollectorError, match="Any user of this machine"):
        collector(setup).start()


def test_probe_that_never_attaches(trace_setup, monkeypatch):
    monkeypatch.setattr(control, "ATTACH_WAIT_S", 0.5)
    subject = collector(trace_setup("time.sleep(60)"))
    with pytest.raises(CollectorError, match="not ready"):
        subject.start()
    assert subject._process.returncode == -signal.SIGKILL


def test_bpftrace_crash_midway(trace_setup):
    setup = trace_setup('say("B", 1); print("terminate called", flush=True); os.kill(os.getpid(), signal.SIGABRT)')
    subject = collector(setup)
    session = subject.start()
    subject._process.wait()
    assert subject.stop(session).stop is StopOutcome.GONE
    last = list(read_records(session))[-1]
    assert (last["end_seen"], last["raw_count"], last["bpftrace_rc"]) == (False, 1, -signal.SIGABRT)


def test_collector_that_ignores_the_stop_is_killed(trace_setup, monkeypatch):
    monkeypatch.setattr(control, "STOP_WAIT_S", 0.3)
    subject = collector(trace_setup('say("B", 1)\nwhile True: time.sleep(1)'))
    assert subject.stop(subject.start()).stop is StopOutcome.KILLED


def test_bytes_that_are_not_utf8_do_not_stop_the_collector(trace_setup):
    setup = trace_setup('say("B", 1); sys.stdout.buffer.write(b"\\xe5\\x8f\\n"); sys.stdout.flush(); say("Z", 2)')
    session = collect(**setup)
    assert kinds(session) == ["start", "begin", "malformed", "end", "stop"]


def test_bpftrace_that_closes_its_output_but_keeps_running_is_stopped(trace_setup):
    session = collect(
        **trace_setup('say("B", 1); os.close(1); os.close(2)\nwhile not stop: time.sleep(0.01)\nos._exit(0)')
    )
    assert list(read_records(session))[-1]["bpftrace_rc"] == 0


def test_session_file_is_private_and_carries_its_format(trace_setup):
    session = collect(**trace_setup('say("B", 1)'))
    assert session.stat().st_mode & 0o777 == 0o600
    first = next(read_records(session))
    assert (first["kind"], first["format"], first["version"]) == ("start", 1, EXPECTED_VERSION)


def test_lines_are_on_disk_at_once(trace_setup):
    """The drain reads the file while bpftrace is still running."""
    setup = trace_setup('say("B", 1); time.sleep(3)')
    worker = threading.Thread(target=collect, kwargs=setup)
    worker.start()
    deadline = time.monotonic() + 2.5
    seen = False
    while not seen and time.monotonic() < deadline:
        seen = any("begin" in kinds(path) for path in setup["out_dir"].glob("session-*"))
        time.sleep(0.02)
    worker.join()
    assert seen


def test_nonce_survives_the_round_trip_through_a_signed_integer():
    for _ in range(200):
        nonce = new_nonce()
        assert int(nonce, 16) < 1 << 63
        assert f"{int(nonce, 16):x}" == nonce


@pytest.mark.parametrize(
    ("text", "expected"),
    [("0-3,5\n", [0, 1, 2, 3, 5]), ("0\n", [0]), ("\n", None), ("3-1", None), ("a", None)],
)
def test_cpu_list(tmp_path, text, expected):
    (tmp_path / "list").write_text(text)
    assert cpu_list(tmp_path / "list") == expected
    assert cpu_list(tmp_path / "missing") is None


def test_cgroup_id_and_level(tmp_path):
    nested = tmp_path / "a" / "b"
    nested.mkdir(parents=True)
    assert cgroup_id_and_level(nested, tmp_path) == (nested.stat().st_ino, 2)
    for bad in (tmp_path, tmp_path.parent, tmp_path / "missing"):
        with pytest.raises(CollectorError, match="not a cgroup"):
            cgroup_id_and_level(bad, tmp_path)


def check(setup):
    return preflight(setup["bpftrace"], setup["probe"], sysctl=setup["sysctl"], trusted=setup["trusted"])


def test_preflight_accepts_the_expected_setup(trace_setup):
    assert check(trace_setup()) == EXPECTED_VERSION


@pytest.mark.parametrize(
    ("spoil", "reason", "has_fix"),
    [
        (lambda s: s["bpftrace"].unlink(), "not installed", True),
        (lambda s: s["bpftrace"].write_text("#!/bin/sh\necho bpftrace v0.21.0\n"), "only 'bpftrace v0.20.2'", True),
        (lambda s: s["sysctl"].write_text("0"), "Any user", True),
        (lambda s: s["sysctl"].unlink(), "Cannot read", False),
    ],
)
def test_preflight_refuses(trace_setup, spoil, reason, has_fix):
    setup = trace_setup()
    spoil(setup)
    with pytest.raises(CollectorError, match=reason) as refusal:
        check(setup)
    assert (refusal.value.fix is not None) == has_fix


@pytest.mark.skipif(os.geteuid() == 0, reason="needs an ordinary user")
def test_everything_root_would_run_is_checked_by_default(trace_setup):
    setup = trace_setup()
    with pytest.raises(CollectorError, match=r"can change .*Recording needs a copy"):
        preflight(setup["bpftrace"], setup["probe"], sysctl=setup["sysctl"])
    setup["trusted"] = lambda status: status.st_ino != setup["bpftrace"].stat().st_ino
    with pytest.raises(CollectorError, match=r"can change .*/bpftrace"):
        check(setup)


def test_bpftrace_is_asked_for_its_version_in_a_clean_environment(trace_setup, monkeypatch):
    setup = trace_setup()
    setup["bpftrace"].write_text('#!/bin/sh\necho "bpftrace ${PROBE_SECRET:-v0.20.2}"\n')
    monkeypatch.setenv("PROBE_SECRET", "leaked")
    assert check(setup) == EXPECTED_VERSION


def test_lost_events_are_added_up(trace_setup):
    session = collect(**trace_setup('say("B", 1); print("Lost 3 events\\nLost 4 events", flush=True)'))
    assert list(read_records(session))[-1]["lost_reported"] == 7


def test_endless_line_is_not_read_whole(session_file):
    session_file.write_text('{"kind": "other"}\n')
    os.truncate(session_file, 3 << 30)
    assert list(read_records(session_file)) == [{"kind": "other"}, {"kind": "unreadable"}]
