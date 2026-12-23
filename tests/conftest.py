import signal
import sys
from pathlib import Path

import pytest

FAKE_BPFTRACE = """#!{python} -IB
import json, os, signal, sys, time
if sys.argv[1:] == ["--version"]:
    print("bpftrace v0.20.2")
    sys.exit()
nonce = format(int(sys.argv[6]), "x")
def say(*fields):
    print(json.dumps({{"type": "printf", "data": "\\t".join([nonce, *map(str, fields)]) + "\\n"}}), flush=True)
stop = []
signal.signal(signal.SIGINT, lambda *_: stop.append(1))
{body}
"""

# What a healthy run prints: two events, then END and the two counters once it is told to stop.
HEALTHY = """
say("B", 1)
say("E", 2, 77, 500, 1, 3, "\\\\x6c\\\\x73\\\\x00", "bash", "/usr/bin/ls")
say("W", 3, 77, 500, 7, 3, 1, 0, 0, 0, 2, "ls", "out.txt", "tmp", "/", "", "", "")
while not stop:
    time.sleep(0.01)
say("Z", 9)
for name in ("@sent_e", "@sent_w"):
    print(json.dumps({"type": "map", "data": {name: 1}}), flush=True)
"""


def anybody(_status):
    """Stands in for the rule that only root may change what root runs; test_trust.py tests that one."""
    return True


def pytest_addoption(parser):
    parser.addoption("--kernel", action="store_true", help="also run the tests that load the real probe (needs root)")


@pytest.fixture(autouse=True)
def no_test_may_hang():
    def give_up(*_):
        raise AssertionError("the test took longer than 30 s")

    signal.signal(signal.SIGALRM, give_up)
    signal.alarm(30)
    yield
    signal.alarm(0)


@pytest.fixture
def trace_setup(tmp_path):
    """Everything collect() needs without root: returns the arguments for a fake bpftrace that runs ``body``."""

    def build(body=HEALTHY):
        fake = tmp_path / "bpftrace"
        fake.write_text(FAKE_BPFTRACE.format(python=sys.executable, body=body))
        probe = tmp_path / "package" / "collector" / "probe.bt"
        probe.parent.mkdir(parents=True)
        probe.write_text("")
        sysctl = tmp_path / "sysctl"
        sysctl.write_text("2\n")
        fake.chmod(0o755)
        probe.chmod(0o644)
        traced = tmp_path / "cgroup" / "traced"
        traced.mkdir(parents=True)
        out = tmp_path / "state"
        out.mkdir()
        return {
            "cgroup_dir": traced,
            "out_dir": out,
            "bpftrace": fake,
            "probe": probe,
            "sysctl": sysctl,
            "trusted": anybody,
            "cgroup_root": tmp_path / "cgroup",
        }

    return build


@pytest.fixture
def session_file(tmp_path) -> Path:
    path = tmp_path / "session-1.jsonl"
    path.touch()
    return path
