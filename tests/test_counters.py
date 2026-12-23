import json
import subprocess

import pytest

from tracerecheck.collector import counters
from tracerecheck.collector.model import EmittedCounts

SHOW = [{"id": 3, "name": "AT_sent_e"}, {"id": 4, "name": "AT_sent_w"}, {"id": 5, "name": "AT_seen"}]


def bpftool(show=SHOW, execs=None, returncode=0):
    """A stand-in for subprocess.run that answers like ``bpftool -j map``."""
    answers = {"show": show, "3": execs or [{"key": 0, "value": 7}], "4": [{"key": 0, "value": 9}]}

    def run(command, **_):
        return subprocess.CompletedProcess(command, returncode, json.dumps(answers[command[-1]]).encode())

    return run


@pytest.mark.parametrize(
    ("entry", "expected"),
    [
        ({"value": 7}, 7),
        ({"values": [{"cpu": 0, "value": 2}, {"cpu": 1, "value": 5}]}, 7),
        ({"value": ["0x07", "0x01", "0x00", "0x00"]}, 263),
        ({"values": [{"cpu": 0, "value": ["0x02"]}, {"cpu": 1, "value": ["0x05"]}]}, 7),
    ],
)
def test_every_form_bpftool_prints(entry, expected):
    assert counters.read_emitted(bpftool(execs=[entry])) == EmittedCounts(expected, 9)


@pytest.mark.parametrize("value", ["x", True, None, [], ["0xzz"], [{"cpu": 0, "value": "x"}]])
def test_unknown_form_is_none_not_zero(value):
    counts = counters.read_emitted(bpftool(execs=[{"value": value}]))
    assert (counts.sent_e, counts.sent_w) == (None, 9)
    assert "unknown form" in counts.why


def test_two_recordings_at_once_are_not_guessed():
    counts = counters.read_emitted(bpftool(show=[*SHOW, {"id": 9, "name": "AT_sent_e"}]))
    assert (counts.sent_e, counts.sent_w) == (None, 9)
    assert "2 maps named AT_sent_e" in counts.why


def test_bpftool_missing_or_failing():
    def missing(*_, **__):
        raise FileNotFoundError

    assert counters.read_emitted(missing) == EmittedCounts(why="bpftool map show: FileNotFoundError")
    assert counters.read_emitted(bpftool(returncode=1)) == EmittedCounts(why="bpftool map show failed")
