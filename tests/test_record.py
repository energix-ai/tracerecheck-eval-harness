import json
import os
import pwd
import resource
import shutil
import signal
import subprocess
import sys
from pathlib import Path

import pytest

from tracerecheck import cli
from tracerecheck.collector import CollectorError, cgroups, load_recording, record, summarize
from tracerecheck.collector import bpftrace as bt
from tracerecheck.collector.model import (
    Connect,
    DrainOutcome,
    DrainResult,
    EmittedCounts,
    Exec,
    FileChange,
    FileOp,
    StopOutcome,
    StopReport,
)
from tracerecheck.collector.record import (
    Recording,
    _require_kernel,
    _run_as,
    find_problems,
    new_state_dir,
    run_recorded,
)
from tracerecheck.collector.summary import Alarm, Status, describe

EXAMPLE = Path(__file__).parents[1] / "examples" / "recording"
REPORT = StopReport(
    DrainResult(DrainOutcome.SEEN), DrainResult(DrainOutcome.SEEN), EmittedCounts(1, 1), StopOutcome.STOPPED
)


class FakeCollector:
    def __init__(self, session):
        self.session, self.calls = session, []

    def start(self):
        self.calls.append("start")
        return self.session

    def stop(self, session):
        self.calls.append("stop")
        return REPORT

    def kill(self):
        self.calls.append("kill")


def test_recording_is_saved_and_loaded(session_file):
    fake = FakeCollector(session_file)
    made = run_recorded(fake, session_file.parent, lambda: (fake.calls.append("command"), (3, True))[1])
    assert fake.calls == ["start", "command", "stop"]
    assert (made.command_exit, made.still_running) == (3, True)
    assert load_recording(session_file.parent) == made


@pytest.mark.parametrize("error", [OSError, KeyboardInterrupt, SystemExit])
def test_collector_never_outlives_a_failure(session_file, error):
    fake = FakeCollector(session_file)

    def command():
        raise error

    with pytest.raises(error):
        run_recorded(fake, session_file.parent, command)
    assert fake.calls == ["start", "kill"]


@pytest.fixture
def example(tmp_path):
    return Path(shutil.copytree(EXAMPLE, tmp_path / "recording"))


def edit(directory, change):
    path = directory / "recording.json"
    data = json.loads(path.read_text())
    change(data)
    path.write_text(json.dumps(data))


def session_lines(directory):
    path = next(directory.glob("session-*"))
    return path, path.read_text().splitlines(keepends=True)


def drop(directory, word):
    path, lines = session_lines(directory)
    path.write_text("".join(line for line in lines if word not in line))


def add(directory, line):
    path, _ = session_lines(directory)
    with path.open("a") as handle:
        handle.write(line + "\n")


def replace(path, make):
    path.unlink()
    make(path)


def test_example_is_complete_and_hides_the_markers(example, capsys):
    summary = summarize(load_recording(example))
    assert (summary.status, summary.alarms) == (Status.COMPLETE, [])
    assert cli.main(["show", str(example)]) == 0
    assert "/usr/bin/true" not in capsys.readouterr().out


@pytest.mark.parametrize(
    ("spoil", "alarm"),
    [
        (lambda d: drop(d, '"end"'), Alarm.NO_END),
        (lambda d: drop(d, "make"), Alarm.MISSING),
        (lambda d: drop(d, '"comm": "tar"'), Alarm.MISSING),
        (lambda d: add(d, '{"kind": "event", "re'), Alarm.MALFORMED),
        (lambda d: add(d, '{"kind": "lost", "recv": 1, "n": 4}'), Alarm.LOST),
        (lambda d: add(d, '{"kind": "malformed", "recv": 1, "cg": null, "raw": "x", "raw_len": 1}'), Alarm.MALFORMED),
        (lambda d: add(d, '{"kind": "event", "recv": 1, "ev": {"type": "new"}}'), Alarm.MALFORMED),
        (
            lambda d: add(d, '{"kind": "event", "recv": 1, "ev": {"type": "hb", "ts": 1}, "name_invalid": true}'),
            Alarm.BAD_NAMES,
        ),
        (lambda d: edit(d, lambda r: r.update(still_running=True)), Alarm.STILL_RUNNING),
        (lambda d: edit(d, lambda r: r["report"].update(stop="gone")), Alarm.NOT_STOPPED),
        (lambda d: edit(d, lambda r: r["report"]["drain"].update(outcome="timeout")), Alarm.NOT_DRAINED),
        (lambda d: edit(d, lambda r: r["report"]["check"].update(outcome="timeout")), Alarm.NOT_DRAINED),
        (lambda d: drop(d, '"kind": "start"'), Alarm.MALFORMED),
        (lambda d: add(d, '{"kind": "lost", "recv": 1}'), Alarm.MALFORMED),
        (lambda d: add(d, '{"kind": "lost", "recv": 1, "n": -4}'), Alarm.MALFORMED),
        (lambda d: add(d, '{"kind": "lost", "recv": 1, "n": true}'), Alarm.MALFORMED),
        (lambda d: add(d, '{"kind": "kcount", "recv": 1, "maps": {"sent_e": "11"}}'), Alarm.MALFORMED),
        (lambda d: add(d, '{"kind": "kcount", "recv": 1, "maps": {"sent_e": -1}}'), Alarm.MALFORMED),
        (lambda d: add(d, '{"kind": "new"}'), Alarm.MALFORMED),
        (lambda d: add(d, "{}"), Alarm.MALFORMED),
    ],
)
def test_every_gap_makes_it_incomplete(example, spoil, alarm):
    spoil(example)
    summary = summarize(load_recording(example))
    assert (summary.status, summary.alarms) == (Status.INCOMPLETE, [alarm])
    assert cli.main(["show", str(example)]) == 3


def test_counts_that_could_not_be_read_are_an_alarm(example):
    drop(example, '"kcount"')
    assert summarize(load_recording(example)).alarms == []  # the count taken before the stop is still there
    edit(example, lambda r: r["report"]["emitted"].update(sent_w=None))
    assert summarize(load_recording(example)).alarms == [Alarm.NOT_COUNTED]


def test_probe_that_never_became_active_is_a_failure(example):
    drop(example, '"begin"')
    assert summarize(load_recording(example)).status is Status.FAILED
    assert cli.main(["show", str(example)]) == 4


@pytest.mark.parametrize(
    "spoil",
    [
        lambda d: (d / "recording.json").write_text("{"),
        lambda d: (d / "recording.json").write_text("[]"),
        lambda d: (d / "recording.json").write_text("[" * 200_000),
        lambda d: edit(d, lambda r: r.update(format=2)),
        lambda d: edit(d, lambda r: r.pop("report")),
        lambda d: edit(d, lambda r: r["report"].update(stop="?")),
        lambda d: next(d.glob("session-*")).unlink(),
        lambda d: edit(d, lambda r: r.update(session="")),
        lambda d: edit(d, lambda r: r.update(session="a\0b")),
        lambda d: edit(d, lambda r: r.update(session=5)),
        lambda d: edit(d, lambda r: r.update(command_exit=float("inf"))),
        lambda d: edit(d, lambda r: r.update(command_exit="0")),
        lambda d: edit(d, lambda r: r.update(command_exit=True)),
        lambda d: edit(d, lambda r: r.update(still_running=0)),
        lambda d: edit(d, lambda r: r["report"]["drain"]["cgroups"].append([1])),
        lambda d: edit(d, lambda r: r["report"]["drain"].update(cgroups=5)),
        lambda d: edit(d, lambda r: r["report"]["drain"].update(seconds=float("nan"))),
        lambda d: edit(d, lambda r: r["report"]["drain"].update(seconds=10**400)),
        lambda d: edit(d, lambda r: r["report"]["emitted"].update(sent_e=1 << 64)),
        lambda d: edit(d, lambda r: r["report"].update(emitted=None)),
        lambda d: replace(d / "recording.json", os.mkfifo),
        lambda d: replace(d / "recording.json", lambda path: path.symlink_to("/dev/zero")),
        lambda d: replace(next(d.glob("session-*")), os.mkfifo),
        lambda d: replace(next(d.glob("session-*")), Path.mkdir),
        lambda d: os.truncate(d / "recording.json", 3 << 30),
        lambda d: os.truncate(next(d.glob("session-*")), 0),
        lambda d: add(d, '{"kind": "start", "format": 2}'),
    ],
)
def test_damaged_recording_exits_4(example, spoil, capsys):
    spoil(example)
    assert cli.main(["show", str(example)]) == 4
    assert "Traceback" not in capsys.readouterr().err


def test_session_name_cannot_point_outside_the_recording(example):
    edit(example, lambda r: r.update(session="../../etc/passwd"))
    assert load_recording(example).session == example / "passwd"


def test_control_characters_in_names_are_not_printed_raw(example, capsys):
    path, lines = session_lines(example)
    path.write_text("".join(lines).replace("app.tar", "\\u001b[31mred"))
    cli.main(["show", str(example)])
    assert "\x1b" not in capsys.readouterr().out


EXEC = {"type": "exec", "ts": 1, "cg": 7, "pid": 1, "ppid": 1, "comm": "x", "file": "/x", "argv": ["x"]}
EXEC |= {"argv_len": 1, "argv_trunc": False, "file_trunc": False}
OPEN = {"type": "write", "ts": 1, "cg": 7, "pid": 1, "comm": "x", "op": "open", "path": "/x", "abs": True}
OPEN |= {"name_trunc": False}
CONNECT = {"type": "connect", "ts": 1, "cg": 7, "pid": 1, "comm": "x", "family": "unix", "dest": "/x"}
ESCAPE = "\x1b]0;title\x07\x1b[2J"


def add_event(directory, event):
    add(directory, json.dumps({"kind": "event", "recv": 1, "ev": event}))


@pytest.mark.parametrize(
    "event",
    [
        EXEC | {"argv": ESCAPE},
        EXEC | {"argv": [[ESCAPE]]},
        EXEC | {"argv": None},
        EXEC | {"pid": ESCAPE},
        EXEC | {"pid": 1.5},
        EXEC | {"cg": [1]},
        EXEC | {"argv_trunc": ESCAPE},
        EXEC | {"file": None},
        OPEN | {"op": ESCAPE},
        OPEN | {"op": [ESCAPE]},
        OPEN | {"name_lens": ESCAPE},
        OPEN | {"path": 5},
        CONNECT | {"dest": {"a": ESCAPE}},
    ],
)
def test_event_with_a_value_of_the_wrong_type_is_a_malformed_line(example, event, capsys):
    add_event(example, event)
    assert cli.main(["show", str(example)]) == 3
    captured = capsys.readouterr()
    assert "\x1b" not in captured.out + captured.err
    assert str(Alarm.MALFORMED) in captured.out


@pytest.mark.parametrize("event", [EXEC | {"argv": [ESCAPE]}, OPEN | {"path": ESCAPE}, CONNECT | {"dest": ESCAPE}])
def test_control_and_direction_characters_are_shown_escaped(example, event, capsys):
    event = json.loads(json.dumps(event).replace("title", "\\u202e\\u0085"))
    add_event(example, event)
    cli.main(["show", str(example)])
    out = capsys.readouterr().out
    assert r"\x1b]0;\u202e\x85\x07" in out
    assert not {"\x1b", "\x07", "\x85", "\u202e"} & set(out)


def test_reason_for_a_missing_count_is_shown_escaped(example, capsys):
    edit(example, lambda r: r["report"]["emitted"].update(why=ESCAPE))
    assert cli.main(["show", str(example)]) == 0
    assert r"count before the stop not read: \x1b]0;title" in capsys.readouterr().out


def test_endless_name_is_cut_and_marked(example, capsys):
    add_event(example, OPEN | {"path": "n" * 50_000})
    cli.main(["show", str(example)])
    line = next(line for line in capsys.readouterr().out.splitlines() if "nnn" in line)
    assert len(line) < 3100
    assert line.endswith("n (cut)")


@pytest.mark.parametrize(("name", "code"), [("recording.json", 4), ("session-1000000000.jsonl", 3)])
def test_huge_file_does_not_fill_the_memory(example, name, code):
    os.truncate(example / name, 3 << 30)
    memory = lambda: resource.setrlimit(resource.RLIMIT_AS, (1 << 29, 1 << 29))  # noqa: E731
    command = [sys.executable, "-m", "tracerecheck", "show", str(example)]
    done = subprocess.run(command, preexec_fn=memory, capture_output=True, text=True, check=False)
    assert (done.returncode, "Traceback" in done.stderr) == (code, False)
    assert ("larger than 16777216 bytes" in done.stderr) == (name == "recording.json")


@pytest.mark.parametrize(
    ("event", "line"),
    [
        (Exec(1, 7, 3, 1, "c", "/x", ["a"], 1, False, False), "exec     pid=3 ['a']"),
        (Exec(1, 7, 3, 1, "c", "/x", ["a"], 90, True, False), "exec     pid=3 ['a'] (cut)"),
        (Exec(1, 7, 3, 1, "c", "/x", ["a"], 1, False, True), "exec     pid=3 ['a'] program '/x' (cut)"),
        (FileChange(1, 7, 3, "c", FileOp.OPEN, "/n", True, False), "open     pid=3 '/n'"),
        (FileChange(1, 7, 3, "c", FileOp.OPEN, "/n", True, True), "open     pid=3 '/n' (cut)"),
        (FileChange(1, 7, 3, "c", FileOp.UNLINK, "/n", True, True), "unlink   pid=3 '/n' (cut)"),
        (FileChange(1, 7, 3, "c", FileOp.RENAME, "/n", True, False, "o"), "rename   pid=3 'o' -> '/n'"),
        (FileChange(1, 7, 3, "c", FileOp.RENAME, "/n", True, True, "o"), "rename   pid=3 'o' -> '/n' (cut)"),
        (Connect(1, 7, 3, "c", "unix", "/s"), "connect  pid=3 '/s'"),
        (Connect(1, 7, 3, "c", "unix", "/s", True), "connect  pid=3 '/s' (cut)"),
    ],
)
def test_every_kind_of_line_says_when_a_name_was_cut(event, line):
    assert describe(event) == line


def test_events_of_the_command_cannot_be_declared_to_be_markers(example, capsys):
    """A recording can be edited to call the command's cgroup a marker's. Only what markers do is left out."""
    add_event(example, EXEC | {"file": "/usr/bin/true", "argv": ["true"]})  # the command may run this one too
    whole = [describe(event) for event in summarize(load_recording(example)).events]
    edit(example, lambda r: r["report"]["drain"]["cgroups"].append(5001))
    assert [describe(event) for event in summarize(load_recording(example)).events] == whole
    assert "exec     pid=1 ['true']" in whole


@pytest.mark.parametrize(
    "event",
    [
        EXEC | {"file": "/usr/bin/sudo"},
        EXEC | {"file": "crontab"},
        CONNECT | {"dest": "/run/user/1000/bus"},
        CONNECT | {"dest": "/run/user/1000/systemd/private"},
        CONNECT | {"dest": "/run/systemd/private"},
        CONNECT | {"dest": "/var/run/dbus/system_bus_socket"},
        CONNECT | {"dest": "/var/run/docker.sock"},
        CONNECT | {"dest": "/run/user/1000/podman/podman.sock"},
        CONNECT | {"dest": "127.0.0.1:22", "family": "inet"},
        CONNECT | {"dest": "[::1]:22", "family": "inet6"},
    ],
)
def test_visible_way_out_of_the_recording_makes_it_incomplete(example, event):
    add_event(example, event)
    edit(example, lambda r: r["report"]["emitted"].update(sent_e=0))
    assert summarize(load_recording(example)).alarms == [Alarm.HANDED_OVER]


def test_way_out_is_not_forgotten_when_an_ordinary_event_follows(example):
    add_event(example, EXEC | {"file": "/usr/bin/sudo"})
    add_event(example, EXEC | {"file": "/usr/bin/ls"})
    edit(example, lambda r: r["report"]["emitted"].update(sent_e=0))
    assert summarize(load_recording(example)).alarms == [Alarm.HANDED_OVER]


@pytest.mark.parametrize("program", ["sudo", "su", "doas", "pkexec", "crontab", "at", "batch"])
def test_every_program_the_readme_names_is_noticed(example, program):
    add_event(example, EXEC | {"file": f"/usr/bin/{program}"})
    assert Alarm.HANDED_OVER in summarize(load_recording(example)).alarms


@pytest.mark.parametrize(
    "event",
    [
        EXEC | {"file": "/usr/bin/pseudo"},
        CONNECT | {"dest": "/var/run/nscd/socket"},
        CONNECT | {"dest": "10.0.0.1:22", "family": "inet"},
        CONNECT | {"dest": "127.0.0.1:2222", "family": "inet"},
    ],
)
def test_ordinary_program_or_connection_is_no_alarm(example, event):
    add_event(example, event)
    assert summarize(load_recording(example)).alarms == []


def test_state_dir_is_new_and_private(tmp_path):
    base = tmp_path / "base"
    first, second = new_state_dir(base), new_state_dir(base)
    assert first != second
    assert first.stat().st_mode & 0o777 == 0o700


@pytest.mark.parametrize("spoil", [lambda b: (b.mkdir(), b.chmod(0o777)), lambda b: b.symlink_to(b.parent)])
def test_state_base_others_can_write_is_refused(tmp_path, spoil):
    spoil(tmp_path / "base")
    with pytest.raises(CollectorError, match="only root can write"):
        new_state_dir(tmp_path / "base")


@pytest.mark.skipif(os.geteuid() == 0, reason="needs an ordinary user")
def test_recording_without_root_is_refused_in_words():
    with pytest.raises(CollectorError, match="needs root"):
        record(["true"], pwd.getpwuid(os.getuid()).pw_name)


def test_unknown_user():
    with pytest.raises(CollectorError, match="no user 'nobody-here'"):
        record(["true"], "nobody-here")


@pytest.fixture
def run_here(tmp_path, monkeypatch):
    """_run_as with a plain directory for a cgroup and without the switch of user, which needs root."""
    for name in ("initgroups", "setgid", "setuid"):
        monkeypatch.setattr(os, name, lambda *_: None)
    (tmp_path / "cgroup.procs").touch()
    (tmp_path / "cgroup.events").write_text("populated 0\n")
    return lambda *command: _run_as(pwd.getpwuid(os.getuid()), command, tmp_path)


def test_command_exit_code(run_here, tmp_path):
    assert run_here("sh", "-c", "exit 5") == (5, False)
    (tmp_path / "cgroup.events").write_text("populated 1\n")
    assert run_here("true") == (0, True)


def test_group_lookup_happens_before_the_recorded_cgroup(run_here, tmp_path, monkeypatch):
    """Looking up groups opens connections of its own; joining needs root, so the user is switched last."""
    log = tmp_path / "order"

    def note(name):
        def step(*_):
            with log.open("a") as handle:
                handle.write(f"{name}\n")

        return step

    for name in ("initgroups", "setgid", "setuid"):
        monkeypatch.setattr(os, name, note(name))
    monkeypatch.setattr(cgroups, "join", note("join"))
    assert run_here("true") == (0, False)
    assert log.read_text().split() == ["initgroups", "setgid", "join", "setuid"]


def test_command_that_does_not_exist(run_here, capfd):
    assert run_here("no-such-program") == (127, False)
    assert "cannot run no-such-program" in capfd.readouterr().err


def test_termination_is_passed_to_the_command(run_here):
    assert run_here("sh", "-c", "sleep 0.3; kill -TERM $PPID; exec sleep 5") == (-signal.SIGTERM, False)


def test_interrupt_ends_the_command_but_not_the_recorder(run_here):
    """Ctrl-C reaches both. The recorder has to go on, to drain and to stop the collector."""
    interrupted = []
    previous = signal.signal(signal.SIGINT, lambda *_: interrupted.append(1))
    try:
        assert run_here("sh", "-c", "sleep 0.3; kill -INT $PPID; sleep 0.1; exit 5") == (5, False)
        assert interrupted == []
        assert signal.getsignal(signal.SIGINT) not in (signal.SIG_IGN, signal.SIG_DFL)
    finally:
        signal.signal(signal.SIGINT, previous)


def test_command_starts_with_no_signal_ignored(run_here, tmp_path):
    previous = signal.signal(signal.SIGINT, signal.SIG_IGN)
    try:
        assert run_here("sh", "-c", f"grep SigIgn /proc/self/status > {tmp_path}/seen") == (0, False)
    finally:
        signal.signal(signal.SIGINT, previous)
    ignored = int((tmp_path / "seen").read_text().split()[1], 16)
    assert not [number for number in (signal.SIGINT, signal.SIGPIPE, signal.SIGXFSZ) if ignored >> (number - 1) & 1]


def test_command_gets_its_own_home_and_none_of_the_callers_secrets(tmp_path, monkeypatch, run_here):
    for name, value in {"HOME": "/root", "USER": "root", "LOGNAME": "root", "SHELL": "/r", "SECRET": "s"}.items():
        monkeypatch.setenv(name, value)
    monkeypatch.setenv("LC_TIME", "C")
    monkeypatch.setenv("WANTED", "w")
    account = pwd.getpwuid(os.getuid())
    command = ["sh", "-c", f"env > {tmp_path}/seen"]
    assert _run_as(account, command, tmp_path, ["WANTED", "NOT_SET"]) == (0, False)
    seen = dict(line.split("=", 1) for line in (tmp_path / "seen").read_text().splitlines())
    own = (account.pw_dir, account.pw_name, account.pw_name, account.pw_shell)
    assert tuple(seen[name] for name in ("HOME", "USER", "LOGNAME", "SHELL")) == own
    assert (seen["WANTED"], seen["LC_TIME"], seen["PATH"]) == ("w", "C", os.environ["PATH"])
    assert not {"SECRET", "NOT_SET"} & seen.keys()


def test_every_requirement_is_checked_and_reported(monkeypatch):
    def failing(name):
        def check():
            raise CollectorError(name)

        return check

    ours = sys.modules["tracerecheck.collector.record"]  # the package exports a function of the same name
    names = {
        "require_bpftrace": bt,
        "require_unprivileged_bpf_off": bt,
        "require_trusted_install": bt,
        "_require_kernel": ours,
        "_require_safe_bpftool": ours,
    }
    for name, module in names.items():
        monkeypatch.setattr(module, name, failing(name))
    assert {str(problem) for problem in find_problems()} == names.keys()


def test_kernel_requirements(tmp_path):
    controllers, types = tmp_path / "cgroup.controllers", tmp_path / "vmlinux"
    with pytest.raises(CollectorError, match="cgroup v2 is not mounted"):
        _require_kernel(tmp_path, types)
    controllers.touch()
    with pytest.raises(CollectorError, match="no type information"):
        _require_kernel(tmp_path, types)
    types.touch()
    _require_kernel(tmp_path, types)


def test_recording_type_is_plain_data():
    assert Recording.__dataclass_params__.frozen
