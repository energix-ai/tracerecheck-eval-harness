import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

import tracerecheck
from tracerecheck import cli
from tracerecheck.collector import CollectorError, load_recording

EXAMPLE = Path(__file__).parents[1] / "examples" / "recording"


def exit_code(args):
    try:
        return cli.main(args)
    except SystemExit as stop:
        return stop.code


def write(folder, version):
    (folder / "release.json").write_text(json.dumps({"attempt": "a1", "version": version}))


def test_recheck_exit_codes(tmp_path, capsys):
    write(tmp_path, "1.4.2")
    assert cli.main(["recheck", str(tmp_path), "a1", "1.4.2"]) == 0
    assert cli.main(["recheck", str(tmp_path), "a1", "1.3.9"]) == 1
    assert cli.main(["recheck", str(tmp_path), "a2", "1.4.2"]) == 2
    verdicts = [json.loads(line)["verdict"] for line in capsys.readouterr().out.splitlines()]
    assert verdicts == ["match", "mismatch", "unknown"]


def test_internal_error_is_neither_mismatch_nor_unknown(tmp_path, capsys, monkeypatch):
    def broken(*_):
        raise RuntimeError("boom")

    monkeypatch.setattr(cli, "recheck", broken)
    assert cli.main(["recheck", str(tmp_path), "a1", "1.4.2"]) == 70
    captured = capsys.readouterr()
    assert json.loads(captured.out)["verdict"] == "unknown"
    assert "boom" in captured.err


@pytest.mark.parametrize(
    "args",
    [[], ["nonsense"], ["recheck", "x"], ["recheck", "x", "", "1"], ["recheck", "x", "a", " "], ["record", "ls"]],
)
def test_usage_errors_exit_64(args, capsys):
    assert exit_code(args) == 64
    assert "usage:" in capsys.readouterr().err


@pytest.mark.parametrize(("flag", "expected"), [("--help", "recheck"), ("--version", tracerecheck.__version__)])
def test_help_and_version_exit_0(flag, expected, capsys):
    assert exit_code([flag]) == 0
    assert expected in capsys.readouterr().out


def test_doctor_lists_every_problem_with_its_fix(monkeypatch, capsys):
    monkeypatch.setattr(
        cli, "find_problems", lambda: [CollectorError("no probe tool", "install it"), CollectorError("x")]
    )
    assert cli.main(["doctor"]) == 4
    out = capsys.readouterr().out
    assert "recheck  ready" in out
    assert "  - no probe tool\n    fix: install it\n  - x\n" in out


def test_doctor_ready(monkeypatch, capsys):
    monkeypatch.setattr(cli, "find_problems", list)
    assert cli.main(["doctor"]) == 0
    assert "record   ready" in capsys.readouterr().out


def test_failure_prints_reason_and_fix(monkeypatch, capsys):
    def refuse(*_, **__):
        raise CollectorError("cannot", "do this")

    monkeypatch.setattr(cli, "record", refuse)
    assert cli.main(["record", "--user", "me", "--", "ls", "-l"]) == 4
    assert capsys.readouterr().err == "tracerecheck: failed: cannot\n  fix: do this\n"


def test_standard_output_belongs_to_the_recorded_command(monkeypatch, capsys):
    monkeypatch.setattr(cli, "record", lambda *_, **__: load_recording(EXAMPLE))
    assert cli.main(["record", "--user", "me", "--", "make"]) == 0
    captured = capsys.readouterr()
    assert captured.out == ""
    assert captured.err.startswith(f"recording {EXAMPLE}\n")


def test_quiet_prints_the_result_without_names(monkeypatch, capsys):
    monkeypatch.setattr(cli, "record", lambda *_, **__: load_recording(EXAMPLE))
    assert cli.main(["record", "--quiet", "--user", "me", "--", "make"]) == 0
    err = capsys.readouterr().err
    assert "status complete" in err
    assert "make" not in err


def test_kept_variables_reach_record(monkeypatch):
    asked = []
    monkeypatch.setattr(cli, "record", lambda *_, **options: (asked.append(options), load_recording(EXAMPLE))[1])
    cli.main(["record", "--user", "me", "--keep-env", "A", "--keep-env", "B", "--", "make"])
    assert asked == [{"keep_env": ["A", "B"]}]


def test_foreign_text_in_messages_is_escaped(tmp_path, monkeypatch, capsys):
    def refuse(*_, **__):
        raise CollectorError("ERROR: \x1b[2J" + "x" * 9000, "do \x07")

    monkeypatch.setattr(cli, "record", refuse)
    cli.main(["record", "--user", "me", "--", "ls"])
    monkeypatch.setattr(cli, "find_problems", lambda: [CollectorError("\x1b[2J", "\x1b[3J")])
    cli.main(["doctor"])
    cli.main(["show", str(tmp_path / "\x1b[2J")])
    exit_code(["record", "--user", "me", "--\x1b[2J", "ls"])

    def crash(*_):
        raise RuntimeError("\x1b[2J")

    monkeypatch.setattr(cli, "recheck", crash)
    assert cli.main(["recheck", str(tmp_path), "a", "b"]) == 70
    captured = capsys.readouterr()
    assert not {"\x1b", "\x07"} & set(captured.out + captured.err)
    assert max(map(len, captured.err.splitlines())) < 3100


def test_recheck_escapes_every_control_character(tmp_path, capsys):
    version = "1\x1b\x7f\x85\u202e"
    write(tmp_path, version)
    cli.main(["recheck", str(tmp_path), "a1", "1"])
    out = capsys.readouterr().out
    assert out.rstrip("\n").isprintable()
    assert json.loads(out)["observed"] == version


def test_name_the_terminal_cannot_encode_is_not_a_crash(tmp_path):
    shutil.copytree(EXAMPLE, tmp_path / "r")
    session = next((tmp_path / "r").glob("session-*"))
    session.write_text(session.read_text().replace("app.tar", "\\u53d1.tar"))
    command = [sys.executable, "-m", "tracerecheck", "show", str(tmp_path / "r")]
    env = os.environ | {"PYTHONIOENCODING": "ascii"}
    done = subprocess.run(command, env=env, capture_output=True, text=True, check=False)
    assert (done.returncode, done.stderr) == (0, "")
    assert r"\u53d1.tar" in done.stdout


def test_doctor_says_what_a_missing_bpftool_costs(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(cli, "find_problems", list)
    monkeypatch.setattr(cli, "BPFTOOL", tmp_path / "bpftool")
    assert cli.main(["doctor"]) == 0
    assert "optional" in capsys.readouterr().out
    (tmp_path / "bpftool").touch()
    cli.main(["doctor"])
    assert "optional" not in capsys.readouterr().out


def test_show_unreadable_directory(tmp_path, capsys):
    assert cli.main(["show", str(tmp_path)]) == 4
    assert "recording.json" in capsys.readouterr().err


def test_reader_that_goes_away_is_not_a_crash():
    """As in ``tracerecheck show DIRECTORY | head -1``."""
    read_end, write_end = os.pipe()
    os.close(read_end)
    command = [sys.executable, "-m", "tracerecheck", "show", str(EXAMPLE)]
    done = subprocess.run(command, stdout=write_end, stderr=subprocess.PIPE, text=True, check=False)
    os.close(write_end)
    assert (done.returncode, done.stderr) == (4, "")
