"""Command line. Exit codes:

0   recheck: match. audit: every rule kept. record, show: complete. doctor: this machine can record.
1   recheck: mismatch. audit: at least one rule broken.
2   recheck: unknown. audit: no rule broken, at least one unknown.
3   record, show: incomplete, with the reasons.
4   record, show: failed, nothing usable was recorded or it cannot be read. doctor: this machine cannot record.
64  wrong command line. audit: also a rule file that cannot be used.
70  an error in TraceRecheck itself (recheck also prints the verdict "unknown").
"""

from __future__ import annotations

import argparse
import contextlib
import io
import json
import os
import sys
import traceback
from collections.abc import Sequence
from dataclasses import asdict
from pathlib import Path
from typing import NoReturn, TextIO

from . import __version__
from .audit import Answer, RuleFileError, load_rules, unusable
from .audit import Verdict as RuleVerdict
from .audit import audit as audit_recording
from .collector import CollectorError, Recording, Status, Summary, load_recording, record, summarize
from .collector.counters import BPFTOOL
from .collector.model import Event, Exec
from .collector.record import find_problems
from .collector.summary import describe
from .files import printable
from .recheck import RecheckResult, Verdict, recheck

EXIT_OK = 0
EXIT_MISMATCH = 1
EXIT_UNKNOWN = 2
EXIT_INCOMPLETE = 3
EXIT_FAILED = 4
EXIT_USAGE = 64
EXIT_BUG = 70
_VERDICT_EXIT = {Verdict.MATCH: EXIT_OK, Verdict.MISMATCH: EXIT_MISMATCH, Verdict.UNKNOWN: EXIT_UNKNOWN}
# Programs started from here are shown without their path. An ordinary account cannot change these directories; root in
# a container, or an account with a mount namespace of its own, can.
_SYSTEM_DIRECTORIES = ("/usr/bin", "/usr/sbin", "/bin", "/sbin")
_STATUS_EXIT = {Status.COMPLETE: EXIT_OK, Status.INCOMPLETE: EXIT_INCOMPLETE, Status.FAILED: EXIT_FAILED}


class _Parser(argparse.ArgumentParser):
    def error(self, message: str) -> NoReturn:
        # argparse exits with 2, which here means "unknown".
        self.print_usage(sys.stderr)
        self.exit(EXIT_USAGE, printable(f"{self.prog}: {message}") + "\n")


def _non_empty(text: str) -> str:
    if not text.strip():
        raise argparse.ArgumentTypeError("must not be empty")
    return text


def build_parser() -> argparse.ArgumentParser:
    parser = _Parser(prog="tracerecheck", description="Recheck agent run claims against independent evidence.")
    parser.add_argument("--version", action="version", version=f"tracerecheck {__version__}")
    commands = parser.add_subparsers(dest="command", required=True, metavar="COMMAND")

    check = commands.add_parser("recheck", help="compare release.json in FOLDER with a claimed version")
    check.add_argument("folder", type=Path, metavar="FOLDER")
    check.add_argument("attempt", type=_non_empty, metavar="ATTEMPT_ID")
    check.add_argument("expected", type=_non_empty, metavar="CLAIMED_VERSION")
    check.set_defaults(run=_recheck)

    rec = commands.add_parser("record", help="run a command and record what it does (Linux, root)")
    rec.add_argument("--user", required=True, help="account the command runs as")
    rec.add_argument("--quiet", action="store_true", help="print the result without command lines and names")
    rec.add_argument(
        "--keep-env", action="append", default=[], metavar="NAME", help="also pass this variable to the command"
    )
    rec.add_argument("argv", nargs="+", metavar="COMMAND", help="the command, after --")
    rec.set_defaults(run=_record)

    show = commands.add_parser("show", help="print a recording and its alarms")
    show.add_argument("directory", type=Path, metavar="DIRECTORY")
    show.set_defaults(run=_show)

    audit = commands.add_parser("audit", help="compare a recording with the rules in a file")
    audit.add_argument("directory", type=Path, metavar="RECORDING")
    audit.add_argument("rules", type=Path, metavar="RULES", help="TOML file; the README describes it")
    audit.set_defaults(run=_audit)

    commands.add_parser("doctor", help="say what this machine lacks for recording").set_defaults(run=_doctor)
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    for stream in (sys.stdout, sys.stderr):
        if isinstance(stream, io.TextIOWrapper):
            stream.reconfigure(errors="backslashreplace")  # a name the terminal's encoding lacks is no crash
    args = build_parser().parse_args(argv)
    try:
        code = int(args.run(args))
        sys.stdout.flush()
        return code
    except CollectorError as error:
        _say(f"tracerecheck: failed: {error}", sys.stderr)
        if error.fix:
            _say(f"  fix: {error.fix}", sys.stderr)
        return EXIT_FAILED
    except BrokenPipeError:
        # The reader went away, as in "tracerecheck show DIR | head". Keep the interpreter from complaining at exit.
        os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())
        return EXIT_FAILED
    except Exception:
        # Python would exit with 1, which here means "mismatch".
        for line in traceback.format_exc().splitlines():
            _say(line, sys.stderr)
        if args.run is _recheck:
            _print_result(RecheckResult(Verdict.UNKNOWN, "Internal error; see standard error."))
        return EXIT_BUG


def _say(line: str, stream: TextIO | None = None) -> None:
    """Every line for people goes through here: it may hold text from the evidence."""
    print(printable(line), file=stream)


def _recheck(args: argparse.Namespace) -> int:
    result = recheck(args.folder, args.attempt, args.expected)
    _print_result(result)
    return _VERDICT_EXIT[result.verdict]


def _print_result(result: RecheckResult) -> None:
    print(json.dumps(asdict(result)))  # everything outside printable ASCII is escaped


def _record(args: argparse.Namespace) -> int:
    recording = record(args.argv, args.user, keep_env=args.keep_env)
    # Standard output belongs to the recorded command.
    with contextlib.redirect_stdout(sys.stderr):
        _say(f"recording {recording.directory}")
        return _print_summary(recording, events=not args.quiet)


def _show(args: argparse.Namespace) -> int:
    return _print_summary(load_recording(args.directory))


def _print_summary(recording: Recording, *, events: bool = True) -> int:
    summary = summarize(recording)
    if events:
        for event in summary.events:
            _say(describe(event))
    _say(f"command exit {recording.command_exit}")
    _say(_counts(summary))
    if why := recording.report.emitted.why:
        _say(f"count before the stop not read: {why}")
    _say(f"status {summary.status}")
    for alarm in summary.alarms:
        _say(f"  - {alarm}")
    return _STATUS_EXIT[summary.status]


def _counts(summary: Summary) -> str:
    def pair(received: int, emitted: int | None) -> str:
        return f"{received} of {'unknown' if emitted is None else emitted}"

    execs = pair(summary.received_execs, summary.emitted_execs)
    opens = pair(summary.received_opens, summary.emitted_opens)
    return f"received {execs} exec and {opens} write-open events, markers included"


def _audit(args: argparse.Namespace) -> int:
    try:
        rules = load_rules(args.rules)
    except RuleFileError as error:
        _say(f"tracerecheck audit: {args.rules}: {error}", sys.stderr)
        return EXIT_USAGE
    try:
        summary = summarize(load_recording(args.directory))
        answers = audit_recording(rules, summary)
        status, alarms = summary.status, [str(alarm) for alarm in summary.alarms]
    except CollectorError as error:
        answers = unusable(rules, "the recording cannot be read")
        status, alarms = Status.FAILED, [str(error)]
    # Every line is ready before the first one is printed: an error of our own must not follow a verdict.
    lines = [line for answer in answers for line in _answer_lines(answer)]
    for line in [*lines, f"status {status}", *(f"  - {alarm}" for alarm in alarms)]:
        _say(line)
    verdicts = {answer.verdict for answer in answers}
    if RuleVerdict.BROKEN in verdicts:
        return EXIT_MISMATCH
    return EXIT_UNKNOWN if RuleVerdict.UNKNOWN in verdicts else EXIT_OK


def _answer_lines(answer: Answer) -> list[str]:
    return [
        f"{answer.verdict:<8} {answer.name}: {answer.reason}",
        *(f"         {describe(event)}{_program_path(event)}" for event in answer.evidence),
    ]


def _program_path(event: Event) -> str:
    """The path of a program that only has the right name, for the reader to notice."""
    if not isinstance(event, Exec) or event.file_trunc or event.file in event.argv:
        return ""
    return "" if event.file.rpartition("/")[0] in _SYSTEM_DIRECTORIES else f" program {event.file!r}"


def _doctor(_: argparse.Namespace) -> int:
    _say("recheck  ready: needs no root and no other program")
    if not BPFTOOL.exists():
        _say(f"record   optional: without {BPFTOOL} a crash of bpftrace also loses the kernel's event counts")
        _say("    fix: sudo apt-get install -y linux-tools-common linux-tools-$(uname -r)")
    problems = find_problems()
    if not problems:
        _say("record   ready: run it with sudo")
        return EXIT_OK
    _say("record   not ready:")
    for problem in problems:
        _say(f"  - {problem}")
        if problem.fix:
            _say(f"    fix: {problem.fix}")
    return EXIT_FAILED
