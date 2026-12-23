"""Record one command: collector up, command in a cgroup of its own, drain, collector down."""

from __future__ import annotations

import json
import os
import pwd
import secrets
import signal
import sys
import time
from collections.abc import Callable, Iterator, Sequence
from contextlib import contextmanager
from dataclasses import asdict, dataclass
from functools import partial
from pathlib import Path
from types import FrameType

from ..files import open_regular, printable
from . import bpftrace as bt
from . import cgroups
from .control import Collector
from .counters import BPFTOOL
from .model import FORMAT_VERSION, CollectorError, StopReport
from .trust import first_untrusted, only_root_can_change
from .typed import from_json

KERNEL_TYPES = Path("/sys/kernel/btf/vmlinux")
STATE_BASE = Path("/var/lib/tracerecheck")
RECORDING_NAME = "recording.json"
MAX_RECORDING_BYTES = 16 << 20
# What the command gets from the caller's environment. Root's may hold secrets that the command's user must not see.
PASSED_ON = ("PATH", "LANG", "LANGUAGE", "TERM", "TZ")


@dataclass(frozen=True, slots=True)
class Recording:
    """``command_exit`` is negative when a signal ended the command. ``still_running``: it left processes behind."""

    directory: Path
    session: Path
    command_exit: int
    still_running: bool
    report: StopReport


def record(
    command: Sequence[str], user: str, state_base: Path = STATE_BASE, *, keep_env: Sequence[str] = ()
) -> Recording:
    """Run ``command`` as ``user`` and record it. Needs root; raises CollectorError when it cannot start.

    ``keep_env`` names variables of the caller that the command gets besides the usual few.
    """
    account = _account(user)
    if os.geteuid() != 0:
        raise CollectorError("Recording loads a kernel probe and needs root. Run the same command with sudo.")
    if problems := find_problems():
        raise problems[0]
    directory = new_state_dir(state_base)
    traced = bt.CGROUP_FS / f"tracerecheck-{directory.name}"
    with _on_termination(_exit_on_signal), _cgroup(traced), _cgroup(traced / "command") as cgroup:
        run_command = partial(_run_as, account, command, cgroup, keep_env)
        return run_recorded(Collector(traced, directory), directory, run_command)


def run_recorded(collector: Collector, directory: Path, run_command: Callable[[], tuple[int, bool]]) -> Recording:
    """Start the collector, run the command, stop the collector even when the command could not run."""
    session = collector.start()
    try:
        exit_code, still_running = run_command()
        recording = Recording(directory, session, exit_code, still_running, collector.stop(session))
    except BaseException:
        collector.kill()
        raise
    _save(recording)
    return recording


def find_problems() -> list[CollectorError]:
    """Everything this machine lacks for recording. Does not need root."""
    problems = []
    checks = (
        _require_kernel,
        bt.require_bpftrace,
        _require_safe_bpftool,
        bt.require_unprivileged_bpf_off,
        bt.require_trusted_install,
    )
    for check in checks:
        try:
            check()
        except CollectorError as problem:
            problems.append(problem)
    return problems


def _require_kernel(cgroup_fs: Path = bt.CGROUP_FS, type_information: Path = KERNEL_TYPES) -> None:
    if not (cgroup_fs / "cgroup.controllers").exists():
        raise CollectorError(f"cgroup v2 is not mounted at {cgroup_fs}.")
    if not type_information.exists():
        raise CollectorError("The kernel has no type information (it must be built with CONFIG_DEBUG_INFO_BTF=y).")


def _require_safe_bpftool(bpftool: Path = BPFTOOL) -> None:
    """Root runs bpftool too. Recording works without it, so a missing one is no problem."""
    if bpftool.exists() and (where := first_untrusted([bpftool], only_root_can_change)):
        raise CollectorError(f"Users other than root can change {where}, and recording runs {bpftool} as root.")


def new_state_dir(base: Path) -> Path:
    """A new directory for one recording. It is private: a trace holds command lines and file names."""
    base.mkdir(mode=0o755, exist_ok=True)
    status = base.lstat()
    if not base.is_dir() or base.is_symlink() or status.st_uid != os.geteuid() or status.st_mode & 0o022:
        raise CollectorError(f"{base} must be a directory only root can write. Remove it or fix its owner and mode.")
    directory = base / f"{time.strftime('%Y%m%dT%H%M%S', time.gmtime())}-{secrets.token_hex(4)}"
    directory.mkdir(mode=0o700)
    return directory


@dataclass(frozen=True, slots=True)
class _Saved:
    """The content of recording.json."""

    format: int
    session: str
    command_exit: int
    still_running: bool
    report: StopReport


def load_recording(directory: Path) -> Recording:
    """Read a recording that may come from anybody. Raises CollectorError when it cannot be used."""
    path = directory / RECORDING_NAME
    try:
        with open_regular(path) as handle:
            body = handle.read(MAX_RECORDING_BYTES + 1)
        if len(body) > MAX_RECORDING_BYTES:
            raise CollectorError(f"{path} is larger than {MAX_RECORDING_BYTES} bytes.")
        data = json.loads(body)
        if isinstance(data, dict) and data.get("format") != FORMAT_VERSION:
            raise CollectorError(f"{path} has format {data.get('format')!r}; this release reads {FORMAT_VERSION}.")
        saved = from_json(_Saved, data)
    except OSError as error:
        raise CollectorError(f"Cannot read {path}: {error.strerror}.") from None
    except (ValueError, RecursionError):
        raise CollectorError(f"{path} is damaged or from another version.") from None
    session = directory / Path(saved.session).name
    return Recording(directory, session, saved.command_exit, saved.still_running, saved.report)


def _save(recording: Recording) -> None:
    body = _Saved(
        FORMAT_VERSION,
        recording.session.name,
        recording.command_exit,
        recording.still_running,
        recording.report,
    )
    with (recording.directory / RECORDING_NAME).open("x", encoding="utf-8") as handle:
        json.dump(asdict(body), handle, indent=2)
        handle.write("\n")


def _account(user: str) -> pwd.struct_passwd:
    try:
        return pwd.getpwnam(user)
    except KeyError:
        raise CollectorError(f"There is no user {user!r} on this machine.") from None


@contextmanager
def _cgroup(path: Path) -> Iterator[Path]:
    cgroups.create(path)
    try:
        yield path
    finally:
        cgroups.remove(path)


def _environment(account: pwd.struct_passwd, keep: Sequence[str]) -> dict[str, str]:
    passed_on = {name: value for name, value in os.environ.items() if name in PASSED_ON or name.startswith("LC_")}
    own = {"HOME": account.pw_dir, "USER": account.pw_name, "LOGNAME": account.pw_name, "SHELL": account.pw_shell}
    return passed_on | own | {name: os.environ[name] for name in keep if name in os.environ}


def _run_as(
    account: pwd.struct_passwd, command: Sequence[str], cgroup: Path, keep_env: Sequence[str] = ()
) -> tuple[int, bool]:
    environment = _environment(account, keep_env)

    def body() -> None:
        try:
            # The group lookup opens connections of its own, so it comes before the cgroup that is recorded.
            os.initgroups(account.pw_name, account.pw_gid)
            os.setgid(account.pw_gid)
            cgroups.join(cgroup)
            os.setuid(account.pw_uid)
            # Python ignores the last two, and an ignored signal stays ignored in the program that is run.
            for number in (signal.SIGINT, signal.SIGPIPE, signal.SIGXFSZ):
                signal.signal(number, signal.SIG_DFL)
            os.execvpe(command[0], list(command), environment)
        except OSError as error:
            message = printable(f"tracerecheck: cannot run {command[0]}: {error.strerror}")
            os.write(2, f"{message}\n".encode())

    pid = cgroups.fork_child(body)
    # The recorder has to outlive the command to drain and stop. Ctrl-C reaches the command through the terminal.
    interrupt = signal.signal(signal.SIGINT, signal.SIG_IGN)
    try:
        with _on_termination(lambda number, _: os.kill(pid, number)):
            exit_code = os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1])
    finally:
        signal.signal(signal.SIGINT, interrupt)
    return exit_code, "populated 1" in (cgroup / "cgroup.events").read_text()


def _exit_on_signal(number: int, _: FrameType | None) -> None:
    # Unwinding stops the collector; the default action would leave bpftrace running as root.
    sys.exit(128 + number)


@contextmanager
def _on_termination(handler: Callable[[int, FrameType | None], None]) -> Iterator[None]:
    previous = {number: signal.signal(number, handler) for number in (signal.SIGTERM, signal.SIGHUP)}
    try:
        yield
    finally:
        for number, old in previous.items():
            signal.signal(number, old)
