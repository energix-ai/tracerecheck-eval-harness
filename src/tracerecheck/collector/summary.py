"""What a recording holds, and every sign that something may be missing from it."""

from __future__ import annotations

import re
from collections.abc import Iterator
from dataclasses import dataclass, field
from enum import StrEnum
from typing import TypeGuard

from .drain import MARKER_PROGRAM
from .model import (
    FORMAT_VERSION,
    Begin,
    CollectorError,
    Connect,
    DrainOutcome,
    End,
    Event,
    Exec,
    FileChange,
    FileOp,
    StopOutcome,
    event_from_json,
)
from .record import Recording
from .session import read_records

# Ways out of the recorded cgroup that leave a trace inside it. There are others that do not.
_HAND_OVER_PROGRAMS = {"sudo", "su", "doas", "pkexec", "crontab", "at", "batch"}
_HAND_OVER_ADDRESS = re.compile(
    r"(?:/var)?/run/(?:user/\d+/(?:bus|systemd/private)|systemd/private|dbus/system_bus_socket)"
    r"|.*/(?:docker|containerd|podman|crio)\.sock"
    r"|(?:127\.\d+\.\d+\.\d+|\[::1\]):22"
)
# drain.py: a marker creates WORK_DIR/ROUND-CPU, where WORK_DIR has a random name, and runs one program.
_MARKER_FILE = re.compile(r".*/[0-9a-f]{16}/\d+-\d+", re.DOTALL)


class Status(StrEnum):
    """COMPLETE means that no check found a gap, which is less than a proof that there is none."""

    COMPLETE = "complete"
    INCOMPLETE = "incomplete"
    FAILED = "failed"


class Alarm(StrEnum):
    NO_BEGIN = "the probe never became active; nothing was recorded"
    NO_END = "the event stream was cut short (no END line)"
    NOT_DRAINED = "the collector was stopped without a complete drain"
    NOT_STOPPED = "the collector ended early or had to be killed"
    LOST = "bpftrace reported lost events"
    MISSING = "the kernel printed more events than were received"
    NOT_COUNTED = "the kernel's event counts could not be read"
    MALFORMED = "some lines could not be read as events"
    BAD_NAMES = "some names are not valid UTF-8 and are shown with replacement characters"
    HANDED_OVER = "the command used something that can run work for it outside the recording, such as sudo or a daemon"
    STILL_RUNNING = "the command left processes running; what they do next is not recorded"


@dataclass(slots=True)
class Summary:
    """``events`` leaves out the collector's own marker processes; ``received_*`` counts them, like ``emitted_*``."""

    events: list[Event] = field(default_factory=list)
    alarms: list[Alarm] = field(default_factory=list)
    received_execs: int = 0
    received_opens: int = 0
    emitted_execs: int | None = None
    emitted_opens: int | None = None
    lost: int = 0
    malformed: int = 0
    bad_names: int = 0
    handed_over: bool = False
    start_seen: bool = False
    begin_seen: bool = False
    end_seen: bool = False

    @property
    def status(self) -> Status:
        if Alarm.NO_BEGIN in self.alarms:
            return Status.FAILED
        return Status.INCOMPLETE if self.alarms else Status.COMPLETE


def summarize(recording: Recording) -> Summary:
    summary = Summary(emitted_execs=recording.report.emitted.sent_e, emitted_opens=recording.report.emitted.sent_w)
    markers = {*recording.report.check.cgroups, *recording.report.drain.cgroups}
    try:
        for record in read_records(recording.session):
            _add(summary, record, markers)
    except (OSError, ValueError) as error:
        raise CollectorError(f"Cannot read {recording.session}: {getattr(error, 'strerror', error)}.") from None
    summary.alarms = [alarm for alarm, raised in _checks(summary, recording) if raised]
    return summary


def _add(summary: Summary, record: dict[str, object], markers: set[int]) -> None:
    match record:
        case {"kind": "event", "ev": value}:
            event = event_from_json(value)
            if event is None:
                summary.malformed += 1
                return
            _count(summary, event)
            summary.bad_names += record.get("name_invalid") is True
            if isinstance(event, Exec | FileChange | Connect) and not (event.cg in markers and _is_marker(event)):
                summary.events.append(event)
                summary.handed_over = summary.handed_over or _hands_over(event)
        case {"kind": "start"}:
            found = record.get("format")
            if found != FORMAT_VERSION:
                raise CollectorError(f"The session has format {found!r}; this release reads {FORMAT_VERSION}.")
            summary.start_seen = True
        case {"kind": "lost", "n": number} if _is_count(number):
            summary.lost += number
        case {"kind": "kcount", "maps": dict(maps)} if all(_is_count(count) for count in maps.values()):
            # Printed by bpftrace after the last event, so newer than the count taken before the stop.
            summary.emitted_execs = maps.get("sent_e", summary.emitted_execs)
            summary.emitted_opens = maps.get("sent_w", summary.emitted_opens)
        case {"kind": "other" | "stop"}:
            pass
        case _:
            summary.malformed += 1


def _is_count(value: object) -> TypeGuard[int]:
    return type(value) is int and value >= 0


def _is_marker(event: Event) -> bool:
    """Whether a marker does this. Whatever else happened in a marker's cgroup is shown."""
    match event:
        case Exec():
            return event.file == MARKER_PROGRAM
        case FileChange(op=FileOp.OPEN):
            return _MARKER_FILE.fullmatch(event.path) is not None
        case _:
            return False


def _hands_over(event: Event) -> bool:
    match event:
        case Exec():
            return event.file.rsplit("/", 1)[-1] in _HAND_OVER_PROGRAMS
        case Connect():
            return _HAND_OVER_ADDRESS.fullmatch(event.dest) is not None
        case _:
            return False


def _count(summary: Summary, event: Event) -> None:
    if isinstance(event, Begin):
        summary.begin_seen = True
    elif isinstance(event, End):
        summary.end_seen = True
    elif isinstance(event, Exec):
        summary.received_execs += 1
    elif isinstance(event, FileChange) and event.op == FileOp.OPEN:
        summary.received_opens += 1


def _checks(summary: Summary, recording: Recording) -> Iterator[tuple[Alarm, bool]]:
    report = recording.report
    yield Alarm.NO_BEGIN, not summary.begin_seen
    yield Alarm.NO_END, not summary.end_seen
    yield Alarm.NOT_DRAINED, {report.check.outcome, report.drain.outcome} != {DrainOutcome.SEEN}
    yield Alarm.NOT_STOPPED, report.stop is not StopOutcome.STOPPED
    yield Alarm.LOST, summary.lost > 0
    yield Alarm.NOT_COUNTED, None in (summary.emitted_execs, summary.emitted_opens)
    yield (
        Alarm.MISSING,
        (
            (summary.emitted_execs or 0) > summary.received_execs
            or (summary.emitted_opens or 0) > summary.received_opens
        ),
    )
    yield Alarm.MALFORMED, summary.malformed > 0 or not summary.start_seen
    yield Alarm.BAD_NAMES, summary.bad_names > 0
    yield Alarm.HANDED_OVER, summary.handed_over
    yield Alarm.STILL_RUNNING, recording.still_running


def describe(event: Event) -> str:
    """One line for people. Names come from the traced program, so they are shown quoted, never raw."""
    match event:
        case Exec():
            program = f" program {event.file!r} (cut)" if event.file_trunc else ""
            return f"exec     pid={event.pid} {event.argv}{_cut(event.argv_trunc)}{program}"
        case FileChange(op=FileOp.RENAME):
            return f"rename   pid={event.pid} {event.old!r} -> {event.path!r}{_cut(event.name_trunc)}"
        case FileChange():
            return f"{event.op:<8} pid={event.pid} {event.path!r}{_cut(event.name_trunc)}"
        case Connect():
            return f"connect  pid={event.pid} {event.dest!r}{_cut(event.dest_trunc)}"
        case _:
            return event.TYPE


def _cut(was_cut: bool) -> str:
    return " (cut)" if was_cut else ""
