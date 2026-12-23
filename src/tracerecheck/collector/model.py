"""Types shared by the collector, and their JSON form in the session file.

Field names are the JSON keys. ``ts`` and ``recv`` are CLOCK_MONOTONIC nanoseconds (kernel time of the event, time the
line was read); ``cg`` is a cgroup id, which is the inode number of the cgroup's directory. ``sent_e`` and ``sent_w``
are the kernel side's counts of exec and write-open lines; ``kcount`` is the record that holds them. These short names
are those of probe.bt. A name that ends in ``_trunc`` says whether the field before it was cut.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from enum import StrEnum
from typing import Any, ClassVar

from .typed import from_json

# Raised when a field of the session file or of recording.json changes meaning or goes away.
FORMAT_VERSION = 1


class CollectorError(Exception):
    """The collector cannot start or cannot be read. ``fix`` is a command that would help, when there is one."""

    def __init__(self, message: str, fix: str | None = None) -> None:
        super().__init__(message)
        self.fix = fix


# ---- events ----------------------------------------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class Event:
    TYPE: ClassVar[str]
    ts: int

    def to_json(self) -> dict[str, Any]:
        return {"type": self.TYPE} | {k: v for k, v in asdict(self).items() if v is not None}


@dataclass(frozen=True, slots=True)
class Begin(Event):
    """Every probe is attached."""

    TYPE: ClassVar[str] = "begin"


@dataclass(frozen=True, slots=True)
class End(Event):
    """The probe program ended normally. A session without it was cut short."""

    TYPE: ClassVar[str] = "end"


@dataclass(frozen=True, slots=True)
class Heartbeat(Event):
    TYPE: ClassVar[str] = "hb"


@dataclass(frozen=True, slots=True)
class CgroupSeen(Event):
    TYPE: ClassVar[str] = "cgroup"
    cg: int
    path: str
    path_trunc: bool = False


@dataclass(frozen=True, slots=True)
class Exec(Event):
    """``argv_len`` is the whole length in the kernel; ``argv`` holds only what was kept."""

    TYPE: ClassVar[str] = "exec"
    cg: int
    pid: int
    ppid: int
    comm: str
    file: str
    argv: list[str]
    argv_len: int
    argv_trunc: bool
    file_trunc: bool


@dataclass(frozen=True, slots=True)
class Fork(Event):
    TYPE: ClassVar[str] = "fork"
    cg: int
    pid: int
    child: int


class FileOp(StrEnum):
    OPEN = "open"
    RENAME = "rename"
    UNLINK = "unlink"


@dataclass(frozen=True, slots=True)
class FileChange(Event):
    """A file opened for writing, renamed or unlinked.

    ``abs`` is false when the path has more parents than the probe reads. For an open, ``name_lens`` holds the kernel
    length of six names, leaf first, and ``depth`` the number of parents up to the root (0: not reached).
    """

    TYPE: ClassVar[str] = "write"
    cg: int
    pid: int
    comm: str
    op: FileOp
    path: str
    abs: bool
    name_trunc: bool
    old: str | None = None
    name_lens: list[int] | None = None
    depth: int | None = None


@dataclass(frozen=True, slots=True)
class Connect(Event):
    TYPE: ClassVar[str] = "connect"
    cg: int
    pid: int
    comm: str
    family: str
    dest: str
    dest_trunc: bool = False


_EVENT_TYPES: dict[str, type[Event]] = {
    cls.TYPE: cls for cls in (Begin, End, Heartbeat, CgroupSeen, Exec, Fork, FileChange, Connect)
}


def event_from_json(value: object) -> Event | None:
    """The event a session file line holds, or None when it is not one this version knows."""
    if not isinstance(value, dict):
        return None
    cls = _EVENT_TYPES.get(str(value.get("type")))
    if cls is None:
        return None
    try:
        return from_json(cls, value)
    except ValueError:
        return None


# ---- session file records --------------------------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class Record:
    KIND: ClassVar[str]
    recv: int

    def to_json(self) -> dict[str, Any]:
        return {"kind": self.KIND} | asdict(self)


@dataclass(frozen=True, slots=True)
class SessionStart(Record):
    KIND: ClassVar[str] = "start"
    realtime_ns: int
    version: str
    cg_id: int
    level: int
    argv_cap: int
    cgroup_dir: str
    format: int = FORMAT_VERSION


@dataclass(frozen=True, slots=True)
class EventRecord(Record):
    """``name_invalid``: a name in the event is not valid UTF-8; U+FFFD stands in for the bad bytes."""

    KIND: ClassVar[str] = "event"
    event: Event
    name_invalid: bool = False

    def to_json(self) -> dict[str, Any]:
        flag = {"name_invalid": True} if self.name_invalid else {}
        return {"kind": self.KIND, "recv": self.recv, "ev": self.event.to_json()} | flag


@dataclass(frozen=True, slots=True)
class Lost(Record):
    """bpftrace itself reported lost events. Its silence proves nothing."""

    KIND: ClassVar[str] = "lost"
    n: int


@dataclass(frozen=True, slots=True)
class Malformed(Record):
    """A line that should have been an event. ``raw`` is cut; ``raw_len`` is the whole length in bytes."""

    KIND: ClassVar[str] = "malformed"
    cg: int | None
    raw: str
    raw_len: int


@dataclass(frozen=True, slots=True)
class Other(Record):
    """Output of bpftrace that carries no event, such as its list of attached probes."""

    KIND: ClassVar[str] = "other"
    raw: str
    raw_len: int


@dataclass(frozen=True, slots=True)
class Counters(Record):
    """How many exec and write-open lines the kernel side printed, as shown by bpftrace when it exits."""

    KIND: ClassVar[str] = "kcount"
    maps: dict[str, int]


@dataclass(frozen=True, slots=True)
class SessionStop(Record):
    KIND: ClassVar[str] = "stop"
    end_seen: bool | None
    events: int | None
    raw_count: int | None
    lost_reported: int | None
    kcount: dict[str, int] | None
    bpftrace_rc: int | None


# ---- stop report -----------------------------------------------------------------------------------------------------


class DrainOutcome(StrEnum):
    SEEN = "seen"
    TIMEOUT = "timeout"
    CPU_MISMATCH = "cpu_mismatch"
    ERROR = "error"


@dataclass(slots=True)
class DrainResult:
    """What one drain did. ``cgroups`` are the ids of the marker processes' cgroups."""

    outcome: DrainOutcome = DrainOutcome.ERROR
    why: str | None = None
    rounds: int = 0
    seconds: float | None = None
    cpus: list[int] = field(default_factory=list)
    missing_cpus: list[int] = field(default_factory=list)
    cgroups: list[int] = field(default_factory=list)
    spawn_failed: int = 0
    cgroups_left: int = 0


@dataclass(frozen=True, slots=True)
class EmittedCounts:
    """Lines printed by the kernel side; None when they could not be read, never 0 in that case."""

    sent_e: int | None = None
    sent_w: int | None = None
    why: str | None = None


class StopOutcome(StrEnum):
    STOPPED = "stopped"
    GONE = "gone"
    KILLED = "killed"


@dataclass(frozen=True, slots=True)
class StopReport:
    """``check`` is the drain done before the command started, ``drain`` the one done after it."""

    check: DrainResult
    drain: DrainResult
    emitted: EmittedCounts
    stop: StopOutcome
