"""Turn one line of ``bpftrace -f json`` output into a record. Nothing here raises on bad input."""

from __future__ import annotations

import json
import re
from collections.abc import Callable
from typing import Any

from .bpftrace import MAX_STRLEN
from .model import (
    Begin,
    CgroupSeen,
    Connect,
    Counters,
    End,
    Event,
    EventRecord,
    Exec,
    FileChange,
    FileOp,
    Fork,
    Heartbeat,
    Lost,
    Malformed,
    Other,
    Record,
)

RAW_MAX_BYTES = 4096
COUNTER_MAPS = frozenset({"@sent_e", "@sent_w"})
PROCESS_NAME_BYTES = 15  # what the kernel keeps of a process name; it does not mark a cut
_CUT_MARK = b".."
_FAMILIES = {1: "unix", 2: "inet", 10: "inet6"}
_NAMES = ["n0", "n1", "n2", "n3", "n4", "n5"]
_LENGTHS = ["len0", "len1", "len2", "len3", "len4", "len5"]
# bpftrace 0.20.2 writes a byte above 0x7f in JSON output as \u and the 8 hex digits of a negative number, which no
# JSON reader can undo. The second branch steps over every other escape, so an escaped backslash is never misread.
_HIGH_BYTE = re.compile(rb"\\(?:uffffff([89a-f][0-9a-f])|.)", re.DOTALL)


class _Fields:
    """The TAB separated values of one probe line, by name."""

    def __init__(self, names: list[str], values: list[str]) -> None:
        self._values = dict(zip(names, values, strict=True))
        self.undecodable = False

    def number(self, name: str) -> int:
        return int(self._values[name])

    def text(self, name: str) -> str:
        raw = self.raw(name)
        if _is_cut(raw):
            return self._decode(raw.removesuffix(_CUT_MARK), cut=True)
        return self._decode(raw, cut=False)

    def process_name(self, name: str) -> str:
        raw = self.raw(name)
        return self._decode(raw, cut=len(raw) == PROCESS_NAME_BYTES)

    def _decode(self, raw: bytes, *, cut: bool) -> str:
        text, valid = _decode_name(raw, cut)
        self.undecodable = self.undecodable or not valid
        return text

    def raw(self, name: str) -> bytes:
        return self._values[name].encode("utf-8", "surrogateescape")

    def is_cut(self, name: str) -> bool:
        return _is_cut(self.raw(name))


def parse_line(line: bytes, nonce: str, recv: int) -> Record:
    """Parse one output line. ``nonce`` is the session's; an event line without it is malformed."""
    text = line.strip()
    if lost := re.fullmatch(rb"Lost (\d{1,19}) events", text):
        return Lost(recv, int(lost.group(1)))
    if not text:
        return _other(line, recv)
    try:
        message = json.loads(_restore_high_bytes(text).decode("utf-8", "surrogateescape"))
    except (ValueError, RecursionError):
        return _malformed(line, recv)
    if not isinstance(message, dict):
        return _malformed(line, recv)
    return _parse_message(message, line, nonce, recv)


def _parse_message(message: dict[str, Any], line: bytes, nonce: str, recv: int) -> Record:
    data = message.get("data")
    match message.get("type"):
        case "printf":
            return _parse_event(data, line, nonce, recv)
        case "lost_events":
            lost = _lost_count(data)
            return _malformed(line, recv) if lost is None else Lost(recv, lost)
        case "map":
            counters = _counters(data)
            return _other(line, recv) if counters is None else Counters(recv, counters)
        case _:
            return _other(line, recv)


def _lost_count(data: object) -> int | None:
    try:
        return int(data["events"]) if isinstance(data, dict) else None
    except (KeyError, TypeError, ValueError, OverflowError):
        return None


def _counters(data: object) -> dict[str, int] | None:
    if not isinstance(data, dict) or not data or not data.keys() <= COUNTER_MAPS:
        return None
    if not all(isinstance(count, int) and not isinstance(count, bool) for count in data.values()):
        return None
    return {name.removeprefix("@"): count for name, count in data.items()}


def _parse_event(data: object, line: bytes, nonce: str, recv: int) -> Record:
    values = data.rstrip("\n").split("\t") if isinstance(data, str) else []
    if len(values) < 3 or values[0] != nonce or values[1] not in _EVENTS:
        return _malformed(line, recv)
    names, build = _EVENTS[values[1]]
    try:
        fields = _Fields(names, values[2:])
        event = build(fields)
        return EventRecord(recv, event, fields.undecodable)
    except ValueError:
        return _malformed(line, recv, cg=_cgroup_of(values) if "cg" in names else None)


def _cgroup_of(values: list[str]) -> int | None:
    try:
        return int(values[3])
    except (IndexError, ValueError):
        return None


def _restore_high_bytes(text: bytes) -> bytes:
    return _HIGH_BYTE.sub(lambda found: bytes.fromhex(found[1].decode()) if found[1] else found[0], text)


def _raw(line: bytes) -> tuple[str, int]:
    data = line.rstrip(b"\n")
    return data[:RAW_MAX_BYTES].decode("utf-8", "replace"), len(data)


def _malformed(line: bytes, recv: int, cg: int | None = None) -> Malformed:
    return Malformed(recv, cg, *_raw(line))


def _other(line: bytes, recv: int) -> Other:
    return Other(recv, *_raw(line))


# ---- one builder per line type; the field order is that of the printf calls in probe.bt ------------------------------


def _exec(f: _Fields) -> Exec:
    kept = _decode_buffer(f.raw("argv").decode("ascii"))
    parts = kept.split(b"\0")
    if kept.endswith(b"\0"):
        parts.pop()
    length = f.number("argv_len")
    return Exec(
        ts=f.number("ts"),
        cg=f.number("cg"),
        pid=f.number("pid"),
        ppid=f.number("ppid"),
        comm=f.process_name("comm"),
        file=f.text("file"),
        argv=[part.decode("utf-8", "replace") for part in parts],
        argv_len=length,
        argv_trunc=len(kept) < length,
        file_trunc=f.is_cut("file"),
    )


def _open(f: _Fields) -> FileChange:
    return _file_change(f, FileOp.OPEN, name_lens=[f.number(n) for n in _LENGTHS], depth=f.number("depth"))


def _rename(f: _Fields) -> FileChange:
    return _file_change(f, FileOp.RENAME, old=f.text("old"))


def _unlink(f: _Fields) -> FileChange:
    return _file_change(f, FileOp.UNLINK)


def _file_change(
    f: _Fields, op: FileOp, old: str | None = None, name_lens: list[int] | None = None, depth: int | None = None
) -> FileChange:
    path, absolute = _join_names([f.text(name) for name in _NAMES])
    cut = [f.is_cut(name) for name in _NAMES]
    if name_lens is not None:
        # The kernel's own length tells a whole name of 47 bytes from a cut one.
        cut = [marked and length != MAX_STRLEN - 1 for marked, length in zip(cut, name_lens, strict=True)]
    return FileChange(
        ts=f.number("ts"),
        cg=f.number("cg"),
        pid=f.number("pid"),
        comm=f.process_name("comm"),
        op=op,
        path=path,
        abs=absolute,
        name_trunc=any(cut) or (op is FileOp.RENAME and f.is_cut("old")),
        old=old,
        name_lens=name_lens,
        depth=depth,
    )


def _connect(f: _Fields) -> Connect:
    number, port, address = f.number("family"), f.number("port"), f.text("dest")
    family = _FAMILIES.get(number, str(number))
    dest = {"inet": f"{address}:{port}", "inet6": f"[{address}]:{port}"}.get(family, address)
    return Connect(
        ts=f.number("ts"),
        cg=f.number("cg"),
        pid=f.number("pid"),
        comm=f.process_name("comm"),
        family=family,
        dest=dest,
        dest_trunc=f.is_cut("dest"),
    )


def _cgroup_seen(f: _Fields) -> CgroupSeen:
    return CgroupSeen(f.number("ts"), f.number("cg"), f.text("path"), f.is_cut("path"))


def _decode_buffer(text: str) -> bytes:
    if re.fullmatch(r"(?:\\x[0-9a-fA-F]{2})*", text):
        return bytes.fromhex(text.replace("\\x", ""))
    if re.fullmatch(r"[0-9a-fA-F]{2}(?: [0-9a-fA-F]{2})*", text):
        return bytes.fromhex(text)
    raise ValueError("not a hex buffer")


def _join_names(leaf_first: list[str]) -> tuple[str, bool]:
    """The path, and whether it reaches the filesystem root; a path that does not starts with an ellipsis."""
    parts: list[str] = []
    for name in leaf_first:
        if name in ("", "/"):
            break
        parts.insert(0, name)
    absolute = len(parts) < len(leaf_first) and leaf_first[len(parts)] == "/"
    return ("/" if absolute else "…/") + "/".join(parts), absolute


def _is_cut(name: bytes) -> bool:
    # bpftrace 0.20.2 adds two dots to a string that fills the buffer, even if the string ends exactly there.
    return len(name) == MAX_STRLEN - 1 + len(_CUT_MARK) and name.endswith(_CUT_MARK)


def _decode_name(name: bytes, cut: bool) -> tuple[str, bool]:
    """The text, and whether the bytes were valid UTF-8. A character split by the cut is dropped."""
    try:
        return name.decode("utf-8"), True
    except UnicodeDecodeError as error:
        if cut and error.reason == "unexpected end of data":
            return name[: error.start].decode("utf-8"), True
        return name.decode("utf-8", "replace"), False


_PROCESS = ["ts", "cg", "pid"]
_EVENTS: dict[str, tuple[list[str], Callable[[_Fields], Event]]] = {
    "B": (["ts"], lambda f: Begin(f.number("ts"))),
    "Z": (["ts"], lambda f: End(f.number("ts"))),
    "H": (["ts"], lambda f: Heartbeat(f.number("ts"))),
    "P": (["ts", "cg", "path"], _cgroup_seen),
    "E": ([*_PROCESS, "ppid", "argv_len", "argv", "comm", "file"], _exec),
    "F": ([*_PROCESS, "child"], lambda f: Fork(f.number("ts"), f.number("cg"), f.number("pid"), f.number("child"))),
    "W": ([*_PROCESS, *_LENGTHS, "depth", "comm", *_NAMES], _open),
    "R": ([*_PROCESS, "comm", "old", *_NAMES], _rename),
    "U": ([*_PROCESS, "comm", *_NAMES], _unlink),
    "C": ([*_PROCESS, "family", "port", "comm", "dest"], _connect),
}
