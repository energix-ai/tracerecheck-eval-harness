"""Read how many exec and write-open lines the kernel side has printed so far.

Read with bpftool while bpftrace is still running, because a bpftrace that crashes never prints its own totals.
"""

from __future__ import annotations

import json
import subprocess
from collections.abc import Callable
from pathlib import Path
from typing import Any

from .model import EmittedCounts

BPFTOOL = Path("/usr/sbin/bpftool")
TIMEOUT_S = 5.0
ENV = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LANG": "C"}
# bpftrace 0.20 calls the kernel map behind @name "AT_name".
MAP_PREFIX = "AT_"

Run = Callable[..., "subprocess.CompletedProcess[bytes]"]


class _Unreadable(Exception):
    pass


def read_emitted(run: Run = subprocess.run) -> EmittedCounts:
    problems: list[str] = []
    counts: dict[str, int | None] = {"sent_e": None, "sent_w": None}
    try:
        maps = _bpftool(run, "show")
    except _Unreadable as problem:
        return EmittedCounts(why=str(problem))
    for name in counts:
        try:
            counts[name] = _map_total(run, maps, name)
        except _Unreadable as problem:
            problems.append(str(problem))
    return EmittedCounts(**counts, why="; ".join(problems) or None)


def _bpftool(run: Run, *arguments: str) -> list[Any]:
    action = arguments[0]
    try:
        done = run([str(BPFTOOL), "-j", "map", *arguments], capture_output=True, timeout=TIMEOUT_S, env=ENV)
        output = json.loads(done.stdout) if done.returncode == 0 else None
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        raise _Unreadable(f"bpftool map {action}: {type(error).__name__}") from None
    if not isinstance(output, list):
        raise _Unreadable(f"bpftool map {action} failed")
    return output


def _map_total(run: Run, maps: list[Any], name: str) -> int:
    ids = [m.get("id") for m in maps if isinstance(m, dict) and m.get("name") == MAP_PREFIX + name]
    if len(ids) != 1:
        # Two recordings at once: guessing which map is ours could hide a loss.
        raise _Unreadable(f"{len(ids)} maps named {MAP_PREFIX}{name}, expected 1")
    entries = _bpftool(run, "dump", "id", str(ids[0]))
    totals = [_value(e.get("values", e.get("value"))) if isinstance(e, dict) else None for e in entries]
    if None in totals:
        raise _Unreadable(f"{name}: value in an unknown form")
    return sum(total for total in totals if total is not None)


def _value(value: object) -> int | None:
    """bpftool prints a number, one ``{"cpu", "value"}`` per CPU, or little-endian hex bytes, depending on the map."""
    if isinstance(value, int) and not isinstance(value, bool):
        return value
    if not isinstance(value, list) or not value:
        return None
    if all(isinstance(item, dict) and "value" in item for item in value):
        parts = [_value(item["value"]) for item in value]
        return None if None in parts else sum(part for part in parts if part is not None)
    if all(isinstance(item, str) and item.startswith("0x") for item in value):
        try:
            return int.from_bytes(bytes(int(item, 16) for item in value), "little")
        except ValueError:
            return None
    return None
