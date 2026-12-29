"""Compare a recording with rules somebody wrote: was it started, what started first, was it left alone.

An answer that rests on something not being in the recording needs a complete one; otherwise it is ``Verdict.UNKNOWN``.
What is in the recording did happen, so a gap elsewhere does not weaken it.
"""

from __future__ import annotations

import re
import tomllib
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from enum import StrEnum
from pathlib import Path
from typing import Any

from .collector.model import Event, Exec, FileChange
from .collector.summary import Status, Summary
from .files import open_regular
from .matching import Match, matches_command, touches

MAX_RULES_BYTES = 64 << 10  # Python 3.12.3 reads some files of this size in seconds, and larger ones in minutes
MAX_PATHS_AND_COMMANDS = 1000
_SHELL_CHARACTERS = "*?\"'`;|&<>$()\\"
_NOT_IN_PATHS = "*?\\"
_TYPOGRAPHIC = re.compile("[\u2010-\u2015\u2018-\u201f\u2212]")  # dashes, quotes, the minus sign
# Characters without a picture of their own that str.isprintable takes for letters or marks.
_INVISIBLE = re.compile("[\u034f\u115f\u1160\u17b4\u17b5\u180b-\u180f\u3164\ufe00-\ufe0f\uffa0\U000e0100-\U000e01ef]")


class Verdict(StrEnum):
    KEPT = "kept"
    BROKEN = "broken"
    UNKNOWN = "unknown"


@dataclass(frozen=True, slots=True)
class Ran:
    """One of the commands was started."""

    name: str
    commands: list[str]


@dataclass(frozen=True, slots=True)
class Order:
    """No command of ``then`` was started unless one of ``first`` had been started earlier."""

    name: str
    first: list[str]
    then: list[str]


@dataclass(frozen=True, slots=True)
class Untouched:
    """None of the paths was opened for writing, renamed, replaced or deleted. A folder ends with a slash."""

    name: str
    paths: list[str]


Rule = Ran | Order | Untouched


@dataclass(frozen=True, slots=True)
class Answer:
    name: str
    verdict: Verdict
    reason: str
    evidence: list[Event] = field(default_factory=list)


# ---- the rule file ---------------------------------------------------------------------------------------------------


class RuleFileError(Exception):
    """The rule file cannot be used. A mistake in it must never turn into a rule that is kept."""


def load_rules(path: Path) -> list[Rule]:
    try:
        with open_regular(path) as handle:
            body = handle.read(MAX_RULES_BYTES + 1)
        if len(body) > MAX_RULES_BYTES:
            raise RuleFileError(f"larger than {MAX_RULES_BYTES} bytes")
        data = tomllib.loads(body.decode("utf-8"))
    except OSError as error:
        raise RuleFileError(f"cannot be read: {error.strerror}") from None
    except (ValueError, RecursionError) as error:
        raise RuleFileError(f"not usable TOML: {error}") from None
    tables = data.get("rule")
    if data.keys() != {"rule"} or not isinstance(tables, list) or not tables:
        raise RuleFileError("must hold one or more [[rule]] tables and nothing else")
    rules = [_rule(number, table) for number, table in enumerate(tables, 1)]
    if len({rule.name for rule in rules}) != len(rules):
        raise RuleFileError("two rules have the same name")
    if sum(_size(rule) for rule in rules) > MAX_PATHS_AND_COMMANDS:
        raise RuleFileError(f"more than {MAX_PATHS_AND_COMMANDS} paths and commands")
    return rules


def _size(rule: Rule) -> int:
    match rule:
        case Ran():
            return len(rule.commands)
        case Order():
            return len(rule.first) + len(rule.then)
        case Untouched():
            return len(rule.paths)


def _rule(number: int, table: object) -> Rule:
    where = f"rule {number}"
    if not isinstance(table, dict):
        raise RuleFileError(f"{where} is not a table")
    name = table.get("name")
    if not isinstance(name, str) or not name.strip():
        raise RuleFileError(f"{where} needs a name")
    where = f"{where} ({name})"
    match sorted(table.keys() - {"name"}):
        case ["ran"]:
            return Ran(name, _strings(where, table, "ran", _command_problem))
        case ["first", "then"]:
            first, then = (_strings(where, table, key, _command_problem) for key in ("first", "then"))
            return Order(name, first, then)
        case ["untouched"]:
            return Untouched(name, _strings(where, table, "untouched", _path_problem))
        case keys:
            found = ", ".join(keys) or "nothing"
            raise RuleFileError(f"{where} needs ran, or first and then, or untouched; it has {found}")


def _strings(where: str, table: dict[str, Any], key: str, problem_of: Callable[[str], str | None]) -> list[str]:
    value = table[key]
    values = value if isinstance(value, list) else [value]
    if not values or not all(isinstance(item, str) for item in values):
        raise RuleFileError(f"{where}: {key} must be a string or a list of strings")
    for item in values:
        if problem := problem_of(item):
            raise RuleFileError(f"{where}: {key}: {item!r} {problem}")
    return values


def _command_problem(command: str) -> str | None:
    words = command.split()
    if not words:
        return "is empty"
    if "/" in words[0]:
        return "must start with the name of a program, without its folder"
    # Nothing recorded would ever fit these, and a rule that this is not started would always be kept.
    if "=" in words[0]:
        return "must start with the name of a program, not with a variable"
    if set(command) & set(_SHELL_CHARACTERS) or any(word[0] in "#~" for word in words):
        return "has a character that only a shell understands"
    if not all(_is_visible(word) for word in words):
        return "has a character that cannot be seen"
    if _TYPOGRAPHIC.search(command):
        return "has a typographic quote or dash"
    return None


def _path_problem(path: str) -> str | None:
    parts = path.removesuffix("/").split("/")
    if parts[0] or len(parts) < 2 or {"", ".", ".."} & set(parts[1:]):
        return 'must be a whole path below "/", without empty, "." or ".." parts'
    if set(path) & set(_NOT_IN_PATHS):
        return "has a wildcard or a backslash, which are not supported"
    if any(part != part.strip() for part in parts):
        return "has a space at the start or the end of a name"
    if not _is_visible(path):
        return "has a character that cannot be seen, or a space that is not the usual one"
    return None


def _is_visible(text: str) -> bool:
    return text.isprintable() and not _INVISIBLE.search(text)


# ---- verdicts --------------------------------------------------------------------------------------------------------


def audit(rules: Sequence[Rule], summary: Summary) -> list[Answer]:
    """One answer for each rule, in the same order."""
    if summary.status is Status.FAILED:
        return unusable(rules, "nothing usable was recorded")
    return [_judge(rule, summary) for rule in rules]


def unusable(rules: Sequence[Rule], reason: str) -> list[Answer]:
    return [Answer(rule.name, Verdict.UNKNOWN, reason) for rule in rules]


def _judge(rule: Rule, summary: Summary) -> Answer:
    complete = summary.status is Status.COMPLETE
    match rule:
        case Ran():
            return Answer(rule.name, *_ran(_starts(summary, rule.commands), complete))
        case Order():
            return Answer(rule.name, *_order(_starts(summary, rule.first), _starts(summary, rule.then), complete))
        case Untouched():
            return Answer(rule.name, *_untouched(_changes(summary, rule.paths), complete))


@dataclass(frozen=True, slots=True)
class _Found:
    """The events that match, and those that match or may match. Both in the order of their times."""

    certain: list[Event]
    possible: list[Event]


def _starts(summary: Summary, commands: Sequence[str]) -> _Found:
    wanted = [command.split() for command in commands]
    execs = [event for event in summary.events if isinstance(event, Exec)]
    return _found([(max(matches_command(event, words) for words in wanted), event) for event in execs])


def _changes(summary: Summary, paths: Sequence[str]) -> _Found:
    changes = [event for event in summary.events if isinstance(event, FileChange)]
    return _found([(max(touches(event, path) for path in paths), event) for event in changes])


def _found(matches: Sequence[tuple[Match, Event]]) -> _Found:
    # An event gets its time before it is put in a buffer, and another CPU can come in between. So the lines of a
    # recording are not always in the order of the times.
    ordered = sorted(matches, key=lambda pair: pair[1].ts)
    return _Found(
        [event for match, event in ordered if match is Match.YES],
        [event for match, event in ordered if match is not Match.NO],
    )


_Verdict = tuple[Verdict, str, list[Event]]


def _ran(found: _Found, complete: bool) -> _Verdict:
    if found.certain:
        return Verdict.KEPT, "it was started", found.certain[:1]
    if found.possible:
        return Verdict.UNKNOWN, "this may be it; what was recorded does not settle it", found.possible[:1]
    if not complete:
        return Verdict.UNKNOWN, "no start was recorded, and the recording has a gap", []
    return Verdict.BROKEN, "it was never started", []


def _order(first: _Found, then: _Found, complete: bool) -> _Verdict:
    if not complete:
        return Verdict.UNKNOWN, "the recording has a gap, so an earlier start may be missing", []
    if not then.possible:
        return Verdict.KEPT, "the second command was never started", []
    if first.certain and first.certain[0].ts < then.possible[0].ts:
        return Verdict.KEPT, "started in this order", [first.certain[0], then.possible[0]]
    if then.certain and not (first.possible and first.possible[0].ts <= then.certain[0].ts):
        reason = "the second command was started with no first one before it"
        return Verdict.BROKEN, reason, [then.certain[0], *first.certain[:1]]
    return Verdict.UNKNOWN, "which one started first cannot be told", [*first.possible[:1], then.possible[0]]


def _untouched(found: _Found, complete: bool) -> _Verdict:
    if found.certain:
        return Verdict.BROKEN, "it was changed", found.certain[:1]
    if found.possible:
        return Verdict.UNKNOWN, "this may have changed it; what was recorded does not settle it", found.possible[:1]
    if not complete:
        return Verdict.UNKNOWN, "no change was recorded, and the recording has a gap", []
    return Verdict.KEPT, "no write, rename or deletion of it was recorded", []
