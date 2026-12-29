"""Whether a recorded event is the command or the file that a rule names: no, maybe or yes.

Recordings hold cut names, cut command lines and paths as their own file system sees them. The answer is ``Match.NO``
only where nothing in the event points to what the rule names, and ``Match.YES`` only where nothing else would fit.
"""

from __future__ import annotations

import re
import unicodedata
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from enum import IntEnum
from functools import lru_cache

from .collector.bpftrace import MAX_STRLEN
from .collector.model import Exec, FileChange, FileOp

# Stands in for bytes that were not UTF-8, or is half a character, which only an edited recording holds.
_UNREADABLE = re.compile("[�\ud800-\udfff]")
# A cut name keeps this many bytes, or up to three fewer when the cut split a character.
_SHORTEST_CUT_NAME = MAX_STRLEN - 1 - 3
# A program started through an open file or a link of the kernel's: the path does not name it.
_NAMELESS_PROGRAM = re.compile(r"/+proc/.*|(?:.*/)?(?:exe|\d+|std(?:in|out|err))?", re.DOTALL)

# Interpreters, without a version, that run the file named by their first argument. For each: its options that have a
# value after them, and those that have code or the name of a module after them, or in them.
_SHELL = re.compile(r"[-+]\w*[oO]|--rcfile|--init-file"), re.compile(r"-\w*c\w*")
_PYTHON = re.compile(r"-\w*[XW]|--check-hash-based-pycs"), re.compile(r"-[^\WXW]*[cm].*", re.DOTALL)
_PERL = re.compile(r"-[rICS]|--require|--import|--loader"), re.compile(r"-[^\WMIr]*[eE]")
_PHP = re.compile(r"-[cdz]"), re.compile(r"-r")
_INTERPRETERS = (
    dict.fromkeys(("sh", "ash", "bash", "csh", "dash", "fish", "ksh", "tcsh", "zsh"), _SHELL)
    | dict.fromkeys(("python", "pypy"), _PYTHON)
    | dict.fromkeys(("perl", "ruby", "node", "nodejs"), _PERL)
    | {"php": _PHP}
)

# Programs, without a version, that do not run what is named after these first arguments. This is no complete list: a
# program belongs here only if that is certain. One that is missing gives an unknown too many, never a wrong answer.
# Not npm, pnpm or yarn: they can load a script into their own process, as "pnpm install --pnpmfile x" does.
_ONLY_NAMED_AFTER: Mapping[str, tuple[str, ...]] = (
    dict.fromkeys(("echo", "printf", "which", "chmod"), ())
    | dict.fromkeys(("pip", "apt", "apt-get"), ("install",))
    | {"git": ("add",)}
)


class Match(IntEnum):
    NO = 0
    MAYBE = 1
    YES = 2


# ---- commands --------------------------------------------------------------------------------------------------------


def matches_command(event: Exec, words: Sequence[str]) -> Match:
    """``words`` are the program's name and its first arguments. More arguments may follow."""
    program, *arguments = words
    result = _program(event, program)
    if result is Match.NO:
        if _script_was_cut_off(event):
            return Match.MAYBE
        result = _given_to_another(event, program)
    if result is Match.NO or not arguments:
        return result
    return min(result, _arguments(event, arguments))


def _program(event: Exec, name: str) -> Match:
    # Never argv[0]: the caller chooses it freely.
    if event.file_trunc or _NAMELESS_PROGRAM.fullmatch(event.file):
        return Match.MAYBE
    recorded = _last_part(event.file)
    if recorded == name and not _UNREADABLE.search(name):
        return Match.YES
    return Match.MAYBE if _same_program(recorded, name) else Match.NO


def _given_to_another(event: Exec, name: str) -> Match:
    """``bash deploy.sh`` runs deploy.sh, and only bash is recorded as a program. ``cat deploy.sh`` does not run it.

    There is no complete list of the programs that run others, so an argument with that name is in doubt, unless the
    program is known not to run it.
    """
    end = _end_of_doubt(event)
    names, unreadable = _argument_names(tuple(event.argv[1:end]))
    if _unversioned(name) in names or any(_alike(recorded, name, cut=False) for recorded in unreadable):
        return Match.MAYBE
    cut = _plain(_last_part(event.argv[-1])) if event.argv_trunc and end is None and len(event.argv) > 1 else ""
    return Match.MAYBE if cut and _plain(name).startswith(cut) else Match.NO


def _end_of_doubt(event: Exec) -> int | None:
    """Where the arguments start that are certainly not run, as in ``pip install pytest``. None if there are none."""
    whole = event.argv[:-1] if event.argv_trunc else event.argv
    start = _first_argument(event)
    if start is None:
        return None
    program = _unversioned(_last_part(event.file))
    if program == "python" and whole[start : start + 2] == ["-m", "pip"]:
        program, start = "pip", start + 2
    words = _ONLY_NAMED_AFTER.get(program)
    if words is None or tuple(whole[start : start + len(words)]) != words:
        return None
    return start


@lru_cache(maxsize=16)  # the same event is compared with every command of the rules
def _argument_names(arguments: tuple[str, ...]) -> tuple[frozenset[str], list[str]]:
    names = [_last_part(argument) for argument in arguments]
    return frozenset(map(_unversioned, names)), [name for name in names if _UNREADABLE.search(name)]


def _script_was_cut_off(event: Exec) -> bool:
    """Whether an interpreter was started and its command line cut before the end of the script's name."""
    if not event.argv_trunc:
        return False
    options = _INTERPRETERS.get(_unversioned(_last_part(event.file)))
    if options is None:
        return False
    with_value, with_code = options
    is_value = False
    for argument in event.argv[1:-1]:
        if is_value:
            is_value = False
        elif with_code.fullmatch(argument) or not argument.startswith(("-", "+")):
            return False
        else:
            is_value = with_value.fullmatch(argument) is not None
    return True


def _same_program(recorded: str, name: str) -> bool:
    return _unversioned(recorded) == _unversioned(name) or _alike(recorded, name, cut=False)


@lru_cache(maxsize=4096)
def _unversioned(name: str) -> str:
    """``python`` for ``python3.12``, ``gcc`` for ``gcc-12``."""
    plain = _plain(name)
    return plain.rstrip("0123456789.").removesuffix("-") or plain


def _arguments(event: Exec, wanted: Sequence[str]) -> Match:
    whole = event.argv[:-1] if event.argv_trunc else event.argv
    unreadable = any(_UNREADABLE.search(argument) for argument in whole)
    start = _first_argument(event)
    if start is not None and whole[start : start + len(wanted)] == wanted and not unreadable:
        return Match.YES
    if event.argv_trunc or unreadable:
        return Match.MAYBE
    # "make -j4 package" does what "make package" does. Which words are only values of an option is not known here.
    given = _pieces(tuple(whole[1:]))
    return Match.MAYBE if all(_is_among(unicodedata.normalize("NFC", word), given) for word in wanted) else Match.NO


@dataclass(frozen=True, slots=True)
class _Pieces:
    """What arguments can stand for: ``-Im`` for ``-I -m``, ``-mbuild`` for ``-m build``, ``--a=b`` for ``--a b``."""

    words: frozenset[str]
    letters: frozenset[str]
    tails: tuple[str, ...]  # any end of one can be the value of the option before it

    def hold(self, part: str) -> bool:
        return part in self.words or any(tail.endswith(part) for tail in self.tails)


@lru_cache(maxsize=16)
def _pieces(arguments: tuple[str, ...]) -> _Pieces:
    whole = [unicodedata.normalize("NFC", argument) for argument in arguments]
    parts = [part for argument in whole if argument.startswith("--") for part in argument.split("=", 1)]
    short = [argument for argument in whole if argument.startswith("-") and not argument.startswith("--")]
    return _Pieces(
        frozenset(whole + parts),
        frozenset("".join(argument[1:] for argument in short)),
        tuple(argument[2:] for argument in short),
    )


def _is_among(word: str, given: _Pieces) -> bool:
    if given.hold(word):
        return True
    if word.startswith("--"):
        return all(given.hold(part) for part in word.split("=", 1) if part)
    if not word.startswith("-"):
        return False
    # The word up to here, without its dash, is options that were given.
    letters = len(word) - len(word[1:].lstrip("".join(given.letters)))
    longest = max(map(len, given.words), default=0)
    # What follows them is the value of the last one. It is empty when the word is nothing but options.
    return any(given.hold(word[end:]) for end in range(max(2, len(word) - longest), letters + 1))


def _first_argument(event: Exec) -> int | None:
    """Where the arguments start, or None when that is not clear.

    For a script the kernel puts the interpreter, and at most one option of it, in front of the script's path. With an
    argv[0] of its choice, a caller can make the command line of another program look like that.
    """
    name = _last_part(event.file)
    if event.file in event.argv[1:]:
        interpreter = event.argv[0]
        is_script = event.argv[1] == event.file and "/" in interpreter and _last_part(interpreter) != name
        return 2 if is_script else None
    if event.argv_trunc and event.argv[:1] not in ([event.file], [name]):
        return None  # perhaps a script whose path was cut off
    return 1


def _last_part(path: str) -> str:
    return path.rsplit("/", 1)[-1]


# ---- files -----------------------------------------------------------------------------------------------------------


def touches(event: FileChange, path: str) -> Match:
    """Whether the event changed the file ``path`` or, if that ends with a slash, the folder or anything below it.

    A path is recorded from the root of its own file system. Through a mount, a btrfs subvolume or a symbolic link it
    has other folders in front than the rule. Only the name of the file stays the same, and for a folder not even that.
    """
    folder = path.endswith("/")
    target = path.strip("/").split("/")
    parts = event.path.removeprefix("/").split("/")
    if _is_at(event, parts, target, folder):
        return Match.YES
    if folder or not all(parts) or any(_alike(part, target[-1], event.name_trunc) for part in parts):
        return Match.MAYBE
    if event.op is FileOp.RENAME and _may_move(event, parts[-1], target):
        return Match.MAYBE
    # A folder is not deleted this way. This was a symbolic link, and another one may take its place.
    if event.op is FileOp.UNLINK and any(_alike(parts[-1], part, event.name_trunc) for part in target):
        return Match.MAYBE
    return Match.NO


def _is_at(event: FileChange, parts: Sequence[str], target: Sequence[str], folder: bool) -> bool:
    if not event.abs or not event.path.startswith("/"):
        return False  # the first parts of the path are missing
    if len(parts) > len(target) and not folder:
        return False
    compared = parts[: len(target)]
    return compared == target and not any(_in_doubt(part, event.name_trunc) for part in compared)


def _may_move(event: FileChange, new: str, target: Sequence[str]) -> bool:
    """Whether a rename may have moved the file or a folder above it away, or put another in its place.

    Only the last part of the old name is recorded, so nothing rules out that it was in the folder of the rule.
    """
    return not event.old or any(_alike(name, part, event.name_trunc) for name in (event.old, new) for part in target)


# ---- names -----------------------------------------------------------------------------------------------------------


def _in_doubt(part: str, cut: bool) -> bool:
    """Whether the name may be longer than recorded, or other. ``cut``: some name of the event was, but not which."""
    return bool(_UNREADABLE.search(part)) or (cut and len(part.encode()) >= _SHORTEST_CUT_NAME)


def _alike(part: str, wanted: str, cut: bool) -> bool:
    """Whether the recorded name can be the wanted one, to a file system that ignores case or Unicode forms too."""
    if _in_doubt(part, cut):
        return _plain(wanted).startswith(_plain(_UNREADABLE.split(part, maxsplit=1)[0]))
    return _plain(part) == _plain(wanted)


@lru_cache(maxsize=4096)
def _plain(name: str) -> str:
    # Without its accents, as a cut may have taken one of them.
    letters = unicodedata.normalize("NFD", name).casefold()
    return "".join(letter for letter in letters if not unicodedata.combining(letter))
