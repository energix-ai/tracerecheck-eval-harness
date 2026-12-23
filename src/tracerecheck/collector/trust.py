"""Which files and directories could let somebody other than root change what root is about to run."""

from __future__ import annotations

import os
import sys
from collections import deque
from collections.abc import Callable, Iterable, Iterator
from pathlib import Path
from types import ModuleType

MAX_LINKS = 40  # the kernel's own limit
MAPS = Path("/proc/self/maps")

Rule = Callable[[os.stat_result], bool]
Source = tuple[Path, str]  # a file, or a directory with everything below it, and what Python uses it for


def only_root_can_change(status: os.stat_result) -> bool:
    return status.st_uid == 0 and not status.st_mode & 0o022


def first_untrusted(paths: Iterable[Path], trusted: Rule) -> Path | None:
    """The first file or directory on the way to one of ``paths`` that breaks the rule."""
    checked: set[Path] = set()
    for path in paths:
        for step in _way_to(path):
            if step not in checked and not trusted(step.stat()):
                return step
            checked.add(step)
    return None


def _way_to(path: Path) -> Iterator[Path]:
    """Every directory from the root down to ``path``, and ``path``. A symbolic link adds the way to its target.

    Looking only at the resolved path would miss a link that sits in a directory somebody else can write.
    """
    here, rest, links = Path("/"), list(path.absolute().parts[1:]), 0
    yield here
    while rest:
        name = rest.pop(0)
        if name == "..":
            here = here.parent
            continue
        step = here / name
        if not step.is_symlink():
            here = step
            yield here
            continue
        links += 1
        if links > MAX_LINKS:
            raise OSError(None, f"Too many symbolic links in {path}")
        target = step.readlink()
        if target.is_absolute():
            here = Path("/")
        rest[:0] = [part for part in target.parts if part != "/"]


def first_untrusted_source(sources: Iterable[Source], trusted: Rule) -> Source | None:
    """Like ``first_untrusted``, for everything at and below each source. What does not exist is no danger as long as
    nobody else can create it, so the directories on the way to it still count.
    """
    checked: set[Path] = set()
    walked: set[Path] = set()
    for top, use in sources:
        for path in _tree(top, walked):
            try:
                for step in _way_to(path):
                    if step not in checked and not trusted(step.stat()):
                        return step, use
                    checked.add(step)
            except (FileNotFoundError, NotADirectoryError):
                continue
    return None


def _tree(top: Path, walked: set[Path]) -> Iterator[Path]:
    """``top`` and everything below it, level by level, also behind links. No directory is entered twice."""
    waiting = deque([top])
    while waiting:
        path = waiting.popleft()
        yield path
        if path.is_dir() and (real := path.resolve()) not in walked:
            walked.add(real)
            waiting.extend(path.iterdir())


def code_sources(package: Path) -> Iterator[Source]:
    """Everything this process has taken code from, and everywhere Python would look for more.

    Taken from what the running interpreter says, not from a list of known mechanisms: whatever ``.pth`` files,
    ``PYTHONPATH``, ``usercustomize`` or the way of starting it did shows up in its search path or its modules.
    """
    interpreter = Path(sys.executable)
    yield interpreter, "the Python interpreter"
    for directory in (interpreter.parent, Path(sys.prefix)):  # Python looks in both
        yield directory / "pyvenv.cfg", "the settings of the virtual environment"
    yield package, "the installed package"
    for name, module in list(sys.modules.items()):
        use = "the command that was started" if name == "__main__" else f"the loaded module {name}"
        for path in _module_paths(name, module):
            yield path, use
    for entry in sys.path:
        yield Path(entry), "Python's search path"  # "" is the current directory
    if sys.pycache_prefix:
        yield Path(sys.pycache_prefix), "Python's cache of compiled modules"
    for path in _mapped_code():
        yield path, "a loaded program or shared library"


def _module_paths(name: str, module: ModuleType) -> Iterator[Path]:
    spec = getattr(module, "__spec__", None)
    files = [file for key in ("__file__", "__cached__") if (file := getattr(module, key, None))]
    directories = list(getattr(module, "__path__", None) or ())
    # Without a spec it is the text after "python -c", or an object some other module has put there.
    if spec and spec.origin not in ("built-in", "frozen") and not files and not directories:
        raise OSError(f"Python does not say where the module {name} came from")
    yield from map(Path, [*files, *directories])


def _mapped_code() -> Iterator[Path]:
    """The files whose content this process can execute, shared libraries included."""
    for line in MAPS.read_text(errors="surrogateescape").split("\n"):
        fields = line.split(maxsplit=5)  # address, mode, offset, device, inode, name
        if len(fields) == 6 and "x" in fields[1] and fields[5].startswith("/"):
            yield Path(fields[5])
