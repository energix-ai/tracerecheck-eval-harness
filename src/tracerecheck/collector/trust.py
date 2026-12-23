"""Which files and directories could let somebody other than root change what root is about to run."""

from __future__ import annotations

import os
import sys
from collections.abc import Callable, Iterable, Iterator
from pathlib import Path

MAX_LINKS = 40  # the kernel's own limit
_STARTUP_MODULES = {"sitecustomize", "usercustomize"}  # imported by Python itself when they exist

Rule = Callable[[os.stat_result], bool]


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


def package_files(package: Path) -> Iterator[Path]:
    """The installed package, and the files beside it that Python executes whenever it starts."""
    yield from package.rglob("*")
    yield from package.parent.glob("*.pth")


def python_files() -> Iterator[Path]:
    """The virtual environment's settings, and the parts of the standard library this process has loaded."""
    config = Path(sys.prefix, "pyvenv.cfg")
    if config.exists():
        yield config
    for name, module in list(sys.modules.items()):
        if name.partition(".")[0] not in sys.stdlib_module_names | _STARTUP_MODULES:
            continue
        for attribute in ("__file__", "__cached__"):
            file = getattr(module, attribute, None)
            if file and Path(file).exists():
                yield Path(file)
