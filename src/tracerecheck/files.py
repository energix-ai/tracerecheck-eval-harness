"""Open files that somebody else may have put there, and show text that somebody else may have written."""

from __future__ import annotations

import os
import stat
from pathlib import Path
from typing import BinaryIO

# Longer than any line of a genuine recording: two paths of six names of 47 bytes, each byte escaped.
MAX_SHOWN_CHARS = 3000


class NotRegularFileError(OSError):
    """A pipe, a device or another thing that is not a plain file."""


def open_regular(path: Path) -> BinaryIO:
    """Open for reading, without following a symbolic link as the last step and without waiting on a pipe."""
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    try:
        mode = os.fstat(fd).st_mode
        if stat.S_ISREG(mode) or stat.S_ISDIR(mode):
            return os.fdopen(fd, "rb")  # says "Is a directory" for a directory
        raise NotRegularFileError(None, "Not a regular file")
    except OSError:
        os.close(fd)
        raise


def printable(text: str) -> str:
    """One line that is safe to print: control characters escaped, the length limited and a cut marked."""
    shown = "".join(char if char.isprintable() else repr(char)[1:-1] for char in text[: MAX_SHOWN_CHARS + 1])
    return shown if len(shown) <= MAX_SHOWN_CHARS else f"{shown[:MAX_SHOWN_CHARS]} (cut)"
