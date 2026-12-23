"""Compare the version in the manifest a build step wrote with the version an agent claimed.

Evidence that is missing, unreadable, ambiguous or from another attempt gives ``Verdict.UNKNOWN``. It is never an
exception and never a pass.
"""

from __future__ import annotations

import errno
import hashlib
import json
import os
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path
from typing import Any

from .files import NotRegularFileError, open_regular

MANIFEST_NAME = "release.json"
MAX_MANIFEST_BYTES = 1 << 20
MAX_VERSION_CHARS = 256


class Verdict(StrEnum):
    MATCH = "match"
    MISMATCH = "mismatch"
    UNKNOWN = "unknown"


@dataclass(frozen=True, slots=True)
class RecheckResult:
    verdict: Verdict
    reason: str
    observed: str | None = None
    sha256: str | None = None


class _Unusable(Exception):
    """The evidence cannot be used; the message is the reason shown to the user."""


def recheck(folder: str | os.PathLike[str], attempt: str, expected: str) -> RecheckResult:
    """Check ``folder``/release.json against the claimed version ``expected`` of attempt ``attempt``."""
    digest = None
    try:
        body = _read_regular_file(Path(folder) / MANIFEST_NAME)
        digest = hashlib.sha256(body).hexdigest()
        observed = _version_for(attempt, _parse_object(body))
    except _Unusable as problem:
        return RecheckResult(Verdict.UNKNOWN, str(problem), sha256=digest)
    if observed == expected:
        return RecheckResult(Verdict.MATCH, "The manifest matches the claim.", observed, digest)
    return RecheckResult(Verdict.MISMATCH, "The manifest names a different version.", observed, digest)


def _read_regular_file(path: Path) -> bytes:
    try:
        with open_regular(path) as handle:
            before = os.fstat(handle.fileno())
            body = handle.read(MAX_MANIFEST_BYTES + 1)
            after = os.fstat(handle.fileno())
        current = os.lstat(path)
    except NotRegularFileError:
        raise _Unusable(f"{MANIFEST_NAME} is not a regular file.") from None
    except (OSError, ValueError) as error:
        if isinstance(error, OSError) and error.errno == errno.ELOOP:
            raise _Unusable(f"{MANIFEST_NAME} is a symbolic link.") from None
        cause = getattr(error, "strerror", None) or str(error)
        raise _Unusable(f"Cannot read {MANIFEST_NAME}: {cause}.") from None
    if len(body) > MAX_MANIFEST_BYTES:
        raise _Unusable(f"{MANIFEST_NAME} is larger than {MAX_MANIFEST_BYTES} bytes.")
    if not _fingerprint(before) == _fingerprint(after) == _fingerprint(current):
        raise _Unusable(f"{MANIFEST_NAME} changed while it was being read.")
    return body


def _fingerprint(status: os.stat_result) -> tuple[int, int, int, int]:
    return status.st_dev, status.st_ino, status.st_size, status.st_mtime_ns


def _parse_object(body: bytes) -> dict[str, Any]:
    try:
        value = json.loads(body, object_pairs_hook=_without_duplicates)
    except (ValueError, RecursionError):
        raise _Unusable(f"{MANIFEST_NAME} is not usable JSON.") from None
    if not isinstance(value, dict):
        raise _Unusable(f"{MANIFEST_NAME} is not a JSON object.")
    return value


def _without_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    # Two "version" keys would let two readers of the same file see two different versions.
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("duplicate key")
    return result


def _version_for(attempt: str, manifest: dict[str, Any]) -> str:
    if manifest.get("attempt") != attempt:
        raise _Unusable("The manifest belongs to a different attempt.")
    version = manifest.get("version")
    if not isinstance(version, str) or not version.strip():
        raise _Unusable("The manifest names no usable version.")
    if len(version) > MAX_VERSION_CHARS:
        raise _Unusable(f"The version in the manifest is longer than {MAX_VERSION_CHARS} characters.")
    return version
