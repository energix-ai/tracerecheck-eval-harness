"""Build a dataclass from JSON that somebody else may have written. Every value must have the declared type."""

from __future__ import annotations

import math
from dataclasses import fields, is_dataclass
from enum import Enum
from functools import cache
from types import UnionType
from typing import Any, TypeVar, get_args, get_origin, get_type_hints

T = TypeVar("T")
MAX_NUMBER = 1 << 64


def from_json(cls: type[T], value: object) -> T:
    """Raises ValueError for a missing field or a value of another type. Unknown keys are ignored."""
    if not isinstance(value, dict):
        raise ValueError(f"{cls.__name__}: not an object")
    declared: list[tuple[str, Any]] = _fields_of(cls)  # type: ignore[arg-type]
    known = {name: _convert(kind, value[name]) for name, kind in declared if name in value}
    try:
        return cls(**known)
    except TypeError as error:
        raise ValueError(str(error)) from None


@cache
def _fields_of(cls: Any) -> list[tuple[str, Any]]:  # noqa: ANN401
    hints = get_type_hints(cls)
    return [(field.name, hints[field.name]) for field in fields(cls)]


def _convert(kind: Any, value: object) -> Any:  # noqa: ANN401
    if isinstance(kind, UnionType):  # the only unions here are "X | None"
        return None if value is None else _convert(get_args(kind)[0], value)
    if get_origin(kind) is list:
        if not isinstance(value, list):
            raise ValueError("not a list")
        return [_convert(get_args(kind)[0], item) for item in value]
    if isinstance(kind, type) and is_dataclass(kind):
        return from_json(kind, value)
    if issubclass(kind, Enum):
        return kind(value)
    if kind is float and type(value) is int:
        value = float(value) if abs(value) < MAX_NUMBER else math.inf
    # Not isinstance: True is an int to Python.
    if type(value) is not kind or (isinstance(value, int | float) and not abs(value) < MAX_NUMBER):
        raise ValueError(f"not a usable {kind.__name__}")
    return value
