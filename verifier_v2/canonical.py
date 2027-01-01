"""Canonical JSON encoding, per section 2 of the specification."""
from __future__ import annotations

import json
from typing import Any


class CanonicalError(ValueError):
    """The value cannot be encoded canonically."""


def _check(value: Any, where: str, allow_floats: bool) -> None:
    if value is None or isinstance(value, (str, bool)):
        return
    if isinstance(value, int):
        return
    if isinstance(value, float):
        if allow_floats:
            return
        raise CanonicalError(f"{where}: floats are not canonical in an event")
    if isinstance(value, list):
        for index, item in enumerate(value):
            _check(item, f"{where}[{index}]", allow_floats)
        return
    if isinstance(value, dict):
        for key, item in value.items():
            if not isinstance(key, str):
                raise CanonicalError(f"{where}: object keys must be strings")
            _check(item, f"{where}.{key}", allow_floats)
        return
    raise CanonicalError(f"{where}: {type(value).__name__} has no canonical form")


def encode(value: Any, *, allow_floats: bool = False) -> bytes:
    """Canonical bytes. ``allow_floats`` is true only for the policy body."""
    _check(value, "value", allow_floats)
    return json.dumps(value, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False, allow_nan=False).encode("utf-8")
