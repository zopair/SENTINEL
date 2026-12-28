"""RFC 8785 (JCS) canonicalisation, small enough to audit in one sitting.

The ACS audit chain is only portable if two implementations canonicalise the same
bytes, so the suite carries its own canonicaliser instead of borrowing one. What
it supports is what an ACS ContextEntry can hold: objects, arrays, strings,
booleans, null and numbers.

Numbers: JCS requires ECMAScript's Number::toString. Python's ``repr`` for a
float is also the shortest round-trip form, and the two agree except for the
exponent layout ("1e+21" in Python, "1e+21" in ECMAScript too, but Python writes
"1e-07" where ECMAScript writes "1e-7") and for integers written as floats.
``_number`` normalises both. A value this function cannot serialise raises,
rather than being silently hashed as something else.
"""

from __future__ import annotations

import math
from decimal import Decimal


class CanonicalisationError(ValueError):
    pass


def _number(value: int | float) -> str:
    if isinstance(value, bool):  # bool is an int subclass; JCS wants true/false
        raise CanonicalisationError("boolean reached the number path")
    if isinstance(value, int):
        return str(value)
    if not math.isfinite(value):
        raise CanonicalisationError("NaN and Infinity have no JCS form")
    if value == 0:
        return "0"
    text = repr(float(value))
    if "e" in text or "E" in text:
        mantissa, exponent = text.split("e")
        sign = ""
        if exponent.startswith("+"):
            exponent = exponent[1:]
        elif exponent.startswith("-"):
            sign = "-"
            exponent = exponent[1:]
        exponent = exponent.lstrip("0") or "0"
        if mantissa.endswith(".0"):
            mantissa = mantissa[:-2]
        return f"{mantissa}e{sign}{exponent}"
    if text.endswith(".0"):
        text = text[:-2]
    return text


def _string(value: str) -> str:
    out = ['"']
    for char in value:
        code = ord(char)
        if char == '"':
            out.append('\\"')
        elif char == "\\":
            out.append("\\\\")
        elif char == "\b":
            out.append("\\b")
        elif char == "\f":
            out.append("\\f")
        elif char == "\n":
            out.append("\\n")
        elif char == "\r":
            out.append("\\r")
        elif char == "\t":
            out.append("\\t")
        elif code < 0x20:
            out.append(f"\\u{code:04x}")
        else:
            # JCS emits every other code point as itself, including non-ASCII.
            out.append(char)
    out.append('"')
    return "".join(out)


def _key_order(key: str) -> bytes:
    # JCS sorts on UTF-16 code units. Encoding to UTF-16-BE and comparing the
    # bytes gives that order without relying on Python's code-point order, which
    # differs for astral plane characters.
    return key.encode("utf-16-be")


def canonicalise(value) -> bytes:
    """Return the RFC 8785 canonical UTF-8 bytes of ``value``."""
    return _encode(value).encode("utf-8")


def _encode(value) -> str:
    if value is None:
        return "null"
    if value is True:
        return "true"
    if value is False:
        return "false"
    if isinstance(value, str):
        return _string(value)
    if isinstance(value, (int, float)):
        return _number(value)
    if isinstance(value, Decimal):
        raise CanonicalisationError("Decimal is not a JSON number here; pass int or float")
    if isinstance(value, (list, tuple)):
        return "[" + ",".join(_encode(item) for item in value) + "]"
    if isinstance(value, dict):
        for key in value:
            if not isinstance(key, str):
                raise CanonicalisationError(f"object key {key!r} is not a string")
        items = sorted(value.items(), key=lambda item: _key_order(item[0]))
        return "{" + ",".join(_string(k) + ":" + _encode(v) for k, v in items) + "}"
    raise CanonicalisationError(f"cannot canonicalise {type(value).__name__}")
