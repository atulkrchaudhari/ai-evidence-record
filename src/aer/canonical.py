"""Canonical JSON for hashing and signing.

Implements the JSON Canonicalization Scheme (RFC 8785) restricted to the
value types AER permits: objects, arrays, strings, integers, booleans and
null. Floating-point numbers are rejected, which removes the only part of
RFC 8785 that is hard to implement identically across languages.
"""

from __future__ import annotations

import json
import re
from typing import Any

MAX_SAFE_INTEGER = 2**53 - 1


class CanonicalizationError(ValueError):
    """The value cannot be represented in AER canonical form."""


def _string(value: str) -> str:
    try:
        value.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise CanonicalizationError("string contains a lone surrogate") from exc
    # json.dumps with ensure_ascii=False escapes exactly what RFC 8785 requires:
    # the quote, the backslash, and U+0000 to U+001F (short forms where defined,
    # lowercase \u00xx otherwise). Everything else is emitted as is.
    return json.dumps(value, ensure_ascii=False)


def _scalar(value: Any) -> str | None:
    """Serialize a value that has no members, or return None for an array or an object."""
    if value is None:
        return "null"
    if value is True:
        return "true"
    if value is False:
        return "false"
    if isinstance(value, int):
        if abs(value) > MAX_SAFE_INTEGER:
            raise CanonicalizationError("integer outside the range -(2^53-1) to 2^53-1")
        return str(value)
    if isinstance(value, float):
        raise CanonicalizationError("floating-point numbers are not permitted")
    if isinstance(value, str):
        return _string(value)
    if isinstance(value, (list, tuple, dict)):
        return None
    raise CanonicalizationError(f"unsupported type: {type(value).__name__}")


# What an entry on the work stack holds.
_VALUE, _TEXT, _NAME, _LEAVE = range(4)


def _serialize(value: Any) -> str:
    # A loop with its own stack, not a recursive function: the depth of a value
    # is then limited by memory and not by the interpreter's recursion limit.
    out: list[str] = []
    open_containers: set[int] = set()
    pending: list[tuple[int, Any]] = [(_VALUE, value)]
    while pending:
        kind, item = pending.pop()
        if kind == _TEXT:
            out.append(item)
            continue
        if kind == _NAME:
            out.append(_string(item) + ":")
            continue
        if kind == _LEAVE:
            open_containers.discard(item)
            continue
        text = _scalar(item)
        if text is not None:
            out.append(text)
            continue
        if id(item) in open_containers:
            raise CanonicalizationError("value contains itself")
        open_containers.add(id(item))
        pending.append((_LEAVE, id(item)))
        # Members are pushed last to first, so that they are written first to last.
        if isinstance(item, dict):
            for key in item:
                if not isinstance(key, str):
                    raise CanonicalizationError("object keys must be strings")
            # RFC 8785 orders members by the UTF-16 code units of their names.
            ordered = sorted(item, key=lambda k: k.encode("utf-16-be", "surrogatepass"))
            out.append("{")
            pending.append((_TEXT, "}"))
            for index in range(len(ordered) - 1, -1, -1):
                pending.append((_VALUE, item[ordered[index]]))
                pending.append((_NAME, ordered[index]))
                if index:
                    pending.append((_TEXT, ","))
        else:
            out.append("[")
            pending.append((_TEXT, "]"))
            for index in range(len(item) - 1, -1, -1):
                pending.append((_VALUE, item[index]))
                if index:
                    pending.append((_TEXT, ","))
    return "".join(out)


def canonicalize(value: Any) -> bytes:
    """Return the canonical UTF-8 encoding of a JSON value."""
    return _serialize(value).encode("utf-8")


_SURROGATE = re.compile("[\\ud800-\\udfff]")


def _quote(name: str) -> str:
    """Quote a member name for a message, as JSON, with a lone surrogate escaped."""
    return _SURROGATE.sub(lambda match: f"\\u{ord(match.group()):04x}", json.dumps(name, ensure_ascii=False))


def _reject_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise CanonicalizationError(f"duplicate object member: {_quote(key)}")
        result[key] = value
    return result


def _reject_float(text: str) -> Any:
    raise CanonicalizationError(f"floating-point number not permitted: {text}")


def _parse_integer(text: str) -> int:
    # 2^53 - 1 has 16 digits. The length is checked first so that a very long
    # run of digits is refused without being converted.
    if len(text.lstrip("-")) > 16 or abs(int(text)) > MAX_SAFE_INTEGER:
        raise CanonicalizationError("integer outside the range -(2^53-1) to 2^53-1")
    return int(text)


def _reject_lone_surrogates(value: Any) -> None:
    pending = [value]
    while pending:
        item = pending.pop()
        if isinstance(item, str):
            _string(item)
        elif isinstance(item, list):
            pending.extend(item)
        elif isinstance(item, dict):
            pending.extend(item)
            pending.extend(item.values())


def strict_loads(text: str) -> Any:
    """Parse JSON under SPEC section 5.1.

    Rejects duplicate members, floats, NaN and Infinity, integers outside
    -(2^53-1) to 2^53-1 and strings with a lone surrogate. Input nested more
    deeply than the interpreter can parse is rejected with the same error.
    """
    try:
        value = json.loads(
            text,
            object_pairs_hook=_reject_duplicates,
            parse_float=_reject_float,
            parse_int=_parse_integer,
            parse_constant=_reject_float,
        )
    except json.JSONDecodeError as exc:
        raise CanonicalizationError(f"invalid JSON: {exc.msg}") from exc
    except RecursionError as exc:
        # The limit is the interpreter's and differs between Python versions.
        raise CanonicalizationError("arrays and objects are nested more deeply than this parser can read") from exc
    _reject_lone_surrogates(value)
    return value
