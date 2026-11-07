"""Bounded JSON validation for explicitly registered request/response bytes.

This is a deliberately narrower security profile than all JSON accepted by
general parsers: duplicate decoded keys, nonfinite/overflowing floats and lone
surrogates are refused, as are documents above the fixed limits below. Root
objects, arrays and finite scalar JSON values are supported; no provider schema
or meaning is inferred, and the original bytes are never rewritten or returned.

Depth counts simultaneously open objects/arrays (root container=1, scalar=0).
Nodes include the root, each container/value, and each object key separately.
Number length includes its sign, decimal point and exponent spelling. A lexical
pass enforces these limits BEFORE the recursive stdlib decoder allocates a tree.

Forbidden values are checked as exact substrings of decoded strings and keys,
including JSON escapes. Unicode normalization, arbitrary encoding, numeric
reinterpretation and joining values from different fields are not performed.
No document, key, number, forbidden value or underlying decoder error is logged.
"""
from __future__ import annotations

import json
import math
import re


JSON_MAX_BYTES = 1024 * 1024
JSON_MAX_DEPTH = 32
JSON_MAX_NODES = 16384
JSON_MAX_NUMBER_CHARS = 128

_ERROR_MESSAGE = "Registered JSON document was refused"
_WHITESPACE = frozenset(" \t\r\n")
_NUMBER_CHARS = frozenset("0123456789-+.eE")
_NUMBER = re.compile(r"-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?\Z")


class JsonBoundaryError(ValueError):
    """Static refusal; even a caller-supplied exception argument is not echoed."""

    def __init__(self, *_ignored):
        super().__init__(_ERROR_MESSAGE)


class _Refused(Exception):
    """Private control flow with no input-bearing message or attributes."""


def _lexical_bounds(text):
    """Bound decoded tree work without recursively parsing or converting numbers."""
    index, nodes = 0, 0
    length = len(text)
    containers = []
    while index < length:
        char = text[index]
        if char in _WHITESPACE:
            index += 1
            continue
        if char in "[{":
            if len(containers) >= JSON_MAX_DEPTH:
                raise _Refused()
            containers.append("]" if char == "[" else "}")
            nodes += 1
            index += 1
        elif char in "]}":
            if not containers or containers.pop() != char:
                raise _Refused()
            index += 1
        elif char in ",:":
            index += 1
        elif char == '"':
            nodes += 1
            index += 1
            while index < length:
                char = text[index]
                if char == '"':
                    index += 1
                    break
                if ord(char) < 32:
                    raise _Refused()
                if char == "\\":
                    # The strict decoder checks the escape's grammar. Skipping
                    # the escaped character preserves quote/backslash parity.
                    index += 2
                else:
                    index += 1
            else:
                raise _Refused()
        elif char == "-" or char in "0123456789":
            start = index
            while index < length and text[index] in _NUMBER_CHARS:
                index += 1
                if index - start > JSON_MAX_NUMBER_CHARS:
                    raise _Refused()
            if _NUMBER.fullmatch(text[start:index]) is None:
                raise _Refused()
            nodes += 1
        else:
            for literal in ("true", "false", "null"):
                if text.startswith(literal, index):
                    index += len(literal)
                    nodes += 1
                    break
            else:
                raise _Refused()
        if nodes > JSON_MAX_NODES:
            raise _Refused()
    if containers:
        raise _Refused()


def _string(value, forbidden):
    if any(0xD800 <= ord(char) <= 0xDFFF for char in value):
        raise _Refused()
    if any(secret in value for secret in forbidden):
        raise _Refused()


def _integer(token):
    if len(token) > JSON_MAX_NUMBER_CHARS:
        raise _Refused()
    return int(token)


def _float(token):
    if len(token) > JSON_MAX_NUMBER_CHARS:
        raise _Refused()
    value = float(token)
    if not math.isfinite(value):
        raise _Refused()
    return value


def _constant(_token):
    raise _Refused()


def _validate(data, forbidden_strings):
    if type(data) is not bytes or not 1 <= len(data) <= JSON_MAX_BYTES or data.startswith(b"\xef\xbb\xbf"):
        raise _Refused()
    if type(forbidden_strings) not in (tuple, list, set, frozenset):
        raise _Refused()
    forbidden = tuple(forbidden_strings)
    if any(type(value) is not str or not value for value in forbidden):
        raise _Refused()
    text = data.decode("utf-8", errors="strict")
    _lexical_bounds(text)

    def object_pairs(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise _Refused()
            _string(key, forbidden)
            result[key] = value
        return result

    root = json.loads(text, strict=True, object_pairs_hook=object_pairs,
                      parse_int=_integer, parse_float=_float, parse_constant=_constant)
    pending = [root]
    while pending:
        value = pending.pop()
        kind = type(value)
        if kind is str:
            _string(value, forbidden)
        elif kind is list:
            pending.extend(value)
        elif kind is dict:
            pending.extend(value.values())  # Keys were checked by object_pairs.
        elif kind is float:
            if not math.isfinite(value):
                raise _Refused()
        elif kind not in (int, bool, type(None)):
            raise _Refused()


def validate_json_bytes(data: bytes, *, forbidden_strings=()) -> None:
    """Validate bounded bytes and decoded secret literals, returning only None.

    ``forbidden_strings`` is a tuple/list/set/frozenset of nonempty exact strings.
    Invalid documents and invalid arguments have the same static error. This
    function has no network, filesystem, logging or process-global side effects.
    """
    accepted = False
    try:
        _validate(data, forbidden_strings)
        accepted = True
    except Exception:
        pass
    if not accepted:
        # Raise outside the handler: JSONDecodeError stores the whole document,
        # and UnicodeDecodeError may store raw bytes. Neither becomes our error's
        # implicit context, and standard traceback output contains no input.
        raise JsonBoundaryError() from None
