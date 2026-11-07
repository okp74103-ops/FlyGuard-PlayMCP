"""Strict, finite, fully buffered SSE-to-JSON boundary for registered peers.

This is a narrower application profile, not the complete EventSource protocol.
Only data/event fields and inert comments are supported. CR, LF and CRLF are
the only line endings. A blank-line-dispatched exact [DONE] data marker after
at least one JSON event is required; [DONE] is our profile's completion marker,
not a completion guarantee supplied by the SSE standard. Nothing is returned
until the entire document, completion marker and aggregate bounds are verified.

Returned bytes are a deterministic compact UTF-8 JSON array of event/data
objects, with sorted object keys. This is not an RFC 8785/JCS implementation.
All limits include the returned wrappers; JSON data valid alone may exceed
aggregate depth/node/byte limits when wrapped. No fragments, callbacks, retries
or automatic tool actions are produced by this module.

Known values are checked in decoded strings/keys and event names. Additionally,
string value leaves at the same typed dictionary-key/array-index path are joined
in event order using bounded suffixes, even across missing/non-string events.
Different paths, key-name fragments, arbitrary encodings, Unicode normalization
and semantic secret detection are outside this deliberately exact-value rule.
"""
from __future__ import annotations

import json

from .json_boundary import JSON_MAX_DEPTH, JSON_MAX_NODES, validate_json_bytes


SSE_MAX_BYTES = 1024 * 1024
SSE_MAX_LINE_BYTES = 16 * 1024
SSE_MAX_EVENTS = 256  # JSON events returned; the terminal marker is not returned.

_ERROR_MESSAGE = "Registered SSE document was refused"


class SseBoundaryError(ValueError):
    """Static error independent of a document or peer-supplied message."""

    def __init__(self, *_ignored):
        super().__init__(_ERROR_MESSAGE)


class _Refused(Exception):
    pass


def _lines(data):
    """Yield raw-byte-bounded UTF-8 lines without Unicode splitlines semantics."""
    start, index, length = 0, 0, len(data)
    while index < length:
        if data[index] in (10, 13):
            if index - start > SSE_MAX_LINE_BYTES:
                raise _Refused()
            yield data[start:index].decode("utf-8", errors="strict"), True
            if data[index] == 13 and index + 1 < length and data[index + 1] == 10:
                index += 1
            index += 1
            start = index
        else:
            index += 1
            if index - start > SSE_MAX_LINE_BYTES:
                raise _Refused()
    if start < length:
        yield data[start:].decode("utf-8", errors="strict"), False


def _text(value, forbidden):
    if "\x00" in value or any(0xD800 <= ord(char) <= 0xDFFF for char in value):
        raise _Refused()
    if any(secret in value for secret in forbidden):
        raise _Refused()


def _value_nodes(value, forbidden, suffixes, suffix_limit):
    """Count aggregate nodes/depth and check same-path decoded string fragments."""
    nodes = 0
    pending = [(value, (), 0)]
    while pending:
        current, path, parent_depth = pending.pop()
        nodes += 1
        kind = type(current)
        if kind in (dict, list):
            depth = parent_depth + 1
            # The output adds the root array and each event wrapper object.
            if depth + 2 > JSON_MAX_DEPTH:
                raise _Refused()
            if kind is dict:
                for key, child in current.items():
                    nodes += 1  # Object keys are separate JSON nodes.
                    _text(key, forbidden)
                    pending.append((child, path + (("key", key),), depth))
            else:
                for index, child in enumerate(current):
                    pending.append((child, path + (("index", index),), depth))
        elif kind is str:
            _text(current, forbidden)
            if forbidden:
                merged = suffixes.get(path, "") + current
                if any(secret in merged for secret in forbidden):
                    raise _Refused()
                if suffix_limit:
                    suffixes[path] = merged[-suffix_limit:]
        if nodes > JSON_MAX_NODES:
            raise _Refused()
    return nodes


def _parse(data, forbidden_strings):
    if (type(data) is not bytes or not 1 <= len(data) <= SSE_MAX_BYTES
            or data.startswith(b"\xef\xbb\xbf") or b"\x00" in data):
        raise _Refused()
    if type(forbidden_strings) not in (tuple, list, set, frozenset):
        raise _Refused()
    forbidden = tuple(forbidden_strings)
    if any(type(value) is not str or not value for value in forbidden):
        raise _Refused()
    # Validate the whole encoding before processing any event. No surrogatepass.
    data.decode("utf-8", errors="strict")
    suffix_limit = max((len(value) for value in forbidden), default=1) - 1
    suffixes = {}
    events = []
    event_name = None
    data_parts = []
    done = False
    aggregate_nodes = 1  # Returned root array.
    aggregate_bytes = 2  # Opening and closing array brackets.

    for line, terminated in _lines(data):
        if not terminated:
            if done and line.startswith(":"):
                continue  # Completion already proved; a comment has no effect.
            raise _Refused()
        if line.startswith(":"):
            continue
        if line == "":
            if event_name is None and not data_parts:
                continue  # Inert blank/keepalive, not an empty dispatched event.
            if done or not data_parts:
                raise _Refused()
            payload = "\n".join(data_parts)
            if not payload:
                raise _Refused()
            name = event_name if event_name is not None else "message"
            _text(name, forbidden)
            if payload == "[DONE]":
                if not events:
                    raise _Refused()
                done = True
            else:
                if len(events) >= SSE_MAX_EVENTS:
                    raise _Refused()
                encoded = payload.encode("utf-8")
                # The existing lexical prepass bounds recursion/allocation
                # before either JSON decode below; duplicate/finite/text checks
                # are shared with the non-SSE registered JSON profile.
                validate_json_bytes(encoded, forbidden_strings=forbidden)
                value = json.loads(payload)
                value_nodes = _value_nodes(value, forbidden, suffixes, suffix_limit)
                aggregate_nodes += 4 + value_nodes  # Object, two keys, event value.
                if aggregate_nodes > JSON_MAX_NODES:
                    raise _Refused()
                entry = json.dumps({"event": name, "data": value}, ensure_ascii=False,
                    sort_keys=True, separators=(",", ":"), allow_nan=False).encode("utf-8")
                aggregate_bytes += len(entry) + (1 if events else 0)
                if aggregate_bytes > SSE_MAX_BYTES:
                    raise _Refused()
                events.append(entry)
            event_name = None
            data_parts = []
            continue
        if done:
            raise _Refused()
        field, colon, value = line.partition(":")
        if colon and value.startswith(" "):
            value = value[1:]  # SSE removes exactly one optional leading space.
        if field == "data":
            data_parts.append(value)
        elif field == "event":
            if event_name is not None or not value:
                raise _Refused()
            _text(value, forbidden)
            event_name = value
        else:
            raise _Refused()  # id, retry and unknown fields are not supported.

    if not done or event_name is not None or data_parts or not events:
        raise _Refused()
    result = b"[" + b",".join(events) + b"]"
    validate_json_bytes(result, forbidden_strings=forbidden)
    return result


def parse_sse_bytes(data: bytes, *, forbidden_strings=()) -> bytes:
    """Return only a fully validated finite event array; never emit fragments.

    Forbidden values use the same exact nonempty string tuple/list/set/frozenset
    policy as json_boundary. All ordinary failures have one static error, with
    no document-bearing decoder exception attached to the standard traceback.
    """
    result = None
    try:
        result = _parse(data, forbidden_strings)
    except Exception:
        pass
    if result is None:
        raise SseBoundaryError() from None
    return result
