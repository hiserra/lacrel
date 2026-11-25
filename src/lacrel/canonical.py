"""RFC 8785 (JCS) canonical JSON. One record per line, UTF-8, LF."""
import rfc8785

from .errors import EvidenceError

MAX_INT = 2**53 - 1


def dumps(obj) -> bytes:
    """Canonical bytes, no trailing newline. Floats allowed (raw records only)."""
    try:
        return rfc8785.dumps(obj)
    except rfc8785.CanonicalizationError as exc:
        raise EvidenceError(f"cannot canonicalize: {exc}") from exc


def line(obj) -> bytes:
    return dumps(obj) + b"\n"


def event_line(obj) -> bytes:
    """Canonical line for events, chain, and manifest: strings and integers only."""
    _check_plain(obj)
    return line(obj)


def _check_plain(obj):
    if isinstance(obj, bool) or obj is None or isinstance(obj, str):
        return
    if isinstance(obj, float):
        raise EvidenceError(f"float {obj!r} not allowed in an event record")
    if isinstance(obj, int):
        if abs(obj) > MAX_INT:
            raise EvidenceError(f"integer {obj} outside the I-JSON range (2^53)")
        return
    if isinstance(obj, dict):
        for k, v in obj.items():
            _check_plain(k)
            _check_plain(v)
        return
    if isinstance(obj, list):
        for v in obj:
            _check_plain(v)
        return
    raise EvidenceError(f"unsupported type {type(obj).__name__}")
