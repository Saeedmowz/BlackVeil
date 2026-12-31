"""Canonical event normalization and strict, bounded validation."""
from __future__ import annotations
from datetime import datetime, timezone
import hashlib
import json
import re

KINDS = {"auth.failure", "auth.success", "identity.privilege_grant", "data.read", "network.egress", "endpoint.process", "system.info"}
MAX_BYTES = 2**53 - 1

def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False)

def digest(value):
    return hashlib.sha256(canonical(value).encode("utf-8")).hexdigest()

def bounded_text(obj, key, size=180, default=None):
    val = obj.get(key, default)
    if not isinstance(val, str) or not val.strip() or len(val) > size or any(ord(c) < 32 for c in val):
        raise ValueError(f"{key} must be a nonempty string of at most {size} characters")
    return val.strip()

def normalize(raw):
    if not isinstance(raw, dict):
        raise ValueError("event must be an object")
    event_id = bounded_text(raw, "id", 100)
    if not re.fullmatch(r"[A-Za-z0-9_.:-]+", event_id):
        raise ValueError("id contains unsupported characters")
    kind = bounded_text(raw, "kind", 80)
    if kind not in KINDS:
        raise ValueError("unsupported event kind")
    ts = bounded_text(raw, "timestamp", 64)
    try:
        dt = datetime.fromisoformat(ts.replace("Z", "+00:00"))
        if dt.tzinfo is None:
            raise ValueError()
        ts = dt.astimezone(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")
    except (ValueError, OverflowError):
        raise ValueError("timestamp must be RFC3339 with a timezone") from None
    bytes_out = raw.get("bytes_out", 0)
    if type(bytes_out) is not int or not 0 <= bytes_out <= MAX_BYTES:
        raise ValueError("bytes_out must be a nonnegative integer")
    metadata = raw.get("metadata", {})
    if not isinstance(metadata, dict):
        raise ValueError("metadata must be an object")
    try:
        if len(canonical(metadata).encode()) > 4096:
            raise ValueError("metadata exceeds 4096 bytes")
    except (TypeError, RecursionError):
        raise ValueError("invalid metadata") from None
    return {
        "id": event_id, "timestamp": ts, "kind": kind,
        "actor": bounded_text(raw, "actor", 120),
        "host": bounded_text(raw, "host", 120),
        "source": bounded_text(raw, "source", 120),
        "resource": bounded_text(raw, "resource", 160, "-"),
        "bytes_out": bytes_out, "metadata": metadata,
    }
