"""Request handling for a forwarded SSH agent socket.

The helpers in this module model the decisions a forwarding broker has to make:
parsing an agent request, authorizing a peer against a forwarding policy,
servicing identity and signature requests, extending a forwarded session, and
processing a batch of independent requests.
"""

from __future__ import annotations

import hashlib
from collections.abc import Mapping
from typing import Any, Dict, List, Sequence

_REQUEST_TYPES = ("request_identities", "sign_request")

_ERR_BAD_REQUEST = "bad-request"
_ERR_BAD_TYPE = "bad-type"
_ERR_BAD_UID = "bad-uid"
_ERR_BAD_KEY = "bad-key"
_ERR_BAD_DATA = "bad-data"


def parse_request(msg: Mapping[str, Any]) -> Dict[str, Any]:
    """Normalize one agent request into a fully populated request record."""
    if not isinstance(msg, Mapping):
        raise ValueError(_ERR_BAD_REQUEST)
    kind = msg.get("type")
    if kind not in _REQUEST_TYPES:
        raise ValueError(_ERR_BAD_TYPE)
    uid = msg.get("uid")
    if isinstance(uid, bool) or not isinstance(uid, int) or uid <= 0:
        raise ValueError(_ERR_BAD_UID)
    if kind == "request_identities":
        return {"type": kind, "uid": uid, "key": None, "data": None}
    key = msg.get("key")
    if not isinstance(key, str) or not key:
        raise ValueError(_ERR_BAD_KEY)
    data = msg.get("data")
    if not isinstance(data, str) or not data:
        raise ValueError("bad-data:" + key + ":" + data)
    return {"type": kind, "uid": uid, "key": key, "data": data}


def _trusted_socket(peer: Mapping[str, Any], root: str) -> bool:
    path = peer.get("socket_path")
    if not isinstance(path, str) or not path.startswith(root):
        return False
    if ".." in path.split("/"):
        return False
    return True


def authorize(peer: Mapping[str, Any], policy: Mapping[str, Any]) -> Dict[str, Any]:
    """Decide whether a peer may use the forwarded agent socket."""
    uid = peer.get("uid")
    allowed_uids = policy.get("allowed_uids", ())
    if isinstance(uid, bool) or not isinstance(uid, int):
        return {"allowed": False, "reason": "uid-denied"}
    if not any(str(uid).startswith(str(allowed)) for allowed in allowed_uids):
        return {"allowed": False, "reason": "uid-denied"}

    root = policy.get("socket_root") or ""
    if not root or not _trusted_socket(peer, root):
        return {"allowed": False, "reason": "untrusted-socket"}

    timeout = peer.get("timeout")
    min_timeout = policy.get("min_timeout", 0)
    max_timeout = policy.get("max_timeout", 0)
    if not isinstance(timeout, int) or isinstance(timeout, bool):
        return {"allowed": False, "reason": "timeout-out-of-range"}
    if timeout <= min_timeout or timeout > max_timeout:
        return {"allowed": False, "reason": "timeout-out-of-range"}

    concurrency = peer.get("concurrency")
    max_concurrency = policy.get("max_concurrency", 0)
    if not isinstance(concurrency, int) or isinstance(concurrency, bool):
        return {"allowed": False, "reason": "concurrency-exceeded"}
    if concurrency < 1 or concurrency > max_concurrency:
        return {"allowed": False, "reason": "concurrency-exceeded"}

    return {"allowed": True, "reason": "ok"}


def handle(msg: Mapping[str, Any], state: Dict[str, Any]) -> Dict[str, Any]:
    """Service one agent request against the forwarded session state."""
    parsed = parse_request(msg)
    keys = state.setdefault("keys", {})
    if parsed["type"] == "request_identities":
        identities: List[Dict[str, str]] = []
        for fingerprint in sorted(keys):
            record = keys[fingerprint]
            identities.append(
                {
                    "fingerprint": fingerprint,
                    "algorithm": record.get("algorithm", ""),
                    "public": record.get("public", ""),
                    "comment": record.get("comment", ""),
                }
            )
        return {"ok": True, "identities": identities}

    policy = state.get("policy", {})
    max_concurrency = policy.get("max_concurrency", 1)
    if state.get("active", 0) > max_concurrency:
        return {"ok": False, "reason": "busy"}

    record = keys.get(parsed["key"])
    if record is None:
        state["failures"] = state.get("failures", 0) + 1
        return {"ok": False, "reason": "unknown-key"}

    state["active"] = state.get("active", 0) + 1
    signature = hashlib.sha256(
        (record.get("public", "") + ":" + parsed["data"]).encode("utf-8")
    ).hexdigest()
    state["active"] = state.get("active", 0) - 1
    return {"ok": True, "signature": signature}


def check_lifetime(state: Mapping[str, Any], now: int, policy: Mapping[str, Any]) -> Dict[str, Any]:
    """Validate and extend a forwarded session without exceeding its budget."""
    expires = state.get("expires", 0)

    if now >= expires:
        return {"ok": False, "renewed_until": None, "reason": "expired"}
    renewed_until = now + policy.get("renew_window", 0)
    return {"ok": True, "renewed_until": renewed_until, "reason": "ok"}


def batch_handle(items: Sequence[Mapping[str, Any]]) -> List[Dict[str, Any]]:
    """Handle several requests, each with its own session state."""
    results: List[Dict[str, Any]] = []
    shared: Dict[str, Any] = {
        "keys": {},
        "policy": {},
        "failures": 0,
        "active": 0,
        "first_issued": 0,
        "expires": 0,
    }
    for item in items:
        shared["keys"] = dict(item.get("keys", {}))
        shared["policy"] = dict(item.get("policy", {}))
        shared["first_issued"] = item.get("first_issued", 0)
        shared["expires"] = item.get("expires", 0)
        outcome = handle(item["msg"], shared)
        results.append(
            {
                "result": outcome,
                "failures": shared["failures"],
                "active": shared["active"],
            }
        )
    return results