"""Request handling for a forwarded SSH agent socket.

The helpers in this module model the decisions a forwarding broker has to make:
parsing an agent request, authorizing a peer against a forwarding policy,
servicing identity and signature requests, extending a forwarded session, and
processing a batch of independent requests.

The broker fails closed: anything it cannot positively verify (a malformed
peer field, an impossible policy bound, an unparsable request) is denied.
Parsing errors always use a fixed error code so that no fingerprint, key
material or request payload leaks through an exception message.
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


def _is_int(value: Any) -> bool:
    """True for a genuine integer; ``bool`` is excluded on purpose."""
    return isinstance(value, int) and not isinstance(value, bool)


def parse_request(msg: Mapping[str, Any]) -> Dict[str, Any]:
    """Normalize one agent request into a fully populated request record.

    Every failure raises ``ValueError`` carrying one of the fixed error codes.
    The message never includes request content, so callers can surface it to
    untrusted peers without leaking fingerprints, keys or data.
    """
    if not isinstance(msg, Mapping):
        raise ValueError(_ERR_BAD_REQUEST)
    kind = msg.get("type")
    if kind not in _REQUEST_TYPES:
        raise ValueError(_ERR_BAD_TYPE)
    uid = msg.get("uid")
    if not _is_int(uid) or uid <= 0:
        raise ValueError(_ERR_BAD_UID)
    if kind == "request_identities":
        return {"type": kind, "uid": uid, "key": None, "data": None}
    key = msg.get("key")
    if not isinstance(key, str) or not key:
        raise ValueError(_ERR_BAD_KEY)
    data = msg.get("data")
    if not isinstance(data, str) or not data:
        raise ValueError(_ERR_BAD_DATA)
    return {"type": kind, "uid": uid, "key": key, "data": data}


def _uid_allowed(uid: Any, allowed_uids: Any) -> bool:
    """Match a peer uid against the allow-list by exact integer equality.

    Prefix matching is explicitly wrong here: ``1000`` must never authorize
    ``10001`` or ``100``, and ``True`` must never stand in for ``1``.
    """
    if not _is_int(uid):
        return False
    for entry in allowed_uids or ():
        if _is_int(entry) and entry == uid:
            return True
    return False


def _path_components(path: str) -> List[str]:
    return [part for part in path.split("/") if part not in ("", ".")]


def _trusted_socket(peer: Mapping[str, Any], root: str) -> bool:
    """Check the socket path, owner and mode against a trusted root.

    The socket must be an absolute path strictly below ``root``, must not
    contain an up-traversal component, must be owned by the requesting peer,
    and must not be writable through the group or other permission bits.
    """
    path = peer.get("socket_path")
    if not isinstance(path, str) or not path:
        return False
    if not isinstance(root, str) or not root:
        return False
    if not path.startswith("/") or not root.startswith("/"):
        return False

    root_parts = _path_components(root)
    path_parts = _path_components(path)
    # ".." anywhere is an escape attempt, even if the normalized result would
    # still land under the root.
    if any(part == ".." for part in path.split("/")):
        return False
    if len(path_parts) <= len(root_parts):
        return False
    if path_parts[: len(root_parts)] != root_parts:
        return False

    socket_uid = peer.get("socket_uid")
    uid = peer.get("uid")
    if not _is_int(socket_uid) or not _is_int(uid) or socket_uid != uid:
        return False

    mode = peer.get("socket_mode")
    if not _is_int(mode):
        return False
    # Group write (0o020) and other write (0o002) must both be clear.
    if mode & 0o022:
        return False
    return True


def authorize(peer: Mapping[str, Any], policy: Mapping[str, Any]) -> Dict[str, Any]:
    """Decide whether a peer may use the forwarded agent socket.

    Checks run in a fixed order—identity, socket, timeout, concurrency—and
    the first failure decides the reason. Both timeout bounds and the
    concurrency ceiling are inclusive.
    """
    if not isinstance(peer, Mapping):
        return {"allowed": False, "reason": "uid-denied"}

    uid = peer.get("uid")
    if not _uid_allowed(uid, policy.get("allowed_uids", ())):
        return {"allowed": False, "reason": "uid-denied"}

    root = policy.get("socket_root") or ""
    if not root or not _trusted_socket(peer, root):
        return {"allowed": False, "reason": "untrusted-socket"}

    timeout = peer.get("timeout")
    min_timeout = policy.get("min_timeout", 0)
    max_timeout = policy.get("max_timeout", 0)
    if not _is_int(timeout) or not _is_int(min_timeout) or not _is_int(max_timeout):
        return {"allowed": False, "reason": "timeout-out-of-range"}
    if timeout < min_timeout or timeout > max_timeout:
        return {"allowed": False, "reason": "timeout-out-of-range"}

    concurrency = peer.get("concurrency")
    max_concurrency = policy.get("max_concurrency", 0)
    if not _is_int(concurrency) or not _is_int(max_concurrency):
        return {"allowed": False, "reason": "concurrency-exceeded"}
    if concurrency < 1 or concurrency > max_concurrency:
        return {"allowed": False, "reason": "concurrency-exceeded"}

    return {"allowed": True, "reason": "ok"}


def handle(msg: Mapping[str, Any], state: Dict[str, Any]) -> Dict[str, Any]:
    """Service one agent request against the forwarded session state.

    A rejected request never changes the concurrency occupancy. A successful
    signature clears the failure counter; a failed one increments it when the
    failure is the requester's fault (unknown key, foreign key).
    """
    parsed = parse_request(msg)
    keys = state.get("keys") or {}

    if parsed["type"] == "request_identities":
        identities: List[Dict[str, str]] = []
        for fingerprint in sorted(keys):
            record = keys[fingerprint]
            # Public material only: any comment, path or hint that may have
            # been copied out of a private key file stays out of the result.
            identities.append(
                {
                    "fingerprint": fingerprint,
                    "algorithm": record.get("algorithm", ""),
                    "public": record.get("public", ""),
                }
            )
        return {"ok": True, "identities": identities}

    policy = state.get("policy") or {}
    max_concurrency = policy.get("max_concurrency", 1)
    active = state.get("active", 0)
    if not _is_int(max_concurrency):
        max_concurrency = 0
    # The ceiling is inclusive: at capacity a new signature is refused.
    if not _is_int(active) or active >= max_concurrency:
        return {"ok": False, "reason": "busy"}

    record = keys.get(parsed["key"])
    if record is None:
        state["failures"] = state.get("failures", 0) + 1
        return {"ok": False, "reason": "unknown-key"}

    # A requester may only sign with a key it owns; anyone else's key is an
    # unauthorized access, counted as a failure and never occupying capacity.
    if record.get("owner_uid") != parsed["uid"]:
        state["failures"] = state.get("failures", 0) + 1
        return {"ok": False, "reason": "not-owner"}

    state["active"] = active + 1
    try:
        signature = hashlib.sha256(
            (record.get("public", "") + ":" + parsed["data"]).encode("utf-8")
        ).hexdigest()
    finally:
        state["active"] = active

    state["failures"] = 0
    return {"ok": True, "signature": signature}


def check_lifetime(state: Mapping[str, Any], now: int, policy: Mapping[str, Any]) -> Dict[str, Any]:
    """Validate and extend a forwarded session without exceeding its budget.

    The absolute deadline is measured from the first issuance, never from the
    latest renewal, so a sliding window can never push the session past
    ``max_lifetime``. A session at its deadline is treated as expired, and a
    renewal never reports an expiry beyond that deadline.
    """
    expires = state.get("expires", 0)
    first_issued = state.get("first_issued", 0)
    max_lifetime = policy.get("max_lifetime", 0)
    renew_window = policy.get("renew_window", 0)

    if not _is_int(now) or not _is_int(expires) or not _is_int(first_issued):
        return {"ok": False, "renewed_until": None, "reason": "expired"}
    if now >= expires:
        return {"ok": False, "renewed_until": None, "reason": "expired"}

    # A malformed or non-positive lifetime cannot bound the session, so the
    # only safe answer is to refuse renewal outright. The renewal window may
    # legitimately be zero (a renewal that does not move the expiry), so it
    # only has to be a well-formed integer.
    if not _is_int(max_lifetime) or max_lifetime <= 0:
        return {"ok": False, "renewed_until": None, "reason": "lifetime-exceeded"}
    if not _is_int(renew_window):
        return {"ok": False, "renewed_until": None, "reason": "lifetime-exceeded"}

    deadline = first_issued + max_lifetime
    if now >= deadline:
        return {"ok": False, "renewed_until": None, "reason": "lifetime-exceeded"}

    renewed_until = min(now + renew_window, deadline)
    return {"ok": True, "renewed_until": renewed_until, "reason": "ok"}


def batch_handle(items: Sequence[Mapping[str, Any]]) -> List[Dict[str, Any]]:
    """Handle several requests, each with its own session state.

    Every item gets a fresh state record, so failure counts, concurrency
    occupancy and the key set never leak from one request into another.
    """
    results: List[Dict[str, Any]] = []
    for item in items or ():
        if not isinstance(item, Mapping):
            item = {}
        state: Dict[str, Any] = {
            "keys": dict(item.get("keys") or {}),
            "policy": dict(item.get("policy") or {}),
            "failures": 0,
            "active": 0,
            "first_issued": item.get("first_issued", 0),
            "expires": item.get("expires", 0),
        }
        try:
            outcome = handle(item.get("msg"), state)
        except ValueError as exc:
            # Parsing failures surface as the fixed error code, never as a
            # message built from the offending request.
            outcome = {"ok": False, "reason": str(exc)}
        results.append(
            {
                "result": outcome,
                "failures": state["failures"],
                "active": state["active"],
            }
        )
    return results
