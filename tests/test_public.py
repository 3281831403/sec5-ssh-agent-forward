"""Public smoke tests for forwarded SSH agent request handling."""

from __future__ import annotations

import pytest

from agentfwd import authorize, batch_handle, handle, parse_request

PEER = {
    "uid": 1000,
    "socket_path": "/run/user/1000/agent.sock",
    "socket_uid": 1000,
    "socket_mode": 0o600,
    "timeout": 30,
    "concurrency": 1,
}

POLICY = {
    "allowed_uids": [1000],
    "socket_root": "/run/user/",
    "min_timeout": 5,
    "max_timeout": 60,
    "max_concurrency": 2,
}

KEYS = {
    "SHA256:alpha": {
        "algorithm": "ed25519",
        "public": "AAAAB3NzaC1lZDI1NTE5AAAAIAlpha",
        "comment": "alice@laptop",
        "owner_uid": 1000,
    },
}


def test_identity_list_reports_public_material_only() -> None:
    state = {"keys": KEYS, "failures": 0, "active": 0, "policy": POLICY}
    result = handle({"type": "request_identities", "uid": 1000}, state)
    assert result == {
        "ok": True,
        "identities": [
            {
                "fingerprint": "SHA256:alpha",
                "algorithm": "ed25519",
                "public": "AAAAB3NzaC1lZDI1NTE5AAAAIAlpha",
            }
        ],
    }


def test_uid_must_match_a_whole_allowed_entry() -> None:
    peer = dict(PEER, uid=1000)
    policy = dict(POLICY, allowed_uids=[100])
    assert authorize(peer, policy) == {"allowed": False, "reason": "uid-denied"}


def test_batch_items_do_not_share_failure_counts() -> None:
    items = [
        {
            "msg": {"type": "sign_request", "uid": 1000, "key": "SHA256:missing", "data": "x"},
            "keys": KEYS,
            "policy": POLICY,
        },
        {
            "msg": {"type": "sign_request", "uid": 1000, "key": "SHA256:alpha", "data": "x"},
            "keys": KEYS,
            "policy": POLICY,
        },
    ]
    results = batch_handle(items)
    assert [item["failures"] for item in results] == [1, 0]


def test_concurrency_limit_is_inclusive() -> None:
    state = {"keys": KEYS, "failures": 0, "active": 1, "policy": dict(POLICY, max_concurrency=1)}
    result = handle({"type": "sign_request", "uid": 1000, "key": "SHA256:alpha", "data": "x"}, state)
    assert result == {"ok": False, "reason": "busy"}


def test_parse_error_does_not_embed_request_material() -> None:
    with pytest.raises(ValueError) as excinfo:
        parse_request({"type": "sign_request", "uid": 1000, "key": "SHA256:secretfp", "data": ""})
    assert str(excinfo.value) == "bad-data"