import base64
import hashlib
import json
import time

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519
from fastapi.testclient import TestClient

from registry.main import _MULTISIG_REPLAY_CACHE, app

client = TestClient(app)


def _gen_kp():
    priv = ed25519.Ed25519PrivateKey.generate()
    pub_raw = priv.public_key().public_bytes(
        encoding=serialization.Encoding.Raw, format=serialization.PublicFormat.Raw
    )
    return priv, "ed25519:" + base64.b64encode(pub_raw).decode("utf-8")


def test_multisig_admin_quorum_revoke(monkeypatch):
    _MULTISIG_REPLAY_CACHE.clear()
    p1, pub1 = _gen_kp()
    p2, pub2 = _gen_kp()
    _, pub3 = _gen_kp()

    monkeypatch.delenv("CREDUENT_ADMIN_KEY", raising=False)
    monkeypatch.setenv("CREDUENT_ADMIN_MULTISIG_KEYS", f"{pub1},{pub2},{pub3}")
    monkeypatch.setenv("CREDUENT_ADMIN_QUORUM", "2")

    ts = str(int(time.time()))
    empty_body_hash = hashlib.sha256(b"").hexdigest()
    msg = f"DELETE:/revoke/creduent://acme.com/bot:{ts}:{empty_body_hash}".encode("utf-8")
    s1 = base64.b64encode(p1.sign(msg)).decode("utf-8")
    s2 = base64.b64encode(p2.sign(msg)).decode("utf-8")

    # Missing timestamp fails
    missing_ts = client.delete(
        "/revoke/creduent://acme.com/bot",
        headers={
            "CREDUENT-ADMIN-KEYS": f"{pub1},{pub2}",
            "CREDUENT-ADMIN-SIGNATURES": f"{s1},{s2}",
        },
    )
    assert missing_ts.status_code == 403

    # 1-of-2 fails
    fail = client.delete(
        "/revoke/creduent://acme.com/bot",
        headers={
            "CREDUENT-ADMIN-KEYS": pub1,
            "CREDUENT-ADMIN-SIGNATURES": s1,
            "CREDUENT-ADMIN-TIMESTAMP": ts,
        },
    )
    assert fail.status_code == 403

    # 2-of-2 succeeds
    ok = client.delete(
        "/revoke/creduent://acme.com/bot",
        headers={
            "CREDUENT-ADMIN-KEYS": f"{pub1},{pub2}",
            "CREDUENT-ADMIN-SIGNATURES": f"{s1},{s2}",
            "CREDUENT-ADMIN-TIMESTAMP": ts,
        },
    )
    assert ok.status_code == 200
    assert ok.json()["status"] == "revoked"

    # Replaying the exact same multisig headers is rejected
    replay = client.delete(
        "/revoke/creduent://acme.com/bot",
        headers={
            "CREDUENT-ADMIN-KEYS": f"{pub1},{pub2}",
            "CREDUENT-ADMIN-SIGNATURES": f"{s1},{s2}",
            "CREDUENT-ADMIN-TIMESTAMP": ts,
        },
    )
    assert replay.status_code == 403


def test_multisig_binds_request_body_on_attest(monkeypatch):
    _MULTISIG_REPLAY_CACHE.clear()
    p1, pub1 = _gen_kp()
    p2, pub2 = _gen_kp()

    monkeypatch.delenv("CREDUENT_ADMIN_KEY", raising=False)
    monkeypatch.setenv("CREDUENT_ADMIN_MULTISIG_KEYS", f"{pub1},{pub2}")
    monkeypatch.setenv("CREDUENT_ADMIN_QUORUM", "2")

    ts = str(int(time.time()))
    signed_payload = {
        "agent_id": "creduent://acme.com/legit",
        "domain": "acme.com",
        "public_key": pub1,
        "capabilities": None,
        "owner": None,
        "endpoint": None,
        "visibility": None,
        "protocol": None,
    }
    body_hash = hashlib.sha256(
        json.dumps(signed_payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()
    msg = f"POST:/attest:{ts}:{body_hash}".encode("utf-8")
    s1 = base64.b64encode(p1.sign(msg)).decode("utf-8")
    s2 = base64.b64encode(p2.sign(msg)).decode("utf-8")

    # Tampering with agent_id in body fails signature check
    tampered = client.post(
        "/attest",
        json={
            "agent_id": "creduent://acme.com/evil",
            "domain": "acme.com",
            "public_key": pub1,
        },
        headers={
            "CREDUENT-ADMIN-KEYS": f"{pub1},{pub2}",
            "CREDUENT-ADMIN-SIGNATURES": f"{s1},{s2}",
            "CREDUENT-ADMIN-TIMESTAMP": ts,
        },
    )
    assert tampered.status_code == 403

