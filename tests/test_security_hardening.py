import importlib.util
import sys
import types
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from api.index import app as api_app


def _load_mcp_server_module():
    if "mcp" not in sys.modules:
        mcp_pkg = types.ModuleType("mcp")
        mcp_server = types.ModuleType("mcp.server")
        mcp_fastmcp = types.ModuleType("mcp.server.fastmcp")

        class _DummyFastMCP:
            def __init__(self, *args, **kwargs):
                pass

            def tool(self):
                return lambda fn: fn

        mcp_fastmcp.FastMCP = _DummyFastMCP
        sys.modules["mcp"] = mcp_pkg
        sys.modules["mcp.server"] = mcp_server
        sys.modules["mcp.server.fastmcp"] = mcp_fastmcp

    mod_path = Path(__file__).resolve().parent.parent / "mcp" / "creduent_mcp_server.py"
    spec = importlib.util.spec_from_file_location("creduent_mcp_server_under_test", mod_path)
    mod = importlib.util.module_from_spec(spec)
    assert spec is not None and spec.loader is not None
    spec.loader.exec_module(mod)
    return mod


def test_cron_renew_requires_secret(monkeypatch):
    client = TestClient(api_app)

    monkeypatch.delenv("CRON_SECRET", raising=False)
    unconfigured = client.get("/api/cron/renew")
    assert unconfigured.status_code == 503

    monkeypatch.setenv("CRON_SECRET", "super-secret-cron-token")
    missing_auth = client.get("/api/cron/renew")
    assert missing_auth.status_code == 401

    wrong_auth = client.get(
        "/api/cron/renew",
        headers={"Authorization": "Bearer wrong-token"},
    )
    assert wrong_auth.status_code == 403


def test_mcp_attest_url_rejects_traversal_and_query_injection():
    mod = _load_mcp_server_module()
    base = "http://localhost:8001"
    assert (
        mod._build_registry_attest_url(base, "creduent://acme.com/bot")
        == "http://localhost:8001/attest/creduent://acme.com/bot"
    )

    for bad_id in (
        "creduent://acme.com/../../admin",
        "creduent://acme.com/bot?admin=1",
        "creduent://acme.com/bot#frag",
        "https://evil.example/steal",
        "",
    ):
        with pytest.raises(ValueError):
            mod._build_registry_attest_url(base, bad_id)
