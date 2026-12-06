"""MCP server: tool registration, schemas and results, with the network faked."""
import asyncio
import json

import pytest

pytest.importorskip("mcp")

import domain_gate as dg
import domain_gate_mcp as srv
from tests.test_domain_gate import FakeFetcher, NOW, _good_email, _old_crtsh  # noqa: F401
from tests.test_hardening import _old_rdap


def _fake_gate(monkeypatch, domain="oldshop.com"):
    data = {**_old_rdap(domain, "2005-01-01"), **_good_email(domain), "crtsh": {"default": _old_crtsh()}}

    def make(brand_site, redirects, trustpilot=False):
        allow = [brand_site] if brand_site else []
        return dg.DomainGate(
            fetcher=FakeFetcher(data), now=NOW, optional=False, allow=allow, trustpilot=trustpilot,
        )

    monkeypatch.setattr(srv, "_gate", make)


def test_tools_are_registered_with_schemas():
    tools = asyncio.run(srv.mcp.list_tools())
    names = {t.name for t in tools}
    assert names == {"check_store_domain", "check_store_domains"}
    single = next(t for t in tools if t.name == "check_store_domain")
    assert "domain" in single.inputSchema["required"]


def test_single_domain_returns_verdict_and_score(monkeypatch):
    _fake_gate(monkeypatch)
    out = srv.check_store_domain("oldshop.com")
    assert out["verdict"] in ("PASS", "FLAG")
    assert out["score"]["band"] in ("PASS", "REVIEW", "BLOCK")
    assert out["summary"]
    json.dumps(out, default=str)  # must be serialisable


def test_batch_collapses_duplicates_and_reports_invalid(monkeypatch):
    _fake_gate(monkeypatch)
    rows = srv.check_store_domains(["oldshop.com", "OLDSHOP.COM", "not a domain"])
    assert len(rows) == 2
    assert rows[1]["verdict"] == "FLAG" and rows[1]["reasons"] == ["invalid_domain"]


def test_batch_size_limit():
    with pytest.raises(ValueError):
        srv.check_store_domains(["a%d.com" % i for i in range(srv.MAX_BATCH + 1)])


def test_brand_site_allowlists(monkeypatch):
    _fake_gate(monkeypatch)
    out = srv.check_store_domain("shop.brand-official.com", brand_site="brand-official.com")
    assert out["verdict"] == "PASS" and out["reasons"] == ["allowlist"]

def test_results_and_tool_docs_carry_disclaimer(monkeypatch):
    _fake_gate(monkeypatch)
    out = srv.check_store_domain("oldshop.com")
    assert "signals" in out["disclaimer"]
    assert "not a determination" in out["disclaimer"]
    assert "MIT" in out["disclaimer"]
    tools = asyncio.run(srv.mcp.list_tools())
    single = next(t for t in tools if t.name == "check_store_domain")
    desc = (single.description or "") + " " + (srv.mcp.instructions or "")
    assert "signals" in desc.lower()
    assert "not a determination" in desc.lower()
    assert "verify" in desc.lower()

