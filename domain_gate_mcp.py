#!/usr/bin/env python3
"""MCP server (stdio) exposing the store-domain gate to AI agents.

Run:  domain-gate-mcp            (or: python domain_gate_mcp.py)

Tools
  check_store_domain(domain, brand_site=None, score=True, follow_redirects=False, include_trustpilot=False)
  check_store_domains(domains, brand_site=None, score=True, follow_redirects=False, include_trustpilot=False)

Results are advisory domain signals, not a determination that any site is a
scam. See DISCLAIMER.md and README.md. ``include_trustpilot`` is opt-in.
"""
from __future__ import annotations

import os
import threading
from pathlib import Path
from typing import Any, Optional

from mcp.server.fastmcp import FastMCP

import domain_gate as dg

MAX_BATCH = 25

mcp = FastMCP(
    "domain-gate",
    instructions=(
        "Check a store domain's public registration, TLS, and mail-authentication "
        "signals before recommending an unfamiliar store. Pass include_trustpilot "
        "when a public TrustScore would help, and quote that figure rather than "
        "judging the shop. Results are advisory "
        "signals about the domain only, not a determination that any site is a "
        "scam or is safe to buy from. There may be false positives and false "
        "negatives. No warranty (MIT License). Verify independently before buying. "
        "SKIP, FLAG, or a BLOCK band mean 'verify or do not pay yet', not 'scam'."
    ),
)

_lock = threading.Lock()
_gate_cache: dict[tuple, dg.DomainGate] = {}
_fetcher: Optional[dg.Fetcher] = None


def _cache_dir() -> Path:
    env = os.environ.get("DOMAIN_GATE_CACHE")
    if env:
        return Path(env)
    base = os.environ.get("XDG_CACHE_HOME") or str(Path.home() / ".cache")
    return Path(base) / "domain-gate"


def _gate(brand_site: Optional[str], redirects: bool, trustpilot: bool = False) -> dg.DomainGate:
    """One shared Fetcher (so the rdap.org rate limit holds across calls)."""
    global _fetcher
    with _lock:
        if _fetcher is None:
            _fetcher = dg.Fetcher(cache=dg.DiskCache(_cache_dir()), timeout=dg.DEFAULT_TIMEOUT, refresh=False)
        key = (brand_site or "", redirects, bool(trustpilot))
        if key not in _gate_cache:
            _gate_cache[key] = dg.DomainGate(
                fetcher=_fetcher,
                allow=[brand_site] if brand_site else [],
                optional=False,
                redirects=redirects,
                trustpilot=trustpilot,
            )
        return _gate_cache[key]


def _one(domain: str, brand_site: Optional[str], score: bool, redirects: bool, trustpilot: bool) -> dict[str, Any]:
    gate = _gate(brand_site, redirects, trustpilot)
    res = gate.evaluate(domain)
    out = dg.result_payload(res, score=score)
    out["summary"] = res.compact_line()
    return out


@mcp.tool()
def check_store_domain(
    domain: str,
    brand_site: Optional[str] = None,
    score: bool = True,
    follow_redirects: bool = False,
    include_trustpilot: bool = False,
) -> dict[str, Any]:
    """Return public registration, TLS, and mail-authentication signals for one store domain (or URL).

    Advisory only: this is not a determination that the site is a scam or is safe
    to buy from. There may be false positives and false negatives. No warranty
    (MIT License). Verify independently before buying. Each result includes a
    `disclaimer` field and a `signals` list.

    Verdicts: SKIP = registered under 60 days ago, do not recommend; FLAG = at
    least one notable signal, verify first; PASS = no domain red-flag signals,
    or allowlisted. An optional 0-100 score has a BLOCK/REVIEW/PASS band.
    `brand_site` is the brand's official site if the store claims to be an
    authorized dealer, so it can be treated as the brand itself.
    `follow_redirects` also judges the domain the storefront redirects to.
    `include_trustpilot` (default false) adds that domain's public Trustpilot
    profile: TrustScore, star rating, review count, and claimed or verified
    status when shown. Quote the figures (for example "TrustScore 2.1 from
    340 reviews"). A block, HTTP 403, or timeout is `trustpilot_unavailable`
    and does not fail the other checks. Set TRUSTPILOT_API_KEY to use
    Trustpilot's official API instead of the public profile page.
    """
    return _one(domain, brand_site, score, follow_redirects, include_trustpilot)


@mcp.tool()
def check_store_domains(
    domains: list[str],
    brand_site: Optional[str] = None,
    score: bool = True,
    follow_redirects: bool = False,
    include_trustpilot: bool = False,
) -> list[dict[str, Any]]:
    """Return domain signals for up to 25 store domains. Advisory only; see each row's `disclaimer`.

    Duplicates are collapsed; invalid inputs return a FLAG row (reason invalid_domain).
    `include_trustpilot` adds each domain's public Trustpilot profile. It is
    off by default. A block or timeout is `trustpilot_unavailable` and does
    not fail the other checks. Quote TrustScore and review count; do not call
    a site a scam.
    """
    if len(domains) > MAX_BATCH:
        raise ValueError(f"at most {MAX_BATCH} domains per call (got {len(domains)})")
    gate = _gate(brand_site, follow_redirects, include_trustpilot)
    results = dg.evaluate_many(domains, gate)
    rows = []
    for r in results:
        row = dg.result_payload(r, score=score)
        row["summary"] = r.compact_line()
        rows.append(row)
    return rows


def main() -> None:
    mcp.run()


if __name__ == "__main__":
    main()
