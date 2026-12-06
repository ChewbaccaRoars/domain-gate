"""Trustpilot reputation check. Offline fixtures only; no network."""
from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import domain_gate as dg
import domain_gate_trustpilot as tp
from tests.test_domain_gate import NOW, FakeFetcher, _good_email, _old_crtsh
from tests.test_hardening import Net, _old_rdap

FIXTURES = Path(__file__).resolve().parent / "fixtures"
DOMAIN = "example-refurb.com"
SECRET = "super-secret-trustpilot-key"


def _read(name: str) -> str:
    return (FIXTURES / name).read_text(encoding="utf-8")


def _assess_html(name: str, status: int = 200, domain: str = DOMAIN) -> dict:
    profile = tp.parse_html_profile(domain, status, _read(name))
    return tp.assess_profile(profile)


def _next_page(domain: str, score, reviews, claimed: bool = True, stars=None) -> str:
    unit = {
        "id": "507f191e810c19729de860ea",
        "displayName": "Example Refurb",
        "identifyingName": domain,
        "trustScore": score,
        "stars": stars if stars is not None else score,
        "numberOfReviews": reviews,
        "isClaimed": claimed,
    }
    payload = {"props": {"pageProps": {"businessUnit": unit}}}
    return (
        '<html><head><title>Example</title></head><body>'
        '<script id="__NEXT_DATA__" type="application/json">'
        + json.dumps(payload)
        + "</script></body></html>"
    )


def _signal_from_html(html: str, status: int = 200, domain: str = DOMAIN) -> dict:
    return tp.assess_profile(tp.parse_html_profile(domain, status, html))


def _scored(reason: str, level: str, age_days: float | None = 4000) -> dict:
    signals = [{"name": "age", "level": "ok", "reason": "age_over_1y", "detail": {}}]
    if reason:
        signals.append({"name": "trustpilot", "level": level, "reason": reason, "detail": {}})
    result = dg.GateResult(
        domain=DOMAIN,
        verdict="PASS",
        reasons=["age_over_1y"],
        age_days=age_days,
        registered=None,
        registrar="",
        nameservers=[],
        signals=signals,
    )
    return dg.score_result(result)


class _Bytes:
    def __init__(self, handler):
        self.handler = handler
        self.calls: list[dict] = []

    def get_bytes(self, url, timeout=None, headers=None, max_bytes=None):
        self.calls.append({
            "url": url,
            "timeout": timeout,
            "headers": dict(headers or {}),
            "max_bytes": max_bytes,
        })
        status, body = self.handler(url)
        raw = body if isinstance(body, bytes) else body.encode("utf-8")
        return status, raw, ""


def _fetcher(tmp_path, handler):
    fetcher = dg.Fetcher(cache=dg.DiskCache(tmp_path), timeout=5)
    scripted = _Bytes(handler)
    fetcher.get_bytes = scripted.get_bytes
    return fetcher, scripted


# --- parsing -----------------------------------------------------------------

def test_next_data_profile_reports_score_stars_count_and_status():
    sig = _assess_html("trustpilot_next_good.html")
    detail = sig["detail"]
    assert sig["reason"] == "trustpilot_present"
    assert sig["level"] == "ok"
    assert detail["source"] == "page_next"
    assert detail["trust_score"] == 4.6
    assert detail["stars"] == 4.5
    assert detail["review_count"] == 1200
    assert detail["claimed"] is True
    assert detail["verified"] is True
    assert detail["verification"]["verifiedPaymentMethod"] is True
    assert detail["display_name"] == "Example Refurb"
    assert detail["profile_url"] == "https://www.trustpilot.com/review/example-refurb.com"
    assert detail["summary"] == (
        "TrustScore 4.6 from 1,200 reviews. Star rating 4.5. Profile claimed. Company verified."
    )
    assert "scam" not in detail["summary"].lower()
    assert "fraud" not in detail["summary"].lower()
    assert "not a determination" in detail["note"].lower()


def test_low_trustscore_with_many_reviews_is_a_flag():
    sig = _assess_html("trustpilot_next_low.html")
    assert sig["level"] == "flag"
    assert sig["reason"] == "trustpilot_low_score"
    assert sig["detail"]["signal_strength"] == "strong"
    assert sig["detail"]["claimed"] is False
    assert sig["detail"]["verified"] is False
    assert "TrustScore 2.1 from 340 reviews" in sig["detail"]["summary"]
    assert "Profile not claimed." in sig["detail"]["summary"]
    assert "Company not verified." in sig["detail"]["summary"]
    assert "scam" not in sig["detail"]["summary"].lower()


def test_jsonld_uses_the_business_and_skips_the_trustpilot_publisher():
    sig = _assess_html("trustpilot_jsonld.html")
    assert sig["reason"] == "trustpilot_present"
    assert sig["detail"]["source"] == "page_jsonld"
    assert sig["detail"]["trust_score"] == 3.8
    assert sig["detail"]["review_count"] == 80
    assert sig["detail"]["display_name"] == "Example Refurb"
    assert sig["detail"]["name_matches"] is True


def test_jsonld_ignores_a_non_five_point_scale():
    html = """
    <script type="application/ld+json">
    {"@type":"LocalBusiness","name":"Example Refurb","url":"https://example-refurb.com",
     "aggregateRating":{"ratingValue":"88","bestRating":"100","reviewCount":"40"}}
    </script>
    """
    sig = _signal_from_html(html)
    assert sig["reason"] == "trustpilot_few_reviews"
    assert sig["detail"]["trust_score"] is None
    assert sig["detail"]["review_count"] == 40


def test_title_pattern_is_the_last_resort_and_does_not_copy_the_adjective():
    sig = _assess_html("trustpilot_title_only.html")
    assert sig["detail"]["source"] == "page_title"
    assert sig["reason"] == "trustpilot_low_score"
    assert sig["detail"]["trust_score"] == 2.1
    assert sig["detail"]["review_count"] == 12345
    assert "Poor" not in sig["detail"]["summary"]
    assert "TrustScore 2.1 from 12,345 reviews" in sig["detail"]["summary"]


def test_explicit_missing_business_unit_is_no_profile_not_a_block():
    sig = _assess_html("trustpilot_not_found.html")
    assert sig["level"] == "info"
    assert sig["reason"] == "trustpilot_no_profile"
    assert sig["detail"]["profile_found"] is False
    assert sig["detail"]["summary"] == "No Trustpilot business profile found for this domain."


def test_http_404_is_no_profile():
    sig = _assess_html("trustpilot_not_found.html", status=404)
    assert sig["reason"] == "trustpilot_no_profile"


def test_http_403_and_challenge_page_are_unavailable_and_not_penalised():
    blocked = _assess_html("trustpilot_blocked.html", status=403)
    assert blocked["reason"] == "trustpilot_unavailable"
    assert blocked["level"] == "unknown"
    assert blocked["detail"]["error"] == "http_403"
    assert blocked["detail"]["summary"] == "Trustpilot reputation check unavailable."
    assert _scored("trustpilot_unavailable", "unknown")["score"] == 0

    challenge = _assess_html("trustpilot_blocked.html", status=200)
    assert challenge["reason"] == "trustpilot_unavailable"
    assert challenge["detail"]["error"] == "blocked"


def test_unparsed_page_is_unavailable_rather_than_no_profile():
    sig = _signal_from_html("<html><head><title>Example Refurb</title></head><body>hello</body></html>")
    assert sig["reason"] == "trustpilot_unavailable"
    assert sig["detail"]["error"] == "unparsed"
    assert _scored(sig["reason"], sig["level"])["score"] == 0


def test_timeout_is_unavailable():
    sig = tp.assess_profile(tp.parse_html_profile(DOMAIN, 0, ""))
    assert sig["reason"] == "trustpilot_unavailable"
    assert sig["detail"]["error"] == "transport"


def test_identifying_name_mismatch_is_not_scored():
    html = _next_page("other-shop.com", 1.2, 900)
    sig = _signal_from_html(html, domain=DOMAIN)
    assert sig["reason"] == "trustpilot_unavailable"
    assert sig["detail"]["error"] == "name_mismatch"
    assert sig["detail"]["trust_score"] is None
    assert sig["detail"]["review_count"] is None
    assert "other-shop.com" in sig["detail"]["summary"]
    assert "Not scored." in sig["detail"]["summary"]
    assert _scored(sig["reason"], sig["level"])["score"] == 0


def test_www_identifying_name_matches_the_apex():
    sig = _assess_html("trustpilot_next_low.html")
    assert sig["detail"]["name_matches"] is True
    assert sig["detail"]["trust_score"] == 2.1


# --- scoring rule ------------------------------------------------------------

@pytest.mark.parametrize(
    ("score", "reviews", "reason", "level", "points"),
    [
        (2.99, 50, "trustpilot_low_score", "flag", 25),
        (1.0, 50, "trustpilot_low_score", "flag", 25),
        (2.99, 49, "trustpilot_low_score_modest_sample", "flag", 15),
        (2.1, 20, "trustpilot_low_score_modest_sample", "flag", 15),
        (1.0, 19, "trustpilot_few_reviews", "info", 0),
        (4.9, 3, "trustpilot_few_reviews", "info", 0),
        (3.0, 500, "trustpilot_present", "ok", 0),
        (4.6, 1200, "trustpilot_present", "ok", 0),
        (2.2, None, "trustpilot_few_reviews", "info", 0),
    ],
)
def test_score_thresholds(score, reviews, reason, level, points):
    html = _next_page(DOMAIN, score, reviews if reviews is not None else 0)
    if reviews is None:
        html = html.replace('"numberOfReviews": 0', '"numberOfReviews": null')
    sig = _signal_from_html(html)
    assert sig["reason"] == reason
    assert sig["level"] == level
    scored = _scored(reason, level)
    assert scored["score"] == points
    if points:
        assert any(reason in row for row in scored["points"])
    else:
        assert not any("trustpilot" in row for row in scored["points"])


def test_stars_are_used_only_when_trustscore_is_missing():
    unit = {
        "identifyingName": DOMAIN,
        "stars": 2.0,
        "numberOfReviews": 80,
        "isClaimed": False,
    }
    payload = {"props": {"pageProps": {"businessUnit": unit}}}
    html = '<script id="__NEXT_DATA__" type="application/json">' + json.dumps({"props": payload["props"]}) + "</script>"
    sig = _signal_from_html(html)
    assert sig["reason"] == "trustpilot_low_score"
    assert sig["detail"]["score_basis"] == "stars"
    assert sig["detail"]["trust_score"] is None
    assert "star rating 2.0 from 80 reviews" in sig["detail"]["summary"]


def test_no_profile_adds_eight_and_can_tip_review_without_changing_a_clean_domain():
    assert _scored("trustpilot_no_profile", "info")["score"] == 8
    assert _scored("trustpilot_no_profile", "info")["band"] == "PASS"
    tipped = _scored("trustpilot_no_profile", "info", age_days=100)
    # age 100d is +20; the missing profile adds +8 and crosses REVIEW (25).
    assert tipped["score"] == 28
    assert tipped["band"] == "REVIEW"


def test_many_review_low_score_reaches_review_on_its_own():
    scored = _scored("trustpilot_low_score", "flag")
    assert scored["score"] == 25
    assert scored["band"] == "REVIEW"
    modest = _scored("trustpilot_low_score_modest_sample", "flag")
    assert modest["score"] == 15
    assert modest["band"] == "PASS"


def test_few_reviews_summary_says_the_sample_is_weak():
    sig = _signal_from_html(_next_page(DOMAIN, 1.2, 4))
    assert sig["reason"] == "trustpilot_few_reviews"
    assert "Few reviews; weak signal." in sig["detail"]["summary"]
    assert "TrustScore 1.2 from 4 reviews" in sig["detail"]["summary"]


def test_api_payload_parses_score_and_profileinfo_supplies_claimed_only():
    unit = tp.parse_api_unit(DOMAIN, 200, _read("trustpilot_api_find.json"))
    merged = tp.merge_profileinfo(unit, 200, _read("trustpilot_api_profileinfo.json"))
    sig = tp.assess_profile(merged)
    assert sig["reason"] == "trustpilot_present"
    assert sig["detail"]["trust_score"] == 4.4
    assert sig["detail"]["stars"] == 4.5
    assert sig["detail"]["review_count"] == 88
    assert sig["detail"]["claimed"] is True
    assert sig["detail"]["source"] == "api"
    blob = json.dumps(sig)
    assert "leak-me-not@" not in blob
    assert "555-0100" not in blob


def test_api_404_is_no_profile():
    sig = tp.assess_profile(tp.parse_api_unit(DOMAIN, 404, '{"message":"not found"}'))
    assert sig["reason"] == "trustpilot_no_profile"


def test_closed_profile_is_stated_and_not_an_extra_penalty():
    unit = json.loads(_read("trustpilot_api_find.json"))
    unit["status"] = "closed"
    sig = tp.assess_profile(tp.parse_api_unit(DOMAIN, 200, json.dumps(unit)))
    assert sig["reason"] == "trustpilot_present"
    assert sig["detail"]["closed"] is True
    assert "Profile marked closed." in sig["detail"]["summary"]
    assert _scored(sig["reason"], sig["level"])["score"] == 0


# --- fetcher: cache, fallback, key handling, politeness ----------------------

def test_page_lookup_is_cached_and_a_block_is_not(tmp_path, monkeypatch):
    monkeypatch.delenv(tp.TRUSTPILOT_API_KEY_ENV, raising=False)
    html = _read("trustpilot_next_good.html")

    def ok(url):
        assert url == tp.profile_url(DOMAIN)
        return 200, html

    fetcher, scripted = _fetcher(tmp_path, ok)
    first = fetcher.lookup_trustpilot(DOMAIN, timeout=3)
    second = fetcher.lookup_trustpilot(DOMAIN, timeout=3)
    assert first["trust_score"] == 4.6
    assert second["trust_score"] == 4.6
    assert len(scripted.calls) == 1
    assert scripted.calls[0]["headers"]["Accept"].startswith("text/html")
    assert scripted.calls[0]["max_bytes"] == tp.MAX_BODY_BYTES
    assert fetcher.stats.cache_hits == 1

    def blocked(url):
        return 403, _read("trustpilot_blocked.html")

    other = tmp_path / "blocked"
    fetcher, scripted = _fetcher(other, blocked)
    assert fetcher.lookup_trustpilot(DOMAIN)["unavailable"] is True
    assert fetcher.lookup_trustpilot(DOMAIN)["error"] == "http_403"
    assert len(scripted.calls) == 2


def test_api_key_is_preferred_and_never_stored(tmp_path, monkeypatch):
    monkeypatch.setenv(tp.TRUSTPILOT_API_KEY_ENV, SECRET)
    find = _read("trustpilot_api_find.json")
    info = _read("trustpilot_api_profileinfo.json")

    def handler(url):
        if url.startswith("https://api.trustpilot.com/v1/business-units/find?"):
            return 200, find
        if url.endswith("/profileinfo"):
            return 200, info
        raise AssertionError("public page should not be fetched when the API answers: " + url)

    fetcher, scripted = _fetcher(tmp_path, handler)
    profile = fetcher.lookup_trustpilot(DOMAIN)
    sig = tp.assess_profile(profile)
    assert sig["detail"]["source"] == "api"
    assert sig["detail"]["claimed"] is True
    assert sig["detail"]["trust_score"] == 4.4
    assert len(scripted.calls) == 2
    assert all(call["headers"].get("apikey") == SECRET for call in scripted.calls)
    assert all(SECRET not in call["url"] for call in scripted.calls)
    cached = json.dumps(json.loads((tmp_path / "trustpilot" / f"{DOMAIN}.json").read_text()))
    rendered = json.dumps(sig)
    assert SECRET not in cached
    assert SECRET not in rendered
    assert "leak-me-not@" not in cached
    assert "leak-me-not@" not in rendered


def test_api_404_does_not_fall_through_to_the_page(tmp_path, monkeypatch):
    monkeypatch.setenv(tp.TRUSTPILOT_API_KEY_ENV, SECRET)

    def handler(url):
        assert "business-units/find" in url
        return 404, '{"message":"Business unit not found"}'

    fetcher, scripted = _fetcher(tmp_path, handler)
    profile = fetcher.lookup_trustpilot(DOMAIN)
    assert profile["profile_found"] is False
    assert len(scripted.calls) == 1


def test_api_block_falls_back_to_the_public_page(tmp_path, monkeypatch):
    monkeypatch.setenv(tp.TRUSTPILOT_API_KEY_ENV, SECRET)
    html = _read("trustpilot_next_good.html")

    def handler(url):
        if "api.trustpilot.com" in url:
            return 403, "Request blocked"
        return 200, html

    fetcher, scripted = _fetcher(tmp_path, handler)
    profile = fetcher.lookup_trustpilot(DOMAIN)
    assert profile["source"] == "page_next"
    assert profile["trust_score"] == 4.6
    assert profile["api_error"] == "http_403"
    assert any("trustpilot.com/review/" in call["url"] for call in scripted.calls)


def test_lookup_swallows_transport_errors(tmp_path, monkeypatch):
    monkeypatch.delenv(tp.TRUSTPILOT_API_KEY_ENV, raising=False)
    fetcher = dg.Fetcher(cache=dg.DiskCache(tmp_path), timeout=1)

    def boom(url, timeout=None, headers=None, max_bytes=None):
        raise RuntimeError("socket failed")

    fetcher.get_bytes = boom
    profile = fetcher.lookup_trustpilot(DOMAIN)
    assert profile["unavailable"] is True
    assert profile["error"] == "error"


def test_trustpilot_host_is_rate_limited(monkeypatch):
    net = Net(monkeypatch, lambda url, n: (403, b"Request blocked"))
    fetcher = net.fetcher()
    fetcher.get_bytes("https://www.trustpilot.com/review/a.example")
    fetcher.get_bytes("https://www.trustpilot.com/review/b.example")
    assert net.slept and net.slept[0] >= tp.TRUSTPILOT_MIN_INTERVAL


def test_page_request_uses_an_identifying_user_agent(monkeypatch):
    monkeypatch.delenv(tp.TRUSTPILOT_API_KEY_ENV, raising=False)
    captured = []
    net = Net(monkeypatch, lambda url, n: (403, b"Request blocked"))

    def wrapped(req, timeout=None):
        captured.append(req)
        return net._urlopen(req, timeout)

    monkeypatch.setattr(dg, "urlopen", wrapped)
    fetcher = net.fetcher()
    profile = fetcher.lookup_trustpilot(DOMAIN, timeout=2)
    assert profile["error"] == "http_403"
    assert captured
    req = captured[0]
    ua = req.get_header("User-agent")
    assert ua == dg.USER_AGENT
    assert ua.startswith("domain-gate/")
    assert "github.com/ChewbaccaRoars/domain-gate" in ua
    assert "text/html" in (req.get_header("Accept") or "")


def test_invalid_domain_does_not_request_anything(tmp_path, monkeypatch):
    monkeypatch.delenv(tp.TRUSTPILOT_API_KEY_ENV, raising=False)
    fetcher, scripted = _fetcher(tmp_path, lambda url: (_ for _ in ()).throw(AssertionError(url)))
    profile = fetcher.lookup_trustpilot("not a domain")
    assert profile["error"] == "invalid_domain"
    assert scripted.calls == []


# --- gate wiring -------------------------------------------------------------

def _shop_fetcher(tmp_path, status: int, body: str):
    data = {**_old_rdap(DOMAIN, "2010-01-01"), **_good_email(DOMAIN), "crtsh": {"default": _old_crtsh()}}
    fetcher = FakeFetcher(data, cache=dg.DiskCache(tmp_path))
    calls = []

    def get_bytes(url, timeout=None, headers=None, max_bytes=None):
        calls.append(url)
        raw = body.encode("utf-8") if isinstance(body, str) else body
        return status, raw, ""

    fetcher.get_bytes = get_bytes
    return fetcher, calls


def test_trustpilot_is_off_unless_asked(tmp_path, monkeypatch):
    monkeypatch.delenv(tp.TRUSTPILOT_API_KEY_ENV, raising=False)
    fetcher, calls = _shop_fetcher(tmp_path, 200, _read("trustpilot_next_low.html"))
    result = dg.DomainGate(fetcher=fetcher, now=NOW, optional=False, trustpilot=False).evaluate(DOMAIN)
    assert calls == []
    assert not any(sig["name"] == "trustpilot" for sig in result.signals)
    assert result.verdict == "PASS"
    assert dg.score_result(result)["score"] == 0


def test_low_score_flags_a_clean_old_domain_and_keeps_the_disclaimer(tmp_path, monkeypatch):
    monkeypatch.delenv(tp.TRUSTPILOT_API_KEY_ENV, raising=False)
    fetcher, calls = _shop_fetcher(tmp_path, 200, _read("trustpilot_next_low.html"))
    gate = dg.DomainGate(fetcher=fetcher, now=NOW, optional=False, trustpilot=True)
    result = gate.evaluate(DOMAIN)
    assert calls
    assert result.verdict == "FLAG"
    assert result.reasons == ["trustpilot_low_score"]
    scored = dg.score_result(result)
    assert scored["score"] == 25
    assert scored["band"] == "REVIEW"
    payload = dg.result_payload(result, score=True)
    assert "signals" in payload["disclaimer"]
    assert "not a determination" in payload["disclaimer"]
    assert "trustpilot=2.1/340" in result.compact_line()
    summary = next(sig["detail"]["summary"] for sig in result.signals if sig["name"] == "trustpilot")
    assert summary.startswith("TrustScore 2.1 from 340 reviews")


def test_no_profile_does_not_change_the_verdict(tmp_path, monkeypatch):
    monkeypatch.delenv(tp.TRUSTPILOT_API_KEY_ENV, raising=False)
    fetcher, _calls = _shop_fetcher(tmp_path, 404, _read("trustpilot_not_found.html"))
    result = dg.DomainGate(fetcher=fetcher, now=NOW, optional=False, trustpilot=True).evaluate(DOMAIN)
    assert result.verdict == "PASS"
    assert "trustpilot_no_profile" not in result.reasons
    assert dg.score_result(result)["score"] == 8
    assert dg.score_result(result)["band"] == "PASS"
    assert "trustpilot=none" in result.compact_line()


def test_unavailable_leaves_the_rest_of_the_gate_alone(tmp_path, monkeypatch):
    monkeypatch.delenv(tp.TRUSTPILOT_API_KEY_ENV, raising=False)
    fetcher, _calls = _shop_fetcher(tmp_path, 403, _read("trustpilot_blocked.html"))
    result = dg.DomainGate(fetcher=fetcher, now=NOW, optional=False, trustpilot=True).evaluate(DOMAIN)
    assert result.verdict == "PASS"
    assert result.reasons == ["age_over_1y"]
    assert dg.score_result(result)["score"] == 0
    assert "trustpilot=unavailable" in result.compact_line()


def test_a_raising_lookup_does_not_fail_the_gate(tmp_path):
    data = {**_old_rdap(DOMAIN, "2010-01-01"), **_good_email(DOMAIN)}
    fetcher = FakeFetcher(data, cache=dg.DiskCache(tmp_path))

    def boom(domain, timeout=None):
        raise RuntimeError("nope")

    fetcher.lookup_trustpilot = boom
    result = dg.DomainGate(fetcher=fetcher, now=NOW, optional=False, trustpilot=True).evaluate(DOMAIN)
    assert result.verdict == "PASS"
    sig = next(row for row in result.signals if row["name"] == "trustpilot")
    assert sig["reason"] == "trustpilot_unavailable"


def test_allowlisted_domain_skips_the_trustpilot_lookup(tmp_path):
    fetcher = FakeFetcher({}, cache=dg.DiskCache(tmp_path))

    def boom(*args, **kwargs):
        raise AssertionError("allowlisted names skip lookups")

    fetcher.lookup_trustpilot = boom
    result = dg.DomainGate(fetcher=fetcher, now=NOW, optional=False, trustpilot=True).evaluate("bestbuy.com")
    assert result.verdict == "PASS"
    assert "allowlist" in result.reasons
    assert not any(sig["name"] == "trustpilot" for sig in result.signals)


def test_cli_flag_enables_the_check(monkeypatch, tmp_path, capsys):
    seen = {}
    original = dg.DomainGate

    def wrapped(*args, **kwargs):
        seen["trustpilot"] = kwargs.get("trustpilot")
        return original(*args, **kwargs)

    monkeypatch.setattr(dg, "DomainGate", wrapped)
    rc = dg.main(["--trustpilot", "--score", "--no-optional", "--cache-dir", str(tmp_path), "bestbuy.com"])
    assert rc == 0
    assert seen["trustpilot"] is True
    assert "PASS" in capsys.readouterr().out

    seen.clear()
    rc = dg.main(["--no-optional", "--cache-dir", str(tmp_path), "bestbuy.com"])
    assert rc == 0
    assert seen["trustpilot"] is False


def test_cache_ttl_keeps_profiles_longer_than_absences():
    assert dg.cache_ttl_seconds("trustpilot", {"profile_found": True, "unavailable": False}) == 7 * dg.DAY
    assert dg.cache_ttl_seconds("trustpilot", {"profile_found": False, "unavailable": False}) == dg.DAY
    assert dg.cache_ttl_seconds("trustpilot", {"profile_found": None, "unavailable": True}) == 0.0


# --- MCP ---------------------------------------------------------------------

def test_mcp_include_trustpilot_is_optional_and_quoted(monkeypatch):
    pytest.importorskip("mcp")
    import asyncio

    import domain_gate_mcp as srv

    tools = asyncio.run(srv.mcp.list_tools())
    single = next(tool for tool in tools if tool.name == "check_store_domain")
    batch = next(tool for tool in tools if tool.name == "check_store_domains")
    for tool in (single, batch):
        assert "include_trustpilot" in tool.inputSchema["properties"]
        assert "include_trustpilot" not in tool.inputSchema.get("required", [])
        assert "trustpilot" in (tool.description or "").lower()
        assert "unavailable" in (tool.description or "").lower()

    data = {**_old_rdap(DOMAIN, "2010-01-01"), **_good_email(DOMAIN), "crtsh": {"default": _old_crtsh()}}
    seen = {}

    def make(brand_site, redirects, trustpilot=False):
        seen["trustpilot"] = trustpilot
        fetcher = FakeFetcher(data)
        fetcher.lookup_trustpilot = lambda domain, timeout=None: tp.parse_html_profile(
            DOMAIN, 200, _read("trustpilot_next_low.html")
        )
        return dg.DomainGate(fetcher=fetcher, now=NOW, optional=False, trustpilot=trustpilot)

    monkeypatch.setattr(srv, "_gate", make)
    out = srv.check_store_domain(DOMAIN, include_trustpilot=True)
    assert seen["trustpilot"] is True
    assert out["verdict"] == "FLAG"
    assert "TrustScore 2.1 from 340 reviews" in out["summary"] or any(
        "TrustScore 2.1 from 340 reviews" in (sig.get("detail") or {}).get("summary", "")
        for sig in out["signals"]
    )
    assert "not a determination" in out["disclaimer"]
    seen.clear()
    srv.check_store_domain(DOMAIN)
    assert seen["trustpilot"] is False
