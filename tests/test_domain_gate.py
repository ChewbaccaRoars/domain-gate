"""Offline tests for domain_gate v2. No network."""
from __future__ import annotations

import json
import sys
from datetime import datetime, timezone
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import domain_gate as dg

NOW = datetime(2026, 11, 30, 18, 0, 0, tzinfo=timezone.utc)
FIXTURES = Path(__file__).resolve().parent / "fixtures"


def load_rdap(name: str) -> dict:
    return json.loads((FIXTURES / name).read_text(encoding="utf-8"))


def _ok_tls(host: str) -> dict:
    return {
        "host": host,
        "port": 443,
        "ok": True,
        "error": "",
        "not_before": "Jan  1 00:00:00 2024 GMT",
        "not_after": "Jan  1 00:00:00 2028 GMT",
        "subject": host,
        "issuer": "Let's Encrypt",
    }


def _old_crtsh(not_before: str = "2001-01-15T00:00:00") -> dict:
    return {
        "http_status": 200,
        "error": "",
        "body": [{"not_before": not_before, "id": 1}],
    }


def _new_crtsh(not_before: str) -> dict:
    return {
        "http_status": 200,
        "error": "",
        "body": [{"not_before": not_before, "id": 99}],
    }


class FakeFetcher(dg.Fetcher):
    """Serves preloaded RDAP / DNS / TLS / crt.sh without sockets."""

    def __init__(self, data: dict, cache: dg.DiskCache | None = None):
        super().__init__(cache=cache or dg.DiskCache(None), timeout=1, refresh=False)
        self.data = data
        self.rdap_direct_retry_delays = ()

    def get_json(self, kind: str, key: str, url: str, timeout=None, bypass_cache=False) -> dict:
        self.stats.http_gets += 1
        rec = self.data.get(kind, {}).get(key)
        if rec is None:
            rec = self.data.get(kind, {}).get("default")
        # Allow a second uncached answer under "<key>__retry"
        if bypass_cache and self.data.get(kind, {}).get(f"{key}__retry") is not None:
            rec = self.data[kind][f"{key}__retry"]
        if rec is None:
            return {"url": url, "http_status": 0, "error": "missing-fixture", "body": None}
        if kind in ("rdap", "rdap_direct") and isinstance(rec, dict) and "body" not in rec and rec.get("events"):
            return {"url": url, "http_status": 200, "error": "", "body": rec}
        return rec

    def whois_lookup(self, domain: str) -> dict:
        rec = self.data.get("whois", {}).get(domain) or self.data.get("whois", {}).get("default")
        if rec is None:
            return {
                "domain": domain,
                "server": "",
                "text": "",
                "error": "missing-fixture",
                "created": None,
                "changed": None,
            }
        return rec

    def dns_txt(self, name: str) -> dict:
        self.stats.dns_queries += 1
        recs = self.data.get("txt", {})
        return recs.get(name.lower().rstrip(".")) or recs.get("default") or {"name": name, "records": [], "error": ""}

    def dns_a(self, name: str) -> dict:
        self.stats.dns_queries += 1
        return self.data.get("a", {}).get(name.lower().rstrip(".")) or {"name": name, "addresses": ["203.0.113.10"], "error": ""}

    def check_tls(self, host: str, port: int = 443) -> dict:
        self.stats.tls_checks += 1
        recs = self.data.get("tls", {})
        return recs.get(host) or recs.get("default") or _ok_tls(host)


def _good_email(domain: str) -> dict:
    return {
        "txt": {
            domain: {"records": ["v=spf1 include:_spf.google.com -all"], "error": ""},
            f"_dmarc.{domain}": {"records": ["v=DMARC1; p=none"], "error": ""},
            f"selector1._domainkey.{domain}": {"records": ["v=DKIM1; k=rsa; p=MIIB"], "error": ""},
        }
    }


def make_gate(data: dict, tmp_path: Path | None = None, optional: bool = False, allow=None) -> dg.DomainGate:
    fetcher = FakeFetcher(data, cache=dg.DiskCache(tmp_path) if tmp_path else dg.DiskCache(None))
    return dg.DomainGate(fetcher=fetcher, now=NOW, optional=optional, allow=allow or [])


# --- helpers ----------------------------------------------------------------

def test_registrable_strips_www_and_urls():
    assert dg.registrable("https://www.BestBuy.com/foo") == "bestbuy.com"
    assert dg.registrable("example-audio.co.uk") == "example-audio.co.uk"
    assert dg.registrable("shop.example-audio.co.uk") == "example-audio.co.uk"


def test_parse_rdap_fractional_z():
    dt = dg.parse_dt("2026-07-16T04:56:23.0Z")
    assert dt is not None
    assert dt.year == 2026 and dt.month == 7 and dt.day == 16


def test_spf_all_qualifier():
    assert dg._spf_all_qualifier("v=spf1 include:x -all") == "-"
    assert dg._spf_all_qualifier("v=spf1 +all") == "+"
    assert dg._spf_all_qualifier("v=spf1 ?all") == "?"
    assert dg._spf_all_qualifier("v=spf1 all") == "+"  # bare all == +all
    assert dg._spf_all_qualifier("v=spf1 include:x") is None


# --- age ---------------------------------------------------------------------

def test_age_under_60_days_is_skip():
    body = load_rdap("rdap_young-example-store.com.json")
    sig = dg.age_signal(dg.rdap_registration(body), NOW)
    assert sig.level == "skip"
    assert sig.reason == "age_under_60d"
    assert sig.detail["age_days"] < 60


def test_age_60d_to_1y_is_flag():
    body = load_rdap("rdap_young-example-mid.cyou.json")
    sig = dg.age_signal(dg.rdap_registration(body), NOW)
    assert sig.level == "flag"
    assert sig.reason == "age_60d_to_1y"
    assert 60 <= sig.detail["age_days"] < 365


def test_age_over_1y_is_ok():
    body = load_rdap("rdap_sample-store-d.com.json")
    sig = dg.age_signal(dg.rdap_registration(body), NOW)
    assert sig.level == "ok"
    assert sig.detail["age_days"] > 365


def test_age_missing_date_is_unverified_flag():
    sig = dg.age_signal(None, NOW)
    assert sig.level == "flag" and sig.reason == "age_unverified"


# --- change ------------------------------------------------------------------

def test_change_flags_sample_store_a_early_life_recent_update():
    body = load_rdap("rdap_sample-store-a.com.json")
    reg = dg.rdap_registration(body)
    sig = dg.change_signal(reg, dg.rdap_events(body), NOW)
    assert sig.level == "flag"
    assert sig.reason == "early_life_change_recent"
    flagged = sig.detail["flagged_event"]
    assert flagged["early_life"] and flagged["recent"]
    assert flagged["days_after_registration"] > 2  # not the 48h provision window


def test_change_ignores_initial_provision_seconds_after_create():
    body = load_rdap("rdap_sample-store-b.com.json")
    # last changed 8 seconds after registration
    sig = dg.change_signal(dg.rdap_registration(body), dg.rdap_events(body), NOW)
    assert sig.level == "ok"
    ignored = [e for e in sig.detail["events"] if e.get("ignored") == "initial_provision"]
    assert ignored


def test_change_does_not_flag_old_domain_with_recent_last_changed():
    """RDAP only has the latest change date — a 26-year-old domain touched
    last month is not an early-life change."""
    body = load_rdap("rdap_sample-store-d.com.json")
    sig = dg.change_signal(dg.rdap_registration(body), dg.rdap_events(body), NOW)
    assert sig.level == "ok"
    # last changed 2025-07-31 is recent but not in the first 120 days of a 2000 domain
    evs = [e for e in sig.detail["events"] if "change" in e["action"].lower()]
    if evs:
        assert evs[0].get("early_life") is False


def test_change_ignores_rdap_database_refresh_and_expiration():
    events = [
        {"action": "registration", "dt": dg.parse_dt("2026-06-01T00:00:00Z"), "date": "2026-06-01T00:00:00Z"},
        {"action": "expiration", "dt": dg.parse_dt("2027-06-01T00:00:00Z"), "date": "2027-06-01T00:00:00Z"},
        {"action": "last update of RDAP database", "dt": dg.parse_dt("2026-11-30T00:00:00Z"), "date": "2026-11-30T00:00:00Z"},
    ]
    reg = dg.parse_dt("2026-06-01T00:00:00Z")
    sig = dg.change_signal(reg, events, NOW)
    assert sig.level == "ok"
    assert sig.detail["events"] == []


# --- ssl / first cert --------------------------------------------------------

def test_ssl_missing_flags_established_domain():
    sig = dg.ssl_live_signal(
        {"ok": False, "error": "ConnectionRefusedError: ...", "host": "x.com", "not_before": "", "not_after": "", "issuer": ""},
        NOW,
        age_days=4000,
    )
    assert sig.level == "flag"
    assert sig.reason == "ssl_unreachable"


def test_ssl_invalid_on_new_domain_is_skip_worthy():
    sig = dg.ssl_live_signal(
        {"ok": False, "error": "invalid: certificate verify failed", "host": "new.shop", "not_before": "", "not_after": "", "issuer": ""},
        NOW,
        age_days=10,
    )
    assert sig.level == "skip"
    assert sig.reason == "ssl_invalid"


def test_first_cert_within_7_days_flags_domain_under_one_year():
    first, detail = dg.crtsh_first_issuance(_new_crtsh("2026-07-17T00:00:00"))
    sig = dg.first_cert_signal(first, detail, dg.parse_dt("2026-07-16T04:56:23Z"), NOW)
    assert sig.level == "flag"
    assert sig.reason == "first_cert_within_7d_of_registration"


def test_first_cert_near_reg_does_not_flag_old_domain():
    first, detail = dg.crtsh_first_issuance(_old_crtsh("2000-10-01T00:00:00"))
    sig = dg.first_cert_signal(first, detail, dg.parse_dt("2000-09-29T08:31:10Z"), NOW)
    assert sig.level == "ok"


def test_first_cert_unknown_does_not_flag():
    first, detail = dg.crtsh_first_issuance({"http_status": 0, "error": "timeout", "body": None})
    sig = dg.first_cert_signal(first, detail, dg.parse_dt("2026-07-16T00:00:00Z"), NOW)
    assert sig.level == "unknown"
    assert sig.reason == "first_cert_unknown"


# --- email -------------------------------------------------------------------

def test_spf_and_dmarc_missing_flag_but_dkim_does_not():
    sigs = dg.email_auth_signals(
        {"records": [], "error": "NXDOMAIN"},
        {"records": [], "error": "NXDOMAIN"},
        {"default": {"records": [], "error": "NXDOMAIN"}},
    )
    reasons = {s.name: s for s in sigs}
    assert reasons["spf"].level == "flag" and reasons["spf"].reason == "spf_missing"
    assert reasons["dmarc"].level == "flag" and reasons["dmarc"].reason == "dmarc_missing"
    assert reasons["dkim"].level == "info" and reasons["dkim"].reason == "dkim_unknown"


def test_spf_plus_all_flags():
    sigs = dg.email_auth_signals(
        {"records": ["v=spf1 +all"], "error": ""},
        {"records": ["v=DMARC1; p=reject"], "error": ""},
        {"google": {"records": ["v=DKIM1; p=abc"], "error": ""}},
    )
    by = {s.name: s for s in sigs}
    assert by["spf"].reason == "spf_permissive_all"
    assert by["dmarc"].level == "ok"
    assert by["dkim"].reason == "dkim_found" and "google" in by["dkim"].detail["found"]


# --- allowlist / verdict combine --------------------------------------------

def test_allowlist_passes_without_lookups(tmp_path):
    gate = make_gate({"rdap": {}}, tmp_path=tmp_path)
    result = gate.evaluate("www.bestbuy.com")
    assert result.verdict == "PASS"
    assert result.reasons == ["allowlist"]
    assert gate.stats.http_gets == 0
    assert gate.stats.tls_checks == 0


def test_allow_flag_adds_brand_site(tmp_path):
    gate = make_gate({"rdap": {}}, tmp_path=tmp_path, allow=["acme-audio.com"])
    assert gate.evaluate("usa.acme-audio.com").verdict == "PASS"
    assert gate.evaluate("acme-audio.com").reasons == ["allowlist"]


def test_end_to_end_young_example_store_skips(tmp_path):
    domain = "young-example-store.com"
    data = {
        "rdap": {domain: load_rdap("rdap_young-example-store.com.json")},
        "tls": {domain: _ok_tls(domain)},
        "crtsh": {domain: _new_crtsh("2026-11-11T00:00:00")},
        **{k: v for k, v in _good_email(domain).items()},
    }
    result = make_gate(data, tmp_path).evaluate(domain)
    assert result.verdict == "SKIP"
    assert "age_under_60d" in result.reasons


def test_end_to_end_young_example_mid_flags_on_age_and_early_cert(tmp_path):
    domain = "young-example-mid.cyou"
    data = {
        "rdap": {domain: load_rdap("rdap_young-example-mid.cyou.json")},
        "tls": {domain: _ok_tls(domain)},
        "crtsh": {domain: _new_crtsh("2026-07-16T12:00:00")},
        "txt": {
            domain: {"records": [], "error": "NXDOMAIN"},
            f"_dmarc.{domain}": {"records": [], "error": "NXDOMAIN"},
        },
    }
    result = make_gate(data, tmp_path).evaluate(domain)
    assert result.verdict == "FLAG"
    assert "age_60d_to_1y" in result.reasons
    assert "first_cert_within_7d_of_registration" in result.reasons
    # 5 days after reg is outside the 48h provision grace, so change also flags
    assert "early_life_change_recent" in result.reasons


def test_end_to_end_sample_store_d_passes_with_good_email_and_old_cert(tmp_path):
    domain = "sample-store-d.com"
    data = {
        "rdap": {domain: load_rdap("rdap_sample-store-d.com.json")},
        "tls": {domain: _ok_tls(domain)},
        "crtsh": {domain: _old_crtsh("2001-02-01T00:00:00")},
        **_good_email(domain),
    }
    result = make_gate(data, tmp_path).evaluate(domain)
    assert result.verdict == "PASS"
    assert result.age_days and result.age_days > 365


def test_established_store_flags_if_dmarc_missing_only(tmp_path):
    """Email-auth flags are noisy: a 26-year-old shop without DMARC is FLAG."""
    domain = "sample-store-d.com"
    data = {
        "rdap": {domain: load_rdap("rdap_sample-store-d.com.json")},
        "tls": {domain: _ok_tls(domain)},
        "crtsh": {domain: _old_crtsh()},
        "txt": {
            domain: {"records": ["v=spf1 include:_spf.google.com -all"], "error": ""},
            f"_dmarc.{domain}": {"records": [], "error": "NXDOMAIN"},
        },
    }
    result = make_gate(data, tmp_path).evaluate(domain)
    assert result.verdict == "FLAG"
    assert result.reasons == ["dmarc_missing"]


# --- cache, CLI output -------------------------------------------------------

def test_disk_cache_roundtrip(tmp_path):
    cache = dg.DiskCache(tmp_path)
    cache.put("rdap", "example.com", {"body": {"ok": True}})
    assert (tmp_path / "rdap" / "example.com.json").is_file()
    hit = cache.get("rdap", "example.com")
    assert hit["body"]["ok"] is True


def test_compact_and_json_shapes(tmp_path):
    domain = "sample-store-c.com"
    data = {
        "rdap": {domain: load_rdap("rdap_sample-store-c.com.json")},
        "tls": {domain: _ok_tls(domain)},
        "crtsh": {domain: _old_crtsh("2014-08-01T00:00:00")},
        **_good_email(domain),
    }
    result = make_gate(data, tmp_path).evaluate(domain)
    line = result.compact_line()
    assert line.startswith("sample-store-c.com\tPASS\t")
    assert "age=" in line and "reasons=" in line
    payload = dg.result_payload(result, score=True)
    assert payload["verdict"] == "PASS"
    assert payload["domain"] == "sample-store-c.com"
    assert "signals" in payload["disclaimer"]
    assert "not a determination" in payload["disclaimer"]
    assert "scam" in payload["disclaimer"]  # only as a denial
    assert payload["score"]["band"] in ("PASS", "REVIEW", "BLOCK")


def test_cli_reads_stdin_and_prints_compact(tmp_path, monkeypatch, capsys):
    # Best Buy should short-circuit with no fetcher network; still construct a gate via CLI.
    monkeypatch.setattr(
        sys,
        "stdin",
        type("S", (), {"__iter__": lambda self: iter(["bestbuy.com\n", "www.ebay.com\n"])})(),
    )
    rc = dg.main(["--cache-dir", str(tmp_path), "--as-of", "2026-11-30", "--no-optional", "--json"])
    assert rc == 0
    out = capsys.readouterr().out
    rows = json.loads(out)
    assert {r["domain"] for r in rows} == {"bestbuy.com", "ebay.com"}
    assert all(r["verdict"] == "PASS" and "allowlist" in r["reasons"] for r in rows)
    assert all("signals" in r["disclaimer"] and "not a determination" in r["disclaimer"] for r in rows)


def test_established_example_fixture_is_old_enough_to_pass_age():
    body = load_rdap("rdap_established-example-store.com.json")
    sig = dg.age_signal(dg.rdap_registration(body), NOW)
    assert sig.level == "ok"
    assert sig.detail["age_days"] > 10_000


def test_parse_doh_txt_strips_quotes_and_joins_chunks():
    payload = {
        "Status": 0,
        "Answer": [
            {"name": "ex.com", "type": 16, "data": '"v=spf1 include:x -all"'},
            {"name": "ex.com", "type": 16, "data": '"v=spf1 " "include:y " "-all"'},
            {"name": "ex.com", "type": 1, "data": "1.2.3.4"},
        ],
    }
    recs = dg._parse_doh_answers(payload, "TXT")
    assert recs == ["v=spf1 include:x -all", "v=spf1 include:y -all"]
    assert dg._parse_doh_answers(payload, "A") == ["1.2.3.4"]


def test_spf_lookup_failure_is_unknown_not_a_flag():
    sigs = dg.email_auth_signals(
        {"records": [], "error": "URLError: timed out"},
        {"records": ["v=DMARC1; p=none"], "error": ""},
        {},
    )
    by = {s.name: s for s in sigs}
    assert by["spf"].level == "unknown"
    assert by["spf"].reason == "spf_lookup_failed"
    assert by["dmarc"].level == "ok"


def test_nxdomain_still_counts_as_spf_missing():
    sigs = dg.email_auth_signals(
        {"records": [], "error": "NXDOMAIN: The DNS query name does not exist"},
        {"records": [], "error": ""},
        {},
    )
    by = {s.name: s for s in sigs}
    assert by["spf"].reason == "spf_missing"
    assert by["dmarc"].reason == "dmarc_missing"


# --- v2.1 registration-date fallbacks ----------------------------------------

def test_registrable_keeps_centralnic_private_slds():
    assert dg.registrable("example-boots.us.com") == "example-boots.us.com"
    assert dg.registrable("www.example-beauty.us.com") == "example-beauty.us.com"
    assert dg.registrable("example-shoes.com.co") == "example-shoes.com.co"
    assert dg.registrable("https://exampleco.us.com/shop") == "exampleco.us.com"


def test_bootstrap_rdap_urls_longest_suffix_wins():
    boot = {
        "services": [
            [["com"], ["https://rdap.verisign.com/com/v1/"]],
            [["shop"], ["https://rdap.nic.shop/"]],
            [["us.com"], ["https://rdap.centralnic.com/us.com/"]],
        ]
    }
    assert dg.bootstrap_rdap_urls(boot, "example.com") == ["https://rdap.verisign.com/com/v1/"]
    assert dg.bootstrap_rdap_urls(boot, "young-example-one.shop") == ["https://rdap.nic.shop/"]
    # Longest match: us.com, not com.
    assert dg.bootstrap_rdap_urls(boot, "example-boots.us.com") == ["https://rdap.centralnic.com/us.com/"]
    assert dg.rdap_direct_url("https://rdap.nic.shop", "foo.shop") == "https://rdap.nic.shop/domain/foo.shop"


def test_parse_whois_centralnic_creation_date():
    text = """
Domain Name: example-boots.us.com
Registry Domain ID: CNIC-123
Registrar WHOIS Server: whois.centralnic.com
Creation Date: 2026-10-31T08:34:25.00Z
Updated Date: 2026-11-01T00:00:00.00Z
Registry Expiry Date: 2027-10-31T23:59:59.00Z
"""
    dates = dg.parse_whois_dates(text)
    assert dates["created"] is not None
    assert dates["created"].year == 2026 and dates["created"].month == 10 and dates["created"].day == 31
    assert dates["changed"] is not None
    assert dates["changed"].day == 1


def test_parse_whois_denic_changed_only_is_not_creation():
    text = """
Domain: sample-shop.de
Nserver: ns1.example.net
Status: connect
Changed: 2026-05-15T14:22:11+02:00
"""
    dates = dg.parse_whois_dates(text)
    assert dates["created"] is None
    assert dates["changed"] is not None
    assert dates["changed"].month == 5 and dates["changed"].day == 15


def test_parse_whois_dd_mon_yyyy():
    text = "Registered on: 17-Jul-2026\nCreated: 17-Jul-2026 07:04:52 UTC\n"
    dates = dg.parse_whois_dates(text)
    assert dates["created"] is not None
    assert dates["created"].date().isoformat() == "2026-07-17"


def test_shop_rdap_uncached_retry_recovers_registration(tmp_path):
    domain = "young-example-one.shop"
    retry_body = {
        "objectClassName": "domain",
        "ldhName": domain,
        "events": [{"eventAction": "registration", "eventDate": "2026-07-23T11:47:45Z"}],
    }
    data = {
        "rdap": {
            domain: {"url": "https://rdap.org/domain/" + domain, "http_status": 404, "error": "HTTP Error 404", "body": None},
            domain + "__retry": retry_body,
        },
        "tls": {domain: _ok_tls(domain)},
        "crtsh": {domain: _new_crtsh("2026-07-24T00:00:00")},
        **_good_email(domain),
    }
    result = make_gate(data, tmp_path).evaluate(domain)
    assert result.age_days is not None
    assert 120 < result.age_days < 140
    assert result.info.get("age_source") in ("rdap", "rdap_direct") or (
        next(s for s in result.signals if s["name"] == "age")["detail"]["age_source"] == "rdap"
    )
    assert next(s for s in result.signals if s["name"] == "age")["detail"]["age_is_proxy"] is False
    assert result.registered is not None


def test_direct_tld_rdap_used_when_rdap_org_404s(tmp_path):
    domain = "young-example-two.shop"
    data = {
        "rdap": {
            domain: {"url": "https://rdap.org/domain/" + domain, "http_status": 404, "error": "404", "body": None},
        },
        "rdap_bootstrap": {
            "dns.json": {
                "http_status": 200,
                "error": "",
                "body": {"services": [[["shop"], ["https://rdap.nic.shop/"]]]},
            }
        },
        "rdap_direct": {
            domain + "|https://rdap.nic.shop/": {
                "http_status": 200,
                "error": "",
                "body": {
                    "objectClassName": "domain",
                    "ldhName": domain,
                    "events": [{"eventAction": "registration", "eventDate": "2026-07-23T11:47:45.0Z"}],
                },
            }
        },
        "tls": {domain: _ok_tls(domain)},
        "crtsh": {domain: _new_crtsh("2026-07-24T00:00:00")},
        **_good_email(domain),
    }
    result = make_gate(data, tmp_path).evaluate(domain)
    age = next(s for s in result.signals if s["name"] == "age")
    assert age["detail"]["age_source"] == "rdap_direct"
    assert age["detail"]["age_is_proxy"] is False
    assert result.registered.startswith("2026-07-23")
    assert result.age_days and result.age_days > 100


def test_whois_fallback_for_us_com(tmp_path):
    domain = "example-boots.us.com"
    data = {
        "rdap": {
            domain: {"url": "https://rdap.org/domain/" + domain, "http_status": 404, "error": "404", "body": None},
        },
        "whois": {
            domain: {
                "domain": domain,
                "server": "whois.centralnic.com",
                "text": "Creation Date: 2026-10-31T08:34:25.00Z\n",
                "error": "",
                "created": "2026-10-31T08:34:25+00:00",
                "changed": None,
            }
        },
        "tls": {domain: _ok_tls(domain)},
        "crtsh": {domain: _new_crtsh("2026-10-31T08:34:25")},
        "txt": {
            domain: {"records": ["v=spf1 include:_spf.mx.cloudflare.net ~all"], "error": ""},
            f"_dmarc.{domain}": {"records": [], "error": ""},
        },
    }
    result = make_gate(data, tmp_path).evaluate(domain)
    age = next(s for s in result.signals if s["name"] == "age")
    assert age["detail"]["age_source"] == "whois"
    assert age["detail"]["age_is_proxy"] is False
    assert result.registered.startswith("2026-10-31")
    # first cert equals registration; must NOT flag as "near registration" wait,
    # they are the same day so lag is 0 and the domain is under 1 year — this
    # WOULD flag if we passed the WHOIS date to first_cert_signal. That is
    # correct for a real registration (cert issued the same day). Keep that.
    assert result.age_days is not None
    assert 29 < result.age_days < 32


def test_denic_changed_only_falls_through_to_cert_proxy(tmp_path):
    domain = "sample-shop.de"
    data = {
        "rdap": {
            domain: {"url": "https://rdap.org/domain/" + domain, "http_status": 404, "error": "404", "body": None},
        },
        "whois": {
            domain: {
                "domain": domain,
                "server": "whois.denic.de",
                "text": "Domain: sample-shop.de\nChanged: 2026-05-15T14:22:11+02:00\n",
                "error": "",
                "created": None,
                "changed": "2026-05-15T12:22:11+00:00",
            }
        },
        "tls": {domain: _ok_tls(domain)},
        "crtsh": {domain: _old_crtsh("2024-01-15T00:00:00")},
        **_good_email(domain),
    }
    result = make_gate(data, tmp_path).evaluate(domain)
    age = next(s for s in result.signals if s["name"] == "age")
    assert age["detail"]["age_is_proxy"] is True
    assert age["detail"]["age_source"] == "crtsh_proxy"
    assert age["detail"]["registered"] is None
    assert result.registered is None
    assert result.age_days and result.age_days > 365
    assert age["reason"] == "age_proxy_over_1y"
    assert result.info.get("whois_changed")


def test_live_cert_proxy_when_crtsh_fails(tmp_path):
    domain = "young-example-four.shop"
    data = {
        "rdap": {
            domain: {"url": "https://rdap.org/domain/" + domain, "http_status": 404, "error": "404", "body": None},
        },
        "rdap_bootstrap": {
            "dns.json": {"http_status": 200, "error": "", "body": {"services": [[["shop"], ["https://rdap.nic.shop/"]]]}}
        },
        "rdap_direct": {
            domain + "|https://rdap.nic.shop/": {"http_status": 404, "error": "404", "body": None},
        },
        "tls": {
            domain: {
                "host": domain,
                "port": 443,
                "ok": True,
                "error": "",
                "not_before": "Jul 23 11:47:45 2026 GMT",
                "not_after": "Oct 21 11:47:44 2026 GMT",
                "subject": domain,
                "issuer": "YE1",
            }
        },
        "crtsh": {domain: {"http_status": 502, "error": "502", "body": None}},
        **_good_email(domain),
    }
    result = make_gate(data, tmp_path).evaluate(domain)
    age = next(s for s in result.signals if s["name"] == "age")
    assert age["detail"]["age_is_proxy"] is True
    assert age["detail"]["age_source"] == "live_cert_proxy"
    assert result.registered is None
    # A live certificate's issue date is a renewal, not an age: age stays unknown.
    assert result.age_days is None
    assert age["reason"] == "age_unverified"
    assert age["detail"]["age_proxy_date"].startswith("2026-07-23")
    # Proxy date must not be used as the registration for first-cert lag.
    first = next(s for s in result.signals if s["name"] == "ssl_first_cert")
    assert first["reason"] != "first_cert_within_7d_of_registration"


def test_cert_proxy_does_not_flag_first_cert_near_itself(tmp_path):
    domain = "young-example-three.shop"
    data = {
        "rdap": {domain: {"http_status": 404, "error": "404", "body": None}},
        "tls": {domain: _ok_tls(domain)},
        "crtsh": {domain: _new_crtsh("2026-07-20T00:00:00")},
        **_good_email(domain),
    }
    result = make_gate(data, tmp_path).evaluate(domain)
    age = next(s for s in result.signals if s["name"] == "age")
    assert age["detail"]["age_is_proxy"] is True
    assert age["detail"]["age_source"] == "crtsh_proxy"
    first = next(s for s in result.signals if s["name"] == "ssl_first_cert")
    assert first["reason"] in ("first_cert_not_near_new_registration", "first_cert_no_reg_date", "first_cert_unknown")
    # If we had treated the proxy as a registration, lag would be 0 and this
    # would be first_cert_within_7d_of_registration.
    assert first["reason"] != "first_cert_within_7d_of_registration"


def test_age_signal_proxy_reasons_are_distinct():
    now = NOW
    from datetime import timedelta
    recent = now - timedelta(days=20)
    sig = dg.age_signal(recent, now, source="crtsh_proxy", is_proxy=True)
    assert sig.reason == "age_proxy_under_60d"
    assert sig.level == "skip"
    assert sig.detail["registered"] is None
    assert sig.detail["age_proxy_date"]
    assert sig.detail["age_is_proxy"] is True
    real = dg.age_signal(recent, now)
    assert real.reason == "age_under_60d"
    assert real.detail["registered"]


def test_centralnic_https_rdap_for_us_com(tmp_path):
    domain = "example-beauty.us.com"
    data = {
        "rdap": {domain: {"http_status": 404, "error": "404", "body": None}},
        "rdap_direct": {
            domain + "|https://rdap.centralnic.com/us.com/": {
                "http_status": 200,
                "error": "",
                "body": {
                    "objectClassName": "domain",
                    "ldhName": domain,
                    "events": [{"eventAction": "registration", "eventDate": "2026-10-31T09:26:22.0Z"}],
                },
            }
        },
        "tls": {domain: _ok_tls(domain)},
        "crtsh": {domain: _new_crtsh("2026-10-31T09:26:22")},
        **_good_email(domain),
    }
    result = make_gate(data, tmp_path).evaluate(domain)
    age = next(s for s in result.signals if s["name"] == "age")
    assert age["detail"]["age_source"] == "rdap_direct"
    assert age["detail"]["age_is_proxy"] is False
    assert result.registered.startswith("2026-10-31")


def test_direct_rdap_retries_429_then_recovers(tmp_path):
    """A transient 429 on the TLD server is retried and can recover the date."""
    domain = "freshshop.shop"
    data = {
        "rdap": {
            domain: {"url": "https://rdap.org/domain/" + domain, "http_status": 404, "error": "404", "body": None},
        },
        "rdap_bootstrap": {
            "dns.json": {
                "http_status": 200,
                "error": "",
                "body": {"services": [[["shop"], ["https://rdap.gmoregistry.net/rdap/"]]]},
            }
        },
        "rdap_direct": {
            domain + "|https://rdap.gmoregistry.net/rdap/": {
                "http_status": 429,
                "error": "rate limited",
                "body": None,
            },
            domain + "|https://rdap.gmoregistry.net/rdap/__retry": {
                "http_status": 200,
                "error": "",
                "body": {
                    "objectClassName": "domain",
                    "ldhName": domain,
                    "events": [{"eventAction": "registration", "eventDate": "2026-11-01T00:00:00Z"}],
                },
            },
        },
        "tls": {domain: _ok_tls(domain)},
        "crtsh": {domain: _new_crtsh("2026-11-02T00:00:00")},
        **_good_email(domain),
    }
    gate = make_gate(data, tmp_path)
    # Exercise the retry loop with zero sleeps so the suite stays offline/fast.
    gate.fetcher.rdap_direct_retry_delays = (0, 0)
    result = gate.evaluate(domain)
    age = next(s for s in result.signals if s["name"] == "age")
    assert age["detail"]["age_source"] == "rdap_direct"
    assert age["detail"]["age_is_proxy"] is False
    assert result.registered.startswith("2026-11-01")
    assert result.age_days is not None and 29 < result.age_days < 30


def test_registration_cache_second_lookup_skips_network(tmp_path):
    """A resolved date is cached by domain and a second evaluate does not
    re-query WHOIS, direct registry RDAP, or the certificate-proxy sources."""
    domain = "cachedshop.shop"
    data = {
        "rdap": {
            domain: {"url": "https://rdap.org/domain/" + domain, "http_status": 404, "error": "404", "body": None},
        },
        "rdap_bootstrap": {
            "dns.json": {
                "http_status": 200,
                "error": "",
                "body": {"services": [[["shop"], ["https://rdap.gmoregistry.net/rdap/"]]]},
            }
        },
        "rdap_direct": {
            domain + "|https://rdap.gmoregistry.net/rdap/": {
                "http_status": 200,
                "error": "",
                "body": {
                    "objectClassName": "domain",
                    "ldhName": domain,
                    "events": [
                        {"eventAction": "registration", "eventDate": "2026-07-22T10:09:50.0Z"},
                        {"eventAction": "last changed", "eventDate": "2026-09-10T08:40:04.0Z"},
                    ],
                    "nameservers": [{"ldhName": "ns1.example.net"}],
                },
            }
        },
        "tls": {domain: _ok_tls(domain)},
        "crtsh": {domain: _new_crtsh("2026-07-24T00:00:00")},
        **_good_email(domain),
    }
    first = make_gate(data, tmp_path).evaluate(domain)
    age = next(s for s in first.signals if s["name"] == "age")
    assert age["detail"]["age_source"] == "rdap_direct"
    assert age["detail"]["age_is_proxy"] is False
    assert first.registered.startswith("2026-07-22")
    rec = dg.DiskCache(tmp_path).get("registration", domain)
    assert rec is not None
    assert rec["source"] == "rdap_direct"
    assert rec["date"].startswith("2026-07-22")
    assert rec["is_proxy"] is False
    assert rec.get("fetched_at")

    class NoNetworkFetcher(dg.Fetcher):
        def get_bytes(self, url, timeout=None):
            raise AssertionError(f"unexpected network GET {url}")

        def whois_query(self, server, query, timeout=None):
            raise AssertionError(f"unexpected whois {server} {query}")

        def lookup_rdap(self, domain, timeout=None):
            raise AssertionError(f"unexpected RDAP lookup {domain}")

        def whois_lookup(self, domain):
            raise AssertionError(f"unexpected WHOIS lookup {domain}")

        def check_tls(self, host, port=443):
            self.stats.tls_checks += 1
            return _ok_tls(host)

        def dns_txt(self, name):
            self.stats.dns_queries += 1
            return {"name": name, "records": [], "error": ""}

        def dns_a(self, name):
            self.stats.dns_queries += 1
            return {"name": name, "addresses": [], "error": ""}

        def get_json(self, kind, key, url, timeout=None, bypass_cache=False):
            if not bypass_cache:
                hit = self._cached(kind, key)
                if hit is not None:
                    return hit
            # crt.sh / other helpers may still be called; they must not
            # go to the network on a cache-warm registration-date rerun.
            if kind == "crtsh":
                return {"url": url, "http_status": 0, "error": "cache-only", "body": None}
            raise AssertionError(f"unexpected network GET {kind} {url}")

    gate2 = dg.DomainGate(
        fetcher=NoNetworkFetcher(cache=dg.DiskCache(tmp_path), timeout=1, refresh=False),
        now=NOW,
        optional=False,
    )
    second = gate2.evaluate(domain)
    assert second.info.get("reg_cache_hit") is True
    assert second.registered == first.registered
    assert second.age_days == first.age_days
    age2 = next(s for s in second.signals if s["name"] == "age")
    assert age2["detail"]["age_source"] == "rdap_direct"
    change = next(s for s in second.signals if s["name"] == "change" or s["name"] == "early_life_change" or "change" in s["name"])
    assert change["reason"] == "early_life_change_recent"
    assert gate2.stats.http_gets == 0
    assert gate2.stats.whois_queries == 0
