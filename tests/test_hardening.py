"""Hardening tests (v3). Offline; no network."""
from __future__ import annotations

import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import domain_gate as dg


# --- Fix 1: Public Suffix List based registrable(), IDN, IPs, platform hosts --

REGISTRABLE_CASES = [
    ("www.example.com", "example.com"),
    ("https://shop.example.co.uk/path?q=1", "example.co.uk"),
    ("etsy.com/shop/FooBar", "etsy.com"),
    ("HTTPS://WWW.EXAMPLE.COM:8443/x#frag", "example.com"),
    ("user:pw@evil.shop:81/", "evil.shop"),
    ("foo.myshopify.com", "foo.myshopify.com"),
    ("a.b.c.github.io", "c.github.io"),
    ("taobao.com.cn", "taobao.com.cn"),
    ("shop.example.com.cn", "example.com.cn"),
    ("example.co.kr", "example.co.kr"),
    ("www.example.com.tr", "example.com.tr"),
    ("example.com.sg", "example.com.sg"),
    ("example.com.ar", "example.com.ar"),
    ("example.com.pl", "example.com.pl"),
    ("example.org.au", "example.org.au"),
    ("example.ac.uk", "example.ac.uk"),
    ("example.ne.jp", "example.ne.jp"),
    ("example.com.hk", "example.com.hk"),
    ("example.co.id", "example.co.id"),
    ("example.com.ua", "example.com.ua"),
    ("shop.us.com", "shop.us.com"),
    ("example-shoes.com.co", "example-shoes.com.co"),
    ("bücher.de", "xn--bcher-kva.de"),
    ("xn--bcher-kva.de", "xn--bcher-kva.de"),
    ("münchen.shop", "xn--mnchen-3ya.shop"),
    ("EXAMPLE.COM.", "example.com"),
    ("a.ck", ""),          # *.ck wildcard: a.ck is itself a public suffix
    ("www.ck", "www.ck"),  # !www.ck exception rule
    ("192.168.1.1", ""),
    ("[::1]", ""),
    ("localhost", ""),
    ("co.uk", ""),
    ("github.io", ""),
    ("", ""),
    ("amazon.com.evil.shop", "evil.shop"),
    ("shop.example.com.au", "example.com.au"),
]


@pytest.mark.parametrize("raw,expected", REGISTRABLE_CASES)
def test_registrable_psl(raw, expected):
    assert dg.registrable(raw) == expected


def test_domain_kind():
    assert dg.domain_kind("example.com") == "registered"
    assert dg.domain_kind("example.com.co") == "registered"
    assert dg.domain_kind("example.us.com") == "registry_sld"
    assert dg.domain_kind("scam.myshopify.com") == "platform_subdomain"
    assert dg.domain_kind("scam.github.io") == "platform_subdomain"
    assert dg.domain_kind("co.uk") == "invalid"


def test_com_co_is_not_a_centralnic_zone():
    assert "com.co" not in dg.CENTRALNIC_SLDS
    assert "us.com" in dg.CENTRALNIC_SLDS


# --- Fix 2: allowlist (international storefronts), marketplace note, platform hosts, IDN --

def _gate():
    return dg.DomainGate(cache_dir=None, now=None, optional=False)


def test_allowlist_covers_country_storefronts_but_not_lookalikes():
    for d in ("amazon.de", "amazon.co.jp", "amazon.com.mx", "ebay.de", "walmart.ca", "costco.co.uk"):
        assert dg.is_allowlisted(d), d
    for d in ("amazon.xyz", "amazon.shop", "amazon-deals.com", "amazon.com.evil.shop", "ebay.shop"):
        assert not dg.is_allowlisted(d), d


def test_marketplace_pass_is_labelled_seller_unvetted():
    r = _gate().evaluate("https://www.etsy.com/shop/AnyShop")
    assert r.verdict == "PASS"
    assert "marketplace_seller_unvetted" in r.reasons
    assert r.info["marketplace"] is True
    assert dg.is_allowlisted("crutchfield.com")
    assert _gate().evaluate("crutchfield.com").info["marketplace"] is False


def test_platform_subdomain_is_flagged_without_lookups():
    r = _gate().evaluate("scammy-deals.myshopify.com")
    assert r.verdict == "FLAG"
    assert r.reasons == ["platform_subdomain"]
    assert r.info["platform_suffix"] == "myshopify.com"
    assert r.info["skipped_lookups"] is True


def test_public_suffix_and_ip_inputs_are_invalid():
    for bad in ("co.uk", "github.io", "10.0.0.1", "localhost", ""):
        r = _gate().evaluate(bad)
        assert r.verdict == "FLAG" and r.reasons == ["invalid_domain"], bad


def test_idn_mixed_script_signal():
    # Cyrillic 'а' inside an otherwise Latin label
    spoof = "p\u0430ypal".encode("idna").decode("ascii") + ".com"
    sigs = dg.idn_signals_for(spoof)
    assert sigs and sigs[0].reason == "idn_mixed_script"
    german = "b\u00fccher".encode("idna").decode("ascii") + ".de"
    assert dg.idn_signals_for(german)[0].reason == "idn_domain"
    assert dg.idn_signals_for("example.com") == []


# --- Fix 3: built-in rate limit, Retry-After, TTL cache, transient handling ----

import io
import json
import time
from datetime import datetime, timedelta, timezone
from email.message import Message
from urllib.error import HTTPError, URLError


class _Resp:
    def __init__(self, status: int, body: bytes):
        self.status = status
        self._body = body

    def read(self, n=-1):
        return self._body

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


def _http_error(url, code, body=b"", headers=None):
    msg = Message()
    for k, v in (headers or {}).items():
        msg[k] = v
    return HTTPError(url, code, f"HTTP {code}", msg, io.BytesIO(body))


class Net:
    """Scripted urlopen replacement plus a fake clock so tests never sleep."""

    def __init__(self, monkeypatch, handler):
        self.handler = handler
        self.calls: list[tuple[float, str]] = []
        self.t = 1000.0
        self.slept: list[float] = []
        monkeypatch.setattr(dg, "urlopen", self._urlopen)

    def _urlopen(self, req, timeout=None):
        url = req.full_url if hasattr(req, "full_url") else str(req)
        self.calls.append((self.t, url))
        out = self.handler(url, len([c for c in self.calls if c[1] == url]))
        if isinstance(out, Exception):
            raise out
        status, body = out
        return _Resp(status, body if isinstance(body, bytes) else json.dumps(body).encode())

    def fetcher(self, cache=None):
        f = dg.Fetcher(cache=cache or dg.DiskCache(None), timeout=1)
        f._clock = lambda: self.t
        def sleep(sec):
            self.slept.append(sec)
            self.t += sec
        f._sleep = sleep
        return f


RDAP_OK = {"objectClassName": "domain", "ldhName": "x.com", "events": [
    {"eventAction": "registration", "eventDate": "2010-01-01T00:00:00Z"},
    {"eventAction": "last changed", "eventDate": "2025-01-01T00:00:00Z"}]}


def test_rdap_org_never_exceeds_10_requests_per_10_seconds(monkeypatch):
    net = Net(monkeypatch, lambda url, n: (200, RDAP_OK))
    f = net.fetcher()
    for i in range(25):
        f.get_bytes(f"https://rdap.org/domain/d{i}.com")
    times = [t for t, _ in net.calls]
    assert len(times) == 25
    for i, t in enumerate(times):
        window = [x for x in times if t <= x < t + 10.0]
        assert len(window) <= 10, (i, len(window))
    assert f.throttled_seconds > 0


def test_non_rdap_hosts_are_not_throttled(monkeypatch):
    net = Net(monkeypatch, lambda url, n: (200, {}))
    f = net.fetcher()
    for i in range(5):
        f.get_bytes(f"https://dns.google/resolve?name=a{i}.com&type=TXT")
    assert net.slept == []


def test_parse_retry_after_forms():
    class H(dict):
        pass
    assert dg.parse_retry_after(H({"Retry-After": "7"})) == 7.0
    now = datetime(2026, 12, 1, 12, 0, 0, tzinfo=timezone.utc)
    assert dg.parse_retry_after(H({"Retry-After": "Tue, 01 Dec 2026 12:00:30 GMT"}), now=now) == 30.0
    assert dg.parse_retry_after(H({"Retry-After": "garbage"})) is None
    assert dg.parse_retry_after(H({})) is None
    assert dg.parse_retry_after(None) is None


def test_429_with_retry_after_waits_then_succeeds(monkeypatch):
    def handler(url, n):
        if "rdap.org" in url and n == 1:
            return _http_error(url, 429, b"{}", {"Retry-After": "5"})
        return 200, RDAP_OK
    net = Net(monkeypatch, handler)
    f = net.fetcher()
    rec = f.lookup_rdap("x.com")
    assert rec["http_status"] == 200
    assert 5.0 in net.slept
    assert dg.rdap_registration(rec["body"]).year == 2010


def test_retry_after_is_capped(monkeypatch):
    def handler(url, n):
        if "rdap.org" in url:
            return _http_error(url, 429, b"{}", {"Retry-After": "3600"})
        if "dns.json" in url:
            return 200, {"services": []}
        return _http_error(url, 404)
    net = Net(monkeypatch, handler)
    f = net.fetcher()
    f.rdap_direct_retry_delays = ()
    f.lookup_rdap("x.com")
    assert 0 < max(net.slept) <= 30.0


def test_transport_error_and_html_body_do_not_crash(monkeypatch):
    def handler(url, n):
        if "rdap.org" in url:
            return URLError("boom")
        if "dns.json" in url:
            return 200, b"<html>rate limited</html>"
        return URLError("boom")
    net = Net(monkeypatch, handler)
    f = net.fetcher()
    f.rdap_direct_retry_delays = ()
    rec = f.lookup_rdap("x.com")
    assert rec["http_status"] == 0
    assert dg.rdap_registration(rec.get("body")) is None


def test_html_200_from_rdap_is_not_a_registration(monkeypatch):
    net = Net(monkeypatch, lambda url, n: (200, b"<html>captcha</html>"))
    f = net.fetcher()
    rec = f.lookup_rdap("x.com")
    assert not dg.rdap_has_registration(rec)


def test_rdap_without_events_or_with_bad_dates():
    assert dg.rdap_registration({"events": [{"eventAction": "registration", "eventDate": "not-a-date"}]}) is None
    assert dg.rdap_registration({"events": [{"eventAction": "registration"}]}) is None
    assert dg.rdap_registration({"events": None}) is None
    assert dg.rdap_registration([]) is None


# TTL cache ------------------------------------------------------------------

def _write(cache, kind, key, rec, age_s, now):
    cache.put(kind, key, rec)
    path = cache._path(kind, key)
    import os
    t = now - age_s
    os.utime(path, (t, t))


@pytest.mark.parametrize("kind,rec,age,fresh", [
    ("rdap", {"http_status": 404, "fetched_at": None}, 1 * dg.HOUR, True),
    ("rdap", {"http_status": 404, "fetched_at": None}, 3 * dg.HOUR, False),   # stale negative
    ("rdap", {"http_status": 200, "fetched_at": None}, 6 * dg.DAY, True),
    ("rdap", {"http_status": 200, "fetched_at": None}, 8 * dg.DAY, False),
    ("rdap", {"http_status": 429, "fetched_at": None}, 1, False),           # never reuse transient
    ("rdap", {"http_status": 503, "fetched_at": None}, 1, False),
    ("crtsh", {"http_status": 502, "fetched_at": None}, 1, False),
    ("crtsh", {"http_status": 200, "fetched_at": None}, 23 * dg.HOUR, True),
    ("crtsh", {"http_status": 200, "fetched_at": None}, 25 * dg.HOUR, False),
    ("registration", {"is_proxy": True, "date": "x", "source": "crtsh_proxy"}, 13 * dg.HOUR, False),
    ("registration", {"is_proxy": True, "date": "x", "source": "crtsh_proxy"}, 1 * dg.HOUR, True),
    ("registration", {"is_proxy": False, "date": "x", "source": "rdap"}, 20 * dg.DAY, True),
    ("registration", {"is_proxy": False, "date": "x", "source": "rdap"}, 31 * dg.DAY, False),
    ("tls", {"ok": True}, 7 * dg.HOUR, False),
    ("tls", {"ok": True}, 1 * dg.HOUR, True),
    ("whois", {"created": None}, 7 * dg.HOUR, False),
    ("whois", {"created": "2000-01-01"}, 20 * dg.DAY, True),
])
def test_cache_ttl(tmp_path, kind, rec, age, fresh):
    now = time.time()
    cache = dg.DiskCache(tmp_path, clock=lambda: now)
    _write(cache, kind, "k", rec, age, now)
    f = dg.Fetcher(cache=cache)
    assert (f._cached(kind, "k") is not None) is fresh


def test_cache_uses_fetched_at_over_mtime(tmp_path):
    now = time.time()
    cache = dg.DiskCache(tmp_path, clock=lambda: now)
    old = (datetime.fromtimestamp(now, timezone.utc) - timedelta(days=9)).isoformat()
    cache.put("rdap", "k", {"http_status": 200, "fetched_at": old})  # mtime is "now"
    assert dg.Fetcher(cache=cache)._cached("rdap", "k") is None


def test_refresh_ignores_even_fresh_cache(tmp_path):
    now = time.time()
    cache = dg.DiskCache(tmp_path, clock=lambda: now)
    cache.put("rdap", "k", {"http_status": 200, "fetched_at": datetime.now(timezone.utc).isoformat()})
    assert dg.Fetcher(cache=cache, refresh=True)._cached("rdap", "k") is None
    assert dg.Fetcher(cache=cache)._cached("rdap", "k") is not None


def test_stale_404_is_refetched_so_a_newly_registered_name_is_seen(monkeypatch, tmp_path):
    state = {"registered": False}

    def handler(url, n):
        if "rdap.org" in url:
            return (200, RDAP_OK) if state["registered"] else _http_error(url, 404, b"{}")
        if "dns.json" in url:
            return 200, {"services": []}
        return _http_error(url, 404)
    net = Net(monkeypatch, handler)
    cache = dg.DiskCache(tmp_path)
    f = net.fetcher(cache)
    assert f.lookup_rdap("fresh-shop.com")["http_status"] == 404
    state["registered"] = True
    assert f.lookup_rdap("fresh-shop.com")["http_status"] == 404       # still inside the 2h window
    import os
    for p in tmp_path.rglob("fresh-shop.com*.json"):
        t = time.time() - 3 * dg.HOUR
        os.utime(p, (t, t))
        rec = json.loads(p.read_text())
        rec["fetched_at"] = (datetime.now(timezone.utc) - timedelta(hours=3)).isoformat()
        p.write_text(json.dumps(rec))
    assert f.lookup_rdap("fresh-shop.com")["http_status"] == 200      # stale negative dropped


# --- Fix 4: WHOIS fallback for no-RDAP ccTLDs, .au withheld dates, .com.co, .us ----

import socket
import threading

sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_domain_gate import NOW, FakeFetcher, _good_email, _old_crtsh, _ok_tls, make_gate  # noqa: E402


class WhoisServer:
    """Real TCP server speaking just enough port-43 for whois_query()."""

    def __init__(self, reply: bytes = b"", hang: bool = False, drop: bool = False):
        self.reply, self.hang, self.drop = reply, hang, drop
        self.queries: list[str] = []
        self.sock = socket.socket()
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(5)
        self.port = self.sock.getsockname()[1]
        self._t = threading.Thread(target=self._serve, daemon=True)
        self._t.start()

    def _serve(self):
        while True:
            try:
                conn, _ = self.sock.accept()
            except OSError:
                return
            try:
                data = conn.recv(1024)
                self.queries.append(data.decode().strip())
                if self.hang:
                    time.sleep(3)
                elif not self.drop:
                    conn.sendall(self.reply)
            finally:
                conn.close()

    def close(self):
        self.sock.close()


def test_whois_query_over_real_socket_and_created_parse():
    srv = WhoisServer(b"Domain Name: SHOP.EXAMPLE\r\nCreation Date: 2021-05-04T10:11:12Z\r\nUpdated Date: 2026-01-02T00:00:00Z\r\n")
    try:
        f = dg.Fetcher(cache=dg.DiskCache(None), timeout=3)
        text, err = f.whois_query(f"127.0.0.1:{srv.port}", "shop.example", timeout=3)
        assert err == "" and "Creation Date" in text
        assert srv.queries == ["shop.example"]
        d = dg.parse_whois_dates(text)
        assert d["created"].year == 2021 and d["changed"].year == 2026
    finally:
        srv.close()


def test_whois_timeout_and_dropped_connection_are_errors_not_crashes():
    hang = WhoisServer(hang=True)
    drop = WhoisServer(drop=True)
    try:
        f = dg.Fetcher(cache=dg.DiskCache(None), timeout=1)
        t0 = time.time()
        text, err = f.whois_query(f"127.0.0.1:{hang.port}", "x.example", timeout=0.5)
        assert text == "" and "timed out" in err and time.time() - t0 < 2.5
        text, err = f.whois_query(f"127.0.0.1:{drop.port}", "x.example", timeout=0.5)
        assert text == ""
    finally:
        hang.close(); drop.close()


def test_whois_breaker_opens_after_repeated_failures_and_is_not_cached(monkeypatch, tmp_path):
    f = dg.Fetcher(cache=dg.DiskCache(tmp_path), timeout=1)
    calls = []
    monkeypatch.setattr(f, "whois_query", lambda server, q, timeout=None: (calls.append(server), ("", "timeout"))[1])
    for _ in range(5):
        rec = f.whois_lookup("shop.jp")
    assert rec["error"] == "whois-server-circuit-open"
    assert len(calls) == dg.Fetcher.WHOIS_BREAKER_FAILS
    assert not list(tmp_path.rglob("shop.jp.json"))  # failures are never cached


def test_whois_query_formats_per_registry():
    assert dg.Fetcher.whois_query_for("whois.jprs.jp", "x.co.jp") == "x.co.jp/e"
    assert dg.Fetcher.whois_query_for("whois.denic.de", "x.de") == "-T dn,ace x.de"
    assert dg.Fetcher.whois_query_for("whois.nic.it", "x.it") == "x.it"


WHOIS_SAMPLES = {
    "jprs": ("[Domain Name]                   EXAMPLE.CO.JP\n[Created on]                    2001/03/22\n"
             "[Expires on]                    2027/03/31\n[Last Updated]                  2026/04/01 01:05:03 (JST)\n", 2001),
    "cnnic": ("Domain Name: example.cn\nRegistration Time: 2003-03-17 12:20:05\nExpiration Time: 2027-03-17 12:20:05\n", 2003),
    "tcinet": ("domain:        EXAMPLE.RU\ncreated:       2004-04-12T16:00:02Z\npaid-till:     2027-04-12T16:00:02Z\n", 2004),
    "nicit": ("Domain:             example.it\nStatus:             ok\nCreated:            1999-06-24 00:00:00\nLast Update:        2026-01-01 00:00:00\n", 1999),
    "nicmx": ("Domain Name:       example.mx\nCreated On:        2005-07-27\nExpiration Date:   2027-07-27\n", 2005),
    "dotco": ("Domain Name: EXAMPLE.CO\nCreation Date: 2010-07-20T00:00:00Z\n", 2010),
    "nicch": ("Domain name:\nexample.ch\nFirst registration date:\n2001-02-03\n", None),
    "denic_old": ("Domain: example.de\nNserver: ns1.example.net\nStatus: connect\nChanged: 2026-02-18T08:31:59+01:00\n", None),
}


@pytest.mark.parametrize("name", [k for k, v in WHOIS_SAMPLES.items() if v[1]])
def test_parse_whois_created_for_registry_formats(name):
    text, year = WHOIS_SAMPLES[name]
    got = dg.parse_whois_dates(text)["created"]
    assert got is not None and got.year == year


def test_denic_changed_is_never_a_creation_date():
    d = dg.parse_whois_dates(WHOIS_SAMPLES["denic_old"][0])
    assert d["created"] is None and d["changed"] is not None


def test_whois_server_selection():
    assert dg.whois_server_for("shop.jp") == "whois.jprs.jp"
    assert dg.whois_server_for("shop.co.jp") == "whois.jprs.jp"
    assert dg.whois_server_for("shop.com.cn") == "whois.cnnic.cn"
    assert dg.whois_server_for("tienda.com.mx") == "whois.mx"
    assert dg.whois_server_for("foo.us.com") == "whois.centralnic.com"
    assert dg.whois_server_for("foo.com.co") == "whois.registry.co"   # not CentralNic
    assert dg.whois_server_for("foo.com") is None
    assert dg.whois_server_for("foo.co.uk") is None


def _jp_gate(whois_created, tld="jp", name="tokyo-shop"):
    domain = f"{name}.{tld}"
    data = {
        "rdap": {domain: {"url": "", "http_status": 404, "error": "HTTP Error 404", "body": None}},
        "tls": {"default": {"host": domain, "ok": True, "error": "", "not_before": "Jan  1 00:00:00 2024 GMT",
                            "not_after": "Jan  1 00:00:00 2028 GMT"}},
        "crtsh": {domain: _old_crtsh("2003-01-01T00:00:00")},
        "whois": {domain: {"domain": domain, "server": "whois.jprs.jp", "text": "x", "error": "",
                           "created": whois_created, "changed": None}},
        **_good_email(domain),
    }
    return make_gate(data), domain


def test_no_rdap_cctld_uses_whois_creation_date():
    gate, d = _jp_gate("2025-12-30T00:00:00+00:00")
    r = gate.evaluate(d)
    assert r.info["age_source"] == "whois"
    assert r.verdict in ("PASS", "FLAG") and r.age_days and r.age_days > 300
    gate, d = _jp_gate("2026-11-20T00:00:00+00:00")
    assert gate.evaluate(d).verdict == "SKIP"


def test_no_rdap_cctld_with_empty_whois_is_unknown_not_penalized():
    data = {
        "rdap": {"default": {"url": "", "http_status": 404, "error": "HTTP Error 404", "body": None}},
        "crtsh": {"default": {"http_status": 502, "error": "bad gateway", "body": None}},
        "tls": {"default": {"host": "x", "ok": False, "error": "timeout: x"}},
        "whois": {"default": {"domain": "x", "server": "whois.jprs.jp", "text": "", "error": "timeout", "created": None, "changed": None}},
        **_good_email("tokyo-shop.jp"),
    }
    # Without a proxy: age is "unknown by TLD", which must not flag by itself.
    sig = dg.age_signal(None, NOW, unavailable=True)
    assert sig.level == "unknown" and sig.reason == "age_unavailable_tld"
    assert dg.age_signal(None, NOW).level == "flag"          # .com stays a flag
    gate = make_gate(data)
    r = gate.evaluate("tokyo-shop.jp")
    assert "age_unverified" not in r.reasons
    assert r.info["age_unavailable_reason"] == "tld_has_no_rdap"


def test_com_without_date_still_flags_but_au_without_date_does_not():
    base = {
        "crtsh": {"default": {"http_status": 502, "error": "bad gateway", "body": None}},
        "tls": {"default": {"host": "x", "ok": False, "error": "timeout: x"}},
        **_good_email("shop.com"),
    }
    com = make_gate({**base, "rdap": {"default": {"url": "", "http_status": 404, "error": "404", "body": None}}})
    assert "age_unverified" in com.evaluate("shop.com").reasons
    au_body = {"objectClassName": "domain", "ldhName": "shop.com.au",
               "events": [{"eventAction": "last changed", "eventDate": "2026-09-26T20:07:48.804Z"}]}
    au = make_gate({**base, "rdap": {"default": {"url": "", "http_status": 200, "error": "", "body": au_body}},
                    **_good_email("shop.com.au")})
    r = au.evaluate("shop.com.au")
    assert "age_unverified" not in r.reasons
    assert r.info["age_unavailable_reason"] == "date_withheld_by_registry"


def test_au_never_queries_whois():
    assert dg.date_withheld("woolworths.com.au")
    assert dg.whois_server_for("woolworths.com.au") is None


def test_us_uses_nic_us_rdap_override(monkeypatch):
    seen = []

    def handler(url, n):
        seen.append(url)
        if "rdap.org" in url:
            return _http_error(url, 404, b"{}")
        if "dns.json" in url:
            return 200, {"services": []}
        if url.startswith("https://rdap.nic.us/domain/"):
            return 200, {"objectClassName": "domain", "ldhName": "shop.us",
                         "events": [{"eventAction": "registration", "eventDate": "2002-04-18T19:23:51Z"}]}
        return _http_error(url, 404)
    net = Net(monkeypatch, handler)
    f = net.fetcher()
    rec = f.lookup_rdap("shop.us")
    assert rec["rdap_source"] == "rdap_direct"
    assert dg.rdap_registration(rec["body"]).year == 2002


def test_com_co_is_queried_via_rdap_org_then_dotco_whois_not_centralnic(monkeypatch):
    seen = []

    def handler(url, n):
        seen.append(url)
        if "dns.json" in url:
            return 200, {"services": []}
        return _http_error(url, 404, b"{}")
    net = Net(monkeypatch, handler)
    f = net.fetcher()
    f.lookup_rdap("shop.com.co")
    assert not any("rdap.centralnic.com" in u for u in seen)


# --- Fix 5/6: redirects and the weighted score ---------------------------------

from http.server import BaseHTTPRequestHandler, HTTPServer


class _Redirector(BaseHTTPRequestHandler):
    routes: dict = {}

    def do_GET(self):  # noqa: N802
        status, loc = self.routes.get(self.path, (200, None))
        self.send_response(status)
        if loc:
            self.send_header("Location", loc)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def log_message(self, *a):
        pass


def _serve(routes):
    handler = type("H", (_Redirector,), {"routes": routes})
    srv = HTTPServer(("127.0.0.1", 0), handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


def test_check_redirect_follows_chain_and_stops_on_loops():
    srv = _serve({"/": (301, "/a"), "/a": (302, "/b"), "/b": (200, None), "/loop": (302, "/loop")})
    base = f"http://127.0.0.1:{srv.server_port}"
    try:
        f = dg.Fetcher(cache=dg.DiskCache(None), timeout=3)
        f.allow_private_redirects = True  # the fake storefront lives on 127.0.0.1
        rec = f.check_redirect("x.example", start_url=base + "/")
        assert [h["status"] for h in rec["chain"]] == [301, 302, 200]
        loop = f.check_redirect("y.example", start_url=base + "/loop")
        assert len(loop["chain"]) == 6   # max_hops + 1, then gives up
    finally:
        srv.shutdown()


def test_check_redirect_connection_error_is_recorded():
    f = dg.Fetcher(cache=dg.DiskCache(None), timeout=1)
    rec = f.check_redirect("z.example", start_url="http://127.0.0.1:1/")
    assert rec["error"] and rec["chain"] == []


class _RedirFetcher(FakeFetcher):
    def __init__(self, data, redirects):
        super().__init__(data)
        self._redirects = redirects

    def check_redirect(self, domain, max_hops=5, start_url=None):
        final = self._redirects.get(domain, domain)
        return {"domain": domain, "chain": [{"url": f"https://{domain}/", "status": 301}], "final_host": final,
                "final_domain": dg.registrable(final) or final, "error": ""}


def _old_rdap(domain, year="2010-01-01"):
    return {"rdap": {domain: {"url": "", "http_status": 200, "error": "", "body": {
        "objectClassName": "domain", "ldhName": domain,
        "events": [{"eventAction": "registration", "eventDate": f"{year}T00:00:00Z"}]}}}}


def _redir_gate(domain, redirects, target_year="2010-01-01"):
    data = {**_old_rdap(domain), **_good_email(domain), "crtsh": {"default": _old_crtsh()}}
    for tgt in redirects.values():
        t = dg.registrable(tgt)
        data["rdap"].update(_old_rdap(t, target_year)["rdap"])
    f = _RedirFetcher(data, redirects)
    return dg.DomainGate(fetcher=f, now=NOW, optional=False, redirects=True)


def test_redirect_same_registrable_domain_is_ignored():
    r = _redir_gate("shop.com", {"shop.com": "www.shop.com"}).evaluate("shop.com")
    assert not any(x["name"] == "redirect" for x in r.signals)


def test_redirect_to_known_retailer_is_ok():
    r = _redir_gate("brand.com", {"brand.com": "www.amazon.com"}).evaluate("brand.com")
    sig = [x for x in r.signals if x["name"] == "redirect"]
    assert sig and sig[0]["reason"] == "redirect_to_known_retailer" and sig[0]["level"] == "ok"


def test_redirect_offsite_flags_and_new_target_is_called_out():
    r = _redir_gate("old-brand.com", {"old-brand.com": "other-store.shop"}).evaluate("old-brand.com")
    reasons = [x["reason"] for x in r.signals if x["name"] == "redirect"]
    assert reasons == ["redirect_offsite"] and r.verdict == "FLAG"
    r2 = _redir_gate("old-brand.com", {"old-brand.com": "other-store.shop"}, target_year="2026-11-15").evaluate("old-brand.com")
    assert "redirect_target_new_domain" in [x["reason"] for x in r2.signals if x["name"] == "redirect"]
    assert r2.info["redirect_target_verdict"] == "SKIP"


def test_redirect_check_is_off_by_default(tmp_path):
    f = _RedirFetcher({**_old_rdap("shop.com"), **_good_email("shop.com"), "crtsh": {"default": _old_crtsh()}}, {"shop.com": "x.shop"})
    r = dg.DomainGate(fetcher=f, now=NOW, optional=False).evaluate("shop.com")
    assert not any(x["name"] == "redirect" for x in r.signals)


# score ------------------------------------------------------------------------

def _res(signals, age=None, registered=None):
    return dg.GateResult(domain="x.com", verdict="FLAG", reasons=[], age_days=age, registered=registered,
                         registrar="", nameservers=[], signals=signals, info={})


def S(name, level, reason, detail=None):
    return {"name": name, "level": level, "reason": reason, "detail": detail or {}}


def test_score_dead_site_artifact_is_53_and_can_be_excluded():
    # a certificate that is present but wrong is a live site with a bad cert: full weight, stays "live"
    res = _res([S("age", "flag", "age_unverified"), S("ssl_live", "flag", "ssl_invalid",
                {"ok": False, "error": "invalid: certificate verify failed"}),
                S("spf", "flag", "spf_missing"), S("dmarc", "flag", "dmarc_missing")])
    sc = dg.score_result(res)
    assert sc["score"] == 15 + 25 + 8 + 5 == 53
    assert sc["band"] == "BLOCK"
    assert sc["live_status"] == "live_bad_tls" and sc["score_excluding_dead_ssl"] == 53
    # no handshake at all is unreachable (dead host or filtered network): lower weight, and excludable
    dead = _res([S("age", "flag", "age_unverified"), S("ssl_live", "flag", "ssl_unreachable",
                 {"ok": False, "error": "timeout: timed out"})])
    sc = dg.score_result(dead)
    assert sc["score"] == 15 + 15
    assert sc["live_status"] == "dead" and sc["score_excluding_dead_ssl"] == sc["score"] - 15


@pytest.mark.parametrize("err", [
    "SSLEOFError: [SSL: UNEXPECTED_EOF_WHILE_READING] EOF occurred in violation of protocol",
    "ConnectionResetError: [Errno 104] Connection reset by peer",
    "TimeoutError: timed out",
    "ConnectionRefusedError: [Errno 111] Connection refused",
    "gaierror: [Errno -2] Name or service not known",
])
def test_handshake_that_never_completes_is_unreachable_not_bad_cert(err):
    sig = dg.ssl_live_signal({"ok": False, "error": err}, NOW, 4000.0)
    assert sig.reason == "ssl_unreachable"
    assert dg.live_status([{"name": "ssl_live", "reason": sig.reason, "detail": {"ok": False, "error": err}}]) == "dead"


def test_real_certificate_errors_stay_bad_cert():
    sig = dg.ssl_live_signal({"ok": False, "error": "invalid: [SSL: CERTIFICATE_VERIFY_FAILED] Hostname mismatch"}, NOW, 4000.0)
    assert sig.reason == "ssl_invalid"


def test_eof_on_apex_falls_back_to_www(tmp_path):
    d = "oldshop.com"
    data = {**_old_rdap(d, "2005-01-01"), **_good_email(d),
            "tls": {d: {"host": d, "port": 443, "ok": False, "error": "SSLEOFError: EOF occurred", "not_before": "", "not_after": ""},
                    "www." + d: _ok_tls("www." + d)},
            "crtsh": {"default": _old_crtsh()}}
    r = dg.DomainGate(fetcher=FakeFetcher(data), now=NOW, optional=False).evaluate(d)
    assert [s for s in r.signals if s["name"] == "ssl_live"][0]["reason"] == "ssl_valid"


def test_live_certificate_age_never_triggers_skip():
    sig = dg.age_signal(NOW - timedelta(days=5), NOW, source="live_cert_proxy", is_proxy=True)
    assert sig.level == "flag" and sig.reason == "age_unverified" and sig.detail["age_days"] is None
    # whereas a CT-log first issuance is a genuine lower bound on age and still counts
    sig = dg.age_signal(NOW - timedelta(days=5), NOW, source="crtsh_proxy", is_proxy=True)
    assert sig.level == "skip"


# --- throttle: sleeping for one host must not stall others; Retry-After: 0 is not a licence

def test_throttle_does_not_hold_lock_while_sleeping(monkeypatch):
    f = dg.Fetcher(cache=dg.DiskCache(None), timeout=1)
    f._last_request["rdap.org"] = f._clock()
    held = []
    def probe_sleep(sec):
        got = f._throttle_lock.acquire(blocking=False)
        held.append(got)
        if got:
            f._throttle_lock.release()
    f._sleep = probe_sleep
    f._throttle("https://rdap.org/domain/x.com")
    assert held == [True]


def test_retry_after_zero_on_429_still_backs_off(monkeypatch):
    calls = {"n": 0}
    def handler(url, n):
        calls["n"] += 1
        if url.startswith("https://rdap.nic.shop/"):
            return (429, {}) if n < 2 else (200, RDAP_OK)
        return 404, {}
    net = Net(monkeypatch, handler)
    f = net.fetcher()
    f.rdap_direct_retry_delays = (4.0,)
    rec = f._rdap_direct_get("zero.shop", "https://rdap.nic.shop/")
    assert rec["http_status"] == 200
    assert 4.0 in net.slept   # our backoff, not zero


def test_score_unavailable_age_is_free_but_unverified_is_not():
    free = dg.score_result(_res([S("age", "unknown", "age_unavailable_tld")]))
    assert free["score"] == 0
    paid = dg.score_result(_res([S("age", "flag", "age_unverified")]))
    assert paid["score"] == 15


@pytest.mark.parametrize("age,pts", [(5, 40), (29.9, 40), (30, 30), (59, 30), (60, 20), (179, 20), (180, 12), (364, 12), (365, 0), (4000, 0)])
def test_age_points_bands(age, pts):
    assert dg.age_points(age) == pts


@pytest.mark.parametrize("score,band", [(0, "PASS"), (24, "PASS"), (25, "REVIEW"), (49, "REVIEW"), (50, "BLOCK"), (130, "BLOCK")])
def test_score_bands(score, band):
    assert dg.score_band(score) == band


def test_score_allowlisted_is_zero_and_platform_is_review():
    r = make_gate({"rdap": {}}).evaluate("www.etsy.com")
    assert dg.score_result(r)["score"] == 0
    p = make_gate({"rdap": {}}).evaluate("scam.myshopify.com")
    sc = dg.score_result(p)
    assert sc["score"] == 25 and sc["band"] == "REVIEW"


# --- crt.sh is skipped for established domains, used for young / undated ones --

class _CountingFetcher(FakeFetcher):
    def __init__(self, data):
        super().__init__(data)
        self.kinds = []

    def get_json(self, kind, key, url, timeout=None, bypass_cache=False):
        self.kinds.append(kind)
        return super().get_json(kind, key, url, timeout=timeout, bypass_cache=bypass_cache)


def test_crtsh_not_queried_for_established_registration():
    d = "oldshop.com"
    f = _CountingFetcher({**_old_rdap(d, "2005-01-01"), **_good_email(d), "crtsh": {"default": _old_crtsh()}})
    r = dg.DomainGate(fetcher=f, now=NOW, optional=False).evaluate(d)
    assert "crtsh" not in f.kinds
    assert r.verdict in ("PASS", "FLAG")


def test_crtsh_queried_for_young_or_undated_domains():
    d = "newshop.com"
    f = _CountingFetcher({**_old_rdap(d, "2026-06-01"), **_good_email(d), "crtsh": {"default": _old_crtsh("2026-06-02T00:00:00")}})
    dg.DomainGate(fetcher=f, now=NOW, optional=False).evaluate(d)
    assert "crtsh" in f.kinds
    f2 = _CountingFetcher({"rdap": {"default": {"url": "", "http_status": 404, "error": "404", "body": None}},
                           **_good_email(d), "crtsh": {"default": _old_crtsh("2025-01-01T00:00:00")}})
    r = dg.DomainGate(fetcher=f2, now=NOW, optional=False).evaluate(d)
    assert "crtsh" in f2.kinds and r.info["age_source"] == "crtsh_proxy"


def test_unpinned_gate_reads_the_clock_each_time(monkeypatch):
    """A long-lived gate (MCP server) must not age domains from its start time."""
    from datetime import datetime, timedelta, timezone
    gate = dg.DomainGate(fetcher=FakeFetcher({}), optional=False)
    t1 = datetime(2026, 1, 1, tzinfo=timezone.utc)
    t2 = datetime(2026, 6, 1, tzinfo=timezone.utc)
    monkeypatch.setattr(dg, "utcnow", lambda now=None: now if now is not None else t1)
    assert gate.now == t1
    monkeypatch.setattr(dg, "utcnow", lambda now=None: now if now is not None else t2)
    assert gate.now == t2


def test_pinned_gate_keeps_its_date():
    from datetime import datetime, timezone
    pin = datetime(2026, 3, 3, tzinfo=timezone.utc)
    gate = dg.DomainGate(fetcher=FakeFetcher({}), optional=False, now=pin)
    assert gate.now == pin


# --- SSRF guard: a storefront must not steer the checker at internal addresses --

@pytest.mark.parametrize("url,ok", [
    ("https://shop.example.com/x", True),
    ("http://shop.example.com:80/x", True),
    ("http://169.254.169.254/latest/meta-data/", False),
    ("http://127.0.0.1/", False),
    ("http://[::1]/", False),
    ("http://10.0.0.5/", False),
    ("http://192.168.1.1/admin", False),
    ("http://8.8.8.8/", True),
    ("http://localhost/", False),
    ("http://intranet/", False),
    ("http://printer.local/", False),
    ("http://metadata.internal/", False),
    ("https://shop.example.com:6379/", False),
    ("ftp://shop.example.com/", False),
    ("file:///etc/passwd", False),
    ("http:///nohost", False),
])
def test_public_redirect_target_guard(url, ok):
    assert dg.is_public_redirect_target(url) is ok


def test_redirect_to_internal_address_is_refused_and_never_requested():
    srv = _serve({"/": (302, "http://169.254.169.254/latest/meta-data/")})
    base = f"http://127.0.0.1:{srv.server_port}"
    try:
        f = dg.Fetcher(cache=dg.DiskCache(None), timeout=3)
        f.allow_private_redirects = False
        # the start URL is the (test-only) local server; the Location it returns is refused
        rec = f.check_redirect("evil.example", start_url=base + "/")
        assert rec["error"] == "blocked_non_public_redirect_target"
        assert [h["status"] for h in rec["chain"]] == [302]
    finally:
        srv.shutdown()


# --- rdap_mode=direct never touches rdap.org -----------------------------------

def test_direct_mode_uses_iana_bootstrap_and_never_calls_rdap_org(monkeypatch):
    def handler(url, n):
        if url.startswith("https://data.iana.org/rdap/dns.json"):
            return 200, {"services": [[["com"], ["https://rdap.verisign.com/com/v1/"]]]}
        if url.startswith("https://rdap.verisign.com/com/v1/domain/direct-shop.com"):
            return 200, RDAP_OK
        return 404, {}
    net = Net(monkeypatch, handler)
    f = net.fetcher()
    f.rdap_mode = "direct"
    rec = f.lookup_rdap("direct-shop.com")
    assert dg.rdap_registration(rec["body"]).year == 2010
    assert rec["rdap_source"] == "rdap_direct"
    assert not any("rdap.org" in u for _, u in net.calls)


def test_auto_mode_still_asks_rdap_org_first(monkeypatch):
    net = Net(monkeypatch, lambda url, n: (200, RDAP_OK))
    f = net.fetcher()
    rec = f.lookup_rdap("auto-shop.com")
    assert rec["rdap_source"] == "rdap.org"
    assert net.calls[0][1].startswith("https://rdap.org/")


def test_direct_mode_cli_flag_and_env(monkeypatch):
    assert dg.build_parser().parse_args(["--rdap-direct", "x.com"]).rdap_direct is True
    assert dg.build_parser().parse_args(["x.com"]).rdap_direct is False


def test_invalid_input_is_never_in_the_pass_band():
    gate = dg.DomainGate(fetcher=FakeFetcher({}), now=NOW, optional=False)
    r = gate.evaluate("not a domain")
    assert r.verdict == "FLAG" and dg.score_result(r)["band"] == "BLOCK"


def test_live_cert_on_date_blind_tld_is_unavailable_not_unverified():
    """A current certificate on .au / .de is not an age, and is not a flag."""
    tls = {"host": "shop.com.au", "ok": True, "error": "",
           "not_before": "Nov  1 00:00:00 2026 GMT", "not_after": "Jan 30 00:00:00 2027 GMT"}
    au_body = {"objectClassName": "domain", "ldhName": "shop.com.au",
               "events": [{"eventAction": "last changed", "eventDate": "2026-09-26T20:07:48.804Z"}]}
    data = {
        "rdap": {"default": {"url": "", "http_status": 200, "error": "", "body": au_body}},
        "crtsh": {"default": {"http_status": 502, "error": "bad gateway", "body": None}},
        "tls": {"default": tls},
        **_good_email("shop.com.au"),
    }
    r = make_gate(data).evaluate("shop.com.au")
    assert r.reasons == [] or "age_unverified" not in r.reasons
    assert r.age_days is None
    age = next(s for s in r.signals if s["name"] == "age")
    assert age["reason"] == "age_unavailable_tld" and age["level"] == "unknown"
    assert dg.score_result(r)["score"] == 0 and dg.score_result(r)["band"] == "PASS"


def test_live_cert_proxy_is_not_written_to_the_registration_cache(tmp_path):
    d = "freshshop.shop"
    data = {
        "rdap": {d: {"url": "", "http_status": 404, "error": "404", "body": None}},
        "crtsh": {d: {"http_status": 502, "error": "502", "body": None}},
        "tls": {d: {"host": d, "ok": True, "error": "", "not_before": "Nov  1 00:00:00 2026 GMT", "not_after": ""}},
        **_good_email(d),
    }
    gate = make_gate(data, tmp_path=tmp_path)
    r = gate.evaluate(d)
    assert r.info.get("age_source") == "live_cert_proxy"
    assert gate.fetcher.get_cached_reg_date(d) is None
