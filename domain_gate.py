#!/usr/bin/env python3
"""Store-domain safety gate (v3).

Classify shop domains as SKIP, FLAG, or PASS using free public signals:
domain age (RDAP), recent early-life registration changes, live TLS and
first-certificate timing, and SPF/DMARC. An optional Trustpilot reputation
check (``--trustpilot``) can add TrustScore and review count. Results are
advisory signals about a domain, not a determination that any site is a
scam. See README.md, DISCLAIMER.md, and the MIT License.
"""
from __future__ import annotations

import argparse
import ipaddress
import json
import os
import re
import socket
import ssl
import sys
import threading
import time
from dataclasses import asdict, dataclass, field
from datetime import date, datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable, Iterable, Optional
from urllib.error import HTTPError, URLError
from urllib.parse import urlparse
from urllib.request import Request, urlopen

try:
    import dns.exception
    import dns.resolver
except ImportError:  # pragma: no cover - optional at runtime if DNS is stubbed
    dns = None  # type: ignore

import domain_gate_psl as _psl
import domain_gate_trustpilot as _tp

__version__ = "3.1.0"

# --- thresholds (days) -------------------------------------------------------
AGE_SKIP_DAYS = 60
AGE_FLAG_DAYS = 365
CHANGE_EARLY_LIFE_DAYS = 120
CHANGE_RECENT_DAYS = 365
# "last changed" within this window of registration is treated as initial
# provisioning, not a meaningful registrant/NS/registrar change.
CHANGE_PROVISION_GRACE_HOURS = 48
FIRST_CERT_NEAR_REG_DAYS = 7

DEFAULT_TIMEOUT = 15.0
CRTSH_TIMEOUT = 20.0
# Extra crt.sh attempts after a 429/5xx/timeout (backoff 1.5s, 3s).
CRTSH_RETRIES = 2
USER_AGENT = f"domain-gate/{__version__} (+https://github.com/ChewbaccaRoars/domain-gate)"

DISCLAIMER = (
    "Advisory only. This result reports public registration, TLS, and "
    "mail-authentication signals about a domain. It is not a determination "
    "that any site is a scam, is fraudulent, or is safe to buy from. There "
    "may be false positives and false negatives. No warranty; see the MIT "
    "License. Verify independently before buying."
)


# DNS-over-HTTPS: system resolvers (and some sandboxes) answer A records with a
# sinkhole and return NoAnswer for TXT. DoH over HTTPS is the reliable path.
DOH_ENDPOINTS = (
    "https://dns.google/resolve?name={name}&type={rtype}",
    "https://cloudflare-dns.com/dns-query?name={name}&type={rtype}",
)

DEFAULT_ALLOWLIST = {
    "amazon.com",
    "amazon.ca",
    "amazon.co.uk",
    "walmart.com",
    "target.com",
    "bestbuy.com",
    "bestbuy.ca",
    "ebay.com",
    "ebay.co.uk",
    "costco.com",
    "homedepot.com",
    "lowes.com",
    "macys.com",
    "crutchfield.com",
    "etsy.com",
    "mercari.com",
}

# Country storefronts of the allowlisted retailers. Exact names only: a
# wildcard on the brand would also bless amazon.xyz-style lookalikes.
DEFAULT_ALLOWLIST |= {f"amazon.{t}" for t in (
    "de fr it es nl se pl be ie sg ae sa eg in co.jp com.mx com.br com.au com.tr com.be"
).split()}
DEFAULT_ALLOWLIST |= {f"ebay.{t}" for t in (
    "de fr it es nl at ch ie pl ca com.au com.hk com.sg com.my ph"
).split()}
DEFAULT_ALLOWLIST |= {f"costco.{t}" for t in (
    "ca co.uk com.au co.jp co.kr com.tw com.mx is"
).split()}
DEFAULT_ALLOWLIST |= {"walmart.ca", "walmart.com.mx", "homedepot.ca", "homedepot.com.mx", "lowes.ca"}

# Allowlisted names where third parties sell: the *domain* is trustworthy, the
# individual seller is not assessed. PASS carries a reason saying so.
MARKETPLACE_DOMAINS = {
    "amazon.com", "amazon.ca", "amazon.co.uk", "ebay.com", "ebay.co.uk",
    "walmart.com", "etsy.com", "mercari.com",
} | {d for d in DEFAULT_ALLOWLIST if d.startswith(("amazon.", "ebay."))}

DKIM_SELECTORS = ("default", "google", "selector1", "selector2", "k1", "s1")

# CentralNic-style private second-level zones that are REAL registrations
# (they have RDAP/WHOIS at CentralNic). Extracted from the PSL "CentralNic"
# block, plus zones CentralNic still sells that the PSL snapshot lacks.
# NOTE: com.co is NOT here. It is an official .CO third-level zone (see
# TLD-COVERAGE.md); CentralNic's RDAP answers 404 for it.
_LEGACY_CENTRALNIC = {
    "us.com", "uk.com", "uk.net", "us.net", "gb.com", "gb.net", "de.com",
    "eu.com", "br.com", "cn.com", "za.com", "se.com", "jpn.com", "ru.com",
    "sa.com", "qc.com", "hu.com", "no.com", "kr.com", "uy.com",
}
CENTRALNIC_SLDS = set(_psl.CENTRALNIC_PSL) | _LEGACY_CENTRALNIC

# Suffix rules the PSL snapshot may lack, treated as public suffixes.
EXTRA_SUFFIX_RULES = _LEGACY_CENTRALNIC - set(_psl.PRIVATE_RULES)

# Back-compat name: suffixes that need special handling beyond the plain TLD.
MULTI_SUFFIX = set(CENTRALNIC_SLDS) | {"co.uk", "com.au", "co.jp", "co.nz", "com.br",
                                       "co.in", "org.uk", "com.mx", "co.za", "com.co"}

# ASCII ccTLDs with NO RDAP service in the IANA bootstrap (measured against
# https://data.iana.org/rdap/dns.json, published 2026-11-20). The bootstrap is
# also consulted at runtime; this set only covers the case where it could not
# be fetched. `us` is absent on purpose: see RDAP_OVERRIDES.
NO_RDAP_TLDS = frozenset({
    "ac", "ae", "af", "ag", "al", "am", "ao", "aq", "at", "aw", "ax", "az", "ba", "bb",
    "bd", "be", "bf", "bg", "bi", "bj", "bn", "bo", "bs", "bt", "bv", "bw", "by", "bz",
    "cd", "cf", "cg", "ch", "ci", "ck", "cl", "cn", "co", "cu", "cw", "cy", "de", "dj",
    "dk", "dm", "do", "dz", "ee", "eg", "er", "es", "et", "eu", "fk", "ga", "gb", "ge",
    "gf", "gg", "gh", "gi", "gl", "gm", "gn", "gp", "gq", "gr", "gt", "gu", "gw", "hk",
    "hm", "hr", "hu", "ie", "il", "im", "io", "iq", "ir", "it", "je", "jm", "jo", "jp",
    "kh", "ki", "km", "kn", "kp", "kw", "kz", "la", "lc", "li", "lk", "lr", "ls", "lt",
    "lu", "lv", "ma", "mc", "md", "me", "mh", "mk", "mm", "mn", "mo", "mp", "mq", "mr",
    "mt", "mv", "mw", "mx", "my", "mz", "nc", "ne", "ni", "np", "nr", "nu", "nz", "om",
    "pa", "pe", "pf", "ph", "pk", "ps", "pt", "py", "qa", "ro", "rs", "ru", "sa", "sb",
    "se", "sh", "sj", "sk", "sl", "sm", "so", "st", "su", "sv", "sx", "sy", "sz", "tc",
    "td", "tg", "tj", "tk", "tl", "tm", "tn", "tr", "tt", "ug", "uy", "va", "vc", "ve",
    "vn", "vu", "ws", "za", "zw",
})

# Registry RDAP endpoints that work but are NOT in the IANA bootstrap
# (measured 2026-11-30: rdap.nic.us returns registration/expiration/changed).
RDAP_OVERRIDES = {"us": ["https://rdap.nic.us/"]}

# Suffixes whose public record deliberately omits the creation date. .au:
# auDA WHOIS Policy 2025-11 s.4.5 withholds creation/renewal/expiry dates from
# web WHOIS, port 43 and RDAP.
DATE_WITHHELD_SUFFIXES = {"au"}

# Port-43 WHOIS servers from the IANA root database (2026-12-01) for ccTLDs
# without RDAP. Not every one publishes a creation date (e.g. EURid, Nic.es);
# an empty answer is recorded and degrades to unknown, never to a penalty.
WHOIS_SERVERS = {
    "de": "whois.denic.de", "jp": "whois.jprs.jp", "cn": "whois.cnnic.cn",
    "ru": "whois.tcinet.ru", "it": "whois.nic.it", "es": "whois.nic.es",
    "eu": "whois.eu", "mx": "whois.mx", "co": "whois.registry.co",
    "us": "whois.nic.us", "ch": "whois.nic.ch", "se": "whois.iis.se",
    "be": "whois.dns.be", "at": "whois.nic.at", "dk": "whois.punktum.dk",
    "pt": "whois.dns.pt", "ie": "whois.weare.ie", "nz": "whois.irs.net.nz",
    "hk": "whois.hkirc.hk", "my": "whois.mynic.my", "cl": "whois.nic.cl",
    "tr": "whois.trabis.gov.tr", "hu": "whois.nic.hu", "ro": "whois.rotld.ro",
    "sk": "whois.sk-nic.sk", "si": "whois.register.si", "hr": "whois.dns.hr",
    "lt": "whois.domreg.lt", "lv": "whois.nic.lv", "ee": "whois.tld.ee",
    "kz": "whois.nic.kz", "il": "whois.isoc.org.il", "sa": "whois.nic.net.sa",
    "ae": "whois.aeda.net.ae", "io": "whois.nic.io", "me": "whois.nic.me",
    "ag": "whois.nic.ag", "pk": "whois.pknic.net.pk",
}

IANA_RDAP_BOOTSTRAP = "https://data.iana.org/rdap/dns.json"

# Seconds between requests per host. rdap.org: 10 requests / 10 seconds.
HOST_MIN_INTERVAL = {
    "rdap.org": 1.1,
    "crt.sh": 1.0,
    "web.archive.org": 0.5,
    "ipinfo.io": 1.0,
    "rdap.gmoregistry.net": 2.0,  # .shop: 429s quickly
    "www.trustpilot.com": _tp.TRUSTPILOT_MIN_INTERVAL,
    "trustpilot.com": _tp.TRUSTPILOT_MIN_INTERVAL,
    "api.trustpilot.com": _tp.TRUSTPILOT_MIN_INTERVAL,
}
RDAP_HOST_DEFAULT_INTERVAL = 0.6
# Longest Retry-After we will sleep through before giving up on a request.
MAX_RETRY_AFTER = 30.0

# Transient RDAP statuses that should be retried without the cache.
RDAP_TRANSIENT = {0, 429, 500, 502, 503, 504}

# Change-like RDAP event actions (not registration, expiry, or DB refresh).
CHANGE_ACTIONS = {
    "last changed",
    "last update",
    "transfer",
    "transferred",
    "registrar changed",
    "registrar change",
    "registrant changed",
    "registrant change",
    "nameserver changed",
    "nameservers changed",
    "ns changed",
    "entity changed",
    "reaper",
}

SKIP_EVENT_ACTIONS = {
    "registration",
    "expiration",
    "registrar expiration",
    "last update of rdap database",
    "last update of rdap",
    "enum validation expiration",
}


# --- time / domain helpers ---------------------------------------------------

def utcnow(now: Optional[datetime] = None) -> datetime:
    if now is not None:
        if now.tzinfo is None:
            return now.replace(tzinfo=timezone.utc)
        return now.astimezone(timezone.utc)
    return datetime.now(timezone.utc)


def parse_retry_after(headers: Any, now: Optional[datetime] = None) -> Optional[float]:
    """Seconds from a Retry-After header (delta-seconds or HTTP-date)."""
    if headers is None:
        return None
    try:
        raw = headers.get("Retry-After")
    except Exception:
        return None
    if not raw:
        return None
    raw = str(raw).strip()
    if raw.isdigit():
        return float(raw)
    from email.utils import parsedate_to_datetime
    try:
        when = parsedate_to_datetime(raw)
    except (TypeError, ValueError):
        return None
    if when is None:
        return None
    if when.tzinfo is None:
        when = when.replace(tzinfo=timezone.utc)
    return max(0.0, (when - (now or datetime.now(timezone.utc))).total_seconds())


def retry_after_from_record(rec: Any) -> Optional[float]:
    if not isinstance(rec, dict):
        return None
    m = re.search(r"retry_after=([0-9.]+)", str(rec.get("error") or ""))
    return float(m.group(1)) if m else None


def parse_dt(value: Optional[str]) -> Optional[datetime]:
    """Parse an RDAP/ISO timestamp into an aware UTC datetime."""
    if not value or not isinstance(value, str):
        return None
    s = value.strip()
    if not s or s == "-":
        return None
    # RDAP sometimes emits 2026-07-16T04:56:23.0Z
    s = re.sub(r"\.0+Z$", "Z", s)
    if s.endswith("Z"):
        s = s[:-1] + "+00:00"
    # trim extra fractional digits
    s = re.sub(r"(\.\d{6})\d+", r"\1", s)
    try:
        dt = datetime.fromisoformat(s)
    except ValueError:
        for fmt in ("%Y-%m-%dT%H:%M:%S%z", "%Y-%m-%d %H:%M:%S%z", "%Y-%m-%d"):
            try:
                dt = datetime.strptime(s, fmt)
                break
            except ValueError:
                dt = None
        if dt is None:
            return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def days_between(later: datetime, earlier: datetime) -> float:
    return (later - earlier).total_seconds() / 86400.0


def normalize_host(value: str) -> str:
    """Hostname from a URL, host:port, user@host, or bare domain.

    Lowercased, trailing dot and ``www.`` kept off here (see ``registrable``),
    IDN labels converted to punycode (A-labels). Returns "" for IP literals,
    single-label names, and unparsable input.
    """
    raw = (value or "").strip().lower()
    if not raw:
        return ""
    if "://" in raw:
        raw = raw.split("://", 1)[1]
    elif raw.startswith("//"):
        raw = raw[2:]
    raw = re.split(r"[/?#\\\s]", raw, maxsplit=1)[0]
    raw = raw.rsplit("@", 1)[-1]
    if raw.startswith("["):  # IPv6 literal
        return ""
    raw = raw.split(":", 1)[0].strip(".")
    if not raw or "." not in raw:
        return ""
    try:
        ipaddress.ip_address(raw)
        return ""
    except ValueError:
        pass
    labels = [lab for lab in raw.split(".")]
    if any(not lab for lab in labels):
        return ""
    out = []
    for lab in labels:
        if lab.isascii():
            out.append(lab)
            continue
        try:
            out.append(lab.encode("idna").decode("ascii"))
        except UnicodeError:
            return ""
    return ".".join(out)


def _psl_rules() -> dict[str, str]:
    global _RULES_CACHE
    try:
        return _RULES_CACHE  # type: ignore[name-defined]
    except NameError:
        pass
    rules: dict[str, str] = {}
    for r in _psl.ICANN_RULES:
        rules[r] = "icann"
    for r in _psl.PRIVATE_RULES:
        rules[r] = "private"
    for r in EXTRA_SUFFIX_RULES:
        rules.setdefault(r, "private")
    _RULES_CACHE = rules
    return rules


def public_suffix(host: str) -> tuple[str, str]:
    """(public suffix, "icann" | "private" | "default") for a normalized host."""
    labels = [p for p in (host or "").split(".") if p]
    if not labels:
        return "", "default"
    rules = _psl_rules()
    n = len(labels)
    for i in range(n):  # exception rules win outright
        if "!" + ".".join(labels[i:]) in rules:
            return ".".join(labels[i + 1:]), rules["!" + ".".join(labels[i:])]
    for i in range(n):  # longest match first
        cand = ".".join(labels[i:])
        if cand in rules:
            return cand, rules[cand]
        if i + 1 < n and "*." + ".".join(labels[i + 1:]) in rules:
            return cand, rules["*." + ".".join(labels[i + 1:])]
    return labels[-1], "default"


def registrable(host: str) -> str:
    """Registrable domain (eTLD+1) per the Public Suffix List.

    ``www.`` is dropped. Platform subdomains such as ``shop.myshopify.com``
    stay as ``shop.myshopify.com`` (the private suffix is ``myshopify.com``).
    Returns "" for IPs, single labels and bare public suffixes.
    """
    h = normalize_host(host)
    if not h:
        return ""
    if h.startswith("www.") and h.count(".") >= 2:
        h = h[4:]
    suffix, _kind = public_suffix(h)
    labels = h.split(".")
    slabels = suffix.split(".") if suffix else []
    if len(labels) <= len(slabels):
        return ""  # the name is itself a public suffix
    return ".".join(labels[-(len(slabels) + 1):])


def domain_kind(domain: str) -> str:
    """"registered" for a normal registration, "platform_subdomain" for a
    name under a private-suffix platform (myshopify.com, github.io, ...),
    "registry_sld" for CentralNic-style SLD registrations (us.com)."""
    d = registrable(domain)
    if not d:
        return "invalid"
    suffix, kind = public_suffix(d)
    if kind == "private":
        return "registry_sld" if suffix in CENTRALNIC_SLDS else "platform_subdomain"
    return "registered"


def is_allowlisted(domain: str, extra: Optional[Iterable[str]] = None) -> bool:
    d = registrable(domain)
    allow = set(DEFAULT_ALLOWLIST)
    if extra:
        allow.update(registrable(x) for x in extra if x)
    return bool(d) and d in allow

def domain_suffixes(domain: str) -> list[str]:
    """Longest-first suffixes of a registrable domain (foo.us.com, us.com, com)."""
    parts = [p for p in (domain or "").lower().strip(".").split(".") if p]
    return [".".join(parts[i:]) for i in range(len(parts))]


def domain_tld(domain: str) -> str:
    parts = [p for p in (domain or "").lower().strip(".").split(".") if p]
    return parts[-1] if parts else ""


_NON_PUBLIC_SUFFIXES = (".local", ".localhost", ".internal", ".lan", ".home.arpa", ".intranet", ".corp", ".private")


def is_public_redirect_target(url: str) -> bool:
    """SSRF guard for Location-derived redirect hops: http(s) only, ports 80/443,
    no IP literals in private/loopback/link-local space, no single-label or
    internal-looking names. (A hostname that *resolves* privately is not caught;
    redirect following is opt-in for that reason.)"""
    u = urlparse(url)
    if u.scheme not in ("http", "https"):
        return False
    host = (u.hostname or "").lower().rstrip(".")
    if not host:
        return False
    try:
        port = u.port
    except ValueError:
        return False
    if port not in (None, 80, 443):
        return False
    try:
        return ipaddress.ip_address(host).is_global
    except ValueError:
        pass
    if "." not in host or host.endswith(_NON_PUBLIC_SUFFIXES):
        return False
    return True


def is_private_sld(domain: str) -> bool:
    suffixes = set(domain_suffixes(domain))
    return bool(suffixes & CENTRALNIC_SLDS)


def whois_server_for(domain: str) -> Optional[str]:
    """Port-43 server for a domain, or None if we have no dedicated server.

    ``com.co`` is an official .CO third-level zone, so it resolves to the .co
    registry (not CentralNic).
    """
    d = (domain or "").lower().strip(".")
    for suffix in domain_suffixes(d):
        if suffix in CENTRALNIC_SLDS:
            return "whois.centralnic.com"
        if suffix in WHOIS_SERVERS and suffix != domain_tld(d):
            return WHOIS_SERVERS[suffix]
    return WHOIS_SERVERS.get(domain_tld(d))


def tld_has_no_rdap(domain: str) -> bool:
    return domain_tld(domain) in NO_RDAP_TLDS


def date_withheld(domain: str) -> bool:
    """True when the registry publishes no creation date by policy (.au)."""
    return domain_tld(domain) in DATE_WITHHELD_SUFFIXES


def rdap_record_ok(rec: Optional[dict]) -> bool:
    """True when an RDAP HTTP record contains a usable domain object."""
    if not isinstance(rec, dict):
        return False
    if rec.get("http_status") not in (200, 201):
        return False
    body = rec.get("body")
    return isinstance(body, dict) and bool(body.get("events") or body.get("ldhName") or body.get("objectClassName"))


def rdap_has_registration(rec: Optional[dict]) -> bool:
    if not rdap_record_ok(rec):
        return False
    return rdap_registration(rec.get("body")) is not None


def bootstrap_rdap_urls(bootstrap: Optional[dict], domain: str) -> list[str]:
    """Return RDAP base URLs for the longest matching suffix in IANA dns.json."""
    if not isinstance(bootstrap, dict):
        return []
    services = bootstrap.get("services") or []
    # Map suffix -> urls, last write wins; we search longest suffix first.
    index: dict[str, list[str]] = {}
    for entry in services:
        if not isinstance(entry, (list, tuple)) or len(entry) < 2:
            continue
        tlds, urls = entry[0], entry[1]
        if not isinstance(tlds, list) or not isinstance(urls, list):
            continue
        clean_urls = [str(u) for u in urls if u]
        for tld in tlds:
            if tld:
                index[str(tld).lower().lstrip(".")] = clean_urls
    for suffix in domain_suffixes(domain):
        if suffix in index:
            return index[suffix]
    return []


def rdap_direct_url(base: str, domain: str) -> str:
    base = (base or "").strip()
    if not base.endswith("/"):
        base += "/"
    return f"{base}domain/{domain}"


def parse_whois_dates(text: str) -> dict[str, Optional[datetime]]:
    """Pull created and changed timestamps out of a port-43 WHOIS document."""
    created: Optional[datetime] = None
    changed: Optional[datetime] = None
    if not text:
        return {"created": None, "changed": None}
    created_labels = (
        r"creation date",
        r"created on",
        r"created date",
        r"created",
        r"domain name commencement date",
        r"registered on",
        r"registered date",
        r"registered",
        r"registration time",
        r"registration date",
        r"domain registration date",
        r"record created",
        r"domain created",
        r"first registration date",
        r"registration-date",
        r"created at",
    )
    changed_labels = (
        r"changed",
        r"last updated",
        r"last update",
        r"updated date",
        r"updated on",
        r"updated",
        r"last-updated",
        r"modified",
    )
    def _search(labels: tuple[str, ...]) -> Optional[datetime]:
        for label in labels:
            # JPRS style: "[Created on]            2001/03/22"
            mb = re.search(rf"^\s*\[{label}\]\s+(.+)$", text, re.IGNORECASE | re.MULTILINE)
            if mb:
                dt = parse_whois_datetime(mb.group(1).strip())
                if dt:
                    return dt
            # Allow "Changed:" or "Creation Date....:" with optional dots.
            pat = re.compile(rf"^\s*{label}\s*\.+\s*:?\s*(.+)$", re.IGNORECASE | re.MULTILINE)
            # also "Label: value"
            pat2 = re.compile(rf"^\s*{label}\s*:\s*(.+)$", re.IGNORECASE | re.MULTILINE)
            for p in (pat2, pat):
                m = p.search(text)
                if m:
                    dt = parse_whois_datetime(m.group(1).strip())
                    if dt:
                        return dt
        return None

    created = _search(created_labels)
    changed = _search(changed_labels)
    return {"created": created, "changed": changed}


def parse_whois_datetime(value: str) -> Optional[datetime]:
    if not value:
        return None
    s = value.strip().strip(".")
    # Trim trailing timezone names / comments after a date.
    # Try parse_dt first (ISO), then common WHOIS layouts.
    dt = parse_dt(s)
    if dt:
        return dt
    # "31-Oct-2026 08:34:25 UTC" or "2026.10.31 08:34:25"
    s2 = re.sub(r"\s+\(.*\)$", "", s).strip()
    s2 = s2.replace(" UTC", "").replace(" GMT", "").replace("Z", "")
    s2 = re.sub(r"\s+", " ", s2)
    for fmt in (
        "%d-%b-%Y %H:%M:%S",
        "%d-%b-%Y",
        "%Y-%m-%d %H:%M:%S",
        "%Y.%m.%d %H:%M:%S",
        "%Y.%m.%d",
        "%d.%m.%Y %H:%M:%S",
        "%d.%m.%Y",
        "%Y/%m/%d %H:%M:%S",
        "%Y/%m/%d",
    ):
        try:
            dt = datetime.strptime(s2[: len("2006-01-02 15:04:05") if "H" in fmt else len(s2)], fmt)
            return dt.replace(tzinfo=timezone.utc)
        except ValueError:
            try:
                dt = datetime.strptime(s2, fmt)
                return dt.replace(tzinfo=timezone.utc)
            except ValueError:
                continue
    return parse_dt(s2)




# --- networking / cache ------------------------------------------------------

@dataclass
class CallStats:
    http_gets: int = 0
    dns_queries: int = 0
    tls_checks: int = 0
    whois_queries: int = 0
    cache_hits: int = 0
    cache_writes: int = 0
    errors: int = 0
    wall_ms: float = 0.0

    def add(self, other: "CallStats") -> None:
        self.http_gets += other.http_gets
        self.dns_queries += other.dns_queries
        self.tls_checks += other.tls_checks
        self.whois_queries += other.whois_queries
        self.cache_hits += other.cache_hits
        self.cache_writes += other.cache_writes
        self.errors += other.errors


class DiskCache:
    def __init__(self, root: Optional[Path] = None, clock: Optional[Callable[[], float]] = None):
        self.root = Path(root) if root else None
        self._clock = clock or time.time

    def _path(self, kind: str, key: str) -> Optional[Path]:
        if not self.root:
            return None
        safe = re.sub(r"[^a-zA-Z0-9._-]+", "_", key)
        return self.root / kind / f"{safe}.json"

    def get(self, kind: str, key: str, max_age: Optional[Callable[[Any], float]] = None) -> Optional[Any]:
        """Cached JSON, or None. ``max_age(record) -> seconds`` makes stale
        entries read as a miss (the file is left in place)."""
        path = self._path(kind, key)
        if not path or not path.is_file():
            return None
        try:
            rec = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return None
        if max_age is not None:
            limit = max_age(rec)
            if limit <= 0:
                return None
            written = None
            if isinstance(rec, dict):
                written = parse_dt(rec.get("fetched_at"))
            if written is not None:
                age = self._clock() - written.timestamp()
            else:
                try:
                    age = self._clock() - path.stat().st_mtime
                except OSError:
                    return None
            if age > limit:
                return None
        return rec

    def put(self, kind: str, key: str, body: Any) -> None:
        path = self._path(kind, key)
        if not path:
            return
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp = path.with_suffix(path.suffix + ".tmp")
        tmp.write_text(json.dumps(body, indent=2, default=str), encoding="utf-8")
        tmp.replace(path)


HOUR = 3600.0
DAY = 86400.0


def cache_ttl_seconds(kind: str, rec: Any) -> float:
    """How long a cached record is trusted, by kind and content.

    Registration dates never change, so a real one lives a month. A 404 is
    cached only briefly: a name that was unregistered a minute ago may be a
    scam store today, and a long negative cache would hide it. Proxy ages
    expire so a recovered RDAP can replace them.
    """
    if not isinstance(rec, dict):
        return 0.0
    status = rec.get("http_status")
    if kind in ("rdap", "rdap_direct"):
        if status in RDAP_TRANSIENT:
            return 0.0
        if status in (200, 201):
            return 7 * DAY
        return 2 * HOUR
    if kind == "rdap_bootstrap":
        return DAY if status == 200 else 0.0
    if kind == "registration":
        return 12 * HOUR if rec.get("is_proxy") else 30 * DAY
    if kind == "crtsh":
        return DAY if status == 200 else 0.0
    if kind == "whois":
        return 30 * DAY if rec.get("created") else 6 * HOUR
    if kind in ("tls", "dns_txt", "dns_a"):
        return 6 * HOUR
    if kind in ("wayback", "ipinfo"):
        return 7 * DAY
    if kind == "trustpilot":
        # A block is not reused. A confirmed absence expires in a day (a shop
        # can create a profile). A parsed profile is stable for a week.
        if rec.get("unavailable") or rec.get("profile_found") is None:
            return 0.0
        if rec.get("profile_found") is False:
            return DAY
        return 7 * DAY
    return DAY


class Fetcher:
    """HTTP, DNS, and TLS. Swap this out in tests for a FakeFetcher."""

    def __init__(
        self,
        cache: Optional[DiskCache] = None,
        timeout: float = DEFAULT_TIMEOUT,
        refresh: bool = False,
        stats: Optional[CallStats] = None,
    ):
        self.cache = cache or DiskCache(None)
        self.timeout = timeout
        self.allow_private_redirects = False  # tests only: lets redirects hit a local server
        self.refresh = refresh
        self.stats = stats or CallStats()
        # Politeness: minimum seconds between requests per host. rdap.org
        # allows 10 requests per 10 seconds; stay under that with margin.
        self.min_interval: dict[str, float] = dict(HOST_MIN_INTERVAL)
        self._last_request: dict[str, float] = {}
        self._throttle_lock = threading.Lock()
        self._clock: Callable[[], float] = time.monotonic
        self._sleep: Callable[[float], None] = time.sleep
        self.throttled_seconds = 0.0
        self._whois_state: dict[str, dict[str, float]] = {}

    def _throttle(self, url: str) -> None:
        host = (urlparse(url).hostname or "").lower()
        gap = self.min_interval.get(host)
        if gap is None:
            gap = RDAP_HOST_DEFAULT_INTERVAL if host.startswith("rdap.") or ".rdap." in host else 0.0
        if gap <= 0:
            return
        with self._throttle_lock:
            # Reserve this caller's slot under the lock, sleep outside it, so one
            # slow host never stalls requests to other hosts.
            now = self._clock()
            last = self._last_request.get(host)
            start = now if last is None else max(now, last + gap)
            self._last_request[host] = start
            wait = start - now
            if wait > 0:
                self.throttled_seconds += wait
        if wait > 0:
            self._sleep(wait)

    def _cached(self, kind: str, key: str) -> Optional[Any]:
        if self.refresh:
            return None
        hit = self.cache.get(kind, key, max_age=lambda rec, _k=kind: cache_ttl_seconds(_k, rec))
        if hit is not None:
            self.stats.cache_hits += 1
        return hit

    def _store(self, kind: str, key: str, body: Any) -> Any:
        self.cache.put(kind, key, body)
        self.stats.cache_writes += 1
        return body

    def get_bytes(
        self,
        url: str,
        timeout: Optional[float] = None,
        headers: Optional[dict[str, str]] = None,
        max_bytes: Optional[int] = None,
    ) -> tuple[int, bytes, str]:
        """Return (status, body, error_string). 0 status means transport failure.

        A 429/503 carrying ``Retry-After`` leaves ``retry_after=<seconds>`` in
        the error string (see ``parse_retry_after``). ``headers`` replaces
        Accept or adds a header such as an API key. ``max_bytes`` caps the read.
        """
        self.stats.http_gets += 1
        self._throttle(url)
        hdrs = {
            "User-Agent": USER_AGENT,
            "Accept": "application/rdap+json, application/json, text/plain, */*",
        }
        if headers:
            hdrs.update({key: value for key, value in headers.items() if value})
        req = Request(url, headers=hdrs)

        def _read(stream: Any) -> bytes:
            if max_bytes:
                return stream.read(max_bytes)
            return stream.read()

        try:
            with urlopen(req, timeout=timeout or self.timeout) as resp:
                body = _read(resp)
                return int(getattr(resp, "status", 200) or 200), body, ""
        except HTTPError as exc:
            try:
                body = _read(exc)
            except Exception:
                body = b""
            err = str(exc)
            ra = parse_retry_after(getattr(exc, "headers", None))
            if ra is not None:
                err += f"; retry_after={ra:g}"
            return int(exc.code or 0), body, err
        except (URLError, TimeoutError, socket.timeout, ssl.SSLError, OSError) as exc:
            self.stats.errors += 1
            return 0, b"", f"{type(exc).__name__}: {exc}"

    def get_json(
        self,
        kind: str,
        key: str,
        url: str,
        timeout: Optional[float] = None,
        bypass_cache: bool = False,
    ) -> dict[str, Any]:
        if not bypass_cache:
            hit = self._cached(kind, key)
            if hit is not None:
                # Stale transient errors should not stick; refetch.
                if kind.startswith("rdap") and hit.get("http_status") in RDAP_TRANSIENT:
                    pass
                elif kind == "crtsh" and hit.get("http_status") in (0, 502, 503, 429):
                    pass
                else:
                    return hit
        status, raw, err = self.get_bytes(url, timeout=timeout)
        # crt.sh is flaky (often 502). Retry with backoff, then degrade.
        if kind == "crtsh" and status in (0, 502, 503, 429):
            delay = 1.5
            for _ in range(CRTSH_RETRIES):
                self._sleep(delay)
                status, raw, err = self.get_bytes(url, timeout=timeout)
                if status not in (0, 502, 503, 429):
                    break
                delay *= 2
        record: dict[str, Any] = {
            "url": url,
            "http_status": status,
            "error": err,
            "fetched_at": datetime.now(timezone.utc).isoformat(),
        }
        text = raw.decode("utf-8", errors="replace") if raw else ""
        if text:
            try:
                record["body"] = json.loads(text)
            except json.JSONDecodeError:
                record["body"] = None
                record["text"] = text[:4000]
                record["error"] = record["error"] or "not-json"
        else:
            record["body"] = None
        return self._store(kind, key, record)

    def lookup_trustpilot(self, domain: str, timeout: Optional[float] = None) -> dict[str, Any]:
        """Trustpilot profile for ``domain``. Never raises. See domain_gate_trustpilot."""
        limit = self.timeout if timeout is None else timeout
        return _tp.lookup_trustpilot(self, domain, min(limit, _tp.TRUSTPILOT_TIMEOUT))

    def whois_query(self, server: str, query: str, timeout: Optional[float] = None) -> tuple[str, str]:
        """Query a port-43 WHOIS server. Returns (text, error)."""
        self.stats.whois_queries += 1
        timeout = timeout or min(self.timeout, 15.0)
        # Prefer the whois CLI when present; fall back to a raw TCP socket.
        import shutil
        import subprocess

        cli = shutil.which("whois") if ":" not in server else None
        if cli:
            try:
                proc = subprocess.run(
                    [cli, "-h", server, query],
                    capture_output=True,
                    timeout=timeout,
                    text=True,
                    errors="replace",
                )
                text = (proc.stdout or "") + (("\n" + proc.stderr) if proc.stderr and not proc.stdout else "")
                if text.strip():
                    return text, ""
            except Exception as exc:
                cli_err = f"{type(exc).__name__}: {exc}"
            else:
                cli_err = "whois-cli-empty"
        else:
            cli_err = "whois-cli-missing"
        host, port = server, 43
        if ":" in server:
            host, _, p_ = server.rpartition(":")
            port = int(p_)
        try:
            payload = (query + "\r\n").encode("utf-8", errors="replace")
            with socket.create_connection((host, port), timeout=timeout) as sock:
                sock.settimeout(timeout)
                sock.sendall(payload)
                chunks: list[bytes] = []
                while True:
                    buf = sock.recv(4096)
                    if not buf:
                        break
                    chunks.append(buf)
                    if sum(len(c) for c in chunks) > 200_000:
                        break
            text = b"".join(chunks).decode("utf-8", errors="replace")
            return text, ""
        except Exception as exc:
            return "", f"{cli_err}; socket {type(exc).__name__}: {exc}"

    # After this many consecutive transport failures a WHOIS server is skipped
    # for WHOIS_BREAKER_SECONDS (registries block or drop port 43 often).
    WHOIS_BREAKER_FAILS = 2
    WHOIS_BREAKER_SECONDS = 300.0

    def _whois_breaker_open(self, server: str) -> bool:
        st = self._whois_state.get(server)
        if not st or st["fails"] < self.WHOIS_BREAKER_FAILS:
            return False
        return (self._clock() - st["last"]) < self.WHOIS_BREAKER_SECONDS

    def _whois_note(self, server: str, ok: bool) -> None:
        st = self._whois_state.setdefault(server, {"fails": 0, "last": 0.0})
        st["fails"] = 0 if ok else st["fails"] + 1
        st["last"] = self._clock()

    @staticmethod
    def whois_query_for(server: str, domain: str) -> str:
        host = server.split(":")[0]
        if host == "whois.jprs.jp":
            return f"{domain}/e"
        if host == "whois.denic.de":
            return f"-T dn,ace {domain}"
        return domain

    def whois_lookup(self, domain: str) -> dict[str, Any]:
        domain = (domain or "").lower().strip(".")
        hit = self._cached("whois", domain)
        if hit is not None:
            return hit
        server = whois_server_for(domain) or ""
        record: dict[str, Any] = {
            "domain": domain,
            "server": server,
            "text": "",
            "error": "",
            "created": None,
            "changed": None,
            "fetched_at": datetime.now(timezone.utc).isoformat(),
        }
        if not server:
            record["error"] = "no-whois-server"
            return self._store("whois", domain, record)
        if self._whois_breaker_open(server):
            record["error"] = "whois-server-circuit-open"
            return record  # transient: not cached
        text, err = self.whois_query(server, self.whois_query_for(server, domain), timeout=min(self.timeout, 10.0))
        if not text and server.split(":")[0] == "whois.denic.de":
            # Some DENIC front ends reject the -T form; retry with the bare name.
            text, err = self.whois_query(server, domain, timeout=min(self.timeout, 10.0))
        self._whois_note(server, bool(text))
        record["text"] = text[:8000]
        record["error"] = err
        dates = parse_whois_dates(text)
        record["created"] = dates["created"].isoformat() if dates["created"] else None
        record["changed"] = dates["changed"].isoformat() if dates["changed"] else None
        record["created_dt"] = dates["created"]
        record["changed_dt"] = dates["changed"]
        if not text:
            return record  # transport failure: do not cache
        return self._store("whois", domain, record)

    def get_cached_reg_date(self, domain: str) -> Optional[dict[str, Any]]:
        """Return a previously resolved registration or age-proxy date, if any.

        Cached under ``cache/registration/<domain>.json`` alongside the raw
        RDAP/WHOIS/crt.sh responses. A hit lets later scores skip WHOIS,
        direct registry RDAP, and certificate-proxy fetches.
        """
        rec = self._cached("registration", domain)
        if not isinstance(rec, dict):
            return None
        if not rec.get("date") or not rec.get("source"):
            return None
        rec = dict(rec)
        events = []
        for ev in rec.get("events") or []:
            if not isinstance(ev, dict):
                continue
            ev = dict(ev)
            if not isinstance(ev.get("dt"), datetime):
                ev["dt"] = parse_dt(ev.get("dt") or ev.get("date") or ev.get("eventDate"))
            if not ev.get("action") and ev.get("eventAction"):
                ev["action"] = ev.get("eventAction")
            events.append(ev)
        rec["events"] = events
        return rec

    def put_cached_reg_date(
        self,
        domain: str,
        *,
        date: datetime,
        source: str,
        is_proxy: bool,
        events: Optional[list] = None,
        registrar: str = "",
        nameservers: Optional[list] = None,
        privacy_redacted: Optional[bool] = None,
        first_not_before: Optional[datetime] = None,
        first_cert_detail: Optional[dict] = None,
    ) -> dict[str, Any]:
        rec = {
            "domain": domain,
            "date": date.isoformat(),
            "source": source,
            "is_proxy": bool(is_proxy),
            "fetched_at": datetime.now(timezone.utc).isoformat(),
            "events": events or [],
            "registrar": registrar or "",
            "nameservers": nameservers or [],
            "privacy_redacted": privacy_redacted,
            "first_not_before": first_not_before.isoformat() if first_not_before else None,
            "first_cert_detail": first_cert_detail or {},
        }
        return self._store("registration", domain, rec)

    # Default pause before retrying a transient rdap.org answer without Retry-After.
    rdap_retry_delay: float = 2.0

    # "auto": rdap.org first, then the registry's own RDAP server. "direct": registry
    # RDAP only (IANA bootstrap), never rdap.org. Set by --rdap-direct or DOMAIN_GATE_RDAP=direct.
    rdap_mode: str = "direct" if os.environ.get("DOMAIN_GATE_RDAP", "").lower() == "direct" else "auto"

    # Seconds to wait between direct-RDAP retries on 429/5xx. Tests set this to ().
    rdap_direct_retry_delays: tuple[float, ...] = (4.0, 8.0, 16.0)

    def _rdap_direct_get(self, domain: str, base: str, timeout: Optional[float] = None) -> dict[str, Any]:
        """Fetch one registry RDAP URL, retrying transient 429/5xx with backoff."""
        durl = rdap_direct_url(base, domain)
        key = f"{domain}|{base}"
        rec = self.get_json("rdap_direct", key, durl, timeout=timeout)
        for delay in self.rdap_direct_retry_delays:
            st = rec.get("http_status") if isinstance(rec, dict) else 0
            if st not in RDAP_TRANSIENT:
                return rec
            wait = retry_after_from_record(rec)
            # "Retry-After: 0" on a 429 is not an invitation to hammer; use our backoff.
            wait = min(wait, MAX_RETRY_AFTER) if (wait is not None and wait > 0) else delay
            if wait:
                self._sleep(wait)
            rec = self.get_json("rdap_direct", key, durl, timeout=timeout, bypass_cache=True)
        return rec

    def lookup_rdap(self, domain: str, timeout: Optional[float] = None) -> dict[str, Any]:
        """RDAP via rdap.org, with an uncached retry for .shop and a direct
        TLD-server lookup from the IANA bootstrap when rdap.org 404s."""
        domain = (domain or "").lower().strip(".")
        timeout = timeout or self.timeout
        url = f"https://rdap.org/domain/{domain}"
        tld = domain_tld(domain)
        if self.rdap_mode == "direct":
            # Skip the rdap.org redirector (its operator asks heavy users to use the
            # IANA bootstrap, RFC 9224) and go straight to the registry's RDAP server.
            rec = {"url": url, "http_status": None, "error": "rdap.org skipped (rdap_mode=direct)", "body": None}
            tried = []
        else:
            rec = self.get_json("rdap", domain, url, timeout=timeout)
            tried = [("rdap.org", rec.get("http_status") if isinstance(rec, dict) else None)]

        def _ok(r: Optional[dict]) -> bool:
            return rdap_has_registration(r) or (rdap_record_ok(r) and rdap_registration((r or {}).get("body")) is None and (r or {}).get("http_status") == 200)

        # Retry with no cache when the first answer is transient, or for .shop
        # names (the .shop registry is often the one that 429s / 404s via the
        # redirector even when the domain is still live).
        need_retry = self.rdap_mode != "direct" and (not rdap_has_registration(rec)) and (
            tld == "shop"
            or (isinstance(rec, dict) and rec.get("http_status") in RDAP_TRANSIENT)
        )
        if need_retry:
            if isinstance(rec, dict) and rec.get("http_status") in RDAP_TRANSIENT:
                wait = retry_after_from_record(rec)
                if wait is None or wait <= 0:
                    wait = self.rdap_retry_delay
                if wait and wait > 0:
                    self._sleep(min(wait, MAX_RETRY_AFTER))
            rec = self.get_json("rdap", domain, url, timeout=timeout, bypass_cache=True)
            tried.append(("rdap.org-retry", rec.get("http_status") if isinstance(rec, dict) else None))

        if rdap_has_registration(rec):
            rec = dict(rec)
            rec["rdap_source"] = "rdap.org"
            rec["rdap_tried"] = tried
            return rec

        # Direct TLD RDAP from the IANA bootstrap, used when rdap.org 404s or
        # returns no registration event. Skip the parent-TLD (e.g. Verisign
        # .com) for private SLDs — those are tried against CentralNic below.
        if not is_private_sld(domain) and (
            not tld_has_no_rdap(domain) or any(x in RDAP_OVERRIDES for x in domain_suffixes(domain))
        ):
            boot = self.get_json(
                "rdap_bootstrap",
                "dns.json",
                IANA_RDAP_BOOTSTRAP,
                timeout=timeout,
            )
            body = boot.get("body") if isinstance(boot, dict) else None
            bases = bootstrap_rdap_urls(body if isinstance(body, dict) else None, domain)
            if not bases:
                for suffix in domain_suffixes(domain):
                    if suffix in RDAP_OVERRIDES:
                        bases = RDAP_OVERRIDES[suffix]
                        break
            for base in bases:
                drec = self._rdap_direct_get(domain, base, timeout=timeout)
                tried.append((base, drec.get("http_status") if isinstance(drec, dict) else None))
                if rdap_has_registration(drec):
                    drec = dict(drec)
                    drec["rdap_source"] = "rdap_direct"
                    drec["rdap_tried"] = tried
                    return drec
                if rdap_record_ok(drec) and not rdap_has_registration(rec):
                    rec = drec

        # CentralNic private SLDs (us.com, com.co, ...) are not in the IANA
        # bootstrap under those suffixes. Their RDAP lives at
        # https://rdap.centralnic.com/<sld>/domain/<fqdn>.
        if is_private_sld(domain) and not rdap_has_registration(rec):
            for suffix in domain_suffixes(domain):
                if suffix not in CENTRALNIC_SLDS:
                    continue
                base = f"https://rdap.centralnic.com/{suffix}/"
                drec = self._rdap_direct_get(domain, base, timeout=timeout)
                tried.append((base, drec.get("http_status") if isinstance(drec, dict) else None))
                if rdap_has_registration(drec):
                    drec = dict(drec)
                    drec["rdap_source"] = "rdap_direct"
                    drec["rdap_tried"] = tried
                    return drec
                break

        if isinstance(rec, dict):
            rec = dict(rec)
            rec["rdap_source"] = rec.get("rdap_source") or ("registry" if self.rdap_mode == "direct" else "rdap.org")
            rec["rdap_tried"] = tried
        return rec

    def dns_txt(self, name: str) -> dict[str, Any]:
        key = name.lower().rstrip(".")
        hit = self._cached("dns_txt", key)
        if hit is not None:
            return hit
        record = self._doh(key, "TXT")
        record["name"] = key
        return self._store("dns_txt", key, record)

    def dns_a(self, name: str) -> dict[str, Any]:
        key = name.lower().rstrip(".")
        hit = self._cached("dns_a", key)
        if hit is not None:
            return hit
        doh = self._doh(key, "A")
        record: dict[str, Any] = {
            "name": key,
            "addresses": [r for r in doh.get("records") or [] if r],
            "error": doh.get("error") or "",
            "doh_status": doh.get("doh_status"),
        }
        return self._store("dns_a", key, record)

    def _doh(self, name: str, rtype: str) -> dict[str, Any]:
        """Query DNS-over-HTTPS, then fall back to stub DNS if every DoH path fails."""
        self.stats.dns_queries += 1
        last_err = ""
        for url_t in DOH_ENDPOINTS:
            url = url_t.format(name=name, rtype=rtype)
            headers = {"User-Agent": USER_AGENT, "Accept": "application/dns-json, application/json"}
            # get_bytes already increments http_gets; DoH is an HTTP DNS call.
            # Use a private GET so stats keep DNS and HTTP distinct? Count as DNS only.
            req = Request(url, headers=headers)
            try:
                with urlopen(req, timeout=min(self.timeout, 10.0)) as resp:
                    raw = resp.read()
                payload = json.loads(raw.decode("utf-8", errors="replace"))
                records = _parse_doh_answers(payload, rtype)
                status = payload.get("Status")
                error = ""
                if status not in (0, 3, None) and not records:
                    error = f"doh-status-{status}"
                return {"records": records, "error": error, "doh_status": status, "doh_url": url}
            except Exception as exc:
                last_err = f"{type(exc).__name__}: {exc}"
                continue
        # Stub resolver fallback (often no TXT in sandboxed networks)
        stub = _stub_dns(name, rtype, timeout=min(self.timeout, 8.0))
        if stub.get("records"):
            return stub
        if last_err:
            self.stats.errors += 1
            stub["error"] = stub.get("error") or last_err
            stub["doh_error"] = last_err
        return stub

    def check_redirect(self, domain: str, max_hops: int = 5, start_url: Optional[str] = None) -> dict[str, Any]:
        """Follow redirects from https://<domain>/ one hop at a time.

        Returns the hop chain, the final host, and the final registrable domain.
        No page body is read beyond the first bytes. Cached for six hours.
        """
        key = domain.lower().rstrip(".")
        hit = self._cached("redirect", key)
        if hit is not None:
            return hit
        import http.client

        record: dict[str, Any] = {
            "domain": key, "chain": [], "final_host": key, "final_domain": key,
            "status": None, "error": "", "fetched_at": datetime.now(timezone.utc).isoformat(),
        }
        url = start_url or f"https://{key}/"
        ctx = ssl.create_default_context()
        for _ in range(max_hops + 1):
            u = urlparse(url)
            host = (u.hostname or "").lower()
            self._throttle(url)
            self.stats.http_gets += 1
            try:
                if u.scheme == "https":
                    conn = http.client.HTTPSConnection(host, u.port or 443, timeout=min(self.timeout, 10.0), context=ctx)
                else:
                    conn = http.client.HTTPConnection(host, u.port or 80, timeout=min(self.timeout, 10.0))
                path = (u.path or "/") + (f"?{u.query}" if u.query else "")
                conn.request("GET", path, headers={"User-Agent": USER_AGENT, "Accept": "text/html,*/*"})
                resp = conn.getresponse()
                status = resp.status
                loc = resp.getheader("Location")
                resp.read(2048)
                conn.close()
            except Exception as exc:
                record["error"] = f"{type(exc).__name__}: {exc}"
                break
            record["chain"].append({"url": url, "status": status})
            record["status"] = status
            record["final_host"] = host
            if status in (301, 302, 303, 307, 308) and loc:
                from urllib.parse import urljoin
                url = urljoin(url, loc)
                if not (self.allow_private_redirects or is_public_redirect_target(url)):
                    record["error"] = "blocked_non_public_redirect_target"
                    break
                continue
            break
        record["final_domain"] = registrable(record["final_host"]) or record["final_host"]
        return self._store("redirect", key, record)


    def check_tls(self, host: str, port: int = 443) -> dict[str, Any]:
        key = f"{host}:{port}"
        hit = self._cached("tls", key)
        if hit is not None:
            return hit
        self.stats.tls_checks += 1
        record: dict[str, Any] = {
            "host": host,
            "port": port,
            "ok": False,
            "error": "",
            "not_before": "",
            "not_after": "",
            "subject": "",
            "issuer": "",
        }
        ctx = ssl.create_default_context()
        try:
            with socket.create_connection((host, port), timeout=min(self.timeout, 10.0)) as sock:
                with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                    cert = ssock.getpeercert()
            record["ok"] = True
            record["subject"] = _name_from_cert(cert, "subject")
            record["issuer"] = _name_from_cert(cert, "issuer")
            record["not_before"] = cert.get("notBefore") or ""
            record["not_after"] = cert.get("notAfter") or ""
        except ssl.SSLCertVerificationError as exc:
            record["error"] = f"invalid: {exc}"
            # Still try to pull dates from an unverified handshake
            unverified = _tls_unverified(host, port, min(self.timeout, 10.0))
            record.update({k: v for k, v in unverified.items() if v})
        except (socket.timeout, TimeoutError) as exc:
            record["error"] = f"timeout: {exc}"
            self.stats.errors += 1
        except (socket.gaierror, ConnectionRefusedError, OSError, ssl.SSLError) as exc:
            record["error"] = f"{type(exc).__name__}: {exc}"
        return self._store("tls", key, record)



def _name_from_cert(cert: dict, field: str) -> str:
    try:
        tuples = cert.get(field) or ()
        for rdn in tuples:
            for k, v in rdn:
                if k == "commonName":
                    return v
    except Exception:
        return ""
    return ""


def _tls_unverified(host: str, port: int, timeout: float) -> dict[str, str]:
    out = {"not_before": "", "not_after": "", "subject": "", "issuer": ""}
    ctx = ssl._create_unverified_context()
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                cert = ssock.getpeercert()
        out["subject"] = _name_from_cert(cert, "subject")
        out["issuer"] = _name_from_cert(cert, "issuer")
        out["not_before"] = cert.get("notBefore") or ""
        out["not_after"] = cert.get("notAfter") or ""
    except Exception:
        pass
    return out


def parse_ssl_date(value: str) -> Optional[datetime]:
    if not value:
        return None
    for fmt in ("%b %d %H:%M:%S %Y %Z", "%Y-%m-%dT%H:%M:%S%z", "%Y-%m-%d"):
        try:
            dt = datetime.strptime(value, fmt)
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
            return dt.astimezone(timezone.utc)
        except ValueError:
            continue
    return parse_dt(value)



def _parse_doh_answers(payload: dict, rtype: str) -> list[str]:
    type_code = {"A": 1, "TXT": 16, "CNAME": 5}.get(rtype.upper(), 0)
    out: list[str] = []
    for ans in payload.get("Answer") or []:
        if not isinstance(ans, dict):
            continue
        typ = ans.get("type")
        if typ not in (type_code, rtype.upper()):
            continue
        data = str(ans.get("data") or "").strip()
        if rtype.upper() == "TXT":
            # "v=spf1 ..." or ""v=spf1" "include:...""
            parts = re.findall(r'"([^"]*)"', data)
            data = "".join(parts) if parts else data.strip('"')
        out.append(data)
    return out


def _stub_dns(name: str, rtype: str, timeout: float = 8.0) -> dict[str, Any]:
    record: dict[str, Any] = {"records": [], "error": "", "via": "stub"}
    if dns is None:
        record["error"] = "dnspython-not-installed"
        return record
    try:
        resolver = dns.resolver.Resolver()
        resolver.lifetime = timeout
        answers = resolver.resolve(name, rtype)
        texts = []
        for rr in answers:
            if rtype.upper() == "TXT" and hasattr(rr, "strings"):
                parts = [s.decode("utf-8", "replace") if isinstance(s, bytes) else str(s) for s in rr.strings]
                texts.append("".join(parts))
            else:
                texts.append(str(rr).strip('"'))
        record["records"] = texts
    except Exception as exc:
        record["error"] = f"{type(exc).__name__}: {exc}"
    return record


# --- signal extractors (pure given already-fetched data) ---------------------

@dataclass
class Signal:
    name: str
    level: str  # "skip" | "flag" | "ok" | "info" | "unknown"
    reason: str
    detail: dict[str, Any] = field(default_factory=dict)


def rdap_registration(rdap_body: Optional[dict]) -> Optional[datetime]:
    if not isinstance(rdap_body, dict):
        return None
    for ev in rdap_body.get("events") or []:
        if str(ev.get("eventAction") or "").lower() == "registration":
            return parse_dt(ev.get("eventDate"))
    return None


def rdap_events(rdap_body: Optional[dict]) -> list[dict[str, Any]]:
    if not isinstance(rdap_body, dict):
        return []
    out = []
    for ev in rdap_body.get("events") or []:
        action = str(ev.get("eventAction") or "").strip()
        dt = parse_dt(ev.get("eventDate"))
        out.append({"action": action, "date": ev.get("eventDate"), "dt": dt})
    return out


def rdap_nameservers(rdap_body: Optional[dict]) -> list[str]:
    if not isinstance(rdap_body, dict):
        return []
    names = []
    for ns in rdap_body.get("nameservers") or []:
        if isinstance(ns, dict):
            name = ns.get("ldhName") or ns.get("unicodeName") or ""
        else:
            name = str(ns)
        if name:
            names.append(name.rstrip(".").lower())
    return names


def rdap_registrar(rdap_body: Optional[dict]) -> str:
    if not isinstance(rdap_body, dict):
        return ""
    for ent in rdap_body.get("entities") or []:
        roles = [str(r).lower() for r in (ent.get("roles") or [])]
        if "registrar" in roles:
            vcard = ent.get("vcardArray")
            name = _vcard_fn(vcard)
            if name:
                return name
    return ""


def _vcard_fn(vcard: Any) -> str:
    # vcardArray is typically ["vcard", [[ "fn", {}, "text", "Name" ], ...]]
    try:
        items = vcard[1] if isinstance(vcard, list) and len(vcard) > 1 else []
        for item in items:
            if isinstance(item, list) and item and item[0] == "fn":
                return str(item[-1])
    except Exception:
        return ""
    return ""


def rdap_privacy_redacted(rdap_body: Optional[dict]) -> bool:
    if not isinstance(rdap_body, dict):
        return False
    blob = json.dumps(rdap_body).lower()
    markers = (
        "redacted for privacy",
        "data redacted",
        "privacyprotect",
        "whois privacy",
        "redacted",
        "contact disabled",
        "gdpr",
    )
    # Only treat as privacy if remarks/entities mention it; "redacted" in
    # an official RDAP remarks type is the usual pattern.
    if "redacted" in blob or "privacy" in blob:
        return True
    return any(m in blob for m in markers)


def age_signal(
    reg: Optional[datetime],
    now: datetime,
    source: str = "rdap",
    is_proxy: bool = False,
    unavailable: bool = False,
) -> Signal:
    """Classify domain age.

    ``source`` is ``rdap``, ``rdap_direct``, ``whois``, ``crtsh_proxy``, or
    ``live_cert_proxy``. A proxy date is used for the age thresholds and
    points, but is not stored as ``registered`` and uses distinct reasons
    so callers can tell it apart from a real registration date.
    """
    if reg is None and unavailable:
        # The registry gives no public creation date (or has no RDAP and WHOIS
        # was empty). "Unknown" is not evidence of a young domain: no flag.
        return Signal(
            "age",
            "unknown",
            "age_unavailable_tld",
            {"age_days": None, "registered": None, "age_source": source or "none", "age_is_proxy": False},
        )
    if reg is None:
        return Signal(
            "age",
            "flag",
            "age_unverified",
            {"age_days": None, "registered": None, "age_source": source or "none", "age_is_proxy": False},
        )
    if is_proxy and source == "live_cert_proxy":
        # The live certificate's notBefore is its latest renewal (Let's Encrypt renews
        # every ~60 days), not the domain's age. Treating it as an age made long-
        # established shops look brand new, so it is evidence of nothing here.
        # If the registry also withholds dates, "unknown" is the honest result.
        reason = "age_unavailable_tld" if unavailable else "age_unverified"
        return Signal(
            "age",
            "unknown" if unavailable else "flag",
            reason,
            {"age_days": None, "registered": None, "age_source": source, "age_is_proxy": True,
             "age_proxy_date": reg.isoformat(), "note": "live certificate renewal date, not domain age"},
        )
    age = days_between(now, reg)
    detail = {
        "age_days": round(age, 2),
        "registered": None if is_proxy else reg.isoformat(),
        "age_source": source,
        "age_is_proxy": bool(is_proxy),
        "age_proxy_date": reg.isoformat() if is_proxy else None,
    }
    if is_proxy:
        if age < AGE_SKIP_DAYS:
            return Signal("age", "skip", "age_proxy_under_60d", detail)
        if age < AGE_FLAG_DAYS:
            return Signal("age", "flag", "age_proxy_60d_to_1y", detail)
        return Signal("age", "ok", "age_proxy_over_1y", detail)
    if age < AGE_SKIP_DAYS:
        return Signal("age", "skip", "age_under_60d", detail)
    if age < AGE_FLAG_DAYS:
        return Signal("age", "flag", "age_60d_to_1y", detail)
    return Signal("age", "ok", "age_over_1y", detail)


def idn_signals_for(domain: str) -> list[Signal]:
    """Flag IDN names that mix scripts inside one label (homograph spoofing).

    Pure-script IDNs (e.g. all-Latin umlauts like xn--bcher-kva.de) are fine
    and only get an informational signal.
    """
    import unicodedata

    labels = [lab for lab in domain.split(".") if lab.startswith("xn--")]
    if not labels:
        return []
    out: list[Signal] = []
    decoded_all = []
    mixed = []
    for lab in labels:
        try:
            uni = lab.encode("ascii").decode("idna")
        except UnicodeError:
            mixed.append(lab)
            continue
        decoded_all.append(uni)
        scripts = set()
        for ch in uni:
            if ch.isalpha():
                scripts.add(unicodedata.name(ch, "UNKNOWN").split(" ")[0])
        if len(scripts) > 1:
            mixed.append(uni)
    detail = {"unicode": decoded_all, "mixed_script_labels": mixed}
    if mixed:
        out.append(Signal("idn", "flag", "idn_mixed_script", detail))
    else:
        out.append(Signal("idn", "ok", "idn_domain", detail))
    return out


def change_signal(reg: Optional[datetime], events: list[dict], now: datetime) -> Signal:
    """FLAG if a change event is in the first 120 days of life AND recent.

    RDAP typically exposes only the *latest* last-changed date, not a full
    history. A 20-year-old domain whose last change was last week will not
    flag, because that change is not in the first 120 days. We also ignore
    'last changed' within 48 hours of registration as initial provisioning.
    """
    detail: dict[str, Any] = {"events": [], "flagged_event": None}
    candidates = []
    for ev in events:
        action = (ev.get("action") or "").strip()
        low = action.lower()
        if low in SKIP_EVENT_ACTIONS or not ev.get("dt"):
            continue
        if low not in CHANGE_ACTIONS and "change" not in low and "transfer" not in low:
            continue
        dt: datetime = ev["dt"]
        rec = {"action": action, "date": ev.get("date")}
        detail["events"].append(rec)
        if reg is not None:
            since_reg_hours = (dt - reg).total_seconds() / 3600.0
            since_reg_days = since_reg_hours / 24.0
            rec["days_after_registration"] = round(since_reg_days, 3)
            # Initial provision: last changed a few hours after create
            if "transfer" not in low and since_reg_hours >= 0 and since_reg_hours <= CHANGE_PROVISION_GRACE_HOURS:
                rec["ignored"] = "initial_provision"
                continue
            if since_reg_days < 0:
                continue
            early = since_reg_days <= CHANGE_EARLY_LIFE_DAYS
        else:
            early = False
        recent = days_between(now, dt) <= CHANGE_RECENT_DAYS
        rec["early_life"] = early
        rec["recent"] = recent
        if early and recent:
            candidates.append(rec)
    if candidates:
        detail["flagged_event"] = candidates[0]
        return Signal("change", "flag", "early_life_change_recent", detail)
    return Signal("change", "ok", "no_recent_early_life_change", detail)


# Transport-level failures: the host did not complete a handshake at all. A dead store
# and a network that filters the connection look the same from here, so these are
# "unreachable", not "bad certificate".
_UNREACHABLE_TOKENS = ("timeout", "timed out", "refused", "gaierror", "nameresolution", "name or service",
                       "unexpected_eof", "eof occurred", "reset", "broken pipe", "unreachable", "no route",
                       "connection aborted", "nodename")


def ssl_live_signal(tls: dict[str, Any], now: datetime, age_days: Optional[float]) -> Signal:
    if not tls:
        return Signal("ssl_live", "unknown", "ssl_not_checked", {})
    err = tls.get("error") or ""
    not_after = parse_ssl_date(tls.get("not_after") or "")
    not_before = parse_ssl_date(tls.get("not_before") or "")
    detail = {
        "ok": bool(tls.get("ok")),
        "error": err,
        "not_before": tls.get("not_before"),
        "not_after": tls.get("not_after"),
        "issuer": tls.get("issuer"),
        "host": tls.get("host"),
    }
    if tls.get("ok"):
        if not_after and not_after < now:
            # handshake said ok but date is expired (clock skew / cache)
            level = "skip" if (age_days is not None and age_days < AGE_FLAG_DAYS) else "flag"
            return Signal("ssl_live", level, "ssl_expired", detail)
        return Signal("ssl_live", "ok", "ssl_valid", detail)
    # failed
    reason = "ssl_missing_or_invalid"
    low = err.lower()
    if "expired" in low or (not_after and not_after < now):
        reason = "ssl_expired"
    elif any(t in low for t in _UNREACHABLE_TOKENS):
        reason = "ssl_unreachable"
    elif "invalid" in low or "verification" in low or "certificate" in low:
        reason = "ssl_invalid"
    # For an otherwise-new domain (< 1 year), a bad cert is SKIP-worthy
    # (reinforces a <60d skip; on a 60d–1y domain it remains a flag).
    if age_days is not None and age_days < AGE_SKIP_DAYS:
        return Signal("ssl_live", "skip", reason, detail)
    if age_days is not None and age_days < AGE_FLAG_DAYS:
        return Signal("ssl_live", "flag", reason, detail)
    return Signal("ssl_live", "flag", reason, detail)


def crtsh_first_issuance(crtsh_record: Optional[dict]) -> tuple[Optional[datetime], dict]:
    detail: dict[str, Any] = {"error": "", "http_status": None, "cert_count": 0, "first_not_before": None}
    if not crtsh_record:
        detail["error"] = "not-fetched"
        return None, detail
    detail["http_status"] = crtsh_record.get("http_status")
    detail["error"] = crtsh_record.get("error") or ""
    body = crtsh_record.get("body")
    if not isinstance(body, list):
        if not detail["error"]:
            detail["error"] = "no-json-list"
        return None, detail
    dates = []
    for row in body:
        if not isinstance(row, dict):
            continue
        for key in ("not_before", "entry_timestamp"):
            dt = parse_dt(str(row.get(key) or "").replace(" ", "T") + ("Z" if row.get(key) and "Z" not in str(row.get(key)) and "+" not in str(row.get(key)) else ""))
            if dt:
                dates.append(dt)
                break
            # crt.sh uses "YYYY-MM-DDTHH:MM:SS.mmm"
            raw = str(row.get(key) or "")
            dt = parse_dt(raw.replace(" ", "T"))
            if dt:
                dates.append(dt)
                break
    detail["cert_count"] = len(body)
    if not dates:
        if not detail["error"]:
            detail["error"] = "no-dates"
        return None, detail
    first = min(dates)
    detail["first_not_before"] = first.isoformat()
    return first, detail


def first_cert_signal(
    first: Optional[datetime],
    first_detail: dict,
    reg: Optional[datetime],
    now: datetime,
) -> Signal:
    detail = dict(first_detail)
    if first is None:
        # Flaky/missing crt.sh must not force a flag on its own.
        return Signal("ssl_first_cert", "unknown", "first_cert_unknown", detail)
    if reg is None:
        return Signal("ssl_first_cert", "unknown", "first_cert_no_reg_date", detail)
    lag = days_between(first, reg)
    age = days_between(now, reg)
    detail["days_after_registration"] = round(lag, 3)
    detail["age_days"] = round(age, 2)
    if age < AGE_FLAG_DAYS and 0 <= lag <= FIRST_CERT_NEAR_REG_DAYS:
        return Signal("ssl_first_cert", "flag", "first_cert_within_7d_of_registration", detail)
    return Signal("ssl_first_cert", "ok", "first_cert_not_near_new_registration", detail)


def _spf_records(txts: list[str]) -> list[str]:
    return [t for t in txts if t.lower().startswith("v=spf1")]


def _dmarc_records(txts: list[str]) -> list[str]:
    return [t for t in txts if t.lower().startswith("v=dmarc1")]


def _spf_all_qualifier(spf: str) -> Optional[str]:
    # Match the `all` mechanism with its qualifier. Bare `all` means +all.
    m = re.search(r"(?:^|\s)([~+\-?]?)all(?:\s|$)", spf, re.IGNORECASE)
    if not m:
        return None
    q = m.group(1)
    return q if q else "+"



def _lookup_failed(txt: dict[str, Any]) -> bool:
    """True when the lookup itself failed, not when the name has no TXT."""
    err = str(txt.get("error") or "")
    if not err:
        return False
    # NXDOMAIN / empty NOERROR are successful "there is no record" answers.
    soft = ("NXDOMAIN", "NoAnswer", "NoNameservers", "doh-status-3")
    if any(s in err for s in soft):
        return False
    return True


def email_auth_signals(
    spf_txt: dict[str, Any],
    dmarc_txt: dict[str, Any],
    dkim_by_selector: dict[str, dict[str, Any]],
) -> list[Signal]:
    signals: list[Signal] = []
    spf_recs = _spf_records(spf_txt.get("records") or [])
    spf_detail = {"records": spf_recs, "error": spf_txt.get("error") or ""}
    spf_failed = _lookup_failed(spf_txt) and not spf_recs
    if spf_failed:
        signals.append(Signal("spf", "unknown", "spf_lookup_failed", spf_detail))
    elif not spf_recs:
        signals.append(Signal("spf", "flag", "spf_missing", spf_detail))
    else:
        bad = []
        for rec in spf_recs:
            q = _spf_all_qualifier(rec)
            if q in {"+", "?"}:
                bad.append({"record": rec, "all": f"{q}all"})
        if bad:
            spf_detail["bad_all"] = bad
            signals.append(Signal("spf", "flag", "spf_permissive_all", spf_detail))
        else:
            signals.append(Signal("spf", "ok", "spf_present", spf_detail))

    dmarc_recs = _dmarc_records(dmarc_txt.get("records") or [])
    dmarc_detail = {"records": dmarc_recs, "error": dmarc_txt.get("error") or ""}
    dmarc_failed = _lookup_failed(dmarc_txt) and not dmarc_recs
    if dmarc_failed:
        signals.append(Signal("dmarc", "unknown", "dmarc_lookup_failed", dmarc_detail))
    elif not dmarc_recs:
        signals.append(Signal("dmarc", "flag", "dmarc_missing", dmarc_detail))
    else:
        signals.append(Signal("dmarc", "ok", "dmarc_present", dmarc_detail))

    found = []
    for sel, rec in dkim_by_selector.items():
        txts = rec.get("records") or []
        if any("v=DKIM1" in t or "k=" in t or "p=" in t for t in txts):
            found.append(sel)
    dkim_detail = {"selectors_tried": list(dkim_by_selector), "found": found}
    if found:
        signals.append(Signal("dkim", "info", "dkim_found", dkim_detail))
    else:
        # Never flag on DKIM alone.
        signals.append(Signal("dkim", "info", "dkim_unknown", dkim_detail))
    return signals


# --- verdict -----------------------------------------------------------------

@dataclass
class GateResult:
    domain: str
    verdict: str
    reasons: list[str]
    age_days: Optional[float]
    registered: Optional[str]
    registrar: str
    nameservers: list[str]
    signals: list[dict[str, Any]]
    info: dict[str, Any] = field(default_factory=dict)

    def compact_line(self) -> str:
        if self.age_days is None:
            age = "age=?"
        else:
            suffix = "(proxy)" if (self.info or {}).get("age_is_proxy") else ""
            age = f"age={self.age_days:.0f}d{suffix}"
        reasons = ",".join(self.reasons) if self.reasons else "-"
        registrar = self.registrar.replace(" ", "_") if self.registrar else "-"
        ns = ",".join(self.nameservers[:4]) if self.nameservers else "-"
        line = f"{self.domain}\t{self.verdict}\t{age}\treasons={reasons}\tregistrar={registrar}\tns={ns}"
        return line + _tp.compact_suffix(self.signals)


def result_payload(result: "GateResult", score: bool = False) -> dict[str, Any]:
    """Serialize a result, always attaching the advisory disclaimer."""
    row = asdict(result)
    row["disclaimer"] = DISCLAIMER
    if score:
        row["score"] = score_result(result)
    return row


def combine_verdict(domain: str, signals: list[Signal], info: dict[str, Any]) -> GateResult:
    reasons: list[str] = []
    age_sig = next((s for s in signals if s.name == "age"), None)
    age_days = None
    registered = None
    if age_sig:
        age_days = (age_sig.detail or {}).get("age_days")
        registered = (age_sig.detail or {}).get("registered")
        info.setdefault("age_source", (age_sig.detail or {}).get("age_source"))
        info.setdefault("age_is_proxy", (age_sig.detail or {}).get("age_is_proxy"))
        if (age_sig.detail or {}).get("age_proxy_date"):
            info.setdefault("age_proxy_date", age_sig.detail.get("age_proxy_date"))

    skip_reasons = [s.reason for s in signals if s.level == "skip"]
    flag_reasons = [s.reason for s in signals if s.level == "flag"]

    # Hard rule: under 60 days is always SKIP. Other skip-worthy signals
    # (bad TLS on a new domain) are attached as reasons.
    if age_sig and age_sig.level == "skip":
        verdict = "SKIP"
        reasons = skip_reasons + [s.reason for s in signals if s.level == "flag"]
    elif flag_reasons:
        verdict = "FLAG"
        reasons = flag_reasons
    else:
        verdict = "PASS"
        reasons = (
            [s.reason for s in signals if s.level == "ok" and s.name == "age"]
            or [s.reason for s in signals if s.level == "unknown" and s.name == "age"]
            or ["clean"]
        )

    return GateResult(
        domain=domain,
        verdict=verdict,
        reasons=reasons,
        age_days=age_days,
        registered=registered,
        registrar=info.get("registrar") or "",
        nameservers=info.get("nameservers") or [],
        signals=[asdict(s) for s in signals],
        info={k: v for k, v in info.items() if k not in {"registrar", "nameservers"}},
    )


# --- weighted score (0-100+) -------------------------------------------------
# A second, additive view of the same signals for callers that want a number
# and a BLOCK / REVIEW / PASS band instead of SKIP / FLAG / PASS.

def age_points(days: Optional[float]) -> int:
    if days is None:
        return 15
    return 40 if days < 30 else 30 if days < 60 else 20 if days < 180 else 12 if days < 365 else 0


SCORE_WEIGHTS = {
    # input that is not a registrable domain at all: never "PASS"
    "invalid_domain": 50,
    # TLS
    "ssl_invalid": 25, "ssl_missing": 25, "ssl_expired": 25,
    "ssl_missing_or_invalid": 25, "ssl_unreachable": 15,
    # registration changes / certificates
    "early_life_change_recent": 20,
    "first_cert_within_7d_of_registration": 10, "first_cert_near_registration": 10,
    # email authentication
    "spf_missing": 8, "spf_permissive": 8, "spf_permissive_all": 8, "dmarc_missing": 5,
    # v3 additions
    "platform_subdomain": 25, "idn_mixed_script": 20,
    "redirect_offsite": 10, "redirect_target_new_domain": 25,
    # Opt-in Trustpilot. no_profile is informational (+8, verdict unchanged).
    # A low TrustScore is a flag; weights differ by review count. See
    # domain_gate_trustpilot. Under 20 reviews scores 0 and is not listed here.
    **_tp.TRUSTPILOT_POINTS,
}
SSL_REASONS = {"ssl_invalid", "ssl_missing", "ssl_expired", "ssl_missing_or_invalid", "ssl_unreachable"}
BLOCK_AT = 50
REVIEW_AT = 25


def score_band(score: int) -> str:
    return "BLOCK" if score >= BLOCK_AT else "REVIEW" if score >= REVIEW_AT else "PASS"


def live_status(signals: list[dict[str, Any]]) -> str:
    """live | live_bad_tls | dead | unknown, from the live TLS signal."""
    ssl_sig = next((x for x in signals if x.get("name") == "ssl_live"), None)
    if not ssl_sig:
        return "unknown"
    detail = ssl_sig.get("detail") or {}
    err = (detail.get("error") or "").lower()
    reason = ssl_sig.get("reason") or ""
    if reason == "ssl_valid" or detail.get("ok"):
        return "live"
    dead_tokens = _UNREACHABLE_TOKENS + ("connection", "not known")
    if reason == "ssl_unreachable" or any(t in err for t in dead_tokens):
        return "dead"
    if reason in ("ssl_invalid", "ssl_expired", "ssl_missing", "ssl_missing_or_invalid"):
        return "live_bad_tls"
    return "unknown"


def score_result(res: "GateResult") -> dict[str, Any]:
    """Additive score for a GateResult. Allowlisted names score 0.

    Missing age is +15 (``age_unverified``); an age that is unavailable by
    registry policy (``age_unavailable_tld``) is 0 so legitimate shops on
    .au / .jp / .de style registries are not penalised for the registry's
    silence. Dead-host TLS failures are reported separately so a caller can
    exclude them (``score_excluding_dead_ssl``). Opt-in Trustpilot points
    are included: a missing profile is +8 even though it is informational,
    and a low TrustScore is weighted by review count (see
    ``domain_gate_trustpilot``). ``trustpilot_unavailable`` adds nothing.
    """
    sigs = res.signals or []
    if any(x.get("reason") == "allowlist" for x in sigs):
        return {"score": 0, "score_excluding_dead_ssl": 0, "band": "PASS", "points": [], "live_status": "unknown"}
    pts: list[str] = []
    total = 0
    age_sig = next((x for x in sigs if x.get("name") == "age"), None)
    if age_sig and age_sig.get("reason") != "age_unavailable_tld":
        ap = age_points(res.age_days)
        if ap:
            pts.append(f"no registration date +{ap}" if res.age_days is None else f"age {int(res.age_days)}d +{ap}")
            total += ap
    ssl_pts = 0
    for x in sigs:
        reason = x.get("reason") or ""
        level = x.get("level") or ""
        scored = level in ("flag", "skip") or (level == "info" and reason in _tp.TRUSTPILOT_INFO_REASONS)
        if scored and reason in SCORE_WEIGHTS:
            w = SCORE_WEIGHTS[reason]
            total += w
            if reason in SSL_REASONS:
                ssl_pts += w
            pts.append(f"{reason} +{w}")
    status = live_status(sigs)
    ex = total - (ssl_pts if status == "dead" else 0)
    return {
        "score": total,
        "score_excluding_dead_ssl": ex,
        "band": score_band(total),
        "band_excluding_dead_ssl": score_band(ex),
        "points": pts,
        "live_status": status,
    }


# --- orchestration -----------------------------------------------------------

class DomainGate:
    def __init__(
        self,
        fetcher: Optional[Fetcher] = None,
        cache_dir: Optional[Path] = None,
        timeout: float = DEFAULT_TIMEOUT,
        refresh: bool = False,
        allow: Optional[Iterable[str]] = None,
        now: Optional[datetime] = None,
        optional: bool = True,
        redirects: bool = False,
        trustpilot: bool = False,
        _depth: int = 0,
    ):
        cache = DiskCache(Path(cache_dir) if cache_dir else None)
        self.fetcher = fetcher or Fetcher(cache=cache, timeout=timeout, refresh=refresh)
        self.allow = [registrable(a) for a in (allow or []) if a]
        self._fixed_now = utcnow(now) if now is not None else None
        self.optional = optional
        self.trustpilot = trustpilot
        self.timeout = timeout
        self.allow_private_redirects = False  # tests only: lets redirects hit a local server
        self.redirects = redirects
        self._depth = _depth

    @property
    def now(self) -> datetime:
        """Pinned by ``now=``/--as-of, otherwise the current time at each use, so a
        long-lived gate (the MCP server) does not age domains from its start time."""
        return self._fixed_now if self._fixed_now is not None else utcnow(None)

    @property
    def stats(self) -> CallStats:
        return self.fetcher.stats

    def evaluate(self, domain: str) -> GateResult:
        original = (domain or "").strip()
        domain = registrable(domain)
        if not domain or "." not in domain:
            return GateResult(
                domain=original,
                verdict="FLAG",
                reasons=["invalid_domain"],
                age_days=None,
                registered=None,
                registrar="",
                nameservers=[],
                signals=[asdict(Signal("input", "flag", "invalid_domain", {}))],
            )
        if is_allowlisted(domain, self.allow):
            marketplace = domain in MARKETPLACE_DOMAINS
            sigs = [Signal("allowlist", "ok", "allowlist", {"source": "built-in-or-allow"})]
            reasons = ["allowlist"]
            if marketplace:
                reasons.append("marketplace_seller_unvetted")
                sigs.append(Signal("marketplace", "ok", "marketplace_seller_unvetted",
                                   {"note": "domain trusted; individual sellers are not assessed"}))
            return GateResult(
                domain=domain,
                verdict="PASS",
                reasons=reasons,
                age_days=None,
                registered=None,
                registrar="",
                nameservers=[],
                signals=[asdict(x) for x in sigs],
                info={"skipped_lookups": True, "marketplace": marketplace},
            )

        kind = domain_kind(domain)
        if kind == "platform_subdomain":
            suffix, _ = public_suffix(domain)
            return GateResult(
                domain=domain,
                verdict="FLAG",
                reasons=["platform_subdomain"],
                age_days=None,
                registered=None,
                registrar="",
                nameservers=[],
                signals=[asdict(Signal("platform", "flag", "platform_subdomain", {
                    "platform_suffix": suffix,
                    "note": "storefront on a shared platform domain; domain age and email auth describe the platform, not the shop",
                }))],
                info={"skipped_lookups": True, "platform_suffix": suffix},
            )
        idn_signals = idn_signals_for(domain)

        signals: list[Signal] = []
        info: dict[str, Any] = {}

        reg: Optional[datetime] = None
        events: list = []
        age_source = "rdap"
        age_is_proxy = False
        age_date: Optional[datetime] = None
        whois_rec = None
        cached_reg = None
        cached_first: Optional[datetime] = None
        cached_first_detail: Optional[dict] = None
        if not getattr(self.fetcher, "refresh", False):
            getter = getattr(self.fetcher, "get_cached_reg_date", None)
            if callable(getter):
                cached_reg = getter(domain)

        if cached_reg:
            info["reg_cache_hit"] = True
            info["registrar"] = cached_reg.get("registrar") or ""
            info["nameservers"] = cached_reg.get("nameservers") or []
            info["privacy_redacted"] = cached_reg.get("privacy_redacted")
            events = cached_reg.get("events") or []
            age_source = cached_reg.get("source") or "rdap"
            age_is_proxy = bool(cached_reg.get("is_proxy"))
            age_date = parse_dt(cached_reg.get("date"))
            reg = None if age_is_proxy else age_date
            cached_first = parse_dt(cached_reg.get("first_not_before"))
            cached_first_detail = cached_reg.get("first_cert_detail")
        else:
            lookup = getattr(self.fetcher, "lookup_rdap", None)
            if callable(lookup):
                rdap_rec = lookup(domain, timeout=self.timeout)
            else:
                rdap_rec = self.fetcher.get_json("rdap", domain, f"https://rdap.org/domain/{domain}", timeout=self.timeout)
            body = rdap_rec.get("body") if isinstance(rdap_rec, dict) else None
            if not isinstance(body, dict):
                body = None
            reg = rdap_registration(body)
            events = rdap_events(body)
            info["registrar"] = rdap_registrar(body)
            info["nameservers"] = rdap_nameservers(body)
            info["privacy_redacted"] = rdap_privacy_redacted(body)
            info["rdap_http_status"] = rdap_rec.get("http_status") if isinstance(rdap_rec, dict) else None
            info["rdap_source"] = (rdap_rec or {}).get("rdap_source") if isinstance(rdap_rec, dict) else None
            info["rdap_tried"] = (rdap_rec or {}).get("rdap_tried") if isinstance(rdap_rec, dict) else None
            age_source = "rdap_direct" if info.get("rdap_source") == "rdap_direct" else "rdap"
            age_is_proxy = False

            # WHOIS fallback for TLDs with no RDAP (.de) and private SLDs (.us.com).
            if reg is None and not date_withheld(domain) and (
                is_private_sld(domain) or tld_has_no_rdap(domain) or whois_server_for(domain)
            ):
                whois_fn = getattr(self.fetcher, "whois_lookup", None)
                if callable(whois_fn):
                    whois_rec = whois_fn(domain)
                    created = None
                    if isinstance(whois_rec, dict):
                        created = whois_rec.get("created_dt") or parse_dt(whois_rec.get("created"))
                        info["whois_server"] = whois_rec.get("server")
                        info["whois_error"] = whois_rec.get("error") or ""
                        info["whois_changed"] = whois_rec.get("changed")
                        info["whois_created"] = whois_rec.get("created")
                    if created is not None:
                        reg = created
                        age_source = "whois"

        # Live TLS on apex, then www if apex failed to connect. Needed both
        # as a signal and as a last-resort age proxy (certificate notBefore).
        tls = self.fetcher.check_tls(domain)
        if not tls.get("ok") and _tls_should_try_www(tls):
            tls_www = self.fetcher.check_tls(f"www.{domain}")
            if tls_www.get("ok") or (tls_www.get("error") and "invalid" in (tls_www.get("error") or "").lower()):
                tls = tls_www

        if cached_reg is not None and cached_first_detail is not None:
            first, first_detail = cached_first, dict(cached_first_detail or {"error": "cached", "http_status": None, "cert_count": 0, "first_not_before": None})
            if first is not None:
                first_detail.setdefault("first_not_before", first.isoformat())
        elif reg is not None and days_between(self.now, reg) >= AGE_FLAG_DAYS:
            # crt.sh is slow and flaky, and an established registration answers
            # both questions it exists for (age proxy, first-cert-near-registration
            # only matters under a year old). Skip it.
            first = None
            first_detail = {"error": "skipped_established_domain", "http_status": None,
                            "cert_count": 0, "first_not_before": None}
        else:
            crtsh = self.fetcher.get_json(
                "crtsh",
                domain,
                f"https://crt.sh/?q={domain}&output=json",
                timeout=CRTSH_TIMEOUT,
            )
            first, first_detail = crtsh_first_issuance(crtsh)

        # Certificate age proxy when no registration date is available.
        # The first crt.sh issuance is a lower bound on domain age; the live
        # certificate's notBefore is used only if crt.sh has no date.
        # This date is NEVER treated as a real registration (it does not
        # feed first_cert_near_registration or early-life change).
        if not cached_reg:
            if reg is None:
                proxy = first or parse_ssl_date(tls.get("not_before") or "")
                if proxy is not None:
                    age_is_proxy = True
                    age_source = "crtsh_proxy" if first is not None else "live_cert_proxy"
                    # Use a separate variable for the age date so `reg` stays None.
                    age_date = proxy
                else:
                    age_date = None
            else:
                age_date = reg
            if age_date is not None and age_source != "live_cert_proxy":
                putter = getattr(self.fetcher, "put_cached_reg_date", None)
                if callable(putter):
                    putter(
                        domain,
                        date=age_date,
                        source=age_source,
                        is_proxy=age_is_proxy,
                        events=events,
                        registrar=info.get("registrar") or "",
                        nameservers=info.get("nameservers") or [],
                        privacy_redacted=info.get("privacy_redacted"),
                        first_not_before=first,
                        first_cert_detail=first_detail,
                    )

        only_live_cert = age_is_proxy and age_source == "live_cert_proxy"
        blind = bool(
            (age_date is None or only_live_cert)
            and not is_private_sld(domain)
            and (date_withheld(domain) or tld_has_no_rdap(domain))
        )
        if blind:
            info["age_unavailable_reason"] = "date_withheld_by_registry" if date_withheld(domain) else "tld_has_no_rdap"
        age = age_signal(age_date, self.now, source=age_source, is_proxy=age_is_proxy, unavailable=blind)
        signals.append(age)

        signals.append(change_signal(reg, events, self.now))
        signals.extend(idn_signals)

        age_days = age.detail.get("age_days") if age.detail else None
        signals.append(ssl_live_signal(tls, self.now, age_days))
        # first_cert_near_registration only against a real registration date.
        signals.append(first_cert_signal(first, first_detail, reg, self.now))

        spf_txt = self.fetcher.dns_txt(domain)
        dmarc_txt = self.fetcher.dns_txt(f"_dmarc.{domain}")
        dkim_by_sel = {}
        for sel in DKIM_SELECTORS:
            dkim_by_sel[sel] = self.fetcher.dns_txt(f"{sel}._domainkey.{domain}")
        signals.extend(email_auth_signals(spf_txt, dmarc_txt, dkim_by_sel))

        if self.trustpilot:
            signals.append(self._trustpilot_signal(domain))

        if self.redirects and self._depth == 0 and hasattr(self.fetcher, "check_redirect"):
            signals.extend(self._redirect_signals(domain, info))

        if self.optional:
            info.update(self._optional(domain, info.get("nameservers") or []))

        return combine_verdict(domain, signals, info)

    def _redirect_signals(self, domain: str, info: dict[str, Any]) -> list[Signal]:
        """A store that bounces visitors to a different registrable domain is
        really that other domain. Flag it, and judge the target's age too."""
        rec = self.fetcher.check_redirect(domain)
        final = (rec or {}).get("final_domain") or domain
        info["redirect_chain"] = [h.get("url") for h in (rec or {}).get("chain") or []]
        if not final or final == domain:
            return []
        info["redirect_to"] = final
        if is_allowlisted(final, self.allow):
            return [Signal("redirect", "ok", "redirect_to_known_retailer", {"to": final})]
        target = DomainGate(
            fetcher=self.fetcher, now=self.now, optional=False, allow=self.allow,
            timeout=self.timeout, redirects=False, trustpilot=False, _depth=1,
        ).evaluate(final)
        info["redirect_target_verdict"] = target.verdict
        info["redirect_target_age_days"] = target.age_days
        detail = {"to": final, "target_verdict": target.verdict, "target_age_days": target.age_days}
        sigs = [Signal("redirect", "flag", "redirect_offsite", detail)]
        if target.verdict == "SKIP":
            sigs.append(Signal("redirect", "flag", "redirect_target_new_domain", detail))
        return sigs

    def _trustpilot_signal(self, domain: str) -> Signal:
        """One reputation signal. A failure here is ``unavailable``, never an exception."""
        url = _tp.profile_url(domain)
        try:
            fn = getattr(self.fetcher, "lookup_trustpilot", None)
            if not callable(fn):
                rec: Any = {"unavailable": True, "error": "unsupported", "domain": domain, "profile_found": None, "profile_url": url}
            else:
                rec = fn(domain, timeout=min(self.timeout, _tp.TRUSTPILOT_TIMEOUT))
            if not isinstance(rec, dict):
                rec = {"unavailable": True, "error": "bad_result", "domain": domain, "profile_found": None, "profile_url": url}
        except Exception:
            rec = {"unavailable": True, "error": "error", "domain": domain, "profile_found": None, "profile_url": url}
        assessed = _tp.assess_profile(rec)
        return Signal(assessed["name"], assessed["level"], assessed["reason"], assessed["detail"])

    def _optional(self, domain: str, nameservers: list[str]) -> dict[str, Any]:
        out: dict[str, Any] = {}
        # Wayback first-seen (informational; failures are swallowed).
        cdx = self.fetcher.get_json(
            "wayback",
            domain,
            f"https://web.archive.org/cdx/search/cdx?url={domain}&matchType=host&output=json&fl=timestamp,original,statuscode&limit=1",
            timeout=min(self.timeout, 12.0),
        )
        first_seen = None
        body = cdx.get("body") if isinstance(cdx, dict) else None
        if isinstance(body, list) and len(body) >= 2:
            row = body[1]
            ts = row[0] if isinstance(row, list) and row else None
            if ts:
                first_seen = str(ts)
        elif isinstance(cdx, dict) and cdx.get("text"):
            # non-json fallback: first data line
            lines = [ln for ln in str(cdx.get("text")).splitlines() if ln and not ln.startswith("[")]
            if lines:
                first_seen = lines[0].split()[0]
        out["wayback_first_seen"] = first_seen
        out["wayback_error"] = (cdx or {}).get("error") or ""

        a = self.fetcher.dns_a(domain)
        addrs = a.get("addresses") or []
        out["ipv4"] = addrs
        if addrs:
            ip = addrs[0]
            ipinfo = self.fetcher.get_json("ipinfo", ip, f"https://ipinfo.io/{ip}/json", timeout=min(self.timeout, 10.0))
            ibody = ipinfo.get("body") if isinstance(ipinfo, dict) else None
            if isinstance(ibody, dict):
                out["ipinfo"] = {
                    "ip": ibody.get("ip") or ip,
                    "org": ibody.get("org") or "",
                    "asn": (ibody.get("org") or "").split(" ")[0] if ibody.get("org") else "",
                    "city": ibody.get("city") or "",
                    "country": ibody.get("country") or "",
                }
            else:
                out["ipinfo_error"] = (ipinfo or {}).get("error") or "no-body"
        return out


def _tls_should_try_www(tls: dict[str, Any]) -> bool:
    err = (tls.get("error") or "").lower()
    if tls.get("ok"):
        return False
    return any(k in err for k in _UNREACHABLE_TOKENS + ("connection",))


def evaluate_many(
    domains: Iterable[str],
    gate: DomainGate,
) -> list[GateResult]:
    seen = set()
    results = []
    for raw in domains:
        raw = (raw or "").strip()
        if not raw or raw.startswith("#"):
            continue
        d = registrable(raw) or raw.lower()
        if d in seen:
            continue
        seen.add(d)
        results.append(gate.evaluate(raw if not registrable(raw) else d))
    return results


# --- CLI ---------------------------------------------------------------------

def _read_domains(args: list[str]) -> list[str]:
    items = list(args)
    if not items or items == ["-"]:
        items = [ln.strip() for ln in sys.stdin if ln.strip()]
    return items


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        description="Store-domain safety gate: public registration, TLS, and mail-auth signals, plus an optional Trustpilot check.",
        epilog="Advisory only. Results are domain signals, not a determination that any site is a scam. "
        "There may be false positives and negatives. No warranty (MIT). Verify before buying. See DISCLAIMER.md.",
    )
    p.add_argument("domains", nargs="*", help="Domains to check (or stdin)")
    p.add_argument("--json", action="store_true", help="JSON rows (one object per domain, or an array)")
    p.add_argument("--as-of", dest="as_of", default=None, help="UTC date or ISO datetime to treat as now (e.g. 2026-11-30)")
    p.add_argument("--cache-dir", default=str(Path(__file__).resolve().parent / "cache"))
    p.add_argument("--allow", action="append", default=[], help="Extra allowlisted domain (repeatable)")
    p.add_argument("--refresh", action="store_true", help="Ignore cache and re-fetch")
    p.add_argument("--timeout", type=float, default=DEFAULT_TIMEOUT)
    p.add_argument("--no-optional", action="store_true", help="Skip Wayback and ipinfo lookups")
    p.add_argument(
        "--trustpilot",
        action="store_true",
        help=(
            "Opt-in Trustpilot reputation check for each domain (TrustScore, stars, "
            "review count, claimed/verified when shown). Uses the public profile page, "
            "or the official API when TRUSTPILOT_API_KEY is set. A block or timeout is "
            "reported as unavailable and does not fail the other checks."
        ),
    )
    p.add_argument("--redirects", action="store_true", help="Follow redirects from the storefront and judge the target domain too")
    p.add_argument("--score", action="store_true", help="Add the 0-100 weighted score and BLOCK/REVIEW/PASS band")
    p.add_argument("--rdap-direct", action="store_true", help="Query registry RDAP servers from the IANA bootstrap and never rdap.org (kinder to rdap.org at volume)")
    p.add_argument("--version", action="version", version=f"domain-gate {__version__}")
    p.add_argument("--stats", action="store_true", help="Print call stats to stderr")
    return p


def _parse_as_of(value: Optional[str]) -> Optional[datetime]:
    if not value:
        return None
    if re.fullmatch(r"\d{4}-\d{2}-\d{2}", value):
        y, m, d = map(int, value.split("-"))
        return datetime(y, m, d, 23, 59, 59, tzinfo=timezone.utc)
    return parse_dt(value)


def main(argv: Optional[list[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    domains = _read_domains(args.domains)
    if not domains:
        print("No domains given.", file=sys.stderr)
        return 2
    now = _parse_as_of(args.as_of)
    gate = DomainGate(
        cache_dir=Path(args.cache_dir),
        timeout=args.timeout,
        refresh=args.refresh,
        allow=args.allow,
        now=now,
        optional=not args.no_optional,
        redirects=args.redirects,
        trustpilot=args.trustpilot,
    )
    if args.rdap_direct:
        gate.fetcher.rdap_mode = "direct"
    t0 = time.perf_counter()
    results = evaluate_many(domains, gate)
    gate.stats.wall_ms = (time.perf_counter() - t0) * 1000.0
    if args.json:
        rows = [result_payload(r, score=args.score) for r in results]
        print(json.dumps(rows, indent=2, default=str))
    else:
        for r in results:
            line = r.compact_line()
            if args.score:
                sc = score_result(r)
                line += f"\tscore={sc['score']}\tband={sc['band']}"
            print(line)
    if args.stats:
        s = gate.stats
        print(
            f"#STATS\thttp={s.http_gets}\tdns={s.dns_queries}\ttls={s.tls_checks}"
            f"\tcache_hits={s.cache_hits}\tcache_writes={s.cache_writes}"
            f"\terrors={s.errors}\twall_ms={s.wall_ms:.1f}",
            file=sys.stderr,
        )
    return 0


if __name__ == "__main__":
    sys.exit(main())
