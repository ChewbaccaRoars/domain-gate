"""Optional Trustpilot reputation lookup.

Two sources, in order:

1. Trustpilot's documented Business Units API, only when
   ``TRUSTPILOT_API_KEY`` is set. ``GET /v1/business-units/find?name=<domain>``
   returns TrustScore, stars, and review count. A follow-up ``profileinfo``
   call supplies ``isClaimed`` when the business-unit id is a 24-hex id.
   Contact fields from that payload are ignored.
2. Otherwise one GET of the public profile page
   ``https://www.trustpilot.com/review/<domain>``. The page is server-rendered.
   Preference: the Next.js ``__NEXT_DATA__`` ``businessUnit`` object (TrustScore,
   stars, review count, claimed, verification), then schema.org ``aggregateRating``
   on the reviewed business (Trustpilot's own publisher Organization is skipped),
   then the ``"<name> is rated ... with <score> / 5"`` title pattern.

Scoring (applied only when the check is enabled):

- Unavailable (timeout, HTTP 401/403/429/5xx, challenge page, or a page we
  cannot parse): ``trustpilot_unavailable``, 0 points. Never fails the other
  checks. A name that does not match the domain is the same: not scored.
- No business profile (HTTP 404, or a page that explicitly has no business
  unit): ``trustpilot_no_profile``, +8, informational. It does not change the
  SKIP/FLAG/PASS verdict. Eight points can tip a borderline score into REVIEW
  and will not REVIEW a clean domain on its own. Many legitimate shops are
  not listed.
- Fewer than 20 reviews, or a score with no review count: ``trustpilot_few_reviews``,
  +0. The numbers are reported. A small sample is a weak signal.
- TrustScore under 3.0 and 20–49 reviews: ``trustpilot_low_score_modest_sample``,
  flag, +15. Verdict becomes FLAG; the band stays PASS unless other points
  reach 25.
- TrustScore under 3.0 and 50 or more reviews: ``trustpilot_low_score``,
  flag, +25. That is enough on its own to enter the REVIEW band.
- Otherwise the profile is ``trustpilot_present``, +0.

TrustScore is the 1.0–5.0 figure. Stars are reported and used only when
TrustScore itself is absent. A score of exactly 3.0 is not low. Points only
add; a high score does not reduce the domain score. Wording states the
figures ("TrustScore 2.1 from 340 reviews") and does not call a site a scam.

Reliability: Trustpilot's robots.txt disallows ``User-agent: *`` from ``/``,
and CloudFront often answers 403 to datacenter clients. This client sends an
identifying User-Agent, waits between requests, does not impersonate a
crawler, and does not retry a block. The API is the supported path.
"""
from __future__ import annotations

import html as html_lib
import json
import os
import re
from datetime import datetime, timezone
from typing import Any, Optional
from urllib.parse import quote, urlencode

TRUSTPILOT_API_KEY_ENV = "TRUSTPILOT_API_KEY"
TRUSTPILOT_TIMEOUT = 12.0
TRUSTPILOT_MIN_INTERVAL = 1.5
TRUSTPILOT_FEW_REVIEWS = 20
TRUSTPILOT_MANY_REVIEWS = 50
TRUSTPILOT_LOW_BELOW = 3.0
MAX_BODY_BYTES = 2_000_000

TRUSTPILOT_POINTS = {
    "trustpilot_low_score": 25,
    "trustpilot_low_score_modest_sample": 15,
    "trustpilot_no_profile": 8,
}
# Informational reasons that still add points. They do not change the verdict.
TRUSTPILOT_INFO_REASONS = frozenset({"trustpilot_no_profile"})

_UNIT_ID_RE = re.compile(r"^[a-fA-F0-9]{24}$")
_DOMAIN_RE = re.compile(
    r"^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$"
)
_NEXT_OPEN_RE = re.compile(
    r"<script\b[^>]*\bid=[\"']__NEXT_DATA__[\"'][^>]*>",
    re.I,
)
_JSONLD_OPEN_RE = re.compile(
    r"<script\b[^>]*\btype=[\"']application/ld\+json[\"'][^>]*>",
    re.I,
)
_TITLE_RE = re.compile(r"<title[^>]*>(.*?)</title>", re.I | re.S)
_META_DESC_RES = (
    re.compile(
        r"<meta\b[^>]*\bname=[\"']description[\"'][^>]*\bcontent=[\"'](.*?)[\"']",
        re.I | re.S,
    ),
    re.compile(
        r"<meta\b[^>]*\bcontent=[\"'](.*?)[\"'][^>]*\bname=[\"']description[\"']",
        re.I | re.S,
    ),
)
_TITLE_SCORE_RE = re.compile(
    r"rated\s+(?:&quot;|\"|')[^\"']*(?:&quot;|\"|')\s+with\s+([0-9]+(?:\.[0-9]+)?)\s*/\s*5",
    re.I,
)
_REVIEW_COUNT_RE = re.compile(r"([0-9][0-9,]*)\s+reviews\b", re.I)
_NOT_FOUND_RE = re.compile(
    r"(page not found|couldn.?t find|does not exist|can.?t find)",
    re.I,
)
_BLOCK_MARKERS = (
    "request blocked",
    "the request could not be satisfied",
    "just a moment",
    "attention required",
    "cf-browser-verification",
    "aws-waf",
    "verifying connection",
    "enable javascript and cookies",
    "captcha",
    "errors.edgesuite.net",
)
_VERIFICATION_KEYS = (
    "verifiedByGoogle",
    "verifiedPaymentMethod",
    "verifiedUserIdentity",
    "verifiedBusiness",
    "isVerified",
)
_BUSINESS_TYPES = {
    "localbusiness",
    "organization",
    "store",
    "onlinestore",
    "onlinebusiness",
}
_NOTE = (
    "Public customer-review figures only. Not a determination that any site "
    "is a scam or is safe to buy from."
)


def profile_url(domain: str) -> str:
    return "https://www.trustpilot.com/review/" + quote(domain or "", safe=".-")


def format_score(value: float) -> str:
    text = f"{round(float(value), 2):.2f}".rstrip("0").rstrip(".")
    if "." not in text:
        text += ".0"
    return text


def unavailable_profile(domain: str, error: str, status: Optional[int] = None, source: str = "") -> dict[str, Any]:
    rec = _blank(domain)
    rec["unavailable"] = True
    rec["profile_found"] = None
    rec["error"] = error
    rec["http_status"] = status
    rec["source"] = source
    return rec


def no_profile(domain: str, status: Optional[int], source: str) -> dict[str, Any]:
    rec = _blank(domain)
    rec["profile_found"] = False
    rec["unavailable"] = False
    rec["http_status"] = status
    rec["source"] = source
    return rec


def lookup_trustpilot(fetcher: Any, domain: str, timeout: float) -> dict[str, Any]:
    """Return a normalized profile dict. Never raises.

    Confirmed profiles and confirmed absences are cached by the fetcher.
    Blocks, timeouts, and unparsed pages are not cached.
    """
    try:
        return _lookup(fetcher, domain, timeout)
    except Exception:
        return unavailable_profile(domain or "", "error")


def parse_html_profile(domain: str, status: int, body: str) -> dict[str, Any]:
    """Normalize a public review-page response. Pure; no I/O."""
    text = body or ""
    if status == 404:
        if _looks_blocked(text):
            return unavailable_profile(domain, "blocked", status, "page")
        return no_profile(domain, status, "page")
    if status != 200:
        code = "transport" if status == 0 else f"http_{status}"
        return unavailable_profile(domain, code, status, "page")

    parsed = _from_next_data(domain, text)
    if parsed is None:
        parsed = _from_jsonld(domain, text)
    if parsed is None:
        parsed = _from_title(domain, text)
    if parsed is not None:
        parsed["http_status"] = status
        return parsed
    if _next_data_says_missing(text) or _title_says_missing(text):
        return no_profile(domain, status, "page")
    if _looks_blocked(text):
        return unavailable_profile(domain, "blocked", status, "page")
    return unavailable_profile(domain, "unparsed", status, "page")


def parse_api_unit(domain: str, status: int, body: str) -> dict[str, Any]:
    """Normalize ``GET /v1/business-units/find``. Pure; no I/O."""
    if status == 404:
        return no_profile(domain, status, "api")
    if status != 200:
        code = "transport" if status == 0 else f"http_{status}"
        return unavailable_profile(domain, code, status, "api")
    try:
        data = json.loads(body or "")
    except json.JSONDecodeError:
        return unavailable_profile(domain, "not_json", status, "api")
    if not isinstance(data, dict) or ("id" not in data and "score" not in data):
        message = ""
        if isinstance(data, dict):
            message = str(data.get("message") or data.get("error") or "")
        if "not found" in message.lower():
            return no_profile(domain, status, "api")
        return unavailable_profile(domain, "unparsed", status, "api")
    return _profile_from_unit(domain, data, status)


def merge_profileinfo(profile: dict[str, Any], status: int, body: str) -> dict[str, Any]:
    """Copy ``isClaimed`` from a profileinfo payload. Ignore contact fields."""
    if status != 200 or not body:
        return profile
    try:
        data = json.loads(body)
    except json.JSONDecodeError:
        return profile
    if not isinstance(data, dict) or "isClaimed" not in data:
        return profile
    claimed = _as_bool(data.get("isClaimed"))
    if claimed is not None:
        profile["claimed"] = claimed
    return profile


def assess_profile(profile: Optional[dict[str, Any]]) -> dict[str, Any]:
    """Map a normalized profile to a signal dict: name, level, reason, detail."""
    src = profile if isinstance(profile, dict) else {}
    domain = str(src.get("domain") or "")
    detail = _public_detail(src, domain)
    if src.get("unavailable") or src.get("profile_found") is None:
        detail["signal_strength"] = "unavailable"
        detail["summary"] = "Trustpilot reputation check unavailable."
        if src.get("error") == "name_mismatch" or src.get("name_matches") is False:
            detail["summary"] = _mismatch_summary(detail)
        return {"name": "trustpilot", "level": "unknown", "reason": "trustpilot_unavailable", "detail": detail}
    if src.get("name_matches") is False:
        # Another company's figures must not be attached to this domain.
        detail["trust_score"] = None
        detail["stars"] = None
        detail["review_count"] = None
        detail["signal_strength"] = "unavailable"
        detail["summary"] = _mismatch_summary(detail)
        detail["error"] = "name_mismatch"
        return {"name": "trustpilot", "level": "unknown", "reason": "trustpilot_unavailable", "detail": detail}
    if not src.get("profile_found"):
        detail["signal_strength"] = "weak"
        detail["summary"] = "No Trustpilot business profile found for this domain."
        return {"name": "trustpilot", "level": "info", "reason": "trustpilot_no_profile", "detail": detail}

    score = _trust_score(src.get("trust_score"))
    if score is None:
        score = _trust_score(src.get("stars"))
        if score is not None:
            detail["score_basis"] = "stars"
    else:
        detail["score_basis"] = "trust_score"
    reviews = _count(src.get("review_count"))
    detail["trust_score"] = _trust_score(src.get("trust_score"))
    detail["stars"] = _stars(src.get("stars"))
    detail["review_count"] = reviews
    detail["summary"] = _present_summary(detail)
    few = reviews is None or reviews < TRUSTPILOT_FEW_REVIEWS
    if score is None or few:
        detail["signal_strength"] = "weak"
        if reviews is not None and reviews < TRUSTPILOT_FEW_REVIEWS:
            detail["summary"] += " Few reviews; weak signal."
        elif reviews is None:
            detail["summary"] += " Review count not shown; weak signal."
        return {"name": "trustpilot", "level": "info", "reason": "trustpilot_few_reviews", "detail": detail}
    if score < TRUSTPILOT_LOW_BELOW:
        if reviews >= TRUSTPILOT_MANY_REVIEWS:
            detail["signal_strength"] = "strong"
            return {"name": "trustpilot", "level": "flag", "reason": "trustpilot_low_score", "detail": detail}
        detail["signal_strength"] = "moderate"
        return {
            "name": "trustpilot",
            "level": "flag",
            "reason": "trustpilot_low_score_modest_sample",
            "detail": detail,
        }
    detail["signal_strength"] = "ok"
    return {"name": "trustpilot", "level": "ok", "reason": "trustpilot_present", "detail": detail}


def compact_suffix(signals: list[Any]) -> str:
    """Tab field for the CLI line when a Trustpilot signal is present."""
    found = None
    for sig in signals or []:
        if isinstance(sig, dict) and sig.get("name") == "trustpilot":
            found = sig
            break
    if not found:
        return ""
    if found.get("reason") == "trustpilot_unavailable":
        return "\ttrustpilot=unavailable"
    detail = found.get("detail") or {}
    score = detail.get("trust_score")
    if score is None and detail.get("score_basis") == "stars":
        score = detail.get("stars")
    if isinstance(score, (int, float)) and not isinstance(score, bool):
        count = detail.get("review_count")
        shown = count if isinstance(count, int) else "?"
        return f"\ttrustpilot={format_score(float(score))}/{shown}"
    if found.get("reason") == "trustpilot_no_profile":
        return "\ttrustpilot=none"
    return "\ttrustpilot=unavailable"


def _lookup(fetcher: Any, domain: str, timeout: float) -> dict[str, Any]:
    domain = (domain or "").strip().lower().rstrip(".")
    if not _DOMAIN_RE.fullmatch(domain):
        return unavailable_profile(domain, "invalid_domain")
    cached = fetcher._cached("trustpilot", domain)
    if isinstance(cached, dict) and not cached.get("unavailable") and cached.get("profile_found") is not None:
        return cached

    api_key = os.environ.get(TRUSTPILOT_API_KEY_ENV, "").strip()
    api_rec = None
    if api_key:
        api_rec = _via_api(fetcher, domain, api_key, timeout)
        if api_rec.get("profile_found") is not None and not api_rec.get("unavailable"):
            return _remember(fetcher, domain, api_rec)
    page = _via_page(fetcher, domain, timeout)
    if api_rec and api_rec.get("unavailable"):
        page = dict(page)
        page["api_error"] = api_rec.get("error") or ""
    if page.get("unavailable") or page.get("profile_found") is None:
        return page
    return _remember(fetcher, domain, page)


def _via_api(fetcher: Any, domain: str, api_key: str, timeout: float) -> dict[str, Any]:
    url = "https://api.trustpilot.com/v1/business-units/find?" + urlencode({"name": domain})
    status, raw, _err = _get(fetcher, url, timeout, {"Accept": "application/json", "apikey": api_key})
    profile = parse_api_unit(domain, status, raw.decode("utf-8", "replace") if raw else "")
    unit_id = str(profile.get("business_unit_id") or "")
    if profile.get("profile_found") and _UNIT_ID_RE.fullmatch(unit_id):
        info_url = "https://api.trustpilot.com/v1/business-units/" + quote(unit_id, safe="") + "/profileinfo"
        info_status, info_raw, _info_err = _get(
            fetcher, info_url, timeout, {"Accept": "application/json", "apikey": api_key}
        )
        profile = merge_profileinfo(profile, info_status, info_raw.decode("utf-8", "replace") if info_raw else "")
    profile.pop("business_unit_id", None)
    return profile


def _via_page(fetcher: Any, domain: str, timeout: float) -> dict[str, Any]:
    url = profile_url(domain)
    status, raw, _err = _get(
        fetcher,
        url,
        timeout,
        {"Accept": "text/html,application/xhtml+xml"},
    )
    if len(raw) > MAX_BODY_BYTES:
        raw = raw[:MAX_BODY_BYTES]
    return parse_html_profile(domain, status, raw.decode("utf-8", "replace") if raw else "")


def _get(fetcher: Any, url: str, timeout: float, headers: dict[str, str]) -> tuple[int, bytes, str]:
    return fetcher.get_bytes(url, timeout=timeout, headers=headers, max_bytes=MAX_BODY_BYTES)


def _remember(fetcher: Any, domain: str, profile: dict[str, Any]) -> dict[str, Any]:
    profile = dict(profile)
    profile["fetched_at"] = datetime.now(timezone.utc).isoformat()
    stored = fetcher._store("trustpilot", domain, profile)
    return stored if isinstance(stored, dict) else profile


def _blank(domain: str) -> dict[str, Any]:
    return {
        "domain": domain,
        "profile_found": None,
        "unavailable": False,
        "trust_score": None,
        "stars": None,
        "review_count": None,
        "claimed": None,
        "verified": None,
        "verification": None,
        "display_name": "",
        "identifying_name": "",
        "closed": None,
        "temporarily_closed": None,
        "profile_url": profile_url(domain),
        "source": "",
        "http_status": None,
        "error": "",
        "name_matches": True,
        "api_error": "",
        "business_unit_id": "",
    }


def _profile_from_unit(domain: str, data: dict[str, Any], status: int) -> dict[str, Any]:
    score = data.get("score") if isinstance(data.get("score"), dict) else {}
    name = data.get("name") if isinstance(data.get("name"), dict) else {}
    identifying = str(name.get("identifying") or "")
    rec = _blank(domain)
    rec.update({
        "profile_found": True,
        "unavailable": False,
        "trust_score": _trust_score(score.get("trustScore")),
        "stars": _stars(score.get("stars")),
        "review_count": _review_count_field(data.get("numberOfReviews")),
        "display_name": str(data.get("displayName") or name.get("display") or "")[:200],
        "identifying_name": identifying[:200],
        "name_matches": _names_match(domain, identifying),
        "profile_url": profile_url(domain),
        "source": "api",
        "http_status": status,
        "business_unit_id": str(data.get("id") or ""),
    })
    status_name = str(data.get("status") or "").strip().lower()
    if status_name == "closed":
        rec["closed"] = True
    elif status_name == "active":
        rec["closed"] = False
    claimed = _as_bool(data.get("isClaimed")) if "isClaimed" in data else None
    if claimed is not None:
        rec["claimed"] = claimed
    verified, flags = _verification_from(data)
    rec["verified"] = verified
    rec["verification"] = flags
    return rec


def _from_next_data(domain: str, text: str) -> Optional[dict[str, Any]]:
    raw = _script_body(text, _NEXT_OPEN_RE)
    if not raw:
        return None
    try:
        data = json.loads(html_lib.unescape(raw))
    except json.JSONDecodeError:
        return None
    page = _page_props(data)
    if not isinstance(page, dict):
        return None
    unit = page.get("businessUnit")
    if not isinstance(unit, dict):
        return None
    if not any(k in unit for k in ("id", "identifyingName", "trustScore", "numberOfReviews", "stars")):
        return None
    identifying = str(unit.get("identifyingName") or "")
    rec = _blank(domain)
    rec.update({
        "profile_found": True,
        "trust_score": _trust_score(unit.get("trustScore")),
        "stars": _stars(unit.get("stars")),
        "review_count": _review_count_field(unit.get("numberOfReviews")),
        "claimed": _as_bool(unit.get("isClaimed")) if "isClaimed" in unit else _as_bool(page.get("isClaimed")) if "isClaimed" in page else None,
        "display_name": str(unit.get("displayName") or "")[:200],
        "identifying_name": identifying[:200],
        "name_matches": _names_match(domain, identifying),
        "closed": _as_bool(unit.get("isClosed")) if "isClosed" in unit else None,
        "temporarily_closed": _as_bool(unit.get("isTemporarilyClosed")) if "isTemporarilyClosed" in unit else None,
        "source": "page_next",
        "business_unit_id": str(unit.get("id") or ""),
    })
    verified, flags = _verification_from(unit)
    if verified is None:
        verified, flags = _verification_from(page)
    rec["verified"] = verified
    rec["verification"] = flags
    return rec


def _from_jsonld(domain: str, text: str) -> Optional[dict[str, Any]]:
    best = None
    best_rank = -1
    for raw in _all_script_bodies(text, _JSONLD_OPEN_RE):
        try:
            data = json.loads(html_lib.unescape(raw))
        except json.JSONDecodeError:
            continue
        for node in _iter_nodes(data):
            if not isinstance(node, dict) or _is_publisher(node):
                continue
            rating = node.get("aggregateRating")
            if not isinstance(rating, dict):
                continue
            types = _type_names(node)
            if types and not (types & _BUSINESS_TYPES):
                continue
            rank = 2 if "localbusiness" in types else 1
            if rank <= best_rank:
                continue
            best_rank = rank
            best = (node, rating)
    if best is None:
        return None
    node, rating = best
    best_rating = _num(rating.get("bestRating"))
    score = None if best_rating not in (None, 5, 5.0) else _trust_score(rating.get("ratingValue"))
    identifying = str(node.get("url") or "")
    rec = _blank(domain)
    rec.update({
        "profile_found": True,
        "trust_score": score,
        "stars": None,
        "review_count": _count(rating.get("reviewCount") if rating.get("reviewCount") is not None else rating.get("ratingCount")),
        "display_name": str(node.get("name") or "")[:200],
        "identifying_name": identifying[:200],
        "name_matches": _names_match(domain, identifying),
        "source": "page_jsonld",
    })
    return rec


def _from_title(domain: str, text: str) -> Optional[dict[str, Any]]:
    title = _tag_text(_TITLE_RE, text)
    desc = ""
    for pattern in _META_DESC_RES:
        desc = _tag_text(pattern, text)
        if desc:
            break
    blob = html_lib.unescape(f"{title}\n{desc}")
    score_m = _TITLE_SCORE_RE.search(blob)
    if not score_m:
        return None
    count_m = _REVIEW_COUNT_RE.search(blob)
    rec = _blank(domain)
    rec.update({
        "profile_found": True,
        "trust_score": _trust_score(score_m.group(1)),
        "review_count": _count(count_m.group(1)) if count_m else None,
        "source": "page_title",
        "name_matches": True,
    })
    return rec


def _public_detail(src: dict[str, Any], domain: str) -> dict[str, Any]:
    verification = src.get("verification")
    if not isinstance(verification, dict):
        verification = None
    return {
        "profile_found": src.get("profile_found"),
        "trust_score": _trust_score(src.get("trust_score")),
        "stars": _stars(src.get("stars")),
        "review_count": _count(src.get("review_count")),
        "claimed": src.get("claimed") if isinstance(src.get("claimed"), bool) else None,
        "verified": src.get("verified") if isinstance(src.get("verified"), bool) else None,
        "verification": verification,
        "display_name": str(src.get("display_name") or "")[:200],
        "identifying_name": str(src.get("identifying_name") or "")[:200],
        "closed": src.get("closed") if isinstance(src.get("closed"), bool) else None,
        "temporarily_closed": src.get("temporarily_closed") if isinstance(src.get("temporarily_closed"), bool) else None,
        "profile_url": str(src.get("profile_url") or profile_url(domain)),
        "source": str(src.get("source") or ""),
        "http_status": src.get("http_status") if isinstance(src.get("http_status"), int) else None,
        "error": str(src.get("error") or ""),
        "api_error": str(src.get("api_error") or ""),
        "name_matches": False if src.get("name_matches") is False else True,
        "score_basis": "",
        "signal_strength": "",
        "summary": "",
        "note": _NOTE,
    }


def _present_summary(detail: dict[str, Any]) -> str:
    score = detail.get("trust_score")
    stars = detail.get("stars")
    reviews = detail.get("review_count")
    basis = detail.get("score_basis") or "trust_score"
    if basis == "stars" and score is None and stars is not None:
        head = f"Trustpilot star rating {format_score(stars)}"
    elif score is not None:
        head = f"TrustScore {format_score(score)}"
    else:
        head = "Trustpilot profile found"
    if isinstance(reviews, int):
        head += f" from {reviews:,} reviews"
    sentence = head + "."
    if stars is not None and basis != "stars":
        sentence += f" Star rating {format_score(stars)}."
    claimed = detail.get("claimed")
    if claimed is True:
        sentence += " Profile claimed."
    elif claimed is False:
        sentence += " Profile not claimed."
    verified = detail.get("verified")
    if verified is True:
        sentence += " Company verified."
    elif verified is False:
        sentence += " Company not verified."
    if detail.get("closed") is True:
        sentence += " Profile marked closed."
    elif detail.get("temporarily_closed") is True:
        sentence += " Profile marked temporarily closed."
    return sentence


def _mismatch_summary(detail: dict[str, Any]) -> str:
    name = detail.get("identifying_name") or "another domain"
    return f"Trustpilot profile identifying name {name} does not match this domain. Not scored."


def _page_props(data: Any) -> Optional[dict[str, Any]]:
    if not isinstance(data, dict):
        return None
    props = data.get("props")
    if not isinstance(props, dict):
        return None
    page = props.get("pageProps")
    return page if isinstance(page, dict) else None


def _next_data_says_missing(text: str) -> bool:
    raw = _script_body(text, _NEXT_OPEN_RE)
    if not raw:
        return False
    try:
        data = json.loads(html_lib.unescape(raw))
    except json.JSONDecodeError:
        return False
    page = _page_props(data)
    if not isinstance(page, dict) or "businessUnit" not in page:
        return False
    return not isinstance(page.get("businessUnit"), dict)


def _title_says_missing(text: str) -> bool:
    title = html_lib.unescape(_tag_text(_TITLE_RE, text))
    return bool(title and _NOT_FOUND_RE.search(title))


def _looks_blocked(text: str) -> bool:
    sample = (text or "")[:100_000].lower()
    return any(marker in sample for marker in _BLOCK_MARKERS)


def _script_body(text: str, opener: re.Pattern[str]) -> str:
    bodies = _all_script_bodies(text, opener)
    return bodies[0] if bodies else ""


def _all_script_bodies(text: str, opener: re.Pattern[str]) -> list[str]:
    out = []
    for match in opener.finditer(text or ""):
        start = match.end()
        end = (text or "").lower().find("</script>", start)
        if end < 0:
            continue
        body = (text or "")[start:end].strip()
        if body:
            out.append(body)
    return out


def _tag_text(pattern: re.Pattern[str], text: str) -> str:
    match = pattern.search(text or "")
    if not match:
        return ""
    return re.sub(r"\s+", " ", match.group(1)).strip()


def _iter_nodes(node: Any):
    if isinstance(node, list):
        for item in node:
            yield from _iter_nodes(item)
        return
    if not isinstance(node, dict):
        return
    graph = node.get("@graph")
    if isinstance(graph, (list, dict)):
        yield from _iter_nodes(graph)
    yield node


def _type_names(node: dict[str, Any]) -> set[str]:
    raw = node.get("@type")
    items = raw if isinstance(raw, list) else [raw]
    names = set()
    for item in items:
        if isinstance(item, str) and item.strip():
            names.add(item.rsplit("/", 1)[-1].strip().lower())
    return names


def _is_publisher(node: dict[str, Any]) -> bool:
    """Trustpilot-the-site Organization, which is not the reviewed business."""
    if isinstance(node.get("aggregateRating"), dict):
        return False
    name = str(node.get("name") or "").strip().lower()
    return name in {"trustpilot", "trustpilot.com"}


def _verification_from(obj: Any) -> tuple[Optional[bool], Optional[dict[str, bool]]]:
    if not isinstance(obj, dict):
        return None, None
    candidates = []
    for key in ("verification", "verificationFlags", "companyVerification"):
        if isinstance(obj.get(key), dict):
            candidates.append(obj[key])
    if any(key in obj for key in _VERIFICATION_KEYS):
        candidates.append(obj)
    for cand in candidates:
        flags = {}
        for key in _VERIFICATION_KEYS:
            if key in cand:
                parsed = _as_bool(cand.get(key))
                if parsed is not None:
                    flags[key] = parsed
        if flags:
            return any(flags.values()), flags
    return None, None


def _review_count_field(value: Any) -> Optional[int]:
    if isinstance(value, dict):
        return _count(value.get("total"))
    return _count(value)


def _names_match(requested: str, identifying: str) -> bool:
    if not str(identifying or "").strip():
        return True
    return _site_label(requested) == _site_label(identifying) and bool(_site_label(requested))


def _site_label(value: str) -> str:
    text = (value or "").strip().lower().rstrip(".")
    text = re.sub(r"^https?://", "", text)
    text = text.split("/")[0].split("?")[0]
    if "@" in text:
        text = text.rsplit("@", 1)[-1]
    if text.startswith("www."):
        text = text[4:]
    return text


def _as_bool(value: Any) -> Optional[bool]:
    if isinstance(value, bool):
        return value
    if isinstance(value, str):
        lowered = value.strip().lower()
        if lowered in {"true", "yes", "1"}:
            return True
        if lowered in {"false", "no", "0"}:
            return False
    return None


def _num(value: Any) -> Optional[float]:
    if isinstance(value, bool) or value is None:
        return None
    if isinstance(value, (int, float)):
        return float(value)
    if isinstance(value, str):
        try:
            return float(value.strip().replace(",", ""))
        except ValueError:
            return None
    return None


def _trust_score(value: Any) -> Optional[float]:
    number = _num(value)
    if number is None or number < 1.0 or number > 5.0:
        return None
    return round(number, 2)


def _stars(value: Any) -> Optional[float]:
    return _trust_score(value)


def _count(value: Any) -> Optional[int]:
    number = _num(value)
    if number is None or number < 0 or number > 50_000_000:
        return None
    return int(number)
