# Changelog

## 3.1.0
Optional Trustpilot reputation check. Off unless asked: CLI `--trustpilot`, MCP `include_trustpilot` (default false).

- Looks up `trustpilot.com/review/<domain>` and reports whether a business profile exists, TrustScore, star rating, review count, and claimed or verified status when the page shows them. Parsing order: embedded `__NEXT_DATA__` business unit, then schema.org `aggregateRating` on the reviewed business (Trustpilot's own publisher node is ignored), then the page-title "rated … with N / 5" pattern.
- When `TRUSTPILOT_API_KEY` is set, uses Trustpilot's documented Business Units API (`/v1/business-units/find`, then `profileinfo` for `isClaimed`) and does not fetch the HTML page. The key is a header, not a result field. Contact details from `profileinfo` are dropped.
- A timeout, HTTP 403, challenge page, or unparsed page is `trustpilot_unavailable` with 0 points. It cannot fail the registration, TLS, or mail-auth checks. A confirmed absence is `trustpilot_no_profile` at +8 (informational: the SKIP/FLAG/PASS verdict does not change). Fewer than 20 reviews score 0. TrustScore under 3.0 with 20–49 reviews is a FLAG at +15; with 50 or more reviews it is a FLAG at +25, which is the REVIEW band on its own. A score of 3.0 or higher adds nothing. Points only add.
- Politeness: identifying User-Agent, 1.5 s between Trustpilot requests, 12 s timeout, no retry of a block, no crawler impersonation. Confirmed profiles cache for 7 days, a confirmed absence for 1 day, a block is not cached.
- Trustpilot's robots.txt disallows generic clients, and their terms restrict automated collection. The public-page path is a best-effort opt-in with that caveat; the API is the supported path. Datacenter clients often receive HTTP 403, which this check reports as unavailable.

## 3.0.0
Hardening release. Every item below has tests (offline; 199 at release) and most were checked by mutation (break the fix, watch the test fail).

**Correctness**
- Registrable domain now uses the Public Suffix List (was a hand-rolled table that was wrong for 29 of 38 probe cases). Platform subdomains (`*.myshopify.com`, `*.github.io`, ...) are treated as platform-hosted, not as the platform's age; CentralNic registry SLDs (`*.us.com`) are real registrations.
- Allowlist is exact-match plus an explicit list of country storefronts (was suffix-match, and missed `amazon.de`, `walmart.ca`, ...). Marketplaces get a "judge the seller, not the marketplace" note. Mixed-script IDN labels are flagged (homograph spoofing); `xn--` Latin IDNs are fine.
- A live TLS certificate's issue date is no longer used as an age (renewals made old stores look brand new and SKIP).
- A TLS handshake that never completes (EOF, reset, timeout, refused) is `ssl_unreachable` at a lower weight, not "bad certificate"; apex failures fall back to `www`.
- `.com.co` was wrongly routed to CentralNic (404); `.us` had no registry RDAP route; `.au` hides creation dates by policy and is treated as *unknown* instead of *young*.
- Invalid and duplicate inputs in batches were collapsed incorrectly.
- A long-lived gate no longer ages domains from its start time.

**Politeness and resilience**
- Built-in per-host rate limiting (rdap.org: 1 request per 1.1 s, under its 10 per 10 s limit), `Retry-After` honoured (capped at 30 s; `0` is not treated as permission), thread-safe, never sleeps while holding the lock.
- Negative and proxy results expire (a cached 404 can hide a newly registered domain): TTLs by kind.
- Port-43 WHOIS fallback for 37 ccTLDs with a circuit breaker; failures are never cached.
- crt.sh is skipped for domains whose registry date already shows they are over a year old.
- `--rdap-direct` / `DOMAIN_GATE_RDAP=direct`: query registry RDAP servers via the IANA bootstrap and never rdap.org.

**New**
- Advisory disclaimer (`DISCLAIMER.md`, README, MCP tool descriptions, and a `disclaimer` field on every JSON/MCP result). Results describe domain signals, not a determination that a site is a scam.
- Offline fixtures are synthetic (no captured third-party domain RDAP).
- `--score`: additive 0-100+ score with `BLOCK` (>=50), `REVIEW` (25-49), `PASS` (<25) bands.
- `--redirects`: follow the storefront's redirects and judge the destination too; refuses non-public targets (SSRF guard).
- `domain-gate-mcp`: stdio MCP server with `check_store_domain` and `check_store_domains`.
- Packaging (`pip install domain-gate[mcp]`), benchmark harness (`benchmark/`), Cursor plugin manifest, agent skill.

## 2.x
Initial research tool: RDAP age, early-life change, TLS, first-cert timing, SPF/DMARC, crt.sh/WHOIS proxies.
