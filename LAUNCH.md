# Public launch plan: Domain Gate

Status: **plan only. Nothing here has been posted, published or submitted.** Every external step below needs the owner's explicit go-ahead.

## 1. Name, one-liner, topics

| | |
|---|---|
| **Name** | **Domain Gate** (repo `domain-gate`, PyPI `domain-gate`, CLI `domain-gate`, MCP server `domain-gate-mcp`). All of `domain-gate`, `domain-gate-mcp`, `storecheck`, `storegate` were unclaimed on PyPI on 2026-12-01. Runner-up names if a trademark/search clash turns up: `storecheck`, `fakeshop-check`. |
| **One-liner (<=100 chars, fits the MCP registry limit)** | `Check if an online store's domain looks like a fake shop: age, TLS, SPF/DMARC. Advisory only.` |
| **Tagline for the README hero** | "Before you (or your AI agent) buy from a store you've never heard of, check the domain." |
| **GitHub topics** | `mcp` `mcp-server` `model-context-protocol` `scam-detection` `fake-store` `fraud-detection` `rdap` `whois` `domain-age` `ecommerce` `shopping` `ai-agents` `osint` `cli` `python` |
| **Description field** | same as the one-liner |

## 2. License
- Code: **MIT** (already in `LICENSE`).
- `domain_gate_psl.py` embeds the Public Suffix List (MPL-2.0): `NOTICE-PSL.md` ships with it and the regeneration script is in `scripts/`. Keep the notice.
- No scam-domain list ships (see Risks). Test fixtures are synthetic.
- Add a short `DISCLAIMER` paragraph to the README: advisory evidence about a domain, not a finding about a business; no warranty (MIT already says so).

## 3. README plan (already drafted in `README.md`; polish before launch)
1. **Hero**: one sentence + a 10-second terminal GIF/asciinema: `domain-gate --score <young fake-looking domain> <old retailer>` showing `SKIP` vs `PASS`. Record against *synthetic or consenting* examples, or the owner's own throwaway domain registered for the demo, never a real third-party store labelled a scam.
2. **Why**: 3 bullets (fake shops are cheap and look real; agents shop now; free public signals catch the easy ones).
3. **Install** (see section 4).
4. **Example prompts** (below).
5. **What it checks / how to read a result** (verdict table, score bands).
6. **Measured accuracy**, with the benchmark table and the limits (the honest part; it is the trust-builder).
7. **What it cannot tell you** (aged scam domains, hijacked old domains, platform subdomains, registries that hide dates).
8. **Privacy & politeness**: no keys, no telemetry, caches locally, rate-limits itself; sends domain names (not user data) to RDAP/IANA/crt.sh/DoH providers.
9. **Contributing / report a false positive** (issue template exists).

### Install snippets to put in the README
```jsonc
// Claude Desktop / Claude Code / Cursor / any stdio MCP client: mcp.json
{ "mcpServers": { "domain-gate": { "command": "uvx", "args": ["--from", "domain-gate[mcp]", "domain-gate-mcp"] } } }
```
```bash
claude mcp add domain-gate -- uvx --from "domain-gate[mcp]" domain-gate-mcp   # Claude Code
pipx install "domain-gate[mcp]"                                               # or plain CLI
```
Cursor: Settings -> MCP -> add the JSON above, or install the plugin from the marketplace once approved. VS Code: `.vscode/mcp.json` with the same `command/args`.

### Example prompts
- "Check these seller domains before you recommend anything: a.com, b.shop, c.us.com"
- "Find the cheapest listing of this product; run every seller through domain-gate and drop SKIPs."
- "Is the-deals-warehouse.example a safe place to order from? Show the evidence, not just a verdict."
- "I found this on Marketplace: [link]. Is the seller's shop domain new?"

## 4. Pre-launch checklist (do in order; each needs approval)
1. Repo is private now. Re-run the sanitization grep in section 8 and the full test suite. Make the repo public only after the owner reviews README and risks.
2. Add `<!-- mcp-name: io.github.chewbaccaroars/domain-gate -->` on its own line in README.md (the official registry verifies PyPI ownership by reading it).
3. `python -m build && twine upload dist/*` to PyPI (needs the owner's PyPI account/token; **never** put the token in the repo or in chat).
4. Tag `v3.0.0`, create the GitHub release, add CI badge. The Actions workflow is currently in `docs/github-actions-ci.yml` because the token used to push this repo lacks the `workflow` scope; copy it to `.github/workflows/ci.yml` with a token that has that scope before relying on CI.
5. Record the demo GIF; add a social preview image (1280x640).
6. Enable GitHub Security Advisories and Discussions; keep Issues on (false-positive template exists).
7. Dry-run the install on a clean machine: `uvx --from "domain-gate[mcp]" domain-gate-mcp` must start and list two tools.

## 5. Directories and registries (verified Dec 1, 2026; these change fast, re-check on the day)
| Target | How | Notes |
|---|---|---|
| **Official MCP Registry** (registry.modelcontextprotocol.io) | Publish to PyPI first, README carries the `mcp-name:` marker, then `mcp-publisher login github` and `mcp-publisher publish` with the `server.json` in the repo. Name: `io.github.chewbaccaroars/domain-gate`. | Preview-stage registry; description max 100 chars (ours fits); version must match PyPI exactly. Free. |
| **awesome-mcp-servers** (punkpeye) | One-line PR under Finance/Security-style category, alphabetical. | Requires a public GitHub repo with a runnable stdio server; maintainers expect a Glama listing/score badge first. Do Glama before this. |
| **Glama** (glama.ai/mcp) | "Add MCP Server" with the repo URL; `glama.json` (in repo) names maintainers; claim the listing and run Build & Release. | Automated license/security/health checks. Needs a public repo; give it a Dockerfile if it asks. Free. |
| **mcp.so** | Submit the repo URL at mcp.so/submit. | Free listing is reviewed (no SLA). A $39 option skips review: not needed. |
| **Cursor marketplace** | Public repo with `.cursor-plugin/plugin.json` + `mcp.json` + `skills/` (all in repo), then submit the repo link at cursor.com/marketplace/publish. | Reviewed by the Cursor team. Manifest paths are relative; logo optional (add `assets/logo.svg`). |
| **Smithery** | **Skip for now.** Third-party notes say Smithery shut down self-publishing/its proxy and CLI on 2026-10-31. | Re-check smithery.ai before spending time; don't pay for anything. |
| cursor.directory, PulseMCP, MCP Market | Optional extra listings; most auto-ingest from the official registry or GitHub. | PulseMCP and others pick up registry entries on their own. |

## 6. Launch posts (drafts; do not post without approval; tailor each community's tone and **read each sub's rules first**)
Timing: Tuesday-Thursday, ~9-11am ET; ship the registry listings and a working `uvx` install the day before. Be present for the first 3 hours to answer comments.

**Show HN**
- Title: `Show HN: Domain Gate - check if an online store's domain looks like a fake shop (CLI + MCP)`
- First comment: "I kept watching AI shopping agents (and my own price searches) surface storefronts I'd never heard of. Many fake shops are cheap to stand up and share the same tells: domain registered weeks ago, cert issued days after registration, no SPF/DMARC, a registrar change right after creation. This runs those checks from free public sources (RDAP, crt.sh, DoH) with no API keys, and exposes them as a CLI and an MCP server so an agent can gate its recommendations. I benchmarked it on a public-source list of reported fake stores plus 153 legitimate controls: 0/153 hard false positives on legitimate stores, 6/153 review-band (unused .shop/.store parking pages that did not complete TLS here); on 56 still-live reported fake stores, 13/56 missed at the score band and 5/56 received a PASS verdict, mostly aged campaign domains. The README is blunt about what it can't catch (aged domains, hijacked domains, registries that hide dates). Feedback on false positives especially welcome; there's an issue template."
- Expect: "scammers will just wait a year" (true: say so; it raises their cost and catches the volume campaigns), "why not use X" (VirusTotal/ScamAdviser are lookups of reputation; this is signal-from-first-principles and agent-native).

**r/Scams** (rules vary; many scam subs restrict self-promotion; **message the mods first** and offer it as a free, no-signup tool; if not allowed, skip)
- Title: `I built a free open-source tool that checks whether a shop's domain is brand new (one of the most common fake-store tells)`
- Body: what it checks in plain language, 3 screenshots of a *synthetic* example, a clear statement that it can't prove a store is honest, link. No named real stores.

**r/Flipping** (resellers buy from unfamiliar sellers constantly)
- Title: `Free tool: check a seller/shop domain's age + cert + email setup before you pay (CLI, and works inside AI agents)`
- Body: sourcing-angle, 3 example commands, FP numbers, ask for edge cases.

**X thread** (5 posts): (1) hook: "Most fake online stores are under 60 days old. Here's a free way to check in 5 seconds"; (2) GIF; (3) the signals and weights; (4) accuracy numbers + honest limits; (5) install + repo link + "false-positive reports welcome". Tag nobody who hasn't opted in.

**Other**: r/mcp, r/ClaudeAI, r/cursor (agent-tool angle), Lobsters (needs invite), dev.to write-up "What 254 fake stores had in common" (aggregate stats only, no domains).

## 7. SEO / discoverability keywords
Primary: `fake store checker`, `is this website a scam`, `check website age`, `domain age checker`, `fake shop detector`, `MCP server scam detection`, `AI shopping agent safety`.
Secondary: `RDAP domain age python`, `new domain scam signals`, `SPF DMARC fake shop`, `.shop scam domains`, `check online store legitimacy`, `ecommerce fraud OSINT`.
Put them naturally in the README H1/H2s, PyPI description/keywords (already in `pyproject.toml`), GitHub description/topics, and the dev.to article title. Add a "How to tell if an online store is fake" section (honest, general advice) since that is what people search.

## 8. Risks and mitigations
| Risk | Mitigation / decision |
|---|---|
| **Defamation / naming live scam domains** | **Decision: do not publish any list of scam domains.** The benchmark dataset (254 names from news/security-vendor/Reddit/BBB pages) stays private; the repo ships only aggregate numbers and source *types*. Some names are dead, typosquats, or from single user reports; one subgroup came from private user searches. Output wording is evidence-based ("domain registered 12 days ago"), never "scam". README + `SKIP/FLAG` docs say so. Demo uses synthetic/own domains. Keep a takedown/correction contact in SECURITY.md/README. |
| **False positives hurting small real shops** | Report numbers up front (0/153 hard FP (SKIP or BLOCK) and 6/153 review-band on a 153-store legit set; the 6 are unused brand.shop / .store parking pages, not everyday storefronts); verdict is advisory; `--score` bands separate "review" from "block"; issue template for FP reports; encourage `brand_site` allowlisting only after the agent verifies the brand lists the dealer. |
| **Evasion** | Publishing signals lets scammers age domains, add SPF/DMARC, buy certs. State it plainly: it filters volume campaigns, not patient fraud. Don't claim "scam detector". |
| **rdap.org terms** | rdap.org (run personally by Gavin Brown) allows 10 req/10 s per client via Cloudflare and asks heavy users to use the IANA bootstrap directly. The tool rate-limits itself to 1 req/1.1 s, honours Retry-After, caches, and has `--rdap-direct` / `DOMAIN_GATE_RDAP=direct` (registry RDAP only). **Before launch decide whether `direct` becomes the default** (see benchmark section for parity). Send a descriptive User-Agent with the repo URL (done). Same politeness applies to crt.sh (Sectigo, informal), ipinfo.io (free tier), web.archive.org, dns.google/Cloudflare DoH. Optional signals are off in the MCP server. |
| **Registry data/privacy** | Results only surface registrar name, nameservers and dates. But the on-disk cache stores the raw RDAP JSON, which can include registrar abuse contacts and (for registries that do not redact) registrant details. Document this in the README, keep the cache under the user cache dir (MCP server does), and consider stripping `entities` vCards before caching in v3.1. |
| **SSRF / hostile content** | `--redirects` is opt-in and refuses non-public targets; the MCP tool output contains third-party strings, so SKILL.md tells agents to treat it as data. |
| **Environment dependence** | TLS results depend on the caller's network (egress filters look like dead sites). Mapped to a lower-weight `ssl_unreachable`. Port-43 WHOIS was not testable in the dev sandbox, covered by local fake-server tests only. |
| **Upstream breakage** | RDAP servers change formats/limits; CI is offline, so add a weekly scheduled "live canary" workflow (10 stable domains) before relying on it. |
| **Trademark** | Brand names appear only as allowlist entries and benchmark controls (factual references). Rename if a clash appears. |

## 9. Post-launch
- Week 1: answer every issue; triage FP reports into `legit_controls.csv`; cut `v3.0.1`.
- Track: GitHub stars/traffic, PyPI downloads, registry installs, FP reports/week. A reasonable bar: <1 valid FP report per 500 installs per week.
- Month 1: weekly canary workflow, a `--rdap-direct` default if parity holds, optional paid-data adapters (WhoisXML, etc.) behind env vars.
