# Benchmark results (2026-12-01, America/New_York)

These numbers come from one evaluation environment (a Linux box that
sinkholes plain DNS to `198.18.0.1` and cannot reach port-43 WHOIS; HTTPS,
DNS-over-HTTPS, and RDAP work). TLS failures here can be the site, or this
network. A later "patient" crt.sh pass was applied to names that still had
no date after the first pass. Re-running from another network will not
match exactly.

The alleged-scam domain list is not in this repository. See
`benchmark/scam_sources.md`. Legitimate controls are in
`benchmark/legit_controls.csv`. Registry landing pages (`category=registry_site`)
are excluded from the false-positive counts below.

## Legit stores (n=153)

| Metric | v3 (this release) | v2.1-era scoring, same names |
|---|---|---|
| Hard FP (`SKIP` or score `BLOCK`) | **0/153 (0%)** | 17/153 (11.0%) |
| Review FP (score ≥ 25) | **6/153 (3.9%)** | 23/153 (15.0%) |
| Any FLAG (verdict ≠ `PASS`) | 15/153 (9.8%) | 46/153 (30.1%) |
| No registration / CT-log date | 12/153 (7.8%), of which 6 are allowlisted country storefronts (age not fetched) | 7/153 after the old live-cert-as-age shortcut (which was wrong) |

The 17 hard FPs on the old scorer were almost all `SKIP` from treating a
live certificate's *renewal* date as the domain's age (for example
long-established `.de` and `.au` shops whose current cert was a few weeks
old). v3 never does that.

The 6 remaining review-band names are unused or parking premium `.shop` /
`.store` names that did not complete a TLS handshake from this network
(or, for `microsoft.store`, presented a certificate for a different
hostname). They are not everyday storefronts.

| category | n | PASS verdict | verdict ≠ PASS | band ≠ PASS |
|---|---|---|---|---|
| major_retailer | 37 | 37 | 0 | 0 |
| mid_dealer | 2 | 2 | 0 | 0 |
| small_dealer | 11 | 10 | 1 | 0 |
| shopify_dtc | 20 | 19 | 1 | 0 |
| intl_major | 66 | 60 | 6 | 0 |
| intl_allowlisted | 6 | 6 | 0 | 0 |
| new_gtld_store | 10 | 3 | 7 | 6 |
| us_cctld | 1 | 1 | 0 | 0 |

## Reported fake stores (n=254; 56 live, 198 with no completed handshake)

| Metric | Live (n=56) | All 254 |
|---|---|---|
| Missed at band (`PASS`, score < 25) | **13/56 (23.2%)** | 18/254 (7.1%) |
| Missed at verdict (`PASS`) | **5/56 (8.9%)** | 5/254 (2.0%) |
| `BLOCK` / `REVIEW` / `PASS` | 11 / 32 / 13 | 22 / 214 / 18 |
| Undated after the patient crt.sh pass | 0/56 | 89/254 (all of them dead) |

On the previous run, 53 live names with a valid certificate were missed at
band 17/53 (32.1%) and at verdict 6/53. v3 improved date resolution on
several `.us` / `.us.com` / `.shop` names and stopped calling a failed
handshake a "bad certificate". Most remaining live misses are aged campaign
domains (often older than one year) with only a missing DMARC, or with no
domain-level tell. That is a stated limit, not a regression.

Dropping certificate points from the 198 names that no longer complete a
handshake ("ex-dead-SSL") leaves 112/254 (44.1%) under a score of 25: a
takedown looks like a missing site, not a young domain. The headline
false-negative figure for "could the gate have helped a shopper *today*"
is the **live** row, not the all-254 row.

## `--redirects` (opt-in)

On the 153 legit stores, one name redirected off-site to another domain
under the same brand (FLAG, still `PASS` band: `redirect_offsite` is +10).
On the 56 live alleged-scam names, two redirected off-site; one of those
moved into `BLOCK`. Other verdict differences versus the no-redirect run
were cache artefacts (a first pass had stored a live-cert "date"; v3 no
longer does that) and should be ignored.

## `--rdap-direct`

A fresh-cache run of the 153 legit stores in `--rdap-direct` mode (never
rdap.org) had **0 hard FPs** and **5 review-band FPs** (vs 0 and 6 in the
default mode). Verdict agreed on 131/153 names; almost all disagreements
were names whose date came from a later patient crt.sh pass in the default
run (this side-by-side used `--no-crtsh-retry` and a short timeout). Where
both resolved a registry date, the registration day matched and the band
matched. **`--rdap-direct` is accurate enough to be the default at volume**;
the launch plan suggests flipping the default after one more canary from a
network that can also reach port-43 WHOIS.

Offline test suite at this commit: 202 passed.
