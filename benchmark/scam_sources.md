# Benchmark sources (no domain names)

The evaluation set used while hardening this tool is **not published**.
Publishing a list of alleged "scam domains" risks defamation (some names are
dead, are typosquats, or come from a single user report) and would also
include a small private-investigation subgroup. What follows is enough to
reproduce a *similar* set from the original public pages.

Counts below total **245 names taken from public pages** that explicitly
described them as a scam, fake store, fake shop, or (BBB) a fake website.
The full evaluation run also included **9 additional names from a private
investigation**; those 9 are not described here. Grand total evaluated: **254**.

| n | Source | Page |
|---|---|---|
| 126 | Forbes / Silent Push "GhostVendors" (June 2025) | https://www.forbes.com/sites/zakdoffman/2025/06/11/chrome-safari-edge-warning-do-not-use-any-website-on-this-list/ |
| 37 | CloudSEK holiday fake stores (Nov 2025) | https://www.cloudsek.com/blog/cloudsek-detects-over-2-000-holiday-themed-fake-stores-exploiting-black-friday-and-festive-sales |
| 25 | Bitdefender Labs, EU fake shops (June 2026) | https://www.bitdefender.com/en-gb/blog/labs/fake-shops-europe-samsung-world-cup-scams |
| 20 | Reddit r/Scams thread | https://www.reddit.com/r/Scams/comments/1o4kvmx/beware_a_network_of_scam_click_stores/ |
| 15 | Malwarebytes, sample of 120 fake Walmart stores (July 2026) | https://www.malwarebytes.com/blog/scams/2026/07/we-found-120-fake-walmart-stores-trying-to-steal-your-credit-card |
| 11 | Malwarebytes, fake Olympic merch shops (Feb 2026) | https://www.malwarebytes.com/blog/scams/2026/02/fake-shops-target-winter-olympics-2026-fans |
| 5 | ScamAdviser, "Selon Company" network | https://www.scamadviser.com/articles/the-selon-company-limited-scam-network |
| 3 | BBB Scam Tracker | https://www.bbb.org/scamtracker/lookupscam/1089842 |
| 3 | Spokeo Live Fake Store Tracker (Nov 2026) | https://www.spokeo.com/compass/online-shopping-scams-2026/ |

Notes copied from the private inventory (no names):

- No domains were invented. Every public-source name was copied from a page
  that explicitly called it a scam, fake store, fake shop, or fake website.
- CloudSEK "cluster B" names came from that article's "Currently Active
  Domains" list and the explicitly brand-named `.shop` examples. The article
  also mentions 200k+ FOFA lookalikes; those unnamed results were not included.
- Malwarebytes documented 120 Walmart-clone `.shop` domains; the set includes
  a 15-domain sample so that one cluster does not dominate the scores.
- The Forbes / Silent Push list (June 2025) is included in full as published,
  to test whether *aged* campaign domains are missed.
- Official brand domains of impersonated retailers were checked against the
  list so a false listing would be caught. None overlapped.
- ScamAdviser reviews that only said "exercise caution / cannot confirm it is
  a scam", and mixed Gridinsoft "suspicious shops" lists, were excluded.

Legitimate-store controls used in the same runs *are* in
`benchmark/legit_controls.csv` (major retailers, mid-size and small dealers,
Shopify DTC brands, international chains, country-storefront allowlist checks,
and a handful of real `.shop` / `.store` brand names). Registry landing pages
(`nic.us`, `nic.store`, …) are tagged `registry_site` and are not counted as
store false positives.
