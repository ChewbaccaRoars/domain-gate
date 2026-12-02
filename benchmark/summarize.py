#!/usr/bin/env python3
"""Summarise run_benchmark.py output: false positives / negatives with numbers.

    python benchmark/summarize.py legit.jsonl [scam.jsonl] [--md]

Definitions
  legit  hard FP     verdict SKIP or band BLOCK (gate would tell an agent to drop the store)
  legit  review FP   band != PASS (score >= 25)
  legit  any-flag FP verdict != PASS
  scam   missed      band == PASS (score < 25)       [verdict-level miss: verdict == PASS]
  'live' = the site answered over TLS; dead sites score on a missing certificate, which is
  an artefact of the takedown and not evidence the gate could have used at the time.
"""
from __future__ import annotations

import json
import sys
from collections import Counter, defaultdict

SSL_REASONS = {"ssl_invalid", "ssl_missing", "ssl_expired", "ssl_missing_or_invalid", "ssl_unreachable"}


def load(path):
    return [json.loads(l) for l in open(path) if l.strip()]


def is_live(r):
    ls = r.get("live_status")
    if ls in ("live", "live_bad_tls"):      # answered a handshake, even if the certificate was bad
        return True
    if ls == "dead":
        return False
    return not any(s["r"] in ("ssl_unreachable",) for s in r.get("signals", []))


def pct(a, b):
    return f"{a}/{b} ({100*a/b:.1f}%)" if b else "0/0"


NON_STORE = {"registry_site"}   # registry/infra homepages: used to test date retrieval, not store FPs


def _current_categories():
    import csv
    from pathlib import Path
    p = Path(__file__).resolve().parent / "legit_controls.csv"
    return {r["domain"]: r["category"] for r in csv.DictReader(open(p, newline=""))} if p.exists() else {}


def legit_report(rows):
    cats = _current_categories()
    for r in rows:   # categories in the current CSV win over whatever the run was started with
        r["category"] = cats.get(r["input"], r.get("category"))
    all_rows = [r for r in rows if r["verdict"] != "ERROR"]
    infra = [r for r in all_rows if r.get("category") in NON_STORE]
    rows = [r for r in all_rows if r.get("category") not in NON_STORE]
    n = len(rows)
    out = [f"### Legit controls (n={n} stores; {len(infra)} registry-site rows reported separately)"]
    vc = Counter(r["verdict"] for r in rows)
    bc = Counter(r["band"] for r in rows)
    out.append(f"- verdicts: {dict(vc)}   bands: {dict(bc)}")
    out.append(f"- hard FP (SKIP or BLOCK): {pct(sum(r['verdict']=='SKIP' or r['band']=='BLOCK' for r in rows), n)}")
    out.append(f"- review FP (score >= 25): {pct(sum(r['band']!='PASS' for r in rows), n)}")
    out.append(f"- any-flag FP (verdict != PASS): {pct(sum(r['verdict']!='PASS' for r in rows), n)}")
    unk = sum(r.get("age_days") is None for r in rows)
    out.append(f"- no registration date resolved: {pct(unk, n)}")
    bycat = defaultdict(list)
    for r in rows:
        bycat[r.get("category", "?")].append(r)
    out.append("")
    out.append("| category | n | PASS | verdict!=PASS | band!=PASS | undated |")
    out.append("|---|---|---|---|---|---|")
    for c, rs in sorted(bycat.items()):
        out.append(f"| {c} | {len(rs)} | {sum(r['verdict']=='PASS' for r in rs)} | {sum(r['verdict']!='PASS' for r in rs)} | "
                   f"{sum(r['band']!='PASS' for r in rs)} | {sum(r.get('age_days') is None for r in rs)} |")
    bad = [r for r in rows if r["band"] != "PASS" or r["verdict"] == "SKIP"]
    if bad:
        out.append("")
        out.append("Review-or-worse legit rows:")
        for r in sorted(bad, key=lambda r: -(r["score"] or 0)):
            out.append(f"- {r['input']} [{r.get('category')}] {r['verdict']} score={r['score']} age={r.get('age_days') and int(r['age_days'])} {','.join(r['reasons'])[:90]}")
    if infra:
        out.append("")
        out.append("Registry/infra homepages (date-retrieval check only): " + "; ".join(
            f"{r['input']} {r['verdict']} age={r.get('age_days') and int(r['age_days'])}" for r in infra))
    return "\n".join(out)


def load_errors(rows):
    return []


def scam_report(rows):
    errs = [r for r in rows if r["verdict"] == "ERROR"]
    rows = [r for r in rows if r["verdict"] != "ERROR"]
    n = len(rows)
    live = [r for r in rows if is_live(r)]
    dead = [r for r in rows if not is_live(r)]
    out = [f"### Scam set (n={n}, errors={len(errs)}; live={len(live)}, dead={len(dead)})"]
    for name, rs in (("all", rows), ("live", live), ("dead", dead)):
        if not rs:
            continue
        out.append(f"- {name}: band-missed (FN) {pct(sum(r['band']=='PASS' for r in rs), len(rs))}; "
                   f"verdict-missed {pct(sum(r['verdict']=='PASS' for r in rs), len(rs))}; "
                   f"BLOCK {sum(r['band']=='BLOCK' for r in rs)}, REVIEW {sum(r['band']=='REVIEW' for r in rs)}, PASS {sum(r['band']=='PASS' for r in rs)}")
    out.append(f"- undated: {pct(sum(r.get('age_days') is None for r in rows), n)} (live: {pct(sum(r.get('age_days') is None for r in live), len(live))})")
    if "score_excluding_dead_ssl" in rows[0]:
        ex = sum((r.get("score_excluding_dead_ssl") or 0) < 25 for r in rows)
        out.append(f"- ex-dead-SSL view (drop the certificate points from dead sites): missed {pct(ex, n)}")
    missed = [r for r in live if r["band"] == "PASS" or r["verdict"] == "PASS"]
    if missed:
        out.append("")
        out.append("Live scams not caught at band level (domains withheld in the public repo):")
        for r in missed:
            out.append(f"- row {r['input'][:3]}… {r['verdict']} score={r['score']} age={r.get('age_days') and int(r['age_days'])} reasons={','.join(r['reasons'])[:80]}")
    return "\n".join(out)


def main():
    args = [a for a in sys.argv[1:] if not a.startswith("--")]
    for p in args:
        rows = load(p)
        if not rows:
            continue
        print(f"## {p}")
        print(legit_report(rows) if rows[0]["label"] == "legit" else scam_report(rows))
        print()


if __name__ == "__main__":
    main()
