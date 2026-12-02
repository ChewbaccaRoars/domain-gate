#!/usr/bin/env python3
"""Run the gate over labelled domain lists and write one JSON row per domain.

    python benchmark/run_benchmark.py --csv benchmark/legit_controls.csv --label legit --out out.jsonl
    python benchmark/run_benchmark.py --csv my_scams.csv --label scam --out scams.jsonl --workers 8

CSV needs a ``domain`` column (other columns are carried through). Resumable:
domains already in --out are skipped. Polite: rdap.org is limited to one
request per 1.1 s no matter how many workers run.
"""
from __future__ import annotations

import argparse
import csv
import importlib
import json
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path

OLD_WEIGHTS = {"ssl_invalid": 25, "ssl_missing": 25, "ssl_expired": 25, "ssl_missing_or_invalid": 25,
               "ssl_unreachable": 25, "early_life_change_recent": 20,
               "first_cert_within_7d_of_registration": 10, "spf_missing": 8, "spf_permissive": 8,
               "spf_permissive_all": 8, "dmarc_missing": 5}


def old_score(res):
    """The v2.1-era scoring used in the original 254-store run."""
    if any(s.get("reason") == "allowlist" for s in res.signals):
        return {"score": 0, "band": "PASS", "live_status": "unknown"}
    d = res.age_days
    pts = 15 if d is None else 40 if d < 30 else 30 if d < 60 else 20 if d < 180 else 12 if d < 365 else 0
    for s in res.signals:
        if s.get("level") in ("flag", "skip") and s.get("reason") in OLD_WEIGHTS:
            pts += OLD_WEIGHTS[s["reason"]]
    return {"score": pts, "band": "BLOCK" if pts >= 50 else "REVIEW" if pts >= 25 else "PASS", "live_status": ""}


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--csv", required=True)
    ap.add_argument("--label", required=True, choices=["legit", "scam"])
    ap.add_argument("--out", required=True)
    ap.add_argument("--module-dir", default=str(Path(__file__).resolve().parent.parent))
    ap.add_argument("--module", default="domain_gate")
    ap.add_argument("--cache-dir", required=True)
    ap.add_argument("--workers", type=int, default=6)
    ap.add_argument("--redirects", action="store_true")
    ap.add_argument("--crtsh-timeout", type=float, default=8.0)
    ap.add_argument("--no-crtsh-retry", action="store_true")
    ap.add_argument("--limit", type=int, default=0)
    args = ap.parse_args()

    sys.path.insert(0, args.module_dir)
    dg = importlib.import_module(args.module)
    dg.CRTSH_TIMEOUT = args.crtsh_timeout
    if args.no_crtsh_retry and hasattr(dg, "CRTSH_RETRIES"):
        dg.CRTSH_RETRIES = 0
    is_new = hasattr(dg, "score_result")

    if not is_new:
        # The old code has no built-in limiter: add one (and no crt.sh retry).
        lock = threading.Lock()
        last = {"t": 0.0}
        orig = dg.Fetcher.get_bytes

        def polite(self, url, timeout=None):
            if "rdap.org" in url:
                with lock:
                    wait = 1.1 - (time.monotonic() - last["t"])
                    if wait > 0:
                        time.sleep(wait)
                    last["t"] = time.monotonic()
            return orig(self, url, timeout=timeout)
        dg.Fetcher.get_bytes = polite
        orig_gj = dg.Fetcher.get_json

        def gj(self, kind, key, url, timeout=None, bypass_cache=False):
            if kind == "crtsh":
                hit = self._cached(kind, key)
                if hit is not None:
                    return hit
                timeout = min(timeout or 6.0, args.crtsh_timeout)
                status, raw, err = self.get_bytes(url, timeout=timeout)
                rec = {"url": url, "http_status": status, "error": err,
                       "fetched_at": datetime.now(timezone.utc).isoformat()}
                try:
                    rec["body"] = json.loads(raw.decode("utf-8", "replace")) if raw else None
                except json.JSONDecodeError:
                    rec["body"] = None
                    rec["error"] = rec["error"] or "not-json"
                return self._store(kind, key, rec)
            return orig_gj(self, kind, key, url, timeout=timeout, bypass_cache=bypass_cache)
        dg.Fetcher.get_json = gj

    rows_in = list(csv.DictReader(open(args.csv, newline="", encoding="utf-8")))
    if args.limit:
        rows_in = rows_in[: args.limit]
    out = Path(args.out)
    done = set()
    if out.exists():
        for line in out.read_text().splitlines():
            try:
                done.add(json.loads(line)["input"])
            except Exception:
                pass
    todo = [r for r in rows_in if r["domain"] not in done]
    print(f"{len(rows_in)} total, {len(done)} done, {len(todo)} to run, module={'new' if is_new else 'old'}", flush=True)

    cache = dg.DiskCache(Path(args.cache_dir))
    fetcher = dg.Fetcher(cache=cache, timeout=15.0, refresh=False)
    kwargs = {"redirects": True} if (is_new and args.redirects) else {}
    gate = dg.DomainGate(fetcher=fetcher, timeout=15.0, optional=False, **kwargs)
    write_lock = threading.Lock()
    counter = {"n": 0}

    def work(rec):
        t0 = time.monotonic()
        row = {"input": rec["domain"], "label": args.label,
               **{k: v for k, v in rec.items() if k != "domain" and v is not None}}
        try:
            res = gate.evaluate(rec["domain"])
            sc = dg.score_result(res) if is_new else old_score(res)
            row.update({
                "domain": res.domain, "verdict": res.verdict, "reasons": res.reasons,
                "age_days": res.age_days, "registered": res.registered,
                "age_source": (res.info or {}).get("age_source"),
                "rdap_source": (res.info or {}).get("rdap_source"),
                "rdap_http_status": (res.info or {}).get("rdap_http_status"),
                "whois_error": (res.info or {}).get("whois_error"),
                "age_unavailable_reason": (res.info or {}).get("age_unavailable_reason"),
                "redirect_to": (res.info or {}).get("redirect_to"),
                "score": sc["score"], "band": sc["band"],
                "score_excluding_dead_ssl": sc.get("score_excluding_dead_ssl", sc["score"]),
                "live_status": sc.get("live_status") or (dg.live_status(res.signals) if is_new else ""),
                "signals": [{"n": s["name"], "l": s["level"], "r": s["reason"]} for s in res.signals],
            })
        except Exception as exc:  # keep going; the failure is data
            row.update({"domain": rec["domain"], "verdict": "ERROR", "error": f"{type(exc).__name__}: {exc}",
                        "score": None, "band": "ERROR", "reasons": []})
        row["elapsed_s"] = round(time.monotonic() - t0, 2)
        with write_lock:
            with out.open("a") as fh:
                fh.write(json.dumps(row, default=str) + "\n")
            counter["n"] += 1
            if counter["n"] % 10 == 0:
                print(f"  {counter['n']}/{len(todo)} done", flush=True)

    t0 = time.monotonic()
    with ThreadPoolExecutor(max_workers=args.workers) as ex:
        list(ex.map(work, todo))
    print(f"finished {len(todo)} in {time.monotonic()-t0:.0f}s; http_gets={fetcher.stats.http_gets} "
          f"cache_hits={fetcher.stats.cache_hits} throttled_s={getattr(fetcher,'throttled_seconds',0):.0f}", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
