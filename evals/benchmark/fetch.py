"""Download public datasets into evals/benchmark/_cache/ (gitignored).

    python evals/benchmark/fetch.py              # everything reachable
    python evals/benchmark/fetch.py uci_sms      # one source
    python evals/benchmark/fetch.py --list

Nothing fetched here is ever committed or redistributed. Each file keeps its
own licence; MANIFEST.json records url, size, sha256 and licence so a run can
be reproduced. A source that cannot be reached is skipped with a message,
the others still download.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
import time
import urllib.parse
import urllib.request
from pathlib import Path

HERE = Path(__file__).resolve().parent
CACHE_DIR = HERE / "_cache"

# name -> (target file, url, licence note)
RAW = {
    "uci_sms": (
        "uci_sms.tsv",
        "https://raw.githubusercontent.com/justmarkham/pycon-2016-tutorial/master/data/sms.tsv",
        "UCI SMS Spam Collection, CC BY 4.0 (Almeida & Hidalgo). GitHub mirror of sms.tsv.",
    ),
    "india_telecom_spam": (
        "india_spam_ham.csv",
        "https://raw.githubusercontent.com/junioralive/india-spam-sms-classification/main/dataset/spam_ham_india.csv",
        "MIT, junioralive/india-spam-sms-classification.",
    ),
    "smishtank": (
        "smishtank_messages.csv",
        "https://raw.githubusercontent.com/wspr-ncsu/sms-phishing/main/phishing_messages.csv",
        "MIT, wspr-ncsu/sms-phishing (IEEE S&P 2024). Contains destination numbers; the loader ignores them.",
    ),
}

HF_DATASET = "anmolshrivastav/scam_ham_india_14_languages"


def _open(url: str, timeout: int = 60) -> bytes:
    req = urllib.request.Request(url, headers={"User-Agent": "family-guard-benchmark-fetch"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return r.read()


def fetch_raw(name: str, cache: Path) -> dict:
    target, url, licence = RAW[name]
    data = _open(url)
    (cache / target).write_bytes(data)
    return {"file": target, "url": url, "bytes": len(data), "sha256": hashlib.sha256(data).hexdigest(), "licence": licence}


def fetch_hf(cache: Path) -> dict:
    """Page through the Hugging Face datasets-server. Needs huggingface.co to
    be reachable, which is blocked in some sandboxes; failure is not fatal."""
    rows: list[dict] = []
    offset, page = 0, 100
    while True:
        qs = urllib.parse.urlencode({"dataset": HF_DATASET, "config": "default", "split": "train", "offset": offset, "length": page})
        payload = json.loads(_open(f"https://datasets-server.huggingface.co/rows?{qs}"))
        batch = [r["row"] for r in payload.get("rows", [])]
        if not batch:
            break
        rows.extend(batch)
        offset += page
        if offset >= payload.get("num_rows_total", 0):
            break
        time.sleep(0.2)
    # test split too
    offset = 0
    while True:
        qs = urllib.parse.urlencode({"dataset": HF_DATASET, "config": "default", "split": "test", "offset": offset, "length": page})
        try:
            payload = json.loads(_open(f"https://datasets-server.huggingface.co/rows?{qs}"))
        except Exception:
            break
        batch = [r["row"] for r in payload.get("rows", [])]
        if not batch:
            break
        rows.extend(batch)
        offset += page
        if offset >= payload.get("num_rows_total", 0):
            break
    data = "\n".join(json.dumps(r, ensure_ascii=False) for r in rows).encode("utf-8")
    (cache / "hf_india14.jsonl").write_bytes(data)
    return {"file": "hf_india14.jsonl", "url": f"https://huggingface.co/datasets/{HF_DATASET}", "bytes": len(data),
            "sha256": hashlib.sha256(data).hexdigest(), "licence": "MIT per dataset card (verify)", "rows": len(rows)}


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("sources", nargs="*", help=f"any of: {', '.join([*RAW, 'hf_india14_synthetic'])} (default: all)")
    ap.add_argument("--list", action="store_true")
    ap.add_argument("--cache", type=Path, default=CACHE_DIR)
    args = ap.parse_args(argv)
    if args.list:
        for n, (f, u, lic) in RAW.items():
            print(f"{n:22} {u}\n{'':22} {lic}")
        print(f"{'hf_india14_synthetic':22} https://huggingface.co/datasets/{HF_DATASET} (optional)")
        return 0
    cache: Path = args.cache
    cache.mkdir(parents=True, exist_ok=True)
    wanted = args.sources or [*RAW, "hf_india14_synthetic"]
    manifest_path = cache / "MANIFEST.json"
    manifest = json.loads(manifest_path.read_text()) if manifest_path.exists() else {}
    failed = 0
    for name in wanted:
        try:
            info = fetch_hf(cache) if name == "hf_india14_synthetic" else fetch_raw(name, cache)
        except KeyError:
            print(f"unknown source {name}", file=sys.stderr)
            failed += 1
            continue
        except Exception as exc:  # network refusal, 404, ...
            print(f"SKIP {name}: {type(exc).__name__}: {exc}", file=sys.stderr)
            failed += 1
            continue
        info["fetched_at"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        manifest[name] = info
        print(f"ok   {name}: {info['bytes']:,} bytes -> {info['file']}")
    manifest_path.write_text(json.dumps(manifest, indent=2))
    return 1 if failed and failed == len(wanted) else 0


if __name__ == "__main__":
    raise SystemExit(main())
