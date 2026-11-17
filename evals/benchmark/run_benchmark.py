"""Run the scamguard rules over normalised benchmark data.

    python evals/benchmark/fetch.py                  # once, optional
    python evals/benchmark/run_benchmark.py          # every source available
    python evals/benchmark/run_benchmark.py --sources synthetic_india uci_sms
    python evals/benchmark/run_benchmark.py --jsonl my_messages.jsonl

Rules only: no AI judge, no reputation lookups, no network. A message counts
as "flagged" when the verdict is likely_scam or suspicious.

Numbers to read:
  scam recall     flagged scams / scams            (higher is better)
  false alarm     legit marked likely_scam / legit (lower is better)
  over-cautious   legit marked suspicious or worse (shown as 'any flag')
Rows labelled 'spam' (promotions) are reported on their own and never count
towards recall or false alarms.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import math
import re
import sys
from collections import Counter, defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from evals.benchmark.schema import materialise  # noqa: E402
from evals.benchmark.sources import (  # noqa: E402
    CACHE_DIR, DATA_DIR, SOURCES, available_sources, load_jsonl, load_many,
)
from scamguard.models import IncomingMessage, Verdict  # noqa: E402
from scamguard.pipeline import check_message  # noqa: E402

DEFAULT_OUT = Path(__file__).resolve().parent / "results" / "results.json"


def wilson(k: int, n: int, z: float = 1.96) -> tuple[float, float]:
    if n == 0:
        return (0.0, 0.0)
    p = k / n
    d = 1 + z * z / n
    c = p + z * z / (2 * n)
    h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n))
    return ((c - h) / d, (c + h) / d)


async def evaluate(records: list[dict], concurrency: int = 32) -> list[dict]:
    """Attach verdict and signal codes to every record (rules only)."""
    sem = asyncio.Semaphore(concurrency)

    async def one(rec: dict) -> dict:
        async with sem:
            res = await check_message(IncomingMessage("benchmark", "benchmark", materialise(rec["text"])))
        return {**rec, "verdict": res.verdict.value, "signals": [s.code for s in res.signals]}

    return await asyncio.gather(*(one(r) for r in records))


def _bucket() -> dict:
    return {"scam": 0, "scam_flagged": 0, "scam_likely": 0, "legit": 0, "legit_likely": 0, "legit_any": 0, "spam": 0, "spam_flagged": 0}


def _add(b: dict, r: dict) -> None:
    v = r["verdict"]
    flagged = v != Verdict.NO_RED_FLAGS.value
    likely = v == Verdict.LIKELY_SCAM.value
    b[r["label"]] += 1
    if r["label"] == "scam":
        b["scam_flagged"] += flagged
        b["scam_likely"] += likely
    elif r["label"] == "legit":
        b["legit_likely"] += likely
        b["legit_any"] += flagged
    else:
        b["spam_flagged"] += flagged


def _finish(b: dict) -> dict:
    out = dict(b)
    out["recall"] = b["scam_flagged"] / b["scam"] if b["scam"] else None
    out["recall_ci95"] = list(wilson(b["scam_flagged"], b["scam"])) if b["scam"] else None
    out["recall_likely_only"] = b["scam_likely"] / b["scam"] if b["scam"] else None
    out["false_alarm"] = b["legit_likely"] / b["legit"] if b["legit"] else None
    out["false_alarm_ci95"] = list(wilson(b["legit_likely"], b["legit"])) if b["legit"] else None
    out["legit_any_flag"] = b["legit_any"] / b["legit"] if b["legit"] else None
    out["spam_flagged_rate"] = b["spam_flagged"] / b["spam"] if b["spam"] else None
    return out


def summarise(rows: list[dict], top: int = 20) -> dict:
    overall = _bucket()
    groups: dict[str, dict[str, dict]] = {k: defaultdict(_bucket) for k in ("language", "category", "source", "label_method")}
    for r in rows:
        _add(overall, r)
        for k in groups:
            _add(groups[k][r[k]], r)
    real_only = _bucket()
    for r in rows:
        src = SOURCES.get(r["source"])
        if src is not None and not src.synthetic:
            _add(real_only, r)
    strict = _bucket()
    for r in rows:
        if r["label_method"] != "keyword_filter":
            _add(strict, r)
    return {
        "overall": _finish(overall),
        "source_labels_only": _finish(strict),
        "real_data_only": _finish(real_only),
        "by_language": {k: _finish(v) for k, v in sorted(groups["language"].items())},
        "by_category": {k: _finish(v) for k, v in sorted(groups["category"].items())},
        "by_source": {k: _finish(v) for k, v in sorted(groups["source"].items())},
        "by_label_method": {k: _finish(v) for k, v in sorted(groups["label_method"].items())},
        "top_missed_patterns": missed_patterns(rows, top),
        "top_false_alarms": false_alarms(rows, 10),
    }


def _pattern_key(text: str) -> str:
    t = text.lower()
    t = re.sub(r"https?://\S+|www\.\S+", "<url>", t)
    t = re.sub(r"\[[a-z]+\]", "<x>", t)
    t = re.sub(r"\d+", "#", t)
    return " ".join(re.findall(r"[^\W\d_]+|<url>|<x>|#", t)[:7])


def missed_patterns(rows: list[dict], top: int) -> list[dict]:
    """Group missed scams by the opening of the text, biggest groups first.

    Every group lists a sample; when each miss is unique (usual for real
    data) the ranking falls back to category frequency so the commonest
    kinds of miss come first.
    """
    missed = [r for r in rows if r["label"] == "scam" and r["verdict"] == Verdict.NO_RED_FLAGS.value]
    by_key: dict[str, list[dict]] = defaultdict(list)
    for r in missed:
        by_key[_pattern_key(r["text"])].append(r)
    cat_freq = Counter((r["category"], r["language"]) for r in missed)
    groups = sorted(
        by_key.values(),
        key=lambda g: (-len(g), -cat_freq[(g[0]["category"], g[0]["language"])], g[0]["id"]),
    )
    return [
        {
            "count": len(g),
            "category": g[0]["category"],
            "language": g[0]["language"],
            "source": g[0]["source"],
            "sample": g[0]["text"][:300],
        }
        for g in groups[:top]
    ]


def false_alarms(rows: list[dict], top: int) -> list[dict]:
    fa = [r for r in rows if r["label"] == "legit" and r["verdict"] == Verdict.LIKELY_SCAM.value]
    return [{"source": r["source"], "category": r["category"], "language": r["language"],
             "signals": r["signals"], "sample": r["text"][:300]} for r in fa[:top]]


def _pct(x: float | None) -> str:
    return "  n/a" if x is None else f"{x:5.1%}"


def _table(title: str, data: dict[str, dict]) -> list[str]:
    lines = [f"\n{title}", f"  {'':26}{'scams':>6} {'recall':>7} {'likely':>7}  {'legit':>6} {'false-alarm':>11} {'any-flag':>8}  {'spam':>5} {'flagged':>7}"]
    for k, v in data.items():
        lines.append(
            f"  {str(k)[:25]:26}{v['scam']:>6} {_pct(v['recall']):>7} {_pct(v['recall_likely_only']):>7}  "
            f"{v['legit']:>6} {_pct(v['false_alarm']):>11} {_pct(v['legit_any_flag']):>8}  {v['spam']:>5} {_pct(v['spam_flagged_rate']):>7}"
        )
    return lines


def render(summary: dict, meta: dict) -> str:
    o = summary["overall"]
    lines = [
        "Family Guard benchmark (rules only, no AI, no network)",
        f"Sources: {', '.join(meta['sources'])}",
        f"Records: {meta['records']}  ({o['scam']} scam, {o['legit']} legit, {o['spam']} spam/unscored)",
        "",
    ]
    lo, hi = o["recall_ci95"] or (0, 0)
    lines.append(f"Scam recall (likely or suspicious): {o['scam_flagged']}/{o['scam']} = {_pct(o['recall']).strip()}   95% CI {lo:.1%}-{hi:.1%}")
    lines.append(f"  of which 'likely scam':           {o['scam_likely']}/{o['scam']} = {_pct(o['recall_likely_only']).strip()}")
    flo, fhi = o["false_alarm_ci95"] or (0, 0)
    lines.append(f"False alarm (legit -> likely scam): {o['legit_likely']}/{o['legit']} = {_pct(o['false_alarm']).strip()}   95% CI {flo:.1%}-{fhi:.1%}")
    lines.append(f"Legit with ANY flag (incl. suspicious): {o['legit_any']}/{o['legit']} = {_pct(o['legit_any_flag']).strip()}")
    r = summary["real_data_only"]
    if r["scam"] or r["legit"]:
        lines.append(f"Real (non-synthetic) data only: recall {_pct(r['recall']).strip()} on {r['scam']} scams, false alarm {_pct(r['false_alarm']).strip()} on {r['legit']} legit")
    st = summary["source_labels_only"]
    lines.append(f"Excluding heuristic (keyword_filter) scam labels: recall {_pct(st['recall']).strip()} on {st['scam']} scams, false alarm {_pct(st['false_alarm']).strip()} on {st['legit']} legit")
    lines += _table("By source", summary["by_source"])
    lines += _table("By language", summary["by_language"])
    lines += _table("By category", summary["by_category"])
    lines += _table("By label method (keyword_filter = scam/spam split is a heuristic)", summary["by_label_method"])
    lines.append("\nTop missed-scam patterns (count, category, language, source):")
    for i, p in enumerate(summary["top_missed_patterns"], 1):
        lines.append(f"  {i:>2}. x{p['count']} [{p['category']}/{p['language']}/{p['source']}] {p['sample'][:160]!r}")
    if summary["top_false_alarms"]:
        lines.append("\nFalse alarms (legit marked likely scam), first 10:")
        for p in summary["top_false_alarms"]:
            lines.append(f"  [{p['category']}/{p['language']}/{p['source']}] {p['signals']} {p['sample'][:140]!r}")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--sources", nargs="*", help=f"default: all available. Known: {', '.join(SOURCES)}")
    ap.add_argument("--jsonl", nargs="*", type=Path, help="normalised JSONL file(s) to run instead of named sources")
    ap.add_argument("--data-dir", type=Path, default=DATA_DIR)
    ap.add_argument("--cache-dir", type=Path, default=CACHE_DIR)
    ap.add_argument("--max-per-label", type=int, default=None, help="cap rows per label per source (default 1000 scam, 3000 legit, 300 spam)")
    ap.add_argument("--languages", nargs="*", help="keep only these language codes (en hinglish hi gu mr ta ...; 'other' = non-English Latin text)")
    ap.add_argument("--seed", type=int, default=13)
    ap.add_argument("--top", type=int, default=20)
    ap.add_argument("--out", type=Path, default=DEFAULT_OUT)
    args = ap.parse_args(argv)

    if args.jsonl:
        records = [r for p in args.jsonl for r in load_jsonl(p)]
        names = sorted({r["source"] for r in records})
    else:
        names = args.sources or available_sources(args.data_dir, args.cache_dir)
        if not names:
            print("No data found. Run evals/benchmark/fetch.py or keep data/india_synthetic.jsonl.", file=sys.stderr)
            return 2
        caps = {"scam": args.max_per_label, "legit": args.max_per_label, "spam": 300} if args.max_per_label else None
        records = load_many(names, data_dir=args.data_dir, cache_dir=args.cache_dir, caps=caps, seed=args.seed)

    if args.languages:
        records = [r for r in records if r["language"] in set(args.languages)]
    rows = asyncio.run(evaluate(records))
    summary = summarise(rows, args.top)
    meta = {"sources": names, "records": len(rows), "engine": "scamguard rules only", "seed": args.seed}
    print(render(summary, meta))

    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps({"meta": meta, **summary}, ensure_ascii=False, indent=2), encoding="utf-8")
    args.out.with_name(args.out.stem + "_rows.jsonl").write_text(
        "\n".join(json.dumps({k: r[k] for k in ("id", "source", "label", "category", "language", "verdict", "signals")}, ensure_ascii=False) for r in rows),
        encoding="utf-8",
    )
    print(f"\nWrote {args.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
