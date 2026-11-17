"""The benchmark harness runs end to end and the committed data is clean."""

from __future__ import annotations

import json
import re
from pathlib import Path

from evals.benchmark import run_benchmark
from evals.benchmark.schema import detect_language, materialise, scam_intent, scrub
from evals.benchmark.sources import DATA_DIR, SOURCES, load_jsonl, load_source

FIXTURE = Path(__file__).parent / "fixtures" / "benchmark_tiny.jsonl"


def test_scrub_removes_personal_data_but_keeps_urls():
    text = "Call +91 98765 43210 or 9876543210, mail a.b@gmail.com, A/c 123456789012, see http://x.top/a1234567890"
    out = scrub(text)
    assert "98765" not in out and "gmail" not in out and "123456789012" not in out
    assert "[PHONE]" in out and "[EMAIL]" in out and "[ACCOUNT]" in out
    assert "http://x.top/a1234567890" in out


def test_materialise_gives_fake_values_back():
    assert "[PHONE]" not in materialise("call [PHONE] now")


def test_language_detection():
    assert detect_language("आपका खाता बंद हो जाएगा") == "hi"
    assert detect_language("તમારું ખાતું બંધ થઈ જશે") == "gu"
    assert detect_language("Aapka account band ho jayega, turant call karein") == "hinglish"
    assert detect_language("Your account will be blocked, click the link") == "en"


def test_scam_intent_filter_separates_spam_from_scam():
    assert scam_intent("Your account will be blocked today, verify your account now")
    assert not scam_intent("Flat 50% off on shoes this weekend")


def test_load_jsonl_normalises_records():
    recs = load_jsonl(FIXTURE)
    assert len(recs) == 6
    for r in recs:
        assert set(r) >= {"id", "source", "text", "label", "category", "language"}
        assert r["label"] in ("scam", "legit", "spam")


def test_harness_runs_on_tiny_fixture(tmp_path, capsys):
    out = tmp_path / "results.json"
    assert run_benchmark.main(["--jsonl", str(FIXTURE), "--out", str(out)]) == 0
    data = json.loads(out.read_text(encoding="utf-8"))
    o = data["overall"]
    assert (o["scam"], o["legit"], o["spam"]) == (2, 3, 1)
    assert o["recall"] == 1.0  # both obvious scams are flagged by the rules
    assert o["false_alarm"] == 0.0
    assert set(data) >= {"by_language", "by_category", "by_source", "top_missed_patterns"}
    assert "Scam recall" in capsys.readouterr().out


def test_source_loaders_read_cached_files(tmp_path):
    (tmp_path / "uci_sms.tsv").write_text(
        "ham\tOk lar... Joking wif u oni... see you later\n"
        "spam\tYou have won a 750 Pound prize. 2 claim call now\n"
        "spam\tFree entry in a weekly competition text WIN\n",
        encoding="utf-8",
    )
    (tmp_path / "india_spam_ham.csv").write_text(
        'Msg,Label\nHey need any help with the files today ?,ham\n'
        '"Your SBI account will be blocked, verify your account at http://x.top/a",spam\n',
        encoding="utf-8",
    )
    (tmp_path / "smishtank_messages.csv").write_text(
        "messageID,objectID,destination number,message,time,error in time\n"
        '0,abc,+447883196637,"We have detected unusual activity, your account has been suspended, verify your account http://a.top/x",VIP,1651510753.0,7200.0\n',
        encoding="utf-8",
    )
    uci = load_source("uci_sms", cache_dir=tmp_path)
    assert {r["label"] for r in uci} == {"legit", "scam", "spam"}
    assert [r["label"] for r in load_source("india_telecom_spam", cache_dir=tmp_path)].count("scam") == 1
    smish = load_source("smishtank", cache_dir=tmp_path)
    assert len(smish) == 1 and "447883" not in smish[0]["text"]


def test_committed_synthetic_set_is_big_enough_and_scrubbed():
    recs = load_source("synthetic_india", data_dir=DATA_DIR, caps={"scam": None, "legit": None})
    assert sum(r["label"] == "scam" for r in recs) >= 60
    assert sum(r["label"] == "legit" for r in recs) >= 60
    assert {"en", "hinglish", "hi", "gu"} <= {r["language"] for r in recs}
    assert all(r["source"] == "synthetic_india" for r in recs)
    assert SOURCES["synthetic_india"].synthetic
    raw = (DATA_DIR / "india_synthetic.jsonl").read_text(encoding="utf-8")
    assert not re.search(r"(?<!\d)[6-9]\d{9}(?!\d)", raw)
    assert not re.search(r"[\w.]+@(gmail|yahoo|outlook|hotmail)\.", raw)
    assert not re.search(r"\d{12,}", raw)
