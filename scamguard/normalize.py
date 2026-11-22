"""Undo the tricks scammers use to slip past keyword rules.

    "K Y C", "K.Y.C", "K-Y-C"      -> KYC
    "0TP", "p@y", "acc0unt"         -> OTP, pay, account       (known words only)
    "acount", "blok", "adhar"       -> account, block, aadhaar (common typos)
    "sbi-update dot com"            -> sbi-update.com
    "https://sbi-yono-\\nverify.top" -> https://sbi-yono-verify.top
    zero-width and bidi-control characters, fullwidth or maths-bold letters,
    Cyrillic/Greek letters mixed into Latin words                 -> plain letters

Rules and link extraction both run on the normalised text. Nothing here ever
adds a scam word that was not already spelled out in some form, and Indic
scripts are left byte-for-byte alone (NFKC would split some Devanagari and
Gujarati letters and break the rule patterns).
"""

from __future__ import annotations

import re
import unicodedata

# Characters with no business being inside a message: zero-width, bidi
# overrides and isolates (a way to reverse text in a URL), soft hyphen, BOM,
# and C0/C1 control characters other than tab, newline and carriage return.
_INVISIBLE = re.compile(
    "[­͏؜ᅟᅠ឴឵᠋-᠎​-‏‪-‮"
    "⁠-⁯ㅤ︀-️﻿ﾠ\U000e0000-\U000e007f]"
)
_CONTROL = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f]")

# Cyrillic and Greek letters that look like Latin ones.
_HOMOGLYPHS = str.maketrans({
    "а": "a", "в": "b", "е": "e", "к": "k", "м": "m", "н": "h", "о": "o", "р": "p", "с": "c",
    "т": "t", "у": "y", "х": "x", "і": "i", "ј": "j", "ѕ": "s", "ԁ": "d", "ԛ": "q", "ԝ": "w",
    "А": "A", "В": "B", "Е": "E", "К": "K", "М": "M", "Н": "H", "О": "O", "Р": "P", "С": "C",
    "Т": "T", "У": "Y", "Х": "X", "І": "I", "Ј": "J", "Ѕ": "S",
    "α": "a", "β": "b", "ε": "e", "ι": "i", "κ": "k", "ν": "v", "ο": "o", "ρ": "p", "τ": "t", "υ": "u",
    "Α": "A", "Β": "B", "Ε": "E", "Ζ": "Z", "Η": "H", "Ι": "I", "Κ": "K", "Μ": "M", "Ν": "N",
    "Ο": "O", "Ρ": "P", "Τ": "T", "Υ": "Y", "Χ": "X",
})
_HOMOGLYPH_CHARS = "".join(chr(k) for k in _HOMOGLYPHS)
_MIXED_WORD = re.compile(rf"[A-Za-z0-9{re.escape(_HOMOGLYPH_CHARS)}]+")

# Leet characters -> the letters they stand in for. A word is only rewritten
# when the result is in _WORDS, so "6E", "4G", "XX4521" and UPI ids are safe.
_LEET = {"0": "o", "1": "il", "3": "e", "4": "a", "5": "s", "7": "t", "8": "b", "@": "a", "$": "s", "!": "i"}
_WORDS = frozenset("""
otp pay payment paytm phonepe gpay upi kyc pan sbi hdfc icici axis bank account block blocked verify verification
password pin cvv aadhaar aadhar card debit credit police arrest customs parcel courier claim reward gift
bonus cash loan job earn income refund lottery prize winner offer urgent update suspended expire expired
click login link whatsapp telegram amazon flipkart netbanking customer care support apk install
""".split())
_TOKEN = re.compile(r"[A-Za-z0-9@$!]+")

_TYPOS = {
    "acount": "account", "accnt": "account", "akaunt": "account", "acct": "account", "accout": "account",
    "blok": "block", "bloc": "block", "blcok": "block", "bloked": "blocked", "blockd": "blocked", "blokd": "blocked",
    "verfy": "verify", "verfiy": "verify", "verifiy": "verify", "verifcation": "verification",
    "pasword": "password", "passwrd": "password",
    "imediately": "immediately", "immediatly": "immediately", "immediatley": "immediately",
    "adhar": "aadhaar", "adhaar": "aadhaar", "aadhar": "aadhaar", "aadhaar": "aadhaar",
    "rewrds": "rewards", "recieve": "receive", "recive": "receive", "expird": "expired",
    "suspnded": "suspended", "suspendd": "suspended", "deactivte": "deactivate",
}

# Letters separated by single spaces, dots, dashes, underscores or asterisks.
_SPACED = re.compile(r"(?<![A-Za-z0-9])[A-Za-z](?P<sep>\.\s?|[ \-_*])[A-Za-z](?:(?P=sep)[A-Za-z]){1,11}\.?(?![A-Za-z0-9])")
_SPACED_JOIN = re.compile(r"[ .\-_*]")

# "sbi-update dot com", "www dot hdfc-login dot in", "bank (dot) in"
_TLDS = frozenset("""
com net org in co io me app xyz top click icu shop live online site link vip cc ly gl gd us uk ru cn tk ml
ga cf gq support help loan work rest buzz cfd sbs store tech pro club gy id at asia info biz ca
""".split())
_DOT_WORD = r"(?:\s+|\s*[\[\(\{]\s*)dot(?:\s*[\]\)\}]\s*|\s+)"
_DOT_CHAIN = re.compile(rf"(?i)(?<![\w.-])[a-z0-9][a-z0-9-]*(?:{_DOT_WORD}[a-z0-9][a-z0-9-]*)+(?![\w-])")
_DOT_SPLIT = re.compile(rf"(?i){_DOT_WORD}")

# URL broken over lines: after a hyphen, slash or "://", or the next line starts with one.
_URL_BREAK_AFTER = re.compile(r"(?i)((?:https?://|www\.)\S*[-/])[ \t]*\r?\n[ \t]*(?=[a-z0-9])")
_URL_BREAK_BEFORE = re.compile(r"(?i)((?:https?://|www\.)\S+)[ \t]*\r?\n[ \t]*(?=[-./][a-z0-9])")

_INDIC_LO, _INDIC_HI = 0x0900, 0x0DFF


def _compat_fold(text: str) -> str:
    """NFKC for everything except the Indic scripts (fullwidth, maths-bold, circled letters, ligatures)."""
    if text.isascii():
        return text
    out: list[str] = []
    for ch in text:
        o = ord(ch)
        if o < 0x80 or _INDIC_LO <= o <= _INDIC_HI:
            out.append(ch)
        else:
            out.append(unicodedata.normalize("NFKC", ch))
    return "".join(out)


def _fold_homoglyphs(text: str) -> str:
    def fix(m: re.Match) -> str:
        word = m.group(0)
        has_latin = any("a" <= c.lower() <= "z" for c in word)
        has_glyph = any(c in _HOMOGLYPHS_SET for c in word)
        return word.translate(_HOMOGLYPHS) if has_latin and has_glyph else word

    return _MIXED_WORD.sub(fix, text) if any(c in _HOMOGLYPHS_SET for c in text) else text


_HOMOGLYPHS_SET = frozenset(_HOMOGLYPH_CHARS)


# After joining "d i g i t a l a r r e s t" (word gaps lost) split it where two known words meet.
_GLUED = frozenset("""
digital arrest custody otp kyc bank account block blocked verify update sbi hdfc icici axis paytm upi pan
aadhaar card customs parcel cbi police lottery prize refund urgent loan job gift free offer winner claim
click link login password pin cvv pay now call your will your suspended expired
""".split())


def _join_spaced(match: re.Match) -> str:
    joined = _SPACED_JOIN.sub("", match.group(0))
    low = joined.lower().rstrip(".")
    if len(low) > 8 and low not in _GLUED:
        for i in range(3, len(low) - 2):
            if low[:i] in _GLUED and low[i:] in _GLUED:
                return joined[:i] + " " + joined[i:]
    return joined


def _dots(match: re.Match) -> str:
    parts = _DOT_SPLIT.split(match.group(0))
    if len(parts) < 2 or parts[-1].lower() not in _TLDS:
        return match.group(0)
    return ".".join(parts)


# Links and ids are left alone by the word fixes (a domain label is not a typo).
_PROTECT = re.compile(
    r"(?i)((?:https?://|www\.)\S+|[\w.+-]{1,64}@[\w-]{1,63}\.[\w.-]{1,190}"
    r"|\b[a-z0-9._-]{2,64}@(?:upi|ybl|paytm|okaxis|oksbi|okhdfcbank|okicici|ibl|axl|apl|sbi|icici|hdfcbank|axisbank"
    r"|kotak|yesbank|pnb|jio|airtel|freecharge)\b)"
)


def _decode_token(text: str, match: re.Match) -> str:
    token = match.group(0)
    lowered = token.lower()
    before = text[match.start() - 1 : match.start()]
    after, after2 = text[match.end() : match.end() + 1], text[match.end() + 1 : match.end() + 2]
    if before in (".", "/") or (after == "." and after2.isalnum()):
        return token  # part of a bare domain or path
    if lowered in _TYPOS:
        return _TYPOS[lowered]
    if len(token) > 12 or not any(c.isalpha() for c in token) or not any(c in _LEET for c in token):
        return token
    candidates = [""]
    for c in lowered:
        candidates = [p + o for p in candidates for o in _LEET.get(c, c)][:16]
    for cand in candidates:
        if cand in _WORDS:
            return cand
    return token


def _fix_words(text: str) -> str:
    parts = _PROTECT.split(text)
    # parts alternate: plain, protected, plain, ... (one capture group)
    for i in range(0, len(parts), 2):
        seg = parts[i]
        parts[i] = _TOKEN.sub(lambda m, seg=seg: _decode_token(seg, m), seg)
    return "".join(parts)


def normalize(text: str) -> str:
    """Return `text` with common obfuscation undone. Idempotent; never raises."""
    if not text:
        return text
    t = _INVISIBLE.sub("", text)
    t = _CONTROL.sub(" ", t)
    t = _compat_fold(t)
    t = _fold_homoglyphs(t)
    t = _URL_BREAK_AFTER.sub(r"\1", t)
    t = _URL_BREAK_BEFORE.sub(r"\1", t)
    t = _SPACED.sub(_join_spaced, t)
    t = _DOT_CHAIN.sub(_dots, t)
    return _fix_words(t)
