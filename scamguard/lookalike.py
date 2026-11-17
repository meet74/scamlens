"""Catch web addresses spelled to look like a real company's.

    rnicrosoft.com   "rn" looks like "m"
    paypa1.com       "1" looks like "l"
    аpple.com        the first letter is Cyrillic, not Latin (xn--pple-43d.com)
    amazom.com       one letter off
    linkedln.com     "l" for "i"

How: reduce both names to a "skeleton" where look-alike characters become
the same character, then compare. A name that matches a company's skeleton
(or is one typo away) while not being that company's real name is a fake.

What we deliberately do NOT flag here:
* The exact name on another ending (google.ca): real companies own many.
* One-typo matches for brands whose neighbours are ordinary words
  (binance ~ finance, interac ~ interact).
"""

from __future__ import annotations

import unicodedata

from .rules import BRANDS

# Real names of companies people are tricked with, and their real domains.
# Brands in rules.BRANDS are included automatically.
EXTRA_TARGETS: dict[str, set[str]] = {
    "apple": {"apple.com", "icloud.com"},
    "icloud": {"icloud.com", "apple.com"},
    "google": {"google.com", "gmail.com", "youtube.com"},
    "gmail": {"gmail.com", "google.com"},
    "microsoft": {"microsoft.com", "microsoftonline.com", "live.com", "office.com", "outlook.com"},
    "microsoftonline": {"microsoftonline.com"},
    "outlook": {"outlook.com", "microsoft.com", "live.com"},
    "office": {"office.com", "microsoft.com"},
    "linkedin": {"linkedin.com"},
    "dropbox": {"dropbox.com"},
    "docusign": {"docusign.com", "docusign.net"},
    "adobe": {"adobe.com"},
    "chase": {"chase.com"},
    "citibank": {"citibank.com", "citi.com"},
    "americanexpress": {"americanexpress.com"},
    "venmo": {"venmo.com"},
    "spotify": {"spotify.com"},
    "roblox": {"roblox.com"},
    "steampowered": {"steampowered.com"},
    "steamcommunity": {"steamcommunity.com"},
    "wetransfer": {"wetransfer.com"},
    "rbcroyalbank": {"rbcroyalbank.com", "rbc.com"},
    "onlinesbi": {"onlinesbi.sbi", "sbi.co.in"},
    "icicibank": {"icicibank.com"},
    "hdfcbank": {"hdfcbank.com"},
    "axisbank": {"axisbank.com"},
}
# Ordinary words are one letter away from these; only exact skeleton tricks count.
NO_TYPO_CHECK = {"binance", "interac", "office", "outlook", "canada", "chase", "adobe", "venmo", "gmail"}
GENERIC_LABELS = {"canada", "bank", "online", "gov", "fb", "com"}
MIN_SKELETON_LEN = 4
MIN_TYPO_LEN = 6

_CONFUSABLE = str.maketrans({
    # Cyrillic and Greek letters that look Latin
    "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "у": "y", "х": "x", "і": "i",
    "ј": "j", "ԁ": "d", "ɡ": "g", "һ": "h", "ӏ": "l", "ѕ": "s", "ԛ": "q", "ԝ": "w",
    "к": "k", "м": "m", "т": "t", "в": "b", "н": "h",
    "ο": "o", "α": "a", "ν": "v", "ρ": "p", "ι": "i", "κ": "k", "τ": "t", "ε": "e",
    "ı": "i", "ł": "l",
    # digits and symbols that look like letters
    "0": "o", "1": "l", "3": "e", "5": "s", "|": "l",
    # letters that look like each other
    "i": "l",
    "-": None, "_": None,
})
_PAIRS = (("rn", "m"), ("vv", "w"), ("cl", "d"), ("nn", "m"))


def _decode_punycode(label: str) -> str:
    if label.startswith("xn--"):
        try:
            return label.encode("ascii").decode("idna")
        except (UnicodeError, ValueError):
            return label
    return label


def skeleton(name: str) -> str:
    """Reduce a name so that things that LOOK alike become identical."""
    text = _decode_punycode(name.lower())
    text = text.translate(_CONFUSABLE)
    text = "".join(c for c in unicodedata.normalize("NFKD", text) if not unicodedata.combining(c))
    for pair, single in _PAIRS:
        text = text.replace(pair, single)
    return text


def _one_edit_apart(a: str, b: str) -> bool:
    """True if one insertion, deletion, substitution or swap turns a into b."""
    if a == b or abs(len(a) - len(b)) > 1:
        return False
    if len(a) == len(b):
        diffs = [i for i in range(len(a)) if a[i] != b[i]]
        if len(diffs) == 1:
            return True
        return len(diffs) == 2 and diffs[1] == diffs[0] + 1 and a[diffs[0]] == b[diffs[1]] and a[diffs[1]] == b[diffs[0]]
    short, long_ = (a, b) if len(a) < len(b) else (b, a)
    i = 0
    while i < len(short) and short[i] == long_[i]:
        i += 1
    return short[i:] == long_[i + 1:]


def _targets() -> dict[str, set[str]]:
    targets: dict[str, set[str]] = {}
    for brand, official in {**BRANDS, **EXTRA_TARGETS}.items():
        names = {brand} | {d.split(".")[0] for d in official}
        for name in names:
            if len(name) >= MIN_SKELETON_LEN and name not in GENERIC_LABELS:
                targets.setdefault(name, set()).update(official)
    return targets


_TARGETS = _targets()
_TARGET_SKELETONS = {name: skeleton(name) for name in _TARGETS}
_ALL_OFFICIAL = set().union(*_TARGETS.values())


def lookalike_of(domain: str) -> str | None:
    """'rnicrosoft.com' -> 'microsoft.com'. None if it doesn't imitate anyone."""
    domain = (domain or "").lower().strip(".")
    if not domain or domain in _ALL_OFFICIAL:
        return None
    label = _decode_punycode(domain.split(".")[0])
    if label in _TARGETS:
        return None  # the exact name on another ending: real brands own many
    squashed = label.replace("-", "")
    shape = skeleton(label)
    pieces = [p for p in label.split("-") if p] if "-" in label else []
    for name, target_shape in _TARGET_SKELETONS.items():
        if _matches(shape, name, target_shape) or any(
            p not in _TARGETS and _matches(skeleton(p), name, target_shape) for p in pieces
        ):
            return _official(name)
        # "rnicrosoft-login": the brand only appears once look-alikes are undone.
        if len(name) >= MIN_TYPO_LEN and target_shape in shape and name not in squashed:
            return _official(name)
    return None


def _matches(shape: str, name: str, target_shape: str) -> bool:
    return shape == target_shape or (
        len(name) >= MIN_TYPO_LEN and name not in NO_TYPO_CHECK and _one_edit_apart(shape, target_shape)
    )


def _official(name: str) -> str:
    """The address to show as the real one: name.com if it's theirs."""
    return sorted(_TARGETS[name], key=lambda d: (d != f"{name}.com", not d.startswith(name), len(d)))[0]
