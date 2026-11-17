"""Red flags that only exist in email, plus the full email check.

The email check reuses everything the chat bot has (rules, link checks,
short-link unmasking, reputation, AI judge, the same decision), and adds the
evidence an email carries in its headers, its hidden link targets and its
attachments.
"""

from __future__ import annotations

import re

from ..ai_judge import MAX_CHARS_TO_AI, AIJudge, NoAIJudge
from ..decision import decide
from ..extract import Link, extract_links
from ..images import decode_qr, pdf_qr_codes
from ..lookalike import lookalike_of
from ..models import CheckResult, Signal, Strength, Verdict
from ..pipeline import dedupe_signals, unmask_links
from ..reply import detect_language
from ..reputation import NoReputation, Reputation
from ..rules import BRANDS, brand_named_in, is_official_domain, link_signals, qr_signals, run_rules, scam_type_from_signals
from ..unmask import NoUnmasker, Unmasker
from .parse import EmailDoc

FREE_MAIL = {
    "gmail.com", "googlemail.com", "outlook.com", "hotmail.com", "live.com",
    "yahoo.com", "ymail.com", "icloud.com", "aol.com", "proton.me",
    "protonmail.com", "gmx.com", "mail.com", "yandex.com", "rediffmail.com", "zoho.com",
}
# Files that run code when opened. Nobody legitimate emails these unasked.
DANGEROUS_EXT = {
    "exe", "scr", "js", "jse", "vbs", "vbe", "bat", "cmd", "msi", "iso", "img",
    "lnk", "hta", "jar", "ps1", "wsf", "apk", "com", "pif", "cpl", "reg",
}
# Files that open in a browser: a common way to smuggle a fake login page.
BROWSER_EXT = {"html", "htm", "shtml", "xhtml", "svg"}

_BANK_CHANGE = re.compile(
    r"\b(updated?|new|changed?|change\s+(of|in|to)\s+(our|the))\s+(bank(ing)?|account|payment|remittance|wire)"
    r"\s+(details|information|info|instructions|account)"
    r"|\b(our|the)\s+bank(ing)?\s+(account|details)\s+(has|have)\s+(changed|been\s+updated)"
    r"|\b(send|make|remit|direct)\s+(all\s+)?(future\s+)?payments?\s+to\s+(our|the|this)\s+new\s+account",
    re.I,
)
_QR_LURE = re.compile(
    r"(sign[\s-]?in|log[\s-]?in|verify|authenticat|\bmfa\b|\b2fa\b|password|re-?activate|"
    r"document|payroll|benefits|voicemail|shared\s+(a\s+)?file|invoice|security\s+update)",
    re.I,
)


def _link_from_href(href: str) -> Link | None:
    if not href.lower().startswith(("http://", "https://", "www.")):
        return None  # mailto:, tel:, #anchors
    found = extract_links(href)
    return found[0] if found else None


def _brand_in_sender_domain(link: Link) -> str | None:
    from ..rules import _brand_in_domain

    return _brand_in_domain(link)


def email_signals(doc: EmailDoc, qr_codes: list[str]) -> list[Signal]:
    signals: list[Signal] = []

    # 1. "PayPal Support" <someone@elsewhere>
    brand = brand_named_in(doc.from_name) if doc.from_name else None
    if brand and doc.from_domain and not is_official_domain(brand, doc.from_domain):
        if doc.from_domain in FREE_MAIL:
            signals.append(Signal("sender_impersonates_brand", Strength.HARD, "email", f"{brand} via {doc.from_domain}"))
        else:
            signals.append(Signal("sender_name_mismatch", Strength.SOFT, "email", f"{brand} via {doc.from_domain}"))

    # 1b. The address itself is spelled to look like a company: rnicrosoft.com
    for domain, code in ((doc.from_domain, "sender_lookalike_domain"), (doc.reply_to_domain, "reply_to_lookalike_domain")):
        imitated = lookalike_of(domain) if domain else None
        if imitated:
            signals.append(Signal(code, Strength.HARD, "email", f"{domain}~{imitated}"))
    # 1c. A company's name inside someone else's domain: dhl-delivery-notice.com
    sender_link = extract_links(doc.from_domain)[0] if doc.from_domain and extract_links(doc.from_domain) else None
    if sender_link and not brand and _brand_in_sender_domain(sender_link):
        signals.append(Signal("sender_domain_uses_brand", Strength.SOFT, "email", doc.from_domain))

    # 2. Replies go somewhere else.
    if doc.reply_to_domain and doc.from_domain and doc.reply_to_domain != doc.from_domain:
        strength = Strength.SOFT if doc.reply_to_domain in FREE_MAIL else Strength.WEAK
        signals.append(Signal("reply_to_mismatch", strength, "email", doc.reply_to_domain))

    # 3. Your mail server could not confirm who sent it.
    auth = doc.auth
    if auth.get("dmarc") == "fail" or (auth.get("spf") in ("fail", "softfail") and auth.get("dkim") == "fail"):
        signals.append(Signal("sender_failed_authentication", Strength.SOFT, "email"))

    # 4. The link you see is not the link you get.
    for href, shown in doc.anchors:
        target = _link_from_href(href)
        shown_links = extract_links(shown) if shown else []
        if not target or not shown_links:
            continue
        shown_domain = shown_links[0].domain
        if shown_domain == target.domain:
            continue
        claims_brand = any(shown_domain in official for official in BRANDS.values())
        # Newsletters route links through trackers, so only a mismatch that
        # pretends to be a known brand is strong evidence.
        signals.append(Signal("link_text_mismatch", Strength.HARD if claims_brand else Strength.WEAK,
                              "email", f"{shown_domain} -> {target.host}"))
        if claims_brand:
            break

    # 5. "Please send future payments to our new account."
    match = _BANK_CHANGE.search(doc.subject + "\n" + doc.text)
    if match:
        signals.append(Signal("bank_details_change", Strength.SOFT, "email", match.group(0)[:80]))

    # 6. Attachments that run code, or open a page in your browser.
    for name in doc.attachment_names:
        extension = name.lower().rsplit(".", 1)[-1] if "." in name else ""
        if extension in DANGEROUS_EXT:
            signals.append(Signal("dangerous_attachment", Strength.HARD, "email", name[:80]))
            break
        if extension in BROWSER_EXT:
            signals.append(Signal("browser_attachment", Strength.SOFT, "email", name[:80]))

    # 7. Quishing: a QR code in an email, especially one asking you to sign in.
    if qr_codes:
        signals.append(Signal("qr_in_email", Strength.WEAK, "email"))
        if _QR_LURE.search(doc.subject + "\n" + doc.text):
            signals.append(Signal("qr_login_lure", Strength.SOFT, "email"))
    return signals


def _for_ai(doc: EmailDoc, qr_codes: list[str]) -> str:
    """What the AI judge sees: the evidence, as data. It never sees attachments."""
    header = [
        f"From: {doc.from_name} <{doc.from_address}>",
        f"Reply-To domain: {doc.reply_to_domain or '(same)'}",
        f"Sender checks: {', '.join(f'{k}={v}' for k, v in doc.auth.items()) or 'unknown'}",
        f"Subject: {doc.subject}",
    ]
    hidden = [f"{shown or '(no text)'} -> {href}" for href, shown in doc.anchors[:15] if href.startswith("http")]
    parts = ["\n".join(header), doc.text]
    if hidden:
        parts.append("Links (shown text -> real target):\n" + "\n".join(hidden))
    if qr_codes:
        parts.append("QR codes contain:\n" + "\n".join(qr_codes))
    if doc.attachment_names:
        parts.append("Attachments: " + ", ".join(doc.attachment_names[:10]))
    return "\n\n".join(parts)[:MAX_CHARS_TO_AI]


async def check_email(
    doc: EmailDoc,
    reputation: Reputation | None = None,
    ai: AIJudge | None = None,
    unmasker: Unmasker | None = None,
) -> CheckResult:
    reputation = reputation or NoReputation()
    ai = ai or NoAIJudge()
    unmasker = unmasker or NoUnmasker()
    checked = ["wording", "sender", "links"]

    # QR codes in images and PDFs, decoded on this machine.
    qr_codes: list[str] = []
    for image in doc.images:
        qr_codes.extend(decode_qr(image))
    for pdf in doc.pdfs:
        qr_codes.extend(pdf_qr_codes(pdf))
    qr_codes = list(dict.fromkeys(qr_codes))[:6]
    if doc.images or doc.pdfs:
        checked.append("QR code")
    if doc.attachment_names:
        checked.append("attachments")

    text = "\n".join(part for part in (doc.subject, doc.text, *qr_codes) if part)
    signals = run_rules(text)
    signals.extend(qr_signals(qr_codes, text))
    signals.extend(email_signals(doc, qr_codes))

    # Links: the ones written in the text AND the hidden targets behind link text.
    links = extract_links(text)  # run_rules has already judged these
    seen = {l.host for l in links}
    hidden_targets: list[Link] = []
    for href, _ in doc.anchors[:40]:
        target = _link_from_href(href)
        if target and target.host not in seen:
            seen.add(target.host)
            hidden_targets.append(target)
    signals.extend(link_signals(hidden_targets))
    links.extend(hidden_targets)

    unmasked, hidden_signals, hidden_links = await unmask_links(links, unmasker)
    signals.extend(hidden_signals)
    links.extend(hidden_links)
    if unmasked:
        checked.append("short links")

    rep_signals, rep_ok = await reputation.check(links)
    signals.extend(rep_signals)
    if links and not isinstance(reputation, NoReputation):
        checked.append("link reputation")

    judgement = await ai.judge(_for_ai(doc, qr_codes))
    ai_missing = judgement is None and not isinstance(ai, NoAIJudge)
    if judgement is not None:
        checked.append("AI review")

    signals = dedupe_signals(signals)
    verdict = decide(signals, judgement)
    scam_type = ""
    if verdict is not Verdict.NO_RED_FLAGS:
        if judgement and judgement.is_scam and judgement.scam_type not in ("", "none"):
            scam_type = judgement.scam_type
        else:
            scam_type = scam_type_from_signals(signals) or "other"
    return CheckResult(
        verdict=verdict,
        signals=signals,
        language=detect_language(text),
        fully_checked=rep_ok and not ai_missing,
        ai=judgement,
        scam_type=scam_type,
        unmasked=unmasked,
        qr_codes=qr_codes,
        checked=tuple(checked),
    )
