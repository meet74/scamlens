"""Write demo "forwarded to Family Guard" emails in evals/forwards/. All invented.

    python evals/make_demo_forwards.py
    python -m scamguard.emailin check evals/forwards/*.eml \
        --address guard@example.org --authserv-id mx.example.org --open

Expected: 01 to 03 get a reply (01 and 02 say "Likely a scam"), 04 is dropped
(auth_failed: the sender is forged) and 05 is dropped (auto_submitted).
"""

from __future__ import annotations

import subprocess
import sys
from email import message_from_bytes, policy
from email.message import EmailMessage
from pathlib import Path

HERE = Path(__file__).parent
OUT = HERE / "forwards"
GOOD_AUTH = "mx.example.org; spf=pass smtp.mailfrom=mum@family.example; dkim=pass header.d=family.example; dmarc=pass header.from=family.example"

INLINE = """Mum here. Is this real?? It says my account is limited.

---------- Forwarded message ---------
From: PayPal Service <help.desk@gmail.com>
Date: Mon, 5 Jan 2026 at 10:00
Subject: Your account is limited
To: Mum <mum@family.example>

Your account is limited. Verify now at paypal-review.top/login or it will be closed today.
"""


def envelope(subject: str, sender: str = "Mum <mum@family.example>", auth: str = GOOD_AUTH, n: int = 1) -> EmailMessage:
    msg = EmailMessage()
    msg["From"], msg["To"], msg["Subject"] = sender, "Family Guard <guard@example.org>", subject
    msg["Message-ID"] = f"<demo-forward-{n}@family.example>"
    if auth:
        msg["Authentication-Results"] = auth
    return msg


def build() -> dict[str, EmailMessage]:
    inner_path = HERE / "emails" / "01_paypal_from_gmail.eml"
    if not inner_path.exists():
        subprocess.run([sys.executable, str(HERE / "make_demo_emails.py")], check=True)
    inner = message_from_bytes(inner_path.read_bytes(), policy=policy.default)

    one = envelope("Fwd: Your account is limited", n=1)
    one.set_content(INLINE)

    two = envelope("Fwd: PayPal", sender="Mum <mum@family.co.uk>", n=2,
                   auth=GOOD_AUTH.replace("family.example", "family.co.uk"))
    two.set_content("Forwarding this as an attachment, like you showed me.")
    two.add_attachment(inner)
    two.set_boundary("===============9190733528253647984==")  # fixed, so regenerating doesn't dirty git

    three = envelope("is this ok?", n=3)
    three.set_content("Hi, a friend sent me this: 'Are you free for lunch on Friday? Let me know.' Is it fine?")

    four = envelope("Fwd: urgent", sender="Mum <mum@family.example>", n=4,
                    auth="mx.example.org; spf=fail smtp.mailfrom=bad@evil.example; dmarc=fail header.from=family.example")
    four.set_content(INLINE)

    five = envelope("Automatic reply: Out of office", n=5)
    five["Auto-Submitted"] = "auto-replied"
    five.set_content("I am on holiday until the 20th and will reply when I am back.")

    return {
        "01_inline_forward_scam.eml": one,
        "02_attached_forward_scam.eml": two,
        "03_pasted_text_clean.eml": three,
        "04_spoofed_sender.eml": four,
        "05_vacation_autoreply.eml": five,
    }


def main() -> None:
    OUT.mkdir(exist_ok=True)
    demos = build()
    for name, msg in demos.items():
        (OUT / name).write_bytes(bytes(msg))
    print(f"Wrote {len(demos)} demo forwards to {OUT}")


if __name__ == "__main__":
    main()
