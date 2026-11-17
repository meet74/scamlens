"""Talking to the mail server over IMAP.

Works with any IMAP server. With Gmail it adds real labels
("Family Guard/Likely scam"); elsewhere it sets the standard $Phishing
keyword, which many mail apps understand.

Guarantees:
* Messages are fetched with BODY.PEEK, so they stay unread.
* Nothing is ever deleted, moved, sent or replied to.
* With labels off, the folder is opened read-only.
"""

from __future__ import annotations

import imaplib
import logging
import re
import ssl
from typing import Protocol

log = logging.getLogger(__name__)

LABELS = {
    "likely_scam": "Family Guard/Likely scam",
    "suspicious": "Family Guard/Suspicious",
}
KEYWORDS = {"likely_scam": "$Phishing", "suspicious": "$FamilyGuardSuspicious"}


class Mailbox(Protocol):
    def open(self) -> int:
        """Connect and select the folder. Returns its UIDVALIDITY."""
        ...

    def newest_uid(self) -> int: ...

    def uids_after(self, uid: int) -> list[int]: ...

    def size(self, uid: int) -> int: ...

    def fetch(self, uid: int) -> bytes: ...

    def label(self, uid: int, verdict: str) -> None: ...

    def close(self) -> None: ...


class ImapMailbox:
    def __init__(self, host: str, user: str, password: str, folder: str = "INBOX",
                 port: int = 993, writable: bool = True, timeout: float = 60.0):
        self.host, self.user, self.password = host, user, password
        self.folder, self.port, self.writable, self.timeout = folder, port, writable, timeout
        self._conn: imaplib.IMAP4_SSL | None = None
        self._gmail = False

    @property
    def conn(self) -> imaplib.IMAP4_SSL:
        if self._conn is None:
            raise RuntimeError("mailbox not open")
        return self._conn

    def open(self) -> int:
        self.close()
        self._conn = imaplib.IMAP4_SSL(self.host, self.port, ssl_context=ssl.create_default_context(),
                                       timeout=self.timeout)
        self._conn.login(self.user, self.password)
        self._gmail = "X-GM-EXT-1" in self._conn.capabilities
        typ, _ = self._conn.select(_quote(self.folder), readonly=not self.writable)
        if typ != "OK":
            raise RuntimeError(f"cannot open folder {self.folder!r}")
        _, data = self._conn.response("UIDVALIDITY")
        if self._gmail and self.writable:
            for label in LABELS.values():
                try:
                    self._conn.create(_quote(label))  # already exists -> harmless "NO"
                except imaplib.IMAP4.error:
                    pass
            self._conn.select(_quote(self.folder))
        return int(data[0]) if data and data[0] else 0

    def newest_uid(self) -> int:
        typ, data = self.conn.uid("SEARCH", None, "ALL")
        uids = [int(x) for x in (data[0] or b"").split()] if typ == "OK" else []
        return max(uids, default=0)

    def uids_after(self, uid: int) -> list[int]:
        typ, data = self.conn.uid("SEARCH", None, f"UID {uid + 1}:*")
        if typ != "OK":
            return []
        # "N:*" always returns the newest message, even if it is older than N.
        return sorted(u for u in (int(x) for x in (data[0] or b"").split()) if u > uid)

    def size(self, uid: int) -> int:
        typ, data = self.conn.uid("FETCH", str(uid), "(RFC822.SIZE)")
        match = re.search(rb"RFC822\.SIZE (\d+)", data[0] if typ == "OK" and data and data[0] else b"")
        return int(match.group(1)) if match else 0

    def fetch(self, uid: int) -> bytes:
        typ, data = self.conn.uid("FETCH", str(uid), "(BODY.PEEK[])")  # PEEK: stays unread
        for item in data or []:
            if isinstance(item, tuple) and len(item) == 2:
                return item[1]
        raise RuntimeError(f"fetch failed for uid {uid}")

    def label(self, uid: int, verdict: str) -> None:
        if not self.writable:
            return
        try:
            if self._gmail:
                self.conn.uid("STORE", str(uid), "+X-GM-LABELS", f"({_quote(LABELS[verdict])})")
            else:
                self.conn.uid("STORE", str(uid), "+FLAGS", f"({KEYWORDS[verdict]})")
        except imaplib.IMAP4.error as exc:  # some servers refuse custom keywords
            log.warning("could not label message: %s", exc)

    def close(self) -> None:
        if self._conn is not None:
            try:
                self._conn.logout()
            except Exception:
                pass
            self._conn = None


def _quote(name: str) -> str:
    return '"' + name.replace("\\", "\\\\").replace('"', '\\"') + '"'
