"""The loop: every minute, check new emails, label risky ones, send alerts.

Where it left off is saved in a small state file (the folder's UIDVALIDITY
and the last message UID checked), so a restart never re-checks or re-alerts.
On the very first run it starts from "now" and does not scan your old mail,
unless you ask for a backfill.

The state file holds two numbers and nothing about your messages.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import logging
from dataclasses import dataclass
from pathlib import Path

from ..ai_judge import AIJudge
from ..models import CheckResult, Verdict
from ..reputation import Reputation
from ..unmask import Unmasker
from .alerts import Alerter, NoAlerter, format_alert
from .checks import check_email
from .mailbox import Mailbox
from .parse import parse_email

log = logging.getLogger(__name__)

MAX_EMAIL_BYTES = 15 * 1024 * 1024
MAX_PER_POLL = 50
_RANK = {Verdict.NO_RED_FLAGS: 0, Verdict.SUSPICIOUS: 1, Verdict.LIKELY_SCAM: 2}


@dataclass
class State:
    uidvalidity: int
    last_uid: int


def load_state(path: Path) -> State | None:
    try:
        data = json.loads(path.read_text())
        return State(int(data["uidvalidity"]), int(data["last_uid"]))
    except (OSError, ValueError, KeyError, TypeError):
        return None


def save_state(path: Path, state: State) -> None:
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(json.dumps({"uidvalidity": state.uidvalidity, "last_uid": state.last_uid}))
    tmp.replace(path)  # atomic: a crash never leaves a half-written file


@dataclass
class Outcome:
    uid: int
    verdict: Verdict | None  # None: skipped (too big, or failed to check)


class UidPoller:
    """Poll a mailbox for new UIDs and hand each one to `_check_one`.

    Subclasses decide what to do with a message. The saved position is two
    numbers (UIDVALIDITY and the last UID), never anything about messages.
    `commit_before = True` saves the position BEFORE a message is handled, so
    a crash can never cause it to be handled twice (at-most-once).
    """

    commit_before = False

    def __init__(self, mailbox: Mailbox, state_path: Path, backfill: int = 0):
        self.mailbox, self.state_path, self.backfill = mailbox, Path(state_path), backfill
        self._opened = False
        self._uidvalidity = 0

    async def _call(self, fn, *args):
        return await asyncio.to_thread(fn, *args)  # imaplib blocks; keep the loop free

    async def poll_once(self) -> list[Outcome]:
        uidvalidity = await self._call(self.mailbox.open) if not self._opened else self._uidvalidity
        self._opened, self._uidvalidity = True, uidvalidity

        state = load_state(self.state_path)
        if state is None or state.uidvalidity != uidvalidity:
            # First run, or the server renumbered the folder: start from now.
            newest = await self._call(self.mailbox.newest_uid)
            state = State(uidvalidity, max(0, newest - self.backfill))
            save_state(self.state_path, state)
            log.info("%s starting after uid %s", type(self).__name__, state.last_uid)

        outcomes: list[Outcome] = []
        for uid in (await self._call(self.mailbox.uids_after, state.last_uid))[:MAX_PER_POLL]:
            if self.commit_before:
                state.last_uid = uid
                save_state(self.state_path, state)
            outcomes.append(await self._check_one(uid))
            state.last_uid = uid
            save_state(self.state_path, state)  # after each one: a crash never repeats an alert
        return outcomes

    async def _check_one(self, uid: int) -> Outcome:
        raise NotImplementedError

    async def _after_poll(self) -> None:
        """Hook run after every successful poll."""

    async def run_forever(self, interval: float = 60.0) -> None:
        delay = interval
        while True:
            try:
                await self.poll_once()
                delay = interval
                try:
                    await self._after_poll()
                except Exception as exc:
                    log.warning("after-poll step failed: %s", type(exc).__name__)
            except Exception as exc:  # dropped connection, server restart, Wi-Fi off...
                log.warning("poll failed (%s); reconnecting", type(exc).__name__)
                self._opened = False
                await self._call(self.mailbox.close)
                delay = min(delay * 2, 900)  # back off up to 15 minutes
            await asyncio.sleep(delay)


class InboxGuard(UidPoller):
    def __init__(
        self,
        mailbox: Mailbox,
        state_path: Path,
        alerter: Alerter | None = None,
        reputation: Reputation | None = None,
        ai: AIJudge | None = None,
        unmasker: Unmasker | None = None,
        label: bool = True,
        alert_level: Verdict = Verdict.SUSPICIOUS,
        backfill: int = 0,
    ):
        super().__init__(mailbox, state_path, backfill)
        self.alerter = alerter or NoAlerter()
        self.reputation, self.ai, self.unmasker = reputation, ai, unmasker
        self.label, self.alert_level = label, alert_level

    async def _check_one(self, uid: int) -> Outcome:
        try:
            if await self._call(self.mailbox.size, uid) > MAX_EMAIL_BYTES:
                log.info("uid %s skipped: too large", uid)
                return Outcome(uid, None)
            raw = await self._call(self.mailbox.fetch, uid)
            own = getattr(self.alerter, "is_own_alert", None)
            if own and own(raw):  # our own alert email: never alert on it again
                log.info("uid %s skipped: own alert", uid)
                return Outcome(uid, None)
            doc = parse_email(raw)
            result = await check_email(doc, self.reputation, self.ai, self.unmasker)
        except Exception as exc:  # one bad email must not stop the guard
            log.warning("uid %s could not be checked: %s", uid, type(exc).__name__)
            return Outcome(uid, None)

        # Privacy: the log gets the verdict and rule codes, never sender or subject.
        tag = hashlib.sha256((doc.message_id or str(uid)).encode()).hexdigest()[:10]
        log.info("email %s verdict=%s signals=%s", tag, result.verdict.value,
                 ",".join(s.code for s in result.signals) or "-")

        if result.verdict is not Verdict.NO_RED_FLAGS:
            if self.label:
                await self._call(self.mailbox.label, uid, result.verdict.value)
            if _RANK[result.verdict] >= _RANK[self.alert_level]:
                await self._alert(doc, result)
        return Outcome(uid, result.verdict)

    async def _alert(self, doc, result: CheckResult) -> None:
        try:
            await self.alerter.send(format_alert(doc, result))
        except Exception as exc:
            log.warning("alert failed: %s", type(exc).__name__)

    async def _after_poll(self) -> None:
        flush = getattr(self.alerter, "flush_if_due", None)
        if flush:
            await flush()
