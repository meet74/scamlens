"""Email-in: forward a suspicious email to Family Guard and get a verdict back.

This package is the ONLY code in Family Guard that emails third parties.
Inbox Guard (scamguard/inbox) never does: it only reads, labels and alerts the
owner, and it has no code path that sends mail to anyone else.

Email-in uses its own dedicated mailbox (never the Inbox Guard account), opens
it read-only, answers only senders who pass the ten rules in policy.py, and
replies at most once per message.
"""
