"""Inbox Guard: watch an email inbox and flag scam emails automatically.

    IMAP inbox -> parse.py -> checks.py + the shared votes -> label + alert

Self-hosted: you run it on your own account with an app password, so no
email ever passes through anyone else's server (except the optional AI
review, which is off unless you turn it on).
"""
