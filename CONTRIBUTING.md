# Contributing

Thanks for helping. Family Guard is small and tested; please keep it that way.

## Setup

```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -e ".[web,dev]"
```

## Run tests and evals

```bash
pytest                      # unit and integration tests
python evals/run_evals.py   # score against labelled example messages
```

Both run in CI on Python 3.11 and 3.12 and must pass.

## Adding a rule

1. Add the rule in `scamguard/rules.py`, following the existing patterns.
2. Add a test in `tests/` that shows a scam message triggering it and a
   similar legitimate message that does not.
3. If it changes verdicts on the labelled set, add an example to `evals/`
   and check the eval score did not drop.
4. Keep wording honest: the app never says a message is "safe".

## Do not commit

- Real people's messages, phone numbers, emails or screenshots. Use
  synthetic or fully anonymised examples.
- Secrets: API keys, bot tokens, passwords, `.env` files.

## Pull requests

Keep changes focused, include tests, and describe what changed and why.
Report security problems privately, see [SECURITY.md](SECURITY.md).
