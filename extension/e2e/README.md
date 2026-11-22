# End-to-end test (real Chromium)

Loads the unpacked extension in Chromium, fakes Gmail and Outlook with
`context.route()` (the real sites are never contacted), starts the real API
(rules only, no AI) and checks onboarding, consent, banners, single-page
navigation, popup, context menu, server-down and XSS handling.

## Run

```bash
# once, from the repo root
python3 -m venv .venv && .venv/bin/pip install -e ".[web,dev]"
cd extension && npm ci

# Playwright must be resolvable (a global install works via NODE_PATH, or
# `npm i --no-save playwright`). Do not run `playwright install` if Chromium
# is already present.
npm run test:e2e
```

Screenshots go to `e2e/screenshots/` (git-ignored). The script starts the API
on port 8092 (`FG_E2E_API_PORT`) and a hostile mock server on 8093
(`FG_E2E_MOCK_PORT`), and stops both. `FG_PYTHON` overrides the Python path.
Exit code is 0 only if every step passes.

## Headless

`chromium.launchPersistentContext(..., {channel: "chromium", headless: true,
args: ["--headless=new", "--load-extension=..."]})` loads extensions. Plain
`headless: true` (the headless shell build) does not. The script falls back to
headed mode, so `xvfb-run -a npm run test:e2e` also works.

## What is real and what is not

- Real: extension code in the browser, the service worker, storage, the API.
- Faked: the Gmail/Outlook markup (`fakes.mjs`, written from knowledge of the
  real sites, including inbox list rows, a compose box, a collapsed earlier
  message, `google.com/url` and Safe Links link wrapping, and hostile page CSS).
  Passing here does not prove the selectors match today's real Gmail/Outlook.
- Popup: Playwright cannot click the toolbar button, so the popup page is
  opened as a tab and `chrome.tabs.query` is stubbed to return the target
  address (a real click grants `activeTab`).
- Context menu: Playwright cannot open the native menu. The test checks the
  item is registered and fires `contextMenus.onClicked` in the worker.
