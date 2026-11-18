# Family Guard browser extension

Chrome and Edge, Manifest V3, plain JavaScript (ES modules, no bundler, no
framework). Code is in `extension/`.

What it does:

- **Email check** in Gmail and Outlook on the web. Open an email and a small
  banner appears at the top of it: red "Likely a scam", amber "Suspicious" or
  grey "No red flags found", with reasons, advice, a report line, a Details
  toggle and a Dismiss button. It never says "safe".
- **Page / link check**: toolbar button "Check this page", and a right-click
  menu "Check this link with Family Guard".

## Load it unpacked (Chrome or Edge)

1. Open `chrome://extensions` (Edge: `edge://extensions`).
2. Turn on **Developer mode**.
3. Click **Load unpacked** and pick the `extension/` folder.
4. The onboarding page opens. Read it, choose whether to allow automatic
   checks, and finish.
5. Copy the extension **ID** shown on the extensions page (you need it below).

You do not need `npm install` to run the extension. `npm install` is only for
the tests.

## Point it at a local API

Start the server with CORS allowed for your extension ID:

```bash
FG_CORS_ORIGINS=chrome-extension://<your-extension-id> python -m scamguard.api
```

It listens on port 8090. The extension default is `http://127.0.0.1:8090`, so
no setup is needed. To use another server, open the extension **Options**,
change the server address, and press Save. The browser then asks permission to
contact that server. Plain `http` is only accepted for this computer; any
other server must use `https`.

If the server sets `FG_API_KEYS`, put one key in the options "API key" box. It
is kept on this device only (`chrome.storage.local`).

Note: the extension makes its requests from its background worker, which has
permission for the server, so CORS is not strictly needed for the default
setup. Setting `FG_CORS_ORIGINS` is still recommended and is required if the
browser ever treats a request as cross-origin (for example in Firefox).

## What data is sent

Only when a check runs, only to the server in Options:

| Check | Sent |
|---|---|
| Email | Sender name and address, subject, visible body text (first 6,000 characters, shared with the link list), and each link as `text -> real address` (with a MISMATCH note when the shown address differs from where it goes), your country, the API key if set |
| Page / link | The address (URL) of the page or link, your country, the API key if set |

Nothing else is read or sent: not the inbox list, other emails, contacts,
attachments or browsing history. The server checks the content and does not
store it (see `docs/API.md`). The extension keeps results in memory only, for
the life of the tab, so an email is checked once per open. Settings are in
`chrome.storage.sync` (the API key in `chrome.storage.local`).

**Consent:** until you tick the consent box (onboarding or Options), nothing is
sent automatically. The banner shows a "Check this email" button and a check
happens only when you press it.

## Permissions

| Permission | Why |
|---|---|
| `storage` | Save settings; keep the last link-check result for the result window |
| `activeTab` | Read the address of the current tab when you press "Check this page" |
| `contextMenus` | The right-click "Check this link" item |
| Host: `mail.google.com`, `outlook.live.com`, `outlook.office.com`, `outlook.office365.com` | Show the banner and read the open email on those sites only |
| Host: `http://127.0.0.1/*` | The default local server |
| Optional host: `https://*/*`, `http://localhost/*` | Asked for only when you save a different server address; the browser prompts you. This is only the match pattern; you grant a specific host |

## Code map

| File | Job |
|---|---|
| `src/selectors.js` | **All** Gmail/Outlook selectors, with comments. Fix extraction here |
| `src/extract.js` | Reads sender, subject, body, links; builds the request fields |
| `src/api.js` | Calls `/v1/check`, polls `/v1/jobs/{id}`, maps errors |
| `src/render.js` | Banner and result views (Shadow DOM, `textContent` only) |
| `src/content.js` | Watches the page, debounces, caches, shows the banner |
| `src/background.js` | Service worker: server calls, context menu, onboarding |
| `src/messages.js` | All text the extension writes itself |
| `pages/` | Popup, options, onboarding, result window |

Tests: `cd extension && npm install && npm test`.

## Limitations

- **Desktop browsers only.** Chrome and Edge extensions do not run on phones.
  Mobile users should use the WhatsApp bot, or the upcoming Gmail add-on and
  Outlook add-in.
- **Markup changes can break extraction.** Gmail and Outlook change their
  HTML without notice. The selectors use ARIA roles and data attributes first,
  with class names as fallbacks, but they can still stop matching. When that
  happens no banner appears (reading mail is never blocked). Update
  `src/selectors.js`.
- Gmail and Outlook "basic HTML" or offline views are not supported. Only the
  newest message in an open conversation is checked.
- Image-only emails, attachments and QR codes in images are not checked.
- Firefox is not supported yet. Code uses the standard `browser`/`chrome`
  promise API; Firefox needs a `background.scripts` entry and
  `browser_specific_settings` in the manifest.
- The grey result is not a guarantee. It means no red flags were found.

## Chrome Web Store submission checklist

- [ ] Real **privacy policy URL**, public, stating: what is sent (above),
      that it goes only to the server the user configures, that the server
      does not store content, that nothing is sold or used for ads.
- [ ] **Single purpose** statement: "Check the open email, a web page or a
      link for signs of a scam and show the result to the user."
- [ ] **Limited Use** data disclosure: website content is used only to
      provide the scam check the user requests; not transferred to third
      parties, not used for advertising or credit decisions, not read by
      humans except with consent or for security.
- [ ] Data-usage form: declare "website content" and "personally identifiable
      information" (email addresses) as handled; tick the certifications.
- [ ] Permission justifications (copy the table above); explain the optional
      broad host permission is requested only for a user-chosen server.
      Consider whether to drop `https://*/*` and ship a store build pointing at
      one fixed hosted server, which reviews faster.
- [ ] No remote code: all scripts are in the package (strict CSP, no
      `eval`, no CDN scripts).
- [ ] Icons 16/32/48/128 (done), at least one 1280x800 screenshot, a 440x280
      small promo tile, a clear description with the line "never says safe".
- [ ] Test instructions for reviewers: a server URL (and key) they can use,
      since a localhost default will not work for them.
- [ ] Trademark check: the listing says it works with Gmail and Outlook but
      does not use their logos or imply endorsement.
- [ ] Zip the contents of `extension/` (without `node_modules`, `test`,
      `scripts`) and bump `version` in `manifest.json` for every upload.
