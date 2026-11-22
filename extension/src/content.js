// content.js - runs inside Gmail / Outlook. Finds the open email, asks the
// background worker to check it, and shows the banner.
// Rule: this file must never get in the way of reading mail. Every step is
// wrapped so an error here just means "no banner".

import { ext } from "./browser.js";
import { getSettings } from "./settings.js";
import { providerForHost, extractFor, buildFields, messageKey } from "./extract.js";
import { createBanner } from "./render.js";
import { BANNER_ID } from "./selectors.js";

const DEBOUNCE_MS = 700;
const MAX_AUTO_PER_MINUTE = 10; // safety valve if a page keeps re-rendering

const provider = providerForHost(location.hostname);
let settings = null;
const cache = new Map(); // key -> { state }   (memory only, gone on reload)
const dismissed = new Set();
const autoTimes = [];
let current = null; // { key, ex }
let banner = null; // { host, show }
let timer = null;

function removeBanner() {
  if (banner) banner.host.remove();
  banner = null;
}

function setState(key, state) {
  const entry = { state };
  cache.set(key, entry);
  if (current && current.key === key && banner) {
    banner.shown = state;
    banner.show(state);
  }
}

async function runCheck(key, ex) {
  setState(key, { kind: "loading" });
  let reply;
  try {
    reply = await ext.runtime.sendMessage({
      type: "fg-check",
      fields: buildFields(ex, provider.config.source, settings.country),
    });
  } catch {
    reply = { ok: false, code: "unreachable" };
  }
  if (reply && reply.ok) setState(key, { kind: "result", result: reply.result });
  else setState(key, { kind: "error", code: (reply && reply.code) || "unknown" });
}

function autoAllowed() {
  const now = Date.now();
  while (autoTimes.length && now - autoTimes[0] > 60000) autoTimes.shift();
  return autoTimes.length < MAX_AUTO_PER_MINUTE;
}

function ensureBanner(ex, key) {
  const body = ex.bodyEl;
  const ok = banner && banner.host.isConnected && body.previousElementSibling === banner.host && banner.key === key;
  if (ok) return;
  removeBanner();
  const onCheck = () => current && runCheck(current.key, current.ex);
  const onDismiss = () => {
    if (current) dismissed.add(current.key);
    removeBanner();
  };
  const onOpenOptions = () => ext.runtime.sendMessage({ type: "fg-open-options" }).catch(() => {});
  banner = createBanner(document, { id: BANNER_ID, onCheck, onDismiss, onOpenOptions });
  banner.key = key;
  body.parentNode.insertBefore(banner.host, body);
}

function scan() {
  try {
    if (!settings) return;
    const ex = extractFor(provider.id, document);
    if (!ex) {
      current = null;
      removeBanner();
      return;
    }
    const key = messageKey(ex);
    if (dismissed.has(key)) return;
    current = { key, ex };
    ensureBanner(ex, key);
    const entry = cache.get(key);
    if (entry && entry.state.kind === "idle" && settings.autoCheckActive && autoAllowed()) {
      // The email was first seen before consent was given (idle, button
      // shown). Consent has now been granted, so check it without a reload.
      autoTimes.push(Date.now());
      runCheck(key, ex);
    } else if (entry) {
      // Only redraw when the state changed, so an open "Details" stays open.
      if (banner.shown !== entry.state) {
        banner.shown = entry.state;
        banner.show(entry.state);
      }
    } else if (settings.autoCheckActive && autoAllowed()) {
      autoTimes.push(Date.now());
      runCheck(key, ex);
    } else {
      setState(key, { kind: "idle" });
    }
  } catch (e) {
    console.debug("Family Guard scan failed", e);
  }
}

function schedule() {
  clearTimeout(timer);
  timer = setTimeout(scan, DEBOUNCE_MS);
}

async function start() {
  settings = await getSettings();
  ext.storage.onChanged.addListener(async () => {
    settings = await getSettings();
    schedule();
  });
  new MutationObserver((mutations) => {
    // Ignore changes that are only our own banner.
    if (mutations.every((m) => m.target.id === BANNER_ID || (m.target.getRootNode && m.target.getRootNode() instanceof ShadowRoot))) return;
    schedule();
  }).observe(document.body, { childList: true, subtree: true });
  window.addEventListener("hashchange", schedule);
  schedule();
}

if (provider) start().catch((e) => console.debug("Family Guard failed to start", e));
