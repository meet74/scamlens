// background.js - the service worker.
// It makes all calls to the Family Guard server, so the API key never goes
// into a web page and the page's own security rules do not get in the way.

import { ext } from "./browser.js";
import { checkContent, ApiError } from "./api.js";
import { getSettings, parseApiBase } from "./settings.js";
import { UI } from "./messages.js";

const SOURCES = ["extension-gmail", "extension-outlook", "extension-page"];
const MENU_ID = "fg-check-link";

async function runCheck(fields) {
  const settings = await getSettings();
  const parsed = parseApiBase(settings.apiBase);
  if (!parsed.ok) return { ok: false, code: "unreachable" };
  if (parsed.needsPermission) {
    const granted = await ext.permissions.contains({ origins: [parsed.pattern] });
    if (!granted) return { ok: false, code: "permission" };
  }
  try {
    const result = await checkContent({
      apiBase: parsed.value,
      apiKey: settings.apiKey,
      fields: { ...fields, country: settings.country || "IN" },
    });
    return { ok: true, result };
  } catch (e) {
    return { ok: false, code: e instanceof ApiError ? e.code : "unknown" };
  }
}

/** Keep only the fields we allow, with a hard size limit. */
function cleanFields(f) {
  const out = {};
  if (!SOURCES.includes(f?.source)) return null;
  out.source = f.source;
  for (const k of ["text", "subject", "sender", "url"]) {
    if (typeof f[k] === "string" && f[k]) out[k] = f[k].slice(0, k === "text" ? 6000 : 2000);
  }
  if (!out.text && !out.url) return null;
  if (out.url && !/^https?:\/\//i.test(out.url)) return null;
  return out;
}

ext.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  if (sender.id !== ext.runtime.id) return false; // only our own scripts
  if (msg?.type === "fg-check") {
    const fields = cleanFields(msg.fields);
    if (!fields) {
      sendResponse({ ok: false, code: fields === null && msg.fields?.url ? "unsupported_page" : "bad_request" });
      return false;
    }
    runCheck(fields).then(sendResponse, () => sendResponse({ ok: false, code: "unknown" }));
    return true; // reply later
  }
  if (msg?.type === "fg-open-options") {
    ext.runtime.openOptionsPage();
    sendResponse({ ok: true });
    return false;
  }
  return false;
});

// --- Context menu: "Check this link with Family Guard" -------------------

function createMenu() {
  ext.contextMenus.removeAll(() => {
    ext.contextMenus.create({ id: MENU_ID, title: UI.contextMenu, contexts: ["link"] });
  });
}

async function saveLastCheck(state) {
  const area = ext.storage.session || ext.storage.local;
  await area.set({ lastCheck: state });
}

ext.contextMenus.onClicked.addListener(async (info) => {
  if (info.menuItemId !== MENU_ID || !info.linkUrl) return;
  if (!/^https?:\/\//i.test(info.linkUrl)) {
    await saveLastCheck({ kind: "error", code: "unsupported_page", target: "" });
  } else {
    await saveLastCheck({ kind: "loading", target: info.linkUrl });
    openResultWindow();
    const out = await runCheck({ url: info.linkUrl, source: "extension-page" });
    await saveLastCheck(out.ok ? { kind: "result", result: out.result, target: info.linkUrl } : { kind: "error", code: out.code, target: info.linkUrl });
    return;
  }
  openResultWindow();
});

function openResultWindow() {
  ext.windows.create({ url: ext.runtime.getURL("pages/result.html"), type: "popup", width: 460, height: 420 });
}

ext.runtime.onInstalled.addListener((details) => {
  createMenu();
  if (details.reason === "install") {
    ext.tabs.create({ url: ext.runtime.getURL("pages/onboarding.html") });
  }
});

ext.runtime.onStartup?.addListener(createMenu);
