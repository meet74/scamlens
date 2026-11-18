// settings.js - load and save options.
// Everything except the API key goes in chrome.storage.sync.
// The API key goes in chrome.storage.local so it is not uploaded to the
// browser account's sync service.

import { ext } from "./browser.js";

export const DEFAULTS = {
  apiBase: "http://127.0.0.1:8090",
  country: "IN",
  consent: false, // user ticked the consent box
  autoCheck: false, // check automatically when an email opens
  onboarded: false,
};

export async function getSettings(storage = ext.storage) {
  const sync = await storage.sync.get(Object.keys(DEFAULTS));
  const local = await storage.local.get({ apiKey: "" });
  const s = { ...DEFAULTS, ...sync, apiKey: local.apiKey || "" };
  // Auto-check can only be on when the user has given consent.
  s.autoCheckActive = Boolean(s.consent && s.autoCheck);
  return s;
}

export async function saveSettings(patch, storage = ext.storage) {
  const { apiKey, ...rest } = patch;
  if (Object.keys(rest).length) await storage.sync.set(rest);
  if (apiKey !== undefined) await storage.local.set({ apiKey });
}

/**
 * Validate the API base URL typed by the user.
 * Returns { ok, value, origin, pattern, needsPermission, error }.
 * - Plain http is only allowed for this computer (localhost, 127.0.0.1).
 * - `pattern` is the host-permission pattern to request for that origin.
 */
export function parseApiBase(input) {
  let u;
  try {
    u = new URL(String(input || "").trim());
  } catch {
    return { ok: false, error: "Enter a full address, like http://127.0.0.1:8090" };
  }
  const local = ["127.0.0.1", "localhost", "[::1]"].includes(u.hostname);
  if (u.protocol !== "https:" && !(u.protocol === "http:" && local)) {
    return { ok: false, error: "Use https:// for any server that is not on this computer." };
  }
  if (u.username || u.password) {
    return { ok: false, error: "Do not put a user name or password in the address. Use the API key box." };
  }
  const value = (u.origin + u.pathname).replace(/\/+$/, "");
  // Match patterns cover a host on any port, so no port in the pattern.
  const pattern = `${u.protocol}//${u.hostname}/*`;
  return { ok: true, value, origin: u.origin, pattern, needsPermission: !(u.protocol === "http:" && u.hostname === "127.0.0.1") };
}
