// options.js - settings page.
import { ext } from "../src/browser.js";
import { getSettings, saveSettings, parseApiBase } from "../src/settings.js";

const $ = (id) => document.getElementById(id);
const status = $("status");

function say(text, isError = false) {
  status.textContent = text;
  status.className = isError ? "status err" : "status";
}

function syncAuto() {
  $("autoCheck").disabled = !$("consent").checked;
  if (!$("consent").checked) $("autoCheck").checked = false;
}

async function load() {
  const s = await getSettings();
  $("apiBase").value = s.apiBase;
  $("apiKey").value = s.apiKey;
  $("country").value = s.country;
  $("consent").checked = s.consent;
  $("autoCheck").checked = s.autoCheck;
  syncAuto();
}

$("consent").addEventListener("change", syncAuto);

$("save").addEventListener("click", async () => {
  const parsed = parseApiBase($("apiBase").value);
  if (!parsed.ok) return say(parsed.error, true);

  // permissions.request must be called straight from the click, before awaits
  // on other things, or the browser refuses it.
  if (parsed.needsPermission) {
    let granted = false;
    try {
      granted = await ext.permissions.request({ origins: [parsed.pattern] });
    } catch {
      granted = false;
    }
    if (!granted) return say("Permission to contact that server was not given, so nothing was saved.", true);
  }

  await saveSettings({
    apiBase: parsed.value,
    apiKey: $("apiKey").value.trim(),
    country: $("country").value,
    consent: $("consent").checked,
    autoCheck: $("consent").checked && $("autoCheck").checked,
    onboarded: true,
  });
  say("Saved.");
});

load();
