// result.js - shows the result of a right-click "Check this link" check.
// The background worker writes the state to storage; we show it and update.
import { ext } from "../src/browser.js";
import { mountBox, renderPopupState } from "../src/render.js";

const box = mountBox(document, document.getElementById("result"));
const area = ext.storage.session || ext.storage.local;

function show(state) {
  document.getElementById("target").textContent = state && state.target ? `Link: ${state.target}` : "";
  renderPopupState(document, box, state || { kind: "loading" }, { onOpenOptions: () => ext.runtime.openOptionsPage() });
}

area.get("lastCheck").then((v) => show(v.lastCheck));
ext.storage.onChanged.addListener((changes) => {
  if (changes.lastCheck) show(changes.lastCheck.newValue);
});
