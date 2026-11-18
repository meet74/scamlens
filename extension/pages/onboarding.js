// onboarding.js - first-run page. Saves the consent choice.
import { saveSettings } from "../src/settings.js";

const consent = document.getElementById("consent");
const status = document.getElementById("status");

async function finish(on) {
  await saveSettings({ consent: on, autoCheck: on, onboarded: true });
  status.textContent = on
    ? "Saved. Automatic checks are on. You can change this in Options."
    : "Saved. Automatic checks are off. Use the Check this email button.";
}

document.getElementById("done").addEventListener("click", () => finish(consent.checked));
document.getElementById("skip").addEventListener("click", () => {
  consent.checked = false;
  finish(false);
});
