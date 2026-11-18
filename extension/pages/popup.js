// popup.js - the toolbar popup: "Check this page".
import { ext } from "../src/browser.js";
import { mountBox, renderPopupState } from "../src/render.js";

const resultEl = document.getElementById("result");
const checkBtn = document.getElementById("check");
let box = null;

function show(state) {
  if (!box) box = mountBox(document, resultEl);
  renderPopupState(document, box, state, { onOpenOptions: () => ext.runtime.openOptionsPage() });
}

checkBtn.addEventListener("click", async () => {
  checkBtn.disabled = true;
  show({ kind: "loading" });
  try {
    // "activeTab" lets us read the address of the tab you are looking at,
    // only now, because you opened this popup.
    const [tab] = await ext.tabs.query({ active: true, currentWindow: true });
    const url = tab && tab.url;
    if (!url || !/^https?:\/\//i.test(url)) {
      show({ kind: "error", code: "unsupported_page" });
      return;
    }
    const reply = await ext.runtime.sendMessage({ type: "fg-check", fields: { url, source: "extension-page" } });
    show(reply && reply.ok ? { kind: "result", result: reply.result } : { kind: "error", code: (reply && reply.code) || "unknown" });
  } catch {
    show({ kind: "error", code: "unreachable" });
  } finally {
    checkBtn.disabled = false;
  }
});

document.getElementById("options").addEventListener("click", () => ext.runtime.openOptionsPage());
