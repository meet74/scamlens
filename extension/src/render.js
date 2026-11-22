// render.js - builds the banner and result views.
// SECURITY: text from the server is ONLY ever set with textContent.
// No HTML strings are parsed anywhere in this extension (a test enforces it).

import { VERDICTS, NO_GUARANTEE, UI, errorText } from "./messages.js";

export const BANNER_CSS = `
:host { all: initial !important; display: block !important; }
.fg { all: initial; display: block; font: 14px/1.45 system-ui, -apple-system, "Segoe UI", Roboto, sans-serif; color: #1b1b1b;
  border: 1px solid; border-left-width: 6px; border-radius: 8px; padding: 10px 12px; margin: 8px 0; background: #fff;
  box-sizing: border-box; max-width: 720px; }
.fg.red { border-color: #c62828; background: #fdecea; }
.fg.amber { border-color: #b26a00; background: #fff4e0; }
.fg.grey { border-color: #6b7280; background: #f1f2f4; }
.fg.info { border-color: #1f5fbf; background: #eef4fd; }
.top { display: flex; align-items: center; gap: 8px; }
.brand { font-size: 12px; opacity: .75; }
.label { font-weight: 700; font-size: 16px; flex: 1; }
button { font: inherit; cursor: pointer; border: 1px solid #555; background: #fff; color: #1b1b1b;
  border-radius: 6px; padding: 3px 10px; }
button.primary { background: #1f5fbf; border-color: #1f5fbf; color: #fff; }
button:focus-visible { outline: 3px solid #1f5fbf; outline-offset: 2px; }
ul { margin: 6px 0 6px 18px; padding: 0; }
p { margin: 6px 0; }
.small { font-size: 12px; opacity: .8; }
h4 { margin: 8px 0 2px; font-size: 13px; }
.details[hidden] { display: none; }
@media (prefers-color-scheme: dark) {
  .fg { color: #f2f2f2; background: #26282b; }
  .fg.red { background: #3b1d1d; } .fg.amber { background: #3b2e14; } .fg.grey { background: #2b2e33; } .fg.info { background: #1b2a40; }
  button { background: #33363b; color: #f2f2f2; border-color: #888; }
  button.primary { background: #3d7be0; border-color: #3d7be0; color: #fff; }
}
`;

function el(doc, tag, { text, cls, attrs } = {}) {
  const n = doc.createElement(tag);
  if (text !== undefined) n.textContent = text;
  if (cls) n.className = cls;
  if (attrs) for (const [k, v] of Object.entries(attrs)) n.setAttribute(k, v);
  return n;
}

function button(doc, text, onClick, primary = false) {
  const b = el(doc, "button", { text, cls: primary ? "primary" : "", attrs: { type: "button" } });
  b.addEventListener("click", onClick);
  return b;
}

/** The label we show for a verdict. Unknown values never become a verdict. */
export function verdictInfo(verdict) {
  return VERDICTS[verdict] || null;
}

/** Fill `container` with the verdict details (reasons, advice, report...). */
export function renderDetails(doc, container, result) {
  const section = (title, node) => {
    container.append(el(doc, "h4", { text: title }), node);
  };
  if (result.reasons.length) {
    const ul = el(doc, "ul");
    for (const r of result.reasons) ul.append(el(doc, "li", { text: r }));
    section(UI.reasonsTitle, ul);
  }
  if (result.advice) section(UI.adviceTitle, el(doc, "p", { text: result.advice }));
  if (result.report) section(UI.reportTitle, el(doc, "p", { text: result.report }));
  if (result.checked.length) section(UI.checkedTitle, el(doc, "p", { text: result.checked.join(", "), cls: "small" }));
}

/**
 * Render a finished result: label, first reasons, advice and report visible,
 * and a Details toggle for the rest.
 */
export function renderResult(doc, box, result, { onDismiss, onToggle } = {}) {
  const info = verdictInfo(result.verdict);
  box.className = `fg ${info ? info.level : "info"}`;
  const top = el(doc, "div", { cls: "top" });
  top.append(el(doc, "span", { text: UI.bannerTitle, cls: "brand" }));
  top.append(el(doc, "span", { text: info ? info.label : "Result not understood", cls: "label", attrs: { role: "status" } }));
  const details = el(doc, "div", { cls: "details" });
  details.hidden = true;
  const toggle = button(doc, UI.details, () => {
    details.hidden = !details.hidden;
    toggle.textContent = details.hidden ? UI.details : UI.hideDetails;
    toggle.setAttribute("aria-expanded", String(!details.hidden));
    if (onToggle) onToggle(!details.hidden);
  });
  toggle.setAttribute("aria-expanded", "false");
  top.append(toggle);
  if (onDismiss) top.append(button(doc, UI.dismiss, onDismiss));
  box.append(top);

  // Always visible: the short reasons list, advice, report line.
  const first = el(doc, "ul");
  for (const r of result.reasons.slice(0, 3)) first.append(el(doc, "li", { text: r }));
  if (result.reasons.length) box.append(first);
  if (result.advice) box.append(el(doc, "p", { text: result.advice }));
  if (result.report && result.verdict !== "no_red_flags") box.append(el(doc, "p", { text: result.report, cls: "small" }));
  if (result.verdict === "no_red_flags") box.append(el(doc, "p", { text: NO_GUARANTEE, cls: "small" }));

  renderDetails(doc, details, result);
  box.append(details);
}

/**
 * Create the banner (a host element with a closed-style Shadow DOM so the
 * page's CSS cannot change it). Returns { host, show(state) }.
 * state.kind: "idle" | "loading" | "result" | "error"
 */
export function createBanner(doc, { id, onCheck, onDismiss, onOpenOptions }) {
  const host = doc.createElement("div");
  host.id = id;
  const shadow = host.attachShadow({ mode: "open" });
  const style = doc.createElement("style");
  style.textContent = BANNER_CSS;
  const box = doc.createElement("div");
  shadow.append(style, box);

  function show(state) {
    box.replaceChildren();
    if (state.kind === "result") {
      renderResult(doc, box, state.result, { onDismiss });
      return;
    }
    box.className = "fg info";
    const top = el(doc, "div", { cls: "top" });
    top.append(el(doc, "span", { text: UI.bannerTitle, cls: "brand" }));
    if (state.kind === "idle") {
      top.append(el(doc, "span", { text: UI.consentHint, cls: "label small" }));
      top.append(button(doc, UI.checkButton, onCheck, true));
      top.append(button(doc, UI.dismiss, onDismiss));
    } else if (state.kind === "loading") {
      top.append(el(doc, "span", { text: UI.checking, cls: "label", attrs: { role: "status" } }));
    } else {
      top.append(el(doc, "span", { text: errorText(state.code), cls: "label", attrs: { role: "status" } }));
      if (state.code === "unauthorized") top.append(button(doc, UI.openOptions, onOpenOptions));
      else top.append(button(doc, UI.retry, onCheck, true));
      top.append(button(doc, UI.dismiss, onDismiss));
    }
    box.append(top);
  }

  return { host, show };
}

/** For extension pages (popup, result page): a styled box inside a shadow root. */
export function mountBox(doc, parent) {
  const host = doc.createElement("div");
  const shadow = host.attachShadow({ mode: "open" });
  const style = doc.createElement("style");
  style.textContent = BANNER_CSS;
  const box = doc.createElement("div");
  box.className = "fg info";
  shadow.append(style, box);
  parent.append(host);
  return box;
}

/** Text for the popup / result page: render a result or an error into `box`. */
export function renderPopupState(doc, box, state, { onOpenOptions } = {}) {
  box.replaceChildren();
  if (state.kind === "result") {
    renderResult(doc, box, state.result);
    return;
  }
  box.className = "fg info";
  const msg = state.kind === "loading" ? UI.checking : errorText(state.code);
  box.append(el(doc, "p", { text: msg, attrs: { role: "status" } }));
  if (state.kind === "error" && state.code === "unauthorized" && onOpenOptions) {
    box.append(button(doc, UI.openOptions, onOpenOptions, true));
  }
}
