import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync, readdirSync } from "node:fs";
import { JSDOM } from "jsdom";
import { createBanner, renderResult } from "../src/render.js";
import { VERDICTS, NO_GUARANTEE, ERRORS, UI } from "../src/messages.js";
import { parseApiBase } from "../src/settings.js";

const SAFE = /\bsafe\b/i;
const result = (verdict, extra = {}) => ({
  verdict,
  headline: "",
  reasons: ["The link goes somewhere else."],
  advice: "Do not click.",
  report: "India: call 1930",
  scam_type: "",
  checked: ["wording"],
  language: "en",
  ...extra,
});

function newBanner() {
  const dom = new JSDOM("<body></body>");
  const doc = dom.window.document;
  const b = createBanner(doc, { id: "fg", onCheck() {}, onDismiss() {}, onOpenOptions() {} });
  doc.body.append(b.host);
  return { doc, b, text: () => b.host.shadowRoot.textContent, root: b.host.shadowRoot };
}

test("verdict labels match the spec and none says safe", () => {
  assert.equal(VERDICTS.likely_scam.label, "Likely a scam");
  assert.equal(VERDICTS.suspicious.label, "Suspicious");
  assert.equal(VERDICTS.no_red_flags.label, "No red flags found");
  assert.equal(VERDICTS.likely_scam.level, "red");
  assert.equal(VERDICTS.suspicious.level, "amber");
  assert.equal(VERDICTS.no_red_flags.level, "grey");
});

test("no extension-owned string contains the word safe", () => {
  const all = [
    ...Object.values(VERDICTS).map((v) => v.label),
    NO_GUARANTEE,
    ...Object.values(ERRORS),
    ...Object.values(UI),
  ];
  for (const s of all) assert.doesNotMatch(s, SAFE, s);
});

test("no source or page file hard-codes the word safe as a label", () => {
  for (const dir of ["src", "pages"]) {
    for (const f of readdirSync(new URL(`../${dir}/`, import.meta.url))) {
      if (!/\.(js|html)$/.test(f)) continue;
      const text = readFileSync(new URL(`../${dir}/${f}`, import.meta.url), "utf8");
      // Allowed only in the sentence that says we never say it.
      for (const m of text.matchAll(/.*\bsafe\b.*/gi)) {
        assert.match(m[0], /never|NEVER|Never|not "safe"|"safe"\./i, `${dir}/${f}: ${m[0]}`);
      }
    }
  }
});

test("rendered banner for every verdict: label, no 'safe', grey has the reminder", () => {
  for (const v of Object.keys(VERDICTS)) {
    const { text, root } = newBanner();
    // render directly
    const box = root.querySelector("div");
    renderResult(root.ownerDocument, box, result(v));
    const t = root.textContent;
    assert.ok(t.includes(VERDICTS[v].label));
    assert.doesNotMatch(t.replace(/\.fg[^}]*}/g, ""), SAFE);
    assert.equal(box.classList.contains(VERDICTS[v].level), true);
    if (v === "no_red_flags") assert.ok(t.includes("not a guarantee"));
    void text;
  }
});

test("server strings are text only (no HTML injection)", () => {
  const { b, root } = newBanner();
  const evil = '<img src=x onerror="window.__pwned=1"><script>window.__pwned=2</script>';
  b.show({ kind: "result", result: result("suspicious", { reasons: [evil], advice: evil, report: evil, checked: [evil] }) });
  assert.equal(root.querySelector("img"), null);
  assert.equal(root.querySelectorAll("script").length, 0);
  assert.ok(root.textContent.includes(evil)); // shown literally
  assert.equal(root.ownerDocument.defaultView.__pwned, undefined);
});

test("idle state shows a Check button, error states show messages, details toggle works", () => {
  const { b, root } = newBanner();
  b.show({ kind: "idle" });
  assert.ok([...root.querySelectorAll("button")].some((x) => x.textContent === "Check this email"));
  b.show({ kind: "error", code: "unreachable" });
  assert.ok(root.textContent.includes("Family Guard server unreachable"));
  b.show({ kind: "error", code: "unauthorized" });
  assert.ok(root.textContent.includes("API key"));
  b.show({ kind: "error", code: "busy" });
  assert.ok(root.textContent.includes("busy"));

  b.show({ kind: "result", result: result("likely_scam") });
  const details = root.querySelector(".details");
  const toggle = [...root.querySelectorAll("button")].find((x) => x.textContent === "Details");
  assert.equal(details.hidden, true);
  toggle.click();
  assert.equal(details.hidden, false);
  assert.ok([...root.querySelectorAll("button")].some((x) => x.textContent === "Dismiss"));
});

test("banner uses a shadow root", () => {
  const { b } = newBanner();
  assert.ok(b.host.shadowRoot);
  assert.equal(b.host.children.length, 0); // content lives only in the shadow tree
});

test("no innerHTML / eval anywhere in src or pages", () => {
  for (const dir of ["src", "pages"]) {
    for (const f of readdirSync(new URL(`../${dir}/`, import.meta.url))) {
      if (!f.endsWith(".js")) continue;
      const text = readFileSync(new URL(`../${dir}/${f}`, import.meta.url), "utf8");
      assert.doesNotMatch(text, /innerHTML|outerHTML|insertAdjacentHTML|document\.write|\beval\(|new Function/, `${dir}/${f}`);
    }
  }
});

test("parseApiBase: local http ok, remote needs https, no credentials", () => {
  assert.equal(parseApiBase("http://127.0.0.1:8090").ok, true);
  assert.equal(parseApiBase("http://127.0.0.1:8090").needsPermission, false);
  assert.equal(parseApiBase("http://localhost:8090/").needsPermission, true);
  assert.equal(parseApiBase("https://fg.example.org/api/").value, "https://fg.example.org/api");
  assert.equal(parseApiBase("https://fg.example.org").pattern, "https://fg.example.org/*");
  assert.equal(parseApiBase("http://fg.example.org").ok, false);
  assert.equal(parseApiBase("https://user:pw@fg.example.org").ok, false);
  assert.equal(parseApiBase("nonsense").ok, false);
});

test("manifest: minimal permissions and strict CSP", () => {
  const m = JSON.parse(readFileSync(new URL("../manifest.json", import.meta.url), "utf8"));
  assert.deepEqual([...m.permissions].sort(), ["activeTab", "contextMenus", "storage"]);
  assert.equal(m.manifest_version, 3);
  assert.match(m.content_security_policy.extension_pages, /script-src 'self'/);
  assert.doesNotMatch(m.content_security_policy.extension_pages, /unsafe|https?:/);
  for (const h of m.host_permissions) assert.match(h, /mail\.google\.com|outlook\.|127\.0\.0\.1/);
});

test("banner CSS resets inherited page styles (page rules like `* { letter-spacing }` hit the host)", async () => {
  const { BANNER_CSS } = await import("../src/render.js");
  // Page rules beat a plain :host rule, so the host reset must be !important
  // (inner-context !important wins), and the box resets inherited properties.
  assert.match(BANNER_CSS, /:host\s*{[^}]*all:\s*initial\s*!important/);
  assert.match(BANNER_CSS, /\.fg\s*{\s*all:\s*initial/);
});
