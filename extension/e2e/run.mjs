// run.mjs - end-to-end test of the Family Guard extension in real Chromium.
// Usage: see README.md. Needs the API venv (../../.venv) and `npm ci`.
import { createRequire } from "node:module";
import { spawn } from "node:child_process";
import http from "node:http";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
// require() (unlike ESM import) honours NODE_PATH, so a global Playwright works.
const { chromium } = createRequire(import.meta.url)("playwright");
import { gmailPage, outlookPage, rnicrosoftPage, EMAILS } from "./fakes.mjs";

const here = path.dirname(fileURLToPath(import.meta.url));
const EXT = path.resolve(here, "..");
const ROOT = path.resolve(EXT, "..");
const SHOTS = path.join(here, "screenshots");
const PY = process.env.FG_PYTHON || path.join(ROOT, ".venv/bin/python");
const API_PORT = Number(process.env.FG_E2E_API_PORT || 8092);
const MOCK_PORT = Number(process.env.FG_E2E_MOCK_PORT || 8093);
const API = `http://127.0.0.1:${API_PORT}`;
const MOCK = `http://127.0.0.1:${MOCK_PORT}`;
const GMAIL = (id) => `https://mail.google.com/mail/u/0/#inbox/${id}`;
const OUTLOOK = (id) => `https://outlook.live.com/mail/0/inbox/id/${id}`;
fs.mkdirSync(SHOTS, { recursive: true });

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const results = [];
async function step(id, name, fn) {
  const t0 = Date.now();
  try {
    await fn();
    results.push({ id, name, ok: true });
    console.log(`PASS ${id} ${name} (${Date.now() - t0}ms)`);
  } catch (e) {
    results.push({ id, name, ok: false, err: e.message });
    console.log(`FAIL ${id} ${name}: ${e.message}`);
  }
}
function assert(cond, msg) {
  if (!cond) throw new Error(msg);
}

// ---- API process (real server, rules only) --------------------------------
let apiProc = null;
let apiLog = [];
const apiChecks = () => apiLog.filter((l) => /api check kind=/.test(l)).length;
async function startApi(extId) {
  apiLog = [];
  apiProc = spawn(PY, ["-m", "scamguard.api"], {
    cwd: ROOT,
    env: { ...process.env, FG_API_PORT: String(API_PORT), FG_CORS_ORIGINS: `chrome-extension://${extId}`, SCAMGUARD_REPUTATION: "off", SCAMGUARD_UNMASK_LINKS: "off", ANTHROPIC_API_KEY: "" },
  });
  const on = (d) => apiLog.push(...String(d).split("\n").filter(Boolean));
  apiProc.stdout.on("data", on);
  apiProc.stderr.on("data", on);
  for (let i = 0; i < 60; i++) {
    try {
      if ((await fetch(`${API}/v1/health`)).ok) return;
    } catch {}
    await sleep(500);
  }
  throw new Error("API did not start:\n" + apiLog.join("\n"));
}
async function stopApi() {
  if (!apiProc) return;
  const p = apiProc;
  apiProc = null;
  p.kill("SIGTERM");
  await new Promise((r) => p.once("exit", r));
}

// ---- Mock server that returns hostile text (test h) ------------------------
let mockHits = 0;
const mock = http.createServer((req, res) => {
  mockHits++;
  req.resume();
  res.setHeader("Content-Type", "application/json");
  res.end(JSON.stringify({
    status: "done", verdict: "likely_scam",
    headline: "<img src=x onerror=window.__pwned=1>",
    reasons: ["<img src=x onerror=\"window.__pwned=1\"> bad <script>window.__pwned=2</script>", "<b>bold?</b>"],
    advice: "<svg onload=window.__pwned=3>", report: "<a href=javascript:alert(1)>r</a>", scam_type: "x", checked: ["<i>c</i>"], language: "en",
  }));
});

// ---- Browser ----------------------------------------------------------------
const profile = fs.mkdtempSync(path.join(os.tmpdir(), "fg-e2e-"));
const launchArgs = ["--headless=new", `--disable-extensions-except=${EXT}`, `--load-extension=${EXT}`];
let context;
async function launch() {
  // Playwright's default headless mode uses a shell build that cannot load
  // extensions. channel "chromium" selects the new headless mode, which can.
  const attempts = [
    { channel: "chromium", headless: true, args: launchArgs },
    { headless: false, args: launchArgs }, // works under xvfb-run
  ];
  let lastErr;
  for (const opt of attempts) {
    try {
      context = await chromium.launchPersistentContext(profile, { ...opt, viewport: { width: 1100, height: 720 }, deviceScaleFactor: 1 });
      let sw = context.serviceWorkers()[0];
      if (!sw) sw = await context.waitForEvent("serviceworker", { timeout: 10000 });
      console.log("launched with", JSON.stringify({ channel: opt.channel, headless: opt.headless }));
      return sw;
    } catch (e) {
      lastErr = e;
      try { await context?.close(); } catch {}
    }
  }
  throw lastErr;
}

const pageErrors = [];
function track(page) {
  page.on("pageerror", (e) => pageErrors.push(`${page.url()}: ${e.message}`));
  return page;
}
async function newPage(url, { wait = 1800 } = {}) {
  const page = track(await context.newPage());
  await page.goto(url);
  if (wait) await sleep(wait);
  return page;
}
const bannerText = (page) => page.evaluate(() => document.getElementById("family-guard-banner-host")?.shadowRoot?.textContent?.replace(/\s+/g, " ").trim() ?? null);
async function waitBanner(page, re, timeout = 8000) {
  const t0 = Date.now();
  let txt;
  while (Date.now() - t0 < timeout) {
    txt = await bannerText(page);
    if (txt && re.test(txt)) return txt;
    await sleep(150);
  }
  throw new Error(`banner never matched ${re}; last text: ${JSON.stringify(txt)}`);
}
const shot = (page, name) => page.screenshot({ path: path.join(SHOTS, name + ".png") });
const bannerCount = (page) => page.evaluate(() => document.querySelectorAll("#family-guard-banner-host").length);

let EXT_ID;
async function setOptions({ apiBase, consent, auto }) {
  const p = track(await context.newPage());
  await p.goto(`chrome-extension://${EXT_ID}/pages/options.html`);
  await p.waitForSelector("#apiBase");
  await sleep(300);
  if (apiBase) await p.fill("#apiBase", apiBase);
  if (consent !== undefined) await (consent ? p.check("#consent") : p.uncheck("#consent"));
  if (auto !== undefined && consent) await (auto ? p.check("#autoCheck") : p.uncheck("#autoCheck"));
  await p.click("#save");
  await p.waitForFunction(() => document.getElementById("status").textContent.length > 0);
  const st = await p.textContent("#status");
  await p.close();
  assert(st.trim() === "Saved.", "options save said: " + st);
}

// ============================================================================
async function main() {
  await new Promise((r) => mock.listen(MOCK_PORT, "127.0.0.1", r));
  const sw = await launch();
  EXT_ID = new URL(sw.url()).host;
  console.log("extension id", EXT_ID);

  await context.route("https://mail.google.com/**", (r) => r.fulfill({ contentType: "text/html", body: gmailPage() }));
  await context.route("https://outlook.live.com/**", (r) => r.fulfill({ contentType: "text/html", body: outlookPage() }));
  await context.route("http://rnicrosoft.com/**", (r) => r.fulfill({ contentType: "text/html", body: rnicrosoftPage }));
  await startApi(EXT_ID);

  // ---- a. first run, no consent ------------------------------------------
  await step("a1", "onboarding page opens on install", async () => {
    let p = context.pages().find((x) => x.url().includes("pages/onboarding.html"));
    if (!p) p = await context.waitForEvent("page", { predicate: (x) => x.url().includes("onboarding.html"), timeout: 5000 });
    await sleep(500);
    await shot(p, "a1-onboarding");
    assert(/Welcome to Family Guard/.test(await p.textContent("h1")), "no welcome heading");
    await p.close();
  });
  await step("a2", "options: set API base through the options page", async () => {
    await setOptions({ apiBase: API, consent: false });
  });
  let gm;
  await step("a3", "Gmail, no consent: shows Check button, API not called", async () => {
    gm = await newPage(GMAIL("scam1"), { wait: 2500 });
    const t = await waitBanner(gm, /Check this email/);
    assert(/Nothing is sent until you press/.test(t), "no consent hint: " + t);
    assert(apiChecks() === 0, "API was called before consent: " + apiLog.join("|"));
    await shot(gm, "a3-gmail-consent-off-button");
  });

  // ---- b. press button -------------------------------------------------------
  await step("b1", "button press -> scam banner with reasons (Gmail)", async () => {
    await gm.locator("#family-guard-banner-host").getByRole("button", { name: "Check this email" }).click();
    const t = await waitBanner(gm, /Likely a scam/);
    assert(apiChecks() === 1, "expected exactly 1 API call, got " + apiChecks());
    const lis = await gm.evaluate(() => document.getElementById("family-guard-banner-host").shadowRoot.querySelectorAll("li").length);
    assert(lis >= 2, "expected reasons, got " + lis);
    assert(!/\bsafe\b/i.test(t), "the word safe appears: " + t);
    // banner sits immediately above the body of the NEWEST message
    const placed = await gm.evaluate(() => {
      const h = document.getElementById("family-guard-banner-host");
      return h.nextElementSibling?.classList.contains("a3s") && /sbi-kyc|KYC/i.test(h.nextElementSibling.textContent);
    });
    assert(placed, "banner not directly before the scam email body");
    await shot(gm, "b1-gmail-scam-banner");
  });
  await step("b2", "legit Amazon email -> 'No red flags found', never 'safe'", async () => {
    const p = await newPage(GMAIL("amazon1"), { wait: 2000 });
    await p.locator("#family-guard-banner-host").getByRole("button", { name: "Check this email" }).click();
    const t = await waitBanner(p, /No red flags found/);
    assert(!/Likely a scam|Suspicious/.test(t), "wrongly flagged: " + t);
    assert(!/\bsafe\b/i.test(t), "the word safe appears: " + t);
    await shot(p, "b2-gmail-amazon-no-red-flags");
    await p.close();
  });
  await step("b3", "Outlook: scam + legit banners", async () => {
    const p = await newPage(OUTLOOK("scam1"), { wait: 2000 });
    await p.locator("#family-guard-banner-host").getByRole("button", { name: "Check this email" }).click();
    const t = await waitBanner(p, /Likely a scam/);
    assert(!/\bsafe\b/i.test(t), "safe appears");
    await shot(p, "b3-outlook-scam-banner");
    await p.goto(OUTLOOK("amazon1")); // full reload
    await sleep(2000);
    await p.locator("#family-guard-banner-host").getByRole("button", { name: "Check this email" }).click();
    await waitBanner(p, /No red flags found/);
    await shot(p, "b3-outlook-amazon-banner");
    await p.close();
  });
  await step("b4", "sent fields: link mismatch and unwrapped href reach the API (via API log)", async () => {
    // The scam verdict above relies on the .top link, which Gmail wrapped in google.com/url.
    assert(apiLog.some((l) => /verdict=likely_scam/.test(l) && /signals=.*(brand_lookalike_link|risky_link_ending|link_mismatch)/.test(l)), "no link signal in API log:\n" + apiLog.slice(-6).join("\n"));
  });
  await gm.close();

  // ---- c. consent -> auto-check -----------------------------------------------
  let preOpen;
  await step("c1", "email already open when consent is given gets checked without reload", async () => {
    preOpen = await newPage(GMAIL("scam1"), { wait: 2500 });
    await waitBanner(preOpen, /Check this email/);
    const before = apiChecks();
    const ob = track(await context.newPage());
    await ob.goto(`chrome-extension://${EXT_ID}/pages/onboarding.html`);
    await ob.check("#consent");
    await ob.click("#done");
    await ob.waitForFunction(() => /Automatic checks are on/.test(document.getElementById("status").textContent));
    await shot(ob, "c1-onboarding-consent");
    await ob.close();
    await waitBanner(preOpen, /Likely a scam/, 6000);
    assert(apiChecks() === before + 1, "expected one new call");
  });
  await step("c2", "fresh Gmail tab auto-checks once; revisiting does not re-check", async () => {
    await preOpen.close();
    const before = apiChecks();
    const p = await newPage(GMAIL("scam1"), { wait: 2000 });
    await waitBanner(p, /Likely a scam/);
    await p.evaluate(() => (location.hash = "#inbox/amazon1"));
    await waitBanner(p, /No red flags found/);
    await p.evaluate(() => (location.hash = "#inbox"));
    await sleep(1500);
    assert((await bannerCount(p)) === 0, "banner left on inbox list view");
    await p.evaluate(() => (location.hash = "#inbox/scam1"));
    await waitBanner(p, /Likely a scam/);
    await sleep(1500);
    assert(apiChecks() === before + 2, `expected 2 calls (scam1, amazon1) got ${apiChecks() - before}`);
    await p.close();
  });

  // ---- d. SPA navigation -------------------------------------------------------
  await step("d1", "Gmail SPA nav via inbox list click: banner follows the email", async () => {
    const p = await newPage("https://mail.google.com/mail/u/0/#inbox", { wait: 1500 });
    assert((await bannerCount(p)) === 0, "banner on list view");
    await p.click("a[href='#inbox/scam1']");
    await waitBanner(p, /Likely a scam/);
    await p.evaluate(() => (location.hash = "#inbox/amazon1"));
    await waitBanner(p, /No red flags found/);
    assert((await bannerCount(p)) === 1, "banner count " + (await bannerCount(p)));
    const owner = await p.evaluate(() => document.getElementById("family-guard-banner-host").nextElementSibling.textContent.slice(0, 40));
    assert(/Hello Asha/.test(owner), "banner attached to wrong body: " + owner);
    await shot(p, "d1-gmail-after-spa-nav-legit");
    await p.close();
  });
  await step("d2", "rapid back-and-forth (loading race) ends on the right banner", async () => {
    const p = await newPage(GMAIL("scam1"), { wait: 1500 });
    for (let i = 0; i < 4; i++) {
      await p.evaluate((h) => (location.hash = h), i % 2 ? "#inbox/scam1" : "#inbox/amazon1");
      await sleep(120 + i * 90);
    }
    await p.evaluate(() => (location.hash = "#inbox/amazon1"));
    await sleep(3000);
    const t = await bannerText(p);
    assert(/No red flags found/.test(t) && !/Likely a scam/.test(t), "stale banner: " + t);
    await p.close();
  });
  await step("d3", "Gmail reuses DOM nodes (text swapped in place): banner updates", async () => {
    const p = await newPage(GMAIL("scam1"), { wait: 1500 });
    await waitBanner(p, /Likely a scam/);
    await p.evaluate((a) => {
      document.querySelector("h2.hP").textContent = a.subject;
      const m = document.querySelector("[data-message-id='#msg-f:scam1']");
      const s = m.querySelector("span.gD");
      s.setAttribute("email", a.email); s.setAttribute("name", a.name); s.textContent = a.name;
      m.querySelector(".a3s").innerHTML = a.html;
    }, EMAILS.amazon);
    await waitBanner(p, /No red flags found/);
    assert((await bannerCount(p)) === 1, "duplicate banners");
    await p.close();
  });
  await step("d4", "Outlook SPA nav (history.pushState) updates banner", async () => {
    const p = await newPage(OUTLOOK("scam1"), { wait: 1500 });
    await waitBanner(p, /Likely a scam/);
    await p.evaluate(() => { history.pushState({}, "", "/mail/0/inbox/id/amazon1"); route(); });
    await waitBanner(p, /No red flags found/);
    await p.close();
  });

  // ---- e. popup -----------------------------------------------------------------
  await step("e", "popup 'Check this page' on http://rnicrosoft.com/login -> likely scam", async () => {
    const target = await newPage("http://rnicrosoft.com/login", { wait: 300 });
    const popup = track(await context.newPage());
    await popup.goto(`chrome-extension://${EXT_ID}/pages/popup.html`);
    // A real toolbar click grants activeTab (needed to read the tab address).
    // Playwright cannot click the toolbar, so the popup's tabs.query is pointed
    // at the target tab's address. Everything else (message to the worker, API
    // call, rendering) is the real code path.
    await popup.evaluate((u) => {
      chrome.tabs.query = async () => [{ url: u }];
    }, "http://rnicrosoft.com/login");
    await popup.click("#check");
    await popup.waitForFunction(() => document.querySelector("#result div")?.shadowRoot?.textContent.match(/scam|Suspicious|No red flags/), null, { timeout: 8000 });
    const t = await popup.evaluate(() => document.querySelector("#result div").shadowRoot.textContent.replace(/\s+/g, " "));
    await shot(popup, "e-popup-check-page");
    assert(/Likely a scam/.test(t), "popup said: " + t);
    assert(apiLog.some((l) => /api check kind=\S+ status=200 verdict=likely_scam source=extension-page/.test(l)), "API did not log an extension-page check:\n" + apiLog.slice(-5).join("\n"));
    await popup.close();
    await target.close();
  });
  await step("e2", "popup on an unsupported page (chrome://) says so, no API call", async () => {
    const before = apiChecks();
    const popup = track(await context.newPage());
    await popup.goto(`chrome-extension://${EXT_ID}/pages/popup.html`);
    await popup.click("#check"); // active tab is the popup itself: chrome-extension://
    await popup.waitForFunction(() => /cannot be checked/.test(document.querySelector("#result div")?.shadowRoot?.textContent || ""));
    assert(apiChecks() === before, "API called");
    await popup.close();
  });

  // ---- f. context menu ------------------------------------------------------------
  await step("f", "context menu: item registered; click path via result window", async () => {
    // Playwright cannot open Chrome's native context menu. We (1) check the
    // menu item exists by asking the worker to re-create-and-observe it, and
    // (2) drive the same background code path by dispatching onClicked.
    const info = await sw.evaluate(async () => {
      try {
        // Chrome exposes no menu listing API; creating a duplicate id errors if it exists.
        return await new Promise((res) => chrome.contextMenus.create({ id: "fg-check-link", title: "x", contexts: ["link"] }, () => res(chrome.runtime.lastError?.message || "created-new")));
      } catch (e) { return String(e); }
    });
    assert(/duplicate id/i.test(info), "menu item fg-check-link not registered: " + info);
    const before = apiChecks();
    const popupPromise = context.waitForEvent("page", { predicate: (x) => x.url().includes("result.html"), timeout: 8000 });
    const dispatched = await sw.evaluate(() => {
      try {
        chrome.contextMenus.onClicked.dispatch({ menuItemId: "fg-check-link", linkUrl: "http://rnicrosoft.com/login" }, {});
        return true;
      } catch (e) { return String(e); }
    });
    if (dispatched !== true) throw new Error("NOT_TESTABLE: cannot dispatch onClicked (" + dispatched + ")");
    const rp = await popupPromise;
    track(rp);
    await rp.waitForFunction(() => /Likely a scam/.test(document.querySelector("#result div")?.shadowRoot?.textContent || ""), null, { timeout: 8000 });
    await shot(rp, "f-context-menu-result-window");
    assert(apiChecks() === before + 1, "api not called once");
    await rp.close();
  });

  // ---- g. API down --------------------------------------------------------------------
  await step("g", "API down: friendly message, page still usable, Retry works after restart", async () => {
    await stopApi();
    const p = await newPage(GMAIL("scam1"), { wait: 500 });
    // scam1 cached? new page = new cache, so a real call is attempted
    const t = await waitBanner(p, /server unreachable/);
    assert(/keep reading your email/.test(t), "message not friendly: " + t);
    await shot(p, "g-gmail-server-unreachable");
    // page still usable: the host page's own controls work
    await p.fill("[aria-label='Search mail']", "hello");
    assert((await p.inputValue("[aria-label='Search mail']")) === "hello", "page input not usable");
    await p.evaluate(() => (location.hash = "#inbox/amazon1"));
    await waitBanner(p, /server unreachable/);
    await startApi(EXT_ID);
    await p.locator("#family-guard-banner-host").getByRole("button", { name: "Try again" }).click();
    await waitBanner(p, /No red flags found/);
    await p.close();
  });

  // ---- h. isolation & XSS -----------------------------------------------------------
  await step("h1", "banner styles isolated from hostile page CSS", async () => {
    const p = await newPage(GMAIL("scam1"), { wait: 1500 });
    await waitBanner(p, /Likely a scam/);
    const s = await p.evaluate(() => {
      const root = document.getElementById("family-guard-banner-host").shadowRoot;
      const btn = root.querySelector("button");
      const label = root.querySelector(".label");
      const cs = getComputedStyle(btn), ls = getComputedStyle(label);
      const pageBtn = getComputedStyle(document.createElement("button"));
      document.body.append(document.createElement("button"));
      return { btnBg: cs.backgroundColor, letter: ls.letterSpacing, fontSize: ls.fontSize, pageLeak: document.querySelectorAll("button").length, pageBtnBg: getComputedStyle(document.body.lastChild).backgroundColor };
    });
    assert(s.pageBtnBg === "rgb(0, 255, 0)", "host page CSS did not apply to page buttons (bad test): " + s.pageBtnBg);
    assert(s.btnBg !== "rgb(0, 255, 0)", "page CSS leaked into banner button");
    assert(s.letter === "normal", "page letter-spacing leaked: " + s.letter);
    assert(s.fontSize === "16px", "font size " + s.fontSize);
    const leaks = await p.evaluate(() => [...document.querySelectorAll("button")].filter((b) => b.textContent.includes("Details")).length);
    assert(leaks === 0, "banner buttons visible to page-level selectors");
    await p.close();
  });
  await step("h2", "server text with <img onerror>/<script> renders as inert text", async () => {
    await setOptions({ apiBase: MOCK, consent: true, auto: true });
    const hits = mockHits;
    const p = await newPage(GMAIL("amazon1"), { wait: 1500 });
    const t = await waitBanner(p, /onerror/);
    assert(mockHits > hits, "mock not hit");
    assert(t.includes("<img src=x onerror=window.__pwned=1>") || t.includes("<img src=x onerror"), "text not shown literally: " + t);
    const r = await p.evaluate(() => ({
      pwned: window.__pwned,
      imgs: document.getElementById("family-guard-banner-host").shadowRoot.querySelectorAll("img,script,svg,b,i,a").length,
    }));
    assert(r.imgs === 0, "server HTML was parsed into elements: " + r.imgs);
    assert(r.pwned === undefined, "script executed");
    await shot(p, "h2-gmail-hostile-server-text");
    await p.close();
    await setOptions({ apiBase: API, consent: true, auto: true });
  });
  await step("h3", "no page errors thrown on mail pages / extension pages", async () => {
    assert(pageErrors.length === 0, pageErrors.join("\n"));
  });
}

let code = 0;
try {
  await main();
} catch (e) {
  console.error("HARNESS ERROR", e);
  code = 2;
} finally {
  try { await context?.close(); } catch {}
  await stopApi();
  mock.close();
  fs.rmSync(profile, { recursive: true, force: true });
}
console.log("\nSummary");
for (const r of results) console.log(`${r.ok ? "PASS" : "FAIL"}  ${r.id}  ${r.name}${r.ok ? "" : "  <- " + r.err.split("\n")[0]}`);
if (results.some((r) => !r.ok)) code = code || 1;
process.exit(code);
