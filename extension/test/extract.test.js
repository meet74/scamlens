import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { JSDOM } from "jsdom";
import {
  extractGmail,
  extractOutlook,
  providerForHost,
  linkLines,
  buildFields,
  messageKey,
  unwrapHref,
  MAX_TEXT,
} from "../src/extract.js";

const load = (name) => new JSDOM(readFileSync(new URL(`./fixtures/${name}`, import.meta.url), "utf8")).window.document;

test("provider is chosen by host", () => {
  assert.equal(providerForHost("mail.google.com").id, "gmail");
  assert.equal(providerForHost("outlook.office365.com").id, "outlook");
  assert.equal(providerForHost("outlook.live.com").id, "outlook");
  assert.equal(providerForHost("example.com"), null);
});

test("gmail: sender, subject, newest message body", () => {
  const ex = extractGmail(load("gmail.html"));
  assert.equal(ex.sender.address, "alerts@paypa1-support.test");
  assert.equal(ex.sender.name, "PayPal Support");
  assert.equal(ex.subject, "Urgent: your account will be blocked");
  assert.match(ex.body, /Your account is limited/);
  assert.doesNotMatch(ex.body, /Earlier message/); // not the old message
  assert.doesNotMatch(ex.body, /alert\(/); // scripts are not text
  assert.doesNotMatch(ex.body, /typing a reply/); // compose box ignored
});

test("gmail: links show text -> href, mismatch flagged, redirect unwrapped, dupes and mailto dropped", () => {
  const ex = extractGmail(load("gmail.html"));
  assert.equal(ex.links.length, 2);
  assert.match(ex.links[0], /^https:\/\/www\.paypal\.com\/verify -> https:\/\/paypa1-support\.test\/login\?id=1 \[MISMATCH: text shows www\.paypal\.com|^https:\/\/www\.paypal\.com\/verify -> .*MISMATCH: text shows paypal\.com but link goes to paypa1-support\.test/);
  assert.equal(ex.links[1], "Pay the fee -> https://cards.example.net/pay");
  assert.equal(ex.mismatches, 1);
});

test("outlook: sender, subject, body, safelinks unwrapped", () => {
  const ex = extractOutlook(load("outlook.html"));
  assert.equal(ex.sender.address, "track@courier-fee.test");
  assert.equal(ex.sender.name, "Courier Desk");
  assert.equal(ex.subject, "Your parcel is waiting");
  assert.match(ex.body, /release your parcel/);
  assert.equal(ex.links[0], "www.postoffice.example -> https://courier-fee.test/pay [MISMATCH: text shows postoffice.example but link goes to courier-fee.test]");
  assert.equal(ex.links[1], "Track your parcel -> https://courier-fee.test/track");
  assert.equal(ex.mismatches, 1);
});

test("no open message returns null", () => {
  const doc = new JSDOM("<html><body><div role='main'>Inbox list</div></body></html>").window.document;
  assert.equal(extractGmail(doc), null);
  assert.equal(extractOutlook(doc), null);
});

test("matching text and href is not a mismatch", () => {
  const doc = new JSDOM(`<div id="b"><a href="https://www.example.com/a">example.com</a><a href="https://login.example.com/">https://example.com</a></div>`).window.document;
  const r = linkLines(doc.getElementById("b"));
  assert.equal(r.mismatches, 0);
  assert.equal(r.lines[0], "example.com -> https://www.example.com/a");
});

test("unwrapHref leaves normal links alone", () => {
  assert.equal(unwrapHref("https://example.com/x"), "https://example.com/x");
  assert.equal(unwrapHref("not a url"), "not a url");
});

test("buildFields: api field names, source, 6000 char cap, links kept", () => {
  const ex = extractGmail(load("gmail.html"));
  const f = buildFields(ex, "extension-gmail", "IN");
  assert.equal(f.source, "extension-gmail");
  assert.equal(f.country, "IN");
  assert.equal(f.sender, "PayPal Support <alerts@paypa1-support.test>");
  assert.equal(f.subject, "Urgent: your account will be blocked");
  assert.match(f.text, /Pay the fee -> https:\/\/cards\.example\.net\/pay/);

  const long = { ...ex, body: "x".repeat(20000) };
  const g = buildFields(long, "extension-gmail");
  assert.ok(g.text.length <= MAX_TEXT);
  assert.match(g.text, /Pay the fee -> /); // links survive the cut
});

test("messageKey: same message same key, different body different key", () => {
  const a = extractGmail(load("gmail.html"));
  const b = extractGmail(load("gmail.html"));
  assert.equal(messageKey(a), messageKey(b));
  assert.notEqual(messageKey(a), messageKey({ ...b, body: b.body + " more" }));
});

test("outlook: body id with a suffix (UniqueMessageBody_1) is found even without aria-label", () => {
  const doc = new JSDOM(`<div role="main"><div role="heading" aria-level="2">Hi there</div>
    <button title="Amazon.in &lt;shipment-tracking@amazon.in&gt;">Amazon.in</button>
    <div id="UniqueMessageBody_1"><div class="x"><p>Your parcel shipped.</p></div></div></div>`).window.document;
  const ex = extractOutlook(doc);
  assert.ok(ex, "message found");
  assert.match(ex.body, /Your parcel shipped/);
  assert.equal(ex.sender.address, "shipment-tracking@amazon.in");
});
