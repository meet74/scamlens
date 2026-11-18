// extract.js - read the open email out of the page.
// Works on any DOM Document, so tests can run it on small HTML fixtures.
// All selectors come from selectors.js.

import { GMAIL, OUTLOOK, IGNORE_INSIDE } from "./selectors.js";

export const MAX_TEXT = 6000; // the server cuts text at 6,000 characters
export const MAX_LINKS = 40;
export const MAX_LINKS_CHARS = 1800;

const EMAIL_RE = /[A-Za-z0-9._%+'-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+/;

/** Which site are we on? Returns the site config or null. */
export function providerForHost(hostname) {
  if (GMAIL.hosts.includes(hostname)) return { id: "gmail", config: GMAIL };
  if (OUTLOOK.hosts.includes(hostname)) return { id: "outlook", config: OUTLOOK };
  return null;
}

/** Collapse whitespace so the text is compact and stable for hashing. */
export function cleanText(s) {
  return String(s ?? "")
    .replace(/[​-‏⁠﻿]/g, "")
    .replace(/[ \t\r\f\v ]+/g, " ")
    .replace(/ *\n */g, "\n")
    .replace(/\n{3,}/g, "\n\n")
    .trim();
}

function isIgnored(el) {
  return IGNORE_INSIDE.some((sel) => {
    try {
      return !!el.closest(sel);
    } catch {
      return false;
    }
  });
}

/** First element matching any selector in order (skips ignored areas). */
function firstMatch(root, selectors, { skipIgnored = true } = {}) {
  for (const sel of selectors) {
    let found;
    try {
      found = root.querySelectorAll(sel);
    } catch {
      continue; // a bad selector must never break the others
    }
    for (const el of found) {
      if (!skipIgnored || !isIgnored(el)) return el;
    }
  }
  return null;
}

/** All matches for the first selector that has any non-ignored match. */
function allMatches(root, selectors) {
  for (const sel of selectors) {
    let found;
    try {
      found = [...root.querySelectorAll(sel)].filter((e) => !isIgnored(e));
    } catch {
      continue;
    }
    if (found.length) return found;
  }
  return [];
}

function visibleText(el) {
  // textContent includes hidden quoted text but it is harmless; innerText does
  // not exist in jsdom, so use textContent and rely on cleanText.
  const clone = el.cloneNode(true);
  clone.querySelectorAll("script,style,template").forEach((n) => n.remove());
  // Keep line breaks that <br> and block elements would show.
  clone.querySelectorAll("br").forEach((n) => n.replaceWith("\n"));
  clone.querySelectorAll("p,div,li,tr,h1,h2,h3,h4,blockquote").forEach((n) => n.append("\n"));
  return cleanText(clone.textContent);
}

/** Pull "Name" and "address" out of a candidate sender element. */
export function parseSenderElement(el) {
  const attrs = ["email", "data-hovercard-id", "title", "aria-label", "data-email"];
  let address = "";
  for (const a of attrs) {
    const m = (el.getAttribute(a) || "").match(EMAIL_RE);
    if (m) {
      address = m[0];
      break;
    }
  }
  const text = cleanText(el.textContent);
  if (!address) {
    const m = text.match(EMAIL_RE);
    if (m) address = m[0];
  }
  let name = cleanText(el.getAttribute("name") || "");
  if (!name) {
    name = text;
    if (address) name = name.replace(address, "");
    name = name
      .replace(/^from:?\s*/i, "")
      .replace(/[<>()[\]]/g, " ")
      .replace(/\s+/g, " ")
      .trim();
  }
  if (name.toLowerCase() === address.toLowerCase()) name = "";
  return { name, address };
}

/** Unwrap redirect links (Google, Outlook link protection) to the real target. */
export function unwrapHref(href) {
  try {
    const u = new URL(href);
    const host = u.hostname.toLowerCase();
    if ((host === "www.google.com" || host === "google.com") && u.pathname === "/url") {
      return u.searchParams.get("q") || u.searchParams.get("url") || href;
    }
    if (host.endsWith(".safelinks.protection.outlook.com")) {
      return u.searchParams.get("url") || href;
    }
  } catch {
    /* not a valid URL: keep as is */
  }
  return href;
}

function hostOf(value) {
  try {
    return new URL(value).hostname.toLowerCase().replace(/^www\./, "");
  } catch {
    return "";
  }
}

/** If the visible link text looks like a web address, return its host. */
function hostShownInText(text) {
  const m = text.match(/(?:https?:\/\/)?((?:[a-z0-9-]+\.)+[a-z]{2,})(?::\d+)?(?:[/?#]\S*)?/i);
  if (!m) return "";
  return m[1].toLowerCase().replace(/^www\./, "");
}

/**
 * Build "text -> href" lines for the links in a body element.
 * A line gets a MISMATCH note when the text shows one site and the href goes
 * to another. This is a key scam signal.
 * Returns { lines: string[], mismatches: number }.
 */
export function linkLines(bodyEl, selectors = GMAIL.links) {
  const seen = new Set();
  const lines = [];
  let mismatches = 0;
  for (const a of allMatches(bodyEl, selectors)) {
    const raw = a.getAttribute("href") || "";
    if (!/^https?:/i.test(raw)) continue; // skip mailto:, tel:, #anchors
    const href = unwrapHref(raw);
    const text = cleanText(a.textContent).replace(/\s*\n\s*/g, " ").slice(0, 120) || "(image or empty text)";
    const key = text + "\u0000" + href;
    if (seen.has(key)) continue;
    seen.add(key);
    let line = `${text} -> ${href}`;
    const shown = hostShownInText(text);
    const real = hostOf(href);
    if (shown && real && shown !== real && !real.endsWith("." + shown) && !shown.endsWith("." + real)) {
      line += ` [MISMATCH: text shows ${shown} but link goes to ${real}]`;
      mismatches++;
    }
    lines.push(line.slice(0, 400));
    if (lines.length >= MAX_LINKS) break;
  }
  return { lines, mismatches };
}

function extractWith(doc, config) {
  const containers = allMatches(doc, config.messageContainers);
  // Prefer the LAST message in a thread that has a body (the newest, expanded).
  let bodyEl = null;
  let container = doc;
  for (const c of [...containers].reverse()) {
    const b = firstMatch(c, config.body);
    if (b && cleanText(b.textContent).length > 0) {
      bodyEl = b;
      container = c;
      break;
    }
  }
  if (!bodyEl) {
    bodyEl = firstMatch(doc, config.body);
    if (!bodyEl || !cleanText(bodyEl.textContent)) return null;
  }

  const subjectEl = firstMatch(doc, config.subject);
  const subject = cleanText(subjectEl ? subjectEl.textContent : "");

  const sender = { name: "", address: "" };
  for (const sel of config.sender) {
    let els;
    try {
      // Look near the chosen message first, then the whole page.
      els = [...container.querySelectorAll(sel)];
      if (!els.length && container !== doc) els = [...doc.querySelectorAll(sel)];
    } catch {
      continue;
    }
    const el = els.find((e) => !isIgnored(e));
    if (!el) continue;
    const parsed = parseSenderElement(el);
    if (parsed.address) {
      sender.name = parsed.name;
      sender.address = parsed.address;
      break;
    }
    if (parsed.name && !sender.name) sender.name = parsed.name;
  }

  const body = visibleText(bodyEl);
  const { lines, mismatches } = linkLines(bodyEl, config.links);
  return { sender, subject, body, links: lines, mismatches, bodyEl };
}

export function extractGmail(doc) {
  return extractWith(doc, GMAIL);
}

export function extractOutlook(doc) {
  return extractWith(doc, OUTLOOK);
}

export function extractFor(providerId, doc) {
  return providerId === "gmail" ? extractGmail(doc) : providerId === "outlook" ? extractOutlook(doc) : null;
}

/** "Name <address>" for the API's `sender` field. */
export function formatSender(sender) {
  if (sender.name && sender.address) return `${sender.name} <${sender.address}>`;
  return sender.address || sender.name || "";
}

/**
 * Build the fields for POST /v1/check from an extraction result.
 * The whole `text` stays within MAX_TEXT: links get up to MAX_LINKS_CHARS,
 * the body gets the rest.
 */
export function buildFields(extracted, source, country = "IN") {
  let linksBlock = "";
  if (extracted.links.length) {
    let acc = "";
    for (const line of extracted.links) {
      if ((acc + line + "\n").length > MAX_LINKS_CHARS) break;
      acc += line + "\n";
    }
    linksBlock = "\n\nLinks in this email (text -> real address):\n" + acc.trimEnd();
  }
  const room = Math.max(0, MAX_TEXT - linksBlock.length);
  const body = extracted.body.slice(0, Math.min(room, MAX_TEXT));
  const fields = {
    text: (body + linksBlock).slice(0, MAX_TEXT),
    country,
    source,
  };
  const sender = formatSender(extracted.sender);
  if (sender) fields.sender = sender;
  if (extracted.subject) fields.subject = extracted.subject;
  return fields;
}

/** Small fast non-cryptographic hash (cyrb53). In-memory cache key only. */
export function hashString(str) {
  let h1 = 0xdeadbeef;
  let h2 = 0x41c6ce57;
  for (let i = 0; i < str.length; i++) {
    const ch = str.charCodeAt(i);
    h1 = Math.imul(h1 ^ ch, 2654435761);
    h2 = Math.imul(h2 ^ ch, 1597334677);
  }
  h1 = Math.imul(h1 ^ (h1 >>> 16), 2246822507) ^ Math.imul(h2 ^ (h2 >>> 13), 3266489909);
  h2 = Math.imul(h2 ^ (h2 >>> 16), 2246822507) ^ Math.imul(h1 ^ (h1 >>> 13), 3266489909);
  return (4294967296 * (2097151 & h2) + (h1 >>> 0)).toString(36);
}

/** Cache key: sender + subject + body (links are part of the body text). */
export function messageKey(extracted) {
  return hashString([formatSender(extracted.sender), extracted.subject, extracted.body].join("\u0001"));
}
