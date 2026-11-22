// selectors.js - EVERY DOM selector used on Gmail and Outlook lives here.
//
// Gmail and Outlook change their markup without warning. When extraction
// breaks, this is the only file you should need to edit.
//
// How to read this file:
// - Each field is a LIST of selectors, tried in order. The first one that
//   finds something wins. Put the most stable selector first.
// - "Stable" means: ARIA roles and attributes (role=, aria-label=) and data-
//   attributes, which the sites keep for accessibility. Auto-generated class
//   names (like "a3s" or "JdFsz") change often, so they come last as fallbacks.
// - Selectors are plain CSS, run with querySelectorAll on the page.

export const GMAIL = {
  hosts: ["mail.google.com"],
  source: "extension-gmail",

  // One element per message in the open conversation. Gmail marks each message
  // with data-message-id. An expanded message also has a body (see below).
  messageContainers: [
    "[data-message-id]",
    "div.adn", // older/fallback class for an expanded message
  ],

  // The message body, searched INSIDE a message container.
  body: [
    "[data-message-id] div.a3s.aiL", // normal body
    "div.a3s.aiL",
    "div.a3s", // body without the "aiL" flag
    "div.ii.gt", // wrapper used around the body
  ],

  // The subject line of the conversation (searched in the whole page).
  subject: [
    "h2[data-thread-perm-id]",
    "[role='main'] h2.hP",
    "h2.hP",
    "[role='main'] h2",
  ],

  // The sender, searched INSIDE a message container. Gmail puts the address in
  // an "email" attribute and the display name in a "name" attribute.
  sender: [
    "span[email][name]",
    "span.gD[email]",
    "[email][data-hovercard-id]",
    "span.gD",
    "h3.iw span[email]",
  ],

  // Anchors inside the body.
  links: ["a[href]"],
};

export const OUTLOOK = {
  hosts: ["outlook.live.com", "outlook.office.com", "outlook.office365.com"],
  source: "extension-outlook",

  // The reading pane / open conversation.
  messageContainers: [
    "[data-app-section='ConversationContainer']",
    "[role='main'] [aria-label*='Message']",
    "[role='main']",
  ],

  // The message body. Outlook labels it for screen readers.
  body: [
    "#UniqueMessageBody",
    "[id^='UniqueMessageBody']", // real Outlook adds a suffix: UniqueMessageBody_1
    "[aria-label='Message body']",
    "[role='document'][aria-label*='essage']",
    "div[class*='rps_']", // Outlook wraps rendered mail in rps_xxxx classes
    "[role='document']",
  ],

  // Subject: usually a heading near the top of the reading pane.
  subject: [
    "[data-app-section='ConversationContainer'] [role='heading'][aria-level='2']",
    "[role='heading'][aria-level='2']",
    "[data-testid='subject']",
    "[role='main'] [role='heading']",
    "span.JdFsz", // generated class, last resort
  ],

  // Elements that may carry the sender name/address. We check attributes
  // (title, aria-label, data-*) and text for an e-mail address.
  sender: [
    "[data-testid='SenderPersona'] [title*='@']",
    "[aria-label^='From:']",
    "button[title*='@']",
    "[title*='@']",
    "span[class*='OZZZK']", // generated persona class, last resort
  ],

  links: ["a[href]"],
};

// Parts of the page where we must not look for the body (the compose window
// and the reply box contain text the user is writing, not the received mail).
export const IGNORE_INSIDE = [
  "[role='dialog'][aria-label*='ompose']",
  "[aria-label*='Message Body'][contenteditable='true']",
  "[contenteditable='true']",
];

// Where to put our banner, relative to the body element: it is inserted just
// before the body so it sits at the top of the email text.
export const BANNER_ID = "family-guard-banner-host";
