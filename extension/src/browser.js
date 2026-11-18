// browser.js - one place to pick the extension API object.
// Chrome and Edge give us `chrome`. Firefox gives `browser` (and `chrome`).
// Both return promises in Manifest V3.
export const ext = globalThis.browser ?? globalThis.chrome;
