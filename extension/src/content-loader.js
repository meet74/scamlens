// content-loader.js - content scripts cannot be ES modules directly, so this
// tiny classic script loads the real module (src/content.js).
// src/*.js is listed in web_accessible_resources, limited to the mail sites.
(async () => {
  try {
    const api = globalThis.browser ?? globalThis.chrome;
    await import(api.runtime.getURL("src/content.js"));
  } catch (e) {
    // Never break the mail site if we fail to load.
    console.debug("Family Guard could not start", e);
  }
})();
