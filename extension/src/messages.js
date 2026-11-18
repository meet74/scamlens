// messages.js - every piece of text the extension itself shows.
// Server text (reasons, advice) is shown separately and only via textContent.
// NOTE: Family Guard never says a message is "safe". The best verdict is
// "No red flags found", and we always add a reminder to verify first.

export const VERDICTS = {
  likely_scam: { label: "Likely a scam", level: "red" },
  suspicious: { label: "Suspicious", level: "amber" },
  no_red_flags: { label: "No red flags found", level: "grey" },
};

export const NO_GUARANTEE =
  "This is not a guarantee. If a message asks for money, codes or passwords, verify it another way first.";

export const ERRORS = {
  unauthorized: "Family Guard needs an API key. Set it in the extension options.",
  busy: "Family Guard is busy. Try again in a moment.",
  unreachable: "Family Guard server unreachable. You can keep reading your email as normal.",
  bad_request: "There was nothing to check in this message.",
  too_large: "This message is too large to check.",
  timeout: "The check took too long. Try again in a moment.",
  bad_response: "Family Guard sent a reply this extension does not understand. Update the extension or the server.",
  job: "The check could not be finished. Try again.",
  permission: "This extension does not have permission to reach that server. Open the options and save the server address again.",
  unsupported_page: "This page address cannot be checked (only http and https pages).",
  unknown: "Something went wrong while checking. Try again.",
};

export const UI = {
  bannerTitle: "Family Guard",
  checkButton: "Check this email",
  checking: "Checking this email...",
  details: "Details",
  hideDetails: "Hide details",
  dismiss: "Dismiss",
  retry: "Try again",
  reasonsTitle: "Why",
  adviceTitle: "What to do",
  reportTitle: "Report it",
  checkedTitle: "What was checked",
  consentHint: "Automatic checks are off. Nothing is sent until you press the button.",
  openOptions: "Open options",
  checkPage: "Check this page",
  contextMenu: "Check this link with Family Guard",
};

export function errorText(code) {
  return ERRORS[code] || ERRORS.unknown;
}
