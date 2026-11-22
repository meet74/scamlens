// fakes.mjs - fake Gmail / Outlook pages for the end-to-end run.
// The markup is written from knowledge of the real sites (see README), with
// the clutter a real page has: inbox list rows, side nav, a compose box, a
// collapsed earlier message, quoted text, tracking wrappers on links.

export const EMAILS = {
  scam: {
    id: "scam1",
    subject: "URGENT: Your SBI account will be blocked - complete KYC today",
    name: "SBI Customer Care",
    email: "support@sbi-co-in.com",
    html: `<div dir="ltr">Dear Customer,<br><br>Your SBI account will be blocked within 24 hours because your KYC is not updated.
      Verify immediately to avoid suspension:<br><br>
      <a href="https://sbi-kyc-update.top/verify?id=88" target="_blank">https://www.sbi.co.in/kyc-update</a><br><br>
      Enter your net banking password and OTP on the page. Do not ignore this notice.<br><br>SBI Customer Care Team</div>`,
  },
  amazon: {
    id: "amazon1",
    subject: "Your Amazon.in order has shipped",
    name: "Amazon.in",
    email: "shipment-tracking@amazon.in",
    html: `<div dir="ltr">Hello Asha,<br><br>Your package with "USB-C cable" has shipped and is on its way. Estimated delivery: Thursday.<br><br>
      <a href="https://www.amazon.in/gp/css/order-details?orderID=404-1234567-8901234" target="_blank">Track your package</a><br><br>
      Thank you for shopping with us.<br>Amazon.in</div>`,
  },
};

const wrapLink = (h) => h; // Gmail rewrites hrefs through google.com/url; see gmailBody()

function gmailBody(html) {
  // Real Gmail rewrites external links to https://www.google.com/url?q=... with
  // data-saferedirecturl. The extension must unwrap these.
  return html.replace(/href="([^"]+)"/g, (_, u) => `href="https://www.google.com/url?q=${encodeURIComponent(u)}&amp;source=gmail&amp;ust=1" data-saferedirecturl="https://www.google.com/url?q=${encodeURIComponent(u)}"`);
}

export function gmailPage() {
  const emails = JSON.stringify(
    Object.fromEntries(Object.entries(EMAILS).map(([k, e]) => [e.id, { ...e, html: gmailBody(e.html) }])),
  );
  return `<!doctype html><html lang="en"><head><meta charset="utf-8"><title>Inbox - Gmail</title>
<style>body{margin:0;font:13px Roboto,Arial,sans-serif} .nH{display:block} .gb_x{padding:8px;background:#f6f8fc}
.zA{display:flex;gap:12px;padding:6px 12px;border-bottom:1px solid #eee;cursor:pointer}
/* aggressive host-page CSS, like a real page: tries to restyle everything */
button{background:lime !important} *{letter-spacing:5px}
</style></head><body>
<div class="gb_x" role="banner">Gmail <input aria-label="Search mail"></div>
<div role="navigation" aria-label="Side panel"><a href="#inbox">Inbox</a></div>
<div role="main" class="nH bkK" id="main"></div>
<div role="dialog" aria-label="New Message - Compose" class="nH Hd"><div contenteditable="true" role="textbox" aria-label="Message Body" class="Am Al editable LW-avf">Draft: please send the report</div></div>
<script>
const EMAILS=${emails};
const main=document.getElementById('main');
function el(html){const t=document.createElement('template');t.innerHTML=html.trim();return t.content.firstChild;}
function list(){
  main.replaceChildren(el('<div class="nH"><h2 class="bzn" style="display:none">Inbox</h2><table role="grid" class="F cf zt"><tbody>'+
    Object.values(EMAILS).map(e=>'<tr class="zA yO" role="row"><td><span class="yP" email="'+e.email+'" name="'+e.name+'">'+e.name+'</span></td><td><span class="bog">'+e.subject+'</span></td><td><a href="#inbox/'+e.id+'">open</a></td></tr>').join('')+
    '</tbody></table></div>'));
}
function thread(id){
  const e=EMAILS[id]; if(!e){list();return;}
  main.replaceChildren(el('<div class="nH a98 iY"><div class="ha"><h2 class="hP" tabindex="-1" data-thread-perm-id="thread-f:'+id+'" data-legacy-thread-id="'+id+'">'+e.subject+'</h2></div>'+
   '<div class="h7"><div class="adn ads" data-message-id="#msg-f:older-'+id+'"><div class="gs"><div class="gE iv gt"><h3 class="iw"><span class="gD" email="old@example.org" name="Old Sender" data-hovercard-id="old@example.org">Old Sender</span></h3></div><div class="ii gt"><div class="a3s aiL"><div dir="ltr">An earlier message in this conversation.</div></div></div></div></div>'+
   '<div class="adn ads" data-message-id="#msg-f:'+id+'" data-legacy-message-id="'+id+'"><div class="gs"><div class="gE iv gt"><table class="cf gJ"><tbody><tr class="acZ"><td class="gF gK"><table class="cf ix"><tbody><tr><td class="gH"><div class="gK"><h3 class="iw"><span class="gD" email="'+e.email+'" name="'+e.name+'" data-hovercard-id="'+e.email+'" data-hovercard-owner-id="9">'+e.name+'</span></h3></div></td></tr></tbody></table></td></tr></tbody></table></div>'+
   '<div class="ii gt"><div id=":1x" class="a3s aiL ">'+e.html+'</div></div></div></div></div></div>'));
}
function route(){const m=location.hash.match(/#inbox\\/(\\w+)/); m?thread(m[1]):list();}
window.addEventListener('hashchange',route); route();
</script></body></html>`;
}

export function outlookPage() {
  const emails = JSON.stringify(Object.fromEntries(Object.values(EMAILS).map((e) => [e.id, e])));
  return `<!doctype html><html lang="en"><head><meta charset="utf-8"><title>Mail - Outlook</title>
<style>body{margin:0;font:14px 'Segoe UI',sans-serif} button{background:lime !important}</style></head><body>
<div role="banner">Outlook <input aria-label="Search"></div>
<div id="app"><div role="navigation" aria-label="Folder pane"><div role="tree"><a href="#">Inbox</a></div></div>
<div role="main" id="main"></div></div>
<script>
const EMAILS=${emails};
const main=document.getElementById('main');
function route(){
  const m=location.pathname.match(/\\/inbox\\/id\\/(\\w+)/);
  const e=m&&EMAILS[m[1]];
  if(!e){main.innerHTML='<div role="listbox" aria-label="Message list">'+Object.values(EMAILS).map(x=>'<div role="option" aria-label="'+x.name+' '+x.subject+'"><a href="/mail/0/inbox/id/'+x.id+'">'+x.subject+'</a></div>').join('')+'</div>';return;}
  main.innerHTML='<div id="ConversationReadingPaneContainer" aria-label="Reading pane"><div class="aVla"><div class="JdFsz" role="heading" aria-level="2" id="subj">'+e.subject+'</div>'+
  '<div class="ms-FocusZone" role="group" aria-label="From: '+e.name+'"><div class="lDdSm"><span class="OZZZK gy2aJ"><button class="ms-Persona" type="button" aria-label="'+e.name+'" title="'+e.name+' &lt;'+e.email+'&gt;"><span>'+e.name+'</span></button></span></div></div>'+
  '<div id="UniqueMessageBody_1" class="XbIp4 jmmB7 GNqVo allowTextSelection" role="document" aria-label="Message body"><div class="rps_9f3a"><div>'+e.html.replace(/href="([^"]+)"/g,(_,u)=>'href="https://nam04.safelinks.protection.outlook.com/?url='+encodeURIComponent(u)+'&amp;data=05%7C01"')+'</div></div></div></div></div>';
}
route();
</script></body></html>`;
}

export const rnicrosoftPage = `<!doctype html><html><head><title>Sign in to your account</title></head><body><h1>Microsoft account</h1><form><input name="email"><input type="password" name="pw"><button>Sign in</button></form><a href="http://rnicrosoft.com/login/help">Help</a></body></html>`;
