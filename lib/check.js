'use strict';
// "CHECK IT YOURSELF": the page a visitor may open from a person's published page (host/@name/check, name.host/check) to have their OWN browser check that what the host shows
// is what the person signed, and the files that page runs.
//
// WHY A PAGE OF ITS OWN. The person's page (lib/page.js) allows no script, because every name on a host without wildcard names shares the host's origin and a person's words must never
// be able to run. A check needs code, so it is a separate answer with its own policy: scripts only from this host's own fixed files, requests only to this host, nothing from outside.
// Nothing a person wrote is ever put in this HTML (the only variable part is the name, which the host has already judged to be a name; the glue reads the signed data with textContent), the
// pieces of a person are served as images with no sniffing, so they cannot be loaded as a script, and the files below are fixed bytes read from disk once.
//
// THE FILES are the ones the host itself judges with, served byte for byte (tests/check.test.js compares them with the disk): the vendored identity, post-quantum, manifest, profile, badge
// and hash code, lib/statement.js (made loadable in a browser by a wrapper that changes nothing inside) and the one new file, lib/check-client.js, which is the glue.
//
// WHAT THE CHECK CAN AND CANNOT TELL A VISITOR is written on the page (LIMITS below), because it is the part most likely to be taken for more than it is: the checker comes from the same
// host, so it cannot protect against a host that lies on purpose; it shows an identity signed this, not that the identity is the person; and it cannot tell the newest version from an older one.
//
// What this file must NOT be used for: serving anything that holds a person's words, or adding a file to FILES that has not been read in full (the page runs every one of them).
const fs = require('node:fs'), path = require('node:path'), zlib = require('node:zlib'), nodeCrypto = require('node:crypto');
const { HELLO_KEYS } = require('./publish.js');

// [served name, file]: in the order they must be loaded (keo-pq.js needs keo-did.js and keo-pqsig.js; the manifest needs the three before it; statement.js needs keo-did.js and keo-pq.js)
const LOAD = [
  ['keo-did.js', '../vendor/keo-did.js'], ['keo-pqsig.js', '../vendor/keo-pqsig.js'], ['keo-pq.js', '../vendor/keo-pq.js'], ['keo-sha256.js', '../vendor/keo-sha256.js'],
  ['keo-profile.js', '../vendor/keo-profile.js'], ['keo-badges.js', '../vendor/keo-badges.js'], ['keo-manifest.js', '../vendor/keo-manifest.js'], ['statement.js', './statement.js']
];
const GLUE = ['check.js', './check-client.js'];
const FILES = new Map();
for (const [served, rel] of LOAD.concat([GLUE])) {
  const raw = fs.readFileSync(path.join(__dirname, rel));
  FILES.set(served, { raw, gz: zlib.gzipSync(raw), etag: '"' + nodeCrypto.createHash('sha256').update(raw).digest('hex').slice(0, 32) + '"' });
}

// What the page is served with: nothing from outside, scripts only from this host's own address, requests only to it. No sandbox (a sandboxed page has no address of its own to fetch from).
const CSP = "default-src 'none'; script-src 'self'; connect-src 'self'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'";

const esc = (s) => String(s).replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));

// The same palette as the person's page: green for what is done and good (the button, a check that passes), pink for the product's accent (links, the files, numbers, focus), and the semantic
// colours for what a check found (red for a failure, amber for "could not tell"). Pink is never used for a state. The button is the product's green with white text, a shade darker than #2f9e5b
// because that one is 3.4 to 1 against white and this is 5.4 to 1. Everything drawn is CSS: the page may hold no picture and no svg (its policy allows none, and the browser test counts them).
const STYLE = `
*{box-sizing:border-box}
html{-webkit-text-size-adjust:100%}
body{margin:0;background:radial-gradient(560px 280px at 0 0,rgba(232,73,126,.10),transparent 70%) no-repeat,radial-gradient(560px 280px at 100% 0,rgba(47,158,91,.10),transparent 70%) no-repeat,#faf8fc;color:#2a2438;font:15px/1.55 "Atkinson Hyperlegible",system-ui,-apple-system,"Segoe UI",Roboto,Helvetica,Arial,sans-serif}
main{max-width:720px;margin:0 auto;padding:28px 20px 64px}
a{color:#a8003f}
a:focus-visible,button:focus-visible,input:focus-visible{outline:2px solid #cc0057;outline-offset:2px}
::selection{background:#fbd5e5}
.back{display:inline-flex;align-items:center;max-width:100%;padding:6px 14px;border:1px solid #ece8f2;border-radius:999px;background:#fff;font-size:13px;font-weight:700;text-decoration:none;overflow-wrap:anywhere}
.back:hover{background:#fdebf3;border-color:#f6c9db}
h1{margin:24px 0 10px;font-size:34px;line-height:40px;letter-spacing:-.02em}
h1::after{content:"";display:block;width:72px;height:5px;margin-top:14px;border-radius:3px;background:linear-gradient(90deg,#e8497e 50%,#2f9e5b 50%)}
h2{margin:0 0 8px;font-size:17px;line-height:24px}
h3{margin:20px 0 8px;font-size:12px;line-height:16px;letter-spacing:.07em;text-transform:uppercase;color:#6f6888;font-weight:700}
.lead{margin:0 0 22px;max-width:62ch;font-size:16px;color:#5b5470;overflow-wrap:anywhere}
.lead strong{color:#2a2438}
.box{background:#fff;border:1px solid #ece8f2;border-radius:18px;padding:20px 22px;margin:16px 0;box-shadow:0 1px 2px rgba(42,36,56,.04),0 12px 28px -18px rgba(42,36,56,.25)}
.how ul{counter-reset:step;list-style:none;margin:12px 0 0;padding:0}
.how li{counter-increment:step;position:relative;margin:10px 0;padding-left:38px}
.how li::before{content:counter(step);position:absolute;left:0;top:0;width:26px;height:26px;border-radius:50%;background:#fdebf3;color:#a8003f;font-size:13px;font-weight:700;line-height:26px;text-align:center}
.files{margin:16px 0 0;padding-top:14px;border-top:1px dashed #e4dfee;font-size:13px;color:#5b5470}
.files a{display:inline-block;margin:3px 2px 3px 0;padding:2px 10px;border-radius:9px;background:#fdebf3;color:#a8003f;font:12px/20px ui-monospace,Menlo,Consolas,monospace;text-decoration:none;white-space:nowrap}
.files a:hover{background:#fbdce9}
label{display:block;margin:0 0 8px;font-weight:700;font-size:15px}
input[type=text]{width:100%;padding:11px 14px;border:1px solid #d6d0e2;border-radius:12px;font:13px/1.4 ui-monospace,Menlo,Consolas,monospace;background:#fdfcfe;color:#2a2438;transition:border-color .15s,box-shadow .15s}
input[type=text]::placeholder{color:#6f6888}
input[type=text]:focus{border-color:#cc0057;box-shadow:0 0 0 4px rgba(232,73,126,.16)}
.hint{margin:8px 0 0;font-size:13px;color:#6f6888}
button{margin:18px 0 0;padding:12px 28px;border:0;border-radius:12px;background:#23794a;color:#fff;font-family:inherit;font-weight:700;font-size:15px;line-height:1.2;cursor:pointer;box-shadow:0 8px 18px -10px rgba(35,121,74,.8);transition:background .15s,transform .05s}
button:hover:not(:disabled){background:#1c633c}
button:active:not(:disabled){transform:translateY(1px)}
button:disabled{background:#6f6888;box-shadow:none;cursor:default}
button:disabled::before{content:"";display:inline-block;width:12px;height:12px;margin-right:9px;border:2px solid rgba(255,255,255,.4);border-top-color:#fff;border-radius:50%;vertical-align:-2px;animation:spin .8s linear infinite}
@keyframes spin{to{transform:rotate(360deg)}}
#keo-result{--c:#a35a00;margin:20px 0;background:#fff;border:1px solid #ece8f2;border-radius:18px;padding:22px 22px 18px;box-shadow:inset 0 5px 0 var(--c),0 12px 28px -18px rgba(42,36,56,.25)}
#keo-result[data-state=verified]{--c:#1f7a45}
#keo-result[data-state=failed]{--c:#b3261e}
#keo-verdict{display:flex;align-items:center;gap:14px;margin:0;font-size:21px;line-height:28px;color:var(--c)}
#keo-verdict::before{content:"!";flex:none;width:38px;height:38px;border-radius:50%;background:var(--c);color:#fff;font-size:20px;font-weight:700;line-height:38px;text-align:center}
#keo-result[data-state=verified] #keo-verdict::before{content:"✓"}
#keo-result[data-state=failed] #keo-verdict::before{content:"✕"}
#keo-result[data-state=running] #keo-verdict::before{content:"";background:none;border:4px solid #f0dfc0;border-top-color:var(--c);animation:spin .9s linear infinite}
#keo-verdict-text{margin:10px 0 0 52px;overflow-wrap:anywhere}
ol{list-style:none;margin:18px 0 0;padding:14px 0 0;border-top:1px solid #f0edf5}
ol li{position:relative;margin:0;padding:7px 0 7px 38px;overflow-wrap:anywhere}
ol li::before{position:absolute;left:0;top:7px;width:24px;height:24px;border-radius:50%;font-size:13px;font-weight:700;line-height:24px;text-align:center}
ol li[data-ok=pending]{color:#6f6888}
ol li[data-ok=pending]::before{content:"";border:2px solid #d9d4e4;line-height:20px}
ol li[data-ok=skipped]{color:#6f6888}
ol li[data-ok=skipped]::before{content:"–";background:#efecf4;color:#6f6888}
ol li[data-ok=ok]::before{content:"✓";background:#1f7a45;color:#fff}
ol li[data-ok=fail]{color:#b3261e}
ol li[data-ok=fail]::before{content:"✕";background:#b3261e;color:#fff}
.why{display:block;font-size:13px}
ol li[hidden]{display:none}
code{font:12px/1.55 ui-monospace,Menlo,Consolas,monospace;overflow-wrap:anywhere;word-break:break-all;user-select:all}
#keo-details{margin-top:18px;padding-top:2px;border-top:1px solid #f0edf5}
#keo-details p{margin:0}
#keo-did{display:block;padding:11px 14px;background:#f9f6fd;border:1px solid #e8e0f4;border-radius:12px}
#keo-details #keo-meta{display:inline-block;margin:12px 0 0;padding:3px 13px;border-radius:13px;background:#fdebf3;color:#a8003f;font-size:13px;font-weight:700}
#keo-meta:empty{display:none}
#keo-signed{list-style:none;margin:0;padding:0;border:1px solid #ece8f2;border-radius:12px;overflow:hidden}
#keo-signed li{display:flex;gap:12px;margin:0;padding:9px 14px;border-top:1px solid #f0edf5}
#keo-signed li:first-child{border-top:0}
#keo-signed .k{flex:none;width:110px;color:#6f6888;font-size:13px;font-weight:700}
#keo-signed .v{white-space:pre-line;overflow-wrap:anywhere}
.limits{background:#f9f6fd;border-color:#e8e0f4;box-shadow:none}
.limits h2::before{content:"i";display:inline-block;width:24px;height:24px;margin-right:10px;border-radius:50%;background:#cc0057;color:#fff;font:italic 700 14px/24px Georgia,"Times New Roman",serif;text-align:center;vertical-align:1px}
.limits ul{list-style:none;margin:10px 0 0;padding:0}
.limits li{position:relative;margin:10px 0;padding-left:22px}
.limits li::before{content:"";position:absolute;left:6px;top:.62em;width:7px;height:7px;border-radius:50%;background:#e8497e}
@media (max-width:520px){
main{padding:18px 14px 48px}
h1{font-size:28px;line-height:34px}
.box{padding:16px 16px}
#keo-result{padding:20px 16px 14px}
#keo-verdict-text{margin-left:0}
#keo-signed li{flex-direction:column;gap:0}
#keo-signed .k{width:auto}
button{width:100%}
}
@media (prefers-reduced-motion:reduce){
button:disabled::before,#keo-result[data-state=running] #keo-verdict::before{animation:none}
}
`.replace(/\n\s*/g, '\n').trim();

// The words of what a check cannot show. Short, and said on the page BEFORE the person presses anything.
const LIMITS = [
  'It cannot protect you from a host that is lying on purpose. This check, and the files it runs, come from the same host. It does catch a page that was changed, a signature that does not match, a picture that was swapped, or a host whose own answers disagree.',
  'It shows which identity signed, not who that is. To know that it is the person you mean, you need their identity from somewhere other than this host: type it in the box above and the check compares it for you.',
  'It does not compare the page the host drew with the data that was signed. That data is listed for you to read against the page.',
  'It cannot tell whether this is the newest version. A host could show an older signed page. The version and the date it was signed are shown so you can judge.',
  'It cannot know whether the person took away the device that signed after this page was signed, which only the host learns about.'
];

// o: { name, host, base ('' on name.host, '/@name' on the host's own address) }. Nothing but the name varies, and it is escaped.
function html(o) {
  const name = esc(o.name), base = o.base || '', at = esc(o.name + '@' + o.host);
  const back = base || '/';
  const list = LOAD.concat([GLUE]).map((f) => '<a href="/check/' + f[0] + '" rel="noopener" target="_blank">' + f[0] + '</a>').join(' ');
  const step = (id, text) => '<li data-step="' + id + '" data-ok="pending">' + text + '<span class="why"></span></li>';
  return '<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="referrer" content="no-referrer"><meta name="color-scheme" content="light">' +
    '<title>Check it yourself · ' + at + '</title><style>' + STYLE + '</style></head><body>' +
    '<main id="keo-check" data-name="' + name + '" data-base="' + esc(base) + '" data-load="' + LOAD.map((f) => f[0]).join(' ') + '" data-hello="' + HELLO_KEYS.join(' ') + '">' +
    '<a class="back" href="' + esc(back) + '">← ' + at + '</a>' +
    '<h1>Check this page yourself</h1>' +
    '<p class="lead">The page for <strong>' + at + '</strong> was drawn by the host. This lets your own browser check the signature on the data the page is drawn from, and lists that data so you can compare it with the page, instead of taking the host\'s word for it.</p>' +
    '<div class="box how"><h2>What the button does</h2><ul>' +
    '<li>It <strong>runs code in your browser</strong>: ' + (LOAD.length + 1) + ' small files from this host, listed below. They are only fetched when you press the button.</li>' +
    '<li>It fetches the signed data and the pictures from this host and checks them on your device. It asks nobody else, sends nothing about you and keeps nothing.</li>' +
    '<li>It shows the result and the data that was signed, as plain text.</li></ul>' +
    '<p class="files">The files: ' + list + '</p></div>' +
    '<div class="box action"><label for="keo-known">An identity you were given for this person (optional)</label>' +
    '<input id="keo-known" type="text" spellcheck="false" autocomplete="off" autocapitalize="off" placeholder="did:keo:…">' +
    '<p class="hint">If you got their identity from them or a friend, paste it here and the check compares.</p>' +
    '<button id="keo-run" type="button">Run the check</button>' +
    '<noscript><p class="hint">This check needs scripts, which your browser has switched off.</p></noscript></div>' +
    '<section id="keo-result" data-state="running" hidden aria-live="polite"><h2 id="keo-verdict"></h2><p id="keo-verdict-text"></p><ol>' +
    step('data', 'Got the signed data from the host') +
    step('signature', 'The signature, the device that made it, and the identity\'s history all check out') +
    step('meaning', 'It is a publication for this name on this host, and the manifest is that identity\'s and follows the rules') +
    step('pieces', 'The pictures are the ones the signed list names') +
    step('host', 'The identity the host shows for this name is the one that signed') +
    '<li data-step="known" data-ok="pending" hidden>It is the identity you gave<span class="why"></span></li>' +
    '</ol><div id="keo-details" hidden><h3>Signed by</h3><p><code id="keo-did"></code></p><p id="keo-meta"></p>' +
    '<h3>The data that was signed</h3><ul id="keo-signed"></ul></div></section>' +
    '<div class="box limits"><h2>What this cannot tell you</h2><ul>' + LIMITS.map((l) => '<li>' + esc(l) + '</li>').join('') + '</ul></div>' +
    '<script src="/check/check.js"></script></main></body></html>';
}

// -> { status, headers, body } for GET /check/<file>, or null when it is not one of the files. `acceptEncoding` and `ifNoneMatch` are the request's header values.
function file(served, acceptEncoding, ifNoneMatch) {
  const f = FILES.get(served);
  if (!f) return null;
  const headers = { 'Content-Type': 'text/javascript; charset=utf-8', 'X-Content-Type-Options': 'nosniff', 'Cache-Control': 'no-cache', 'Vary': 'Accept-Encoding', 'ETag': f.etag };
  if (String(ifNoneMatch || '') === f.etag) return { status: 304, headers, body: Buffer.alloc(0) };
  const gz = /\bgzip\b/.test(String(acceptEncoding || ''));
  if (gz) headers['Content-Encoding'] = 'gzip';
  const body = gz ? f.gz : f.raw;
  headers['Content-Length'] = body.length;
  return { status: 200, headers, body };
}

module.exports = { html, file, CSP, STYLE, LIMITS, FILES, LOAD: LOAD.map((f) => f[0]), GLUE: GLUE[0] };
