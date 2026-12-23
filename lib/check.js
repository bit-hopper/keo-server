'use strict';
// "CHECK IT YOURSELF": the page a visitor may open from a person's published page (host/@name/check, name.host/check) to have their OWN browser check that what the host shows
// is what the person signed, and the files that page runs.
//
// WHY A PAGE OF ITS OWN. The person's page (lib/page.js) allows no script, because every name on a host without wildcard names shares the host's origin and a person's words must never
// be able to run. A check needs code, so it is a separate answer with its own policy: scripts only from this host's own fixed files, requests only to this host, nothing from outside.
// Nothing a person wrote is ever put in this HTML (the only variable part is the name, which the host has already judged to be a name; the glue reads the signed words with textContent), the
// pieces of a person are served as images with no sniffing, so they cannot be loaded as a script, and the files below are fixed bytes read from disk once.
//
// THE FILES are the ones the host itself judges with, served byte for byte (tests/check.test.js compares them with the disk): the vendored identity, post-quantum, manifest, profile, badge
// and hash code, lib/statement.js (made loadable in a browser by a wrapper that changes nothing inside) and the one new file, lib/check-client.js, which is the glue.
//
// WHAT THE CHECK CAN AND CANNOT TELL A VISITOR is written on the page (LIMITS below), because it is the part most likely to be taken for more than it is: the checker comes from the same
// host, so it cannot protect against a host that lies on purpose; it shows an identity signed this, not that the identity is the person; and it cannot tell the newest number from an older one.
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

// The same palette as the person's page. The button is the product's green with white text, a shade darker than #2f9e5b because that one is 3.4 to 1 against white and this is 5.4 to 1.
const STYLE = `
*{box-sizing:border-box}
html{-webkit-text-size-adjust:100%}
body{margin:0;background:#faf8fc;color:#2a2438;font:15px/1.5 "Atkinson Hyperlegible",system-ui,-apple-system,"Segoe UI",Roboto,Helvetica,Arial,sans-serif}
main{max-width:760px;margin:0 auto;padding:24px}
a{color:#a8003f}
a:focus-visible,button:focus-visible,input:focus-visible{outline:2px solid #cc0057;outline-offset:2px}
.back{font-size:13px}
h1{margin:12px 0 6px;font-size:26px;line-height:34px}
h2{margin:0 0 8px;font-size:17px;line-height:24px}
h3{margin:18px 0 6px;font-size:14px;color:#6f6888;font-weight:700}
.lead{margin:0 0 16px;color:#5b5470;overflow-wrap:anywhere}
.box{background:#fff;border:1px solid #e8e6ec;border-radius:14px;padding:14px 18px;margin:14px 0}
.box ul{margin:6px 0 0;padding-left:20px}
.box li{margin:4px 0}
.files{font-size:13px;color:#5b5470}
.files a{margin-right:6px;white-space:nowrap}
label{display:block;margin:16px 0 4px;font-weight:700;font-size:14px}
input[type=text]{width:100%;padding:9px 12px;border:1px solid #c9c4d6;border-radius:10px;font:13px/1.4 ui-monospace,Menlo,Consolas,monospace;background:#fff;color:#2a2438}
.hint{margin:4px 0 0;font-size:13px;color:#6f6888}
button{margin:18px 0 0;padding:11px 22px;border:0;border-radius:12px;background:#23794a;color:#fff;font-family:inherit;font-weight:700;font-size:15px;line-height:1.2;cursor:pointer}
button:disabled{background:#6f6888;cursor:default}
#keo-result{margin:22px 0 0;background:#fff;border:1px solid #e8e6ec;border-left-width:6px;border-radius:14px;padding:16px 18px}
#keo-result[data-state=verified]{border-left-color:#1f7a45}
#keo-result[data-state=failed]{border-left-color:#b3261e}
#keo-result[data-state=could-not],#keo-result[data-state=nothing],#keo-result[data-state=running]{border-left-color:#b86e00}
#keo-verdict{margin:0}
#keo-result[data-state=verified] #keo-verdict{color:#1f7a45}
#keo-result[data-state=failed] #keo-verdict{color:#b3261e}
#keo-result[data-state=could-not] #keo-verdict,#keo-result[data-state=nothing] #keo-verdict,#keo-result[data-state=running] #keo-verdict{color:#7a4b00}
#keo-verdict-text{margin:4px 0 0;overflow-wrap:anywhere}
ol{list-style:none;margin:14px 0 0;padding:0}
ol li{position:relative;margin:6px 0;padding-left:26px;overflow-wrap:anywhere}
ol li::before{position:absolute;left:0;top:0;width:20px;text-align:center;font-weight:700}
ol li[data-ok=pending]{color:#6f6888}
ol li[data-ok=pending]::before{content:"·"}
ol li[data-ok=skipped]{color:#6f6888}
ol li[data-ok=skipped]::before{content:"–"}
ol li[data-ok=ok]::before{content:"✓";color:#1f7a45}
ol li[data-ok=fail]{color:#b3261e}
ol li[data-ok=fail]::before{content:"✗";color:#b3261e}
.why{display:block;font-size:13px}
ol li[hidden]{display:none}
code{font:12px/1.5 ui-monospace,Menlo,Consolas,monospace;overflow-wrap:anywhere;word-break:break-all;user-select:all}
#keo-meta{margin:6px 0 0;color:#5b5470}
#keo-signed{list-style:none;margin:0;padding:0}
#keo-signed li{display:flex;gap:10px;padding:4px 0;border-top:1px solid #f0edf5}
#keo-signed .k{flex:none;width:110px;color:#6f6888;font-size:13px}
#keo-signed .v{white-space:pre-line;overflow-wrap:anywhere}
.limits li{margin:6px 0}
@media (max-width:520px){main{padding:14px}#keo-signed li{flex-direction:column;gap:0}#keo-signed .k{width:auto}}
`.replace(/\n\s*/g, '\n').trim();

// The words of what a check cannot show. Short, and said on the page BEFORE the person presses anything.
const LIMITS = [
  'It cannot protect you from a host that is lying on purpose. This check, and the files it runs, come from the same host. It does catch a page that was changed, a signature that does not match, a picture that was swapped, or a host whose own answers disagree.',
  'It shows which identity signed, not who that is. To know that it is the person you mean, you need their identity from somewhere other than this host: type it in the box above and the check compares it for you.',
  'It does not compare the page the host drew with the signed words. The signed words are listed for you to read against the page.',
  'It cannot tell whether this is the newest version. A host could show an older signed page. The number and the date it was signed are shown so you can judge.',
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
    '<p class="lead">The page for <strong>' + at + '</strong> was drawn by the host. This lets your own browser check the signature on the data the page is drawn from, and shows you the signed words to compare with the page, instead of taking the host\'s word for it.</p>' +
    '<div class="box"><h2>What the button does</h2><ul>' +
    '<li>It <strong>runs code in your browser</strong>: ' + (LOAD.length + 1) + ' small files from this host, listed below. They are only fetched when you press the button.</li>' +
    '<li>It fetches the signed data and the pictures from this host and checks them on your device. It asks nobody else, sends nothing about you and keeps nothing.</li>' +
    '<li>It shows the result and the words that were signed, as plain text.</li></ul>' +
    '<p class="files">The files: ' + list + '</p></div>' +
    '<label for="keo-known">An identity you were given for this person (optional)</label>' +
    '<input id="keo-known" type="text" spellcheck="false" autocomplete="off" autocapitalize="off" placeholder="did:keo:…">' +
    '<p class="hint">If you got their identity from them or a friend, paste it here and the check compares.</p>' +
    '<button id="keo-run" type="button">Run the check</button>' +
    '<noscript><p class="hint">This check needs scripts, which your browser has switched off.</p></noscript>' +
    '<section id="keo-result" data-state="running" hidden aria-live="polite"><h2 id="keo-verdict"></h2><p id="keo-verdict-text"></p><ol>' +
    step('data', 'Got the signed data from the host') +
    step('signature', 'The signature, the device that made it, and the identity\'s history all check out') +
    step('meaning', 'It is a publication for this name on this host, and the manifest is that identity\'s and follows the rules') +
    step('pieces', 'The pictures are the ones the signed list names') +
    step('host', 'The identity the host shows for this name is the one that signed') +
    '<li data-step="known" data-ok="pending" hidden>It is the identity you gave<span class="why"></span></li>' +
    '</ol><div id="keo-details" hidden><h3>Signed by</h3><p><code id="keo-did"></code></p><p id="keo-meta"></p>' +
    '<h3>The words that were signed</h3><ul id="keo-signed"></ul></div></section>' +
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
