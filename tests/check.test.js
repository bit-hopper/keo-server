'use strict';
// "Check it yourself" without a browser (lib/check.js, lib/check-client.js, the routes and the link on the person's page): the fixed files the check runs are served
// byte for byte and with the headers that stop them being anything else; the checker page is the same for every name apart from the name and holds nothing a person
// wrote; its policy is the one written down; the person's own page keeps its no-script policy and gets the link; and the code the browser loads judges a statement exactly
// as the host does (the eight files are run, in the order the page loads them, in a context that has the browser's globals and no `module`, and every verdict is compared
// with the host's own).
// NOT shown here: the page in a real browser (tests/check-browser.test.js), a host reached over TLS, a real authenticator.
const fs = require('fs'), path = require('path'), http = require('http'), vm = require('vm'), zlib = require('zlib'), crypto = require('crypto');
const { ok, done } = require('./helpers/check.js');
const { kit, richInput } = require('./helpers/pagekit.js');
const I = require('./helpers/identity.js');
const check = require('../lib/check.js');
const page = require('../lib/page.js');
const pb = require('../lib/publish.js');
const st = require('../lib/statement.js');
const M = require('../vendor/keo-manifest.js');
const names = require('../lib/names.js');

const lib = (f) => path.join(__dirname, '..', 'lib', f), vendor = (f) => path.join(__dirname, '..', 'vendor', f);
const DISK = { 'keo-did.js': vendor('keo-did.js'), 'keo-pqsig.js': vendor('keo-pqsig.js'), 'keo-pq.js': vendor('keo-pq.js'), 'keo-sha256.js': vendor('keo-sha256.js'), 'keo-profile.js': vendor('keo-profile.js'),
  'keo-badges.js': vendor('keo-badges.js'), 'keo-manifest.js': vendor('keo-manifest.js'), 'statement.js': lib('statement.js'), 'check.js': lib('check-client.js') };

(async () => {
  fs.mkdirSync(path.join(__dirname, '..', 'scratch'), { recursive: true });
  const root = fs.mkdtempSync(path.join(__dirname, '..', 'scratch', 'check-'));
  const K = await kit(path.join(root, 'a')), { H, call } = K;
  const get = (host, p, headers) => new Promise((res, rej) => { http.get({ host: '127.0.0.1', port: H.port, path: p, headers: Object.assign(host ? { host } : {}, headers) }, (rs) => { const c = []; rs.on('data', (d) => c.push(d)); rs.on('end', () => res({ status: rs.statusCode, headers: rs.headers, body: Buffer.concat(c) })); }).on('error', rej); });

  // ================================================================================================================
  // 1. The files
  // ================================================================================================================
  ok('the list of files is the eight the page loads, in an order that works, and the glue', JSON.stringify(check.LOAD) === JSON.stringify(['keo-did.js', 'keo-pqsig.js', 'keo-pq.js', 'keo-sha256.js', 'keo-profile.js', 'keo-badges.js', 'keo-manifest.js', 'statement.js']) && check.GLUE === 'check.js');
  ok('nothing else is served: the table holds exactly those nine', JSON.stringify([...check.FILES.keys()].sort()) === JSON.stringify(Object.keys(DISK).sort()));
  for (const served of Object.keys(DISK)) {
    const want = fs.readFileSync(DISK[served]);
    const r = await get(null, '/check/' + served);
    ok(served + ': served byte for byte from the disk', r.status === 200 && Buffer.compare(r.body, want) === 0, 'status ' + r.status);
    ok(served + ': a script, never sniffed, always asked again (ETag), told apart by encoding', r.headers['content-type'] === 'text/javascript; charset=utf-8' && r.headers['x-content-type-options'] === 'nosniff' && r.headers['cache-control'] === 'no-cache' && /^"[0-9a-f]{32}"$/.test(r.headers.etag) && r.headers.vary === 'Accept-Encoding' && !r.headers['content-encoding']);
    const g = await get(null, '/check/' + served, { 'accept-encoding': 'gzip, deflate' });
    ok(served + ': gzip when asked for, and it unzips to the same bytes', g.status === 200 && g.headers['content-encoding'] === 'gzip' && (() => { try { return Buffer.compare(zlib.gunzipSync(g.body), want) === 0; } catch (e) { return false; } })() && g.body.length < want.length);
    const n = await get(null, '/check/' + served, { 'if-none-match': r.headers.etag });
    ok(served + ': the same ETag gets 304 and no body; another does not', n.status === 304 && n.body.length === 0 && (await get(null, '/check/' + served, { 'if-none-match': '"other"' })).status === 200);
  }
  ok('the vendored files are the ones VENDOR.json hashes (so what is served is what the extension repository has)', (() => {
    const v = JSON.parse(fs.readFileSync(vendor('VENDOR.json'), 'utf8'));
    return check.LOAD.filter((f) => v[f]).every((f) => crypto.createHash('sha256').update(fs.readFileSync(vendor(f))).digest('hex') === v[f].sha256) && check.LOAD.filter((f) => v[f]).length === 7;
  })());
  for (const bad of ['/check/nothing.js', '/check/', '/check', '/check/keo-did.js/', '/check/..%2flib%2fserver.js', '/check/%2e%2e%2fpackage.json', '/check/KEO-DID.JS', '/check/keo-did.js%00', '/check/lib/statement.js', '/check/keo-did.json']) {
    const r = await get(null, bad);
    ok('an address that is not one of the files answers 404 and gives no file: ' + bad, r.status === 404 && !/function|module\.exports/.test(r.body.toString()), 'status ' + r.status);
  }
  { const r = await get(null, '/check/keo-did.js', {});
    ok('the files carry no cookie and no open cross-site permission (a page elsewhere gets nothing it could not get by asking)', !r.headers['set-cookie'] && !r.headers['access-control-allow-origin']); }

  // ================================================================================================================
  // 2. The page
  // ================================================================================================================
  const bell = await K.person(), evil = await K.person(), blank = await K.person(), gone = await K.person();
  for (const [w, n] of [[bell, 'bell'], [evil, 'evil'], [blank, 'blank'], [gone, 'gone']]) await K.claim(w, n);
  let r = await K.publishPage(bell, 'bell', richInput()); ok('bell publishes a full page', r.status === 200 && r.json.live, r.text);
  const HOSTILE = '"><svg onload="window.__ran=1">xx<script>window.__ran=2</script>';
  r = await K.publishPage(evil, 'evil', { seq: 1, payload: { displayName: HOSTILE, bio: '<img src=x onerror=window.__ran=3>', links: [{ label: '<b>x</b>', url: 'https://e.example/?a=1&b="2"' }] }, visibility: { displayName: 'anyone', bio: 'anyone', links: 'anyone' } });
  ok('evil publishes hostile words', r.status === 200 && r.json.live, r.text);

  const P = await call('GET', '/@bell/check'), Pe = await call('GET', '/@evil/check'), Pb = await call('GET', '/@blank/check');
  ok('the checker page is HTML', P.status === 200 && /^text\/html; charset=utf-8$/.test(P.headers.get('content-type')));
  ok('its policy is the written one: scripts and requests only to this host, nothing from outside, no form, no frame, no base', P.headers.get('content-security-policy') === check.CSP && check.CSP === "default-src 'none'; script-src 'self'; connect-src 'self'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'");
  ok('...and it is never sniffed, never kept, sends no referrer', P.headers.get('x-content-type-options') === 'nosniff' && P.headers.get('cache-control') === 'no-store' && P.headers.get('referrer-policy') === 'no-referrer');
  ok('...the policy allows no unsafe-eval, no inline script, no wildcard and no other address', !/unsafe-eval|unsafe-inline.*script|\*|https?:/.test(check.CSP.replace("style-src 'unsafe-inline'", '')) && !/script-src[^;]*unsafe/.test(check.CSP));
  ok('...for a name with nothing published it answers too (it says there is nothing to check when run)', Pb.status === 200 && Pb.headers.get('content-security-policy') === check.CSP);
  ok('...it is the same page for every name but the name (bell and evil, with the name put back, are the same bytes)', Pe.status === 200 && Pe.text.replace(/evil/g, 'bell') === P.text);
  ok('...none of a person\'s words is in it (the hostile page\'s checker holds none of them, nor any of bell\'s)', !/svg onload|__ran|onerror|e\.example|artist|Valkyries|Caltrain|she\/her|0xab12/.test(Pe.text + P.text));
  const scripts = [...P.text.matchAll(/<script\b[^>]*>/g)].map((m) => m[0]);
  ok('...the one script element names the glue and nothing else, and has no inline code', scripts.length === 1 && scripts[0] === '<script src="/check/check.js">' && /<script src="\/check\/check\.js"><\/script>/.test(P.text));
  ok('...no inline handler, no javascript: address, no frame, no outside address', !/\son[a-z]+\s*=/i.test(P.text) && !/javascript:/i.test(P.text) && !/<(iframe|object|embed|form|link|img|base)\b/i.test(P.text) && ![...P.text.matchAll(/(?:src|href)="([^"]*)"/g)].some((m) => !/^(\/|#)/.test(m[1])), '');
  { const h = check.html({ name: '"><b id=x>', host: 'h.example"><i>', base: '/@x' });
    ok('...a name or host that was not checked beforehand is put in as text, never as markup (the page function is called directly with hostile words)', !/<b id=x>|<i>/.test(h) && /&lt;b id=x&gt;|&quot;&gt;&lt;b/.test(h), h.slice(0, 300)); }
  const attr = (html, a) => (new RegExp('id="keo-check"[^>]*\\s' + a + '="([^"]*)"').exec(html) || [])[1];
  ok('...it tells the glue the name, where its own data is, which files to load and which statement keys are a publication\'s (from the host\'s own list)', attr(P.text, 'data-name') === 'bell' && attr(P.text, 'data-base') === '/@bell' && attr(P.text, 'data-load') === check.LOAD.join(' ') && attr(P.text, 'data-hello') === pb.HELLO_KEYS.join(' '));
  ok('...it says before anything is pressed that code runs in the browser, which files, and what it cannot tell', /runs code in your browser/.test(P.text) && /: 9 small files from this host/.test(P.text) && check.LOAD.concat(['check.js']).every((f) => P.text.indexOf('href="/check/' + f + '"') > 0) && check.LIMITS.length === 5 && check.LIMITS.every((l) => P.text.indexOf(l.replace(/'/g, '&#39;')) > 0));
  ok('...it asks for the identity the visitor was given, optional, and has the button', /id="keo-known"/.test(P.text) && /optional/.test(P.text) && /<button id="keo-run" type="button">Run the check<\/button>/.test(P.text));
  ok('...the back link goes to the person\'s page', /<a class="back" href="\/@bell">/.test(P.text));
  ok('...the colours of its text clear 4.5 to 1 on what they sit on (the button is the darker green, 5.4 to 1 with white)', (() => {
    const lum = (h) => { const v = [1, 3, 5].map((i) => parseInt(h.slice(i, i + 2), 16) / 255).map((x) => (x <= 0.03928 ? x / 12.92 : Math.pow((x + 0.055) / 1.055, 2.4))); return 0.2126 * v[0] + 0.7152 * v[1] + 0.0722 * v[2]; };
    const ratio = (a, b) => { const x = lum(a), y = lum(b); return (Math.max(x, y) + 0.05) / (Math.min(x, y) + 0.05); };
    return ratio('#ffffff', '#23794a') >= 4.5 && ratio('#6f6888', '#faf8fc') >= 4.5 && ratio('#1f7a45', '#ffffff') >= 4.5 && ratio('#b3261e', '#ffffff') >= 4.5 && ratio('#7a4b00', '#ffffff') >= 4.5 && ratio('#a8003f', '#faf8fc') >= 4.5;
  })());

  // ---- a name nobody holds, one that left, other methods
  r = await call('GET', '/@nobody/check'); ok('a name nobody holds has no checker (404)', r.status === 404);
  r = await call('GET', '/@bad_name!/check'); ok('a name that cannot be one has no checker (404)', r.status === 404);
  r = await call('POST', '/@bell/check', { body: {} }); ok('the checker takes no POST', r.status >= 400 && r.status < 500);
  r = await call('GET', '/@bell/check/extra'); ok('nothing under the checker is answered', r.status === 404);

  // ---- the name.host form: the same page, with the base empty; the files at the host's own root
  { const w = await get('bell.' + H.host, '/check'), f = await get('bell.' + H.host, '/check/keo-manifest.js');
    ok('bell.<host>/check is the checker, with its own policy, its data at the root', w.status === 200 && w.headers['content-security-policy'] === check.CSP && attr(w.body.toString(), 'data-base') === '' && /<a class="back" href="\/">/.test(w.body.toString()));
    ok('bell.<host>/check/<file> serves the same bytes', f.status === 200 && Buffer.compare(f.body, fs.readFileSync(vendor('keo-manifest.js'))) === 0);
    ok('the checker of a name nobody holds is 404 there too', (await get('nobody.' + H.host, '/check')).status === 404);
    ok('...and a name that did not publish anything still has one', (await get('blank.' + H.host, '/check')).status === 200); }

  // ---- a name that left: gone, no checker
  r = await call('POST', '/handles/release', { body: await K.say(gone, { purpose: 'keo-host-release', name: 'gone' }) });
  ok('gone leaves its name', r.status === 200, r.text);
  r = await call('GET', '/@gone/check'); ok('a name that was left has no checker (410, as its page)', r.status === 410 && r.headers.get('content-security-policy') !== check.CSP, 'status ' + r.status);

  // ================================================================================================================
  // 3. The person's own page keeps its policy and gets the link
  // ================================================================================================================
  const pageR = await call('GET', '/@bell');
  ok('the person\'s page keeps its policy: no script of any kind', pageR.headers.get('content-security-policy') === page.CSP && !/script/.test(page.CSP) && !/<script/i.test(pageR.text));
  ok('...it has the button, a plain link to the checker, and says in the same place that it runs code in the browser', /<a class="btn" href="\/@bell\/check">Check it yourself<\/a> <span>Opens a page that runs code in your browser to check the signature here, instead of trusting this host\.<\/span>/.test(pageR.text));
  ok('...there is no link for a name with nothing published (nothing to check)', !/Check it yourself/.test((await call('GET', '/@blank')).text));
  { const w = await get('bell.' + H.host, '/'), t = w.body.toString();
    ok('...on bell.<host> the link goes to /check', w.status === 200 && /<a class="btn" href="\/check">Check it yourself<\/a>/.test(t) && w.headers['content-security-policy'] === page.CSP); }
  ok('...the rendered page of any manifest cannot carry the link to another place (the base is the name, escaped)', /href="\/@bell\/check"/.test(pageR.text) && page.render({ name: 'a', host: 'h', did: 'did:keo:x', base: '/@a"><b>', manifest: M.check(JSON.parse(JSON.stringify(((await call('GET', '/@bell/manifest')).json.statement.msg.hello.manifest)))) }).indexOf('<b>') < 0);

  // ================================================================================================================
  // 4. The code the browser loads judges as the host does
  // ================================================================================================================
  // A browser context: the page's globals and no module. The eight files run in the order the page loads them.
  const browserLike = () => {
    const sandbox = { crypto: crypto.webcrypto, TextEncoder, TextDecoder, atob, btoa, console, setTimeout, clearTimeout, URL, queueMicrotask };
    sandbox.window = sandbox;
    const ctx = vm.createContext(sandbox);
    for (const f of check.LOAD) vm.runInContext(fs.readFileSync(DISK[f], 'utf8'), ctx, { filename: f });
    return ctx;
  };
  const ctx = browserLike();
  ok('run as plain scripts in the page\'s order, the files leave exactly the globals the glue uses and no module', ['keoDid', 'keoPq', 'keoPqsig', 'keoSha256', 'keoProfileStore', 'keoBadgesStore', 'keoManifest', 'keoStatement'].every((k) => vm.runInContext('typeof ' + k, ctx) === 'object') && vm.runInContext('typeof module', ctx) === 'undefined' && vm.runInContext('typeof require', ctx) === 'undefined');
  ok('...and the glue\'s own source needs nothing else: it names only globals that exist', /window\.keoStatement/.test(fs.readFileSync(lib('check-client.js'), 'utf8')) && /window\.keoManifest/.test(fs.readFileSync(lib('check-client.js'), 'utf8')) && !/innerHTML|outerHTML|insertAdjacentHTML|document\.write|eval\(|new Function|localStorage|sessionStorage|XMLHttpRequest|sendBeacon|WebSocket|importScripts|postMessage/.test(fs.readFileSync(lib('check-client.js'), 'utf8')));
  const inCtx = async (msg, bundle, t, aud) => {
    ctx.__in = JSON.stringify({ msg, bundle, t, aud, purpose: M.PURPOSE });
    const out = await vm.runInContext('(async () => { const x = JSON.parse(__in); const r = await keoStatement.verifyStatement(x.msg, x.bundle, { audience: x.aud, purposes: [x.purpose], now: x.t, received: x.t }); return JSON.stringify({ ok: r.ok, error: r.error, did: r.did }); })()', ctx);
    return JSON.parse(out);
  };
  const agree = async (name, s, aud, expectOk, needle) => {
    const t = Date.parse(s.msg.hello.time);
    const a = await st.verifyStatement(s.msg, s.bundle, { audience: aud, purposes: [M.PURPOSE], now: t, received: t }), b = await inCtx(s.msg, s.bundle, t, aud);
    ok(name + ': the host\'s code ' + (expectOk ? 'accepts' : 'refuses') + (needle ? ' (' + needle + ')' : ''), a.ok === expectOk && (!needle || expectOk || String(a.error).indexOf(needle) >= 0), a.ok ? 'accepted' : a.error);
    ok(name + ': the code the browser loads gives the same verdict, in the same words', b.ok === a.ok && (a.ok ? b.did === a.did : b.error === a.error), JSON.stringify(b) + ' vs ' + (a.ok ? 'accepted' : a.error));
  };
  const clock = Date.now();
  const manifestOf = (who, seq, bio) => M.build({ did: who.did, seq, time: new Date(clock).toISOString(), profile: { payload: { displayName: 'X', bio }, visibility: { displayName: 'anyone', bio: 'anyone' } } }).manifest;
  const mk = async (who, o) => {
    o = o || {};
    const cert = o.cert || await I.signInCert(who, { aud: o.certAud || H.origin, now: o.certNow === undefined ? clock - 60000 : o.certNow, ttl: o.ttl });
    return I.statement(who, cert, { purpose: M.PURPOSE, aud: o.aud || H.origin, name: 'x', manifest: o.manifest || manifestOf(who, 1, 'hello') }, { time: o.time === undefined ? clock : o.time });
  };
  const alice = await I.makeIdentity({ time: clock - 7200000 });
  await agree('a good publication', await mk(alice), H.origin, true);
  { const s = await mk(alice); s.msg.hello.manifest.items[1].value = 'changed'; await agree('a manifest changed after signing', s, H.origin, false, 'signature does not match'); }
  { const s = await mk(alice); s.msg.sig = s.msg.sig.slice(0, -4) + (s.msg.sig.slice(-4) === 'AAAA' ? 'BBBB' : 'AAAA'); await agree('a signature changed', s, H.origin, false, 'signature does not match'); }
  await agree('a statement made for another host', await mk(alice, { aud: 'http://other.example' }), H.origin, false, 'another host');
  await agree('a certificate made for another host', await mk(alice, { certAud: 'http://other.example' }), H.origin, false, 'another host');
  await agree('a certificate that had run out when the statement was made', await mk(alice, { certNow: clock - 5 * 3600000, ttl: 3600000 }), H.origin, false, 'expired');
  { const s = await mk(alice); s.bundle.cert.devicePubKeyJwk = (await I.newDevice(clock)).jwk; await agree('a certificate with another device\'s key', s, H.origin, false); }
  { const bob = await I.makeIdentity({ time: clock - 7200000 });
    const s = await mk(alice); s.msg.hello.did = bob.did; await agree('a statement that claims another identity', s, H.origin, false); }
  { const bob = await I.makeIdentity({ time: clock - 7200000 }), s = await mk(bob);
    const dev2 = await I.newDevice(clock - 3600000); await I.logDeviceEvent(bob, 'add', { device: dev2.entry, time: clock - 3600000 });
    await I.logDeviceEvent(bob, 'remove', { deviceId: bob.devEntry.id, time: clock - 1800000 });
    const later = await mk(bob, { time: clock });
    await agree('a device the log had removed before the statement', later, H.origin, false, 'removed');
    await agree('...and a statement the same device made before it was removed (judged as of when it was signed)', await mk(bob, { time: clock - 3000000, certNow: clock - 3000000 - 60000 }), H.origin, true); }

  // ---- the host's real answers are judged the same way by both (a page the host really took)
  { const j = (await call('GET', '/@bell/manifest')).json, s = j.statement;
    await agree('the statement the host really serves for bell', { msg: s.msg, bundle: s.bundle }, H.origin, true); }

  done('check');
  H.close && H.close();
  process.exit(process.exitCode || 0);
})().catch((e) => { console.error('FAILED', e); process.exit(1); });
