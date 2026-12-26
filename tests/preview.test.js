'use strict';
// The link-preview picture as the HOST serves it (lib/server.js previewPng, drawn by lib/previewimage.js): what is handed to the drawing, that a picture is drawn once per
// version of a page and kept (the newest 200), that only DRAWING is limited (one client's share and the whole host's) and a picture already kept is not, that a fault in
// the drawing gives the plain card and not an error, HEAD, and that a name that is gone or was never held costs nothing. Real hosts on loopback ports, people who published
// through the real routes (tests/helpers/pagekit.js), the drawing function replaced by a counting copy of the real one (or a small stand-in where the picture itself is not
// the point) through the host's `previewCompose` option. What is drawn is tests/previewimage.test.js; the route's headers and tags are in tests/page.test.js.
const fs = require('fs'), path = require('path'), http = require('http');
const { ok, done } = require('./helpers/check.js');
const pv = require('../lib/previewimage.js');
const { kit, richInput } = require('./helpers/pagekit.js');

const SEC = 1000;
(async () => {
  setTimeout(() => { console.error('FAIL the preview test did not finish within 240 s (a request or a wait hung)'); process.exit(1); }, 240 * SEC).unref();
  fs.mkdirSync(path.join(__dirname, '..', 'scratch'), { recursive: true });
  const root = fs.mkdtempSync(path.join(__dirname, '..', 'scratch', 'preview-'));
  const bytesOf = async (r) => Buffer.from(await r.res.arrayBuffer());
  const same = (a, b) => Buffer.compare(a, b) === 0;
  const headVia = (H, name, p, headers) => new Promise((res, rej) => { http.request({ host: '127.0.0.1', port: H.port, path: p, method: 'HEAD', headers: Object.assign({ host: name + '.' + H.host }, headers) }, (rs) => { const c = []; rs.on('data', (d) => c.push(d)); rs.on('end', () => res({ status: rs.statusCode, headers: rs.headers, body: Buffer.concat(c) })); }).on('error', rej).end(); });
  const viaHost = (H, name, p, headers) => new Promise((res, rej) => { http.get({ host: '127.0.0.1', port: H.port, path: p, headers: Object.assign({ host: name + '.' + H.host }, headers) }, (rs) => { const c = []; rs.on('data', (d) => c.push(d)); rs.on('end', () => res({ status: rs.statusCode, headers: rs.headers, body: Buffer.concat(c) })); }).on('error', rej); });

  // ================================================================================================================
  // 1. What the drawing is given, and when it is drawn
  // ================================================================================================================
  const calls = [];
  const K = await kit(path.join(root, 'a'), { previewCompose: (o) => { calls.push(o); return pv.compose(o); } });
  const { H, call } = K;
  const ada = await K.person(), bea = await K.person(), cy = await K.person(), gone = await K.person();
  for (const [w, n] of [[ada, 'ada'], [bea, 'bea'], [cy, 'cyn'], [gone, 'gone']]) await K.claim(w, n);
  const ri = richInput();
  let r = await K.publishPage(ada, 'ada', ri);
  ok('ada publishes a full page, bea a name only, cyn nothing', r.status === 200 && r.json.live === true && (await K.publishPage(bea, 'bea', { seq: 1, payload: { displayName: 'Bea' }, visibility: { displayName: 'anyone' } })).json.live === true, r.text);

  const n0 = calls.length;
  r = await call('GET', '/@cyn/preview.png', { binary: true });
  const cyn1 = await bytesOf(r);
  ok('a name that published nothing has a picture: one drawing, given the name, the host and the identity, no manifest and no pictures', r.status === 200 && calls.length === n0 + 1 && calls[n0].name === 'cyn' && calls[n0].host === H.host && calls[n0].did === cy.did && calls[n0].manifest === null && calls[n0].avatar === null && calls[n0].banner === null && cyn1.readUInt32BE(16) === 1200, JSON.stringify({ n: calls.length - n0, name: calls[n0] && calls[n0].name }));
  const again = await bytesOf(await call('GET', '/@cyn/preview.png', { binary: true }));
  const withQuery = await bytesOf(await call('GET', '/@cyn/preview.png?v=999&x=1', { binary: true }));
  const capitals = await bytesOf(await call('GET', '/@CYN/preview.png', { binary: true }));
  const sub = await viaHost(H, 'cyn', '/preview.png');
  ok('...asked again, with a different query, in capitals, or on name.<host>: the same bytes and no new drawing (the kept picture is served)', same(again, cyn1) && same(withQuery, cyn1) && same(capitals, cyn1) && same(sub.body, cyn1) && calls.length === n0 + 1, String(calls.length - n0));

  const n1 = calls.length;
  const hd = await call('HEAD', '/@ada/preview.png');
  ok('HEAD on a picture not drawn yet draws it once and answers with the length GET will give, no body', hd.status === 200 && calls.length === n1 + 1 && hd.text === '' && Number(hd.headers.get('content-length')) > 10000 && hd.headers.get('content-type') === 'image/png', hd.status + ' ' + hd.headers.get('content-length'));
  r = await call('GET', '/@ada/preview.png', { binary: true });
  const ada1 = await bytesOf(r);
  const given = calls[n1];
  ok('...and GET after it draws nothing more and is that length', calls.length === n1 + 1 && ada1.length === Number(hd.headers.get('content-length')));
  ok('ada\'s drawing is given her manifest (version 1), her picture\'s bytes and her banner\'s bytes exactly as she sent them', given.name === 'ada' && given.manifest && given.manifest.seq === 1 && Buffer.isBuffer(given.avatar) && same(given.avatar, Buffer.from(ri.pictures.pic)) && Buffer.isBuffer(given.banner) && same(given.banner, Buffer.from(ri.pictures.ban)));
  const n2 = calls.length;
  const bea1 = await bytesOf(await call('GET', '/@bea/preview.png', { binary: true }));
  ok('bea, with no pictures, is given none (null, not empty bytes), and her picture is another one', calls.length === n2 + 1 && calls[n2].avatar === null && calls[n2].banner === null && calls[n2].manifest.seq === 1 && !same(bea1, ada1) && !same(bea1, cyn1));

  // a new version of the page is a new picture; the old one is not served again
  K.advance(SEC);
  r = await K.publishPage(ada, 'ada', { seq: 2, payload: Object.assign({}, ri.payload, { displayName: 'Ada B' }), visibility: ri.visibility, badges: ri.badges.slice(0, 2) });
  ok('ada publishes version 2', r.status === 200 && r.json.live === true && r.json.seq === 2, r.text);
  const n3 = calls.length;
  const ada2 = await bytesOf(await call('GET', '/@ada/preview.png', { binary: true }));
  ok('a new version of the page is drawn again, once, and is a different picture', calls.length === n3 + 1 && calls[n3].manifest.seq === 2 && !same(ada2, ada1) && same(await bytesOf(await call('GET', '/@ada/preview.png', { binary: true })), ada2) && calls.length === n3 + 1);
  const html = (await call('GET', '/@ada')).text;
  ok('...and the page\'s tags name that version, so an app that kept version 1 asks again', /og:image" content="[^"]*\/@ada\/preview\.png\?v=2"/.test(html), (/og:image" content="([^"]*)"/.exec(html) || [])[1]);

  // what costs nothing: a name that is gone, never held, or malformed is refused before any drawing
  const n4 = calls.length;
  K.advance(SEC);
  const hd2 = require('../lib/handles.js');
  r = await call('POST', '/handles/release', { body: await K.say(gone, { purpose: hd2.RELEASE_PURPOSE, name: 'gone' }) });
  ok('(gone gives its name back)', r.status === 200, r.text);
  ok('a name that is gone (410), never held (404) or could never be one (404) is refused with no drawing, on both addresses and for HEAD', (await call('GET', '/@gone/preview.png')).status === 410 && (await call('GET', '/@nobody/preview.png')).status === 404 && (await call('GET', '/@a/preview.png')).status === 404 && (await call('HEAD', '/@nobody/preview.png')).status === 404 && (await viaHost(H, 'nobody', '/preview.png')).status === 404 && (await viaHost(H, 'gone', '/preview.png')).status === 410 && calls.length === n4, String(calls.length - n4));
  await H.close();

  // ================================================================================================================
  // 2. A fault in the drawing gives the plain card, and the host stays up
  // ================================================================================================================
  { const seen = [];
    const K2 = await kit(path.join(root, 'b'), { previewCompose: (o) => { seen.push(o); if (o.manifest) throw new Error('the drawing broke on this page'); return pv.compose(o); } });
    const p = await K2.person(), q = await K2.person();
    await K2.claim(p, 'pat'); await K2.claim(q, 'quin');
    await K2.publishPage(p, 'pat', { seq: 1, payload: { displayName: 'Pat', bio: 'words' }, visibility: { displayName: 'anyone', bio: 'anyone' } });
    r = await K2.call('GET', '/@pat/preview.png', { binary: true });
    const got = await bytesOf(r), plain = pv.compose({ name: 'pat', host: K2.H.host, did: p.did, manifest: null, avatar: null, banner: null }).png;
    ok('when the drawing breaks on a published page the picture is the plain card (name, address, default pictures) with the answer 200, not an error', r.status === 200 && same(got, plain) && seen.length === 2 && seen[0].manifest && seen[1].manifest === null, r.status + ' ' + seen.length);
    const before = seen.length;
    ok('...and it is kept like any other: asked again, nothing is drawn', same(await bytesOf(await K2.call('GET', '/@pat/preview.png', { binary: true })), plain) && seen.length === before);
    await K2.H.close(); }
  { const K3 = await kit(path.join(root, 'c'), { previewCompose: () => { throw new Error('nothing can be drawn'); } });
    const p = await K3.person(); await K3.claim(p, 'pat');
    const log = console.error; const logged = []; console.error = (...a) => { logged.push(a.join(' ')); };
    let r3; try { r3 = await K3.call('GET', '/@pat/preview.png'); } finally { console.error = log; }
    ok('when even the plain card cannot be drawn the answer is the host\'s 500 in plain words, with no stack or file name in it, and the fault is logged', r3.status === 500 && /Something went wrong/.test(r3.text) && !/at |\.js|Error:/.test(r3.text) && logged.length === 1 && /nothing can be drawn/.test(logged[0]), r3.status + ' ' + r3.text);
    ok('...and the host still answers (the page, and the same picture asked for again fails the same way and does not hang)', (await K3.call('GET', '/@pat')).status === 200 && (await (async () => { console.error = () => {}; try { return (await K3.call('GET', '/@pat/preview.png')).status; } finally { console.error = log; } })()) === 500);
    await K3.H.close(); }

  // ================================================================================================================
  // 3. The newest 200 are kept
  // ================================================================================================================
  { const made = [];
    const K4 = await kit(path.join(root, 'd'), { previewCompose: (o) => { made.push(o.name); return { png: Buffer.from('png of ' + o.name), parts: {} }; } });
    const names = Array.from({ length: 202 }, (_, i) => 'nm' + String(i).padStart(3, '0'));
    for (const n of names) await K4.claim(await K4.person(), n);
    const ask = async (n) => { const x = await K4.call('GET', '/@' + n + '/preview.png', { binary: true }); return { status: x.status, body: (await bytesOf(x)).toString() }; };
    let allOk = true;
    for (const n of names.slice(0, 200)) { const a = await ask(n); if (a.status !== 200 || a.body !== 'png of ' + n) allOk = false; }
    ok('200 names are drawn once each and each gets its own picture', allOk && made.length === 200);
    await ask('nm000'); await ask('nm199');
    ok('...asking again for the first and the last of them draws nothing: 200 are kept', made.length === 200);
    await ask(names[200]);
    ok('a 201st name draws once and lets the OLDEST go', made.length === 201 && made[200] === 'nm200');
    await ask('nm199'); const afterRecent = made.length;
    await ask('nm000'); const afterOldest = made.length;
    ok('...the newest are still kept and the oldest has to be drawn again (and is then kept)', afterRecent === 201 && afterOldest === 202 && made[201] === 'nm000' && (await ask('nm000')).body === 'png of nm000' && made.length === 202, made.slice(-3).join(','));
    await K4.H.close(); }

  // ================================================================================================================
  // 4. Only drawing is limited: one client's share, then the whole host's
  // ================================================================================================================
  { const made = [];
    const stand = (o) => { made.push(o.name); return { png: Buffer.from('png of ' + o.name), parts: {} }; };
    // a client may have 2 pictures drawn and then one every 10 seconds; the host as a whole 100 at once
    const K5 = await kit(path.join(root, 'e'), { previewCompose: stand, limits: { preview: { capacity: 2, perSec: 0.1 }, previewAll: { capacity: 100, perSec: 100 } } });
    for (const n of ['one', 'two', 'three', 'four']) await K5.claim(await K5.person(), n);
    const get = (n, m) => K5.call(m || 'GET', '/@' + n + '/preview.png', { binary: m !== 'HEAD' });
    const a1 = await get('one'), a2 = await get('two'), a3 = await get('three');
    ok('a client has two pictures drawn and the third is refused: 429 in words with a wait, and nothing is drawn for it', a1.status === 200 && a2.status === 200 && a3.status === 429 && /Too many pictures/.test(a3.text || (await a3.res.text())) && Number(a3.headers.get('retry-after')) >= 1 && made.join() === 'one,two', a1.status + ' ' + a2.status + ' ' + a3.status + ' ' + made.join());
    let served = 0; for (let i = 0; i < 20; i++) if ((await get(i % 2 ? 'one' : 'two')).status === 200) served++;
    ok('...but pictures already drawn are served as often as they are asked for, to the same client, with no token spent', served === 20 && made.length === 2);
    ok('...a HEAD for a picture not drawn yet is refused the same way', (await get('three', 'HEAD')).status === 429 && (await get('four', 'HEAD')).status === 429 && made.length === 2);
    K5.advance(30 * SEC);
    const a3b = await get('three');
    ok('...after a wait the budget is back (3 tokens at 0.1 a second, up to the 2 it holds), the refused one is drawn then, once, and kept', a3b.status === 200 && made.join() === 'one,two,three' && (await get('three')).status === 200 && made.length === 3);
    await K5.H.close(); }
  { const made = [];
    const stand = (o) => { made.push(o.name); return { png: Buffer.from('png of ' + o.name), parts: {} }; };
    // the whole host: 2 at once whoever asks; each client alone may have many
    const K6 = await kit(path.join(root, 'f'), { previewCompose: stand, trustProxy: true, limits: { preview: { capacity: 50, perSec: 50 }, previewAll: { capacity: 2, perSec: 0.1 } } });
    for (const n of ['one', 'two', 'three']) await K6.claim(await K6.person(), n);
    const as = (who, n) => K6.call('GET', '/@' + n + '/preview.png', { binary: true, headers: { 'x-forwarded-for': who } });
    const b1 = await as('203.0.113.1', 'one'), b2 = await as('203.0.113.2', 'two'), b3 = await as('203.0.113.3', 'three');
    ok('the host as a whole draws two pictures and refuses the third, whichever client asks (each client alone is well inside its own share)', b1.status === 200 && b2.status === 200 && b3.status === 429 && Number(b3.headers.get('retry-after')) >= 1 && made.length === 2, [b1.status, b2.status, b3.status].join());
    ok('...and a kept picture is still served to a client the host has never seen', (await as('203.0.113.9', 'one')).status === 200 && made.length === 2);
    K6.advance(20 * SEC);
    ok('...the host\'s budget fills again with time', (await as('203.0.113.3', 'three')).status === 200 && made.length === 3);
    await K6.H.close(); }
  { // two clients have shares of their own: the first using up its two does not take the second's
    const made = [];
    const K7 = await kit(path.join(root, 'g'), { previewCompose: (o) => { made.push(o.name); return { png: Buffer.from('x'), parts: {} }; }, trustProxy: true, limits: { preview: { capacity: 1, perSec: 0.001 }, previewAll: { capacity: 100, perSec: 100 } } });
    for (const n of ['one', 'two', 'three']) await K7.claim(await K7.person(), n);
    const as = (who, n) => K7.call('GET', '/@' + n + '/preview.png', { binary: true, headers: { 'x-forwarded-for': who } });
    const c1 = await as('198.51.100.1', 'one'), c2 = await as('198.51.100.1', 'two'), c3 = await as('198.51.100.2', 'two');
    ok('each client has a share of its own: the first client\'s second picture is refused and another client\'s first is drawn', c1.status === 200 && c2.status === 429 && c3.status === 200 && made.join() === 'one,two', [c1.status, c2.status, c3.status].join());
    await K7.H.close(); }
  { // the defaults of a real (not --dev) host carry the two limits, and a --dev host with none set has none
    const src = fs.readFileSync(path.join(__dirname, '..', 'lib', 'server.js'), 'utf8');
    const m = /const DEFAULT_LIMITS = \{([^\n]*)\};/.exec(src), K8 = await kit(path.join(root, 'h'));
    ok('the default limits name a share per client and a share for the host (4 at once and one every ten seconds; 10 at once and one every four seconds), a --dev host with no limits given has none', m && /preview: \{ capacity: 4, perSec: 0\.1 \}/.test(m[1]) && /previewAll: \{ capacity: 10, perSec: 0\.25 \}/.test(m[1]) && K8.H.limits.preview === undefined && K8.H.limits.previewAll === undefined);
    await K8.H.close(); }
  done('preview');
})().catch((e) => { console.error('FAIL the preview test stopped: ' + (e && e.stack || e)); process.exit(1); });
