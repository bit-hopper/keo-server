'use strict';
// What a person publishes at host/@name (lib/publish.js): a signed manifest in one statement, the pictures it names in chunks with an upload ticket, the quota the
// owner of the host sets, what is served and what is never served, and what happens when the name is left. A real host on a loopback port with a scratch database,
// as listing.test.js; one machine, no real passkey (imitated assertions). The manifests are made by the extension's own file (vendor/keo-manifest.js), so the host
// is tested against what a person's device really writes.
const fs = require('fs'), path = require('path'), http = require('http');
const { ok, done } = require('./helpers/check.js');
const { start } = require('../lib/server.js');
const hd = require('../lib/handles.js');
const adm = require('../lib/admin.js');
const pb = require('../lib/publish.js');
const st = require('../lib/statement.js');
const kd = require('../vendor/keo-did.js');
const M = require('../vendor/keo-manifest.js');
const I = require('./helpers/identity.js');

const SEC = 1000, MIN = 60 * SEC, HOUR = 60 * MIN;
const KB = 1024;

(async () => {
  // A broken host can leave a request hanging for ever; end with a named failure instead of waiting for the runner's timeout.
  setTimeout(() => { console.error('FAIL the publish test did not finish within 60 s (a request or a wait hung)'); process.exit(1); }, 60 * SEC).unref();
  fs.mkdirSync(path.join(__dirname, '..', 'scratch'), { recursive: true });
  const root = fs.mkdtempSync(path.join(__dirname, '..', 'scratch', 'pub-'));
  let clock = Date.now();
  const mkHost = (dir, o) => start(Object.assign({ dataDir: path.join(root, dir), dev: true, now: () => clock }, o));
  let H = await mkHost('a');
  const call = async (method, p, o) => {
    o = o || {};
    const r = await fetch(H.url + p, { method, headers: o.headers, body: o.raw !== undefined ? o.raw : o.body !== undefined ? JSON.stringify(o.body) : undefined });
    const text = o.binary ? null : await r.text(); let json = null;
    try { json = JSON.parse(text); } catch (e) { /* not JSON */ }
    return { status: r.status, json, text, headers: r.headers, res: r };
  };
  const person = () => I.makeIdentity({ time: clock - 2 * HOUR });
  const say = async (who, fields, o) => I.statement(who, await I.signInCert(who, { aud: H.origin, now: clock - MIN }), Object.assign({ aud: H.origin }, fields), Object.assign({ time: clock }, o));
  const claim = async (who, name) => { clock += SEC; return call('POST', '/handles', { body: await say(who, { purpose: hd.CLAIM_PURPOSE, name }) }); };
  const leave = async (who, name) => { clock += SEC; return call('POST', '/handles/release', { body: await say(who, { purpose: hd.RELEASE_PURPOSE, name }) }); };
  const ask = async (who, op, fields) => { clock += SEC; return call('POST', '/admin', { body: await say(who, Object.assign({ purpose: adm.ADMIN_PURPOSE, op }, fields)) }); };

  // ---- pictures: bytes that begin like what they say (the manifest file checks the first bytes), and manifests made the way a device makes them
  const png = (n, seed) => { const b = new Uint8Array(n); for (let i = 0; i < n; i++) b[i] = (i * 31 + seed) & 255; b.set([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]); return b; };
  const jpg = (n, seed) => { const b = new Uint8Array(n); for (let i = 0; i < n; i++) b[i] = (i * 17 + seed) & 255; b.set([0xff, 0xd8, 0xff, 0xe0]); return b; };
  const url = (mime, b) => 'data:' + mime + ';base64,' + Buffer.from(b).toString('base64');
  // opts: { bio, picture (bytes), banner (bytes), seq }
  const make = (who, o) => M.build({ did: who.did, seq: o.seq, time: new Date(clock).toISOString(), profile: {
    payload: Object.assign({ displayName: 'Alice' }, o.bio !== undefined ? { bio: o.bio } : {}, o.picture ? { avatarUrl: url('image/jpeg', o.picture) } : {}, o.banner ? { bannerUrl: url('image/png', o.banner) } : {}),
    visibility: { displayName: 'anyone', bio: 'anyone', avatarUrl: 'anyone', bannerUrl: 'anyone' } } });
  const publish = async (who, name, manifest, o) => { clock += SEC; return call('POST', '/@' + name + '/manifest', { body: await say(who, Object.assign({ purpose: M.PURPOSE, name, manifest }, o && o.fields), o && o.stmt) }); };
  const put = (name, hash, offset, bytes, token) => call('POST', '/@' + name + '/pieces/' + hash + '?offset=' + offset, { raw: Buffer.from(bytes), headers: Object.assign({ 'content-type': 'application/octet-stream' }, token ? { authorization: 'Bearer ' + token } : {}) });
  // sends a whole piece, from `from`, in the chunks the host allows; -> the answer to the last chunk
  const send = async (name, hash, bytes, token, from) => { let r, at = from || 0; while (at < bytes.length) { const n = Math.min(pb.CHUNK_MAX, bytes.length - at); r = await put(name, hash, at, bytes.slice(at, at + n), token); if (r.status !== 200) return r; at += n; } return r; };
  const sameBytes = (a, b) => Buffer.compare(Buffer.from(a), Buffer.from(b)) === 0;

  const alice = await person(), bob = await person(), carol = await person(), dan = await person();

  // ================================================================================================================
  // 1. Before anything is published
  // ================================================================================================================
  let r = await publish(alice, 'alice', make(alice, { seq: 1 }).manifest);
  ok('nobody holds the name yet: publishing at it is a 404', r.status === 404 && /Nobody holds/.test(r.json.error), r.text);
  r = await call('GET', '/@alice');
  ok('...and its page is a 404', r.status === 404);
  r = await publish(alice, 'A', make(alice, { seq: 1 }).manifest);
  ok('a name that could never exist is a 400', r.status === 400, r.text);
  ok('the statement purpose is the manifest file\'s own', pb.PURPOSE === M.PURPOSE && M.PURPOSE === 'keo-publish-manifest');
  r = await claim(alice, 'alice');
  ok('alice claims her name', r.status === 200 && r.json.ok, r.text);
  r = await call('GET', '/@alice');
  ok('her page, with nothing published, says so and allows no script', r.status === 200 && /alice@/.test(r.text) && /Nothing is published here yet/.test(r.text) && !/<script/i.test(r.text) && /default-src 'none'/.test(r.headers.get('content-security-policy')) && !/script-src/.test(r.headers.get('content-security-policy')) && r.headers.get('x-content-type-options') === 'nosniff', r.text.slice(0, 200));
  const wr = await call('GET', '/@alice');
  // fetch may not set a Host header, so this one goes by node:http
  const viaHost = await new Promise((res) => { http.get({ host: '127.0.0.1', port: H.port, path: '/', headers: { host: 'alice.' + H.host } }, (rs) => { let t = ''; rs.on('data', (c) => { t += c; }); rs.on('end', () => res({ status: rs.statusCode, text: t })); }); });
  const noPreview = (t) => t.replace(/<meta (?:name|property)="(?:description|og:[a-z:]+|twitter:card)" content="[^"]*">/g, '');   // the preview tags name addresses, which differ by where the page is
  ok('the page at /@alice is the very page name.<host> serves, but for where its own pictures are and the addresses in its preview tags', viaHost.status === 200 && noPreview(viaHost.text) === noPreview(wr.text.split('/@alice/').join('/')) && wr.text.length > 40, viaHost.status + ' ' + viaHost.text.slice(0, 80));
  ok('a capital in the address finds the same page', (await call('GET', '/@Alice')).text === wr.text);
  r = await call('GET', '/@alice/manifest');
  ok('nothing is published yet: the manifest is a 404 in words', r.status === 404 && /Nothing is published/.test(r.json.error), r.text);
  r = await call('GET', '/@alice/pieces/' + '0'.repeat(64));
  ok('...and so is any picture', r.status === 404);
  ok('...and no table holds anything for her', H.store.pub('alice') === null && H.store.pieces('alice').length === 0 && H.store.pending('alice') === null);

  // ================================================================================================================
  // 2. The statement and the manifest are judged before anything is kept
  // ================================================================================================================
  const pic = jpg(1000, 1), ban = png(290000, 2);
  const b1 = make(alice, { seq: 1, bio: 'hello', picture: pic, banner: ban });
  const nothingKept = () => H.store.pub('alice') === null && H.store.pending('alice') === null && H.store.received('alice', b1.manifest.items.filter((i) => i.hash)[0].hash) === 0;
  r = await publish(alice, 'alice', b1.manifest, { fields: { purpose: 'keo-cx-listing' } });
  ok('a statement for another purpose is refused', r.status === 422 && /something else/.test(r.json.error) && nothingKept(), r.text);
  r = await publish(alice, 'alice', b1.manifest, { fields: { aud: 'http://elsewhere.example' } });
  ok('a statement for another host is refused', r.status === 422 && /another host/.test(r.json.error) && nothingKept(), r.text);
  r = await publish(alice, 'alice', b1.manifest, { fields: { extra: 'more' } });
  ok('a statement that says more than a publication does is refused', r.status === 422 && /more than a publication/.test(r.json.error) && nothingKept(), r.text);
  r = await publish(alice, 'alice', b1.manifest, { fields: { name: 'alicia' } });
  ok('a statement for another name than the address is refused', r.status === 422 && /different name/.test(r.json.error) && nothingKept(), r.text);
  r = await publish(bob, 'alice', make(bob, { seq: 1 }).manifest);
  ok('somebody who does not hold the name may not publish at it (even with a manifest of their own)', r.status === 403 && /Only the person who holds/.test(r.json.error) && nothingKept(), r.text);
  r = await publish(alice, 'alice', make(bob, { seq: 1 }).manifest);
  ok('alice may not publish a manifest of another identity', r.status === 422 && /another identity/.test(r.json.error) && nothingKept(), r.text);
  { const bad = JSON.parse(JSON.stringify(b1.manifest)); bad.items.reverse();
    r = await publish(alice, 'alice', bad);
    ok('a manifest whose items are not in the one order is refused, in the manifest file\'s words', r.status === 422 && /not acceptable/.test(r.json.error) && /order/.test(r.json.error) && nothingKept(), r.text); }
  { const bad = JSON.parse(JSON.stringify(b1.manifest)); bad.items.push({ kind: 'field', id: 'passwordHint', value: 'x' });
    r = await publish(alice, 'alice', bad);
    ok('a manifest that holds an item no manifest has is refused', r.status === 422 && /not acceptable/.test(r.json.error) && nothingKept(), r.text); }
  r = await publish(alice, 'alice', 'not a manifest');
  ok('a manifest that is not an object is refused', r.status === 422 && /not acceptable/.test(r.json.error) && nothingKept(), r.text);
  r = await publish(alice, 'alice', b1.manifest, { stmt: { time: clock - 11 * MIN } });
  ok('a statement older than ten minutes is refused', r.status === 422 && /too old/.test(r.json.error) && nothingKept(), r.text);
  r = await call('POST', '/@alice/manifest', { raw: 'no' });
  ok('a body that is not JSON is a 400', r.status === 400, r.text);

  // ================================================================================================================
  // 3. A manifest with pictures waits, and says what it needs
  // ================================================================================================================
  const hashes = b1.manifest.items.filter((i) => i.hash).map((i) => i.hash);
  const hPic = b1.manifest.items.filter((i) => i.kind === 'picture')[0].hash, hBan = b1.manifest.items.filter((i) => i.kind === 'banner')[0].hash;
  r = await publish(alice, 'alice', b1.manifest);
  ok('the manifest is taken and waits for its two pictures', r.status === 200 && r.json.ok && r.json.live === false && r.json.seq === 1 && r.json.need.length === 2, r.text);
  const tok1 = r.json.upload && r.json.upload.token;
  ok('it names each missing piece with its size and the bytes already here (none)', r.json.need.map((n) => n.hash + ':' + n.size + ':' + n.received).sort().join() === [hPic + ':1000:0', hBan + ':290000:0'].sort().join(), r.text);
  ok('the answer carries an upload ticket, when it ends and the chunk size', typeof tok1 === 'string' && tok1.length >= 20 && Date.parse(r.json.upload.expires) === clock + pb.TOKEN_MS && r.json.upload.chunk === 256 * KB, r.text);
  ok('the host keeps only the ticket\'s hash', JSON.stringify(H.store.pending('alice')).indexOf(tok1) < 0 && H.store.pending('alice').token.length === 64);
  r = await call('GET', '/@alice/manifest');
  ok('nothing is served until the pictures are here', r.status === 404 && H.store.pub('alice') === null);
  const nowTok = (t) => put('alice', hPic, 0, pic, t);
  r = await nowTok(null);
  ok('bytes with no ticket are refused', r.status === 401, r.text);
  r = await nowTok('x'.repeat(32));
  ok('bytes with another ticket are refused', r.status === 401 && /not the one/.test(r.json.error) && H.store.received('alice', hPic) === 0, r.text);
  r = await put('alice', hPic, 5, pic.slice(5), tok1);
  ok('bytes that do not start where the piece ends are refused, with where to go on', r.status === 409 && r.json.received === 0 && H.store.received('alice', hPic) === 0, r.text);
  r = await put('alice', 'f'.repeat(64), 0, pic, tok1);
  ok('a piece the waiting manifest does not name is refused', r.status === 404 && /does not need/.test(r.json.error), r.text);
  r = await call('POST', '/@alice/pieces/nothex?offset=0', { raw: Buffer.from(pic), headers: { authorization: 'Bearer ' + tok1 } });
  ok('a piece name that is not a hash is a 400', r.status === 400, r.text);
  r = await call('POST', '/@alice/pieces/' + hPic, { raw: Buffer.from(pic), headers: { authorization: 'Bearer ' + tok1 } });
  ok('bytes with no place (offset) are a 400', r.status === 400 && /offset/.test(r.json.error), r.text);
  r = await put('alice', hBan, 0, ban.slice(0, pb.CHUNK_MAX + 1), tok1);
  ok('more than one chunk in one request is refused', r.status === 413 && H.store.received('alice', hBan) === 0, r.text);
  r = await put('alice', hPic, 0, new Uint8Array(1001), tok1);
  ok('more bytes than the manifest says the piece has are refused', r.status === 422 && /more bytes/.test(r.json.error) && H.store.received('alice', hPic) === 0, r.text);
  r = await put('alice', hPic, 0, new Uint8Array(0), tok1);
  ok('no bytes at all are refused', r.status === 400, r.text);
  const wrong = jpg(1000, 9);
  r = await put('alice', hPic, 0, wrong, tok1);
  ok('the right size with other bytes is refused when the piece is whole, and dropped: its hash is not the manifest\'s', r.status === 422 && /hash differs/.test(r.json.error) && r.json.received === 0 && H.store.received('alice', hPic) === 0, r.text);
  r = await put('alice', hPic, 0, pic, tok1);
  ok('the right bytes of the first piece are taken (one piece is still missing)', r.status === 200 && r.json.live === false && r.json.received === 1000 && r.json.left === 1, r.text);
  ok('...and a piece that is whole is not taken again', (await put('alice', hPic, 1000, pic.slice(0, 10), tok1)).status === 409);
  ok('nothing is served yet', (await call('GET', '/@alice/manifest')).status === 404 && (await call('GET', '/@alice/pieces/' + hPic)).status === 404);
  r = await send('alice', hBan, ban.slice(0, pb.CHUNK_MAX), tok1);
  ok('the first chunk of the banner is taken', r.status === 200 && r.json.received === pb.CHUNK_MAX && r.json.left === 1, r.text);
  ok('...and the host holds those bytes', H.store.received('alice', hBan) === pb.CHUNK_MAX && H.store.pendingBytes('alice') > pb.CHUNK_MAX + 1000);

  // ---- a person who lost the connection asks again and goes on from where it stopped, with a new ticket and the old one dead
  const again = await publish(alice, 'alice', b1.manifest);
  ok('the same manifest sent again is a resume: what is here is kept and said', again.status === 200 && again.json.live === false && again.json.need.map((n) => n.hash + ':' + n.received).sort().join() === [hPic + ':1000', hBan + ':' + pb.CHUNK_MAX].sort().join(), again.text);
  ok('...a piece whose bytes here equal its size is whole (the picture), the banner is half', again.json.need.filter((n) => n.received === n.size).length === 1);
  const tok2 = again.json.upload.token;
  ok('...with a new ticket', tok2 !== tok1);
  r = await put('alice', hBan, pb.CHUNK_MAX, ban.slice(pb.CHUNK_MAX), tok1);
  ok('...and the old ticket no longer works', r.status === 401, r.text);
  r = await put('alice', hBan, pb.CHUNK_MAX, ban.slice(pb.CHUNK_MAX), tok2);
  ok('the last bytes of the banner make the manifest the served one', r.status === 200 && r.json.live === true && r.json.seq === 1 && r.json.left === 0, r.text);
  ok('nothing is waiting any more and no bytes are left in staging', H.store.pending('alice') === null && H.store.pendingBytes('alice') === 0 && H.store.pub('alice').seq === 1 && H.store.pieces('alice').length === 2);

  // ================================================================================================================
  // 4. What is served
  // ================================================================================================================
  r = await call('GET', '/@alice/manifest');
  ok('the manifest answer is the signed statement itself, with its proof', r.status === 200 && r.json.ok && r.json.seq === 1 && r.json.name === 'alice' && r.json.host === H.host && r.json.statement.msg.hello.purpose === M.PURPOSE && r.json.statement.msg.hello.name === 'alice', r.text.slice(0, 200));
  ok('the manifest inside is the one that was made, byte for byte', kd.canonicalJson(r.json.statement.msg.hello.manifest) === kd.canonicalJson(b1.manifest) && M.digest(r.json.statement.msg.hello.manifest) === M.digest(b1.manifest));
  { const s = r.json.statement;
    const v = await st.verifyStatement(s.msg, s.bundle, { audience: H.origin, purposes: [M.PURPOSE], now: clock, received: Date.parse(s.msg.hello.time) + SEC, maxQueue: HOUR });
    ok('anybody can check the statement as the host did: it verifies and is alice\'s', v.ok === true && v.did === alice.did, JSON.stringify(v)); }
  r = await call('GET', '/@alice/pieces/' + hPic, { binary: true });
  { const got = new Uint8Array(await r.res.arrayBuffer());
    ok('the picture comes back byte for byte, with the type the manifest gave it', r.status === 200 && sameBytes(got, pic) && r.headers.get('content-type') === 'image/jpeg', String(r.status)); }
  ok('...never to be sniffed or run: nosniff, no script, a sandbox', r.headers.get('x-content-type-options') === 'nosniff' && r.headers.get('content-security-policy') === "default-src 'none'; sandbox");
  ok('...and kept for long, being named by its own hash', /immutable/.test(r.headers.get('cache-control')) && r.headers.get('access-control-allow-origin') === '*');
  r = await call('GET', '/@alice/pieces/' + hBan, { binary: true });
  ok('the banner (two chunks) is whole and is a png', r.status === 200 && r.headers.get('content-type') === 'image/png' && sameBytes(new Uint8Array(await r.res.arrayBuffer()), ban));
  ok('a hash the manifest does not name is a 404', (await call('GET', '/@alice/pieces/' + 'a'.repeat(64))).status === 404);
  ok('a path that is not a piece\'s name is a 404', (await call('GET', '/@alice/pieces/' + hPic.slice(1))).status === 404 && (await call('GET', '/@alice/other')).status === 404);
  ok('her page now shows what she published: the words, and the picture and banner as her own pieces', await (async () => { const t = (await call('GET', '/@alice')).text; return /hello/.test(t) && t.indexOf('src="/@alice/pieces/' + hPic + '"') > 0 && t.indexOf('src="/@alice/pieces/' + hBan + '"') > 0; })());

  // ================================================================================================================
  // 5. A new manifest: the old one is served until the new one is whole; what the new one does not name is dropped
  // ================================================================================================================
  r = await publish(alice, 'alice', make(alice, { seq: 1, bio: 'other', picture: pic, banner: ban }).manifest);
  ok('another manifest with the same version is a conflict', r.status === 409 && /different manifest with version 1/.test(r.json.error), r.text);
  r = await publish(alice, 'alice', b1.manifest);
  ok('the same manifest again says it is already there', r.status === 200 && r.json.live === true && r.json.same === true && r.json.need.length === 0, r.text);
  const b2 = make(alice, { seq: 2, bio: 'a new bio', picture: pic, banner: ban });
  r = await publish(alice, 'alice', b2.manifest);
  ok('a manifest that changes only the bio needs no picture and is served at once', r.status === 200 && r.json.live === true && r.json.seq === 2 && r.json.need.length === 0 && !r.json.upload, r.text);
  ok('...and the pictures are still there, none sent again', H.store.pieces('alice').length === 2 && H.store.pub('alice').seq === 2 && (await call('GET', '/@alice/manifest')).json.seq === 2);
  { const odd = make(alice, { seq: 3, picture: pic }).manifest; odd.items.push({ kind: 'banner', id: 'banner', mime: 'image/png', size: 1000, hash: hPic });
    r = await publish(alice, 'alice', odd);
    ok('a manifest that names a picture this host holds as another kind of picture is refused, and nothing changes', r.status === 422 && /does not fit/.test(r.json.error) && H.store.pub('alice').seq === 2 && H.store.pending('alice') === null, r.text); }
  r = await publish(alice, 'alice', b1.manifest);
  ok('the older manifest sent again is refused, with the version that is served', r.status === 409 && /newer manifest \(version 2\)/.test(r.json.error), r.text);
  const b3 = make(alice, { seq: 3, bio: 'no banner now', picture: pic });
  const b8same = () => H.store.pub('alice').msg.hello.manifest;
  r = await publish(alice, 'alice', b3.manifest);
  ok('a manifest with no banner is served at once and the banner is dropped', r.status === 200 && r.json.live === true && H.store.pieces('alice').length === 1 && (await call('GET', '/@alice/pieces/' + hBan)).status === 404 && (await call('GET', '/@alice/pieces/' + hPic)).status === 200, r.text);
  const ban2 = png(5000, 7), hBan2 = make(alice, { seq: 4, picture: pic, banner: ban2 }).manifest.items.filter((i) => i.kind === 'banner')[0].hash;
  const b4 = make(alice, { seq: 4, bio: 'with a new banner', picture: pic, banner: ban2 });
  r = await publish(alice, 'alice', b4.manifest);
  ok('a manifest with a new banner waits for it', r.status === 200 && r.json.live === false && r.json.need.length === 1 && r.json.need[0].hash === hBan2, r.text);
  const tok4 = r.json.upload.token;
  ok('...while the old one is still the one served', (await call('GET', '/@alice/manifest')).json.seq === 3 && (await call('GET', '/@alice/pieces/' + hPic)).status === 200);
  await put('alice', hBan2, 0, ban2.slice(0, 2000), tok4);
  ok('(setup) 2000 bytes of the waiting banner are here', H.store.received('alice', hBan2) === 2000);
  const ban5 = png(4000, 31), b5w = make(alice, { seq: 5, picture: pic, banner: ban5 });
  r = await publish(alice, 'alice', b5w.manifest);
  ok('a newer manifest that also waits replaces the waiting one, and the bytes that had come for the old one go', r.status === 200 && r.json.live === false && H.store.pending('alice').seq === 5 && H.store.received('alice', hBan2) === 0 && H.store.pendingBytes('alice') === H.store.pending('alice').bytes, r.text);
  ok('...and the old ticket is not the new one', (await put('alice', hBan2, 0, ban2, tok4)).status === 401);
  const b5 = make(alice, { seq: 6, bio: 'newer still', picture: pic });
  r = await publish(alice, 'alice', b5.manifest);
  ok('a newer manifest that needs nothing is served at once and the waiting one goes with what came', r.status === 200 && r.json.live === true && r.json.seq === 6 && H.store.pending('alice') === null && H.store.pendingBytes('alice') === 0, r.text);
  r = await put('alice', hBan2, 0, ban2, tok4);
  ok('...so the old ticket has nothing to give bytes to', r.status === 404 && /No manifest is waiting/.test(r.json.error), r.text);
  r = await publish(alice, 'alice', make(alice, { seq: 8, picture: pic, banner: ban2 }).manifest);
  const tok6 = r.json.upload.token;
  r = await publish(alice, 'alice', make(alice, { seq: 8, bio: 'x', picture: pic, banner: ban2 }).manifest);
  ok('a different manifest with the version of the waiting one is a conflict', r.status === 409 && /being sent/.test(r.json.error), r.text);
  r = await publish(alice, 'alice', make(alice, { seq: 7, bio: 'between', picture: pic, banner: ban2 }).manifest);
  ok('a manifest newer than the served one but older than the waiting one is refused', r.status === 409 && /newer manifest \(version 8\) is already being sent/.test(r.json.error), r.text);
  r = await publish(alice, 'alice', b4.manifest);
  ok('a manifest older than the served one is refused', r.status === 409 && /newer manifest \(version 6\)/.test(r.json.error), r.text);
  r = await send('alice', hBan2, ban2, tok6);
  ok('the banner of the waiting manifest, in one chunk, makes it the served one', r.status === 200 && r.json.live === true && r.json.seq === 8 && H.store.pieces('alice').length === 2, r.text);
  ok('...and the bytes that were staged for it are gone (it is kept once, as a piece)', H.store.received('alice', hBan2) === 0 && H.store.pendingBytes('alice') === 0);
  // the rule that a statement must be later than the last one taken: an older one (inside the host's window) with a fresh nonce is refused, a replay of the same time too
  r = await publish(alice, 'alice', b8same(), { stmt: { time: H.store.pub('alice').time - SEC } });
  ok('a statement older than the last one taken is refused, even for a manifest that is already there', r.status === 409 && /later statement/.test(r.json.error), r.text);
  r = await publish(alice, 'alice', b8same());
  ok('...and the same manifest in a statement of its own time is taken (it is already there)', r.status === 200 && r.json.same === true, r.text);

  // ================================================================================================================
  // 6. A ticket ends, a waiting manifest that nobody touched is forgotten
  // ================================================================================================================
  const ban3 = png(3000, 11), b7 = make(alice, { seq: 9, picture: pic, banner: ban3 }), hBan3 = b7.manifest.items.filter((i) => i.kind === 'banner')[0].hash;
  r = await publish(alice, 'alice', b7.manifest, { fields: { nonce: 'AAAAAAAAAAAAAAAA' } });
  const tok7 = r.json.upload.token, tokHash7 = H.store.pending('alice').token;
  r = await publish(alice, 'alice', b7.manifest, { fields: { nonce: 'AAAAAAAAAAAAAAAA' } });
  ok('a second statement with the same nonce as one already taken is refused, though its time is later', r.status === 409 && /already used/.test(r.json.error), r.text);
  ok('...and the ticket of the first was not renewed', H.store.pending('alice').token === tokHash7);
  clock += pb.TOKEN_MS + SEC;
  r = await put('alice', hBan3, 0, ban3, tok7);
  ok('an upload ticket that has run out is refused, in words', r.status === 401 && /run out/.test(r.json.error) && H.store.received('alice', hBan3) === 0, r.text);
  r = await publish(alice, 'alice', b7.manifest);
  ok('...and sending the manifest again gives a new one', r.status === 200 && r.json.upload.token !== tok7, r.text);
  const tok7b = r.json.upload.token;
  r = await send('alice', hBan3, ban3, tok7b);
  ok('which works', r.status === 200 && r.json.live === true && r.json.seq === 9, r.text);
  const b8 = make(alice, { seq: 10, picture: pic, banner: png(2000, 13) });
  r = await publish(alice, 'alice', b8.manifest);
  ok('a waiting manifest exists', r.status === 200 && r.json.live === false && H.store.pending('alice') !== null);
  clock += pb.PENDING_KEEP_MS + MIN;
  r = await publish(bob, 'alice', make(bob, { seq: 1 }).manifest);
  ok('the next publication at all forgets a waiting manifest untouched for a day (even a refused one)', r.status === 403 && H.store.pending('alice') === null && H.store.pendingBytes('alice') === 0);

  // ================================================================================================================
  // 7. It all survives a restart of the host: the served manifest, and a waiting one with its bytes
  // ================================================================================================================
  const ban9 = png(270000, 17), b9 = make(alice, { seq: 11, picture: pic, banner: ban9 }), hBan9 = b9.manifest.items.filter((i) => i.kind === 'banner')[0].hash;
  r = await publish(alice, 'alice', b9.manifest);
  const tok9 = r.json.upload.token;
  r = await put('alice', hBan9, 0, ban9.slice(0, pb.CHUNK_MAX), tok9);
  ok('(setup) a banner is half sent', r.status === 200 && r.json.live === false, r.text);
  const port = H.port;
  await H.close();
  H = await mkHost('a', { port });
  ok('the host restarted at the same address', H.port === port);
  r = await call('GET', '/@alice/manifest');
  ok('the served manifest is still served', r.status === 200 && r.json.seq === 9, r.text.slice(0, 120));
  r = await put('alice', hBan9, pb.CHUNK_MAX, ban9.slice(pb.CHUNK_MAX), tok9);
  ok('the ticket still works after the restart, and the half that came is still here', r.status === 200 && r.json.live === true && r.json.seq === 11, r.text);
  ok('...and the pieces are the new ones (the old banner is gone)', H.store.pieces('alice').map((p) => p.hash).sort().join() === [hPic, hBan9].sort().join());

  // ================================================================================================================
  // 8. The quota: the owner of the host sets it, a manifest that would pass it is refused whole
  // ================================================================================================================
  r = await ask(alice, 'quota');
  ok('somebody who runs nothing may not read the quota', r.status === 403, r.text);
  r = await ask(carol, 'claim', { code: H.adminCode });
  ok('carol becomes the owner of the host', r.status === 200 && r.json.role === 'owner', r.text);
  r = await ask(carol, 'add-admin', { target: dan.did });
  ok('and makes dan an admin', r.status === 200 && r.json.role === 'admin', r.text);
  r = await ask(dan, 'quota');
  ok('an admin reads the host\'s default: 50 MB', r.status === 200 && r.json.default === 50 * 1024 * 1024 && r.json.name === undefined, r.text);
  r = await ask(dan, 'quota', { name: 'alice' });
  ok('...and what a name keeps against what it may', r.status === 200 && r.json.quota === 50 * 1024 * 1024 && r.json.override === false && r.json.used === H.store.liveBytes('alice') && r.json.used > 270000, r.text);
  ok('...and the answer has no word of what she published', !/bio|Alice|hello|manifest/.test(r.text));
  r = await ask(dan, 'set-quota', { bytes: 100 });
  ok('an admin who is not the owner may not set it', r.status === 403 && /owner/.test(r.json.error) && H.store.meta('quota-default') === null, r.text);
  for (const bad of [-1, 1.5, '5', 'NaN', 2 ** 41, [5], { n: 1 }, true]) {
    r = await ask(carol, 'set-quota', { bytes: bad });
    ok('a quota of ' + JSON.stringify(bad) + ' is refused', r.status === 422 && /whole number|Say how many/.test(r.json.error) && H.store.meta('quota-default') === null, r.text);
  }
  r = await ask(carol, 'set-quota', {});
  ok('a quota with no number is refused', r.status === 422 && H.store.meta('quota-default') === null, r.text);
  r = await ask(carol, 'set-quota', { name: 'A', bytes: 5 });
  ok('a quota for a name that could not exist is refused', r.status === 422 && /letters/.test(r.json.error), r.text);
  r = await ask(carol, 'set-quota', { name: 7, bytes: 5 });
  ok('a name that is not text is refused', r.status === 422, r.text);
  // a second person with a small quota
  const erin = await person();
  await claim(erin, 'erin');
  r = await ask(carol, 'set-quota', { name: 'erin', bytes: 20000 });
  ok('the owner gives erin 20,000 bytes', r.status === 200 && r.json.quota === 20000 && r.json.override === true, r.text);
  const e1 = make(erin, { seq: 1, picture: jpg(10000, 3) });
  r = await publish(erin, 'erin', e1.manifest);
  const eTok = r.json.upload.token;
  ok('a manifest that fits is taken (about 10 KB of picture and a statement of a few KB)', r.status === 200 && r.json.live === false, r.text);
  r = await send('erin', e1.manifest.items.filter((i) => i.hash)[0].hash, jpg(10000, 3), eTok);
  ok('...and its piece completes it', r.status === 200 && r.json.live === true, r.text);
  const usedNow = H.store.liveBytes('erin');
  r = await ask(dan, 'quota', { name: 'erin' });
  ok('the admin sees the override and what is used', r.json.quota === 20000 && r.json.override === true && r.json.used === usedNow && usedNow > 10000 && usedNow < 20000, r.text);
  const e2 = make(erin, { seq: 2, picture: jpg(10000, 4) });
  r = await publish(erin, 'erin', e2.manifest);
  ok('replacing the picture with another of the same size is refused: the peak, the old and the new together, would pass the quota', r.status === 413 && /would take/.test(r.json.error) && /20 KB/.test(r.json.error) && H.store.pending('erin') === null && H.store.pub('erin').seq === 1, r.text);
  const e3 = make(erin, { seq: 2, picture: jpg(30000, 5) });
  r = await publish(erin, 'erin', e3.manifest);
  ok('a picture bigger than the whole quota is refused too, with the sentence naming the sizes', r.status === 413 && /may keep 20 KB/.test(r.json.error), r.text);
  r = await ask(carol, 'set-quota', { name: 'erin', bytes: 40000 });
  r = await publish(erin, 'erin', e2.manifest);
  ok('after the owner gives erin more room the same manifest is taken', r.status === 200 && r.json.live === false, r.text);
  { const eT = r.json.upload.token, eh = e2.manifest.items.filter((i) => i.hash)[0].hash, st0 = H.store.pending('erin').bytes;
    ok('...the statement of a waiting manifest counts as used', H.store.pendingBytes('erin') === st0 && st0 > 100);
    await put('erin', eh, 0, jpg(10000, 4).slice(0, 5000), eT);
    ok('...and so does each byte of its pieces that has come', H.store.pendingBytes('erin') === st0 + 5000 && (await ask(dan, 'quota', { name: 'erin' })).json.used === H.store.liveBytes('erin') + st0 + 5000);
    r = await put('erin', eh, 5000, jpg(10000, 4).slice(5000), eT); }
  ok('...and it completes', r.status === 200 && r.json.live === true && H.store.pieces('erin').length === 1);
  { // the quota is exact: the live bytes, the new statement and the pieces still to come, together
    await ask(carol, 'set-quota', { name: 'erin', bytes: 1000000 });
    r = await publish(erin, 'erin', make(erin, { seq: 3, picture: jpg(10000, 6) }).manifest);
    const stmt = H.store.pending('erin').bytes, live = H.store.liveBytes('erin'), exact = live + stmt + 10000;
    ok('(setup) a statement of known size and a picture of 10,000 bytes wait', r.status === 200 && r.json.live === false && stmt > 500, r.text.slice(0, 200) + ' stmt=' + stmt);
    await ask(carol, 'set-quota', { name: 'erin', bytes: exact - 1 });
    r = await publish(erin, 'erin', make(erin, { seq: 4, picture: jpg(10000, 7) }).manifest);
    ok('one byte under the exact need is refused (the statement counts)', r.status === 413 && H.store.pending('erin').seq === 3, r.text);
    await ask(carol, 'set-quota', { name: 'erin', bytes: exact });
    r = await publish(erin, 'erin', make(erin, { seq: 4, picture: jpg(10000, 7) }).manifest);
    ok('exactly the need is taken', r.status === 200 && r.json.live === false && H.store.pending('erin').seq === 4, r.text); }
  r = await ask(carol, 'set-quota', { name: 'erin', bytes: null });
  ok('an override taken away leaves the host\'s default', r.status === 200 && r.json.override === false && r.json.quota === 50 * 1024 * 1024, r.text);
  r = await ask(carol, 'set-quota', { bytes: 0 });
  ok('the owner sets the default for everybody to nothing', r.status === 200 && r.json.default === 0, r.text);
  r = await publish(alice, 'alice', make(alice, { seq: 12, bio: 'is there room' }).manifest);
  ok('then even a manifest with no picture is refused', r.status === 413 && /may keep 0 KB/.test(r.json.error), r.text);
  r = await ask(carol, 'set-quota', { bytes: null });
  ok('taking the default away puts back 50 MB', r.status === 200 && r.json.default === 50 * 1024 * 1024, r.text);
  r = await publish(alice, 'alice', make(alice, { seq: 12, bio: 'there is room' }).manifest);
  ok('...and publishing works again', r.status === 200 && r.json.live === true && r.json.seq === 12, r.text);
  ok('the quota numbers are the module\'s', pb.DEFAULT_QUOTA === 50 * 1024 * 1024 && pb.CHUNK_MAX === 262144);

  // ================================================================================================================
  // 9. Leaving a name takes what was published with it
  // ================================================================================================================
  { const m12 = make(alice, { seq: 13, picture: pic }), t12 = (await publish(alice, 'alice', m12.manifest)).json.upload.token;
    await send('alice', m12.manifest.items.filter((i) => i.hash)[0].hash, pic, t12); }
  r = await publish(alice, 'alice', make(alice, { seq: 14, picture: pic, banner: png(4000, 21) }).manifest);   // leaves one waiting, with a chunk of it here
  const hB14 = make(alice, { seq: 14, picture: pic, banner: png(4000, 21) }).manifest.items.filter((i) => i.kind === 'banner')[0].hash;
  await put('alice', hB14, 0, png(4000, 21).slice(0, 1500), r.json.upload.token);
  ok('(setup) alice has a published manifest, a piece, a waiting manifest and bytes of its banner', H.store.pub('alice') !== null && H.store.pieces('alice').length === 1 && H.store.pending('alice') !== null && H.store.pendingBytes('alice') > 1500);
  r = await leave(alice, 'alice');
  ok('alice leaves her name', r.status === 200 && r.json.record.attestation.status === 'released', r.text);
  ok('nothing of hers is kept: no manifest, no pieces, nothing waiting, no staged bytes', H.store.pub('alice') === null && H.store.pieces('alice').length === 0 && H.store.pending('alice') === null && H.store.pendingBytes('alice') === 0 && H.store.received('alice', hB14) === 0);
  r = await call('GET', '/@alice');
  ok('her page answers 410, as name.<host> does', r.status === 410 && /was left/.test(r.text), String(r.status));
  ok('...and so do her manifest and her pictures', (await call('GET', '/@alice/manifest')).status === 410 && (await call('GET', '/@alice/pieces/' + hPic)).status === 410);
  r = await publish(alice, 'alice', make(alice, { seq: 15 }).manifest);
  ok('she may not publish at a name she left', r.status === 410 && /was left/.test(r.json.error), r.text);
  r = await put('alice', hBan9, 0, ban9.slice(0, 10), tok9);
  ok('...and no ticket gives bytes to it', r.status === 410, r.text);
  r = await claim(alice, 'alice');
  ok('she takes the name back (the same identity may)', r.status === 200, r.text);
  r = await call('GET', '/@alice/manifest');
  ok('and there is nothing published at it: the old publication did not come back', r.status === 404 && H.store.pub('alice') === null, r.text);
  r = await publish(alice, 'alice', make(alice, { seq: 1, bio: 'again' }).manifest);
  ok('she publishes again from the version 1 (an older version than before the leaving is fine: the old data is gone)', r.status === 200 && r.json.live === true && r.json.seq === 1, r.text);

  // ================================================================================================================
  // 10. Other hosts, the owner's note about the claim, and the limits of one client
  // ================================================================================================================
  r = await call('GET', '/@erin/manifest');
  ok('erin\'s manifest is served by her name only', r.json.statement.msg.hello.name === 'erin' && (await call('GET', '/@alice/manifest')).json.statement.msg.hello.name === 'alice');
  r = await call('GET', '/@erin/pieces/' + hPic);
  ok('a piece of one name is not served under another', r.status === 404);
  await H.close();

  // the chunk limit is its own: a picture's requests do not use up the claim limit, and they have their own bucket
  { clock += HOUR;
    const H2 = await mkHost('b', { limits: { write: { capacity: 4, perSec: 0.001 }, upload: { capacity: 3, perSec: 0.001 } } });
    const saved = H; H = H2;
    const fay = await person();
    const c1 = await claim(fay, 'fay');
    const p0 = jpg(200000, 6), p1 = png(290000, 5), f1 = make(fay, { seq: 1, picture: p0, banner: p1 }), hs = f1.manifest.items.filter((i) => i.hash), hp = hs.filter((i) => i.kind === 'picture')[0].hash, hf = hs.filter((i) => i.kind === 'banner')[0].hash;
    const m1 = await publish(fay, 'fay', f1.manifest);
    ok('(setup) a claim and a manifest use two of the four writes', c1.status === 200 && m1.status === 200 && m1.json.need.length === 2, m1.text);
    const t = m1.json.upload.token, a = await put('fay', hp, 0, p0, t), b = await put('fay', hf, 0, p1.slice(0, pb.CHUNK_MAX), t), c = await put('fay', hf, pb.CHUNK_MAX, p1.slice(pb.CHUNK_MAX), t);
    ok('three chunks (a picture in one, a banner in two) go through their own bucket and finish the manifest', a.status === 200 && b.status === 200 && c.status === 200 && c.json.live === true, a.status + ' ' + b.status + ' ' + c.status + ' ' + c.text);
    const f2 = make(fay, { seq: 2, bio: 'x', banner: p1 });
    const w3 = await publish(fay, 'fay', f2.manifest);
    const w4 = await publish(fay, 'fay', make(fay, { seq: 3, bio: 'y', banner: p1 }).manifest);
    ok('the writes are still there for manifests: the third and the fourth are taken', w3.status === 200 && w4.status === 200, w3.status + ' ' + w4.status);
    const w5 = await publish(fay, 'fay', make(fay, { seq: 4, bio: 'z', banner: p1 }).manifest);
    ok('the fifth write is refused: too many requests', w5.status === 429, w5.text);
    const u4 = await put('fay', hf, 0, new Uint8Array(10), t);
    ok('a fourth chunk is refused by the upload bucket, not the write one', u4.status === 429, u4.text);
    await H2.close(); H = saved;
  }
  done('publish');
})().catch((e) => { console.error(e); process.exitCode = 1; });
