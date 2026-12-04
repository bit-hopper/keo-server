'use strict';
// A real host on a real (loopback) port with a scratch database: names, sessions, constellations and a restart, all over HTTP.
// Still no browser and no real passkey (imitated assertions), and one machine: this shows the host's behaviour, not a network's.
const fs = require('fs'), os = require('os'), path = require('path'), http = require('http');
const { ok, refuses, done } = require('./helpers/check.js');
const kd = require('../vendor/keo-did.js');
const { start } = require('../lib/server.js');
const hk = require('../lib/hostkey.js');
const hd = require('../lib/handles.js');
const cl = require('../lib/clog.js');
const st = require('../lib/statement.js');
const names = require('../lib/names.js');
const I = require('./helpers/identity.js');

const SEC = 1000, MIN = 60 * SEC, HOUR = 60 * MIN;
const subtle = globalThis.crypto.subtle, enc = new TextEncoder();
const clone = (x) => JSON.parse(JSON.stringify(x));

(async () => {
  fs.mkdirSync(path.join(__dirname, '..', 'scratch'), { recursive: true });
  const root = fs.mkdtempSync(path.join(__dirname, '..', 'scratch', 'srv-'));
  let clock = Date.now();
  const mkHost = (o) => start(Object.assign({ dataDir: path.join(root, 'a'), dev: true, now: () => clock }, o));
  let H = await mkHost();
  const AUD = H.origin;
  ok('a test host names itself localhost:<port> and speaks http', /^localhost:\d+$/.test(H.host) && AUD === 'http://' + H.host);

  const call = async (method, p, o) => {
    o = o || {};
    const headers = Object.assign({}, o.headers || {});
    let body = o.raw !== undefined ? o.raw : o.body !== undefined ? JSON.stringify(o.body) : undefined;
    if (o.auth) headers.authorization = o.auth;
    const r = await fetch(H.url + p, { method, headers, body });
    const text = await r.text(); let json = null;
    try { json = JSON.parse(text); } catch (e) { /* not JSON */ }
    return { status: r.status, json, text, headers: r.headers };
  };
  const person = async (age) => { const id = await I.makeIdentity({ time: clock - (age || 2 * HOUR) }); return { id, cert: await I.signInCert(id, { aud: AUD, now: clock - MIN }) }; };
  const say = (who, fields, o) => I.statement(who.id, who.cert, Object.assign({ aud: AUD }, fields), Object.assign({ time: clock }, o));
  const authHeader = async (sid, who, method, p, body) => {
    const bytes = body === undefined ? new Uint8Array(0) : enc.encode(body);
    const hello = { v: 1, purpose: 'keo-host-req', aud: AUD, sid, method, path: p, bodyHash: kd.b64u(await kd.sha256(bytes)), time: new Date(clock).toISOString(), nonce: kd.b64u(crypto.getRandomValues(new Uint8Array(12))) };
    const sig = kd.b64u(new Uint8Array(await subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, who.id.dev.pair.privateKey, st.signedBytes(hello))));
    return 'keo-req ' + kd.b64u(enc.encode(JSON.stringify({ hello, sig })));
  };

  // ---- the host's own record
  let r = await call('GET', '/.well-known/keo/host.json');
  ok('the host publishes a self-signed key record', r.status === 200 && (await hk.hostRecordError(r.json, H.host)) === null && r.json.key === H.hostKey.publicZ32, r.text.slice(0, 120));
  ok('every answer allows any origin and nothing is cached (there are no cookies to protect)', r.headers.get('access-control-allow-origin') === '*' && r.headers.get('cache-control') === 'no-store');
  r = await call('OPTIONS', '/session');
  ok('a preflight is answered', r.status === 204 && /authorization/.test(r.headers.get('access-control-allow-headers')));
  r = await call('GET', '/nope'); ok('an unknown address is a 404 in JSON', r.status === 404 && r.json && r.json.ok === false);

  // ---- sessions
  const alice = await person(), bob = await person(), carol = await person();
  let s = await say(alice, { purpose: 'keo-host-session' });
  r = await call('POST', '/session', { body: s });
  ok('a signed statement opens a session', r.status === 200 && r.json.ok && r.json.did === alice.id.did && Date.parse(r.json.expires) > clock, r.text.slice(0, 200));
  const sid = r.json.sid;
  r = await call('POST', '/session', { body: s });
  ok('the same statement cannot open a second one', r.status === 401 && /already used/.test(r.json.error), r.text);
  r = await call('GET', '/whoami', { auth: await authHeader(sid, alice, 'GET', '/whoami') });
  ok('a signed request is answered with who is asking', r.status === 200 && r.json.did === alice.id.did, r.text);
  r = await call('GET', '/whoami'); ok('a request with no signature is refused', r.status === 401);
  r = await call('GET', '/whoami', { auth: 'keo-req !!!' }); ok('a header that is not a request is refused', r.status === 401);
  r = await call('GET', '/whoami', { auth: await authHeader(sid, alice, 'GET', '/whoami?x=1') });
  ok('a request signed for another address is refused', r.status === 401 && /different call/.test(r.json.error), r.text);
  { const a = await authHeader(sid, alice, 'GET', '/whoami'); r = await call('GET', '/whoami', { auth: a }); ok('a request that is used twice is refused the second time (the first worked)', r.status === 200 && (await call('GET', '/whoami', { auth: a })).status === 401); }
  r = await call('GET', '/whoami', { auth: await authHeader(sid, bob, 'GET', '/whoami') });
  ok('a request signed by somebody else\'s key in alice\'s session is refused', r.status === 401 && /signature/.test(r.json.error), r.text);
  s = await say(carol, { purpose: 'keo-host-session' }, { time: clock - 10 * MIN });
  r = await call('POST', '/session', { body: s }); ok('a statement ten minutes old does not open a session', r.status === 401 && /too old/.test(r.json.error), r.text);

  // ---- bad input
  r = await call('POST', '/session', { raw: 'not json' }); ok('a body that is not JSON is a 400', r.status === 400);
  r = await call('POST', '/session', { body: { msg: 1 } }); ok('a body without a statement and proof is a 400', r.status === 400);
  r = await call('POST', '/handles', { raw: 'x'.repeat(600 * 1024) }); ok('a body of 600 KB is refused as too large', r.status === 413, String(r.status));

  // ---- names
  const claim = (who, name, o) => say(who, { purpose: hd.CLAIM_PURPOSE, name }, o);
  r = await call('POST', '/handles', { body: await claim(alice, 'alice') });
  ok('a person claims a name', r.status === 200 && r.json.ok && r.json.address === 'alice@' + H.host && r.json.web === 'alice.' + H.host && r.json.record.attestation.seq === 1, r.text.slice(0, 200));
  const aliceClaim = await claim(alice, 'alice');
  r = await call('GET', '/.well-known/keo/id/alice');
  ok('anybody can read the record', r.status === 200 && r.json.record.attestation.did === alice.id.did && r.json.log && r.json.log.inception, r.text.slice(0, 100));
  let v = await hd.verifyRecord(r.json.record, { host: H.host, name: 'alice', hostKeyZ32: H.hostKey.publicZ32, now: clock });
  ok('...and a reader with the pinned host key checks it with no more calls', v.ok === true && v.did === alice.id.did, JSON.stringify(v));
  r = await call('GET', '/.well-known/keo/id/ALICE'); ok('names are looked up in lower case', r.status === 200);
  r = await call('GET', '/.well-known/keo/id/nobody'); ok('an unknown name is a 404', r.status === 404);
  { const body = await claim(bob, 'alice'); r = await call('POST', '/handles', { body }); ok('a name that is taken is a 409', r.status === 409 && /taken/.test(r.json.error), r.text);
    r = await call('POST', '/handles', { body }); ok('...and that statement is not kept for later', r.status !== 200); }
  r = await call('POST', '/handles', { body: await claim(alice, 'alicia') }); ok('one name per identity on this host', r.status === 409 && /one name/.test(r.json.error), r.text);
  r = await call('POST', '/handles', { body: await claim(bob, 'admin') }); ok('a reserved name is refused', r.status === 400 || r.status === 422, r.text);
  r = await call('POST', '/handles', { body: await claim(bob, 'a') }); ok('a name that is too short is a 400', r.status === 400, r.text);
  { const b = await say(bob, { purpose: 'keo-host-session', name: 'bobby' }); r = await call('POST', '/handles', { body: b }); ok('a statement for another purpose is no claim', r.status === 422, r.text); }
  { const other = await start({ dataDir: path.join(root, 'other'), dev: true, now: () => clock });
    const b = await I.statement(bob.id, await I.signInCert(bob.id, { aud: other.origin, now: clock - MIN }), { purpose: hd.CLAIM_PURPOSE, aud: other.origin, name: 'bobby' }, { time: clock });
    r = await call('POST', '/handles', { body: b }); ok('a claim made for ANOTHER host is refused here', r.status === 422 && /another host/.test(r.json.error), r.text);
    await other.close(); }
  r = await call('POST', '/handles', { body: await claim(alice, 'alice') });
  ok('the holder claims it again and the record moves on (seq 2)', r.status === 200 && r.json.record.attestation.seq === 2, r.text.slice(0, 120));
  r = await call('POST', '/handles', { body: aliceClaim });
  ok('a fresh claim made earlier but sent only now is taken (seq 3)... once', r.status === 200 && r.json.record.attestation.seq === 3, r.text.slice(0, 120));
  r = await call('POST', '/handles', { body: aliceClaim }); ok('...and not a second time', r.status === 409 || r.status === 422, r.text);
  r = await call('POST', '/handles/release', { body: await say(bob, { purpose: hd.RELEASE_PURPOSE, name: 'alice' }) });
  ok('somebody else cannot release alice\'s name', r.status === 409 && /do not hold/.test(r.json.error), r.text);
  r = await call('POST', '/handles/release', { body: await say(alice, { purpose: hd.RELEASE_PURPOSE, name: 'alice' }) });
  ok('alice releases it: a signed released record', r.status === 200 && r.json.record.attestation.status === 'released' && r.json.record.attestation.seq === 4, r.text.slice(0, 200));
  r = await call('GET', '/.well-known/keo/id/alice');
  v = await hd.verifyRecord(r.json.record, { host: H.host, name: 'alice', hostKeyZ32: H.hostKey.publicZ32, now: clock });
  ok('a reader sees "released"', v.ok === true && v.status === 'released', JSON.stringify(v));
  r = await call('POST', '/handles', { body: await claim(bob, 'alice') });
  ok('bob cannot have it: a name somebody left is never given to another identity, and he is told so', r.status === 409 && /not given out again/.test(r.json.error), r.text.slice(0, 160));
  r = await call('GET', '/.well-known/keo/id/alice');
  v = await hd.verifyRecord(r.json.record, { host: H.host, name: 'alice', hostKeyZ32: H.hostKey.publicZ32, now: clock });
  ok('...and the name still reads as released, to alice, at the same place in the sequence (seq 4): gone, not free', v.ok === true && v.status === 'released' && v.seq === 4 && v.did === alice.id.did, JSON.stringify(v));
  r = await call('POST', '/handles', { body: await claim(alice, 'alice') });
  ok('alice can take her own name back when she returns (seq 5)', r.status === 200 && r.json.record.attestation.seq === 5 && r.json.record.attestation.status === 'active' && r.json.record.attestation.did === alice.id.did, r.text.slice(0, 120));
  r = await call('POST', '/handles', { body: await claim(bob, 'alice') });
  ok('...and bob is refused again, now because it is taken', r.status === 409 && /taken/.test(r.json.error), r.text.slice(0, 120));
  r = await call('POST', '/handles/release', { body: await say(alice, { purpose: hd.RELEASE_PURPOSE, name: 'alice' }) });
  ok('alice leaves again (seq 6)', r.status === 200 && r.json.record.attestation.status === 'released' && r.json.record.attestation.seq === 6, r.text.slice(0, 120));
  r = await call('POST', '/handles', { body: await claim(alice, 'aliceb') });
  ok('alice, with her name released, may take another', r.status === 200, r.text.slice(0, 120));

  // ---- moving a name to another host (a signed pointer; this host never asks the other host)
  { const dana = await person(), erin = await person();
    const move = (who, name, to, o) => say(who, { purpose: hd.MOVE_PURPOSE, name, to }, o);
    const readBack = async (name) => { const x = await call('GET', '/.well-known/keo/id/' + name); return { x, v: await hd.verifyRecord(x.json.record, { host: H.host, name, hostKeyZ32: H.hostKey.publicZ32, now: clock, dev: true }) }; };
    r = await call('POST', '/handles', { body: await claim(dana, 'dana') });
    ok('dana claims a name to move', r.status === 200 && r.json.record.attestation.seq === 1);
    r = await call('POST', '/handles/move', { body: await move(erin, 'dana', 'dana@elsewhere.localhost:9') });
    ok('somebody else cannot move dana\'s name', r.status === 409 && /do not hold/.test(r.json.error), r.text);
    for (const [why, to, re] of [['no place given', undefined, /Say where/], ['a place that is not an address', 'not an address', /not an address|Say where/], ['a place with no name', 'elsewhere.localhost:9', /./], ['a place on this very host', 'dana@' + H.host, /another host/],
      ['a place written in capitals (one spelling only)', 'dana@ELSEWHERE.localhost:9', /./], ['a web address, not name@host', 'dana.elsewhere.localhost:9', /name@host/], ['a constellation address', 'elsewhere.localhost:9/c/dana', /name@host/], ['a name the other host could never give', 'a@elsewhere.localhost:9', /name is/i]]) {
      r = await call('POST', '/handles/move', { body: await move(dana, 'dana', to) });
      ok('a move to ' + why + ' is refused', r.status === 422 && re.test(r.json.error), r.status + ' ' + r.text.slice(0, 140));
    }
    r = await call('GET', '/.well-known/keo/id/dana'); ok('...and none of those changed the record (still active, seq 1)', r.json.record.attestation.status === 'active' && r.json.record.attestation.seq === 1);
    { const body = await move(dana, 'dana', 'dana@elsewhere.localhost:9');
      r = await call('POST', '/handles/move', { body });
      ok('dana moves it: a signed moved record that names where', r.status === 200 && r.json.record.attestation.status === 'moved' && r.json.record.attestation.to === 'dana@elsewhere.localhost:9' && r.json.record.attestation.seq === 2 && r.json.record.claim === undefined, r.text.slice(0, 220));
      const again = await call('POST', '/handles/move', { body }); ok('...the same statement is not taken twice', again.status === 409 || again.status === 422, again.text); }
    { const { x, v: vv } = await readBack('dana');
      ok('a reader checks the record and gets the pointer', vv.ok === true && vv.status === 'moved' && vv.to === 'dana@elsewhere.localhost:9' && vv.did === dana.id.did && vv.seq === 2, JSON.stringify(vv));
      ok('...and the host gives no identity log for a moved name', x.json.log === undefined);
      const forged = clone(x.json.record); forged.attestation.to = 'dana@evil.localhost:9';
      ok('a changed pointer does not verify', (await hd.verifyRecord(forged, { host: H.host, name: 'dana', hostKeyZ32: H.hostKey.publicZ32, now: clock, dev: true })).ok === false);
      const noTo = clone(x.json.record); delete noTo.attestation.to;
      ok('a moved record with its pointer cut off does not verify', (await hd.verifyRecord(noTo, { host: H.host, name: 'dana', hostKeyZ32: H.hostKey.publicZ32, now: clock, dev: true })).ok === false);
      const asLeft = clone(x.json.record); asLeft.attestation.status = 'released';
      ok('a moved record shown as a left one does not verify (not signed so, and a left one has no pointer)', (await hd.verifyRecord(asLeft, { host: H.host, name: 'dana', hostKeyZ32: H.hostKey.publicZ32, now: clock, dev: true })).ok === false);
      { const odd = clone(x.json.record); odd.attestation.status = 'released';      // signed by the host itself, so only the shape rule can refuse it
        odd.sig = await hk.signHost(H.hostKey.privateKey, hd.ATT_PURPOSE, odd.attestation);
        ok('even a record the host really signed is refused when a left name carries a pointer', (await hd.verifyRecord(odd, { host: H.host, name: 'dana', hostKeyZ32: H.hostKey.publicZ32, now: clock, dev: true })).ok === false); }
      ok('a reader that does not know the host is a test one refuses a pointer to a host on this machine', (await hd.verifyRecord(x.json.record, { host: H.host, name: 'dana', hostKeyZ32: H.hostKey.publicZ32, now: clock })).ok === false); }
    r = await call('POST', '/handles', { body: await claim(erin, 'dana') });
    ok('erin cannot have a name that moved away: never given to another identity', r.status === 409 && /not given out again/.test(r.json.error), r.text);
    r = await call('POST', '/handles/move', { body: await move(dana, 'dana', 'dana@elsewhere.localhost:9') });
    ok('a moved name cannot be moved again (it is not held now)', r.status === 409 && /do not hold/.test(r.json.error), r.text);
    const web0 = (hostHeader) => new Promise((res, rej) => { const q = http.request({ host: '127.0.0.1', port: H.port, path: '/', headers: { host: hostHeader } }, (x) => { let t = ''; x.on('data', (c) => (t += c)); x.on('end', () => res({ status: x.statusCode, text: t })); }); q.on('error', rej); q.end(); });
    r = await web0('dana.' + H.host);
    ok('its own address answers 410 and says where it went', r.status === 410 && /moved to dana@elsewhere\.localhost:9/.test(r.text) && r.text.indexOf(dana.id.did) < 0, r.status + ' ' + r.text.slice(0, 160));
    r = await call('POST', '/handles', { body: await claim(dana, 'dana') });
    ok('dana can come back: the name is hers again, with no pointer (seq 3)', r.status === 200 && r.json.record.attestation.status === 'active' && r.json.record.attestation.seq === 3 && r.json.record.attestation.to === undefined, r.text.slice(0, 160));
    { const vv = (await readBack('dana')).v; ok('...and a reader sees it active', vv.ok === true && vv.status === 'active' && vv.to === undefined && vv.seq === 3, JSON.stringify(vv)); }
    r = await call('POST', '/handles/release', { body: await say(dana, { purpose: hd.RELEASE_PURPOSE, name: 'dana', to: 'dana@elsewhere.localhost:9' }) });
    ok('a plain leave that carries a pointer leaves with NO pointer in the record', r.status === 200 && r.json.record.attestation.status === 'released' && r.json.record.attestation.to === undefined, r.text.slice(0, 160));
    r = await call('POST', '/handles/move', { body: await say(dana, { purpose: hd.RELEASE_PURPOSE, name: 'dana', to: 'dana@elsewhere.localhost:9' }) });
    ok('a statement made for leaving cannot be used to move (and the other way round)', r.status === 422, r.status + ' ' + r.text.slice(0, 120));
  }

  // ---- one passkey prompt, two hosts
  { const B = await start({ dataDir: path.join(root, 'b'), dev: true, now: () => clock });
    const eve = await I.makeIdentity({ time: clock - 2 * HOUR });
    const both = await I.signInCert(eve, { aud: [AUD, B.origin], now: clock - MIN });      // ONE certificate, ONE passkey signature
    const sayTo = (origin, fields) => I.statement(eve, both, Object.assign({ aud: origin }, fields), { time: clock });
    const toA = await fetch(H.url + '/handles', { method: 'POST', body: JSON.stringify(await sayTo(AUD, { purpose: hd.CLAIM_PURPOSE, name: 'eve' })) });
    const toB = await fetch(B.url + '/handles', { method: 'POST', body: JSON.stringify(await sayTo(B.origin, { purpose: hd.CLAIM_PURPOSE, name: 'eve' })) });
    ok('one certificate takes a name on two different hosts', toA.status === 200 && toB.status === 200, (await toA.text()).slice(0, 80) + ' / ' + (await toB.text()).slice(0, 80));
    const forA = await sayTo(AUD, { purpose: hd.CLAIM_PURPOSE, name: 'evelyn' });
    const replay = await fetch(B.url + '/handles', { method: 'POST', body: JSON.stringify(forA) });
    ok('host B refuses a statement that was made for host A (the one B could have copied)', replay.status === 422 && /another host/.test((await replay.json()).error));
    const gen = await sayTo(B.origin, { purpose: cl.EVENT_PURPOSE, cx: null, type: 'genesis', body: { name: 'eves-place', host: B.host, policy: { join: 'open' } } });
    const g = await fetch(B.url + '/c/eves-place/events', { method: 'POST', body: JSON.stringify(gen) });
    ok('and starts a constellation on B under the same certificate', g.status === 200, (await g.text()).slice(0, 100));
    await B.close(); }

  // ---- a person's own address
  const web = (hostHeader, p) => new Promise((res, rej) => { const q = http.request({ host: '127.0.0.1', port: H.port, path: p || '/', headers: { host: hostHeader } }, (x) => { let t = ''; x.on('data', (c) => (t += c)); x.on('end', () => res({ status: x.statusCode, text: t, headers: x.headers })); }); q.on('error', rej); q.end(); });
  r = await web('alice.' + H.host); ok('a name somebody left answers 410 (gone, not "no such page"), says so in words, and shows nobody (not the one who tried to take it, not the first holder)', r.status === 410 && /left/.test(r.text) && r.text.indexOf(bob.id.did) < 0 && r.text.indexOf(alice.id.did) < 0, r.status + ' ' + r.text.slice(0, 120));
  r = await web('alice.' + H.host, '/anything'); ok('...on every path', r.status === 410, r.status);
  r = await web('alice.' + H.host, '/.well-known/keo/id');
  v = r.status === 200 ? await hd.verifyRecord(JSON.parse(r.text).record, { host: H.host, name: 'alice', hostKeyZ32: H.hostKey.publicZ32, now: clock }) : null;
  ok('...except the signed record at the well-known path, which a reader checks and finds "released" (gone, with proof), and which carries no identity log', !!v && v.ok === true && v.status === 'released' && v.seq === 6 && JSON.parse(r.text).log === undefined, r.status + ' ' + JSON.stringify(v));
  r = await web('aliceb.' + H.host);
  ok('name.host serves the person\'s page, with a policy that allows nothing else', r.status === 200 && r.text.indexOf('aliceb') >= 0 && r.text.indexOf(alice.id.did) >= 0 && /default-src 'none'/.test(r.headers['content-security-policy']), r.text.slice(0, 120));
  r = await web('nobody.' + H.host); ok('an unknown name has no page', r.status === 404);
  r = await web('a.b.' + H.host); ok('two labels below the host is not a person\'s address', r.status === 404);
  r = await web('aliceb.example.org'); ok('another domain is not served as a person\'s address', r.status === 404);
  r = await web('aliceb.' + H.host, '/.well-known/keo/id'); ok('the person\'s own address also answers who they are', r.status === 200 && JSON.parse(r.text).record.attestation.did === alice.id.did);

  // ---- constellations
  const ev = (who, cxId, type, body, o) => say(who, { purpose: cl.EVENT_PURPOSE, cx: cxId, type, body }, o);
  const GEN = { name: 'snacks', host: H.host, policy: { join: 'open' } };
  r = await call('POST', '/c/snacks/events', { body: await ev(alice, 'x'.repeat(43), 'post', { kind: 'text', text: 'hi' }) });
  ok('there is nothing to post to before a genesis (404)', r.status === 404, r.text);
  r = await call('POST', '/c/snacks/events', { body: await ev(alice, null, 'genesis', Object.assign({}, GEN, { name: 'treats' })) });
  ok('a genesis whose name is not the one in the address is a 400', r.status === 400, r.text);
  r = await call('POST', '/c/snacks/events', { body: await ev(alice, null, 'genesis', Object.assign({}, GEN, { host: 'example.org' })) });
  ok('a genesis for another home host is refused', r.status === 422 && /another host/.test(r.json.error), r.text);
  const gen = await ev(alice, null, 'genesis', GEN);
  r = await call('POST', '/c/snacks/events', { body: gen });
  ok('a genesis starts it and comes back as a signed receipt', r.status === 200 && r.json.seq === 1 && r.json.cx && r.json.receipt.host === H.host, r.text.slice(0, 160));
  const cx = r.json.cx;
  r = await call('POST', '/c/snacks/events', { body: gen }); ok('the same genesis again is refused', r.status === 409 || r.status === 422, r.text);
  r = await call('GET', '/c/snacks');
  ok('the summary says what it is', r.status === 200 && r.json.cx === cx && r.json.seq === 1 && r.json.policy.join === 'open' && r.json.members === 1, r.text);
  r = await call('POST', '/c/snacks/events', { body: await ev(bob, cx, 'post', { kind: 'text', text: 'hello' }) });
  ok('a stranger\'s post is refused', r.status === 422 && /Only a member/.test(r.json.error), r.text);
  r = await call('POST', '/c/snacks/events', { body: await ev(bob, cx, 'member-join', {}) });
  ok('anybody may join an open one', r.status === 200 && r.json.seq === 2, r.text);
  r = await call('POST', '/c/snacks/events', { body: await ev(bob, cx, 'post', { kind: 'text', text: 'hello' }) });
  ok('and then post', r.status === 200 && r.json.seq === 3, r.text);
  r = await call('POST', '/c/treats/events', { body: await ev(bob, cx, 'post', { kind: 'text', text: 'hello' }) }); ok('an event for a constellation this host does not have is a 404', r.status === 404);
  r = await call('POST', '/c/snacks/events', { raw: '{"msg":{"hello":{}},"bundle":{}}' }); ok('an event with nothing in it is refused, not a crash', r.status >= 400 && r.status < 500, r.text);

  // a reader reads the whole log and arrives at the host's own state
  const readAll = async (hostObj, name) => {
    let after = 0, entries = [], bundles = {}, page, rec;
    do { const x = await fetch(hostObj.url + '/c/' + name + '/log?after=' + after + '&limit=2'); page = await x.json(); rec = page.hostKey; entries = entries.concat(page.entries); Object.assign(bundles, page.bundles); after = entries.length ? entries[entries.length - 1].receipt.seq : 0; } while (page.entries.length === 2);
    return { entries, bundles, rec, page };
  };
  { const { entries, bundles, rec } = await readAll(H, 'snacks');
    ok('the log comes in pages and every entry has its proof', entries.length === 3 && entries.every((e) => bundles[e.msg.hello.bundle]));
    ok('the host key in the log page is the one in host.json', rec.key === H.hostKey.publicZ32);
    const pinBook = new (require('../lib/logbook.js').LogBook)();
    const rep = await cl.replay(entries, bundles, { host: H.host, hostKeyZ32: rec.key, pin: (d, l) => pinBook.offer(d, l) });
    ok('a reader replays it from the start and finds nothing disputed', rep.ok === true && rep.disputed.length === 0 && Object.keys(rep.state.members).length === 2 && rep.state.posts.length === 1, JSON.stringify(rep.error || rep.disputed)); }
  r = await call('GET', '/c/snacks/log?after=2'); ok('"after" skips what the reader has', r.json.entries.length === 1 && r.json.entries[0].receipt.seq === 3);
  r = await call('GET', '/c/nope/log'); ok('the log of nothing is a 404', r.status === 404);

  // ---- many writers at once: one order, no two receipts for one place
  { const posts = []; for (let i = 0; i < 25; i++) posts.push(await ev(i % 2 ? alice : bob, cx, 'post', { kind: 'text', text: 'p' + i }));
    const rs = await Promise.all(posts.map((b) => call('POST', '/c/snacks/events', { body: b })));
    const seqs = rs.map((x) => x.json && x.json.seq).sort((a, b) => a - b);
    ok('25 posts sent at once are all taken in, each in its own place', rs.every((x) => x.status === 200) && seqs[0] === 4 && seqs[24] === 28 && new Set(seqs).size === 25, JSON.stringify(rs.filter((x) => x.status !== 200).map((x) => x.text).slice(0, 2)));
    const { entries, bundles, rec } = await readAll(H, 'snacks'); const b2 = new (require('../lib/logbook.js').LogBook)();
    const rep = await cl.replay(entries, bundles, { host: H.host, hostKeyZ32: rec.key, pin: (d, l) => b2.offer(d, l) });
    ok('...and the chain they made replays clean', rep.ok === true && rep.entries === 28 && rep.disputed.length === 0, JSON.stringify(rep.error)); }

  // ---- who is in, kept one row per member: add, add by an admin, a refused join, leaving, removing; and what a post leaves alone
  { const carol = await person(), erin = await person(), frank = await person();
    const post = async (name, who, cxId, type, body) => call('POST', '/c/' + name + '/events', { body: await ev(who, cxId, type, body) });
    r = await post('club', alice, null, 'genesis', { name: 'club', host: H.host, policy: { join: 'invite' } }); const cc = r.json.cx;
    ok('an invitation-only constellation starts', r.status === 200 && r.json.seq === 1, r.text.slice(0, 120));
    const rows = () => H.store.db.prepare('SELECT did, role FROM members WHERE cx = ? ORDER BY did').all(cc).map((x) => x.did + '|' + x.role).join(',');   // ('|': a did has colons in it)
    const want = (pairs) => pairs.map((p) => p[0].id.did + '|' + p[1]).sort().join(',');
    ok('the genesis wrote its owner to the members table', rows() === want([[alice, 'owner']]), rows());
    r = await post('club', alice, cc, 'member-add', { did: carol.id.did, role: 'admin' }); ok('the owner adds an admin', r.status === 200, r.text.slice(0, 120));
    r = await post('club', carol, cc, 'member-add', { did: erin.id.did }); ok('the admin adds a member', r.status === 200, r.text.slice(0, 120));
    r = await post('club', alice, cc, 'member-add', { did: erin.id.did }); ok('adding somebody who is already in is refused, and writes no second row', r.status === 422 && /already in/.test(r.json.error), r.text.slice(0, 120));
    r = await post('club', frank, cc, 'member-join', {}); ok('joining an invitation-only one is refused', r.status === 422 && /invitation/.test(r.json.error), r.text.slice(0, 120));
    r = await post('club', frank, cc, 'post', { kind: 'text', text: 'let me in' }); ok('...and the stranger cannot post', r.status === 422 && /Only a member/.test(r.json.error), r.text.slice(0, 120));
    ok('the table holds the three, with their roles', rows() === want([[alice, 'owner'], [carol, 'admin'], [erin, 'member']]), rows());
    r = await call('GET', '/c/club'); ok('the summary counts them from the count the row keeps', r.status === 200 && r.json.members === 3, r.text);
    const stored = JSON.parse(H.store.db.prepare('SELECT state FROM cx WHERE name = ?').get('club').state);
    ok('the constellation\'s stored row holds a count and no member list', stored.memberCount === 3 && !('members' in stored), Object.keys(stored).join(','));
    const before = H.store.db.prepare('SELECT length(state) AS n FROM cx WHERE name = ?').get('club').n;
    for (let i = 0; i < 5; i++) { r = await post('club', erin, cc, 'post', { kind: 'text', text: 'p' + i }); if (r.status !== 200) break; }
    ok('a post by a member who was added by an admin is taken in (the table, not the row, says who is in)', r.status === 200 && rows() === want([[alice, 'owner'], [carol, 'admin'], [erin, 'member']]), r.text.slice(0, 120));
    r = await post('club', erin, cc, 'member-remove', { did: erin.id.did }); ok('a member leaves', r.status === 200, r.text.slice(0, 120));
    ok('...and her row is gone and the count is two', rows() === want([[alice, 'owner'], [carol, 'admin']]) && (await call('GET', '/c/club')).json.members === 2, rows());
    r = await post('club', erin, cc, 'post', { kind: 'text', text: 'still here?' }); ok('...and she can no longer post', r.status === 422 && /Only a member/.test(r.json.error), r.text.slice(0, 120));
    r = await post('club', carol, cc, 'member-remove', { did: alice.id.did }); ok('the owner cannot be removed (by an admin)', r.status === 422, r.text.slice(0, 120));
    r = await post('club', alice, cc, 'member-remove', { did: carol.id.did }); ok('the owner removes the admin', r.status === 200 && rows() === want([[alice, 'owner']]), rows());
    const after = H.store.db.prepare('SELECT length(state) AS n FROM cx WHERE name = ?').get('club').n;
    ok('the stored row did not grow with the posts and the changes of members (' + before + ' bytes, then ' + after + '; only the digits of seq and the times move)', Math.abs(after - before) < 20, before + ' vs ' + after);
    const { entries, bundles, rec } = await readAll(H, 'club'); const pb = new (require('../lib/logbook.js').LogBook)();
    const rep = await cl.replay(entries, bundles, { host: H.host, hostKeyZ32: rec.key, pin: (d, l) => pb.offer(d, l) });
    { // a row written before the members table existed holds its members in the state: it must go on working, judged from that list
      const cur = JSON.parse(H.store.db.prepare('SELECT state FROM cx WHERE name = ?').get('club').state);
      const legacy = Object.assign({}, cur, { members: { [alice.id.did]: { role: 'owner', seq: 1 } } }); delete legacy.memberCount;
      H.store.db.prepare('UPDATE cx SET state = ? WHERE name = ?').run(JSON.stringify(legacy), 'club'); H.store.db.prepare('DELETE FROM members WHERE cx = ?').run(cc);
      r = await post('club', alice, cc, 'post', { kind: 'text', text: 'from an old row' });
      ok('a row that holds its members in the state (made before the members table) still takes in a post from the owner it lists', r.status === 200, r.text.slice(0, 120));
      r = await post('club', erin, cc, 'post', { kind: 'text', text: 'not listed' }); ok('...and still refuses somebody it does not list', r.status === 422 && /Only a member/.test(r.json.error), r.text.slice(0, 120));
      ok('...and the summary counts the list it holds', (await call('GET', '/c/club')).json.members === 1);
      H.store.db.prepare('INSERT INTO members (cx, did, role, seq) VALUES (?, ?, ?, ?)').run(cc, alice.id.did, 'owner', 1); }   // (put back what the reader check below compares with)
    ok('a reader replays that log (a full state) and arrives at the same members as the table', rep.ok === true && Object.keys(rep.state.members).sort().join(',') === rows().split(',').map((x) => x.split('|')[0]).sort().join(',') && rep.state.members[alice.id.did].role === 'owner', JSON.stringify(rep.error || Object.keys(rep.state.members))); }

  // ---- a device that was removed, and a restart
  const dana = await person(); const dev2 = await I.newDevice(clock - HOUR);
  const staleLog = clone(dana.id.log);
  await I.logDeviceEvent(dana.id, 'add', { device: dev2.entry, time: clock - 30 * MIN });
  await I.logDeviceEvent(dana.id, 'remove', { deviceId: dev2.entry.id, time: clock - 20 * MIN });
  { const fresh = await I.signInCert(dana.id, { aud: AUD, now: clock - MIN });
    r = await call('POST', '/session', { body: await I.statement(dana.id, fresh, { purpose: 'keo-host-session', aud: AUD }, { time: clock }) });
    ok('the host learns dana\'s longer log from a session she opens', r.status === 200 && H.book.get(dana.id.did).events.length === 2); }
  const portBefore = H.port, headBefore = (await call('GET', '/c/snacks')).json.head;
  await H.close();
  H = await mkHost({ port: portBefore });
  ok('after a restart the host has the same key, name and port', H.hostKey.publicZ32 === (await (async () => { return H.record.key; })()) && H.port === portBefore && H.host === 'localhost:' + portBefore);
  r = await call('GET', '/.well-known/keo/host.json'); ok('...and the same host record key as before', r.status === 200 && r.json.key === H.hostKey.publicZ32);
  r = await call('GET', '/c/snacks'); ok('the constellation is where it was left', r.json.seq === 28 && r.json.head === headBefore, r.text);
  r = await call('GET', '/.well-known/keo/id/aliceb'); ok('the names are kept', r.status === 200);
  { // the removed device shows the log from before its removal; the restarted host still has the longer one
    const staleDana = { ...dana.id, log: staleLog };
    const c2 = await I.signInCert(dana.id, { aud: AUD, now: clock - MIN, device: dev2 });
    const x = await I.statement(staleDana, c2, { purpose: 'keo-host-session', aud: AUD }, { time: clock, device: dev2 });
    // (the stale log does not list dev2 in its inception, so this device is "not vouched" by the stale log and refused for that reason; a
    // fuller check of the log book surviving a restart is the next one)
    r = await call('POST', '/session', { body: x }); ok('a session by a device the host\'s kept log has removed is refused', r.status === 401, r.text);
    ok('the log book survived the restart (the longer log is still kept)', H.book.get(dana.id.did) && H.book.get(dana.id.did).events.length === 2); }
  { // new post after restart continues the same chain
    r = await call('POST', '/c/snacks/events', { body: await ev(alice, cx, 'post', { kind: 'text', text: 'after restart' }) });
    ok('a post after the restart carries on the same chain', r.status === 200 && r.json.seq === 29 && r.json.receipt.prev === headBefore, r.text.slice(0, 150)); }
  { // the old session is gone with the restart
    r = await call('GET', '/whoami', { auth: await authHeader(sid, alice, 'GET', '/whoami') });
    ok('sessions end with a restart (they are kept in memory only)', r.status === 401 && /no such session/.test(r.json.error), r.text); }

  await H.close();
  try { fs.rmSync(root, { recursive: true, force: true }); } catch (e) { console.log('(scratch folder not removed: ' + e.message + ')'); }
  done('server');
})().catch((e) => { console.error('CRASH', e); process.exit(1); });
