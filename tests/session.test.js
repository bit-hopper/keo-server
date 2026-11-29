'use strict';
// No browser, no network: opening a session with one full statement, then signed requests.
const { ok, refuses, done } = require('./helpers/check.js');
const kd = require('../vendor/keo-did.js');
const { Sessions, SESSION_PURPOSE, REQUEST_PURPOSE } = require('../lib/session.js');
const st = require('../lib/statement.js');
const names = require('../lib/names.js');
const I = require('./helpers/identity.js');

const HOST = 'tinylil.world', AUD = names.originOf(HOST);
const T0 = Date.UTC(2026, 10, 29, 12, 0, 0), MIN = 60 * 1000, HOUR = 60 * MIN;
const subtle = globalThis.crypto.subtle, enc = new TextEncoder();

(async () => {
  let clock = T0;
  const alice = await I.makeIdentity({ time: T0 - HOUR });
  const cert = await I.signInCert(alice, { aud: AUD, now: T0 - MIN });
  const S = new Sessions({ host: HOST, now: () => clock });
  const open = (o) => I.statement(alice, cert, { purpose: SESSION_PURPOSE, aud: AUD }, Object.assign({ time: clock }, o));

  // a request as the shell would sign it
  const req = async (sid, method, path, body, o) => {
    o = o || {};
    const bytes = body === undefined ? new Uint8Array(0) : enc.encode(body);
    const hello = Object.assign({ v: 1, purpose: REQUEST_PURPOSE, aud: AUD, sid, method, path, bodyHash: kd.b64u(await kd.sha256(bytes)), time: new Date(clock).toISOString(), nonce: kd.b64u(crypto.getRandomValues(new Uint8Array(12))) }, o.fields || {});
    const sig = kd.b64u(new Uint8Array(await subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, (o.device || alice.dev).pair.privateKey, st.signedBytes(hello))));
    return { msg: { hello, sig }, actual: { method, path, body: bytes } };
  };

  let s = await open();
  let r = await S.open(s.msg, s.bundle);
  ok('a statement opens a session', r.ok === true && typeof r.sid === 'string' && r.did === alice.did, JSON.stringify(r));
  ok('the session ends with the certificate or in an hour, whichever is first', r.expires === clock + HOUR);
  const sid = r.sid;
  await refuses('the same opening statement cannot be used twice', S.open(s.msg, s.bundle), 'already used');
  await refuses('a login statement for another purpose does not open a session', (async () => { const x = await I.statement(alice, cert, { purpose: 'keo-host-claim', aud: AUD }, { time: clock }); return S.open(x.msg, x.bundle); })(), 'something else');
  { const short = await I.signInCert(alice, { aud: AUD, now: T0 - 11 * HOUR - 50 * MIN, ttl: 12 * HOUR });
    const x = await I.statement(alice, short, { purpose: SESSION_PURPOSE, aud: AUD }, { time: clock });
    const o = await S.open(x.msg, x.bundle);
    ok('a session never outlives the certificate behind it', o.ok === true && o.expires === Date.parse(short.exp) && o.expires < clock + HOUR, JSON.stringify(o)); }

  // ---- requests
  let q = await req(sid, 'GET', '/mail/inbox');
  r = await S.check(q.msg, q.actual);
  ok('a signed request in the session is accepted and names the person', r.ok === true && r.did === alice.did, JSON.stringify(r));
  await refuses('the same request twice (replay)', S.check(q.msg, q.actual), 'already made');
  q = await req(sid, 'POST', '/c/snacks/events', '{"x":1}');
  ok('a request with a body is accepted', (await S.check(q.msg, q.actual)).ok === true);
  q = await req(sid, 'POST', '/c/snacks/events', '{"x":1}');
  await refuses('the body changed in transit', S.check(q.msg, Object.assign({}, q.actual, { body: enc.encode('{"x":2}') })), 'body was changed');
  q = await req(sid, 'GET', '/mail/inbox');
  await refuses('the path changed in transit', S.check(q.msg, Object.assign({}, q.actual, { path: '/mail/outbox' })), 'different call');
  q = await req(sid, 'GET', '/mail/inbox');
  await refuses('the method changed in transit', S.check(q.msg, Object.assign({}, q.actual, { method: 'DELETE' })), 'different call');
  q = await req(sid, 'GET', '/mail/inbox');
  q.msg.hello.aud = names.originOf('example.org');
  await refuses('a request for another host', S.check(q.msg, q.actual), 'another host');
  q = await req('nope-nope-nope-nope-nope', 'GET', '/mail/inbox');
  await refuses('an unknown session id', S.check(q.msg, q.actual), 'no such session');
  q = await req(sid, 'GET', '/mail/inbox', undefined, { device: (await I.makeIdentity()).dev });
  await refuses('a request signed by another key than the one that opened the session (the id alone is nothing)', S.check(q.msg, q.actual), 'signature');
  q = await req(sid, 'GET', '/mail/inbox');
  q.msg.hello.nonce = 'short';
  await refuses('a bad nonce', S.check(q.msg, q.actual), 'nonce');
  q = await req(sid, 'GET', '/mail/inbox', undefined, { fields: { purpose: 'keo-host-claim' } });
  await refuses('a statement of another purpose is not a request', S.check(q.msg, q.actual), 'not a keo request');
  const old = await req(sid, 'GET', '/mail/inbox');
  clock += 3 * MIN;
  await refuses('a request signed three minutes ago', S.check(old.msg, old.actual), 'not fresh');
  q = await req(sid, 'GET', '/mail/inbox'); clock -= 0;
  ok('a fresh request still works three minutes in', (await S.check(q.msg, q.actual)).ok === true);
  const future = await req(sid, 'GET', '/mail/inbox', undefined, { fields: { time: new Date(clock + 5 * MIN).toISOString() } });
  await refuses('a request dated five minutes ahead', S.check(future.msg, future.actual), 'not fresh');

  // a bad signature does not use up a nonce (and so cannot be used to fill the table)
  { const x = await req(sid, 'GET', '/a'); const good = x.msg.sig; x.msg.sig = kd.b64u(crypto.getRandomValues(new Uint8Array(64)));
    await refuses('a damaged signature is refused', S.check(x.msg, x.actual), 'signature');
    x.msg.sig = good;
    ok('...and did not spend the nonce: the real one still works', (await S.check(x.msg, x.actual)).ok === true); }

  // ---- limits
  { const S2 = new Sessions({ host: HOST, now: () => clock });
    const x = await open({ time: clock }); const o = await S2.open(x.msg, x.bundle);
    let n = 0, last;
    for (let i = 0; i < 1005; i++) { const y = await req(o.sid, 'GET', '/x'); last = await S2.check(y.msg, y.actual); if (last.ok) n++; else break; }
    ok('a session may make about a thousand requests inside the nonce window, then is told to slow down', n === 1000 && last.ok === false && /slow down/.test(last.error), 'n=' + n + ' ' + JSON.stringify(last)); }

  // ---- ending a session
  clock = T0 + 59 * MIN;
  q = await req(sid, 'GET', '/mail/inbox');
  ok('still open at 59 minutes', (await S.check(q.msg, q.actual)).ok === true);
  clock = T0 + HOUR + MIN;
  q = await req(sid, 'GET', '/mail/inbox');
  await refuses('ended after an hour', S.check(q.msg, q.actual), 'ended');
  clock = T0;
  { const S3 = new Sessions({ host: HOST, now: () => clock });
    const x = await open({}); const o = await S3.open(x.msg, x.bundle);
    ok('dropDid ends the sessions of an identity', S3.dropDid(alice.did) === 1);
    const y = await req(o.sid, 'GET', '/x'); await refuses('...and the request after it is refused', S3.check(y.msg, y.actual), 'no such session');
    const x2 = await open({}); const o2 = await S3.open(x2.msg, x2.bundle);
    const bob = await I.makeIdentity({ time: T0 - HOUR }), bc = await I.signInCert(bob, { aud: AUD, now: T0 - MIN });
    const xb = await I.statement(bob, bc, { purpose: SESSION_PURPOSE, aud: AUD }, { time: clock }); const ob = await S3.open(xb.msg, xb.bundle);
    ok('dropDid leaves other people\'s sessions', S3.dropDid(alice.did) === 1 && S3.byId.has(ob.sid) && !S3.byId.has(o2.sid));
    // a device removed in the log: only that device's sessions end
    const x3 = await open({}); const o3 = await S3.open(x3.msg, x3.bundle);          // opened while the log still lists the device
    await I.logDeviceEvent(alice, 'remove', { deviceId: alice.devEntry.id, time: T0 - 1 });
    const removed = st.removalTimes(alice.log);
    ok('dropRemoved ends the sessions of a device the log now says was removed', S3.dropRemoved(alice.did, removed) === 1 && !S3.byId.has(o3.sid));
    ok('...and leaves the other identity alone', S3.byId.has(ob.sid));
    const x4 = await open({});                                                       // the same device, with the log that removes it
    await refuses('a removed device cannot open a new session', S3.open(x4.msg, x4.bundle), 'removed'); }
  done('session');
})().catch((e) => { console.error('CRASH', e); process.exit(1); });
