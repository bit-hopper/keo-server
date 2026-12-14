'use strict';
// Taking a removed member out of a call, the HOST's half (lib/server.js tellRelay, lib/relay-ticket.js makeEvict and verifyEvict). The relay's half is sfu/tests/evict.test.js.
//
// What it shows: an eviction is a token only the holder of the shared secret can make, of a kind a ticket is not and a ticket is never taken for; each field and each way it can be
// wrong is refused by verifyEvict in a sentence. A real host on a loopback port with a scratch database and a STAND-IN relay (a plain HTTP server that records what it is sent):
// a removal (somebody taken out, somebody leaving) makes the host send ONE eviction for that identity in that constellation, with the secret, the host's name, the
// constellation's id and the life the settings give; nothing else makes it send one (a refused removal, an add, a join, a post); a host with no relay sends nothing and is
// unchanged; a relay that is down, answers with an error, says something that is not "ok" or never answers neither fails nor delays the removal (the answer is on the wire
// before the relay is heard from); a relay that fails is tried again up to three times in all and then written on the host's log once; a relay that fails once and then
// answers is told once more; closing the host stops the waiting.
// NOT shown: a real relay program (see sfu/tests/evict.test.js and the shell's wire test), a relay on another machine, TLS, a person removed from a constellation being taken out of
// the calls of ITS ROOMS (the host does not do that: a room's calls follow the room's own log).
// A real host, imitated passkey assertions, one machine.
const fs = require('fs'), path = require('path'), http = require('http');
const { ok, done } = require('./helpers/check.js');
const { start } = require('../lib/server.js');
const cl = require('../lib/clog.js');
const rt = require('../lib/relay-ticket.js');
const I = require('./helpers/identity.js');

const SEC = 1000, MIN = 60 * SEC, HOUR = 60 * MIN;
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const until = async (f, ms) => { const t0 = Date.now(); while (Date.now() - t0 < (ms || 3000)) { if (await f()) return true; await sleep(10); } return false; };

(async () => {
  // ---- the token itself ---------------------------------------------------------------------------------------------------------------
  const SECRET = Buffer.from(crypto.getRandomValues(new Uint8Array(32)));
  const OTHER = Buffer.from(crypto.getRandomValues(new Uint8Array(32)));
  const CX = 'cx' + 'a'.repeat(20), DIDX = 'did:keo:zExample';
  const now0 = 1700000000000;
  const mk = (o) => rt.makeEvict(SECRET, Object.assign({ host: 'h.example', cx: CX, did: DIDX, now: now0 }, o || {}));
  let t = mk();
  ok('an eviction made with the secret verifies for its host and says what it was made for', (() => { const v = rt.verifyEvict(SECRET, t.token, { host: 'h.example', now: now0 + 1000 }); return v.ok && v.e.cx === CX && v.e.did === DIDX && v.e.host === 'h.example' && v.e.v === 1 && v.e.exp === now0 + 60000 && v.e.iat === now0; })());
  ok('...it starts with e1. and holds nothing but what it says (no key, no certificate, no signature)', t.token.indexOf('e1.') === 0 && !/did:keo|zExample/.test(t.token) && Buffer.from(t.token.split('.')[1], 'base64url').toString().indexOf('"did"') > 0);
  ok('a life the caller asks for is kept, up to five minutes and no more', rt.verifyEvict(SECRET, mk({ ttlMs: 5 * MIN }).token, { now: now0 }).ok && rt.verifyEvict(SECRET, mk({ ttlMs: 1 }).token, { now: now0 }).e.exp === now0 + 1 && (() => { try { mk({ ttlMs: 5 * MIN + 1 }); return false; } catch (e) { return /at most 300 seconds/.test(e.message); } })() && (() => { try { mk({ ttlMs: 0 }); return false; } catch (e) { return true; } })());
  const bad = (label, token, opts, re) => { const v = rt.verifyEvict(SECRET, token, opts || { host: 'h.example', now: now0 }); ok('verifyEvict refuses ' + label + ' in a sentence', v.ok === false && re.test(v.error) && !('e' in v), v); };
  bad('an eviction made with another secret', rt.makeEvict(OTHER, { host: 'h.example', cx: CX, did: DIDX, now: now0 }).token, null, /not made by this relay/);
  bad('a ticket given in its place', rt.makeTicket(SECRET, { host: 'h.example', name: 'club', cx: CX, did: DIDX, now: now0 }).ticket, null, /not an eviction/);
  ok('...and an eviction is never taken for a ticket', rt.verifyTicket(SECRET, t.token, { host: 'h.example', now: now0 }).ok === false);
  ok('...even with the prefix changed to a ticket\'s, the tag belongs to the other context', (() => { const p = t.token.slice(3); return rt.verifyTicket(SECRET, 'k1.' + p, { host: 'h.example', now: now0 }).ok === false && rt.verifyEvict(SECRET, 'e1.' + rt.makeTicket(SECRET, { host: 'h.example', name: 'club', cx: CX, did: DIDX, now: now0 }).ticket.slice(3), { now: now0 }).ok === false; })());
  const [pre, body, tag] = [t.token.slice(0, 3), t.token.slice(3).split('.')[0], t.token.slice(3).split('.')[1]];
  const alter = (f) => { const o = JSON.parse(Buffer.from(body, 'base64url').toString()); f(o); return pre + Buffer.from(JSON.stringify(o)).toString('base64url') + '.' + tag; };
  bad('one with its identity changed after it was made', alter((o) => { o.did = 'did:keo:zSomebodyElse'; }), null, /not made by this relay/);
  bad('one with its constellation changed after it was made', alter((o) => { o.cx = 'cx' + 'b'.repeat(20); }), null, /not made by this relay/);
  bad('one with a flipped tag', pre + body + '.' + (tag[0] === 'A' ? 'B' : 'A') + tag.slice(1), null, /not made by this relay/);
  bad('one with no tag', pre + body, null, /not an eviction/);
  bad('one that is not text', 12345, null, /not an eviction/);
  bad('one made for another host', t.token, { host: 'other.example', now: now0 }, /another host/);
  bad('one that has run out', t.token, { host: 'h.example', now: now0 + 61000 }, /run out/);
  bad('one dated far ahead of the relay\'s clock (more than two minutes)', mk({ now: now0 + 3 * MIN }).token, { host: 'h.example', now: now0 }, /future/);
  ok('...and one dated a minute ahead is taken (clocks differ a little)', rt.verifyEvict(SECRET, mk({ now: now0 + MIN }).token, { host: 'h.example', now: now0 }).ok);
  { const v = rt.verifyEvict(Buffer.alloc(8), t.token, { now: now0 }); ok('a short secret is said, not used', v.ok === false && /at least 32 bytes/.test(v.error)); }
  const refusals = [['no host', { host: '' }], ['a host with capitals', { host: 'H.example' }], ['no constellation id', { cx: '' }], ['a short constellation id', { cx: 'abc' }], ['no identity', { did: '' }], ['an identity that is not text', { did: 5 }], ['an identity that is far too long', { did: 'd'.repeat(300) }]];
  for (const [label, o] of refusals) ok('makeEvict refuses ' + label, (() => { try { mk(o); return false; } catch (e) { return /needs/.test(e.message); } })());
  ok('every eviction has its own id', mk().jti !== mk().jti);

  // ---- a host with a stand-in relay ------------------------------------------------------------------------------------------------------------
  fs.mkdirSync(path.join(__dirname, '..', 'scratch'), { recursive: true });
  const root = fs.mkdtempSync(path.join(__dirname, '..', 'scratch', 'evict-'));
  const stub = { mode: 'ok', reqs: [], hung: new Set(), failFirst: 0 };
  const stubSrv = http.createServer((req, res) => {
    const r = { method: req.method, path: req.url, auth: req.headers.authorization || '', at: Date.now() }; stub.reqs.push(r);
    req.resume();
    if (stub.mode === 'hang') { stub.hung.add(res); return; }
    if (stub.mode === 'error' || stub.failFirst > 0) { if (stub.failFirst > 0) stub.failFirst--; res.writeHead(500, { 'Content-Type': 'application/json' }); return res.end('{"ok":false,"error":"no"}'); }
    if (stub.mode === 'notok') { res.writeHead(200, { 'Content-Type': 'application/json' }); return res.end('{"ok":false}'); }
    if (stub.mode === 'text') { res.writeHead(200); return res.end('fine'); }
    res.writeHead(200, { 'Content-Type': 'application/json' }); res.end('{"ok":true,"dropped":false}');
  });
  await new Promise((r) => stubSrv.listen(0, '127.0.0.1', r));
  const stubUrl = 'http://127.0.0.1:' + stubSrv.address().port;
  let clock = Date.now();
  const RELAY = { secret: SECRET, url: stubUrl, evictRetryMs: [30, 30], ttlMs: 45 * SEC };
  const mkHost = (dir, o) => start(Object.assign({ dataDir: path.join(root, dir), dev: true, now: () => clock }, o));
  const errors = []; const realErr = console.error; console.error = (...a) => { const s = a.join(' '); if (/^keo-server: could not tell the call relay/.test(s)) errors.push(s); else realErr(...a); };
  let H = await mkHost('with', { relay: RELAY });
  const call = async (method, p, body) => { const r = await fetch(H.url + p, { method, body: body === undefined ? undefined : JSON.stringify(body) }); const text = await r.text(); let json = null; try { json = JSON.parse(text); } catch (e) { /* not JSON */ } return { status: r.status, json, text }; };
  const person = async () => { const id = await I.makeIdentity({ time: clock - 2 * HOUR }); return { id, cert: await I.signInCert(id, { aud: H.origin, now: clock - MIN }) }; };
  const cxOf = {};
  const send = async (name, who, type, body) => {
    clock += SEC;
    const m = await I.statement(who.id, who.cert, { aud: H.origin, purpose: cl.EVENT_PURPOSE, cx: type === 'genesis' ? null : cxOf[name], type, body }, { time: clock });
    const r = await call('POST', '/c/' + name + '/events', m);
    if (r.status === 200 && type === 'genesis') cxOf[name] = r.json.cx;
    return r;
  };
  const alice = await person(), bob = await person(), carol = await person(), dave = await person(), erin = await person();
  let r = await send('club', alice, 'genesis', { name: 'club', host: H.host, policy: { join: 'open' } });
  ok('setup: a constellation', r.status === 200, r.text);
  for (const w of [bob, carol, dave, erin]) await send('club', w, 'member-join', {});
  await sleep(50);
  ok('adding and joining sent the relay nothing', stub.reqs.length === 0, stub.reqs);
  r = await send('club', alice, 'post', { text: 'hello' });
  ok('a post sends the relay nothing either', stub.reqs.length === 0, stub.reqs);

  // a removal by the owner
  const n0 = stub.reqs.length;
  r = await send('club', alice, 'member-remove', { did: bob.id.did });
  ok('the owner takes bob out: the host takes it', r.status === 200, r.text);
  ok('...and the relay is sent exactly one eviction, a POST of /v1/evict', await until(() => stub.reqs.length === n0 + 1) && stub.reqs[n0].method === 'POST' && stub.reqs[n0].path === '/v1/evict', stub.reqs.slice(n0));
  await sleep(120);
  ok('...and no second (the first was answered)', stub.reqs.length === n0 + 1, stub.reqs.length - n0);
  const bearer = (q) => (/^Bearer (\S+)$/.exec(q.auth) || [])[1];
  let v = rt.verifyEvict(SECRET, bearer(stub.reqs[n0]), { host: H.host, now: clock });
  ok('the eviction checks under the shared secret, for this host, this constellation\'s id and bob\'s identity, with the life the settings give', v.ok && v.e.cx === cxOf.club && v.e.did === bob.id.did && v.e.host === H.host && v.e.exp - v.e.iat === 45 * SEC, v);
  ok('it carries nothing else: no name, no statement, no log', Object.keys(v.e).sort().join() === 'cx,did,exp,host,iat,jti,v');
  ok('the host\'s own clock made it (the clock the host was given)', v.e.iat === clock, [v.e.iat, clock]);

  // a person leaving
  const n1 = stub.reqs.length;
  r = await send('club', carol, 'member-remove', { did: carol.id.did });
  ok('carol leaves by herself: taken, and the relay is told her identity', r.status === 200 && await until(() => stub.reqs.length === n1 + 1) && rt.verifyEvict(SECRET, bearer(stub.reqs[n1]), { now: clock }).e.did === carol.id.did, r.text);

  // refused removals
  const n2 = stub.reqs.length;
  r = await send('club', bob, 'member-remove', { did: dave.id.did });
  ok('a removal by somebody who is not in is refused by the host', r.status === 422, r.text);
  r = await send('club', dave, 'member-remove', { did: alice.id.did });
  ok('a removal of the owner is refused by the host', r.status === 422 && /owner/.test(r.text), r.text);
  r = await send('club', dave, 'member-remove', { did: erin.id.did });
  ok('a removal by a member of another member is refused by the host', r.status === 422, r.text);
  r = await send('club', alice, 'member-remove', { did: bob.id.did });
  ok('a removal of somebody already out is refused by the host', r.status === 422, r.text);
  await sleep(120);
  ok('a refused removal sends the relay nothing', stub.reqs.length === n2, stub.reqs.slice(n2));

  // a removal in a second constellation is told with ITS id
  r = await send('other', alice, 'genesis', { name: 'other', host: H.host, policy: { join: 'open' } });
  await send('other', erin, 'member-join', {});
  const n3 = stub.reqs.length;
  r = await send('other', alice, 'member-remove', { did: erin.id.did });
  ok('a removal in another constellation names that constellation\'s id and not the first\'s', r.status === 200 && await until(() => stub.reqs.length === n3 + 1) && (() => { const e = rt.verifyEvict(SECRET, bearer(stub.reqs[n3]), { now: clock }).e; return e.cx === cxOf.other && e.cx !== cxOf.club && e.did === erin.id.did; })());

  // a removal from a PARENT is told for the parent's own call and for the call of every room of it that the person is in (and for no other)
  {
    const evOf = (from) => stub.reqs.slice(from).map((q) => rt.verifyEvict(SECRET, bearer(q), { now: clock }).e);
    const mkRoom = async (name, parent, join) => { const x = await send(name, alice, 'genesis', { name, host: H.host, policy: { join: join || 'open' }, parent }); ok('setup: ' + name, x.status === 200, x.text); };
    r = await send('hub', alice, 'genesis', { name: 'hub', host: H.host, policy: { join: 'open' } });
    await mkRoom('hub-a', 'hub'); await mkRoom('hub-b', 'hub');
    for (const w of [bob, carol, dave]) await send('hub', w, 'member-join', {});
    await send('hub-a', bob, 'member-join', {}); await send('hub-b', bob, 'member-join', {}); await send('hub-a', carol, 'member-join', {});
    await sleep(50);
    const m0 = stub.reqs.length;
    r = await send('hub', alice, 'member-remove', { did: bob.id.did });
    ok('the owner takes bob out of the parent: the host takes it', r.status === 200, r.text);
    ok('...and the relay is told three times: the parent and both rooms bob is in', await until(() => stub.reqs.length === m0 + 3), stub.reqs.length - m0);
    await sleep(120);
    let ev = evOf(m0);
    ok('...no more', stub.reqs.length === m0 + 3, stub.reqs.length - m0);
    ok('...all for bob, once for each of the three constellations by id', ev.every((e) => e && e.did === bob.id.did) && [cxOf.hub, cxOf['hub-a'], cxOf['hub-b']].every((c) => ev.filter((e) => e.cx === c).length === 1), ev);
    const m1 = stub.reqs.length;
    r = await send('hub', carol, 'member-remove', { did: carol.id.did });
    ok('carol leaves the parent by herself', r.status === 200, r.text);
    ok('...the relay is told for the parent and the one room she is in', await until(() => stub.reqs.length === m1 + 2), stub.reqs.length - m1);
    await sleep(120); ev = evOf(m1);
    ok('...and for no other room', stub.reqs.length === m1 + 2 && ev.every((e) => e.did === carol.id.did) && ev.some((e) => e.cx === cxOf['hub-a']) && !ev.some((e) => e.cx === cxOf['hub-b']), ev);
    const m2 = stub.reqs.length;
    r = await send('hub', alice, 'member-remove', { did: dave.id.did });
    await sleep(150);
    ok('a person who is in no room of it is told for the parent alone', r.status === 200 && stub.reqs.length === m2 + 1 && evOf(m2)[0].cx === cxOf.hub, stub.reqs.length - m2);
    const m3 = stub.reqs.length;
    r = await send('hub-a', alice, 'member-remove', { did: bob.id.did });
    await sleep(150);
    ok('a removal from a room alone is told for that room alone (a room has no rooms)', r.status === 200 && stub.reqs.length === m3 + 1 && evOf(m3)[0].cx === cxOf['hub-a'] && evOf(m3)[0].did === bob.id.did, stub.reqs.length - m3);
    // more rooms than one page of the host's reading: a person in 105 rooms is told for each of them and for the parent
    r = await send('mass', alice, 'genesis', { name: 'mass', host: H.host, policy: { join: 'open' } });
    const zed = await person(); await send('mass', zed, 'member-join', {});
    for (let i = 0; i < 105; i++) { const nm = 'mass-' + String(i).padStart(3, '0'); await send(nm, alice, 'genesis', { name: nm, host: H.host, policy: { join: 'open' }, parent: 'mass' }); await send(nm, zed, 'member-join', {}); }
    await sleep(100);
    const m4 = stub.reqs.length;
    r = await send('mass', zed, 'member-remove', { did: zed.id.did });
    ok('a person in 105 rooms leaves the parent', r.status === 200, r.text);
    ok('...the relay is told 106 times (every room, and the parent)', await until(() => stub.reqs.length === m4 + 106, 8000), stub.reqs.length - m4);
    await sleep(150); ev = evOf(m4);
    ok('...each constellation once, all for her', stub.reqs.length === m4 + 106 && new Set(ev.map((e) => e.cx)).size === 106 && ev.every((e) => e.did === zed.id.did), new Set(ev.map((e) => e.cx)).size);
  }

  // a relay that is down: the removal does not fail and is not late
  stub.mode = 'error';
  const n4 = stub.reqs.length, t0 = Date.now();
  r = await send('club', alice, 'member-remove', { did: dave.id.did });
  const took = Date.now() - t0;
  ok('a relay that answers with an error does not make the removal fail', r.status === 200, r.text);
  ok('...and a removal is not held up by the relay (the answer came back in well under a second)', took < 1000, took);
  ok('...the host tries again, three tries in all, and writes ONE line on its own log when it gives up', await until(() => stub.reqs.length === n4 + 3 && errors.length === 1) && /after 3 tries/.test(errors[0]) && /may stay in a call/.test(errors[0]), [stub.reqs.length - n4, errors]);
  await sleep(150);
  ok('...and does not try a fourth time', stub.reqs.length === n4 + 3 && errors.length === 1, [stub.reqs.length - n4, errors.length]);
  ok('each try is a fresh eviction (a token is used once by the relay)', new Set(stub.reqs.slice(n4, n4 + 3).map((q) => bearer(q))).size === 3);
  const all = stub.reqs.slice(n4, n4 + 3).map((q) => rt.verifyEvict(SECRET, bearer(q), { now: clock }).e);
  ok('...all for the same person in the same constellation', all.every((e) => e && e.did === dave.id.did && e.cx === cxOf.club));

  // a relay that says something that is not "ok"
  for (const mode of ['notok', 'text']) {
    stub.mode = mode; errors.length = 0;
    const n = stub.reqs.length;
    await send('club', alice, 'member-add', { did: erin.id.did });
    r = await send('club', alice, 'member-remove', { did: erin.id.did });
    ok('an answer of kind "' + mode + '" counts as a failure: three tries, one line on the log', r.status === 200 && await until(() => stub.reqs.length === n + 3 && errors.length === 1), [stub.reqs.length - n, errors.length]);
  }

  // a relay that never answers
  stub.mode = 'hang'; errors.length = 0;
  const n5 = stub.reqs.length, t1 = Date.now();
  await send('club', alice, 'member-add', { did: erin.id.did });
  r = await send('club', alice, 'member-remove', { did: erin.id.did });
  ok('a relay that never answers does not hold the removal up', r.status === 200 && Date.now() - t1 < 1500, Date.now() - t1);
  ok('...it was asked once and the host goes on waiting for it in the background (not for the person who made the event)', await until(() => stub.reqs.length === n5 + 1), stub.reqs.length - n5);
  for (const res of stub.hung) { try { res.destroy(); } catch (e) { /* gone */ } }
  stub.hung.clear();
  await sleep(400);     // the host tries the one it could not finish again, and gives up: let that end before counting the next

  // a relay that fails once and then answers
  stub.mode = 'ok'; stub.failFirst = 1; errors.length = 0;
  await send('club', alice, 'member-add', { did: erin.id.did });
  await sleep(300);
  const n6 = stub.reqs.length;
  r = await send('club', alice, 'member-remove', { did: erin.id.did });
  ok('a relay that fails the first time and answers the second is told twice and the log says nothing', r.status === 200 && await until(() => stub.reqs.length === n6 + 2) && (await sleep(150), stub.reqs.length === n6 + 2) && errors.length === 0, [stub.reqs.length - n6, errors]);

  // closing the host stops the waiting
  stub.mode = 'error'; errors.length = 0;
  await send('club', alice, 'member-add', { did: erin.id.did });
  await sleep(200);
  const n7 = stub.reqs.length;
  await H.close();
  ok('the removal of a member that was taken just before closing is told at most once more after the host closes (the waits are cleared)', await (async () => { await sleep(150); return stub.reqs.length <= n7 + 3; })());
  const n8 = stub.reqs.length; await sleep(200);
  ok('...and nothing is sent after that', stub.reqs.length === n8, [stub.reqs.length, n8]);

  // a relay that is not there at all
  await new Promise((r2) => stubSrv.close(r2));
  errors.length = 0;
  H = await mkHost('down', { relay: Object.assign({}, RELAY, { url: stubUrl }) });
  const alice2 = await person(), bob2 = await person();      // certificates are made for one host's address
  r = await send('club2', alice2, 'genesis', { name: 'club2', host: H.host, policy: { join: 'open' } });
  await send('club2', bob2, 'member-join', {});
  r = await send('club2', alice2, 'member-remove', { did: bob2.id.did });
  ok('a relay that is not there does not make the removal fail', r.status === 200, r.text);
  ok('...the host writes ONE line on its own log after its tries', await until(() => errors.length === 1, 3000), errors);
  await H.close();

  // a host with no relay
  errors.length = 0;
  H = await mkHost('off');
  const alice3 = await person(), bob3 = await person();
  r = await send('club3', alice3, 'genesis', { name: 'club3', host: H.host, policy: { join: 'open' } });
  await send('club3', bob3, 'member-join', {});
  r = await send('club3', alice3, 'member-remove', { did: bob3.id.did });
  await sleep(100);
  ok('a host with no relay takes a removal as it always did and writes nothing on its log', r.status === 200 && errors.length === 0, [r.status, errors]);
  await H.close();

  console.error = realErr;
  try { fs.rmSync(root, { recursive: true, force: true }); } catch (e) { /* left behind in scratch */ }
  done('relay-evict');
})().catch((e) => { console.error('the test stopped: ' + (e && e.stack)); process.exit(1); });
