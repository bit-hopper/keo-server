'use strict';
// The host's word that a person is no longer a member, taken by the relay (lib/relay.js POST /v1/evict, vendor/relay-ticket.js makeEvict and verifyEvict). The host's half, which
// makes and sends it, is keo-server tests/relay-evict.test.js. Real sockets on loopback and a stand-in media server: no media, no browser.
//
// What it shows: only the holder of the shared secret can send one (nothing, a ticket, another secret, another host, an expired one, one used before are each refused in words and
// change nothing); it takes the person out of THAT constellation's call and only that one (their stream is told "closed" with the reason "removed" and ends, the others are told
// the person left, the same identity in another constellation's call is untouched, somebody who was not in the call is answered "not dropped" and no room is made for them); the last
// person taken out takes the room with them; tickets made for that person at or before the eviction are refused (a ticket asked for before the removal and used after it), tickets
// made after it are not (a person added again), tickets for anybody else or for another constellation are not; an eviction that arrives while the room is being opened still keeps
// the person out; the list of people held back is bounded.
// NOT shown: a real media server, a real host's tokens (the stand-in is made here with the same file), several relays, a relay that is restarted (the list is in memory, so a restart
// forgets it: the host's ticket route is what stops a removed person from asking again).
const http = require('node:http');
const crypto = require('node:crypto');
const { ok, done } = require('./helpers/check.js');
const { FakeEngine } = require('./helpers/fake-engine.js');
const { createRelay } = require('../lib/relay.js');
const { makeTicket, makeEvict } = require('../vendor/relay-ticket.js');

const secret = crypto.randomBytes(32), HOST = 'h.example';
const CX = (n) => 'cx' + String(n).padStart(20, '0');
const tick = (ms) => new Promise((r) => setTimeout(r, ms || 10));
const until = async (f, ms) => { const t0 = Date.now(); while (Date.now() - t0 < (ms || 2000)) { if (f()) return true; await tick(5); } return false; };
const MIN = 60 * 1000;

function listen(port, ticket) {
  return new Promise((resolve) => {
    const s = { events: [], status: 0, body: '', ended: false };
    const req = http.get({ host: '127.0.0.1', port, path: '/v1/events', headers: ticket === null ? {} : { Authorization: 'Bearer ' + ticket } }, (res) => {
      s.status = res.statusCode; res.setEncoding('utf8'); let buf = '';
      res.on('data', (d) => {
        if (res.statusCode !== 200) { s.body += d; return; }
        buf += d; let i;
        while ((i = buf.indexOf('\n\n')) >= 0) { const raw = buf.slice(0, i); buf = buf.slice(i + 2); const m = /^event: (.+)\ndata: (.+)$/s.exec(raw); if (m) s.events.push({ type: m[1], data: JSON.parse(m[2]) }); }
      });
      res.on('end', () => { s.ended = true; }); res.on('close', () => { s.ended = true; });
      resolve(s);
    });
    req.on('error', () => { s.ended = true; resolve(s); });
    s.stop = () => req.destroy();
  });
}
function evictCall(port, token, method) {
  return new Promise((resolve) => {
    const h = token === null ? {} : { Authorization: 'Bearer ' + token };
    const req = http.request({ host: '127.0.0.1', port, path: '/v1/evict', method: method || 'POST', headers: Object.assign({ 'Content-Length': 0 }, h) }, (res) => {
      let t = ''; res.setEncoding('utf8'); res.on('data', (d) => { t += d; }); res.on('end', () => { let j = null; try { j = JSON.parse(t); } catch (e) { /* not JSON */ } resolve({ status: res.statusCode, json: j, text: t }); });
    });
    req.on('error', (e) => resolve({ status: 0, error: e.code })); req.end();
  });
}

(async () => {
  let clock = Date.now();
  const engine = new FakeEngine(); const logged = [];
  const relay = await createRelay({ host: HOST, secret, engine, allowUnencryptedMedia: true, maxPeers: 4, maxRooms: 3, heartbeatMs: 0, now: () => clock, log: (l, t) => logged.push(l + ' ' + t) });
  const P = relay.port;
  const ticket = (n, did, o) => makeTicket(secret, Object.assign({ host: HOST, name: 'club', cx: CX(n), did, video: true, now: clock }, o || {})).ticket;
  const evict = (n, did, o) => makeEvict(secret, Object.assign({ host: HOST, cx: CX(n), did, now: clock }, o || {})).token;

  // ---- who may send one ----------------------------------------------------------------------------------------------------------------------
  const A = await listen(P, ticket(1, 'did:a')); const B = await listen(P, ticket(1, 'did:b'));
  await until(() => A.events.length >= 2 && B.events.length >= 1);
  const A2 = await listen(P, ticket(2, 'did:a'));        // the same identity in another constellation's call
  await until(() => A2.events.length >= 1);
  ok('(setup) three people in two calls, one identity in both', A.status === 200 && B.status === 200 && A2.status === 200 && relay.rooms.size === 2, [A.status, B.status, A2.status]);
  const refused = async (label, token, re, status) => {
    const r = await evictCall(P, token);
    ok('an eviction ' + label + ' is refused with ' + (status || 401) + ' and a sentence', r.status === (status || 401) && r.json && r.json.ok === false && re.test(r.json.error), r);
  };
  await refused('with no bearer', null, /Send the eviction/);
  await refused('that is a ticket', ticket(1, 'did:a'), /not an eviction/);
  await refused('made with another secret', makeEvict(crypto.randomBytes(32), { host: HOST, cx: CX(1), did: 'did:a', now: clock }).token, /not made by this relay/);
  await refused('made for another host', evict(1, 'did:a', { host: 'other.example' }), /another host/);
  await refused('that has run out', evict(1, 'did:a', { now: clock - 10 * MIN, ttlMs: MIN }), /run out/);
  await refused('dated far ahead', evict(1, 'did:a', { now: clock + 10 * MIN }), /future/);
  await refused('that is not text at all', 'garbage', /not an eviction/);
  ok('a GET of the route is 404 (only a POST is taken)', (await evictCall(P, evict(1, 'did:a'), 'GET')).status === 404);
  await tick(50);
  ok('none of that touched the calls: nobody was told anything and the rooms are as they were', A.events.length === 2 && B.events.length === 1 && A2.events.length === 1 && relay.rooms.size === 2 && !A.ended && !B.ended && !A2.ended, [A.events.length, B.events.length]);

  // ---- taking a person out ---------------------------------------------------------------------------------------------------------------------
  const tok = evict(1, 'did:a');
  const r1 = await evictCall(P, tok);
  ok('a good eviction is answered 200 with { ok: true, dropped: true }', r1.status === 200 && eq(r1.json, { ok: true, dropped: true }), r1);
  ok('the person is told the call is closed, and the reason is "removed"', await until(() => A.events.some((e) => e.type === 'closed')) && A.events.filter((e) => e.type === 'closed')[0].data.reason === 'removed', A.events);
  ok('...and their stream ends', await until(() => A.ended));
  ok('the other person in that call is told the person left', await until(() => B.events.some((e) => e.type === 'peer-left')), B.events.map((e) => e.type));
  ok('...the room stays, with one person in it', relay.rooms.get(CX(1)) && relay.rooms.get(CX(1)).size === 1);
  ok('the same identity in the other constellation\'s call was not touched', !A2.ended && !A2.events.some((e) => e.type === 'closed') && relay.rooms.get(CX(2)).size === 1);
  ok('the media server was told to close that person\'s media', engine.rooms[0].calls.filter((c) => c[0] === 'closePeer').length === 1, engine.rooms[0].calls);
  const r1b = await evictCall(P, tok);
  ok('the same eviction used again is refused and says it was used', r1b.status === 401 && /already used/.test(r1b.json.error), r1b);
  const r2 = await evictCall(P, evict(1, 'did:a'));
  ok('a fresh one for somebody who is no longer in the call is answered 200 with dropped false', r2.status === 200 && eq(r2.json, { ok: true, dropped: false }), r2);
  const roomsBefore = relay.rooms.size, engineBefore = engine.rooms.length;
  const r3 = await evictCall(P, evict(3, 'did:z'));
  ok('one for a constellation that has no call makes no room and answers dropped false', r3.status === 200 && r3.json.dropped === false && relay.rooms.size === roomsBefore && engine.rooms.length === engineBefore, r3);
  const r4 = await evictCall(P, evict(1, 'did:nobody'));
  ok('one for a person who was never in the call touches nobody', r4.status === 200 && r4.json.dropped === false && !B.ended && B.events.filter((e) => e.type === 'peer-left').length === 1, r4);
  const r5 = await evictCall(P, evict(1, 'did:b'));
  ok('taking the last person out of a call answers dropped true', r5.status === 200 && r5.json.dropped === true, r5);
  ok('...and the room goes with them (the media room is closed and the relay no longer holds it)', await until(() => !relay.rooms.has(CX(1))) && relay.rooms.has(CX(2)), [...relay.rooms.keys()]);
  ok('...the other call is still there', relay.rooms.has(CX(2)) && !A2.ended);
  ok('no line on the relay\'s log held an identity', !logged.some((l) => /did:/.test(l)), logged);

  // ---- tickets made before the eviction are held back -------------------------------------------------------------------------------------------
  clock += MIN;
  const old = ticket(1, 'did:a'), oldB = ticket(1, 'did:b'), oldOther = ticket(2, 'did:a2');
  const oldElsewhere = ticket(3, 'did:a');
  await evictCall(P, evict(1, 'did:a'));
  const mediaRoomsBefore = engine.rooms.length;
  const late = await listen(P, old);
  ok('a ticket made for the person before the eviction, used after it, is refused in words (403)', late.status === 403 && /no longer a member/.test(late.body), [late.status, late.body]);
  ok('...and made no room, not even a media room that was closed again', !relay.rooms.has(CX(1)) && engine.rooms.length === mediaRoomsBefore, [engine.rooms.length, mediaRoomsBefore]);
  const lb = await listen(P, oldB);
  ok('a ticket made before it for somebody else is taken', lb.status === 200, lb.status);
  const lo = await listen(P, oldElsewhere);
  ok('...and one for the same person in another constellation', lo.status === 200, lo.status);
  clock += 5 * 1000;
  const after = await listen(P, ticket(1, 'did:a'));
  ok('a ticket made after the eviction (the person was added again) is taken', after.status === 200 && await until(() => after.events.length >= 1), after.status);
  after.stop(); lb.stop(); lo.stop();
  ok('(the calls of those three emptied again)', await until(() => relay.rooms.size === 1 && relay.rooms.has(CX(2))), [...relay.rooms.keys()]);

  // the same millisecond: refused (it is at or before)
  clock += 1000;
  const same = ticket(2, 'did:s'), sameEv = evict(2, 'did:s');
  await evictCall(P, sameEv);
  const sameTry = await listen(P, same);
  ok('a ticket made at the very moment of the eviction is refused (the host made the removal first)', sameTry.status === 403, sameTry.status);

  // ---- an eviction that arrives while the room is being opened -----------------------------------------------------------------------------------
  const realCreate = engine.createRoom.bind(engine);
  let release; const gate = new Promise((r) => { release = r; });
  engine.createRoom = async (id, ev) => { await gate; return realCreate(id, ev); };
  clock += 1000;
  const racing = listen(P, ticket(4, 'did:r'));
  await tick(60);
  const ev = await evictCall(P, evict(4, 'did:r', { now: clock + 1 }));
  release();
  const raced = await racing;
  ok('an eviction that arrives while the call is still being opened keeps the person out (403)', ev.status === 200 && raced.status === 403, [ev.status, raced.status]);
  ok('...and the call opened only for them is not left behind empty', await until(() => !relay.rooms.has(CX(4))), [...relay.rooms.keys()]);
  engine.createRoom = realCreate;

  // ---- the list of people held back is bounded -------------------------------------------------------------------------------------------------
  clock += 1000;
  const firstOld = ticket(5, 'did:cap0');
  for (let i = 0; i < 5001; i++) { clock += 1; await evictCall(P, evict(5, 'did:cap' + i)); }
  clock += 1;
  const dropped = await listen(P, firstOld);
  ok('after more than five thousand evictions the oldest is forgotten (the list is bounded)', dropped.status !== 403, dropped.status);
  const lastOld = ticket(5, 'did:cap5000', { now: clock - 3 });
  const kept = await listen(P, lastOld);
  ok('...and the newest is still held back', kept.status === 403, kept.status);

  for (const s of [A, B, A2, late, lb, lo, after, dropped, kept]) { try { s.stop && s.stop(); } catch (e) { /* gone */ } }
  await relay.close();
  done('evict');
})().catch((e) => { console.error('the test stopped: ' + (e && e.stack)); process.exit(1); });
function eq(a, b) { return JSON.stringify(a) === JSON.stringify(b); }
