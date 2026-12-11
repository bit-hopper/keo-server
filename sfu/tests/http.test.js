'use strict';
// The relay's HTTP face (lib/relay.js) with real tickets and a stand-in media server: who is let in, what is read from a request, what comes back,
// what a slow or vanished reader does, and what a stopped relay leaves. Real sockets on loopback, no media.
const http = require('node:http');
const crypto = require('node:crypto');
const { ok, done } = require('./helpers/check.js');
const { FakeEngine } = require('./helpers/fake-engine.js');
const { createRelay, NO_E2EE } = require('../lib/relay.js');
const { makeTicket } = require('../vendor/relay-ticket.js');

const secret = crypto.randomBytes(32), HOST = 'h.example';
const CX = (n) => 'cx' + String(n).padStart(20, '0');
const tick = (ms) => new Promise((r) => setTimeout(r, ms || 10));
const until = async (f, ms) => { const t0 = Date.now(); while (Date.now() - t0 < (ms || 2000)) { if (f()) return true; await tick(5); } return false; };

// a reader of the event stream: keeps every event and the status line
function listen(port, ticket) {
  return new Promise((resolve) => {
    const s = { events: [], status: 0, body: '', ended: false, headers: null };
    const req = http.get({ host: '127.0.0.1', port, path: '/v1/events', headers: ticket === null ? {} : { Authorization: 'Bearer ' + ticket } }, (res) => {
      s.status = res.statusCode; s.headers = res.headers; res.setEncoding('utf8'); let buf = '';
      res.on('data', (d) => {
        if (res.statusCode !== 200) { s.body += d; return; }
        buf += d; let i;
        while ((i = buf.indexOf('\n\n')) >= 0) { const raw = buf.slice(0, i); buf = buf.slice(i + 2); const m = /^event: (.+)\ndata: (.+)$/s.exec(raw); if (m) s.events.push({ type: m[1], data: JSON.parse(m[2]) }); }
      });
      res.on('end', () => { s.ended = true; });
      res.on('close', () => { s.ended = true; });
      s.res = res; resolve(s);
    });
    req.on('error', () => { s.ended = true; resolve(s); });
    s.req = req; s.stop = () => req.destroy();
  });
}
function call(port, sid, body, raw) {
  return new Promise((resolve, reject) => {
    const data = raw === undefined ? JSON.stringify(body) : raw;
    const req = http.request({ host: '127.0.0.1', port, path: '/v1/rpc', method: 'POST', headers: Object.assign({ 'Content-Length': Buffer.byteLength(data) }, sid ? { Authorization: 'Bearer ' + sid } : {}) }, (res) => {
      let t = ''; res.setEncoding('utf8'); res.on('data', (d) => { t += d; }); res.on('end', () => { let j = null; try { j = JSON.parse(t); } catch (e) { /* not JSON */ } resolve({ status: res.statusCode, json: j, text: t, headers: res.headers }); });
    });
    req.on('error', (e) => resolve({ status: 0, error: e.code }));
    req.end(data);
  });
}
function get(port, path, headers) {
  return new Promise((resolve) => http.get({ host: '127.0.0.1', port, path, headers }, (res) => { let t = ''; res.on('data', (d) => { t += d; }); res.on('end', () => resolve({ status: res.statusCode, text: t, headers: res.headers })); }).on('error', () => resolve({ status: 0 })));
}
const ticketFor = (n, did, o) => makeTicket(secret, Object.assign({ host: HOST, name: 'club', cx: CX(n), did, video: true }, o || {})).ticket;

(async () => {
  // ---- it will not start without being told the media is not protected
  let threw = null; try { await createRelay({ host: HOST, secret, engine: new FakeEngine() }); } catch (e) { threw = e.message; }
  ok('a relay does not start unless told in words that the media is not end-to-end encrypted', threw === NO_E2EE && /end to end/.test(threw));
  threw = null; try { await createRelay({ host: HOST, secret, engine: new FakeEngine(), allowUnencryptedMedia: 'yes' }); } catch (e) { threw = e.message; }
  ok('...and only the exact value true counts', threw === NO_E2EE);
  threw = null; try { await createRelay({ secret, allowUnencryptedMedia: true }); } catch (e) { threw = e.message; }
  ok('...a relay with no engine or no host name is refused', !!threw);

  const engine = new FakeEngine(); let logged = [];
  const relay = await createRelay({ host: HOST, secret, engine, allowUnencryptedMedia: true, maxPeers: 3, maxRooms: 2, lastN: { audio: 2, video: 1 }, speakers: { holdMs: 150 }, heartbeatMs: 0, maxBuffer: 64 * 1024, log: (l, t) => logged.push([l, t]) });
  const P = relay.port;

  // ---- who is let in
  ok('health answers and says nothing about rooms', (await get(P, '/v1/health')).text === '{"ok":true}');
  const h = await get(P, '/v1/health');
  ok('...the headers say so', h.headers['access-control-allow-origin'] === '*' && h.headers['cache-control'] === 'no-store' && h.headers['x-content-type-options'] === 'nosniff');
  const pre = await new Promise((res) => http.request({ host: '127.0.0.1', port: P, path: '/v1/rpc', method: 'OPTIONS' }, (r) => res(r)).on('error', () => res(null)).end());
  ok('a preflight is answered 204 with the allowed headers', pre && pre.statusCode === 204 && /authorization/.test(pre.headers['access-control-allow-headers']));
  ok('an unknown path is 404', (await get(P, '/nope')).status === 404);
  const noT = await listen(P, null);
  ok('no ticket: 401 and the reason in words', noT.status === 401 && /ticket/i.test(noT.body));
  const bad = await listen(P, 'k1.AAAA.BBBB');
  ok('a ticket that is not the host\'s is 401', bad.status === 401);
  const other = makeTicket(crypto.randomBytes(32), { host: HOST, name: 'club', cx: CX(1), did: 'did:x' }).ticket;
  ok('a ticket made with another secret is 401', (await listen(P, other)).status === 401);
  ok('a ticket for another host is 401', (await listen(P, ticketFor(1, 'did:x', { host: 'other.example' }))).status === 401);
  ok('a ticket that ran out is 401', (await listen(P, ticketFor(1, 'did:x', { now: Date.now() - 10 * 60 * 1000, ttlMs: 60000 }))).status === 401);
  ok('a ticket dated well in the future is 401', (await listen(P, ticketFor(1, 'did:x', { now: Date.now() + 10 * 60 * 1000 }))).status === 401);
  ok('a refused request made no room', relay.rooms.size === 0 && engine.rooms.length === 0);

  // ---- a person joins
  const tA = ticketFor(1, 'did:a');
  const A = await listen(P, tA);
  await until(() => A.events.length >= 1);
  ok('a good ticket opens an event stream whose first event is hello', A.status === 200 && /text\/event-stream/.test(A.headers['content-type']) && A.events[0].type === 'hello');
  const hello = A.events[0].data;
  ok('...with a session id, the event counter at 0, and the room as the ticket named it', typeof hello.sid === 'string' && hello.sid.length >= 20 && hello.n === 0 && hello.room.name === 'club' && hello.you === 'did:a');
  ok('...and one media room was made for that constellation', engine.rooms.length === 1 && engine.rooms[0].id === CX(1));
  const again = await listen(P, tA);
  ok('a ticket is used once: the same one again is 401', again.status === 401 && /already used/.test(again.body));
  const dup = await listen(P, ticketFor(1, 'did:a'));
  ok('the same identity cannot be in the call twice (409, in words)', dup.status === 409);
  const B = await listen(P, ticketFor(1, 'did:b'));
  await until(() => B.events.length >= 1 && A.events.length >= 2);
  ok('a second person: the first is told with the next number in order', A.events[1].type === 'peer-joined' && A.events[1].data.did === 'did:b' && A.events[1].data.n === 1);
  ok('...and the second is not told of themselves, and the two share one media room', B.events.length === 1 && engine.rooms.length === 1);

  // ---- calls
  const sidA = hello.sid, sidB = B.events[0].data.sid;
  const r1 = await call(P, sidA, { op: 'createTransport', args: { direction: 'send' } });
  ok('a call with the session id works and answers { ok, result }', r1.status === 200 && r1.json.ok === true && typeof r1.json.result.id === 'string');
  ok('a call with no session id, or one that does not exist, is 401', (await call(P, null, { op: 'leave' })).status === 401 && (await call(P, 'nope', { op: 'leave' })).status === 401);
  ok('a ticket is not a session id', (await call(P, ticketFor(1, 'did:zz'), { op: 'leave' })).status === 401);
  ok('a body that is not JSON is 400', (await call(P, sidA, null, 'not json')).status === 400);
  ok('a body that is a list is 400', (await call(P, sidA, [])).status === 400);
  ok('an unknown op is 400 and says so', (await call(P, sidA, { op: 'format-disk' })).status === 400);
  ok('an op with arguments of the wrong kind is 400', (await call(P, sidA, { op: 'createTransport', args: { direction: 'sideways' } })).status === 400);
  const big = await call(P, sidA, null, JSON.stringify({ op: 'connectTransport', args: { transportId: 'x', dtlsParameters: { pad: 'x'.repeat(70 * 1024) } } }));
  ok('a body over 64 KB is 413', big.status === 413 || big.status === 0);
  ok('...and the session survives it', (await call(P, sidB, { op: 'createTransport', args: { direction: 'send' } })).status === 200);
  ok('a room rule refusal comes through as its own status (a second send transport: 409)', (await call(P, sidA, { op: 'createTransport', args: { direction: 'send' } })).status === 409);
  engine.rooms[0].fail.createTransport = new Error('secret internals of the media server at /opt/x');
  const f500 = await call(P, sidA, { op: 'createTransport', args: { direction: 'recv' } });
  delete engine.rooms[0].fail.createTransport;
  ok('a media-server failure is 500 in plain words and does not repeat its message', f500.status === 500 && !/secret internals|opt/.test(f500.text) && logged.some((l) => l[0] === 'error' && /secret internals/.test(l[1])));
  engine.rooms[0].fail.createTransport = new TypeError('bad parameters');
  const f400 = await call(P, sidA, { op: 'createTransport', args: { direction: 'recv' } });
  delete engine.rooms[0].fail.createTransport;
  ok('a TypeError from the media layer (a description it refuses) is 400', f400.status === 400 && !/bad parameters/.test(f400.text));
  ok('after a failure the person may carry on', (await call(P, sidA, { op: 'createTransport', args: { direction: 'recv' } })).status === 200);

  // ---- last-N and speakers over the wire
  ok('the hello carries the limits the relay was started with and the (empty) list of speakers', hello.room.lastN.audio === 2 && hello.room.lastN.video === 1 && Array.isArray(hello.speakers) && hello.speakers.length === 0);
  ok('pauseConsumer is a call the relay knows: with nothing it is 400, for a consumer that is not yours 404', (await call(P, sidA, { op: 'pauseConsumer', args: {} })).status === 400 && (await call(P, sidA, { op: 'pauseConsumer', args: { consumerId: 'nope' } })).status === 404 && (await call(P, sidA, { op: 'pauseConsumer', args: { consumerId: 'x', extra: 1 } })).status === 400);
  { const ap = await call(P, sidB, { op: 'produce', args: { transportId: Object.keys(Object.fromEntries([...engine.rooms[0].transports].filter(([, t]) => t.peerId === B.events[0].data.peer && t.direction === 'send'))) [0], kind: 'audio', rtpParameters: { encodings: [{}] } } });
    ok('(a person produces audio)', ap.status === 200, ap.text);
    const bId = B.events[0].data.peer, nA2 = A.events.length;
    engine.rooms[0].emit({ type: 'levels', volumes: [{ producerId: ap.json.result.id, volume: -30 }] });
    ok('a loud producer reaches the other people as a `speakers` event with the next number in order', await until(() => A.events.length > nA2 && A.events[A.events.length - 1].type === 'speakers') && A.events[A.events.length - 1].data.peers.join() === bId && A.events.slice(nA2).every((e, i) => e.data.n === A.events[nA2].data.n + i));
    ok('...and, when nobody is heard any more, an empty list arrives by itself once the hold (150 ms here) has run out', await until(() => A.events[A.events.length - 1].type === 'speakers' && A.events[A.events.length - 1].data.peers.length === 0, 2000)); }

  // ---- the rate limit
  { const C = await listen(P, ticketFor(1, 'did:c')); await until(() => C.events.length >= 1);
    const sidC = C.events[0].data.sid; const sts = [];
    const burst = []; for (let i = 0; i < 90; i++) burst.push(call(P, sidC, { op: 'closeConsumer', args: { consumerId: 'x' + i } }).then((r) => sts.push(r.status)));
    await Promise.all(burst);
    ok('a burst of calls is limited (429) after the allowance', sts.filter((s) => s === 429).length > 0 && sts.filter((s) => s !== 429).length <= 70, sts.filter((s) => s === 429).length + ' of 90 limited');
    C.stop(); }

  // ---- leaving and vanishing
  const nA = A.events.length;
  B.stop();
  ok('a person whose connection drops is removed and the others are told', await until(() => A.events.length > nA && A.events[A.events.length - 1].type === 'peer-left'));
  ok('...their session id stops working (401) and the media server holds nothing of theirs', (await call(P, sidB, { op: 'createTransport', args: { direction: 'recv' } })).status === 401 && ![...engine.rooms[0].transports.values()].some((t) => t.peerId === B.events[0].data.you));
  const leave = await call(P, sidA, { op: 'leave', args: {} });
  ok('leave is answered and then the stream is closed with a "closed" event', leave.status === 200 && await until(() => A.ended) && A.events.slice(-1)[0].type === 'closed' && A.events.slice(-1)[0].data.reason === 'left');
  ok('the last person gone: the room is closed and forgotten', await until(() => relay.rooms.size === 0 && engine.rooms[0].closed));
  ok('...and the event numbers of one connection were consecutive from 0', A.events.every((e, i) => e.data.n === i));

  // ---- room limits across connections
  { const ids = []; const ls = [];
    for (let i = 0; i < 3; i++) { const l = await listen(P, ticketFor(2, 'did:p' + i)); ls.push(l); }
    await until(() => ls.every((l) => l.events.length >= 1));
    ok('a room takes as many people as it was set to', ls.every((l) => l.status === 200));
    const full = await listen(P, ticketFor(2, 'did:p3'));
    ok('one more is 429, in words', full.status === 429 && /full|many|room/i.test(full.body));
    ok('...and a refused person left no trace', relay.sessions.size === 3);
    const l3 = await listen(P, ticketFor(3, 'did:q0')); const l4 = await listen(P, ticketFor(4, 'did:q1'));
    ok('a third room beyond the relay\'s limit is 503', l3.status === 200 && l4.status === 503, l3.status + '/' + l4.status);
    ids.push(l3);
    for (const l of ls.concat(ids)) l.stop();
    ok('when everybody goes the relay is empty again', await until(() => relay.rooms.size === 0 && relay.sessions.size === 0));
  }

  // ---- a room that cannot be made
  engine.failCreate = new Error('no workers left');
  const nf = await listen(P, ticketFor(5, 'did:r'));
  engine.failCreate = null;
  ok('a media server that cannot make a room is 500 and the person is not left waiting', nf.status === 500 && !/no workers/.test(nf.body) && relay.rooms.size === 0);
  { // two people arriving at once for a new room get one room
    const before = engine.rooms.length;
    const [x, y] = await Promise.all([listen(P, ticketFor(6, 'did:s1')), listen(P, ticketFor(6, 'did:s2'))]);
    await until(() => x.events.length >= 1 && y.events.length >= 1);
    ok('two people arriving together for a new room get one media room', x.status === 200 && y.status === 200 && engine.rooms.length === before + 1);
    x.stop(); y.stop(); await until(() => relay.rooms.size === 0);
  }

  // ---- a slow reader
  { const S = await listen(P, ticketFor(7, 'did:slow')); const M = await listen(P, ticketFor(7, 'did:main'));
    await until(() => S.events.length >= 1 && M.events.length >= 1);
    S.res.pause(); S.req.socket.pause();
    const room = relay.rooms.get(CX(7)); const slowPeer = [...room.peers.values()].find((p) => p.did === 'did:slow');
    const filler = 'x'.repeat(8000);
    for (let i = 0; i < 400 && relay.sessions.size > 1; i++) { room.engineEvent({ type: 'consumer-layers', peerId: slowPeer.id, consumerId: 'zz', spatial: 0, temporal: 0 }); slowPeer.send('peer-joined', { peer: 'p' + i, did: filler }); await tick(1); }
    ok('a reader that falls too far behind is dropped, the call goes on for the others', await until(() => relay.sessions.size === 1, 3000) && relay.rooms.get(CX(7)) && !M.ended);
    ok('...and the dropped one is removed from the room', await until(() => room.size === 1));
    M.stop(); S.stop(); await until(() => relay.rooms.size === 0);
  }

  // ---- stopping
  { const Z = await listen(P, ticketFor(8, 'did:z')); await until(() => Z.events.length >= 1);
    await relay.close();
    ok('stopping the relay tells people the call is over and leaves no room', await until(() => Z.ended) && Z.events.slice(-1)[0].type === 'closed' && Z.events.slice(-1)[0].data.reason === 'relay-stopping' && relay.rooms.size === 0);
    ok('...and the port is free (nothing answers)', (await get(P, '/v1/health')).status === 0);
  }
  done('http');
})().catch((e) => { console.error(e); process.exit(1); });
