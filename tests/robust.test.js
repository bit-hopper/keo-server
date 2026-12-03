'use strict';
// Things the first server tests only touched: what survives a restart (and what does not), races, size and slow-client limits, hostile
// bodies, and a skewed clock. Real hosts on loopback ports with scratch databases. The clock is a variable the tests move; a "skew" is the
// host's clock being offset from the clients', which is the same arithmetic as a machine whose clock is wrong.
const fs = require('fs'), path = require('path'), net = require('net');
const { ok, done } = require('./helpers/check.js');
const { mkKit, MIN, HOUR } = require('./helpers/hostkit.js');
const kd = require('../vendor/keo-did.js');
const { start } = require('../lib/server.js');
const hd = require('../lib/handles.js');
const cl = require('../lib/clog.js');
const I = require('./helpers/identity.js');

const clone = (x) => JSON.parse(JSON.stringify(x));
const SEED = 20261129;                                        // fuzz is repeatable: change this to try other bodies
function rng(seed) { let s = seed >>> 0; return () => { s = (s + 0x6D2B79F5) >>> 0; let t = s; t = Math.imul(t ^ (t >>> 15), t | 1); t ^= t + Math.imul(t ^ (t >>> 7), t | 61); return ((t ^ (t >>> 14)) >>> 0) / 4294967296; }; }

(async () => {
  fs.mkdirSync(path.join(__dirname, '..', 'scratch'), { recursive: true });
  const root = fs.mkdtempSync(path.join(__dirname, '..', 'scratch', 'rob-'));
  const T = Date.now();
  let clock = T, skew = 0;
  const mk = (dir, o) => start(Object.assign({ dataDir: path.join(root, dir), dev: true, now: () => clock + skew }, o));
  let H = await mk('a');
  const port = H.port, AUD = H.origin;
  const { call, person, say, authHeader } = mkKit(() => H, () => clock);

  // =====================================================================================================================
  // 1. A removed device, a restart, and an older log
  // =====================================================================================================================
  clock = T - 60 * MIN;
  const dana = await person([AUD], 6 * HOUR);
  const dev2 = await I.newDevice(T - 3 * HOUR);
  await I.logDeviceEvent(dana.id, 'add', { device: dev2.entry, time: T - 3 * HOUR });
  const L1 = clone(dana.id.log);                                                       // the log while dev2 is still a device
  const cert2 = await I.signInCert(dana.id, { aud: [AUD], now: T - 2 * HOUR, device: dev2 });   // what a thief of dev2 would hold, good for 12 hours
  const asDev2 = (log, o) => I.statement({ ...dana.id, log }, cert2, { purpose: 'keo-host-session', aud: AUD }, Object.assign({ time: clock, device: dev2 }, o));
  let r = await call('POST', '/session', { body: await asDev2(L1) });
  ok('before the removal, the second device opens a session (the host learns the log with 1 event)', r.status === 200 && H.book.get(dana.id.did).events.length === 1, r.text.slice(0, 120));
  clock = T - 20 * MIN;
  await I.logDeviceEvent(dana.id, 'remove', { deviceId: dev2.entry.id, time: T - 30 * MIN });
  const L2 = clone(dana.id.log);
  const cert0 = await I.signInCert(dana.id, { aud: [AUD], now: T - 21 * MIN });
  r = await call('POST', '/session', { body: await I.statement(dana.id, cert0, { purpose: 'keo-host-session', aud: AUD }, { time: clock }) });
  ok('the first device, after the removal, opens a session: the host learns the longer log', r.status === 200 && H.book.get(dana.id.did).events.length === 2, r.text.slice(0, 120));
  clock = T;
  r = await call('POST', '/session', { body: await asDev2(L1) });
  ok('control, same process: the removed device showing the old log is refused as removed', r.status === 401 && /removed/.test(r.json.error), r.text.slice(0, 160));

  await H.close();
  H = await mk('a', { port });
  ok('the host was restarted on the same port and has the longer log in its book', H.port === port && H.book.get(dana.id.did) && H.book.get(dana.id.did).events.length === 2);
  { const row = JSON.parse(H.store.db.prepare('SELECT log FROM logbook WHERE did = ?').get(dana.id.did).log);
    ok('the book kept WHEN it first saw each event across the restart (the first at the first session, the removal 40 minutes later: not the dates in the events)',
      Array.isArray(row.seenAt) && row.seenAt.length === 2 && row.seenAt[0] === T - 60 * MIN && row.seenAt[1] === T - 20 * MIN && Date.parse(row.events[1].event.time) === T - 30 * MIN, JSON.stringify(row.seenAt)); }
  r = await call('POST', '/session', { body: await asDev2(L1) });
  ok('AFTER the restart the removed device showing the old log is still refused as removed', r.status === 401 && /removed/.test(r.json.error), r.text.slice(0, 160));
  r = await call('POST', '/session', { body: await I.statement({ ...dana.id, log: L1 }, cert0, { purpose: 'keo-host-session', aud: AUD }, { time: clock }) });
  ok('an honest device that has only missed the removal (old log, its own good certificate) still gets in', r.status === 200, r.text.slice(0, 160));
  { // control: a host with an EMPTY book, same name, would believe the old log, so the refusal above is the book and nothing else
    const ctl = await start({ dataDir: path.join(root, 'ctl'), host: H.host, dev: true, now: () => clock + skew });
    r = await call('POST', '/session', { host: ctl, body: await asDev2(L1, { }) });
    ok('control: a host that never saw the longer log accepts the removed device (this is what the book is for)', r.status === 200, r.text.slice(0, 160));
    await ctl.close(); }

  // =====================================================================================================================
  // 2. What a restart forgets: opening statements, one-shot nonces (claims), but not the log of events
  // =====================================================================================================================
  const eli = await person([AUD]);
  const open = await say(eli, AUD, { purpose: 'keo-host-session' });
  r = await call('POST', '/session', { body: open }); const sid1 = r.json && r.json.sid;
  ok('a session is opened', r.status === 200 && sid1);
  r = await call('POST', '/session', { body: open }); ok('the same opening statement is refused a second time while the host stays up', r.status === 401 && /already used/.test(r.json.error));
  const claim = await say(eli, AUD, { purpose: hd.CLAIM_PURPOSE, name: 'eli' });
  r = await call('POST', '/handles', { body: claim }); ok('a name is claimed (seq 1)', r.status === 200 && r.json.record.attestation.seq === 1);
  const gen = await say(eli, AUD, { purpose: cl.EVENT_PURPOSE, cx: null, type: 'genesis', body: { name: 'elis-place', host: H.host, policy: { join: 'open' } } });
  r = await call('POST', '/c/elis-place/events', { body: gen }); const cxId = r.json.cx;
  const post = await say(eli, AUD, { purpose: cl.EVENT_PURPOSE, cx: cxId, type: 'post', body: { kind: 'text', text: 'before' } });
  r = await call('POST', '/c/elis-place/events', { body: post }); ok('a constellation, and a post in it', r.status === 200 && r.json.seq === 2);
  await H.close(); H = await mk('a', { port });
  r = await call('POST', '/session', { body: open });
  ok('CHARACTERISED: the same opening statement works again after a restart (the one-shot memory is in RAM; the five-minute age limit is the only bound)', r.status === 200 && r.json.sid !== sid1, r.text.slice(0, 120));
  { const sid2 = r.json.sid, stranger = await person([AUD]);
    r = await call('GET', '/whoami', { auth: await authHeader(AUD, sid2, eli, 'GET', '/whoami', undefined, { device: stranger.id.dev }) });
    ok('...and that replayed session is no use without the device key: a request signed by anyone else is refused', r.status === 401 && /signature/.test(r.json.error), r.text.slice(0, 120));
    r = await call('GET', '/whoami', { auth: await authHeader(AUD, sid2, eli, 'GET', '/whoami') });
    ok('...while the real device uses it normally', r.status === 200 && r.json.did === eli.id.did); }
  r = await call('POST', '/handles', { body: claim });
  ok('CHARACTERISED: the same claim sent again after a restart is taken as a refresh of the same name (seq 2), by the same person, so nothing is gained', r.status === 200 && r.json.record.attestation.seq === 2 && r.json.record.attestation.did === eli.id.did, r.text.slice(0, 120));
  r = await call('POST', '/c/elis-place/events', { body: post });
  ok('the same post sent again after a restart is refused: the log itself remembers it', r.status === 422 && /already in the log/.test(r.json.error), r.text.slice(0, 120));
  r = await call('POST', '/c/elis-place/events', { body: gen }); ok('the same genesis again is refused too', r.status === 422 || r.status === 409, r.text.slice(0, 120));

  // =====================================================================================================================
  // 3. Races
  // =====================================================================================================================
  { const ten = []; for (let i = 0; i < 10; i++) ten.push(await person([AUD]));
    const bodies = []; for (const p of ten) bodies.push(await say(p, AUD, { purpose: hd.CLAIM_PURPOSE, name: 'contested' }));
    const rs = await Promise.all(bodies.map((b) => call('POST', '/handles', { body: b })));
    const wins = rs.filter((x) => x.status === 200), codes = rs.map((x) => x.status).sort().join(',');
    ok('ten people claim one name at the same moment: exactly one gets it, the rest are told it is taken, none gets an error', wins.length === 1 && rs.filter((x) => x.status === 409).length === 9, codes);
    r = await call('GET', '/.well-known/keo/id/contested');
    ok('...and the record names the winner', r.json.record.attestation.did === ten[rs.indexOf(wins[0])].id.did); }
  { const p = await person([AUD]);
    const [b1, b2] = [await say(p, AUD, { purpose: hd.CLAIM_PURPOSE, name: 'twin-a' }), await say(p, AUD, { purpose: hd.CLAIM_PURPOSE, name: 'twin-b' })];
    const rs = await Promise.all([call('POST', '/handles', { body: b1 }), call('POST', '/handles', { body: b2 })]);
    ok('one person claims two names at the same moment: only one succeeds (one name per identity on this host)', rs.filter((x) => x.status === 200).length === 1 && rs.every((x) => x.status === 200 || x.status === 409), rs.map((x) => x.status + ' ' + x.text.slice(0, 60)).join(' | ')); }
  { const a = await person([AUD]), b = await person([AUD]);
    r = await call('POST', '/handles', { body: await say(a, AUD, { purpose: hd.CLAIM_PURPOSE, name: 'racer' }) });
    const [rel, cla] = await Promise.all([call('POST', '/handles/release', { body: await say(a, AUD, { purpose: hd.RELEASE_PURPOSE, name: 'racer' }) }), call('POST', '/handles', { body: await say(b, AUD, { purpose: hd.CLAIM_PURPOSE, name: 'racer' }) })]);
    const rec = (await call('GET', '/.well-known/keo/id/racer')).json.record.attestation;
    // Whichever order they run in, the other person never gets the name: claimed first, it is taken; claimed after the release, it was used before.
    const consistent = rel.status === 200 && cla.status === 409 && rec.did === a.id.did && rec.status === 'released';
    ok('a name released and claimed by somebody else at the same moment: the release goes through, the other claim is refused in either order, and the name ends released and still the first holder\'s', consistent, JSON.stringify({ rel: rel.status, cla: cla.status, rec: [rec.did === a.id.did ? 'a' : 'b', rec.status, rec.seq] })); }
  { const a = await person([AUD]), b = await person([AUD]);
    const ra = await say(a, AUD, { purpose: cl.EVENT_PURPOSE, cx: null, type: 'genesis', body: { name: 'both', host: H.host, policy: { join: 'open' } } });
    const rb = await say(b, AUD, { purpose: cl.EVENT_PURPOSE, cx: null, type: 'genesis', body: { name: 'both', host: H.host, policy: { join: 'open' } } });
    const rs = await Promise.all([call('POST', '/c/both/events', { body: ra }), call('POST', '/c/both/events', { body: rb })]);
    ok('two people start the same constellation at the same moment: one does, the other is refused, no error', rs.filter((x) => x.status === 200).length === 1 && rs.filter((x) => x.status === 422).length === 1, rs.map((x) => x.status).join(',')); }

  // =====================================================================================================================
  // 4. Sizes, long addresses, a client that stalls
  // =====================================================================================================================
  { const pad = (n) => { const head = '{"msg":{},"bundle":{},"pad":"', tail = '"}'; return head + 'x'.repeat(n - head.length - tail.length) + tail; };
    const exact = pad(512 * 1024), over = pad(512 * 1024 + 1);
    ok('control: the test bodies are exactly 524288 and 524289 bytes', Buffer.byteLength(exact) === 524288 && Buffer.byteLength(over) === 524289);
    r = await call('POST', '/session', { raw: exact }); ok('a body of exactly the limit is read (it is refused as a bad statement, not as too large)', r.status === 401, String(r.status) + ' ' + r.text.slice(0, 80));
    r = await call('POST', '/session', { raw: over }); ok('a body one byte over the limit is refused as too large', r.status === 413, String(r.status)); }
  { const long = '/c/' + 'a'.repeat(30000) + '/log';
    r = await call('GET', long).catch((e) => ({ status: 'error ' + e.cause?.code }));
    ok('an address of 30,000 characters is refused by the HTTP layer, not served', r.status === 431 || r.status === 414 || r.status === 404 || (typeof r.status === 'string'), String(r.status));
    r = await call('GET', '/.well-known/keo/host.json'); ok('...and the host still answers the next request', r.status === 200); }
  { // a client that sends part of a request and then says nothing
    const socks = [];
    for (let i = 0; i < 20; i++) { const s = net.connect(H.port, '127.0.0.1'); s.on('error', () => {}); s.write('POST /session HTTP/1.1\r\nHost: x\r\nContent-Length: 100\r\n\r\n{'); socks.push(s); }
    await new Promise((res) => setTimeout(res, 300));
    const t0 = Date.now(); r = await call('GET', '/.well-known/keo/host.json');
    ok('twenty clients that stall mid-request do not block the host for everybody else', r.status === 200 && Date.now() - t0 < 2000, 'took ' + (Date.now() - t0) + ' ms');
    const sv = H.server;
    console.log('     (node timeouts in force: headers ' + sv.headersTimeout + ' ms, request ' + sv.requestTimeout + ' ms, keep-alive ' + sv.keepAliveTimeout + ' ms; set by the host, see DEFAULT_TIMEOUTS in server.js)');
    socks.forEach((s) => s.destroy()); }

  // =====================================================================================================================
  // 5. Hostile bodies
  // =====================================================================================================================
  { const rand = rng(SEED);
    const pick = (a) => a[Math.floor(rand() * a.length)];
    const junk = (d) => { const k = Math.floor(rand() * 9); if (d > 3 || k < 4) return pick([null, true, false, 0, -1, 1e308, 'x', '', 'ü'.repeat(3), [], {}, 'a'.repeat(1000), 2 ** 53]); if (k < 6) return Array.from({ length: Math.floor(rand() * 4) }, () => junk(d + 1)); const o = {}; for (let i = 0; i < Math.floor(rand() * 5); i++) o[pick(['msg', 'bundle', 'hello', 'sig', 'did', 'cert', 'v', 'aud', 'x', '__proto__', 'constructor', 'name', 'body'])] = junk(d + 1); return o; };
    const routes = [['POST', '/session'], ['POST', '/handles'], ['POST', '/handles/release'], ['POST', '/c/fuzz/events'], ['POST', '/federation/follow']];
    let bad = 0, n = 0, worst = '';
    for (let i = 0; i < 400; i++) {
      const [m, p] = pick(routes), body = rand() < 0.5 ? JSON.stringify({ msg: junk(0), bundle: junk(0) }) : JSON.stringify(junk(0));
      r = await call(m, p, { raw: body }); n++;
      if (r.status >= 500 || r.status === 200) { bad++; worst = m + ' ' + p + ' -> ' + r.status + ' ' + body.slice(0, 100); }
    }
    ok('400 random JSON bodies (seed ' + SEED + ') at five routes: every one is refused with a 4xx, none crashes the host', bad === 0, worst);
    ok('...and the host is still up', (await call('GET', '/.well-known/keo/host.json')).status === 200);
    // damaged versions of real statements
    const frank = await person([AUD]);
    const bases = [['/session', await say(frank, AUD, { purpose: 'keo-host-session' })], ['/handles', await say(frank, AUD, { purpose: hd.CLAIM_PURPOSE, name: 'frank' })],
      ['/c/franks/events', await say(frank, AUD, { purpose: cl.EVENT_PURPOSE, cx: null, type: 'genesis', body: { name: 'franks', host: H.host, policy: { join: 'open' } } })]];
    const paths = (o, pre) => { const out = []; if (o && typeof o === 'object') for (const k of Object.keys(o)) { out.push(pre.concat(k)); out.push(...paths(o[k], pre.concat(k))); } return out; };
    const getAt = (o, p) => p.reduce((x, k) => x[k], o);
    let tried = 0, accepted = 0, crashed = 0, firstBad = '';
    for (const [route, base] of bases) {
      const all = paths({ msg: base.msg, bundle: base.bundle }, []);
      for (let i = 0; i < 250; i++) {
        const copy = clone({ msg: base.msg, bundle: base.bundle }), p = pick(all);
        const parent = getAt(copy, p.slice(0, -1)), key = p[p.length - 1], old = parent[key];
        const how = pick(['delete', 'null', 'number', 'string', 'array', 'object', 'flip', 'huge']);
        if (how === 'delete') delete parent[key]; else if (how === 'null') parent[key] = null; else if (how === 'number') parent[key] = 12345; else if (how === 'string') parent[key] = 'x';
        else if (how === 'array') parent[key] = [old]; else if (how === 'object') parent[key] = { v: old }; else if (how === 'huge') parent[key] = 'z'.repeat(20000);
        else { if (typeof old !== 'string' || !old.length) continue; const j = Math.floor(rand() * old.length); parent[key] = old.slice(0, j) + (old[j] === 'A' ? 'B' : 'A') + old.slice(j + 1); }
        if (kd.canonicalJson(parent[key]) === kd.canonicalJson(old)) continue;
        tried++;
        r = await call('POST', route, { body: copy });
        if (r.status >= 500) { crashed++; firstBad = firstBad || (route + ' ' + p.join('.') + ' ' + how + ' -> ' + r.status + ' ' + r.text.slice(0, 80)); }
        if (r.status === 200) { accepted++; firstBad = firstBad || (route + ' ACCEPTED ' + p.join('.') + ' ' + how); }
      }
    }
    ok('about 750 damaged copies of real statements (a field deleted, nulled, retyped, doubled, flipped or made huge): none is accepted, none crashes the host (' + tried + ' tried)', accepted === 0 && crashed === 0 && tried > 500, firstBad); }

  // =====================================================================================================================
  // 6. A skewed clock (the host's clock against the clients')
  // =====================================================================================================================
  clock = T;
  { const tryOpen = async (offsetMs) => { skew = offsetMs; const p = await person([AUD]); const x = await call('POST', '/session', { body: await say(p, AUD, { purpose: 'keo-host-session' }) }); skew = 0; return x; };
    r = await tryOpen(+1 * MIN); ok('host clock one minute AHEAD of the client: accepted', r.status === 200, r.text.slice(0, 100));
    r = await tryOpen(+4 * MIN); ok('host clock four minutes ahead: still accepted (inside the five-minute age window)', r.status === 200, r.text.slice(0, 100));
    r = await tryOpen(+6 * MIN); ok('host clock six minutes ahead: refused, and the answer says the statement is too old', r.status === 401 && /too old/.test(r.json.error), r.text.slice(0, 100));
    r = await tryOpen(-1 * MIN); ok('host clock one minute BEHIND the client: accepted (inside the two-minute allowance)', r.status === 200, r.text.slice(0, 100));
    r = await tryOpen(-3 * MIN); ok('host clock three minutes behind: refused as dated in the future (the person is told to check the clock)', r.status === 401 && /future/.test(r.json.error), r.text.slice(0, 100)); }

  await H.close();
  try { fs.rmSync(root, { recursive: true, force: true }); } catch (e) { console.log('(scratch folder not removed: ' + e.message + ')'); }
  done('robust');
})().catch((e) => { console.error('CRASH', e); process.exit(1); });
