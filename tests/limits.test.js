'use strict';
// What one client may ask of a host: the token bucket on its own, then a real host with limits (per client address, per identity for follows),
// a bound on the identities its log book learns, and the HTTP timeouts. Real hosts on loopback ports; a clock the test moves.
// NOT tested here: a flood from many addresses at once (one machine has one address; a limit per address does nothing against many), IPv6 address
// grouping (an IPv6 client is keyed by its whole address, so a person with a /64 can use up as many keys as they like).
const fs = require('fs'), path = require('path'), net = require('net');
const { ok, done } = require('./helpers/check.js');
const { mkKit } = require('./helpers/hostkit.js');
const { Limiter } = require('../lib/limiter.js');
const { LogBook } = require('../lib/logbook.js');
const { start } = require('../lib/server.js');

(async () => {
  // ---- the bucket
  { let t = 1000000; const L = new Limiter({ capacity: 3, perSec: 1, now: () => t });
    ok('a bucket allows its capacity at once', L.take('a').ok && L.take('a').ok && L.take('a').ok);
    let x = L.take('a'); ok('...then says how long to wait', x.ok === false && x.retryAfterMs === 1000, JSON.stringify(x));
    ok('another key has its own bucket', L.take('b').ok === true);
    t += 1000; ok('after the wait one more is allowed, and then not', L.take('a').ok === true && L.take('a').ok === false);
    t += 1000000; ok('a long wait does not bank more than the capacity', L.take('a').ok && L.take('a').ok && L.take('a').ok && !L.take('a').ok);
    x = L.take('a', 3); ok('a request costing more than the bucket holds is told to wait for the difference', x.ok === false && x.retryAfterMs === 3000, JSON.stringify(x)); }
  { const L = new Limiter({ capacity: 1, perSec: 0.001, now: () => 5, maxKeys: 100 });
    for (let i = 0; i < 1000; i++) L.take('k' + i);
    ok('the table of keys stays at its bound however many keys come', L.size() === 100, String(L.size()));
    ok('...and the oldest key was the one forgotten (it has a full bucket again), the newest was not', L.take('k0').ok === true && L.take('k999').ok === false); }
  { const b = new LogBook(null, 2);
    const mk = (n) => ({ inception: { n }, sigs: {}, events: [] });
    // compareLogs wants real logs; the limit is checked before it, so a new DID at the limit is refused without looking at the log
    b.store.set('did:a', mk(1)); b.store.set('did:b', mk(2));
    ok('a book at its limit of two says "full" for a third new identity, keeping nothing', (await b.offer('did:c', mk(3))).status === 'full' && b.get('did:c') === null);
    ok('...but still answers for one it knows (the limit never locks out a known identity)', (await b.offer('did:a', mk(1))).status !== 'full'); }

  // ---- a real host
  fs.mkdirSync(path.join(__dirname, '..', 'scratch'), { recursive: true });
  const root = fs.mkdtempSync(path.join(__dirname, '..', 'scratch', 'lim-'));
  let clock = Date.now();
  const mkHost = (dir, o) => start(Object.assign({ dataDir: path.join(root, dir), dev: true, now: () => clock }, o));
  { const H = await mkHost('a', { limits: { write: { capacity: 4, perSec: 1 }, read: { capacity: 6, perSec: 1 } } });
    const kit = mkKit(() => H, () => clock);
    const junk = () => kit.call('POST', '/session', { raw: '{}' });
    const rs = []; for (let i = 0; i < 6; i++) rs.push(await junk());
    ok('a client\'s fifth write in a moment is refused with 429 (the first four were answered, as the bad requests they are)', rs.slice(0, 4).every((r) => r.status === 400) && rs[4].status === 429 && rs[5].status === 429, rs.map((r) => r.status).join(','));
    ok('...with a Retry-After and an error the person can read', Number(rs[4].headers.get('retry-after')) >= 1 && /Too many/.test(rs[4].json.error), rs[4].text);
    const reads = []; for (let i = 0; i < 8; i++) reads.push((await kit.call('GET', '/.well-known/keo/host.json')).status);
    ok('reads have their own bucket: six answered, then 429', reads.slice(0, 6).every((s) => s === 200) && reads[6] === 429, reads.join(','));
    clock += 3000;
    ok('after a few seconds the same client is answered again', (await junk()).status === 400 && (await kit.call('GET', '/.well-known/keo/host.json')).status === 200);
    clock += 10000;
    for (let i = 0; i < 4; i++) await junk();
    const spoof = await kit.call('POST', '/session', { raw: '{}', headers: { 'x-forwarded-for': '203.0.113.9' } });
    ok('X-Forwarded-For is ignored by default: a client cannot get a fresh bucket by naming another address', spoof.status === 429, String(spoof.status));
    await H.close(); }
  { const H = await mkHost('b', { trustProxy: true, limits: { write: { capacity: 2, perSec: 0.001 } } });
    const kit = mkKit(() => H, () => clock);
    const as = (ip) => kit.call('POST', '/session', { raw: '{}', headers: { 'x-forwarded-for': ip } }).then((r) => r.status);
    const a = [await as('203.0.113.1'), await as('203.0.113.1'), await as('203.0.113.1')], b = await as('203.0.113.2');
    ok('behind a proxy it is told to trust, clients are told apart by the address the proxy saw: the first is limited, the second is not', a.join() === '400,400,429' && b === 400, a.join() + ' / ' + b);
    const forged = await as('198.51.100.7, 203.0.113.1');
    ok('...and only the LAST address counts (what the proxy appended), so a client cannot name itself somebody else by sending the header itself', forged === 429, String(forged));
    await H.close(); }

  // ---- the identities a log book learns
  { const H = await mkHost('c', { limits: { book: 3 } });
    const kit = mkKit(() => H, () => clock);
    const open = async (p) => kit.call('POST', '/session', { body: await kit.say(p, H.origin, { purpose: 'keo-host-session' }) });
    const ppl = []; for (let i = 0; i < 5; i++) ppl.push(await kit.person([H.origin]));
    const rs = []; for (const p of ppl) rs.push(await open(p));
    ok('a host whose book is limited to three identities opens sessions for three and then says it is not taking more', rs.map((r) => r.status).join() === '200,200,200,401,401' && /not taking in new identities/.test(rs[3].json.error), rs.map((r) => r.status).join() + ' ' + rs[3].text.slice(0, 100));
    ok('...and an identity it already knows can still open another session', (await open(ppl[0])).status === 200);
    ok('...and the book holds exactly three', H.store.db.prepare('SELECT COUNT(*) AS c FROM logbook').get().c === 3);
    await H.close(); }

  // ---- follows are limited per identity
  { const H = await mkHost('d', { limits: { follow: { capacity: 2, perSec: 0.001 } }, resolve: () => 'http://127.0.0.1:1' });
    const kit = mkKit(() => H, () => clock);
    const alice = await kit.person([H.origin]), bob = await kit.person([H.origin]);
    const sess = async (p) => (await kit.call('POST', '/session', { body: await kit.say(p, H.origin, { purpose: 'keo-host-session' }) })).json.sid;
    const follow = async (p, sid, n) => { const b = JSON.stringify({ host: 'other.example', name: 'x' + n }); return kit.call('POST', '/federation/follow', { body: b, auth: await kit.authHeader(H.origin, sid, p, 'POST', '/federation/follow', b) }); };
    const sa = await sess(alice), sb = await sess(bob);
    const rs = []; for (let i = 0; i < 3; i++) rs.push(await follow(alice, sa, i));
    ok('an identity may ask the host to fetch from other hosts twice, the third is refused with 429 (the first two reached nobody, which is fine here)', rs[0].status === 422 && rs[1].status === 422 && rs[2].status === 429, rs.map((r) => r.status).join());
    ok('another identity has its own allowance', (await follow(bob, sb, 9)).status === 422);
    await H.close(); }

  // ---- timeouts
  { const H = await mkHost('e', { timeouts: { headers: 1000, request: 2000, keepAlive: 500 } });
    ok('the timeouts given are the ones in force', H.server.headersTimeout === 1000 && H.server.requestTimeout === 2000 && H.server.keepAliveTimeout === 500);
    const watch = (payload) => new Promise((res) => { const t0 = Date.now(); let got = ''; const s = net.connect(H.port, '127.0.0.1'); s.on('error', () => {}); s.on('data', (d) => { got += d; }); s.on('close', () => res({ ms: Date.now() - t0, got })); s.write(payload); setTimeout(() => { s.destroy(); }, 8000); });
    const a = await watch('GET /.well-known/keo/host.json HTTP/1.1\r\nHost: x\r\nX-Slow: ');
    ok('a client that never finishes its headers is cut off within a few seconds of the limit (not after the library\'s default)', a.ms < 6000, a.ms + ' ms');
    const b = await watch('POST /session HTTP/1.1\r\nHost: x\r\nContent-Length: 100\r\n\r\n{');
    ok('a client that never finishes its body is cut off too, and told so (408)', b.ms < 7000 && /408/.test(b.got.slice(0, 20)), b.ms + ' ms ' + b.got.slice(0, 30));
    const kit = mkKit(() => H, () => clock);
    ok('control: an ordinary request is answered', (await kit.call('GET', '/.well-known/keo/host.json')).status === 200);
    await H.close(); }

  try { fs.rmSync(root, { recursive: true, force: true }); } catch (e) { console.log('(scratch folder not removed: ' + e.message + ')'); }
  done('limits');
})().catch((e) => { console.error('CRASH', e); process.exit(1); });
