'use strict';
// Push federation (lib/push.js, and what server.js does with it): a home host POKES the hosts that follow a constellation, and they PULL.
// Part 1 needs no network: the subscription message, the notifier's queue and the scheduler's timing, with fake stores and fake pulls.
// Part 2 runs real hosts on this machine, and a bare follower that only records what it is sent.
// Timing here is real time in small amounts (tens of milliseconds); a check that depends on something NOT happening waits a stated, short while,
// so "nothing happened" means "nothing within that while".
const fs = require('fs'), path = require('path'), http = require('http');
const { ok, done } = require('./helpers/check.js');
const { mkKit, MIN, HOUR } = require('./helpers/hostkit.js');
const { start } = require('../lib/server.js');
const hk = require('../lib/hostkey.js');
const cl = require('../lib/clog.js');
const push = require('../lib/push.js');

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const until = async (fn, ms) => { const t0 = Date.now(); for (;;) { const v = await fn(); if (v) return v; if (Date.now() - t0 > (ms || 4000)) return false; await sleep(10); } };

(async () => {
  // ==========================================================================================================
  // 1. The subscription message
  // ==========================================================================================================
  { const key = await hk.generateHostKey(), now = Date.parse('2026-11-30T12:00:00Z');
    const good = await push.makeSubscription(key, { home: 'a.localhost:1', host: 'b.localhost:2', name: 'snacks', now });
    const env = { home: 'a.localhost:1', name: 'snacks', now, dev: true };
    ok('a subscription made by a host for a home host and a name is accepted by that home host', push.subscriptionError(good, env) === null, push.subscriptionError(good, env));
    ok('...and it is signed over exactly its message (purpose and all)', await hk.verifyHost(key.publicZ32, push.SUB_PURPOSE, good.msg, good.sig) && !(await hk.verifyHost(key.publicZ32, 'cx-receipt', good.msg, good.sig)));
    const err = (m, o) => push.subscriptionError(Object.assign({}, good, { msg: Object.assign({}, good.msg, m) }), Object.assign({}, env, o));
    ok('refused: addressed to another home host', /another host/.test(err({ home: 'z.localhost:9' })));
    ok('refused: for another constellation than the one in the address', /another constellation/.test(err({ name: 'treats' })));
    ok('refused: a host subscribing to itself', /itself/.test(err({ host: 'a.localhost:1' })));
    ok('refused: a follower that is not a host name', err({ host: 'not a host' }) !== null && err({ host: '' }) !== null);
    ok('refused: a name that is not a constellation name', err({ name: 'Bad Name!' }, { name: undefined }) !== null);
    ok('refused: dated ten minutes ago', /too old/.test(err({ time: new Date(now - 10 * MIN).toISOString() })));
    ok('refused: dated ten minutes ahead', /too old|future/.test(err({ time: new Date(now + 10 * MIN).toISOString() })));
    ok('accepted: dated four minutes ago (clocks differ a little)', err({ time: new Date(now - 4 * MIN).toISOString() }) === null);
    ok('refused: no time, or a time that is not one', err({ time: 'soon' }) !== null && err({ time: undefined }) !== null);
    ok('refused: an extra field (the message says what it says and nothing else)', err({ extra: 1 }) !== null);
    ok('refused: not an object, no signature, wrong version', push.subscriptionError(null, env) !== null && push.subscriptionError({ msg: good.msg }, env) !== null && err({ v: 2 }) !== null);
    ok('refused: a real host name when this host was not started with --dev (localhost is not a host there)', push.subscriptionError(good, Object.assign({}, env, { dev: false })) !== null); }

  // ==========================================================================================================
  // 2. The notifier: who is poked, how many at once, how failures count
  // ==========================================================================================================
  const fakeStore = (hosts) => { const subs = new Map(hosts.map((h) => [h, 0])), log = [];
    return { subs, log, subsOf: () => Array.from(subs.keys()).map((host) => ({ host })), subResult: (name, host, okay, limit) => { log.push([host, okay]); if (!subs.has(host)) return false; if (okay) { subs.set(host, 0); return false; } subs.set(host, subs.get(host) + 1); if (limit && subs.get(host) >= limit) { subs.delete(host); return true; } return false; } }; };
  { const st = fakeStore(['x', 'y', 'z']), seen = []; let live = 0, peak = 0;
    const n = new push.Notifier({ store: st, max: 2, post: async (h, name) => { live++; peak = Math.max(peak, live); seen.push(h + '/' + name); await sleep(30); live--; return true; } });
    n.notify('snacks'); await n.idle();
    ok('every subscriber is poked once for one entry', seen.slice().sort().join() === 'x/snacks,y/snacks,z/snacks', seen.join());
    ok('...no more than the limit at once (2 of 3)', peak === 2, 'peak ' + peak); }
  { const st = fakeStore(['x']), seen = []; let release;
    const gate = new Promise((r) => { release = r; });
    const n = new push.Notifier({ store: st, post: async (h) => { seen.push(h); if (seen.length === 1) await gate; return true; } });
    n.notify('s'); await sleep(10);
    n.notify('s'); n.notify('s'); n.notify('s');                         // three more entries while the first poke is still on its way
    release(); await n.idle();
    ok('entries that arrive while a poke is on its way cost ONE more poke, not one each (a poke asks for everything there is by then)', seen.length === 2, 'pokes ' + seen.length); }
  { const st = fakeStore(['up', 'down']), n = new push.Notifier({ store: st, failLimit: 3, post: async (h) => h === 'up' });
    for (let i = 0; i < 2; i++) { n.notify('s'); await n.idle(); }
    ok('a subscriber that does not answer is kept for now (2 failures of 3)', st.subs.has('down') && st.subs.get('down') === 2 && st.subs.get('up') === 0);
    n.notify('s'); await n.idle();
    ok('...and dropped at the third failure in a row; the one that answers stays', !st.subs.has('down') && st.subs.has('up') && n.dropped === 1); }
  { const st = fakeStore(['flaky']); let up = false; const n = new push.Notifier({ store: st, failLimit: 3, post: async () => up });
    n.notify('s'); await n.idle(); n.notify('s'); await n.idle(); up = true; n.notify('s'); await n.idle(); up = false; n.notify('s'); await n.idle(); n.notify('s'); await n.idle();
    ok('one answer clears the failures: two bad, a good one, two bad does not drop it', st.subs.has('flaky') && st.subs.get('flaky') === 2); }
  { const st = fakeStore(['x']); const n = new push.Notifier({ store: st, post: async () => { throw new Error('boom'); }, failLimit: 5 });
    n.notify('s'); await n.idle();
    ok('a poke that throws counts as a failure and does not escape', st.subs.get('x') === 1); }
  { const st = fakeStore(['x']); let release; const gate = new Promise((r) => { release = r; }); let calls = 0;
    const n = new push.Notifier({ store: st, post: async () => { calls++; await gate; return true; } });
    n.notify('s'); await sleep(10); const closing = n.close(); n.notify('s'); release(); await closing;
    ok('closing waits for a poke on its way, and takes no more after', calls === 1 && st.log.length === 0, 'calls ' + calls + ', results written ' + st.log.length); }

  // ==========================================================================================================
  // 3. The scheduler: when a copy is pulled
  // ==========================================================================================================
  { let runs = 0; const s = new push.PullScheduler({ gapMs: 60, run: async () => { runs++; await sleep(10); } });
    for (let i = 0; i < 20; i++) s.poke('h', 'n');
    await s.idle();
    ok('twenty pokes at once are one pull', runs === 1, 'runs ' + runs);
    const t0 = Date.now(); s.poke('h', 'n'); await s.idle(); const waited = Date.now() - t0;
    ok('a poke right after a pull waits out the gap (60 ms) before the next pull', runs === 2 && waited >= 50, 'runs ' + runs + ', waited ' + waited + ' ms');
    await s.close(); }
  { let runs = 0, release; const gate = new Promise((r) => { release = r; }); const s = new push.PullScheduler({ gapMs: 0, run: async () => { runs++; if (runs === 1) await gate; } });
    s.poke('h', 'n'); await sleep(20);
    s.poke('h', 'n'); s.poke('h', 'n');                                   // while the first pull is running
    release(); await s.idle();
    ok('pokes during a pull make exactly one more pull after it (the first may have missed what they are about)', runs === 2, 'runs ' + runs);
    await s.close(); }
  { let live = 0, peak = 0, runs = 0; const s = new push.PullScheduler({ gapMs: 0, max: 2, run: async () => { live++; peak = Math.max(peak, live); runs++; await sleep(30); live--; } });
    for (const n of ['a', 'b', 'c', 'd', 'e']) s.poke('h', n);
    await s.idle();
    ok('five copies are all pulled, no more than two at once', runs === 5 && peak === 2, 'runs ' + runs + ', peak ' + peak);
    await s.close(); }
  { let runs = 0; const s = new push.PullScheduler({ gapMs: 10 * MIN, run: async () => { runs++; } });
    s.noted('h', 'n'); s.poke('h', 'n'); await sleep(80);
    ok('a pull that was made another way (a follow) counts for the gap: the poke right after it does not pull', runs === 0, 'runs ' + runs);
    await s.close(); }
  { let runs = 0; const s = new push.PullScheduler({ gapMs: 0, run: async () => { runs++; throw new Error('the pull failed'); } });
    s.poke('h', 'n'); await s.idle(); s.poke('h', 'n'); await s.idle();
    ok('a pull that throws does not stop later ones', runs === 2);
    await s.close(); }
  { const seen = []; const s = new push.PullScheduler({ gapMs: 0, run: async (h, n) => { seen.push(h + '/' + n); } });
    const stop = s.every(30, () => [{ host: 'h1', name: 'a' }, { host: 'h2', name: 'b' }]);
    await until(() => seen.length >= 4, 1000); stop();
    ok('a timer looks at every copy in the list, again and again', seen.includes('h1/a') && seen.includes('h2/b') && seen.length >= 4, seen.join());
    const before = seen.length; await sleep(100);
    ok('...and stops when told', seen.length === before);
    ok('a timer of 0 is no timer', typeof s.every(0, () => []) === 'function');
    await s.close(); }
  { let runs = 0, release; const gate = new Promise((r) => { release = r; }); const s = new push.PullScheduler({ gapMs: 0, run: async () => { runs++; await gate; } });
    s.poke('h', 'n'); await sleep(10); const closing = s.close(); s.poke('h', 'm'); release(); await closing; await sleep(30);
    ok('closing waits for the pull on its way and starts no other', runs === 1, 'runs ' + runs); }

  // ==========================================================================================================
  // 4. Real hosts
  // ==========================================================================================================
  fs.mkdirSync(path.join(__dirname, '..', 'scratch'), { recursive: true });
  const root = fs.mkdtempSync(path.join(__dirname, '..', 'scratch', 'push-'));
  let clock = Date.now();
  const urls = {}, resolve = (h) => urls[h];
  const mk = async (dir, o) => { const h = await start(Object.assign({ dataDir: path.join(root, dir), dev: true, now: () => clock, resolve }, o)); urls[h.host] = h.url; return h; };
  // A is home; B follows. Short gaps so the checks do not wait; A tells at most two followers and gives up on one after two failures.
  const A = await mk('a', { federation: { maxSubscribers: 2, failLimit: 2, pokeTimeoutMs: 1500 } }), B = await mk('b', { federation: { timeoutMs: 3000, pullGapMs: 20 } });
  const kitA = mkKit(() => A, () => clock), kitB = mkKit(() => B, () => clock);
  const alice = await kitA.person([A.origin]), bob = await kitA.person([A.origin, B.origin]);
  const send = async (who, cxId, type, body) => kitA.call('POST', '/c/snacks/events', { body: await kitA.say(who, A.origin, { purpose: cl.EVENT_PURPOSE, cx: cxId, type, body }) });
  let r = await send(alice, null, 'genesis', { name: 'snacks', host: A.host, policy: { join: 'open' } }); const cx = r.json.cx;
  await send(bob, cx, 'member-join', {}); await send(alice, cx, 'post', { kind: 'text', text: 'one' });
  const sess = await kitB.call('POST', '/session', { body: await kitB.say(bob, B.origin, { purpose: 'keo-host-session' }) });
  const follow = async (host) => { const b = JSON.stringify({ host: host || A.host, name: 'snacks' }); return kitB.call('POST', '/federation/follow', { body: b, auth: await kitB.authHeader(B.origin, sess.json.sid, bob, 'POST', '/federation/follow', b) }); };
  const copySeq = () => { const m = B.store.mirror(A.host, 'snacks'); return m ? m.state.seq : 0; };

  r = await follow();
  ok('B follows A\'s constellation, and the answer says A will now tell B about new entries', r.status === 200 && r.json.seq === 3 && r.json.subscribed === true, r.text.slice(0, 200));
  { const subs = A.store.subsOf('snacks');
    ok('A keeps B on its list, with the key from B\'s own host record', subs.length === 1 && subs[0].host === B.host && subs[0].key === B.hostKey.publicZ32 && subs[0].fails === 0, JSON.stringify(subs)); }
  ok('...and B remembers it is on the list', !!B.store.meta('sub:' + A.host + '/snacks'));

  // the point: an entry on A reaches B without anybody asking B
  await send(alice, cx, 'post', { kind: 'text', text: 'two, nobody asked B' });
  ok('a new entry on A reaches B\'s copy by itself', await until(() => copySeq() === 4), 'copy at ' + copySeq());
  for (let i = 0; i < 5; i++) await send(bob, cx, 'post', { kind: 'text', text: 'burst ' + i });
  ok('a burst of five more arrives too (fewer pulls than entries is fine)', await until(() => copySeq() === 9), 'copy at ' + copySeq());
  await B.scheduler.idle(); await A.notifier.idle();
  { const m = B.store.mirror(A.host, 'snacks'), home = (await kitA.call('GET', '/c/snacks/log?after=0&limit=200')).json;
    ok('...and the copy holds exactly what A holds (same head), every entry checked as in any pull', m.state.seq === home.seq && m.state.head === home.head && m.state.disputed.length === 0); }
  ok('the pokes were fewer than the entries sent after the follow would need one pull each', B.scheduler.pulls < 6, 'pulls ' + B.scheduler.pulls);

  // ---- what a poke is, seen from a bare follower
  const fk = await hk.generateHostKey(), pokes = [];
  const fsrv = http.createServer((req, res) => {
    let body = ''; req.on('data', (c) => { body += c; });
    req.on('end', async () => {
      if (req.method === 'GET' && req.url === '/.well-known/keo/host.json') { const rec = await hk.hostRecord(F.host, fk, new Date(clock).toISOString(), false); res.writeHead(200, { 'Content-Type': 'application/json' }); return res.end(JSON.stringify(rec)); }
      if (req.method === 'POST' && req.url === '/federation/poke') { pokes.push({ body, type: req.headers['content-type'] }); res.writeHead(202, { 'Content-Type': 'application/json' }); return res.end('{"ok":true}'); }
      res.writeHead(404); res.end('{}');
    });
  });
  await new Promise((res) => fsrv.listen(0, '127.0.0.1', res));
  const F = { host: 'localhost:' + fsrv.address().port }; urls[F.host] = 'http://127.0.0.1:' + fsrv.address().port;
  const subscribe = async (who, o) => kitA.call('POST', '/c/' + ((o && o.path) || 'snacks') + '/federation/subscribe', { body: (o && o.raw) || JSON.stringify(await push.makeSubscription(who.key, Object.assign({ home: A.host, host: who.host, name: 'snacks', now: clock }, o && o.fields))) });
  A.store.setMeta('hostpin:' + F.host, 'a-different-key-pinned-earlier');            // A once pinned another key for this host name
  r = await subscribe({ key: fk, host: F.host });
  ok('a host whose key is not the one A pinned for that name is refused (a host that changes keys is a new host), and not put on the list', r.status === 409 && !A.store.subsOf('snacks').some((s) => s.host === F.host), r.text);
  A.store.q.delMeta.run('hostpin:' + F.host);
  r = await subscribe({ key: fk, host: F.host });
  ok('a bare follower with its own host key can put itself on A\'s list', r.status === 200, r.text);
  await send(alice, cx, 'post', { kind: 'text', text: 'for F' });
  await until(() => pokes.length >= 1, 2000); await A.notifier.idle();
  ok('A poked it, with a POST of JSON', pokes.length >= 1 && /json/.test(pokes[0].type || ''), JSON.stringify(pokes[0]));
  { const p = JSON.parse(pokes[0].body);
    ok('a poke says which host and which constellation and NOTHING ELSE: no entry, no sequence number, no key', Object.keys(p).sort().join() === 'host,name' && p.host === A.host && p.name === 'snacks', pokes[0].body); }

  // ---- what a subscription must be
  { const post = (raw, path) => kitA.call('POST', '/c/' + (path || 'snacks') + '/federation/subscribe', { raw });
    r = await post('not json'); ok('a subscription that is not JSON is a 400', r.status === 400, r.text);
    r = await subscribe({ key: fk, host: F.host }, { path: 'nothing', fields: { name: 'nothing' } });   // (the message names the same constellation as the address, so only "A has no such constellation" can refuse it)
    ok('a subscription for a constellation A does not have is a 404, and nothing is stored', r.status === 404 && A.store.subsOf('nothing').length === 0, r.text);
    r = await subscribe({ key: fk, host: F.host }, { fields: { now: clock - 10 * MIN } }); ok('a stale subscription (ten minutes old) is refused, so one captured earlier cannot be replayed later', r.status === 422 && /too old/.test(r.json.error), r.text);
    r = await subscribe({ key: fk, host: F.host }, { fields: { home: 'other.localhost:5' } }); ok('a subscription made for another home host is refused', r.status === 422 && /another host/.test(r.json.error), r.text);
    const other = await hk.generateHostKey();
    r = await subscribe({ key: other, host: F.host }); ok('a subscription naming F but signed by a key that is not F\'s is refused: only the holder of F\'s key can put F on the list', r.status === 401, r.text);
    r = await subscribe({ key: other, host: 'localhost:1' }); ok('a subscription naming a host that cannot be reached is refused, and nothing is stored for it', r.status === 422 && !A.store.subsOf('snacks').some((s) => s.host === 'localhost:1'), r.text);
    r = await subscribe({ key: fk, host: A.host }); ok('a host cannot subscribe A to itself', r.status === 422, r.text); }
  { // the list is bounded: A was started to tell two followers (B and F); a third is refused, an existing one is renewed
    const G = await hk.generateHostKey(), gsrv = http.createServer((req, res) => { res.writeHead(200, { 'Content-Type': 'application/json' }); hk.hostRecord('localhost:' + gsrv.address().port, G, new Date(clock).toISOString(), false).then((x) => res.end(JSON.stringify(x))); });
    await new Promise((res) => gsrv.listen(0, '127.0.0.1', res)); const gh = 'localhost:' + gsrv.address().port; urls[gh] = 'http://127.0.0.1:' + gsrv.address().port;
    r = await subscribe({ key: G, host: gh }); ok('a third follower is refused when A tells two (the list is bounded)', r.status === 422 && /as many followers/.test(r.json.error) && A.store.subsOf('snacks').length === 2, r.text);
    r = await subscribe({ key: fk, host: F.host }); ok('...but one already on the list is renewed even when it is full', r.status === 200, r.text);
    await new Promise((res) => gsrv.close(res)); }

  // ---- what a poke can make B do
  { const poke = (body) => kitB.call('POST', '/federation/poke', { raw: typeof body === 'string' ? body : JSON.stringify(body) });
    const before = B.scheduler.pulls;
    r = await poke({ host: 'other.localhost:7', name: 'snacks' }); ok('a poke for a copy B does not hold is answered 202 and does nothing (it does not say whether it holds the copy)', r.status === 202, r.text);
    r = await poke({ host: A.host, name: 'nothing-here' }); ok('a poke for a constellation B does not follow on that host is answered 202 and does nothing', r.status === 202, r.text);
    r = await poke('not json'); ok('a poke that is not JSON is a 400', r.status === 400, r.text);
    r = await poke({ host: 'not a host', name: 'snacks' }); ok('a poke naming something that is not a host is a 400', r.status === 400, r.text);
    r = await poke({ host: A.host }); ok('a poke with no name is a 400', r.status === 400, r.text);
    await sleep(150); await B.scheduler.idle();
    ok('...and none of those made B pull anything', B.scheduler.pulls === before, 'pulls ' + before + ' -> ' + B.scheduler.pulls);
    // a stopped copy is not pulled again by a poke
    B.store.setMeta('fork:' + A.host + '/snacks', JSON.stringify({ ours: {}, theirs: {}, at: 1 }));
    r = await poke({ host: A.host, name: 'snacks' }); await sleep(100); await B.scheduler.idle();
    ok('a poke for a STOPPED copy does nothing (an operator must clear it)', r.status === 202 && B.scheduler.pulls === before, 'pulls ' + B.scheduler.pulls);
    B.store.q.delMeta.run('fork:' + A.host + '/snacks');
    // a poke for a copy it holds does pull, whoever sends it (it asks A, never the sender)
    await A.notifier.idle(); await B.scheduler.idle();
    const homeSeq = async () => (await kitA.call('GET', '/c/snacks')).json.seq;
    ok('setup: B\'s copy has caught up with A', copySeq() === await homeSeq(), 'copy ' + copySeq() + ', home ' + await homeSeq());
    A.store.q.delSub.run('snacks', B.host);                                       // from here on A does not tell B
    await send(alice, cx, 'post', { kind: 'text', text: 'B is not told of this one' });
    const target = await homeSeq(), at = copySeq();
    await sleep(300); await B.scheduler.idle();
    ok('control: with B off A\'s list, nothing moves B\'s copy by itself (it stays behind)', copySeq() === at && at < target, 'copy ' + copySeq() + ' (was ' + at + '), home ' + target);
    r = await poke({ host: A.host, name: 'snacks' });
    ok('a poke from anybody for a copy B holds makes B pull from the real home host, and the copy catches up', r.status === 202 && await until(() => copySeq() === target, 3000), 'copy ' + copySeq() + ', home ' + target); }

  // ---- a follower that stays away is dropped
  await new Promise((res) => fsrv.close(res));                                   // F is gone: its address refuses connections
  { const n0 = A.store.subsOf('snacks').filter((s) => s.host === F.host).length;
    await send(alice, cx, 'post', { kind: 'text', text: 'F is away 1' }); await A.notifier.idle();
    const mid = A.store.subsOf('snacks').find((s) => s.host === F.host);
    await send(alice, cx, 'post', { kind: 'text', text: 'F is away 2' }); await A.notifier.idle();
    ok('a follower whose address refuses pokes is counted as failing, and dropped at the limit (2) so A stops trying', n0 === 1 && mid && mid.fails === 1 && !A.store.subsOf('snacks').some((s) => s.host === F.host), JSON.stringify(mid)); }

  // ---- the timer, for a follower the home host does not poke
  { const T = await mk('t', { federation: { timeoutMs: 3000, pullGapMs: 10, repullMs: 80 } });
    const kitT = mkKit(() => T, () => clock), bobT = await kitA.person([A.origin, T.origin]);
    await kitA.call('POST', '/c/snacks/events', { body: await kitA.say(bobT, A.origin, { purpose: cl.EVENT_PURPOSE, cx, type: 'member-join', body: {} }) });
    const sT = await kitT.call('POST', '/session', { body: await kitT.say(bobT, T.origin, { purpose: 'keo-host-session' }) });
    const b = JSON.stringify({ host: A.host, name: 'snacks' });
    r = await kitT.call('POST', '/federation/follow', { body: b, auth: await kitT.authHeader(T.origin, sT.json.sid, bobT, 'POST', '/federation/follow', b) });
    const first = r.json && r.json.seq;
    ok('a third host follows too, and gets onto A\'s list (the list had room again once F was dropped and B was taken off)', r.status === 200 && r.json.subscribed === true && A.store.subsOf('snacks').some((s) => s.host === T.host), r.text.slice(0, 200));
    A.store.q.delSub.run('snacks', T.host);                                   // now A will not tell T: only its own timer can find the next entry
    const home = async () => (await kitA.call('GET', '/c/snacks')).json.seq;
    await send(alice, cx, 'post', { kind: 'text', text: 'T is not told' });
    const target = await home();
    ok('its timer finds the new entry by itself (no poke ever reached it)', await until(() => { const m = T.store.mirror(A.host, 'snacks'); return m && m.state.seq === target; }, 4000), 'first ' + first + ', home ' + target);
    await T.close(); }

  await A.close(); await B.close();
  try { fs.rmSync(root, { recursive: true, force: true }); } catch (e) { console.log('(scratch folder not removed: ' + e.message + ')'); }
  done('push');
})().catch((e) => { console.error('CRASH', e); process.exit(1); });
