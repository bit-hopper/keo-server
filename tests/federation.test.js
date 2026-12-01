'use strict';
// Two real hosts, and then a lying one. Host B keeps a verified copy of a constellation whose home is host A, because a person on B
// asked it to; then a pretend home host (a bare http server with its own key) tries every cheat a home host has: a receipt for something
// that is not allowed, a rewritten history, a gap, an edited post, a page from somewhere else, a missing proof, a key that changed.
// Still one machine and no browser: this is the host's behaviour, not a network's.
const fs = require('fs'), path = require('path'), http = require('http'), { spawnSync } = require('child_process');
const { ok, done } = require('./helpers/check.js');
const kd = require('../vendor/keo-did.js');
const { start } = require('../lib/server.js');
const hk = require('../lib/hostkey.js');
const cl = require('../lib/clog.js');
const st = require('../lib/statement.js');
const names = require('../lib/names.js');
const { LogBook } = require('../lib/logbook.js');
const I = require('./helpers/identity.js');

const SEC = 1000, MIN = 60 * SEC, HOUR = 60 * MIN;
const subtle = globalThis.crypto.subtle, enc = new TextEncoder();
const clone = (x) => JSON.parse(JSON.stringify(x));

(async () => {
  fs.mkdirSync(path.join(__dirname, '..', 'scratch'), { recursive: true });
  const root = fs.mkdtempSync(path.join(__dirname, '..', 'scratch', 'fed-'));
  let clock = Date.now();
  const urls = {};                                           // host name -> where to reach it on this machine
  const resolve = (h) => urls[h];
  const mk = async (dir, o) => { const h = await start(Object.assign({ dataDir: path.join(root, dir), dev: true, now: () => clock, resolve }, o)); urls[h.host] = h.url; return h; };
  // (pullGapMs is long on purpose: this file drives every pull by a follow, so a poke from A must not pull in between; tests/push.test.js is the one about pokes)
  let A = await mk('a'), B = await mk('b', { federation: { timeoutMs: 2000, pullGapMs: 10 * MIN } });
  const call = async (h, method, p, o) => {
    o = o || {};
    const headers = Object.assign({}, o.headers || {}); if (o.auth) headers.authorization = o.auth;
    const r = await fetch(h.url + p, { method, headers, body: o.body === undefined ? undefined : (typeof o.body === 'string' ? o.body : JSON.stringify(o.body)) });
    const text = await r.text(); let json = null; try { json = JSON.parse(text); } catch (e) { /* not JSON */ }
    return { status: r.status, json, text };
  };
  const person = async (auds) => { const id = await I.makeIdentity({ time: clock - 2 * HOUR }); return { id, cert: await I.signInCert(id, { aud: auds, now: clock - MIN }) }; };
  const say = (who, aud, fields, o) => I.statement(who.id, who.cert, Object.assign({ aud }, fields), Object.assign({ time: clock }, o));
  const authHeader = async (aud, sid, who, method, p, body) => {
    const bytes = body === undefined ? new Uint8Array(0) : enc.encode(body);
    const hello = { v: 1, purpose: 'keo-host-req', aud, sid, method, path: p, bodyHash: kd.b64u(await kd.sha256(bytes)), time: new Date(clock).toISOString(), nonce: kd.b64u(crypto.getRandomValues(new Uint8Array(12))) };
    const sig = kd.b64u(new Uint8Array(await subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, who.id.dev.pair.privateKey, st.signedBytes(hello))));
    return 'keo-req ' + kd.b64u(enc.encode(JSON.stringify({ hello, sig })));
  };

  // people: alice lives on A; bob lives on B and joins A's constellation. One certificate each for the hosts they use.
  const alice = await person([A.origin]), bob = await person([A.origin, B.origin]);
  const send = async (h, who, aud, cx, type, body) => call(h, 'POST', '/c/snacks/events', { body: await say(who, aud, { purpose: cl.EVENT_PURPOSE, cx, type, body }) });
  let r = await send(A, alice, A.origin, null, 'genesis', { name: 'snacks', host: A.host, policy: { join: 'open' } });
  const cx = r.json.cx;
  ok('A starts a constellation', r.status === 200 && cx, r.text.slice(0, 100));
  r = await send(A, bob, A.origin, cx, 'member-join', {}); ok('bob, who lives on B, joins it on A with one certificate', r.status === 200, r.text.slice(0, 100));
  await send(A, alice, A.origin, cx, 'post', { kind: 'text', text: 'hello from A' });
  await send(A, bob, A.origin, cx, 'post', { kind: 'text', text: 'hello from bob' });

  // bob signs in to B and asks it to follow
  const sess = await call(B, 'POST', '/session', { body: await say(bob, B.origin, { purpose: 'keo-host-session' }) });
  ok('bob opens a session on B', sess.status === 200, sess.text.slice(0, 80));
  const follow = async (h, aud, who, body) => { const b = JSON.stringify(body); return call(h, 'POST', '/federation/follow', { body: b, auth: await authHeader(aud, sess.json.sid, who, 'POST', '/federation/follow', b) }); };

  r = await call(B, 'POST', '/federation/follow', { body: { host: A.host, name: 'snacks' } });
  ok('following needs a signed-in person', r.status === 401);
  r = await follow(B, B.origin, bob, { host: A.host, name: 'snacks' });
  ok('B follows A\'s constellation: four entries, none disputed', r.status === 200 && r.json.ok && r.json.seq === 4 && r.json.added === 4 && r.json.disputed === 0, r.text.slice(0, 200));
  r = await call(B, 'GET', '/mirror/' + encodeURIComponent(A.host) + '/snacks');
  ok('B\'s copy says what it holds, and under which key', r.status === 200 && r.json.seq === 4 && r.json.members === 2 && r.json.posts === 2 && r.json.homeKey === A.hostKey.publicZ32 && r.json.stopped === false, r.text.slice(0, 200));
  const home = (await call(A, 'GET', '/c/snacks/log')).json, copy = (await call(B, 'GET', '/mirror/' + encodeURIComponent(A.host) + '/snacks/log')).json;
  ok('the copy holds exactly the entries the home host has', kd.canonicalJson(home.entries) === kd.canonicalJson(copy.entries) && copy.head === home.head);
  { const b = new LogBook(); const rep = await cl.replay(copy.entries, copy.bundles, { host: A.host, hostKeyZ32: A.hostKey.publicZ32, pin: (d, l) => b.offer(d, l) });
    ok('a reader who takes A\'s key from A (not from B) replays B\'s copy clean', rep.ok === true && rep.disputed.length === 0 && rep.state.posts.length === 2); }

  await send(A, alice, A.origin, cx, 'post', { kind: 'text', text: 'more 1' });
  await send(A, bob, A.origin, cx, 'post', { kind: 'text', text: 'more 2' });
  await send(A, alice, A.origin, cx, 'post', { kind: 'text', text: 'more 3' });
  r = await follow(B, B.origin, bob, { host: A.host, name: 'snacks' });
  ok('a later pull takes only what is new (three entries)', r.status === 200 && r.json.added === 3 && r.json.seq === 7, r.text.slice(0, 160));
  r = await follow(B, B.origin, bob, { host: A.host, name: 'snacks' });
  ok('and nothing when there is nothing new', r.status === 200 && r.json.added === 0 && r.json.seq === 7, r.text.slice(0, 160));
  r = await call(B, 'GET', '/mirror/' + encodeURIComponent(A.host) + '/snacks/log?after=4');
  ok('a reader can read the copy from where they are', r.json.entries.length === 3 && r.json.entries[0].receipt.seq === 5);

  // a long constellation: 500 entries pulled through three pages, then fifty more
  { const sendTo = async (name, who, cxId, type, body) => call(A, 'POST', '/c/' + name + '/events', { body: await say(who, A.origin, { purpose: cl.EVENT_PURPOSE, cx: cxId, type, body }) });
    let g = await sendTo('big', alice, null, 'genesis', { name: 'big', host: A.host, policy: { join: 'open' } }); const bcx = g.json.cx;
    await sendTo('big', bob, bcx, 'member-join', {});
    let bad = 0; for (let i = 0; i < 448; i++) { const q = await sendTo('big', i % 2 ? alice : bob, bcx, 'post', { kind: 'text', text: 'post ' + i }); if (q.status !== 200) bad++; }
    ok('A holds a constellation of 450 entries', bad === 0 && (await call(A, 'GET', '/c/big')).json.seq === 450, 'failed posts: ' + bad);
    const t0 = Date.now(); r = await follow(B, B.origin, bob, { host: A.host, name: 'big' });
    ok('B takes all 450 in one pull (three pages), none disputed', r.status === 200 && r.json.added === 450 && r.json.seq === 450 && r.json.disputed === 0, r.text.slice(0, 160));
    console.log('     (450 entries pulled, checked and stored in ' + (Date.now() - t0) + ' ms on one machine)');
    for (let i = 0; i < 50; i++) await sendTo('big', alice, bcx, 'post', { kind: 'text', text: 'more ' + i });
    r = await follow(B, B.origin, bob, { host: A.host, name: 'big' });
    ok('fifty more are added by the next pull, which starts from the overlap entry on page one of the new range', r.status === 200 && r.json.added === 50 && r.json.seq === 500, r.text.slice(0, 160));
    let after = 0, got = []; const bun = {}; for (;;) { const pg = (await call(B, 'GET', '/mirror/' + encodeURIComponent(A.host) + '/big/log?after=' + after + '&limit=200')).json; got = got.concat(pg.entries); Object.assign(bun, pg.bundles); if (pg.entries.length < 200) break; after = got[got.length - 1].receipt.seq; }
    const b2 = new LogBook(); const rep2 = await cl.replay(got, bun, { host: A.host, hostKeyZ32: A.hostKey.publicZ32, pin: (d, l) => b2.offer(d, l) });
    ok('the 500-entry copy replays clean for a reader who takes the key from A', rep2.ok === true && rep2.entries === 500 && rep2.disputed.length === 0 && rep2.state.posts.length === 498, JSON.stringify(rep2.error || '')); }

  // bad requests
  r = await follow(B, B.origin, bob, { host: B.host, name: 'snacks' }); ok('B will not follow itself', r.status === 400);
  r = await follow(B, B.origin, bob, { host: 'not a host', name: 'snacks' }); ok('a host name that is not one is refused before anything is fetched', r.status === 422, r.text);
  r = await follow(B, B.origin, bob, { host: 'localhost:1/../x', name: 'snacks' }); ok('a host name with a path in it is refused', r.status === 422);
  r = await follow(B, B.origin, bob, { host: A.host, name: 'nope' }); ok('a constellation the home host does not have is an error, not an empty copy', r.status === 422 && /no such constellation/i.test(r.json.error), r.text.slice(0, 120));
  r = await call(B, 'GET', '/mirror/' + encodeURIComponent(A.host) + '/nope'); ok('and nothing is kept for it', r.status === 404);

  // the home host goes away and comes back
  const aPort = A.port, aDir = path.join(root, 'a');
  await A.close();
  r = await follow(B, B.origin, bob, { host: A.host, name: 'snacks' });
  ok('with the home host down the copy is not touched and the error says why', r.status === 422 && /Could not reach/.test(r.json.error), r.text.slice(0, 160));
  r = await call(B, 'GET', '/mirror/' + encodeURIComponent(A.host) + '/snacks'); ok('...B still serves the copy it has', r.status === 200 && r.json.seq === 7);
  A = await mk('a', { port: aPort });
  r = await follow(B, B.origin, bob, { host: A.host, name: 'snacks' }); ok('with the home host back the copy carries on', r.status === 200 && r.json.seq === 7);

  // a different host answering on the same name: the key is not the one pinned
  await A.close();
  const impostor = await mk('a2', { port: aPort });
  ok('control: the impostor has the same host name and another key', impostor.host === A.host && impostor.hostKey.publicZ32 !== A.hostKey.publicZ32);
  r = await follow(B, B.origin, bob, { host: A.host, name: 'snacks' });
  ok('B refuses a host whose key is not the one pinned for it', r.status === 502 && r.json.keyChanged === true, r.text.slice(0, 160));
  r = await call(B, 'GET', '/mirror/' + encodeURIComponent(A.host) + '/snacks'); ok('...and the copy is as it was', r.json.seq === 7 && r.json.homeKey === A.hostKey.publicZ32);
  await impostor.close();
  A = await mk('a', { port: aPort });

  // ---- a home host that lies
  const key = await hk.generateHostKey();
  const live = { logs: {}, hook: {}, key, redirect: false, delayMs: 0 };
  let LH, LURL;
  const lsrv = http.createServer((req, res) => {
    const u = new URL(req.url, 'http://x'); let m;
    const out = (o) => { const b = JSON.stringify(o); setTimeout(() => { try { res.writeHead(200, { 'Content-Type': 'application/json', 'Content-Length': Buffer.byteLength(b) }); res.end(b); } catch (e) { /* the reader gave up */ } }, live.delayMs); };
    if (live.redirect && u.pathname === '/.well-known/keo/host.json') { res.writeHead(302, { Location: '/somewhere/else' }); return res.end(); }
    if (u.pathname === '/.well-known/keo/host.json') return hk.hostRecord(LH, live.key, new Date(clock).toISOString(), true).then(out);
    if ((m = /^\/c\/([^\/]+)\/log$/.exec(u.pathname)) && live.logs[m[1]]) {
      const L = live.logs[m[1]], after = +u.searchParams.get('after') || 0, limit = +u.searchParams.get('limit') || 200;
      const entries = L.entries.filter((e) => e.receipt.seq > after).slice(0, limit), bundles = {};
      entries.forEach((e) => { const ref = e.msg.hello.bundle; if (L.bundles[ref]) bundles[ref] = L.bundles[ref]; });
      let page = { ok: true, host: LH, hostKey: { key: live.key.publicZ32 }, name: m[1], cx: L.cx, seq: L.entries.length, head: null, entries, bundles };
      if (live.hook[m[1]]) page = live.hook[m[1]](page, after) || page;
      return out(page);
    }
    res.writeHead(404); res.end('{}');
  });
  await new Promise((res) => lsrv.listen(0, '127.0.0.1', res));
  LH = 'localhost:' + lsrv.address().port; LURL = 'http://127.0.0.1:' + lsrv.address().port; urls[LH] = LURL;
  const LAUD = names.originOf(LH);
  const la = await person([LAUD]), lb = await person([LAUD, B.origin]);
  const lbook = new LogBook(), lpin = (d, l) => lbook.offer(d, l);
  // an honest log the liar keeps for a constellation called `name`, as a home host would
  const build = async (name, steps) => {
    let state = cl.emptyState(LH); const L = { entries: [], bundles: {}, cx: null };
    for (const [who, type, body] of steps) {
      clock += SEC;
      const s = await say(who, LAUD, { purpose: cl.EVENT_PURPOSE, cx: state.cx, type, body: clone(body) });
      const x = await cl.submit(state, s.msg, s.bundle, { host: LH, hostKey: key, pin: lpin, now: clock });
      if (!x.ok) throw new Error('liar could not build honestly: ' + x.error);
      state = x.state; L.entries.push(x.entry); L.bundles[s.msg.hello.bundle] = s.bundle; L.cx = state.cx; L.state = state;
    }
    live.logs[name] = L; return L;
  };
  const forge = async (L, who, type, body, o) => {                                     // a receipt for whatever the liar likes
    o = o || {}; clock += SEC;
    const s = await say(who, LAUD, { purpose: cl.EVENT_PURPOSE, cx: L.cx, type, body });
    const last = L.entries[L.entries.length - 1].receipt, seq = o.seq || last.seq + 1;
    const rc = { v: 1, type: 'receipt', host: LH, cx: L.cx, seq, prev: o.prev === undefined ? await cl.receiptHash(last) : o.prev, event: await st.helloHash(s.msg.hello), receivedAt: new Date(clock).toISOString() };
    return { entry: { receipt: rc, rsig: await hk.signHost(key.privateKey, cl.RECEIPT_PURPOSE, rc), msg: s.msg }, bundle: s.bundle };
  };
  const followL = (name) => follow(B, B.origin, bob, { host: LH, name });
  const copyOf = (name) => call(B, 'GET', '/mirror/' + encodeURIComponent(LH) + '/' + name);
  const base = [[la, 'genesis', { name: 'lie1', host: LH, policy: { join: 'open' } }], [lb, 'member-join', {}], [la, 'post', { kind: 'text', text: 'one' }], [lb, 'post', { kind: 'text', text: 'two' }]];

  // the honest start, so that the key is pinned and there is something to be lied about
  const L1 = await build('lie1', base);
  r = await followL('lie1'); ok('control: the pretend home host, behaving, is followed like any other', r.status === 200 && r.json.seq === 4 && r.json.disputed === 0, r.text.slice(0, 160));

  // 1. a receipt for a post by somebody who is not a member
  { const mallory = await person([LAUD]); const f = await forge(L1, mallory, 'post', { kind: 'text', text: 'buy my stuff' });
    L1.entries.push(f.entry); L1.bundles[f.entry.msg.hello.bundle] = f.bundle;
    r = await followL('lie1');
    ok('a signed receipt for a stranger\'s post: the copy takes the entry into the chain and gives it no effect', r.status === 200 && r.json.added === 1 && r.json.disputed === 1, r.text.slice(0, 200));
    r = await copyOf('lie1'); ok('...the posts in the copy are still the two real ones', r.json.posts === 2 && r.json.seq === 5 && r.json.disputed === 1); }

  // 2. the history is rewritten: another entry in the place the copy already holds
  { const real5 = L1.entries[4]; const f = await forge(L1, lb, 'post', { kind: 'text', text: 'what really happened' }, { seq: 5, prev: real5.receipt.prev });
    L1.entries[4] = f.entry; L1.bundles[f.entry.msg.hello.bundle] = f.bundle;
    r = await followL('lie1');
    ok('a rewritten history is caught at once: the host signed two receipts for one place', r.status === 502 && r.json.fork === true && r.json.proof && r.json.proof.seq === 5, r.text.slice(0, 200));
    const eq = await cl.equivocation(r.json.proof.ours, r.json.proof.theirs, key.publicZ32);
    ok('the two receipts are a proof that checks against the host\'s key, without trusting B', eq.ok === true && eq.seq === 5);
    r = await copyOf('lie1'); ok('the copy is stopped and says so; it holds what it held', r.json.stopped === true && r.json.seq === 5);
    r = await followL('lie1'); ok('and stays stopped on the next try', r.status === 502 && r.json.fork === true && /stopped/.test(r.json.error));
    // the operator's way out: forget the copy (the command-line tool, on B's own data folder, while B runs), keep the proof, follow again
    const proofFile = path.join(root, 'proof.json'), bin = path.join(__dirname, '..', 'bin', 'keo-server.js');
    const badCall = spawnSync(process.execPath, ['--no-warnings', bin, 'forget-copy', '--data', path.join(root, 'b'), '--host', 'localhost:1', '--name', 'nope'], { encoding: 'utf8' });
    ok('forgetting a copy that is not there says so and exits with an error', badCall.status === 1 && /holds no copy/.test(badCall.stderr), badCall.stderr);
    const fg = spawnSync(process.execPath, ['--no-warnings', bin, 'forget-copy', '--data', path.join(root, 'b'), '--host', LH, '--name', 'lie1', '--save', proofFile], { encoding: 'utf8' });
    const saved = fs.existsSync(proofFile) ? JSON.parse(fs.readFileSync(proofFile, 'utf8')) : null;
    ok('forgetting the stopped copy succeeds, says it was stopped, and saves the proof of the two histories', fg.status === 0 && /was stopped/.test(fg.stderr) && saved && saved.at === 5 && (await cl.equivocation(saved.ours, saved.theirs, key.publicZ32)).ok === true, fg.stderr + (saved ? '' : ' (no proof file)'));
    r = await copyOf('lie1'); ok('...and B no longer holds a copy', r.status === 404, r.text.slice(0, 100));
    r = await followL('lie1'); ok('following again makes a new copy from what the home host says now (the rewritten history, 5 entries), not stopped', r.status === 200 && r.json.seq === 5, r.text.slice(0, 200));
    r = await copyOf('lie1'); ok('...and it is not marked stopped', r.json.stopped === false && r.json.seq === 5); }

  // 3. a gap: entry 3 is missing from what is served
  { await build('lie2', base.map((s, i) => (i === 0 ? [s[0], s[1], Object.assign({}, s[2], { name: 'lie2' })] : s)));
    live.logs.lie2.entries.splice(2, 1);
    r = await followL('lie2'); ok('a log with an entry missing is refused', r.status === 502 && r.json.structural === true, r.text.slice(0, 200));
    r = await copyOf('lie2'); ok('...and nothing of it is kept (not even the entries before the gap)', r.status === 404); }

  // 4. a post edited after the host signed for it
  { const L = await build('lie3', base.map((s, i) => (i === 0 ? [s[0], s[1], Object.assign({}, s[2], { name: 'lie3' })] : s)));
    L.entries[2].msg.hello.body.text = 'edited by the host';
    r = await followL('lie3'); ok('an entry edited after its receipt was signed is refused', r.status === 502 && /different event/.test(r.json.error), r.text.slice(0, 200));
    r = await copyOf('lie3'); ok('...and nothing is kept', r.status === 404); }

  // 5. a page that is for another host
  { await build('lie4', base.map((s, i) => (i === 0 ? [s[0], s[1], Object.assign({}, s[2], { name: 'lie4' })] : s)));
    live.hook.lie4 = (page) => Object.assign({}, page, { host: 'elsewhere.example' });
    r = await followL('lie4'); ok('a page that names another host is refused', r.status === 422 && /not from the home host/.test(r.json.error), r.text.slice(0, 160));
    r = await copyOf('lie4'); ok('...and nothing is kept', r.status === 404); }

  // 6. the authors' proofs are held back
  { const L = await build('lie5', base.map((s, i) => (i === 0 ? [s[0], s[1], Object.assign({}, s[2], { name: 'lie5' })] : s)));
    const lbRef = L.entries[1].msg.hello.bundle; delete L.bundles[lbRef];
    r = await followL('lie5');
    ok('with bob\'s proof held back, his join and his post are disputed and have no effect', r.status === 200 && r.json.disputed === 2, r.text.slice(0, 200));
    r = await copyOf('lie5'); ok('...the copy has one member and only the post of the owner', r.json.members === 1 && r.json.posts === 1); }

  // 6b. the log of one constellation served under the name of another
  { live.logs.lie6 = live.logs.lie1;
    r = await followL('lie6'); ok('a log served under the wrong name is refused', r.status === 422 && /is called lie1, not lie6/.test(r.json.error), r.text.slice(0, 200));
    r = await copyOf('lie6'); ok('...and nothing is kept', r.status === 404); }

  // 6c. a page whose own key record is not the host's, with entries that are all valid
  { await build('lie8', base.map((st0, i) => (i === 0 ? [st0[0], st0[1], Object.assign({}, st0[2], { name: 'lie8' })] : st0)));
    live.hook.lie8 = (page) => Object.assign({}, page, { hostKey: { key: key.publicZ32.replace(/^./, (c) => (c === 'y' ? 'b' : 'y')) } });
    r = await followL('lie8'); ok('a page that carries another key than the pinned one is refused even if every entry is fine', r.status === 422 && /not from the home host/.test(r.json.error), r.text.slice(0, 160));
    r = await copyOf('lie8'); ok('...and nothing is kept', r.status === 404); }
  // 6d. a log with nothing in it
  { live.logs.lie9 = { entries: [], bundles: {}, cx: null };
    r = await followL('lie9'); ok('an empty log is not a constellation: an error, and no empty copy is made', r.status === 422 && /no such constellation/.test(r.json.error), r.text.slice(0, 160));
    r = await copyOf('lie9'); ok('...nothing is kept', r.status === 404); }
  // 6e. what the home host can do to a request: redirect it, stall it, bury it
  { await build('lie7', base.map((st0, i) => (i === 0 ? [st0[0], st0[1], Object.assign({}, st0[2], { name: 'lie7' })] : st0)));
    live.redirect = true; r = await followL('lie7'); live.redirect = false;
    ok('a home host that answers with a redirect is not followed', r.status === 422 && /Could not reach/.test(r.json.error), r.text.slice(0, 160));
    live.delayMs = 3500; const t1 = Date.now(); r = await followL('lie7'); const took = Date.now() - t1; live.delayMs = 0;
    ok('a home host that answers after more than the time allowed (2 s here) is given up on, in about that time', r.status === 422 && /Could not reach|stopped answering/.test(r.json.error) && took < 3300, took + ' ms ' + r.text.slice(0, 120));
    live.hook.lie7 = (page) => Object.assign({}, page, { pad: 'x'.repeat(17 * 1024 * 1024) });
    r = await followL('lie7'); delete live.hook.lie7;
    ok('an answer of 17 MB is refused as too much (the limit is 16 MB)', r.status === 422 && /too much/.test(r.json.error), r.text.slice(0, 160));
    r = await copyOf('lie7'); ok('...and through all three nothing was kept', r.status === 404); }

  // 7. the liar changes its key: the copy and the pin were made under the old one
  { live.key = await hk.generateHostKey();
    r = await followL('lie5'); ok('a key that is not the one pinned is refused for every constellation of that host', r.status === 502 && r.json.keyChanged === true, r.text.slice(0, 160));
    r = await followL('lie7'); ok('...including one that was never copied before (it is the pin that says so, not a failed signature)', r.status === 502 && r.json.keyChanged === true && !r.json.structural, r.text.slice(0, 160)); }

  // ---- B served nothing wrong along the way
  r = await call(B, 'GET', '/mirror/' + encodeURIComponent(A.host) + '/snacks');
  ok('through all of that the honest copy on B is untouched', r.json.seq === 7 && r.json.disputed === 0 && r.json.stopped === false);

  await new Promise((res) => lsrv.close(res));
  await A.close(); await B.close();
  try { fs.rmSync(root, { recursive: true, force: true }); } catch (e) { console.log('(scratch folder not removed: ' + e.message + ')'); }
  done('federation');
})().catch((e) => { console.error('CRASH', e); process.exit(1); });
