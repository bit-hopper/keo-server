'use strict';
// How big a constellation gets before something gives, and what a flood of requests does. These print MEASUREMENTS (marked "measured") and
// assert only generous bounds: they are for finding a cliff, not for ranking machines. One machine, one run each, Node's own timers around the
// whole call (so the figures include the test's own overhead), the host and the test in ONE process (so memory is shared; see the note below).
const fs = require('fs'), path = require('path');
const { ok, done } = require('./helpers/check.js');
const { mkKit, MIN, HOUR } = require('./helpers/hostkit.js');
const { start } = require('../lib/server.js');
const hk = require('../lib/hostkey.js');
const cl = require('../lib/clog.js');
const hd = require('../lib/handles.js');
const names = require('../lib/names.js');
const { LogBook } = require('../lib/logbook.js');
const I = require('./helpers/identity.js');

const N_INPROC = +process.env.KEO_SCALE_N || 3000;       // entries built and replayed without HTTP
const N_HTTP = +process.env.KEO_SCALE_HTTP || 1000;      // entries posted over HTTP and then read and pulled
const mb = (b) => Math.round(b / 1048576 * 10) / 10;
const clone = (x) => JSON.parse(JSON.stringify(x));

(async () => {
  fs.mkdirSync(path.join(__dirname, '..', 'scratch'), { recursive: true });
  const root = fs.mkdtempSync(path.join(__dirname, '..', 'scratch', 'scale-'));
  let clock = Date.now();
  global.gc && global.gc();

  // ============================================================================================================
  // 1. A long log in memory: the home host's way of taking entries in (submit, state changed in place), then a reader's (replay), no HTTP
  // ============================================================================================================
  { const host = 'localhost:55001', AUD = names.originOf(host), key = await hk.generateHostKey(), book = new LogBook(), pin = (d, l) => book.offer(d, l);
    const people = []; for (let i = 0; i < 5; i++) { const id = await I.makeIdentity({ time: clock - 2 * HOUR }); people.push({ id, cert: await I.signInCert(id, { aud: AUD, now: clock - MIN }) }); }
    let state = cl.emptyState(host); const entries = [], bundles = {};
    const rss0 = process.memoryUsage().rss, t0 = Date.now(), each = [];
    for (let i = 0; i < N_INPROC; i++) {
      const ti = process.hrtime.bigint();
      clock += 1;
      const who = people[i % 5];
      const fields = i === 0 ? { cx: null, type: 'genesis', body: { name: 'long', host, policy: { join: 'open' } } } : i < 5 ? { cx: state.cx, type: 'member-join', body: {} } : { cx: state.cx, type: 'post', body: { kind: 'text', text: 'entry ' + i + ' ' + 'x'.repeat(200) } };
      const s = await I.statement(who.id, who.cert, Object.assign({ purpose: cl.EVENT_PURPOSE, aud: AUD }, fields), { time: clock });
      const x = await cl.submit(state, s.msg, s.bundle, { host, hostKey: key, pin, now: clock, inPlace: true });
      if (!x.ok) { ok('entry ' + i + ' was taken in', false, x.error); break; }
      state = x.state; entries.push(x.entry); bundles[s.msg.hello.bundle] = s.bundle;
      each.push(Number(process.hrtime.bigint() - ti) / 1e6);
    }
    const tSubmit = Date.now() - t0;
    ok('a log of ' + N_INPROC + ' entries is built by the home host\'s own path', state.seq === N_INPROC, 'seq ' + state.seq);
    const stateBytes = Buffer.byteLength(JSON.stringify(state)), logBytes = Buffer.byteLength(JSON.stringify(entries));
    const t1 = Date.now(); const b2 = new LogBook();
    const rep = await cl.replay(entries, bundles, { host, hostKeyZ32: key.publicZ32, pin: (d, l) => b2.offer(d, l) });
    const tReplay = Date.now() - t1;
    ok('a reader replays all ' + N_INPROC + ' entries clean', rep.ok === true && rep.disputed.length === 0 && rep.entries === N_INPROC && rep.state.posts.length === N_INPROC - 5, JSON.stringify(rep.error || ''));
    console.log('     measured: ' + N_INPROC + ' entries: building (verify + sign each) ' + tSubmit + ' ms (' + (tSubmit / N_INPROC).toFixed(1) + ' ms each); replay ' + tReplay + ' ms (' + (tReplay / N_INPROC).toFixed(1) + ' ms each);');
    console.log('               reduced state as JSON ' + mb(stateBytes) + ' MB (it holds every event id and every post), entries as JSON ' + mb(logBytes) + ' MB, process RSS grew ' + mb(process.memoryUsage().rss - rss0) + ' MB');
    { const avg = (xs) => xs.reduce((p, c) => p + c, 0) / xs.length, early = avg(each.slice(10, 510)), late = avg(each.slice(-500));
      console.log('     measured: one more entry cost ' + early.toFixed(1) + ' ms on average among entries 10-510 and ' + late.toFixed(1) + ' ms among the last 500 (the same author certificates throughout)');
      ok('the cost of one more entry does not grow with the log: the last 500 cost less than 1.5 times the early ones (no quadratic cost up to ' + N_INPROC + ')', late < 1.5 * early, early.toFixed(1) + ' vs ' + late.toFixed(1)); }
  }

  // ============================================================================================================
  // 2. The host over HTTP: write, read in pages, pull into a mirror
  // ============================================================================================================
  { const A = await start({ dataDir: path.join(root, 'a'), dev: true, now: () => clock }), B = await start({ dataDir: path.join(root, 'b'), dev: true, now: () => clock, resolve: (h) => (h === A.host ? A.url : null) });
    const kitA = mkKit(() => A, () => clock), kitB = mkKit(() => B, () => clock);
    const alice = await kitA.person([A.origin]), bob = await kitA.person([A.origin, B.origin]);
    const send = async (who, cx, type, body) => kitA.call('POST', '/c/http/events', { body: await kitA.say(who, A.origin, { purpose: cl.EVENT_PURPOSE, cx, type, body }) });
    let r = await send(alice, null, 'genesis', { name: 'http', host: A.host, policy: { join: 'open' } }); const cx = r.json.cx;
    await send(bob, cx, 'member-join', {});
    const rss0 = process.memoryUsage().rss; let t0 = Date.now(), bad = 0, slowest = 0; const posted = [];
    for (let i = 0; i < N_HTTP - 2; i++) { const t = Date.now(); r = await send(i % 2 ? alice : bob, cx, 'post', { kind: 'text', text: 'http ' + i }); slowest = Math.max(slowest, Date.now() - t); posted.push(Date.now() - t); if (r.status !== 200) bad++; }
    const tPost = Date.now() - t0;
    ok(N_HTTP + ' entries are posted over HTTP, one after another, all taken in', bad === 0, 'failed ' + bad);
    { const avg = (xs) => xs.reduce((p, c) => p + c, 0) / xs.length, early = avg(posted.slice(10, 210)), late = avg(posted.slice(-200));
      console.log('     measured: one more post over HTTP cost ' + early.toFixed(1) + ' ms on average among posts 10-210 and ' + late.toFixed(1) + ' ms among the last 200 (' + N_HTTP + ' entries)');
      ok('the cost of one more post over HTTP does not grow with the log: the last 200 cost less than 1.5 times the early ones', late < 1.5 * early + 1, early.toFixed(1) + ' vs ' + late.toFixed(1)); }
    { const row = A.store.db.prepare('SELECT length(state) AS n, state FROM cx').get(), ev = A.store.db.prepare('SELECT COUNT(*) AS c FROM events').get().c;
      ok('the stored state of the constellation stays small: it holds no event ids and no posts (' + row.n + ' bytes after ' + N_HTTP + ' entries), and the ids are in their own table', row.n < 2000 && !('seen' in JSON.parse(row.state)) && !('posts' in JSON.parse(row.state)) && ev === N_HTTP, 'state bytes ' + row.n + ', events ' + ev); }
    t0 = Date.now(); let pages = 0, got = 0, after = 0;
    for (;;) { const pg = (await kitA.call('GET', '/c/http/log?after=' + after + '&limit=200')).json; pages++; got += pg.entries.length; if (pg.entries.length < 200) break; after = pg.entries[pg.entries.length - 1].receipt.seq; }
    const tRead = Date.now() - t0;
    ok('the whole log is read back in pages of 200', got === N_HTTP && pages >= Math.ceil(N_HTTP / 200), 'got ' + got + ' in ' + pages + ' pages');
    const sess = (await kitB.call('POST', '/session', { body: await kitB.say(bob, B.origin, { purpose: 'keo-host-session' }) })).json;
    const b = JSON.stringify({ host: A.host, name: 'http' });
    t0 = Date.now(); r = await kitB.call('POST', '/federation/follow', { body: b, auth: await kitB.authHeader(B.origin, sess.sid, bob, 'POST', '/federation/follow', b) });
    const tPull = Date.now() - t0;
    ok('a mirror pulls and checks all ' + N_HTTP + ' entries in one request', r.status === 200 && r.json.seq === N_HTTP && r.json.disputed === 0, r.text.slice(0, 160));
    const dbSize = fs.statSync(path.join(root, 'a', 'host.sqlite')).size, walSize = fs.existsSync(path.join(root, 'a', 'host.sqlite-wal')) ? fs.statSync(path.join(root, 'a', 'host.sqlite-wal')).size : 0;
    console.log('     measured: ' + N_HTTP + ' posts over HTTP ' + tPost + ' ms (' + (tPost / N_HTTP).toFixed(1) + ' ms each, slowest ' + slowest + ' ms); reading it back ' + tRead + ' ms in ' + pages + ' pages; pull and check in a mirror ' + tPull + ' ms;');
    console.log('               host database ' + mb(dbSize) + ' MB (+ write-ahead file ' + mb(walSize) + ' MB), process RSS grew ' + mb(process.memoryUsage().rss - rss0) + ' MB (host A, host B and the test share this one process)');
    ok('posting does not get slower as the log grows: the slowest single post stayed under two seconds', slowest < 2000, slowest + ' ms');

    // ========================================================================================================
    // 3. A flood
    // ========================================================================================================
    const status = (rs) => { const t = {}; rs.forEach((q) => { t[q.status] = (t[q.status] || 0) + 1; }); return t; };
    t0 = Date.now();
    const safe = (p) => p.catch((e) => ({ status: 'refused ' + (e.cause && e.cause.code || e.message) }));
    const junk = []; for (let i = 0; i < 400; i++) junk.push(safe(kitA.call('POST', '/session', { raw: JSON.stringify({ msg: { hello: { v: 1, purpose: 'keo-host-session', aud: A.origin, nonce: 'n'.repeat(16), time: new Date(clock).toISOString(), did: 'x', bundle: 'y' }, sig: 'z' }, bundle: { did: 'x' } }) })));
    let rs = await Promise.all(junk); let tt = status(rs);
    const refused = rs.filter((q) => typeof q.status === 'string').length;
    ok('400 invalid session requests at once: every one that got an answer was refused with a 401, and none was a server error (' + refused + ' connections were refused by the operating system before the host saw them)', rs.every((q) => q.status === 401 || typeof q.status === 'string'), JSON.stringify(tt));
    ok('...and the host is still up after the flood', (await kitA.call('GET', '/.well-known/keo/host.json')).status === 200);
    console.log('     measured: 400 invalid requests at once answered in ' + (Date.now() - t0) + ' ms');
    const folks = []; for (let i = 0; i < 150; i++) folks.push(await kitA.person([A.origin]));
    const opens = []; for (const p of folks) opens.push(await kitA.say(p, A.origin, { purpose: 'keo-host-session' }));
    t0 = Date.now(); rs = await Promise.all(opens.map((b2) => safe(kitA.call('POST', '/session', { body: b2 })))); tt = status(rs);
    ok('150 different people open a session at the same moment: every answered request succeeds (' + rs.filter((q) => typeof q.status === 'string').length + ' were refused by the operating system)', rs.every((q) => q.status === 200 || typeof q.status === 'string') && tt[200] >= 100, JSON.stringify(tt));
    console.log('     measured: 150 valid session opens at once took ' + (Date.now() - t0) + ' ms');
    const rows = A.store.db.prepare('SELECT COUNT(*) AS c FROM logbook').get().c;
    ok('CHARACTERISED: each session that was opened left a row in the log book of the host (a valid identity, however new, costs the host storage; no limit exists yet)', rows >= tt[200], 'rows ' + rows + ' for ' + tt[200] + ' sessions');
    await A.close(); await B.close();
  }
  try { fs.rmSync(root, { recursive: true, force: true }); } catch (e) { console.log('(scratch folder not removed: ' + e.message + ')'); }
  done('scale');
})().catch((e) => { console.error('CRASH', e); process.exit(1); });
