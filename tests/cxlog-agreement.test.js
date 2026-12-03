'use strict';
// Does the extension's reader of a host's log (keowebputer shell/keo-cxlog.js) do with every ENTRY what this host's own reader (lib/clog.js verifyEntry) does?
// The two are separate code, so a rule of the receipt, the chain, the times or the author's statement changed in one and not the other would otherwise show up
// as a device that believes a log the host would not, or the other way round. Each entry is built as a real author's statement with a host receipt, then given
// to the host's reader (on the full state) and to the extension's reader (one entry at a time), and after every entry the two are compared: whether the
// entry was taken at all, the sentence if it was refused, whether it applied, the sentence if it was disputed, and what is read of the constellation (who is
// in with their numbers, the refused entries, the numbering and the chain head). The entries are made with statement faults (a bad signature, a delegation
// that is expired or for another host or without the right scope, a device removed before or after the host took the statement in, a statement too old or
// from the future, a proof that is missing or does not match, an event sent twice) and, at the end of a run, one fault in the receipt itself (another key,
// another host, a skipped number, a wrong predecessor, a time that goes back or is ahead of the clock, another event, another constellation). A fault in
// the receipt stops the host's reader (nothing changes) and the extension's reader for good: after it the run is over.
// Needs the extension repository: KEO_REPO=<path to keowebputer>. The log book each side asks about an identity is its own (the same offers, in the same
// order), so what one learned is not given to the other.
const path = require('path');
const { ok, done } = require('./helpers/check.js');
if (!process.env.KEO_REPO) { console.log('skip cxlog agreement (KEO_REPO not set)'); done('cxlog-agreement'); return; }
const xr = require(path.join(process.env.KEO_REPO, 'shell', 'keo-cxlog.js'));
const kd = require('../vendor/keo-did.js');
const cl = require('../lib/clog.js');
const hk = require('../lib/hostkey.js');
const st = require('../lib/statement.js');
const names = require('../lib/names.js');
const { LogBook } = require('../lib/logbook.js');
const I = require('./helpers/identity.js');

const HOST = 'tinylil.world', AUD = names.originOf(HOST);
const T0 = Date.UTC(2026, 11, 2, 12, 0, 0), SEC = 1000, MIN = 60 * SEC, HOUR = 60 * MIN;
const mulberry = (a) => () => { a = (a + 0x6D2B79F5) | 0; let t = Math.imul(a ^ (a >>> 15), 1 | a); t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t; return ((t ^ (t >>> 14)) >>> 0) / 4294967296; };
const fakeDid = (i) => { const Z = 'ybndrfg8ejkmcpqxot1uwisza345h769'; return 'did:keo:' + Array.from({ length: 52 }, (_, k) => Z[(i * 7 + k * 3) % 32]).join('') + ':' + String(i).padStart(43, 'A'); };

// what is compared of a state: what both readers keep
const view = (s) => kd.canonicalJson(JSON.parse(JSON.stringify({ cx: s.cx, name: s.name, policy: s.policy, seq: s.seq, head: s.head, members: s.members, disputed: s.disputed })));

(async () => {
  const hostKey = await hk.generateHostKey(), otherKey = await hk.generateHostKey();
  const pool = [];
  for (let i = 0; i < 7; i++) { const id = await I.makeIdentity({ time: T0 - 2 * HOUR }); pool.push({ id, did: id.did, cert: await I.signInCert(id, { aud: AUD, now: T0 - 5 * MIN }) }); }
  // one identity with two devices, the first removed 20 seconds into the day: statements made with it before and after
  const R = await I.makeIdentity({ time: T0 - 2 * HOUR }), d2 = await I.newDevice(T0 - HOUR);
  await I.logDeviceEvent(R, 'add', { device: d2.entry, time: T0 - HOUR });
  await I.logDeviceEvent(R, 'remove', { deviceId: R.devEntry.id, time: T0 + 20 * SEC });
  const removable = { id: R, did: R.did, cert: await I.signInCert(R, { aud: AUD, now: T0 - 5 * MIN }) };
  const steady = { id: R, did: R.did, cert: await I.signInCert(R, { aud: AUD, now: T0 - 5 * MIN, device: d2 }), device: d2 };
  pool.push(removable, steady);
  const owner = pool[0];

  const sim = () => {
    const hostBook = new LogBook(), extBook = new LogBook();
    const S = { hs: cl.emptyState(HOST), clock: T0, n: 0, bad: [], dead: false, structural: 0, disputed: 0, seq0: 0, last: null };
    S.reader = xr.createReader({ host: HOST, origin: AUD, hostKey: hostKey.publicZ32, pin: (d, l) => extBook.offer(d, l), now: () => S.clock + MIN });
    S.rctx = { host: HOST, hostKeyZ32: hostKey.publicZ32, pin: (d, l) => hostBook.offer(d, l), now: undefined };
    // who: { id, did, cert, device? }.  o: statement faults (purpose, aud, time, cert, device, bundleRef, nonce, badSig, noBundle, cx, again) and receipt faults (key, rc).
    S.go = async (who, type, body, o) => {
      o = o || {}; S.clock += SEC; S.n++;
      S.rctx.now = S.clock + MIN;
      const cxv = o.cx !== undefined ? o.cx : (type === 'genesis' ? null : S.hs.cx);
      const s = o.again || await I.statement(who.id, o.cert || who.cert, { purpose: o.purpose || cl.EVENT_PURPOSE, aud: o.aud || AUD, cx: cxv, type, body }, { time: o.time !== undefined ? o.time : S.clock, device: o.device || who.device, bundleRef: o.bundleRef });
      if (o.nonce) s.msg.hello.nonce = o.nonce;
      if (o.badSig) s.msg.sig = kd.b64u(new Uint8Array(64));
      const id = await st.helloHash(s.msg.hello);
      const rc = Object.assign({ v: 1, type: 'receipt', host: HOST, cx: S.hs.seq === 0 ? id : S.hs.cx, seq: S.hs.seq + 1, prev: S.hs.head, event: id, receivedAt: new Date(S.clock).toISOString() }, o.rc || {});
      const entry = { receipt: rc, rsig: await hk.signHost((o.key || hostKey).privateKey, cl.RECEIPT_PURPOSE, rc), msg: s.msg };
      const bundles = o.noBundle ? {} : { [s.msg.hello.bundle]: s.bundle };
      const x = await cl.verifyEntry(S.hs, entry, bundles, S.rctx);
      let y; try { y = await S.reader.add([JSON.parse(JSON.stringify(entry))], JSON.parse(JSON.stringify(bundles))); } catch (e) { y = { ok: false, error: 'it threw: ' + (e && e.message) }; }
      S.last = { x, y, s };
      const note = (m) => { if (S.bad.length < 3) S.bad.push('entry ' + S.n + ' (' + type + (o.label ? ', ' + o.label : '') + '): ' + m); };
      if (!x.ok) {
        S.structural++; S.dead = true;
        if (y.ok) note('the host\'s reader refused the entry ("' + x.error + '") and the extension\'s took it');
        else if (y.error !== x.error) note('different words for a refused entry: host "' + x.error + '", extension "' + y.error + '"');
        else if (S.reader.fault === null || S.reader.seq !== S.hs.seq) note('after the refusal the extension\'s reader is not stopped at the same place');
        return { x, y };
      }
      S.hs = x.state;
      if (!y.ok) { note('the extension\'s reader refused an entry the host took: ' + y.error); S.dead = true; return { x, y }; }
      const dis = S.reader.info().disputed, mine = dis.length ? dis[dis.length - 1] : null;
      if ((y.applied === 1) !== x.applied) note('host applied=' + x.applied + ' (' + x.error + '), extension applied=' + (y.applied === 1));
      else if (!x.applied) { S.disputed++; if (!mine || mine.seq !== S.hs.seq || mine.error !== x.error) note('different words for a disputed entry: host "' + x.error + '", extension "' + (mine && mine.error) + '"'); }
      const hv = view(S.hs), ev = view(Object.assign({}, S.reader.info(), { head: S.reader.head }));
      if (hv !== ev) note('the states differ: host ' + hv.slice(0, 300) + ' extension ' + ev.slice(0, 300));
      if (S.reader.head !== S.hs.head || S.reader.seq !== S.hs.seq) note('the numbering or the chain head differ');
      return { x, y };
    };
    return S;
  };

  // statement faults: each makes the host's reader dispute the entry; the extension's must give the same sentence
  const BADCERT = async (w, o) => I.signInCert(w.id, Object.assign({ aud: AUD, now: T0 - 5 * MIN }, o));
  const STATEMENT = [
    ['bad signature', async () => ({ badSig: true })],
    ['another host', async () => ({ aud: 'https://other.example' })],
    ['another purpose', async () => ({ purpose: 'keo-host-claim' })],
    ['bad nonce', async () => ({ nonce: 'short' })],
    ['too old', async () => ({ time: T0 - 25 * HOUR })],
    ['from the future', async (S) => ({ time: S.clock + 10 * MIN })],
    ['proof does not match', async () => ({ bundleRef: 'x'.repeat(43) })],
    ['proof is a prototype key', async () => ({ bundleRef: '__proto__' })],
    ['no proof', async () => ({ noBundle: true })],
    ['expired delegation', async (S, w) => ({ cert: await BADCERT(w, { now: T0 - 14 * HOUR }) })],
    ['delegation for another host', async (S, w) => ({ cert: await BADCERT(w, { aud: 'https://other.example' }) })],
    ['delegation with two hosts, one of them this', async (S, w) => ({ cert: await BADCERT(w, { aud: ['https://x.example', AUD] }) })],
    ['delegation too long', async (S, w) => ({ cert: await BADCERT(w, { ttl: 20 * HOUR }) })],
    ['delegation from the future', async (S, w) => ({ cert: await BADCERT(w, { now: T0 + HOUR }) })],
    ['delegation without the signing scope', async (S, w) => ({ cert: Object.assign({}, await BADCERT(w), { scope: ['world:read'] }) })],
    ['delegation changed after the passkey signed it', async (S, w) => ({ cert: Object.assign({}, await BADCERT(w), { exp: new Date(T0 + 5 * HOUR).toISOString() }) })],
    ['delegation naming a key the identity lacks', async (S, w) => ({ cert: Object.assign({}, await BADCERT(w), { authorityKeyId: 'nope' }) })],
    ['delegation signed by another passkey', async (S, w) => ({ cert: await BADCERT(w, { authKey: pool[(pool.indexOf(w) + 1) % 7].id.auth }) })],
    ['no-prompt delegation long after the device was listed', async (S, w) => ({ cert: I.inceptionCert(w.id, { aud: AUD, now: T0 - 5 * MIN }) })],
    ['statement signed by another identity\'s device', async (S, w) => ({ device: pool[(pool.indexOf(w) + 1) % 7].id.dev })],
    ['another constellation', async () => ({ cx: 'q'.repeat(43) })],
  ];
  const STRUCT = [
    ['another key', () => ({ key: otherKey })],
    ['another host', () => ({ rc: { host: 'other.example' } })],
    ['a skipped number', (S) => ({ rc: { seq: S.hs.seq + 2 } })],
    ['no number', () => ({ rc: { seq: 'x' } })],
    ['a wrong predecessor', () => ({ rc: { prev: 'p'.repeat(43) } })],
    ['dated before the one before', (S) => ({ rc: { receivedAt: new Date(S.clock - 5 * MIN).toISOString() } })],
    ['dated ahead of the clock', (S) => ({ rc: { receivedAt: new Date(S.clock + 10 * MIN).toISOString() } })],
    ['no time', () => ({ rc: { receivedAt: 'when' } })],
    ['another event', () => ({ rc: { event: 'e'.repeat(43) } })],
    ['another constellation', () => ({ rc: { cx: 'c'.repeat(43) } })],
    ['not a receipt', () => ({ rc: { type: 'bill' } })],
    ['a version that is not one', () => ({ rc: { v: 2 } })],
  ];

  // ================================================================ random runs
  const SEEDS = 36, EVENTS = 24;
  let events = 0, applied = 0, disputed = 0, structural = 0, stmtFaults = 0;
  for (let seed = 1; seed <= SEEDS; seed++) {
    const rnd = mulberry(seed * 7919), pick = (a) => a[Math.floor(rnd() * a.length)];
    const S = sim(), join = pick(['open', 'invite']);
    await S.go(owner, 'genesis', { name: 'room-' + seed, host: HOST, policy: { join } });
    const n = 8 + Math.floor(rnd() * EVENTS);
    for (let i = 0; i < n && !S.dead; i++) {
      const who = pick(pool), r = rnd(); let type, body, by = who;
      if (r < 0.2) { type = 'member-join'; body = {}; }
      else if (r < 0.45) { type = 'member-add'; body = { did: rnd() < 0.2 ? fakeDid(100 + i) : pick(pool).did }; by = rnd() < 0.8 ? owner : who; }
      else if (r < 0.55) { type = 'member-remove'; body = { did: pick(pool).did }; by = rnd() < 0.7 ? owner : who; }
      else if (r < 0.6) { type = pick(['weird', 'genesis']); body = type === 'genesis' ? { name: 'again', host: HOST, policy: { join: 'open' } } : {}; }
      else { type = 'post'; body = { kind: 'text', text: 'hi ' + i }; }
      let o = {};
      if (rnd() < 0.3) { const [label, f] = pick(STATEMENT); o = Object.assign(await f(S, by), { label }); stmtFaults++; }
      else if (rnd() < 0.04 && S.last && S.last.s) o = { again: S.last.s, label: 'the same statement again' };
      await S.go(by, type, body, o);
    }
    if (!S.dead && rnd() < 0.7) { const [label, f] = pick(STRUCT); await S.go(owner, 'post', { kind: 'text', text: 'last' }, Object.assign({ label: 'receipt: ' + label }, f(S))); }
    events += S.n; applied += S.hs.seq - S.hs.disputed.length; disputed += S.hs.disputed.length; structural += S.structural;
    ok('seed ' + seed + ' (' + join + '): ' + S.n + ' entries, the host\'s reader and the extension\'s agree on every one' + (S.structural ? ', including a fault in the receipt' : ''), S.bad.length === 0, JSON.stringify(S.bad));
  }
  ok('the random run was not trivial: ' + events + ' entries, ' + applied + ' applied, ' + disputed + ' disputed, ' + structural + ' receipts refused, ' + stmtFaults + ' with a statement fault', events >= SEEDS * 8 && applied > events / 4 && disputed > events / 8 && structural >= SEEDS / 4 && stmtFaults > events / 8, [events, applied, disputed, structural, stmtFaults].join(' '));

  // ================================================================ every fault by itself, on a small constellation, so that none depends on the dice
  for (const [label, f] of STATEMENT) {
    const S = sim(); await S.go(owner, 'genesis', { name: 'one-by-one', host: HOST, policy: { join: 'open' } });
    const w = pool[1]; await S.go(w, 'member-join', {});
    const o = Object.assign(await f(S, w), { label }); await S.go(w, 'post', { kind: 'text', text: 'x' }, o);
    const again = await S.go(w, 'post', { kind: 'text', text: 'y' });
    ok('statement fault, alone: ' + label + ' (host: ' + (S.last && S.last.x.ok ? 'taken' : 'refused') + '); a good entry after it is taken by both', S.bad.length === 0 && again.x.ok && again.y.ok, JSON.stringify(S.bad));
  }
  for (const [label, f] of STRUCT) {
    const S = sim(); await S.go(owner, 'genesis', { name: 'one-by-one', host: HOST, policy: { join: 'open' } });
    await S.go(pool[1], 'member-join', {});
    const r = await S.go(owner, 'post', { kind: 'text', text: 'x' }, Object.assign({ label }, f(S)));
    ok('receipt fault, alone: ' + label + ' is refused by both in the same words, and the extension\'s reader stops where the host\'s state is', S.bad.length === 0 && r.x.ok === false && r.y.ok === false, JSON.stringify(S.bad));
  }

  // ================================================================ the first entry, which is where a log begins
  {
    const S = sim();
    const r = await S.go(owner, 'genesis', { name: 'first', host: HOST, policy: { join: 'open' } }, { key: otherKey, label: 'first receipt by another key' });
    ok('a first entry signed by another key is refused by both', r.x.ok === false && r.y.ok === false && S.bad.length === 0, JSON.stringify(S.bad));
    const S2 = sim(); const r2 = await S2.go(owner, 'member-join', {}, { label: 'first entry is not a genesis' });
    ok('a log that begins with something other than a first event is taken as an entry by both and disputed in the same words', r2.x.ok && r2.y.ok && r2.x.applied === false && S2.bad.length === 0, JSON.stringify(S2.bad));
    const r3 = await S2.go(owner, 'genesis', { name: 'late', host: HOST, policy: { join: 'open' } }, { label: 'a genesis after a refused one' });
    ok('and a genesis after a first entry that made no constellation: the receipt then names no constellation, both take it and both dispute it as a second start', S2.bad.length === 0 && r3.x.ok && r3.y.ok && r3.x.applied === false && /started once/.test(r3.x.error), JSON.stringify([S2.bad, r3.x.error]));
  }

  // ================================================================ the log book (pin): an older log of an identity, and a fork
  {
    // an identity whose log, as the book saw it, had its device removed; a statement then carries the log from before the removal
    const P = await I.makeIdentity({ time: T0 - 2 * HOUR }), D2 = await I.newDevice(T0 - HOUR);
    await I.logDeviceEvent(P, 'add', { device: D2.entry, time: T0 - HOUR });
    const oldLog = JSON.parse(JSON.stringify(P.log));
    await I.logDeviceEvent(P, 'remove', { deviceId: P.devEntry.id, time: T0 + 5 * SEC });
    const who = { id: P, did: P.did, cert: await I.signInCert(P, { aud: AUD, now: T0 - 5 * MIN }) };
    // the simplest way to be certain both sides saw the same book: one shared pin function whose answers do not change what either learns
    const book = new LogBook(null, 0, () => T0 + 6 * SEC); await book.offer(P.did, P.log);   // the book first saw the removal 6 seconds into the day
    const mkSim = () => { const S = sim(); S.rctx.pin = (d, l) => book.offer(d, l); S.reader = xr.createReader({ host: HOST, origin: AUD, hostKey: hostKey.publicZ32, pin: (d, l) => book.offer(d, l), now: () => S.clock + MIN }); return S; };
    const S = mkSim();
    await S.go(owner, 'genesis', { name: 'the-book', host: HOST, policy: { join: 'open' } });
    S.clock = T0 + 30 * SEC;
    const s = await I.statement(P, who.cert, { purpose: cl.EVENT_PURPOSE, aud: AUD, cx: S.hs.cx, type: 'member-join', body: {} }, { time: S.clock + SEC });
    s.bundle.events = oldLog.events; s.msg.hello.bundle = await st.bundleRef(s.bundle);
    s.msg.sig = kd.b64u(new Uint8Array(await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, P.dev.pair.privateKey, st.signedBytes(s.msg.hello))));
    const r = await S.go(who, 'member-join', {}, { again: s, label: 'an older log of an identity, the book holds the newer' });
    ok('an older log of an identity, shown after the book saw the newer one (a removed device), is judged by the kept log on both sides, in the same words', S.bad.length === 0 && r.x.ok && r.y.ok && r.x.applied === false && /had been removed/.test(r.x.error), JSON.stringify([S.bad, r.x.error]));
    const noBook = sim(); await noBook.go(owner, 'genesis', { name: 'no-book', host: HOST, policy: { join: 'open' } }); noBook.clock = T0 + 30 * SEC;
    const s2 = await I.statement(P, who.cert, { purpose: cl.EVENT_PURPOSE, aud: AUD, cx: noBook.hs.cx, type: 'member-join', body: {} }, { time: noBook.clock + SEC });
    s2.bundle.events = oldLog.events; s2.msg.hello.bundle = await st.bundleRef(s2.bundle);
    s2.msg.sig = kd.b64u(new Uint8Array(await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, P.dev.pair.privateKey, st.signedBytes(s2.msg.hello))));
    const r2 = await noBook.go(who, 'member-join', {}, { again: s2, label: 'the same older log, no book has seen the newer' });
    ok('(control) the same older log with a book that never saw the newer one is taken, on both sides', noBook.bad.length === 0 && r2.x.applied === true && r2.y.applied === 1, JSON.stringify(noBook.bad));
    // a pin that says something the log book never says
    for (const answer of [{ status: 'fork' }, { status: 'full' }, { status: 'nonsense' }, null, { status: 'shorter' }, { status: 'shorter', kept: { inception: {}, sigs: {}, events: [] } }]) {
      const S3 = sim(); const pin = async () => answer;
      S3.rctx.pin = pin; S3.reader = xr.createReader({ host: HOST, origin: AUD, hostKey: hostKey.publicZ32, pin: pin, now: () => S3.clock + MIN });
      await S3.go(owner, 'genesis', { name: 'pinned', host: HOST, policy: { join: 'open' } });
      ok('a log book that answers ' + JSON.stringify(answer && answer.status) + (answer && answer.kept ? ' with a kept log that does not verify' : '') + ': both sides refuse the statement in the same words', S3.bad.length === 0 && S3.last.x.applied === false, JSON.stringify([S3.bad, S3.last.x.error]));
    }
  }

  done('cxlog-agreement');
})().catch((e) => { console.error('CRASH', e); process.exit(2); });
