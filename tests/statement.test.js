'use strict';
// No browser, no network: what a host accepts as "this identity said this to me".
const { ok, refuses, done } = require('./helpers/check.js');
const kd = require('../vendor/keo-did.js');
const st = require('../lib/statement.js');
const names = require('../lib/names.js');
const { LogBook } = require('../lib/logbook.js');
const I = require('./helpers/identity.js');

const HOST = 'tinylil.world', AUD = names.originOf(HOST), OTHER = names.originOf('example.org');
const T0 = Date.UTC(2026, 10, 29, 12, 0, 0), MIN = 60 * 1000, HOUR = 60 * MIN;
const P = ['keo-host-claim'];
const opts = (o) => Object.assign({ audience: AUD, purposes: P, now: T0, pin: undefined }, o);
const clone = (x) => JSON.parse(JSON.stringify(x));

(async () => {
  const alice = await I.makeIdentity({ time: T0 - 2 * HOUR });
  const cert = await I.signInCert(alice, { aud: AUD, now: T0 - MIN });
  const mk = (fields, o) => I.statement(alice, cert, Object.assign({ purpose: 'keo-host-claim', aud: AUD, name: 'alice' }, fields), Object.assign({ time: T0 }, o));

  // ---- the good case
  let s = await mk();
  let r = await st.verifyStatement(s.msg, s.bundle, opts());
  ok('a statement under a sign-in certificate for this host verifies', r.ok === true && r.did === alice.did, JSON.stringify(r));
  ok('it reports the device, the nonce and the time', typeof r.deviceId === 'string' && r.nonce === s.msg.hello.nonce && r.time === T0);
  ok('the bundle reference is the hash of the bundle', s.msg.hello.bundle === (await st.bundleRef(s.bundle)));
  ok('the signature is over canonicalJson(hello): the bytes the extension\'s signedBytes gives', Buffer.from(st.signedBytes(s.msg.hello)).equals(Buffer.from(new TextEncoder().encode(kd.canonicalJson(s.msg.hello)))));

  // ---- what the statement says
  await refuses('refused: a purpose this call does not take', st.verifyStatement(s.msg, s.bundle, opts({ purposes: ['keo-cx-event'] })), 'something else');
  await refuses('refused: no purposes given (the caller must say what it accepts)', st.verifyStatement(s.msg, s.bundle, { audience: AUD, now: T0 }), 'not told');
  await refuses('refused: for another host', st.verifyStatement(s.msg, s.bundle, opts({ audience: OTHER })), 'another host');
  { const m = clone(s.msg); m.hello.nonce = 'short'; await refuses('refused: a bad nonce', st.verifyStatement(m, s.bundle, opts()), 'nonce'); }
  { const m = clone(s.msg); m.hello.name = 'mallory'; await refuses('refused: a field changed after signing', st.verifyStatement(m, s.bundle, opts()), 'signature');
    // (changing a field does not change the bundle reference, so it is the signature that catches it)
  }
  { const m = clone(s.msg); m.sig = kd.b64u(crypto.getRandomValues(new Uint8Array(64))); await refuses('refused: a random signature', st.verifyStatement(m, s.bundle, opts()), 'signature'); }
  { const m = clone(s.msg); m.sig = 'not base64 !!'; await refuses('refused: a signature that is not base64', st.verifyStatement(m, s.bundle, opts())); }
  await refuses('refused: nothing', st.verifyStatement(null, s.bundle, opts()));
  await refuses('refused: no bundle', st.verifyStatement(s.msg, null, opts()));
  { const m = clone(s.msg); m.hello.v = 2; await refuses('refused: another version', st.verifyStatement(m, s.bundle, opts())); }

  // ---- the bundle it rests on
  { const b = clone(s.bundle); b.cert.exp = new Date(T0 + 99 * HOUR).toISOString(); await refuses('refused: a certificate altered after the statement was made', st.verifyStatement(s.msg, b, opts()), 'does not match the statement'); }
  { const b = clone(s.bundle); b.did = 'did:keo:' + 'y'.repeat(52) + ':' + 'A'.repeat(43); await refuses('refused: a bundle for another identity', st.verifyStatement(s.msg, b, opts())); }
  { const bob = await I.makeIdentity({ time: T0 - 2 * HOUR }), bcert = await I.signInCert(bob, { aud: AUD, now: T0 - MIN });
    const forged = await I.statement(bob, bcert, { purpose: 'keo-host-claim', aud: AUD, name: 'bob' }, { time: T0 });
    forged.msg.hello.did = alice.did;                                  // claims to be alice, with bob's proof
    await refuses('refused: one identity\'s proof under another\'s DID', st.verifyStatement(forged.msg, forged.bundle, opts()), 'another identity');
    const f2 = await I.statement(alice, cert, { purpose: 'keo-host-claim', aud: AUD, name: 'x' }, { time: T0, device: bob.dev });
    await refuses('refused: signed by a device key the certificate does not name', st.verifyStatement(f2.msg, f2.bundle, opts()), 'signature');
  }
  { const b = clone(s.bundle); b.inceptionSigs.discovery = kd.b64u(crypto.getRandomValues(new Uint8Array(64)));
    const m = clone(s.msg); m.hello.bundle = await st.bundleRef(b);    // re-bound to the damaged bundle, so only the log check can catch it
    await refuses('refused: an identity log whose inception does not verify', st.verifyStatement(m, b, opts()), 'does not verify'); }

  // ---- the certificate
  const withCert = async (c, o) => { const x = await I.statement(alice, c, { purpose: 'keo-host-claim', aud: AUD, name: 'alice' }, Object.assign({ time: T0 }, o)); return st.verifyStatement(x.msg, x.bundle, opts()); };
  ok('ok: a certificate that expires a minute from now', (await withCert(await I.signInCert(alice, { aud: AUD, now: T0 - 11 * HOUR, ttl: 11 * HOUR + MIN }))).ok === true);
  await refuses('refused: an expired certificate', withCert(await I.signInCert(alice, { aud: AUD, now: T0 - 13 * HOUR, ttl: HOUR })), 'expired');
  await refuses('refused: a certificate issued after the statement', withCert(await I.signInCert(alice, { aud: AUD, now: T0 + 10 * MIN })), 'after the statement');
  await refuses('refused: a certificate for the extension\'s own origin', withCert(await I.signInCert(alice, { aud: 'chrome-extension://abcdefghijklmnop', now: T0 - MIN })), 'another host');
  await refuses('refused: a certificate for another host', withCert(await I.signInCert(alice, { aud: OTHER, now: T0 - MIN })), 'another host');
  // one passkey prompt for a list of hosts
  const THIRD = names.originOf('third.example');
  ok('ok: one certificate naming this host and others', (await withCert(await I.signInCert(alice, { aud: [OTHER, AUD, THIRD], now: T0 - MIN }))).ok === true);
  ok('ok: a certificate naming only this host, as a list', (await withCert(await I.signInCert(alice, { aud: [AUD], now: T0 - MIN }))).ok === true);
  await refuses('refused: a list that does not include this host', withCert(await I.signInCert(alice, { aud: [OTHER, THIRD], now: T0 - MIN })), 'another host');
  await refuses('refused: an empty list', withCert(await I.signInCert(alice, { aud: [], now: T0 - MIN })), 'no usable host');
  await refuses('refused: a list with something that is not a host in it', withCert(await I.signInCert(alice, { aud: [AUD, 42], now: T0 - MIN })), 'no usable host');
  ok('ok: a list of exactly sixteen', (await withCert(await I.signInCert(alice, { aud: [AUD].concat(Array.from({ length: 15 }, (_, i) => names.originOf('h' + i + '.example'))), now: T0 - MIN }))).ok === true);
  await refuses('refused: a list of seventeen', withCert(await I.signInCert(alice, { aud: [AUD].concat(Array.from({ length: 16 }, (_, i) => names.originOf('h' + i + '.example'))), now: T0 - MIN })), 'no usable host');
  { // the list lets a person sign in once; it does not let one host use a statement made for another
    const listCert = await I.signInCert(alice, { aud: [AUD, OTHER], now: T0 - MIN });
    const forOther = await I.statement(alice, listCert, { purpose: 'keo-host-claim', aud: OTHER, name: 'alice' }, { time: T0 });
    ok('control: that statement is good at the host it names', (await st.verifyStatement(forOther.msg, forOther.bundle, opts({ audience: OTHER }))).ok === true);
    await refuses('refused: the same statement replayed to the other host in the list', st.verifyStatement(forOther.msg, forOther.bundle, opts({ audience: AUD })), 'another host');
    const edited = clone(forOther.msg); edited.hello.aud = AUD;
    await refuses('refused: the same statement with its host changed (the device signed the host name)', st.verifyStatement(edited, forOther.bundle, opts({ audience: AUD })), 'signature');
    const mixed = clone(listCert); mixed.aud = [AUD, OTHER, THIRD];
    await refuses('refused: a host added to a list after the passkey signed it', withCert(mixed), 'passkey signature'); }
  await refuses('refused: a certificate of fifty hours (a session is twelve)', withCert(await I.signInCert(alice, { aud: AUD, now: T0 - MIN, ttl: 50 * HOUR })), 'longer than a session');
  { const c = await I.signInCert(alice, { aud: AUD, now: T0 - MIN }); c.scope = ['world:read']; await refuses('refused: a certificate that does not allow signing', withCert(c), 'does not allow signing'); }
  { const c = await I.signInCert(alice, { aud: AUD, now: T0 - MIN }); c.assertion.signature = kd.b64u(crypto.getRandomValues(new Uint8Array(70))); await refuses('refused: a certificate whose passkey signature is damaged', withCert(c), 'passkey signature'); }
  { const c = await I.signInCert(alice, { aud: AUD, now: T0 - MIN }); delete c.assertion; await refuses('refused: a sign-in certificate with no passkey signature', withCert(c), 'passkey signature'); }
  { const c = await I.signInCert(alice, { aud: AUD, now: T0 - MIN }); c.exp = new Date(T0 + 5 * HOUR).toISOString(); await refuses('refused: a certificate whose dates were changed after the passkey signed', withCert(c), 'passkey signature'); }
  { const stranger = await I.makeIdentity({ time: T0 - HOUR }); const c = await I.signInCert(alice, { aud: AUD, now: T0 - MIN, authKey: stranger.auth }); await refuses('refused: signed by a key that is not the identity\'s authority key', withCert(c), 'passkey signature'); }
  { const c = await I.signInCert(alice, { aud: AUD, now: T0 - MIN }); c.authorityKeyId = 'nope'; await refuses('refused: a certificate that names an authority key the identity lacks', withCert(c), 'authority key'); }
  { const c = await I.signInCert(alice, { aud: AUD, now: T0 - MIN }); c.did = alice.did.replace(/.$/, (x) => (x === 'A' ? 'B' : 'A')); await refuses('refused: a certificate for another DID', withCert(c), 'not for this identity'); }
  { const c = await I.signInCert(alice, { aud: AUD, now: T0 - MIN }); c.via = 'mystery'; await refuses('refused: a certificate of an unknown kind', withCert(c), 'unknown kind'); }
  { const c = await I.signInCert(alice, { aud: AUD, now: T0 - MIN }); c.devicePubKeyJwk = Object.assign({}, c.devicePubKeyJwk, { d: 'x' }); await refuses('refused: a device key that carries a private part', withCert(c), 'malformed'); }

  // the no-prompt certificate of a device the inception lists: only for the first session after it was listed
  ok('ok: an inception-vouched certificate within the first session', (await withCert(I.inceptionCert(alice, { aud: AUD, now: T0 - MIN, ttl: 5 * HOUR }))).ok === true);
  await refuses('refused: an inception-vouched certificate that runs past the first session', withCert(I.inceptionCert(alice, { aud: AUD, now: T0 - MIN, ttl: 40 * HOUR }), { }), 'longer than a session');
  { // a device listed 30 hours ago, certificate issued now: the first session has run out
    const old = await I.makeIdentity({ time: T0 - 30 * HOUR });
    const x = await I.statement(old, I.inceptionCert(old, { aud: AUD, now: T0 - MIN, ttl: 5 * HOUR }), { purpose: 'keo-host-claim', aud: AUD, name: 'a' }, { time: T0 });
    await refuses('refused: an inception-vouched certificate for a device listed long ago', st.verifyStatement(x.msg, x.bundle, opts()), 'first session has run out'); }

  // ---- time
  const longCert = await I.signInCert(alice, { aud: AUD, now: T0 - 10 * HOUR, ttl: 12 * HOUR });     // valid until T0 + 2 h
  const at = async (t, o) => { const x = await I.statement(alice, longCert, { purpose: 'keo-host-claim', aud: AUD, name: 'alice' }, { time: t }); return st.verifyStatement(x.msg, x.bundle, opts(Object.assign({ now: t, received: t }, o))); };
  ok('ok: a statement 4 minutes old (a live request may be this old)', (await at(T0 - 4 * MIN, { received: T0, now: T0 })).ok === true);
  await refuses('refused: a statement 6 minutes old', at(T0 - 6 * MIN, { received: T0, now: T0 }), 'too old');
  ok('ok: the same statement when the caller allows a queue of an hour', (await at(T0 - 6 * MIN, { received: T0, now: T0, maxQueue: HOUR })).ok === true);
  await refuses('refused: a statement dated 3 minutes ahead', at(T0 + 3 * MIN, { received: T0, now: T0 }), 'future');
  ok('ok: a statement dated 1 minute ahead (clock skew)', (await at(T0 + MIN, { received: T0, now: T0 })).ok === true);
  // offline authoring: judged as of the statement's own time, so it stays good after the certificate expires...
  ok('ok: written an hour before the certificate expired, received three hours after it did', (await at(T0 + HOUR, { received: T0 + 5 * HOUR, now: T0 + 5 * HOUR, maxQueue: 24 * HOUR })).ok === true);
  // ...but not one written after it expired, however it is dated or when it arrives
  await refuses('refused: written a minute after the certificate expired', at(T0 + 2 * HOUR + MIN, { received: T0 + 2 * HOUR + 2 * MIN, now: T0 + 2 * HOUR + 2 * MIN }), 'expired');
  await refuses('refused: written after expiry but received much later', at(T0 + 3 * HOUR, { received: T0 + 6 * HOUR, now: T0 + 6 * HOUR, maxQueue: 24 * HOUR }), 'expired');
  // the price of that: a stolen device key can back-date a statement into a certificate's life, for as long as the host's queue window
  // allows. That window is the bound on the damage; it is why a live request gets five minutes and only stored events get a day.
  ok('characterised: a statement back-dated into the certificate life IS accepted inside the queue window', (await at(T0 + HOUR, { received: T0 + 20 * HOUR, now: T0 + 20 * HOUR, maxQueue: 24 * HOUR })).ok === true);
  await refuses('refused: the same back-dating beyond the queue window', at(T0 + HOUR, { received: T0 + 26 * HOUR, now: T0 + 26 * HOUR, maxQueue: 24 * HOUR }), 'too old');
  { // a statement made after the certificate expired, however late it arrives
    const x = await I.statement(alice, await I.signInCert(alice, { aud: AUD, now: T0 - 13 * HOUR, ttl: 12 * HOUR }), { purpose: 'keo-host-claim', aud: AUD, name: 'alice' }, { time: T0 });
    await refuses('refused: written after its own certificate expired', st.verifyStatement(x.msg, x.bundle, opts()), 'expired');
  }

  // ---- removing a device: the log book and the order of events
  const bob = await I.makeIdentity({ time: T0 - 5 * HOUR });
  const dev2 = await I.newDevice(T0 - 4 * HOUR);
  await I.logDeviceEvent(bob, 'add', { device: dev2.entry, time: T0 - 4 * HOUR });
  const c2 = await I.signInCert(bob, { aud: AUD, now: T0 - 3 * HOUR, device: dev2 });
  const sOld = await I.statement(bob, c2, { purpose: 'keo-host-claim', aud: AUD, name: 'bob' }, { time: T0 - 3 * HOUR + 10 * MIN, device: dev2 });
  ok('ok: a delegated second device verifies', (await st.verifyStatement(sOld.msg, sOld.bundle, opts({ received: T0 - 3 * HOUR + 11 * MIN, maxQueue: 24 * HOUR }))).ok === true);
  const logBeforeRemoval = clone(bob.log);
  await I.logDeviceEvent(bob, 'remove', { deviceId: dev2.entry.id, time: T0 - 2 * HOUR });
  const bundleAfter = I.bundleOf(bob, c2);
  { // the stored statement that was received BEFORE the removal stays good; the same one received after is refused
    const x = await I.statement(bob, c2, { purpose: 'keo-host-claim', aud: AUD, name: 'bob' }, { time: T0 - 3 * HOUR + 10 * MIN, device: dev2 });
    ok('removal times are read from the log', st.removalTimes(bob.log).get(st.jwkText(dev2.jwk)) === T0 - 2 * HOUR);
    ok('ok: received before the removal, judged with the log that has the removal', (await st.verifyStatement(x.msg, x.bundle, opts({ received: T0 - 3 * HOUR + 11 * MIN, maxQueue: 24 * HOUR }))).ok === true);
    await refuses('refused: received after the removal', st.verifyStatement(x.msg, x.bundle, opts({ received: T0 - 2 * HOUR + MIN, maxQueue: 24 * HOUR })), 'removed');
    ok('removal does not touch the identity\'s other device', (await (async () => { const c = await I.signInCert(bob, { aud: AUD, now: T0 - MIN }); const y = await I.statement(bob, c, { purpose: 'keo-host-claim', aud: AUD, name: 'bob' }, { time: T0 }); return st.verifyStatement(y.msg, y.bundle, opts()); })()).ok === true);
  }
  { // the log book: a removed device shows the log from BEFORE its removal
    // the book's clock is the test's simulated one: the host learns the longer log a minute before the removed device's statement is received
    const book = new LogBook(null, 0, () => T0 - MIN), pin = (did, log) => book.offer(did, log);
    const newer = await I.statement(bob, await I.signInCert(bob, { aud: AUD, now: T0 - MIN }), { purpose: 'keo-host-claim', aud: AUD, name: 'bob' }, { time: T0 });
    ok('the host learns the longer log from a statement that carries it', (await st.verifyStatement(newer.msg, newer.bundle, opts({ pin }))).ok === true && book.get(bob.did).events.length === 2);
    const stale = clone(sOld);                                         // the stale one: made by the removed device, shows the older log
    stale.bundle.events = logBeforeRemoval.events;
    stale.msg.hello.bundle = await st.bundleRef(stale.bundle);
    const staleC = await I.signInCert(bob, { aud: AUD, now: T0 - MIN, device: dev2 });
    const s2 = await I.statement({ ...bob, log: logBeforeRemoval }, staleC, { purpose: 'keo-host-claim', aud: AUD, name: 'bob' }, { time: T0, device: dev2 });
    await refuses('refused: the removed device shows the log from before its removal (the log book has the longer one)', st.verifyStatement(s2.msg, s2.bundle, opts({ pin })), 'removed');
    const noBook = await st.verifyStatement(s2.msg, s2.bundle, opts());
    ok('control: without the log book that same statement WOULD be accepted (this is what the book is for)', noBook.ok === true, JSON.stringify(noBook));
    // an honest device that has only missed the removal still gets in
    const honest = await I.statement({ ...bob, log: logBeforeRemoval }, await I.signInCert(bob, { aud: AUD, now: T0 - MIN }), { purpose: 'keo-host-claim', aud: AUD, name: 'bob' }, { time: T0 });
    r = await st.verifyStatement(honest.msg, honest.bundle, opts({ pin }));
    ok('ok: an honest device showing an older log is let in and told it is behind', r.ok === true && r.behind === true, JSON.stringify(r));
    // a log that forks from the one the host keeps
    // two validly signed logs that disagree about event 1 (the same inception, a different device added): each verifies on its own
    const dev3 = await I.newDevice(T0 - 4 * HOUR);
    const forkId = { ...bob, log: { inception: bob.log.inception, sigs: bob.log.sigs, events: [] } };
    await I.logDeviceEvent(forkId, 'add', { device: dev3.entry, time: T0 - 4 * HOUR });
    ok('both sides of the fork verify on their own', (await kd.verifyLog(forkId.log)).ok === true && (await kd.verifyLog(logBeforeRemoval)).ok === true);
    const book2 = new LogBook(); await book2.offer(bob.did, bob.log);
    r = await book2.offer(bob.did, forkId.log);
    ok('the log book calls it a fork at event 1', r.status === 'fork' && r.at === 1, JSON.stringify(r));
    const fc = await I.signInCert(bob, { aud: AUD, now: T0 - MIN });
    const forkStmt = await I.statement(forkId, fc, { purpose: 'keo-host-claim', aud: AUD, name: 'bob' }, { time: T0 });
    await refuses('refused: a statement whose identity log forks from the kept one', st.verifyStatement(forkStmt.msg, forkStmt.bundle, opts({ pin: (d, l) => book2.offer(d, l) })), 'disagrees');
    ok('the log book kept the first log it saw (a fork does not replace it)', book2.get(bob.did).events.length === 2);
    ok('a prefix of the kept log is "shorter"', (await book2.offer(bob.did, { inception: bob.log.inception, sigs: bob.log.sigs, events: bob.log.events.slice(0, 1) })).status === 'shorter');
  }

  { // the log book learns a longer log after a shorter one
    const lb = new LogBook(), shortLog = { inception: bob.log.inception, sigs: bob.log.sigs, events: bob.log.events.slice(0, 1) };
    ok('log book: a first log is new', (await lb.offer(bob.did, shortLog)).status === 'new' && lb.get(bob.did).events.length === 1);
    r = await lb.offer(bob.did, bob.log);
    ok('log book: a longer log is "extended" and is kept', r.status === 'extended' && lb.get(bob.did).events.length === 2, JSON.stringify(r.status));
    ok('log book: the same log again is "same"', (await lb.offer(bob.did, bob.log)).status === 'same');
    const mine = lb.get(bob.did); ok('log book: what it keeps is a copy, not the object of the caller', mine !== bob.log && mine.events !== bob.log.events); }

  // ---- a removal counts from when it was FIRST SEEN, not from the date written in it (DESIGN.md section 15, finding 2, option (b))
  { let bookAt = T0 - 5 * HOUR; const lb = new LogBook(null, 0, () => bookAt), shortLog = { inception: bob.log.inception, sigs: bob.log.sigs, events: bob.log.events.slice(0, 1) };
    const r1 = await lb.offer(bob.did, shortLog);
    ok('log book: a first log stamps each of its events with the book\'s clock', r1.status === 'new' && r1.seenAt.length === 1 && r1.seenAt[0] === T0 - 5 * HOUR, JSON.stringify(r1.seenAt));
    bookAt = T0 - 2 * HOUR;
    const r2 = await lb.offer(bob.did, bob.log);
    ok('log book: a longer log keeps the first stamp and stamps only the new event', r2.status === 'extended' && r2.seenAt.length === 2 && r2.seenAt[0] === T0 - 5 * HOUR && r2.seenAt[1] === T0 - 2 * HOUR, JSON.stringify(r2.seenAt));
    bookAt = T0;
    const r3 = await lb.offer(bob.did, bob.log);
    ok('log book: the same log again changes no stamp', r3.status === 'same' && JSON.stringify(r3.seenAt) === JSON.stringify(r2.seenAt));
    const r4 = await lb.offer(bob.did, shortLog);
    ok('log book: a shorter log is answered with the KEPT log and its stamps, and the kept log carries no stamps of its own', r4.status === 'shorter' && r4.kept.events.length === 2 && !('seenAt' in r4.kept) && JSON.stringify(r4.seenAt) === JSON.stringify(r2.seenAt));
    ok('log book: get() gives the log as the rest of the code knows it, without stamps', !('seenAt' in lb.get(bob.did)) && lb.get(bob.did).events.length === 2);
    const legacy = new Map([[bob.did, { inception: bob.log.inception, sigs: bob.log.sigs, events: bob.log.events }]]), lg = new LogBook(legacy, 0, () => T0);
    ok('log book: a record kept before stamps existed answers with null stamps (judged by the events\' own times)', (await lg.offer(bob.did, bob.log)).seenAt.every((x) => x === null));
    { const one = new LogBook(null, 1, () => T0); await one.offer(bob.did, shortLog);
      const full = await one.offer('did:keo:other', shortLog);
      ok('log book: a "full" answer carries no stamps', full.status === 'full' && !('seenAt' in full), JSON.stringify(full));
      const dev9 = await I.newDevice(T0 - 4 * HOUR), forkId = { ...bob, log: { inception: bob.log.inception, sigs: bob.log.sigs, events: [] } };
      await I.logDeviceEvent(forkId, 'add', { device: dev9.entry, time: T0 - 4 * HOUR });
      const fk = await one.offer(bob.did, forkId.log);
      ok('log book: a "fork" answer carries no stamps', fk.status === 'fork' && !('seenAt' in fk), JSON.stringify(fk)); } }
  { // one identity whose only device is removed with a removal DATED three hours before it was written; its statement was received long before
    const carol = await I.makeIdentity({ time: T0 - 8 * HOUR }), tMade = T0 - 3 * HOUR, tRecv = tMade + MIN;
    const cc = await I.signInCert(carol, { aud: AUD, now: tMade });
    await I.logDeviceEvent(carol, 'remove', { deviceId: carol.devEntry.id, time: tMade - HOUR });                    // the owner writes tMade - 1 h on it
    // (made after the removal was written, so that the statement's proof carries it)
    const remade = await I.statement(carol, cc, { purpose: 'keo-host-claim', aud: AUD, name: 'carol' }, { time: tMade });
    const j = (received, pin) => st.verifyStatement(remade.msg, remade.bundle, opts({ received, maxQueue: 24 * HOUR, pin }));
    ok('setup: the proof shows a removal that is dated before the statement', st.removalTimes(remade.bundle).get(st.jwkText(carol.dev.jwk)) === tMade - HOUR && remade.bundle.events.length === 1);
    ok('control: with no log book (so judged by the date in the log alone) the statement is refused as removed', (await j(tRecv)).ok === false && /removed/.test((await j(tRecv)).error));
    const seenAt = (t) => { const b = new LogBook(null, 0, () => t); return { b, pin: (d, l) => b.offer(d, l) }; };
    { const { pin } = seenAt(T0); const x = await j(tRecv, pin);
      ok('a reader that first saw the removal AFTER it received the statement keeps the statement (the back-dated removal does not reach it)', x.ok === true, JSON.stringify(x)); }
    { const { pin } = seenAt(tRecv); await refuses('...but a reader that saw the removal at the very moment it received the statement refuses it', j(tRecv, pin), 'removed'); }
    { const { pin } = seenAt(tRecv - MIN); await refuses('...and one that saw it before refuses it', j(tRecv, pin), 'removed'); }
    { const { pin } = seenAt(T0); await refuses('...and a statement received after the removal was first seen is refused', j(T0 + MIN, pin), 'removed'); }
    { const b = new LogBook(null, 0, () => T0); const pin = async (d, l) => { const r = await b.offer(d, l); delete r.seenAt; return r; };
      await refuses('a pin that gives no first-seen times judges by the date in the log (the old behaviour: it can be back-dated)', j(tRecv, pin), 'removed'); }
    { const legacy = new Map([[carol.did, { inception: carol.log.inception, sigs: carol.log.sigs, events: carol.log.events }]]), b = new LogBook(legacy, 0, () => T0);
      await refuses('a record kept before stamps existed is judged by the date in the log (the cautious way: it refuses)', j(tRecv, (d, l) => b.offer(d, l)), 'removed'); } }

  // ---- the pin refuses anything it cannot place
  { const s3 = await mk(); await refuses('refused: a pin that answers something unknown', st.verifyStatement(s3.msg, s3.bundle, opts({ pin: async () => ({ status: 'maybe' }) })), 'could not be checked');
    await refuses('refused: a pin that throws', st.verifyStatement(s3.msg, s3.bundle, opts({ pin: async () => { throw new Error('disk'); } })), 'could not be checked');
    await refuses('refused: a fork', st.verifyStatement(s3.msg, s3.bundle, opts({ pin: async () => ({ status: 'fork', at: 1 }) })), 'disagrees'); }

  // ---- a log that goes back in time is not an identity (the rule is in the verifier the extension and this host share)
  { const gil = await I.makeIdentity({ time: T0 - 10 * HOUR }), gdev = await I.newDevice(T0 - 4 * HOUR), gcert = await I.signInCert(gil, { aud: AUD, now: T0 - MIN });
    await I.logDeviceEvent(gil, 'add', { device: gdev.entry, time: T0 - 4 * HOUR });
    const ok1 = await I.statement(gil, gcert, { purpose: 'keo-host-claim', aud: AUD, name: 'gil' }, { time: T0 });
    ok('control: an identity whose log is in time order verifies', (await st.verifyStatement(ok1.msg, ok1.bundle, opts())).ok === true);
    await I.logDeviceEvent(gil, 'remove', { deviceId: gdev.entry.id, time: T0 - 5 * HOUR });      // dated an hour before the event it follows
    const back = await I.statement(gil, gcert, { purpose: 'keo-host-claim', aud: AUD, name: 'gil' }, { time: T0 });
    await refuses('refused: an identity whose log has an event dated an hour before the one it follows', st.verifyStatement(back.msg, back.bundle, opts()), 'dated before an earlier event'); }

  done('statement');
})().catch((e) => { console.error('CRASH', e); process.exit(1); });
