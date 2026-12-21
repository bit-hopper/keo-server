'use strict';
// What this host does with an identity that has POST-QUANTUM keys (the verifying half only: the host checks, it never makes a key or a signature).
// The identities, certificates, device signatures and attestations are made by the extension repository's own test fixtures (tests/pq-fixtures.js:
// an imitated passkey, the library's producing functions), so this needs KEO_REPO=<path to keowebputer>. The host's statement check (lib/statement.js,
// its own copy of the certificate rules) and its log book (lib/logbook.js) are run against them, and every verdict is compared with the extension's own
// verifier of a statement (shell/keo-cxlog.js) to see that the two copies of the rules agree.
// NOT shown: a real authenticator, a log made by a real shell (none can make one yet), the host's other callers of verifyStatement one by one (they
// all go through the same function), a host with its log book on disk.
const path = require('path');
const { ok, done } = require('./helpers/check.js');
if (!process.env.KEO_REPO) { console.log('skip pq statement (KEO_REPO not set)'); done('pq-statement'); return; }
const F = require(path.join(process.env.KEO_REPO, 'tests', 'pq-fixtures.js'));
const cx = require(path.join(process.env.KEO_REPO, 'shell', 'keo-cxlog.js'));
const kd = require('../vendor/keo-did.js');
const st = require('../lib/statement.js');
const names = require('../lib/names.js');
const { LogBook } = require('../lib/logbook.js');

const HOST = 'tinylil.world', AUD = names.originOf(HOST), PURPOSE = 'keo-host-claim';
const clone = (x) => JSON.parse(JSON.stringify(x));
const enc = new TextEncoder();

(async () => {
  const mk = async (P, d, o) => {
    o = o || {};
    const cert = await P.cert(d, Object.assign({ aud: AUD }, o.certOpts)), bundle = { did: P.did, inception: P.inception, inceptionSigs: P.sigs, events: o.events || P.events, cert };
    const head = o.pqHead !== undefined ? o.pqHead : P.pqHead;
    if (head) bundle.pqHead = head;
    const h = { v: 1, purpose: PURPOSE, aud: AUD, nonce: kd.b64u(crypto.getRandomValues(new Uint8Array(12))), time: new Date().toISOString(), did: P.did, bundle: await st.bundleRef(bundle) };
    return { msg: clone(await P.sign(d, h, o.signOpts)), bundle: clone(bundle) };
  };
  // the host's verdict (a fresh log book each time unless one is given), and the extension's
  const host = (s, book) => st.verifyStatement(s.msg, s.bundle, { audience: AUD, purposes: [PURPOSE], pin: book ? (did, log) => book.offer(did, log) : undefined });
  const theirs = (s) => cx.verifyStatement(s.msg, s.bundle, { audience: AUD, purposes: [PURPOSE] });
  const both = async (name, s, expectOk, needle, book) => {
    const a = await host(s, book), b = await theirs(s);
    ok(name + ': the host ' + (expectOk ? 'accepts' : 'refuses') + (needle ? ' (' + needle + ')' : ''), a.ok === expectOk && (!needle || expectOk || String(a.error).indexOf(needle) >= 0), a.ok ? 'accepted' : a.error);
    ok(name + ': the extension\'s own reader gives the same verdict', b.ok === a.ok, b.ok ? 'accepted' : b.error);
    return a;
  };

  const C = await F.makePerson(); await C.addDevice();
  const A = await F.makePerson({ pq: true }); const dA = A.devices[0]; const dA2 = await A.addDevice(); await A.attest();
  const B = await F.makePerson(); const dB = B.devices[0]; await B.addDevice(); await B.setPq(); await B.attest();

  // ---- an identity with no post-quantum keys is read exactly as before
  await both('classical', await mk(C, C.devices[0]), true);
  {
    const s2 = await mk(C, C.devices[0], { pqHead: { v: 1, junk: true } });
    await both('classical with a stray attestation and a stray `pq` member', s2, true);
  }

  // ---- made with keys, and upgraded by set-pq
  await both('made with keys', await mk(A, dA), true);
  await both('made with keys, second device', await mk(A, dA2), true);
  await both('upgraded by set-pq', await mk(B, dB), true);
  await both('no attestation in the bundle', await mk(A, dA, { pqHead: null }), false, 'attested');
  await both('a delegation with no post-quantum signature', await mk(A, dA, { certOpts: { pq: false } }), false, 'no post-quantum signature');
  await both('a delegation signed by another post-quantum key', await mk(A, dA, { certOpts: { pq: 'other' } }), false, 'post-quantum signature');
  await both('a `via` delegation (no passkey signed it)', await mk(A, dA, { certOpts: { via: 'log', ttl: 6 * 3600e3 } }), false, 'no passkey signed');
  await both('no post-quantum signature of the device', await mk(A, dA, { signOpts: { pq: false } }), false, 'device');
  await both('the second device signing with the first device\'s key', await mk(A, dA2, { signOpts: { pqFor: dA } }), false, 'key the identity does not list');
  await both('a device signature made for another purpose', await mk(A, dA, { signOpts: { pqPurpose: 'wiki' } }), false, 'device');
  await both('a device signature over other bytes', await mk(A, dA, { signOpts: { pqBytes: enc.encode('something else') } }), false, 'device');
  {
    const stranger = await F.p256(); stranger.id = await F.deviceIdOf(stranger.jwk);
    await both('a device the log does not list, under a passkey-signed delegation', await mk(A, stranger), false, 'not listed');
  }
  {
    const s = await mk(A, dA); s.msg.pq = 'x';
    await both('a post-quantum member that is not a signature', s, false);
  }

  // ---- a forged extension: valid passkey signatures from the identity's own passkey, a device with a commitment, NO new attestation
  {
    const d = await F.p256(); d.id = await F.deviceIdOf(d.jwk);
    const log = clone(B.log()), last = log.events[log.events.length - 1].event;
    const e = await kd.addDeviceEvent(last, { id: d.id, jwk: d.jwk, addedAt: new Date().toISOString(), pq: kd.b64u(crypto.getRandomValues(new Uint8Array(32))) }, new Date().toISOString());
    log.events.push({ event: e, sigs: { authority: [Object.assign({ keyId: B.keyId }, await F.assertion(B.auth.pair.privateKey, await kd.eventHash(e)))] } });
    ok('the forged extension passes the classical check of the log (so only the attestation can stop it)', (await kd.verifyLog({ inception: log.inception, sigs: log.sigs, events: log.events }, B.did)).ok === true);
    await both('a forged extension carrying the OLD attestation', await mk(B, dB, { events: log.events, pqHead: B.pqHead }), false, 'another point');
    await both('a forged extension carrying no attestation', await mk(B, dB, { events: log.events, pqHead: null }), false, 'attested');
  }

  // ---- the log book keeps the attestation with the log
  {
    const book = new LogBook();
    const E = await F.makePerson({ pq: true }); const dE = E.devices[0]; await E.attest();
    const older = { events: clone(E.events), head: clone(E.pqHead) };
    await both('book: the first sight of an attested log', await mk(E, dE), true, null, book);
    await E.addDevice(); await E.attest();
    await both('book: a longer attested log of the same identity', await mk(E, dE), true, null, book);
    const kept = book.get(E.did);
    ok('book: the kept log carries its attestation, and it is the newest', !!kept && !!kept.pqHead && kept.pqHead.seq === E.events[E.events.length - 1].event.seq && kept.events.length === E.events.length);
    const a = await host(await mk(E, dE, { events: older.events, pqHead: older.head }), book);
    ok('book: an older attested copy is accepted as behind, and judged against the kept log', a.ok === true && a.behind === true, a.error);
    ok('book: the answer\'s `state` is the kept log\'s (the second device is listed)', a.ok && a.state.devices.length === 2);
    // a copy of the book written with no attestation could not be used again: the host's answer says so rather than reading the identity as classical
    const bare = new LogBook(); await bare.offer(E.did, { inception: E.inception, sigs: E.sigs, events: E.events });
    const b = await host(await mk(E, dE, { events: older.events, pqHead: older.head }), bare);
    ok('book: a kept log with no attestation is refused for what it is, never read as classical', b.ok === false, b.ok ? 'accepted' : b.error);
    // two logs that do not agree are still a fork
    const F2 = await F.makePerson({ pq: true }); await F2.attest();
    const bookF = new LogBook(); await host(await mk(F2, F2.devices[0]), bookF);
    ok('book: the same bytes again is "same"', (await bookF.offer(F2.did, F2.log())).status === 'same');
  }
  done('pq-statement');
})().catch((e) => { console.error('test crashed', e); process.exit(2); });
