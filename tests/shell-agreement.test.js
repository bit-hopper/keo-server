'use strict';
// Does this host accept and refuse the same device certificates as the extension's own verifier (keo-hello.js verifyDial, which
// runs certError on a signed statement)? The two are separate code, so a rule changed in one and not the other would otherwise go
// unnoticed until a real shell was refused. Needs the extension repository: KEO_REPO=<path to keowebputer>. Not a substitute for a
// run against the real shell.
//
// Where the host is stricter or looser ON PURPOSE the case says so and the expected pair is written out; any other disagreement fails.
const path = require('path');
const { ok, done } = require('./helpers/check.js');
if (!process.env.KEO_REPO) { console.log('skip shell agreement (KEO_REPO not set)'); done('shell-agreement'); return; }
const kh = require(path.join(process.env.KEO_REPO, 'shell', 'keo-hello.js'));
const kd = require('../vendor/keo-did.js');
const st = require('../lib/statement.js');
const names = require('../lib/names.js');
const I = require('./helpers/identity.js');

const subtle = globalThis.crypto.subtle;
const HOST = 'tinylil.world', AUD = names.originOf(HOST);
const T0 = Date.UTC(2026, 10, 29, 12, 0, 0), MIN = 60 * 1000, HOUR = 60 * MIN;
const clone = (x) => JSON.parse(JSON.stringify(x));

(async () => {
  // the extension's verdict on a certificate, as a dial request signed by the device key
  const theirs = async (id, cert, o) => {
    o = o || {};
    const proof = { did: id.did, inception: id.log.inception, sigs: id.log.sigs, events: id.log.events, cert };
    const hello = kh.dialBuild(proof, { to: 'did:keo:to', nonce: kd.b64u(crypto.getRandomValues(new Uint8Array(12))), c: 'c', now: T0 });
    const sig = kd.b64u(new Uint8Array(await subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, (o.device || id.dev).pair.privateKey, kh.signedBytes(hello))));
    const r = await kh.verifyDial({ hello, sig }, { to: 'did:keo:to', c: 'c', now: T0, audience: AUD });
    return r.ok === true;
  };
  const mine = async (id, cert, o) => {
    o = o || {};
    const x = await I.statement(id, cert, { purpose: 'keo-host-claim', aud: AUD, name: 'alice' }, { time: T0, device: o.device });
    return (await st.verifyStatement(x.msg, x.bundle, { audience: AUD, purposes: ['keo-host-claim'], now: T0 })).ok === true;
  };

  const alice = await I.makeIdentity({ time: T0 - 2 * HOUR });
  const cases = [];
  const add = (name, id, cert, expect, o) => cases.push({ name, id, cert, expect: expect || 'agree', o });
  add('a sign-in certificate for this host', alice, await I.signInCert(alice, { aud: AUD, now: T0 - MIN }));
  add('a certificate that expired', alice, await I.signInCert(alice, { aud: AUD, now: T0 - 13 * HOUR, ttl: HOUR }));
  add('a certificate for another audience', alice, await I.signInCert(alice, { aud: 'https://example.org', now: T0 - MIN }));
  add('a certificate issued in the future', alice, await I.signInCert(alice, { aud: AUD, now: T0 + 10 * MIN }));
  add('an inception-vouched certificate, first session', alice, I.inceptionCert(alice, { aud: AUD, now: T0 - MIN, ttl: 5 * HOUR }));
  add('an inception-vouched certificate that runs 40 hours', alice, I.inceptionCert(alice, { aud: AUD, now: T0 - MIN, ttl: 40 * HOUR }));
  { const c = await I.signInCert(alice, { aud: AUD, now: T0 - MIN }); c.assertion.signature = kd.b64u(crypto.getRandomValues(new Uint8Array(70))); add('a damaged passkey signature', alice, c); }
  { const c = await I.signInCert(alice, { aud: AUD, now: T0 - MIN }); c.exp = new Date(T0 + 30 * HOUR).toISOString(); add('dates changed after the passkey signed', alice, c); }
  { const c = await I.signInCert(alice, { aud: AUD, now: T0 - MIN }); c.scope = ['world:read']; add('a certificate that does not allow signing', alice, c); }
  { const c = await I.signInCert(alice, { aud: AUD, now: T0 - MIN }); c.authorityKeyId = 'nope'; add('an authority key the identity lacks', alice, c); }
  { const c = await I.signInCert(alice, { aud: AUD, now: T0 - MIN }); delete c.assertion; add('a sign-in certificate with no passkey signature', alice, c); }
  { const c = await I.signInCert(alice, { aud: AUD, now: T0 - MIN }); c.via = 'mystery'; add('a certificate of an unknown kind', alice, c); }
  { const stranger = await I.makeIdentity({ time: T0 - HOUR }); add('signed by a key of another identity', alice, await I.signInCert(alice, { aud: AUD, now: T0 - MIN, authKey: stranger.auth })); }
  { const other = await I.newDevice(T0 - HOUR); add('a device the log does not list, vouched by a passkey', alice, await I.signInCert(alice, { aud: AUD, now: T0 - MIN, device: other }), 'agree', { device: other }); }
  // a device removed before now
  { const bob = await I.makeIdentity({ time: T0 - 5 * HOUR }); const d2 = await I.newDevice(T0 - 4 * HOUR);
    await I.logDeviceEvent(bob, 'add', { device: d2.entry, time: T0 - 4 * HOUR });
    add('a delegated second device', bob, await I.signInCert(bob, { aud: AUD, now: T0 - MIN, device: d2 }), 'agree', { device: d2 });
    await I.logDeviceEvent(bob, 'remove', { deviceId: d2.entry.id, time: T0 - 30 * MIN });
    add('that device after the log removed it', bob, await I.signInCert(bob, { aud: AUD, now: T0 - MIN, device: d2 }), 'agree', { device: d2 }); }
  // the one place the host is deliberately stricter: a certificate longer than a session
  add('a passkey-signed certificate of fifty hours', alice, await I.signInCert(alice, { aud: AUD, now: T0 - MIN, ttl: 50 * HOUR }), { theirs: true, mine: false });
  // the other deliberate difference: one certificate naming several hosts (one passkey prompt). The extension's certError compares aud with ===.
  add('a certificate that names this host in a list', alice, await I.signInCert(alice, { aud: [AUD, 'https://example.org'], now: T0 - MIN }), { theirs: false, mine: true });
  // (the inception-vouched 40-hour case above also differs: the extension's first-session rule refuses it, the host's lifetime cap refuses it first, so they agree)

  for (const c of cases) {
    const t = await theirs(c.id, c.cert, c.o), m = await mine(c.id, c.cert, c.o);
    if (c.expect === 'agree') ok('same verdict (' + (t ? 'accept' : 'refuse') + '): ' + c.name, t === m, 'extension ' + t + ', host ' + m);
    else ok('known difference as written (extension ' + c.expect.theirs + ', host ' + c.expect.mine + '): ' + c.name, t === c.expect.theirs && m === c.expect.mine, 'extension ' + t + ', host ' + m);
  }
  const acc = cases.filter((c) => c.expect === 'agree'), verdicts = [];
  for (const c of acc) verdicts.push(await theirs(c.id, c.cert, c.o));
  ok('the matrix holds both accepted and refused cases (it is not agreeing about nothing)', verdicts.some(Boolean) && verdicts.some((v) => !v), verdicts.join(','));
  done('shell-agreement');
})().catch((e) => { console.error('CRASH', e); process.exit(1); });
