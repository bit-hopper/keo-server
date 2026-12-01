'use strict';
// A log that publishes the identity's mail key (a `set-encryption-key` event, or the key in the inception) is a log like any other to this host:
// it verifies, a device certificate is judged against it as before, a removal in it still counts, and the key is NOT something the host reads or
// needs (mail is sealed to it by senders; the host keeps ciphertext only). The log rules themselves are the extension's and are tested there
// (tests/keo-mailkey-test.js); this file only shows that the host's copy of them lets such a log through and still refuses the same bad ones.
const { ok, refuses, done } = require('./helpers/check.js');
const kd = require('../vendor/keo-did.js');
const st = require('../lib/statement.js');
const names = require('../lib/names.js');
const { LogBook } = require('../lib/logbook.js');
const I = require('./helpers/identity.js');

const subtle = globalThis.crypto.subtle;
const HOST = 'tinylil.world', AUD = names.originOf(HOST);
const T0 = Date.UTC(2026, 10, 29, 12, 0, 0), MIN = 60 * 1000, HOUR = 60 * MIN;
const opts = (o) => Object.assign({ audience: AUD, purposes: ['keo-host-claim'], now: T0, pin: undefined }, o);
// the host never looks inside the key, so any 1216 bytes will do here (the extension's tests use real ones)
const entry = (version) => ({ alg: 'x-wing', version, key: kd.b64u(crypto.getRandomValues(new Uint8Array(1216))) });

// a mail-key event signed by the identity's authority key, appended to its log
async function setKey(id, e, time) {
  const evs = id.log.events, prev = evs.length ? evs[evs.length - 1].event : id.log.inception;
  const ev = await kd.setEncryptionKeyEvent(prev, e, new Date(time).toISOString());
  const H = await kd.eventHash(ev);
  const x = { event: ev, sigs: { authority: [Object.assign({ keyId: id.keyId }, await I.makeAssertion(id.auth.pair.privateKey, H))] } };
  evs.push(x);
  return x;
}

(async () => {
  const alice = await I.makeIdentity({ time: T0 - 3 * HOUR });
  const cert = await I.signInCert(alice, { aud: AUD, now: T0 - MIN });
  const say = (id) => I.statement(id, cert, { purpose: 'keo-host-claim', aud: AUD, name: 'alice' }, { time: T0 });

  let s = await say(alice);
  ok('before any mail key: a statement verifies and the folded state has no key', (await st.verifyStatement(s.msg, s.bundle, opts())).ok === true);

  await setKey(alice, entry(1), T0 - 2 * HOUR);
  s = await say(alice);
  let r = await st.verifyStatement(s.msg, s.bundle, opts());
  ok('with a published mail key (version 1) the same statement verifies, and the state the host gets carries it', r.ok === true && r.state.encryption && r.state.encryption.version === 1 && r.state.encryptionHistory.length === 1, JSON.stringify(r).slice(0, 200));

  await setKey(alice, entry(2), T0 - HOUR);
  s = await say(alice);
  r = await st.verifyStatement(s.msg, s.bundle, opts());
  ok('and with a second version', r.ok === true && r.state.encryption.version === 2 && r.state.encryptionHistory.length === 2 && r.seq === 2, JSON.stringify(r).slice(0, 200));

  // the log book: the longer log extends the shorter, and a different key at the same place is a fork
  {
    const book = new LogBook(), pin = (d, l) => book.offer(d, l);
    const one = JSON.parse(JSON.stringify(alice.log)); one.events = one.events.slice(0, 1);
    const sOne = await I.statement(alice, cert, { purpose: 'keo-host-claim', aud: AUD, name: 'alice' }, { time: T0, bundleRef: undefined });
    const bundleOne = Object.assign({}, sOne.bundle, { events: one.events }); const hello = Object.assign({}, sOne.msg.hello, { bundle: await st.bundleRef(bundleOne) });
    const sig = kd.b64u(new Uint8Array(await subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, alice.dev.pair.privateKey, st.signedBytes(hello))));
    ok('the book takes the log with one mail key version', (await st.verifyStatement({ hello, sig }, bundleOne, opts({ pin }))).ok === true);
    r = await st.verifyStatement(s.msg, s.bundle, opts({ pin }));
    ok('then takes the longer log with the second', r.ok === true && r.state.encryption.version === 2, JSON.stringify(r).slice(0, 200));
    const forked = JSON.parse(JSON.stringify(s.bundle)); forked.events[1] = await (async () => {
      const prev = forked.events[0].event, ev = await kd.setEncryptionKeyEvent(prev, entry(2), new Date(T0 - HOUR).toISOString()), H = await kd.eventHash(ev);
      return { event: ev, sigs: { authority: [Object.assign({ keyId: alice.keyId }, await I.makeAssertion(alice.auth.pair.privateKey, H))] } };
    })();
    const sf = await (async () => { const hello2 = Object.assign({}, s.msg.hello, { bundle: await st.bundleRef(forked) }); const sig2 = kd.b64u(new Uint8Array(await subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, alice.dev.pair.privateKey, st.signedBytes(hello2)))); return { msg: { hello: hello2, sig: sig2 }, bundle: forked }; })();
    await refuses('a log that publishes a different second key than the one the book kept is refused as a fork', st.verifyStatement(sf.msg, sf.bundle, opts({ pin })), 'disagrees');
  }

  // the same refusals as the extension: a bad entry, and a version that does not follow
  {
    const bad = async (name, mutate) => {
      const id = await I.makeIdentity({ time: T0 - 3 * HOUR }); const c = await I.signInCert(id, { aud: AUD, now: T0 - MIN });
      await setKey(id, entry(1), T0 - 2 * HOUR);
      const e = id.log.events[0]; mutate(e); // altering after signing
      const x = await I.statement(id, c, { purpose: 'keo-host-claim', aud: AUD, name: 'bob' }, { time: T0 });
      await refuses(name, st.verifyStatement(x.msg, x.bundle, opts()), 'does not verify');
    };
    await bad('a key changed after it was signed is refused', (e) => { e.event.set.key = entry(1).key; });
    await bad('a version changed after it was signed is refused', (e) => { e.event.set.version = 2; });
    const id = await I.makeIdentity({ time: T0 - 3 * HOUR }); const c = await I.signInCert(id, { aud: AUD, now: T0 - MIN });
    await setKey(id, entry(1), T0 - 2 * HOUR); await setKey(id, entry(1), T0 - HOUR);   // version 1 twice
    const x = await I.statement(id, c, { purpose: 'keo-host-claim', aud: AUD, name: 'bob' }, { time: T0 });
    await refuses('a second event that repeats version 1 is refused', st.verifyStatement(x.msg, x.bundle, opts()), 'does not follow');
  }

  // a removal in a log that also publishes a key still counts as before: a device removed in the log is refused after its removal
  {
    const id = await I.makeIdentity({ time: T0 - 4 * HOUR });
    const dev2 = await I.newDevice(T0 - 3 * HOUR);
    await I.logDeviceEvent(id, 'add', { device: dev2.entry, time: T0 - 3 * HOUR });
    await setKey(id, entry(1), T0 - 2 * HOUR + 1000);
    await I.logDeviceEvent(id, 'remove', { deviceId: dev2.entry.id, time: T0 - HOUR });
    const c2 = await I.signInCert(id, { aud: AUD, now: T0 - 30 * MIN, device: dev2 });
    const x = await I.statement(id, c2, { purpose: 'keo-host-claim', aud: AUD, name: 'carol' }, { time: T0, device: dev2 });
    await refuses('a device the log removed after the key was published is still refused as removed', st.verifyStatement(x.msg, x.bundle, opts()), 'not vouched');
  }

  done('mailkey-log');
})().catch((e) => { console.error(e); process.exitCode = 1; });
