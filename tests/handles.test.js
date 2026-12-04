'use strict';
// No browser, no network: the host's key, and name@host as two signatures (the person's claim, the host's attestation).
const { ok, refuses, done } = require('./helpers/check.js');
const kd = require('../vendor/keo-did.js');
const hk = require('../lib/hostkey.js');
const hd = require('../lib/handles.js');
const st = require('../lib/statement.js');
const names = require('../lib/names.js');
const I = require('./helpers/identity.js');

const HOST = 'tinylil.world', AUD = names.originOf(HOST);
const T0 = Date.UTC(2026, 10, 29, 12, 0, 0), MIN = 60 * 1000, HOUR = 60 * MIN, DAY = 24 * HOUR;
const clone = (x) => JSON.parse(JSON.stringify(x));

(async () => {
  // ---- the host's key and its record
  const key = await hk.generateHostKey();
  ok('a host key is a 52-character z-base-32 public key', key.publicZ32.length === 52);
  const again = await hk.hostKeyFromSeed(new Uint8Array(32).fill(7)), again2 = await hk.hostKeyFromSeed(new Uint8Array(32).fill(7));
  ok('a key rebuilt from its seed is the same key', again.publicZ32 === again2.publicZ32 && again.publicZ32 !== key.publicZ32);
  const obj = { a: 1, b: [2, 3] };
  const sig = await hk.signHost(key.privateKey, 'handle', obj);
  ok('a host signature verifies', await hk.verifyHost(key.publicZ32, 'handle', obj, sig));
  ok('...not for another purpose', !(await hk.verifyHost(key.publicZ32, 'cx-receipt', obj, sig)));
  ok('...not for a changed object', !(await hk.verifyHost(key.publicZ32, 'handle', { a: 2, b: [2, 3] }, sig)));
  ok('...not under another key', !(await hk.verifyHost((await hk.generateHostKey()).publicZ32, 'handle', obj, sig)));
  ok('...key order does not matter (canonical form)', await hk.verifyHost(key.publicZ32, 'handle', { b: [2, 3], a: 1 }, sig));
  ok('a malformed key or signature is a no, not a crash', !(await hk.verifyHost('nope', 'handle', obj, sig)) && !(await hk.verifyHost(key.publicZ32, 'handle', obj, '???')));
  const rec = await hk.hostRecord(HOST, key, new Date(T0).toISOString(), true);
  ok('a host record checks', (await hk.hostRecordError(rec, HOST)) === null);
  ok('...not as another host\'s', (await hk.hostRecordError(rec, 'example.org')) !== null);
  ok('...not with the key swapped', (await hk.hostRecordError(Object.assign({}, rec, { key: (await hk.generateHostKey()).publicZ32 }), HOST)) !== null);
  ok('...not with handleDomain flipped', (await hk.hostRecordError(Object.assign({}, rec, { handleDomain: false }), HOST)) !== null);
  const pins = new hk.HostPins();
  ok('pins: first sight is new', pins.offer(HOST, key.publicZ32).status === 'new');
  ok('pins: the same key is the same', pins.offer(HOST, key.publicZ32).status === 'same');
  ok('pins: a different key for the same host is "changed", never accepted quietly', pins.offer(HOST, (await hk.generateHostKey()).publicZ32).status === 'changed' && pins.offer(HOST, key.publicZ32).status === 'same');

  // ---- registering
  const alice = await I.makeIdentity({ time: T0 - 2 * HOUR });
  const cert = await I.signInCert(alice, { aud: AUD, now: T0 - MIN });
  const claim = (name, o) => I.statement(alice, cert, { purpose: hd.CLAIM_PURPOSE, aud: AUD, name }, Object.assign({ time: T0 }, o));
  const grant = (c, o) => hd.grant(Object.assign({ host: HOST, hostKey: key, name: 'alice', claim: c, now: T0, seq: 1 }, o));

  let c = await claim('alice');
  let g = await grant(c);
  ok('a host grants a name to a claim signed by the person', g.ok === true && g.attestation.did === alice.did && g.attestation.name === 'alice' && g.attestation.status === 'active', JSON.stringify(g));
  ok('the attestation names the claim it rests on, is version 2 and has no expiry', g.attestation.claim === (await st.helloHash(c.msg.hello)) && g.attestation.v === 2 && !('exp' in g.attestation) && Object.keys(g.attestation).sort().join() === 'claim,did,host,name,seq,status,time,type,v');
  await refuses('grant refused: a reserved name', grant(await claim('admin'), { name: 'admin' }), 'kept for the host');
  await refuses('grant refused: a bad name', grant(await claim('Al'), { name: 'Al' }), 'letters');
  await refuses('grant refused: the claim is for another name than the one asked', grant(await claim('bob'), { name: 'alice' }), 'different name');
  await refuses('grant refused: a claim made for another host', grant(await I.statement(alice, await I.signInCert(alice, { aud: names.originOf('example.org') }), { purpose: hd.CLAIM_PURPOSE, aud: names.originOf('example.org'), name: 'alice' }, { time: T0 })), 'another host');
  await refuses('grant refused: a login statement used as a claim', grant(await I.statement(alice, cert, { purpose: 'keo-host-session', aud: AUD, name: 'alice' }, { time: T0 })), 'something else');
  await refuses('grant refused: a claim that is not fresh', grant(await claim('alice', { time: T0 - 2 * HOUR })), 'too old');

  // ---- reading it back
  const full = { attestation: g.attestation, sig: g.sig, claim: c };
  const read = (r, o) => hd.verifyRecord(r, Object.assign({ host: HOST, name: 'alice', hostKeyZ32: key.publicZ32, now: T0 + MIN }, o));
  let v = await read(full);
  ok('a reader with the pinned host key and no call to the host accepts the binding', v.ok === true && v.did === alice.did && v.status === 'active', JSON.stringify(v));
  v = await read(full, { now: T0 + 3 * DAY });
  ok('ok: the person\'s claim is judged as of when the host recorded it, so it holds after the certificate expired', v.ok === true, JSON.stringify(v));
  v = await read(full, { now: T0 + 400 * DAY });
  ok('a record has no expiry: it still reads as what the host said at its time, a year on (whether the host still says so is asked of the host)', v.ok === true && v.did === alice.did && v.status === 'active', JSON.stringify(v));
  { const old = clone(full); old.attestation.v = 1; old.attestation.exp = new Date(T0 + 7 * DAY).toISOString();
    await refuses('refused: a version 1 record (it carried an expiry; the format was dropped with a clean break)', read(old), 'not a handle record'); }
  await refuses('refused: asked for another name', read(full, { name: 'bob' }), 'another address');
  await refuses('refused: asked of another host', read(full, { host: 'example.org' }), 'another address');
  await refuses('refused: the host key is not the one that signed', read(full, { hostKeyZ32: (await hk.generateHostKey()).publicZ32 }), 'did not sign');
  { const r = clone(full); r.attestation.did = (await I.makeIdentity()).did; await refuses('refused: the DID swapped in a signed record', read(r), 'did not sign'); }
  { const r = clone(full); r.attestation.time = new Date(T0 + 400 * DAY).toISOString(); await refuses('refused: the date changed after the host signed', read(r), 'did not sign'); }
  { const r = clone(full); delete r.claim; await refuses('refused: no claim behind an active record', read(r), 'without the claim'); }
  { // the host binds a name to somebody who never asked: it can sign any attestation, but the claim is the person's
    const mallory = await I.makeIdentity({ time: T0 - HOUR });
    const att = clone(g.attestation); att.did = mallory.did;
    const forged = { attestation: att, sig: await hk.signHost(key.privateKey, hd.ATT_PURPOSE, att), claim: c };
    await refuses('refused: a host that binds a name to an identity that made no claim (the claim is another\'s)', read(forged), 'another identity');
    const noClaim = clone(att); noClaim.claim = 'x'.repeat(43);
    await refuses('refused: a host that points at a claim that is not there', read({ attestation: noClaim, sig: await hk.signHost(key.privateKey, hd.ATT_PURPOSE, noClaim), claim: c }), 'not the one');
  }
  { // a host binds alice's claim to a different name
    const att = clone(g.attestation); att.name = 'alicia';
    await refuses('refused: a host that records a claim under a different name', read({ attestation: att, sig: await hk.signHost(key.privateKey, hd.ATT_PURPOSE, att), claim: c }, { name: 'alicia' }), 'different name');
  }
  { // a claim that was tampered with after the host recorded it
    const r = clone(full); r.claim.msg.hello.name = 'alice2'; await refuses('refused: the claim changed after the host recorded it', read(r), 'not the one');
  }
  { // a record dated in the future
    const att = clone(g.attestation); att.time = new Date(T0 + 3 * DAY).toISOString();
    await refuses('refused: a host record dated three days ahead of the clock of the reader', read({ attestation: att, sig: await hk.signHost(key.privateKey, hd.ATT_PURPOSE, att), claim: c }, { now: T0 + MIN }), 'future');
  }
  { // the person removed the device in their log, and the host recorded a claim from it afterwards without having heard
    const bob = await I.makeIdentity({ time: T0 - 6 * HOUR });
    const bc = await I.signInCert(bob, { aud: AUD, now: T0 - MIN });
    const bclaim = await I.statement(bob, bc, { purpose: hd.CLAIM_PURPOSE, aud: AUD, name: 'bob' }, { time: T0 });   // proof: the log before the removal
    const bg = await hd.grant({ host: HOST, hostKey: key, name: 'bob', claim: bclaim, now: T0, seq: 1 });
    ok('control: the host (which has not heard of the removal) grants the claim of bob', bg.ok === true);
    await I.logDeviceEvent(bob, 'remove', { deviceId: bob.devEntry.id, time: T0 - 30 * MIN });
    ok('the log of bob removes that device 30 minutes before the claim', st.removalTimes(bob.log).get(st.jwkText(bob.dev.jwk)) === T0 - 30 * MIN);
    const bobRec = { attestation: bg.attestation, sig: bg.sig, claim: bclaim };
    const readBob = (o) => hd.verifyRecord(bobRec, Object.assign({ host: HOST, name: 'bob', hostKeyZ32: key.publicZ32, now: T0 + MIN }, o));
    ok('control: a reader with no log book cannot tell, and accepts it (a claim commits to the log it was made with)', (await readBob()).ok === true);
    const { LogBook } = require('../lib/logbook.js'), book = new LogBook(null, 0, () => T0 - 10 * MIN);   // this reader heard of the removal 10 minutes BEFORE the claim was made
    await book.offer(bob.did, bob.log);
    await refuses('refused: a reader whose log book held the longer log before the claim was made', readBob({ pin: (d, l) => book.offer(d, l) }), 'removed');
    // the removal is dated 30 minutes before the claim, but a reader that first heard of it AFTER the claim was made does not count it from its own date
    const lateBook = new LogBook(null, 0, () => T0 + 5 * MIN); await lateBook.offer(bob.did, bob.log);
    ok('a reader whose log book first saw the removal after the claim was made accepts the claim (a removal counts from when it was first seen, not from the date written in it)', (await readBob({ pin: (d, l) => lateBook.offer(d, l) })).ok === true);
  }

  // ---- release and ordering
  const rel = Object.assign({}, g.attestation, { seq: 2, status: 'released', time: new Date(T0 + HOUR).toISOString() });
  const relRec = { attestation: rel, sig: await hk.signHost(key.privateKey, hd.ATT_PURPOSE, rel) };
  v = await read(relRec, { now: T0 + 2 * HOUR });
  ok('a released record reads as released, with its DID', v.ok === true && v.status === 'released' && v.seq === 2, JSON.stringify(v));
  ok('the newer record wins', hd.newer(full, relRec) === relRec && hd.newer(relRec, full) === relRec);
  await refuses('refused: a status that is neither active nor released', read({ attestation: Object.assign({}, g.attestation, { status: 'pending' }), sig: 'x' }), 'unknown status');
  await refuses('refused: a sequence number of zero', read({ attestation: Object.assign({}, g.attestation, { seq: 0 }), sig: g.sig }), 'sequence');

  done('handles');
})().catch((e) => { console.error('CRASH', e); process.exit(1); });
