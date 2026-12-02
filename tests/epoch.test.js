'use strict';
// Sealed (private) constellations: the host's rules for the `epoch` event and for sealed posts. The host never opens a key, so the keys here are
// RANDOM BYTES of the right sizes: what is checked is what a host can check, namely the shape of an epoch (the vendored keo-epoch.js), who the key is
// given to, which epoch follows which, and when a sealed post may be taken in. Whether the sealed bytes are really keys, and whether the right
// people can open them, is tested in the extension repository (tests/keo-epoch-test.js), not here.
// Part 1 judges events directly (clog.submit, clog.replay); part 2 is a real host on a loopback port with a constellation of 100 people.
const fs = require('fs'), path = require('path');
const { ok, refuses, done } = require('./helpers/check.js');
const kd = require('../vendor/keo-did.js');
const ke = require('../vendor/keo-epoch.js');
const cl = require('../lib/clog.js');
const hk = require('../lib/hostkey.js');
const st = require('../lib/statement.js');
const names = require('../lib/names.js');
const { LogBook } = require('../lib/logbook.js');
const { start } = require('../lib/server.js');
const I = require('./helpers/identity.js');

const HOST = 'tinylil.world', AUD = names.originOf(HOST);
const T0 = Date.UTC(2026, 11, 2, 12, 0, 0), SEC = 1000, MIN = 60 * SEC, HOUR = 60 * MIN;
const clone = (x) => JSON.parse(JSON.stringify(x));
const rnd = (n) => crypto.getRandomValues(new Uint8Array(n));
const Z = 'ybndrfg8ejkmcpqxot1uwisza345h769';
const fakeDid = (i) => 'did:keo:' + Array.from({ length: 52 }, (_, k) => Z[(i * 7 + k * 3) % 32]).join('') + ':' + String(i).padStart(43, 'A');

// An epoch event's body with the right shape and random sealed parts: what a host sees, minus a working key.
const epochBody = (o) => {
  const b = { v: 1, suite: ke.SEAL_SUITE, space: o.space, epoch: o.epoch, prev: o.prev === undefined ? null : o.prev, reason: o.reason, history: !!o.history,
    seals: o.dids.slice().sort().map((to) => ({ to, ver: 1, kem: kd.b64u(rnd(1120)), key: kd.b64u(rnd(48)) })) };
  if (b.history && b.epoch > 1) b.chain = kd.b64u(rnd(48));
  return b;
};
const sealedBody = (epoch, n) => ({ v: 1, suite: ke.BODY_SUITE, epoch, salt: kd.b64u(rnd(16)), ct: kd.b64u(rnd(n || 40)) });

(async () => {
  const hostKey = await hk.generateHostKey();
  const people = {};
  for (const n of ['alice', 'bob', 'carol', 'dave', 'erin']) {
    const id = await I.makeIdentity({ time: T0 - 2 * HOUR });
    people[n] = { id, cert: await I.signInCert(id, { aud: AUD, now: T0 - 5 * MIN }) };
  }
  const { alice, bob, carol, dave, erin } = people;
  const did = (p) => p.id.did;

  // one constellation, its own state and clock, on the home host's side
  const world = (name, policy) => {
    const w = { state: cl.emptyState(HOST), entries: [], bundles: {}, clock: T0 };
    const book = new LogBook(), pin = (d, l) => book.offer(d, l);
    w.send = async (who, type, body, o) => {
      o = o || {}; w.clock += SEC;
      const s = await I.statement(who.id, who.cert, { purpose: cl.EVENT_PURPOSE, aud: AUD, cx: o.cx === undefined ? w.state.cx : o.cx, type, body }, { time: w.clock });
      const r = await cl.submit(w.state, s.msg, s.bundle, { host: HOST, hostKey, pin, now: w.clock });
      if (r.ok) { w.state = r.state; w.entries.push(r.entry); w.bundles[s.msg.hello.bundle] = s.bundle; }
      return r;
    };
    w.start = () => w.send(alice, 'genesis', { name, host: HOST, policy }, { cx: null });
    // the next epoch's body for this space, with the right place filled in, unless fields are overridden
    w.epoch = (o) => epochBody(Object.assign({ space: w.state.cx, epoch: w.state.epoch.n + 1, prev: w.state.epoch.id, history: !!w.state.policy.history }, o));
    w.members = () => Object.keys(w.state.members);
    return w;
  };

  // ================================================================ starting a private constellation
  const W = world('secrets', { join: 'open', sealed: true });
  await refuses('sealed must be a yes or a no', world('badflag', { join: 'open', sealed: 'yes' }).start(), 'not described');
  await refuses('history must be a yes or a no', world('badflag', { join: 'open', sealed: true, history: 1 }).start(), 'not described');
  await refuses('history only means something for a private constellation', world('badflag', { join: 'open', history: true }).start(), 'private constellation');
  await refuses('a policy with another field is still refused', world('badflag', { join: 'open', sealed: true, color: 'red' }).start(), 'not described');
  let r = await world('plain', { join: 'open' }).start();
  ok('a constellation made as before is kept exactly as before: no key fields in its state', r.ok && kd.canonicalJson(r.state.policy) === '{"join":"open"}' && r.state.epoch === undefined && r.state.epochPending === undefined && r.state.epochFresh === undefined);
  r = await world('plain2', { join: 'open', sealed: false, history: false }).start();
  ok('"no" for both is the same as leaving them out', r.ok && kd.canonicalJson(r.state.policy) === '{"join":"open"}' && r.state.epoch === undefined);
  r = await W.start();
  ok('a private constellation starts with no key, nobody waiting for one and nothing to renew', r.ok && W.state.policy.sealed === true && W.state.policy.history === undefined && kd.canonicalJson(W.state.epoch) === '{"id":null,"n":0}' && W.state.epochPending.length === 0 && W.state.epochFresh === false);
  await refuses('an epoch event in a constellation that is not private', (async () => { const P = world('plain3', { join: 'open' }); await P.start(); return P.send(alice, 'epoch', epochBody({ space: P.state.cx, epoch: 1, prev: null, reason: 'create', dids: [did(alice)] })); })(), 'not private');

  // ================================================================ no key yet: nothing may be posted
  await refuses('a sealed post before any key exists', W.send(alice, 'post', { kind: 'sealed', sealed: sealedBody(1) }), 'no key yet');
  await refuses('a plain-text post in a private constellation', W.send(alice, 'post', { kind: 'text', text: 'hello' }), 'not a post');

  // ================================================================ the first key
  await refuses('only an owner or an admin may change the key (a person who is not in)', W.send(bob, 'epoch', W.epoch({ reason: 'create', dids: [did(alice)] })), 'owner or an admin');
  await refuses('a first key that leaves the owner out', W.send(alice, 'epoch', W.epoch({ reason: 'create', dids: [fakeDid(1)] })), 'everybody who is in');
  await refuses('a first key given to somebody who is not in', W.send(alice, 'epoch', W.epoch({ reason: 'create', dids: [did(alice), did(bob)] })), 'everybody who is in');
  await refuses('a key change for another space', W.send(alice, 'epoch', W.epoch({ reason: 'create', dids: [did(alice)], space: 'cx-other' })), 'another group');
  await refuses('a key change with the wrong number', W.send(alice, 'epoch', W.epoch({ reason: 'create', dids: [did(alice)], epoch: 2, prev: 'A'.repeat(43) })), 'number');
  await refuses('a first key that names a key before it', W.send(alice, 'epoch', W.epoch({ reason: 'create', dids: [did(alice)], prev: 'A'.repeat(43) })), 'epoch before it');
  await refuses('a first key made as an "add"', W.send(alice, 'epoch', W.epoch({ reason: 'add', dids: [did(alice)] })), 'reason');
  await refuses('a key change whose sealed parts are of the wrong size', W.send(alice, 'epoch', (() => { const b = W.epoch({ reason: 'create', dids: [did(alice)] }); b.seals[0].kem = kd.b64u(rnd(1119)); return b; })()), 'wrong size');
  await refuses('a key change with a member it should not have', W.send(alice, 'epoch', Object.assign(W.epoch({ reason: 'create', dids: [did(alice)] }), { extra: 1 })), 'members');
  await refuses('a key change of another scheme', W.send(alice, 'epoch', Object.assign(W.epoch({ reason: 'create', dids: [did(alice)] }), { suite: 'other' })), 'scheme');
  await refuses('a key change that says history is shared in a constellation that does not share it', W.send(alice, 'epoch', W.epoch({ reason: 'create', dids: [did(alice)], history: true })), 'read the past');
  await refuses('a key change that is not an object', W.send(alice, 'epoch', 'x'), 'no body');
  ok('nothing was recorded by all those refusals', W.state.seq === 1 && W.state.epoch.n === 0);
  const e1 = W.epoch({ reason: 'create', dids: [did(alice)] });
  r = await W.send(alice, 'epoch', e1);
  ok('the owner makes the first key, sealed to the one person who is in', r.ok === true && W.state.epoch.n === 1 && W.state.epoch.id === (await st.helloHash(W.entries[W.entries.length - 1].msg.hello)), JSON.stringify(r.error));
  await refuses('the same key change sent again (it names no epoch before it and is numbered 1 again)', W.send(alice, 'epoch', e1), 'number it should');
  await refuses('a first key a second time', W.send(alice, 'epoch', W.epoch({ reason: 'create', dids: [did(alice)], epoch: 1, prev: null })), 'number');

  // ================================================================ posting under a key
  r = await W.send(alice, 'post', { kind: 'sealed', sealed: sealedBody(1) });
  ok('a sealed post under the current key is taken in and kept as it came', r.ok === true && W.state.posts.length === 1 && W.state.posts[0].sealed.epoch === 1 && W.state.posts[0].text === undefined);
  await refuses('a sealed post under a key that is not the current one', W.send(alice, 'post', { kind: 'sealed', sealed: sealedBody(2) }), 'another key');
  await refuses('a plain post still refused once there is a key', W.send(alice, 'post', { kind: 'text', text: 'hi' }), 'not a post');
  await refuses('a post of kind "sealed" with text beside it', W.send(alice, 'post', { kind: 'sealed', sealed: sealedBody(1), text: 'hi' }), 'not a post');
  await refuses('a post of kind "sealed" that holds no sealed body', W.send(alice, 'post', { kind: 'sealed' }), 'not a post');
  await refuses('a sealed post whose body is not well formed', W.send(alice, 'post', { kind: 'sealed', sealed: Object.assign(sealedBody(1), { salt: 'AA' }) }), 'not a post');
  await refuses('a sealed post one byte larger than a post may be', W.send(alice, 'post', { kind: 'sealed', sealed: sealedBody(1, cl.MAX_TEXT * 4 + 17) }), 'not a post');
  ok('a sealed post of the largest size is taken in', (await W.send(alice, 'post', { kind: 'sealed', sealed: sealedBody(1, cl.MAX_TEXT * 4 + 16) })).ok === true);

  // ================================================================ somebody joins: a key must be made before anybody posts again
  r = await W.send(bob, 'member-join', {});
  ok('somebody joins, and is noted as waiting for the key', r.ok && W.state.epochPending.join() === did(bob) && W.state.epochFresh === false);
  await refuses('a sealed post while somebody waits for the key', W.send(alice, 'post', { kind: 'sealed', sealed: sealedBody(1) }), 'not been renewed');
  await refuses('the new member cannot post either', W.send(bob, 'post', { kind: 'sealed', sealed: sealedBody(1) }), 'not been renewed');
  await refuses('a key change for the new member that also gives it to the owner (an add is for the people added only)', W.send(alice, 'epoch', W.epoch({ reason: 'add', dids: [did(alice), did(bob)] })), 'exactly the people added');
  await refuses('a key change for the new member that gives it to somebody else', W.send(alice, 'epoch', W.epoch({ reason: 'add', dids: [did(carol)] })), 'exactly the people added');
  await refuses('a key change for the new member sealed to a different number of people from those added', W.send(alice, 'epoch', W.epoch({ reason: 'add', dids: [did(bob), fakeDid(2)] })), 'exactly the people added');
  await refuses('a key change that has the right number but names another key change before it', W.send(alice, 'epoch', W.epoch({ reason: 'add', dids: [did(bob)], prev: 'A'.repeat(43) })), 'does not follow the epoch it should');
  await refuses('a key change of a plain member of the constellation', W.send(bob, 'epoch', W.epoch({ reason: 'add', dids: [did(bob)] })), 'owner or an admin');
  r = await W.send(alice, 'epoch', W.epoch({ reason: 'add', dids: [did(bob)] }));
  ok('the owner gives the next key to the new member alone', r.ok && W.state.epoch.n === 2 && W.state.epochPending.length === 0);
  r = await W.send(bob, 'post', { kind: 'sealed', sealed: sealedBody(2) });
  ok('and the new member posts under it', r.ok === true);
  await refuses('a post under the old key is refused now', W.send(alice, 'post', { kind: 'sealed', sealed: sealedBody(1) }), 'another key');
  await refuses('an add when nobody is waiting', W.send(alice, 'epoch', W.epoch({ reason: 'add', dids: [did(bob)] })), 'exactly the people added');

  // an admin and a person added by name
  r = await W.send(alice, 'member-add', { did: did(carol), role: 'admin' });
  ok('somebody added by the owner is waiting too', r.ok && W.state.epochPending.join() === did(carol));
  r = await W.send(alice, 'epoch', W.epoch({ reason: 'add', dids: [did(carol)] }));
  ok('the key goes to them (epoch 3)', r.ok && W.state.epoch.n === 3);

  // ================================================================ somebody leaves: a FRESH key for everybody who is in
  r = await W.send(carol, 'member-remove', { did: did(bob) });
  ok('an admin removes a member, and the key is now owed afresh', r.ok && W.state.epochFresh === true);
  await refuses('a sealed post after a removal, until a new key exists', W.send(alice, 'post', { kind: 'sealed', sealed: sealedBody(3) }), 'not been renewed');
  r = await W.send(alice, 'member-add', { did: did(dave) });
  ok('somebody is added in the same stretch', r.ok && W.state.epochPending.join() === did(dave));
  await refuses('an add after somebody left (the next key must not be stepped on from the one the one who left holds)', W.send(alice, 'epoch', W.epoch({ reason: 'add', dids: [did(dave)] })), 'must be made fresh');
  await refuses('a fresh key that still gives the key to the one who left', W.send(alice, 'epoch', W.epoch({ reason: 'remove', dids: [did(alice), did(bob), did(carol), did(dave)] })), 'everybody who is in');
  await refuses('a fresh key that leaves somebody out', W.send(alice, 'epoch', W.epoch({ reason: 'remove', dids: [did(alice), did(carol)] })), 'everybody who is in');
  await refuses('a fresh key with a person listed twice', W.send(alice, 'epoch', (() => { const b = W.epoch({ reason: 'remove', dids: [did(alice), did(carol), did(dave)] }); b.seals[1] = clone(b.seals[0]); return b; })()), 'in order');
  r = await W.send(carol, 'epoch', W.epoch({ reason: 'remove', dids: [did(alice), did(carol), did(dave)] }));
  ok('an admin, not only the owner, makes the fresh key, for everybody who is in (epoch 4)', r.ok && W.state.epoch.n === 4 && W.state.epochFresh === false && W.state.epochPending.length === 0, JSON.stringify(r.error));
  r = await W.send(dave, 'post', { kind: 'sealed', sealed: sealedBody(4) });
  ok('and posting goes on under it', r.ok === true);
  r = await W.send(dave, 'member-remove', { did: did(dave) });
  ok('somebody leaving of their own accord also owes a fresh key', r.ok && W.state.epochFresh === true);
  r = await W.send(alice, 'epoch', W.epoch({ reason: 'rekey', dids: [did(alice), did(carol)] }));
  ok('a fresh key can also be made with the reason "rekey"', r.ok && W.state.epoch.n === 5 && W.state.epochFresh === false);
  r = await W.send(alice, 'epoch', W.epoch({ reason: 'rekey', dids: [did(alice), did(carol)] }));
  ok('and at any time, when nobody has come or gone', r.ok && W.state.epoch.n === 6);
  r = await W.send(alice, 'member-add', { did: did(erin) });
  r = await W.send(alice, 'member-remove', { did: did(erin) });
  ok('somebody added and removed before the key was made is neither waiting nor sealed to', r.ok && W.state.epochPending.length === 0 && W.state.epochFresh === true);
  await refuses('a key change with an unknown "reason" is refused', W.send(alice, 'epoch', W.epoch({ reason: 'merge', dids: [did(alice), did(carol)] })), 'why it was made');

  // ================================================================ a private constellation whose new members read the past
  const H2 = world('memories', { join: 'invite', sealed: true, history: true });
  r = await H2.start();
  ok('a constellation can be private and share its past with new members', r.ok && H2.state.policy.history === true);
  await refuses('its first key must say so', H2.send(alice, 'epoch', H2.epoch({ reason: 'create', dids: [did(alice)], history: false })), 'read the past');
  r = await H2.send(alice, 'epoch', H2.epoch({ reason: 'create', dids: [did(alice)] }));
  ok('its first key says so and needs no link to an earlier one', r.ok && H2.state.epoch.n === 1);
  await H2.send(alice, 'member-add', { did: did(bob) });
  await H2.send(alice, 'member-add', { did: did(carol) });
  await refuses('with two people waiting, a key change that gives the key to only one of them', H2.send(alice, 'epoch', H2.epoch({ reason: 'add', dids: [did(bob)] })), 'exactly the people added');
  await refuses('a later key without the link to the key before it', H2.send(alice, 'epoch', (() => { const b = H2.epoch({ reason: 'add', dids: [did(bob), did(carol)] }); delete b.chain; return b; })()), 'link');
  r = await H2.send(alice, 'epoch', H2.epoch({ reason: 'add', dids: [did(bob), did(carol)] }));
  ok('a later key with the link, given to both of the people waiting, is taken in', r.ok && H2.state.epoch.n === 2 && H2.state.epochPending.length === 0);
  await refuses('a plain constellation\'s key change (no link) cannot be passed off here', H2.send(alice, 'epoch', H2.epoch({ reason: 'rekey', dids: [did(alice), did(bob), did(carol)], history: false })), 'read the past');

  // ================================================================ how many people a private constellation holds
  {
    const C = world('crowd', { join: 'open', sealed: true });
    await C.start();
    for (let i = 1; i < ke.MAX_SEALS - 1; i++) C.state.members[fakeDid(i)] = { role: 'member', seq: 1 };         // the host's own bookkeeping, filled in directly: 99 in with the owner... see below
    ok('(set-up) the constellation holds ' + C.members().length + ' people', C.members().length === ke.MAX_SEALS - 1);
    r = await C.send(bob, 'member-join', {});
    ok('the person who makes it ' + ke.MAX_SEALS + ' is taken in', r.ok && C.members().length === ke.MAX_SEALS);
    await refuses('the next person is refused', C.send(carol, 'member-join', {}), 'as many people as it may');
    await refuses('so is somebody added by name', C.send(alice, 'member-add', { did: did(dave) }), 'as many people as it may');
    r = await C.send(alice, 'epoch', epochBody({ space: C.state.cx, epoch: 1, prev: null, reason: 'create', dids: C.members() }));
    ok('a first key for all ' + ke.MAX_SEALS + ' is taken in', r.ok && C.state.epoch.n === 1, JSON.stringify(r.error));
    await C.send(alice, 'member-remove', { did: did(bob) });
    r = await C.send(carol, 'member-join', {});
    ok('after somebody leaves there is room again', r.ok && C.members().length === ke.MAX_SEALS);
  }

  // ================================================================ a reader who was not there ends in the same place and disputes nothing
  {
    const book = new LogBook(), ctx = { host: HOST, hostKeyZ32: hostKey.publicZ32, pin: (d, l) => book.offer(d, l) };
    const full = await cl.replay(W.entries, W.bundles, ctx);
    ok('a remote host replays the whole private log with nothing disputed', full.ok === true && full.entries === W.entries.length && full.disputed.length === 0, JSON.stringify(full.error || full.disputed));
    ok('...and ends with exactly the home host\'s state, key fields included', full.ok && kd.canonicalJson(full.state) === kd.canonicalJson(W.state));
    const h2 = await cl.replay(H2.entries, H2.bundles, { host: HOST, hostKeyZ32: hostKey.publicZ32, pin: (d, l) => new LogBook().offer(d, l) });
    ok('the same for the one that shares its past', h2.ok && h2.disputed.length === 0 && kd.canonicalJson(h2.state) === kd.canonicalJson(H2.state));
    { // the home host signs a receipt for a key change that breaks the rules (here: a post under a key that is gone): a reader disputes it
      const bad = await (async () => {
        const s = await I.statement(alice.id, alice.cert, { purpose: cl.EVENT_PURPOSE, aud: AUD, cx: W.state.cx, type: 'post', body: { kind: 'sealed', sealed: sealedBody(2) } }, { time: W.clock + SEC });
        const id = await st.helloHash(s.msg.hello);
        const rc = { v: 1, type: 'receipt', host: HOST, cx: W.state.cx, seq: W.state.seq + 1, prev: W.state.head, event: id, receivedAt: new Date(W.clock + SEC).toISOString() };
        return { entry: { receipt: rc, rsig: await hk.signHost(hostKey.privateKey, cl.RECEIPT_PURPOSE, rc), msg: s.msg }, bundle: s.bundle };
      })();
      const x = await cl.verifyEntry(full.state, bad.entry, Object.assign({}, W.bundles, { [bad.entry.msg.hello.bundle]: bad.bundle }), ctx);
      ok('a signed receipt does not make a sealed post under the wrong key count: the reader disputes it and the chain goes on', x.ok && x.applied === false && /another key|not been renewed/.test(x.error) && x.state.seq === W.state.seq + 1 && x.state.posts.length === full.state.posts.length, JSON.stringify(x.error));
    }
    { const e = clone(W.entries); const at = e.findIndex((x) => x.msg.hello.type === 'epoch'); e[at].msg.hello.body.seals[0].key = kd.b64u(rnd(48));
      const x = await cl.replay(e, W.bundles, { host: HOST, hostKeyZ32: hostKey.publicZ32, pin: (d, l) => new LogBook().offer(d, l) });
      ok('a key change altered after the host took it in is refused by a reader', x.ok === false && x.at === at + 1 && /different event/.test(x.error), JSON.stringify(x)); }
  }

  // ================================================================ a real host: 100 people, one key change for all of them
  fs.mkdirSync(path.join(__dirname, '..', 'scratch'), { recursive: true });
  const root = fs.mkdtempSync(path.join(__dirname, '..', 'scratch', 'epoch-'));
  let clock = Date.now();
  const Hs = await start({ dataDir: path.join(root, 'a'), dev: true, now: () => clock });
  try {
    const A = Hs.origin;
    const post = async (p, body) => { const x = await fetch(Hs.url + p, { method: 'POST', body: JSON.stringify(body) }); const t = await x.text(); let j = null; try { j = JSON.parse(t); } catch (e) { /* not JSON */ } return { status: x.status, json: j, text: t }; };
    const get = async (p) => { const x = await fetch(Hs.url + p); const t = await x.text(); return { status: x.status, json: JSON.parse(t), bytes: Buffer.byteLength(t) }; };
    const person = async () => { const id = await I.makeIdentity({ time: clock - 2 * HOUR }); return { id, cert: await I.signInCert(id, { aud: A, now: clock - MIN }) }; };
    const ev = (who, cxId, type, body) => I.statement(who.id, who.cert, { purpose: cl.EVENT_PURPOSE, aud: A, cx: cxId, type, body }, { time: clock });
    const owner = await person();
    r = await post('/c/crowd/events', await ev(owner, null, 'genesis', { name: 'crowd', host: Hs.host, policy: { join: 'open', sealed: true } }));
    ok('a private constellation is started over HTTP', r.status === 200 && r.json.seq === 1, r.text.slice(0, 160));
    const cxId = r.json.cx, dids = [owner.id.did];
    const t0 = Date.now();
    for (let i = 1; i < ke.MAX_SEALS; i++) {
      const p = await person(); clock += 10;
      const j = await post('/c/crowd/events', await ev(p, cxId, 'member-join', {}));
      if (j.status !== 200) { ok('person ' + i + ' joins', false, j.text.slice(0, 160)); break; }
      dids.push(p.id.did);
    }
    ok(ke.MAX_SEALS + ' people are in (' + (Date.now() - t0) + ' ms to bring them in one at a time)', dids.length === ke.MAX_SEALS);
    const extra = await person();
    r = await post('/c/crowd/events', await ev(extra, cxId, 'member-join', {}));
    ok('the next person is refused by the host with a plain sentence', r.status === 422 && /as many people as it may/.test(r.json.error), r.text.slice(0, 160));
    const big = epochBody({ space: cxId, epoch: 1, prev: null, reason: 'create', dids });
    const msg = await ev(owner, cxId, 'epoch', big), sent = JSON.stringify(msg);
    clock += 10;
    const t1 = Date.now();
    r = await post('/c/crowd/events', msg);
    ok('one key change for all ' + ke.MAX_SEALS + ' people goes through the real route (' + sent.length + ' bytes of request, limit ' + 512 * 1024 + ')', r.status === 200 && r.json.seq === ke.MAX_SEALS + 1, r.text.slice(0, 200));
    console.log('     measured (one machine, one run): the request body is ' + sent.length + ' bytes (' + (sent.length / 1024).toFixed(1) + ' KiB of the 512 KiB the host takes), taken in and signed in ' + (Date.now() - t1) + ' ms');
    ok('the request is well under the limit, with room for a longer proof from the author', sent.length < 512 * 1024 / 2, String(sent.length));
    r = await post('/c/crowd/events', await ev(owner, cxId, 'post', { kind: 'sealed', sealed: sealedBody(1) }));
    ok('and a sealed post then goes through', r.status === 200, r.text.slice(0, 160));
    // what a mirror would fetch: the log page holding the big entry
    const page = await get('/c/crowd/log?after=' + ke.MAX_SEALS + '&limit=200');
    console.log('     measured: the page of the log holding that one key change (and the post after it) is ' + page.bytes + ' bytes; a mirror takes at most 16 MiB of a page of up to 200 entries, so at most ' + Math.floor(16 * 1024 * 1024 / JSON.stringify(page.json.entries[0]).length) + ' entries of this size (' + JSON.stringify(page.json.entries[0]).length + ' bytes each, without the proofs of the authors) fit in one page; NOT run against a real pull');
    ok('the log page holds the key change as it was sent, and a reader replays the whole log from it', page.json.entries.length === 2 && page.json.entries[0].msg.hello.type === 'epoch' && kd.canonicalJson(page.json.entries[0].msg.hello.body) === kd.canonicalJson(big));
    const all = await get('/c/crowd/log?after=0&limit=200'), book = new LogBook();
    const rp = await cl.replay(all.json.entries, all.json.bundles, { host: Hs.host, hostKeyZ32: all.json.hostKey.key, pin: (d, l) => book.offer(d, l) });
    ok('a reader replays the whole log of ' + all.json.entries.length + ' entries with nothing disputed (the page is ' + all.bytes + ' bytes)', rp.ok && rp.disputed.length === 0 && rp.state.epoch.n === 1 && rp.state.members && Object.keys(rp.state.members).length === ke.MAX_SEALS, JSON.stringify(rp.error || rp.disputed).slice(0, 200));
  } finally { await Hs.close(); fs.rmSync(root, { recursive: true, force: true }); }

  done('epoch');
})().catch((e) => { console.error(e); process.exitCode = 1; });
