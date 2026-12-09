'use strict';
// Sealed (private) constellations: the host's rules for the `epoch` event (a KEY CHANGE) and for sealed posts. The host never opens a key, so the sealed
// copies here are RANDOM BYTES of the right sizes: what is checked is what a host can check, namely the shape of a key change (the vendored keo-epoch.js),
// that the people it names are the people this host knows are in (or, for an add, the people added since the last key), that the copies it is handed are the
// ones the event commits to (a count, a hash of who, and a Merkle root), which key change follows which, and when a sealed post may be taken in. Whether the
// sealed bytes are really keys, and whether the right people can open them, is tested in the extension repository (tests/keo-epoch-test.js), not here; the
// tree is checked there against RFC 6962 and published vectors, and is used here through the same library.
// A key change is an event holding a COMMITMENT; the copies travel beside it in the same request, and a member fetches their own copy and its path from the home
// host. Part 1 judges events directly (clog.submit, clog.replay); part 2 is a real host on a loopback port with a constellation of 300 people.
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
const enc = new TextEncoder();
const Z = 'ybndrfg8ejkmcpqxot1uwisza345h769';
const fakeDid = (i) => 'did:keo:' + Array.from({ length: 52 }, (_, k) => Z[(i * 7 + k * 3) % 32]).join('') + ':' + String(i).padStart(43, 'A');

// the hash of who and the root of the copies, made here from the library's own tree (RFC 6962, checked in the extension repository) WITHOUT its input checks,
// so that a test can commit to copies the host must refuse
const rawMembersHash = async (tos) => kd.b64u(await kd.sha256(enc.encode('keo/epoch/members/v1\u0000' + kd.canonicalJson(tos))));
const rawRoot = async (copies) => kd.b64u(await ke._tree.root(await Promise.all(copies.map((c) => ke._tree.leaf(enc.encode(kd.canonicalJson({ to: c.to, ver: c.ver, kem: c.kem, key: c.key })))))));
// A key change as a host sees one: the event's body (a commitment) and the copies that go beside it. The sealed bytes are random; everything else is as the
// library makes it. `rebuild` redoes the count, the hash and the root after a test has changed the copies, so that the commitment still matches them.
const keyChange = async (o) => {
  const copies = o.dids.slice().sort().map((to) => ({ to, ver: 1, kem: kd.b64u(rnd(1120)), key: kd.b64u(rnd(48)) }));
  const body = { v: 1, suite: ke.SEAL_SUITE, space: o.space, epoch: o.epoch, prev: o.prev === undefined ? null : o.prev, reason: o.reason, history: !!o.history, members: null, root: null };
  if (body.history && body.epoch > 1) body.chain = kd.b64u(rnd(48));
  const fx = { body, copies, rebuild: async () => { body.members = { count: fx.copies.length, hash: await rawMembersHash(fx.copies.map((c) => c.to)) }; body.root = await rawRoot(fx.copies); } };
  await fx.rebuild();
  return fx;
};
const sealedBody = (epoch, n) => ({ v: 1, suite: ke.BODY_SUITE, epoch, salt: kd.b64u(rnd(16)), ct: kd.b64u(rnd(n || 40)) });

(async () => {
  const hostKey = await hk.generateHostKey();
  const people = {};
  for (const n of ['alice', 'bob', 'carol', 'dave', 'erin']) {
    const id = await I.makeIdentity({ time: T0 - 2 * HOUR, mailKey: true });   // a new identity carries its first mail key: joining a private constellation asks for one
    people[n] = { id, cert: await I.signInCert(id, { aud: AUD, now: T0 - 5 * MIN }) };
  }
  const { alice, bob, carol, dave, erin } = people;
  const keyless = { id: await I.makeIdentity({ time: T0 - 2 * HOUR }) }; keyless.cert = await I.signInCert(keyless.id, { aud: AUD, now: T0 - 5 * MIN });   // no mail key
  const did = (p) => p.id.did;

  // one constellation, its own state and clock, on the home host's side
  const world = (name, policy) => {
    const w = { state: cl.emptyState(HOST), entries: [], bundles: {}, clock: T0 };
    const book = new LogBook(), pin = (d, l) => book.offer(d, l);
    w.send = async (who, type, body, o) => {
      o = o || {}; w.clock += SEC;
      const s = await I.statement(who.id, who.cert, { purpose: cl.EVENT_PURPOSE, aud: AUD, cx: o.cx === undefined ? w.state.cx : o.cx, type, body }, { time: w.clock });
      const r = await cl.submit(w.state, s.msg, s.bundle, { host: HOST, hostKey, pin, now: w.clock, copies: o.copies });
      if (r.ok) { w.state = r.state; w.entries.push(r.entry); w.bundles[s.msg.hello.bundle] = s.bundle; }
      return r;
    };
    w.start = () => w.send(alice, 'genesis', { name, host: HOST, policy }, { cx: null });
    // a key change for this space, the next one, unless fields are overridden; `tweak(fx)` may change the body and the copies before they are sent
    w.make = (o) => keyChange(Object.assign({ space: w.state.cx, epoch: w.state.epoch.n + 1, prev: w.state.epoch.id, history: !!w.state.policy.history }, o));
    w.key = async (who, o, tweak) => { const fx = await w.make(o); if (tweak) await tweak(fx); return w.send(who, 'epoch', fx.body, { copies: fx.copies }); };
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
  await refuses('a key change in a constellation that is not private', (async () => { const P = world('plain3', { join: 'open' }); await P.start(); const fx = await keyChange({ space: P.state.cx, epoch: 1, prev: null, reason: 'create', dids: [did(alice)] }); return P.send(alice, 'epoch', fx.body, { copies: fx.copies }); })(), 'not private');

  // ================================================================ no key yet: nothing may be posted
  await refuses('a sealed post before any key exists', W.send(alice, 'post', { kind: 'sealed', sealed: sealedBody(1) }), 'no key yet');
  await refuses('a plain-text post in a private constellation', W.send(alice, 'post', { kind: 'text', text: 'hello' }), 'not a post');
  await refuses('a postcard in the clear in a private constellation', W.send(alice, 'post', { kind: 'card', card: { v: 1, kind: 'postcard', title: '', doc: { type: 'doc', content: [{ type: 'paragraph', content: [{ type: 'text', text: 'hello' }] }] } } }), 'not a post');

  // ================================================================ the first key
  await refuses('only an owner or an admin may change the key (a person who is not in)', W.key(bob, { reason: 'create', dids: [did(alice)] }), 'owner or an admin');
  await refuses('a first key that leaves the owner out (it names somebody else)', W.key(alice, { reason: 'create', dids: [fakeDid(1)] }), 'everybody who is in');
  await refuses('a first key for somebody who is not in as well', W.key(alice, { reason: 'create', dids: [did(alice), did(bob)] }), 'everybody who is in');
  await refuses('a key change for another space', W.key(alice, { reason: 'create', dids: [did(alice)], space: 'cx-other' }), 'another group');
  await refuses('a key change with the wrong number', W.key(alice, { reason: 'create', dids: [did(alice)], epoch: 2, prev: 'A'.repeat(43) }), 'number');
  await refuses('a first key that names a key before it', W.key(alice, { reason: 'create', dids: [did(alice)], prev: 'A'.repeat(43) }), 'epoch before it');
  await refuses('a first key made as an "add"', W.key(alice, { reason: 'add', dids: [did(alice)] }), 'reason');
  await refuses('a key change with a copy of the wrong size', W.key(alice, { reason: 'create', dids: [did(alice)] }, async (fx) => { fx.copies[0].kem = kd.b64u(rnd(1119)); await fx.rebuild(); }), 'wrong size');
  await refuses('a key change with a member it should not have', W.key(alice, { reason: 'create', dids: [did(alice)] }, (fx) => { fx.body.extra = 1; }), 'members');
  await refuses('a key change of another scheme', W.key(alice, { reason: 'create', dids: [did(alice)] }, (fx) => { fx.body.suite = 'other'; }), 'scheme');
  await refuses('a key change that says history is shared in a constellation that does not share it', W.key(alice, { reason: 'create', dids: [did(alice)], history: true }), 'read the past');
  await refuses('a key change that is not an object', W.send(alice, 'epoch', 'x'), 'no body');
  await refuses('a key change with the list of copies still in it (the old form)', W.key(alice, { reason: 'create', dids: [did(alice)] }, (fx) => { fx.body.seals = fx.copies; }), 'members');
  await refuses('a key change sent with no copies', (async () => { const fx = await W.make({ reason: 'create', dids: [did(alice)] }); return W.send(alice, 'epoch', fx.body); })(), 'not valid');
  await refuses('a key change whose copies are not the ones it commits to (one altered after the root was made)', W.key(alice, { reason: 'create', dids: [did(alice)] }, (fx) => { fx.copies[0].key = kd.b64u(rnd(48)); }), 'not valid');
  await refuses('a key change whose root is not the root of its copies', W.key(alice, { reason: 'create', dids: [did(alice)] }, (fx) => { fx.body.root = kd.b64u(rnd(32)); }), 'not valid');
  await refuses('a key change sent with the copies of another key change', (async () => { const fx = await W.make({ reason: 'create', dids: [did(alice)] }), other = await W.make({ reason: 'create', dids: [did(alice)] }); return W.send(alice, 'epoch', fx.body, { copies: other.copies }); })(), 'not valid');
  await refuses('a key change with a count that is not the number of copies', W.key(alice, { reason: 'create', dids: [did(alice)] }, (fx) => { fx.body.members.count = 2; }), 'everybody who is in');
  await refuses('a key change that names another list of people (the hash)', W.key(alice, { reason: 'create', dids: [did(alice)] }, async (fx) => { fx.body.members.hash = await rawMembersHash([fakeDid(5)]); }), 'everybody who is in');
  ok('nothing was recorded by all those refusals', W.state.seq === 1 && W.state.epoch.n === 0);
  const fx1 = await W.make({ reason: 'create', dids: [did(alice)] });
  r = await W.send(alice, 'epoch', fx1.body, { copies: fx1.copies });
  ok('the owner makes the first key, for the one person who is in', r.ok === true && W.state.epoch.n === 1 && W.state.epoch.id === (await st.helloHash(W.entries[W.entries.length - 1].msg.hello)), JSON.stringify(r.error));
  ok('the log entry holds the commitment and not the copies or the people', !JSON.stringify(W.entries[W.entries.length - 1]).includes('"kem"') && !JSON.stringify(W.entries[W.entries.length - 1].msg.hello.body).includes(did(alice)));
  await refuses('a post sent with copies (copies go with a key change only)', W.send(alice, 'post', { kind: 'sealed', sealed: sealedBody(1) }, { copies: fx1.copies }), 'key change only');
  await refuses('the same key change sent again (it names no epoch before it and is numbered 1 again)', W.send(alice, 'epoch', fx1.body, { copies: fx1.copies }), 'number it should');
  await refuses('a first key a second time', W.key(alice, { reason: 'create', dids: [did(alice)], epoch: 1, prev: null }), 'number');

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
  await refuses('somebody with no mail key joining a private constellation (the key would never reach them, and every key change owed to them would stall)', W.send(keyless, 'member-join', {}), 'mail key');
  ok('...and is left out: not in, and not waiting for a key', !W.state.members[did(keyless)] && W.state.epochPending.length === 0);
  r = await W.send(bob, 'member-join', {});
  ok('somebody joins, and is noted as waiting for the key', r.ok && W.state.epochPending.join() === did(bob) && W.state.epochFresh === false);
  await refuses('a sealed post while somebody waits for the key', W.send(alice, 'post', { kind: 'sealed', sealed: sealedBody(1) }), 'not been renewed');
  await refuses('the new member cannot post either', W.send(bob, 'post', { kind: 'sealed', sealed: sealedBody(1) }), 'not been renewed');
  await refuses('a key change for the new member that also names the owner (an add is for the people added only)', W.key(alice, { reason: 'add', dids: [did(alice), did(bob)] }), 'exactly the people added');
  await refuses('a key change for the new member that names somebody else', W.key(alice, { reason: 'add', dids: [did(carol)] }), 'exactly the people added');
  await refuses('a key change for the new member sealed for a different number of people from those added', W.key(alice, { reason: 'add', dids: [did(bob), fakeDid(2)] }), 'exactly the people added');
  await refuses('a key change that has the right number but names another key change before it', W.key(alice, { reason: 'add', dids: [did(bob)], prev: 'A'.repeat(43) }), 'does not follow the epoch it should');
  await refuses('a key change of a plain member of the constellation', W.key(bob, { reason: 'add', dids: [did(bob)] }), 'owner or an admin');
  r = await W.key(alice, { reason: 'add', dids: [did(bob)] });
  ok('the owner gives the next key to the new member alone', r.ok && W.state.epoch.n === 2 && W.state.epochPending.length === 0);
  r = await W.send(bob, 'post', { kind: 'sealed', sealed: sealedBody(2) });
  ok('and the new member posts under it', r.ok === true);
  await refuses('a post under the old key is refused now', W.send(alice, 'post', { kind: 'sealed', sealed: sealedBody(1) }), 'another key');
  await refuses('an add when nobody is waiting', W.key(alice, { reason: 'add', dids: [did(bob)] }), 'exactly the people added');

  // an admin and a person added by name
  r = await W.send(alice, 'member-add', { did: did(carol), role: 'admin' });
  ok('somebody added by the owner is waiting too', r.ok && W.state.epochPending.join() === did(carol));
  r = await W.key(alice, { reason: 'add', dids: [did(carol)] });
  ok('the key goes to them (epoch 3)', r.ok && W.state.epoch.n === 3);

  // ================================================================ somebody leaves: a FRESH key for everybody who is in
  r = await W.send(carol, 'member-remove', { did: did(bob) });
  ok('an admin removes a member, and the key is now owed afresh', r.ok && W.state.epochFresh === true);
  await refuses('a sealed post after a removal, until a new key exists', W.send(alice, 'post', { kind: 'sealed', sealed: sealedBody(3) }), 'not been renewed');
  r = await W.send(alice, 'member-add', { did: did(dave) });
  ok('somebody is added in the same stretch', r.ok && W.state.epochPending.join() === did(dave));
  await refuses('an add after somebody left (the next key must not be stepped on from the one the one who left holds)', W.key(alice, { reason: 'add', dids: [did(dave)] }), 'must be made fresh');
  await refuses('a fresh key that still names the one who left', W.key(alice, { reason: 'remove', dids: [did(alice), did(bob), did(carol), did(dave)] }), 'everybody who is in');
  await refuses('a fresh key that leaves somebody out', W.key(alice, { reason: 'remove', dids: [did(alice), did(carol)] }), 'everybody who is in');
  await refuses('a fresh key whose commitment names a person twice (the people are not the ones who are in)', W.key(alice, { reason: 'remove', dids: [did(alice), did(carol), did(dave)] }, async (fx) => { fx.copies[1] = clone(fx.copies[0]); await fx.rebuild(); }), 'everybody who is in');
  await refuses('a fresh key whose commitment lists the people out of order (the same)', W.key(alice, { reason: 'remove', dids: [did(alice), did(carol), did(dave)] }, async (fx) => { fx.copies.reverse(); await fx.rebuild(); }), 'everybody who is in');
  await refuses('a fresh key with the right commitment whose copies name a person twice', W.key(alice, { reason: 'remove', dids: [did(alice), did(carol), did(dave)] }, (fx) => { fx.copies[1] = clone(fx.copies[0]); }), 'in order');
  await refuses('a fresh key with the right commitment whose copies are not in order', W.key(alice, { reason: 'remove', dids: [did(alice), did(carol), did(dave)] }, (fx) => { fx.copies.reverse(); }), 'in order');
  r = await W.key(carol, { reason: 'remove', dids: [did(alice), did(carol), did(dave)] });
  ok('an admin, not only the owner, makes the fresh key, for everybody who is in (epoch 4)', r.ok && W.state.epoch.n === 4 && W.state.epochFresh === false && W.state.epochPending.length === 0, JSON.stringify(r.error));
  r = await W.send(dave, 'post', { kind: 'sealed', sealed: sealedBody(4) });
  ok('and posting goes on under it', r.ok === true);
  r = await W.send(dave, 'member-remove', { did: did(dave) });
  ok('somebody leaving of their own accord also owes a fresh key', r.ok && W.state.epochFresh === true);
  r = await W.key(alice, { reason: 'rekey', dids: [did(alice), did(carol)] });
  ok('a fresh key can also be made with the reason "rekey"', r.ok && W.state.epoch.n === 5 && W.state.epochFresh === false);
  r = await W.key(alice, { reason: 'rekey', dids: [did(alice), did(carol)] });
  ok('and at any time, when nobody has come or gone', r.ok && W.state.epoch.n === 6);
  r = await W.send(alice, 'member-add', { did: did(erin) });
  r = await W.send(alice, 'member-remove', { did: did(erin) });
  ok('somebody added and removed before the key was made is neither waiting nor named', r.ok && W.state.epochPending.length === 0 && W.state.epochFresh === true);
  await refuses('a key change with an unknown "reason" is refused', W.key(alice, { reason: 'merge', dids: [did(alice), did(carol)] }), 'why it was made');

  // ================================================================ a host that holds no member list fails shut
  {
    // the home host keeps its members in a table and answers ctx.member; a key change for everybody also needs the whole list (ctx.memberList). A host that is
    // not given it must refuse, not guess.
    const L = world('lightweight', { join: 'open', sealed: true });
    await L.start();
    const light = clone(L.state); delete light.members; delete light.seen; delete light.posts; light.memberCount = 1;
    const fx = await L.make({ reason: 'create', dids: [did(alice)] }), s = await I.statement(alice.id, alice.cert, { purpose: cl.EVENT_PURPOSE, aud: AUD, cx: L.state.cx, type: 'epoch', body: fx.body }, { time: L.clock + SEC });
    const book = new LogBook(), base = { host: HOST, pin: (d, l) => book.offer(d, l), member: (d) => L.state.members[d], knows: () => false };
    const without = await cl.judge(light, s.msg, s.bundle, L.clock + SEC, base);
    ok('a light state with no member list refuses a key change for everybody, and says why', without.ok === false && /cannot list who is in/.test(without.error), JSON.stringify(without));
    const withList = await cl.judge(light, s.msg, s.bundle, L.clock + SEC, Object.assign({}, base, { memberList: () => [did(alice)] }));
    ok('and takes it when it is given the list', withList.ok === true, JSON.stringify(withList));
    const wrongList = await cl.judge(light, s.msg, s.bundle, L.clock + SEC, Object.assign({}, base, { memberList: () => [did(alice), did(bob)] }));
    ok('and refuses it when the list it is given is not the one the key change names', wrongList.ok === false && /everybody who is in/.test(wrongList.error), JSON.stringify(wrongList));
  }

  // ================================================================ a private constellation whose new members read the past
  const H2 = world('memories', { join: 'invite', sealed: true, history: true });
  r = await H2.start();
  ok('a constellation can be private and share its past with new members', r.ok && H2.state.policy.history === true);
  await refuses('its first key must say so', H2.key(alice, { reason: 'create', dids: [did(alice)], history: false }), 'read the past');
  r = await H2.key(alice, { reason: 'create', dids: [did(alice)] });
  ok('its first key says so and needs no link to an earlier one', r.ok && H2.state.epoch.n === 1);
  await H2.send(alice, 'member-add', { did: did(bob) });
  await H2.send(alice, 'member-add', { did: did(carol) });
  await refuses('with two people waiting, a key change for only one of them', H2.key(alice, { reason: 'add', dids: [did(bob)] }), 'exactly the people added');
  await refuses('a later key without the link to the key before it', H2.key(alice, { reason: 'add', dids: [did(bob), did(carol)] }, (fx) => { delete fx.body.chain; }), 'link');
  r = await H2.key(alice, { reason: 'add', dids: [did(bob), did(carol)] });
  ok('a later key with the link, for both of the people waiting, is taken in', r.ok && H2.state.epoch.n === 2 && H2.state.epochPending.length === 0);
  await refuses('a plain constellation\'s key change (no link) cannot be passed off here', H2.key(alice, { reason: 'rekey', dids: [did(alice), did(bob), did(carol)], history: false }), 'read the past');

  // ================================================================ how many people a private constellation holds
  {
    const C = world('crowd', { join: 'open', sealed: true });
    await C.start();
    for (let i = 1; i < ke.MAX_SEALS - 1; i++) C.state.members[fakeDid(i)] = { role: 'member', seq: 1 };         // the host's own bookkeeping, filled in directly: all but one place taken
    ok('(set-up) the constellation holds ' + C.members().length + ' people', C.members().length === ke.MAX_SEALS - 1);
    r = await C.send(bob, 'member-join', {});
    ok('the person who makes it ' + ke.MAX_SEALS + ' is taken in', r.ok && C.members().length === ke.MAX_SEALS);
    await refuses('the next person is refused', C.send(carol, 'member-join', {}), 'as many people as it may');
    await refuses('so is somebody added by name', C.send(alice, 'member-add', { did: did(dave) }), 'as many people as it may');
    r = await C.key(alice, { reason: 'create', dids: C.members() });
    ok('a first key for all ' + ke.MAX_SEALS + ' is taken in', r.ok && C.state.epoch.n === 1, JSON.stringify(r.error));
    await C.send(alice, 'member-remove', { did: did(bob) });
    r = await C.send(carol, 'member-join', {});
    ok('after somebody leaves there is room again', r.ok && C.members().length === ke.MAX_SEALS);
  }

  // ================================================================ a reader who was not there ends in the same place and disputes nothing
  {
    const book = new LogBook(), ctx = { host: HOST, hostKeyZ32: hostKey.publicZ32, pin: (d, l) => book.offer(d, l) };
    const full = await cl.replay(W.entries, W.bundles, ctx);
    ok('a remote host replays the whole private log (it never sees the copies) with nothing disputed', full.ok === true && full.entries === W.entries.length && full.disputed.length === 0, JSON.stringify(full.error || full.disputed));
    ok('...and ends with exactly the home host\'s state, key fields included', full.ok && kd.canonicalJson(full.state) === kd.canonicalJson(W.state));
    const h2 = await cl.replay(H2.entries, H2.bundles, { host: HOST, hostKeyZ32: hostKey.publicZ32, pin: (d, l) => new LogBook().offer(d, l) });
    ok('the same for the one that shares its past', h2.ok && h2.disputed.length === 0 && kd.canonicalJson(h2.state) === kd.canonicalJson(H2.state));
    const forgeEntry = async (type, body, who) => {
      const s = await I.statement(who.id, who.cert, { purpose: cl.EVENT_PURPOSE, aud: AUD, cx: W.state.cx, type, body }, { time: W.clock + SEC });
      const id = await st.helloHash(s.msg.hello);
      const rc = { v: 1, type: 'receipt', host: HOST, cx: W.state.cx, seq: W.state.seq + 1, prev: W.state.head, event: id, receivedAt: new Date(W.clock + SEC).toISOString() };
      return { entry: { receipt: rc, rsig: await hk.signHost(hostKey.privateKey, cl.RECEIPT_PURPOSE, rc), msg: s.msg }, bundle: s.bundle };
    };
    { // the home host signs a receipt for a post under a key that is gone: a reader disputes it and the chain goes on
      const bad = await forgeEntry('post', { kind: 'sealed', sealed: sealedBody(2) }, alice);
      const x = await cl.verifyEntry(full.state, bad.entry, Object.assign({}, W.bundles, { [bad.entry.msg.hello.bundle]: bad.bundle }), ctx);
      ok('a signed receipt does not make a sealed post under the wrong key count: the reader disputes it and the chain goes on', x.ok && x.applied === false && /another key|not been renewed/.test(x.error) && x.state.seq === W.state.seq + 1 && x.state.posts.length === full.state.posts.length, JSON.stringify(x.error));
    }
    { // the home host signs a receipt for a key change that names the wrong people: a reader, with no copies, still sees it
      const fx = await W.make({ reason: 'rekey', dids: [did(alice)] });
      const bad = await forgeEntry('epoch', fx.body, alice);
      const x = await cl.verifyEntry(full.state, bad.entry, Object.assign({}, W.bundles, { [bad.entry.msg.hello.bundle]: bad.bundle }), ctx);
      ok('a signed receipt does not make a key change for the wrong people count: a reader that holds no copies disputes it from the commitment alone', x.ok && x.applied === false && /everybody who is in/.test(x.error) && x.state.epoch.n === full.state.epoch.n, JSON.stringify(x.error));
    }
    { const e = clone(W.entries); const at = e.findIndex((x) => x.msg.hello.type === 'epoch'); e[at].msg.hello.body.root = kd.b64u(rnd(32));
      const x = await cl.replay(e, W.bundles, { host: HOST, hostKeyZ32: hostKey.publicZ32, pin: (d, l) => new LogBook().offer(d, l) });
      ok('a key change altered after the host took it in is refused by a reader', x.ok === false && x.at === at + 1 && /different event/.test(x.error), JSON.stringify(x)); }
  }

  // ================================================================ a real host: 300 people, one key change for all of them, and each one fetches their copy
  fs.mkdirSync(path.join(__dirname, '..', 'scratch'), { recursive: true });
  const root = fs.mkdtempSync(path.join(__dirname, '..', 'scratch', 'epoch-'));
  let clock = Date.now();
  let Hs = await start({ dataDir: path.join(root, 'a'), dev: true, now: () => clock });
  try {
    const A = Hs.origin;
    const post = async (p, body) => { const x = await fetch(Hs.url + p, { method: 'POST', body: JSON.stringify(body) }); const t = await x.text(); let j = null; try { j = JSON.parse(t); } catch (e) { /* not JSON */ } return { status: x.status, json: j, text: t }; };
    const get = async (p) => { const x = await fetch(Hs.url + p); const t = await x.text(); let j = null; try { j = JSON.parse(t); } catch (e) { /* not JSON */ } return { status: x.status, json: j, bytes: Buffer.byteLength(t) }; };
    const person = async (withKey) => { const id = await I.makeIdentity({ time: clock - 2 * HOUR, mailKey: withKey !== false }); return { id, cert: await I.signInCert(id, { aud: A, now: clock - MIN }) }; };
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
    const big = await keyChange({ space: cxId, epoch: 1, prev: null, reason: 'create', dids });
    const msg = await ev(owner, cxId, 'epoch', big.body), sent = JSON.stringify({ msg: msg.msg, bundle: msg.bundle, copies: big.copies });
    clock += 10;
    ok('before sending: the request for ' + ke.MAX_SEALS + ' people is ' + sent.length + ' bytes, under the host\'s limit of ' + 512 * 1024, sent.length < 512 * 1024, String(sent.length));
    const t1 = Date.now();
    r = await post('/c/crowd/events', { msg: msg.msg, bundle: msg.bundle, copies: big.copies });
    ok('one key change for all ' + ke.MAX_SEALS + ' people goes through the real route', r.status === 200 && r.json.seq === ke.MAX_SEALS + 1, r.text.slice(0, 200));
    console.log('     measured (one machine, one run): the request body is ' + sent.length + ' bytes (' + (sent.length / 1024).toFixed(1) + ' KiB of the 512 KiB the host takes; the copies are ' + JSON.stringify(big.copies).length + ' of them, the event ' + JSON.stringify(big.body).length + '), taken in, checked and signed in ' + (Date.now() - t1) + ' ms');
    r = await post('/c/crowd/events', await ev(owner, cxId, 'post', { kind: 'sealed', sealed: sealedBody(1) }));
    ok('and a sealed post then goes through', r.status === 200, r.text.slice(0, 160));
    // the log page: the key change is one small entry now
    const page = await get('/c/crowd/log?after=' + ke.MAX_SEALS + '&limit=200');
    const entryBytes = JSON.stringify(page.json.entries[0]).length;
    console.log('     measured: the log entry of that key change is ' + entryBytes + ' bytes (it was about 510,000 when it held the copies) and the page holding it and the post after it ' + page.bytes + ' bytes; a mirror takes 16 MiB of a page, so ' + Math.floor(16 * 1024 * 1024 / entryBytes) + ' entries of this size fit in one');
    ok('the log page holds the key change as a commitment, small, and with no copies', page.json.entries.length === 2 && page.json.entries[0].msg.hello.type === 'epoch' && entryBytes < 3000 && !JSON.stringify(page.json).includes('"kem"') && kd.canonicalJson(page.json.entries[0].msg.hello.body) === kd.canonicalJson(big.body));
    const pages = []; let after = 0, hostKeyZ32 = null;
    for (;;) { const g = await get('/c/crowd/log?after=' + after + '&limit=200'); pages.push(g); hostKeyZ32 = g.json.hostKey.key; if (g.json.entries.length < 200) break; after = g.json.entries[g.json.entries.length - 1].receipt.seq; }
    const allEntries = [].concat(...pages.map((g) => g.json.entries)), allBundles = Object.assign({}, ...pages.map((g) => g.json.bundles)), book = new LogBook();
    const rp = await cl.replay(allEntries, allBundles, { host: Hs.host, hostKeyZ32, pin: (d, l) => book.offer(d, l) });
    ok('a reader replays the whole log of ' + allEntries.length + ' entries in ' + pages.length + ' pages, with no copies, and nothing is disputed (' + pages.map((g) => g.bytes).join(' and ') + ' bytes)', rp.ok && rp.disputed.length === 0 && rp.state.epoch.n === 1 && rp.state.members && Object.keys(rp.state.members).length === ke.MAX_SEALS, JSON.stringify(rp.error || rp.disputed).slice(0, 200));

    // each person fetches their own copy: the first, one in the middle and the last, and every one of them leads to the root in the log
    const sorted = dids.slice().sort(), body = page.json.entries[0].msg.hello.body;
    const copyUrl = (d, n) => '/c/crowd/epoch/' + (n === undefined ? 1 : n) + '/copy/' + encodeURIComponent(d);
    const fetchOne = async (d) => { const t = Date.now(), g = await get(copyUrl(d)); g.ms = Date.now() - t; return g; };
    const viaRoot = async (dl) => { const rt = await ke._tree.rootFrom(await ke._tree.leaf(enc.encode(kd.canonicalJson({ to: dl.copy.to, ver: dl.copy.ver, kem: dl.copy.kem, key: dl.copy.key }))), dl.index, body.members.count, dl.path.map((x) => kd.unb64u(x))); return !!rt && kd.b64u(rt) === body.root; };
    for (const at of [0, 157, ke.MAX_SEALS - 1]) {
      const g = await fetchOne(sorted[at]);
      ok('the person at place ' + at + ' fetches their copy: it is the one that was sent, in their place, and its path leads to the root in the log (' + g.bytes + ' bytes, ' + g.ms + ' ms)', g.status === 200 && g.json.download.index === at && kd.canonicalJson(g.json.download.copy) === kd.canonicalJson(big.copies[at]) && await viaRoot(g.json.download));
    }
    let every = true; for (const d of sorted.filter((_, i) => i % 7 === 0)) { const g = await get(copyUrl(d)); if (g.status !== 200 || !(await viaRoot(g.json.download))) every = false; }
    ok('every seventh person (' + Math.ceil(ke.MAX_SEALS / 7) + ' of them) also gets a copy that leads to the root', every);
    ok('somebody who is not in gets no copy', (await get(copyUrl(fakeDid(4242)))).status === 404);
    ok('a key change that does not exist has none', (await get(copyUrl(sorted[0], 7))).status === 404);
    ok('a constellation that does not exist has none', (await get('/c/nothing-here/epoch/1/copy/' + encodeURIComponent(sorted[0]))).status === 404);
    ok('an address that is not a number of a key change is not served', (await get('/c/crowd/epoch/one/copy/' + encodeURIComponent(sorted[0]))).status === 404);

    // after a restart the copies are still there
    const portBefore = Hs.port;
    await Hs.close();
    Hs = await start({ dataDir: path.join(root, 'a'), dev: true, port: portBefore, now: () => clock });
    ok('the restarted host has the same name', Hs.host === 'localhost:' + portBefore);
    const again = await get(copyUrl(sorted[5]));
    ok('after the host is stopped and started again the copies are kept, and a copy is still served', again.status === 200 && await viaRoot(again.json.download));
    r = await post('/c/crowd/events', await ev(owner, cxId, 'post', { kind: 'sealed', sealed: sealedBody(1) }));
    ok('and the constellation goes on under the key it had', r.status === 200, r.text.slice(0, 160));

    // a second key change on the same host: the add of one person after somebody left is refused, a fresh key goes through
    const p2 = await person(), p2join = await post('/c/crowd/events', await ev(owner, cxId, 'member-remove', { did: sorted[3] === owner.id.did ? sorted[4] : sorted[3] }));
    ok('somebody is removed over HTTP, so the next key is owed afresh', p2join.status === 200, p2join.text.slice(0, 120));
    const remaining = dids.filter((d) => d !== (sorted[3] === owner.id.did ? sorted[4] : sorted[3]));
    const fresh = await keyChange({ space: cxId, epoch: 2, prev: page.json.entries[0].receipt.event, reason: 'remove', dids: remaining }), fmsg = await ev(owner, cxId, 'epoch', fresh.body);
    r = await post('/c/crowd/events', { msg: fmsg.msg, bundle: fmsg.bundle, copies: fresh.copies });
    ok('and the fresh key for everybody who remains (' + remaining.length + ') goes through, and its copies are served', r.status === 200 && (await get(copyUrl(remaining.slice().sort()[10], 2))).status === 200, r.text.slice(0, 160));
    const old = await get(copyUrl(sorted[3] === owner.id.did ? sorted[4] : sorted[3], 2));
    ok('the person who was removed has no copy of the new key', old.status === 404);

    // the worst case for the size of a request: an author who has published all four versions of their mail key, so that the proof beside the statement is
    // big, and who owns a constellation of 300 people. The key change for all of them goes through the real route.
    {
      const heavy = await person(false);   // its four mail key versions come by events of its log, so none in the inception
      for (let v = 1; v <= kd.ENCRYPTION_VERSIONS_MAX; v++) {
        const evs = heavy.id.log.events, prev = evs.length ? evs[evs.length - 1].event : heavy.id.log.inception;
        const e = await kd.setEncryptionKeyEvent(prev, { alg: 'x-wing', version: v, key: kd.b64u(rnd(1216)) }, new Date(clock - HOUR + v * 1000).toISOString()), H = await kd.eventHash(e);
        evs.push({ event: e, sigs: { authority: [Object.assign({ keyId: heavy.id.keyId }, await I.makeAssertion(heavy.id.auth.pair.privateKey, H))] } });
      }
      heavy.cert = await I.signInCert(heavy.id, { aud: Hs.origin, now: clock - MIN });
      const g2 = await post('/c/crowd2/events', await ev(heavy, null, 'genesis', { name: 'crowd2', host: Hs.host, policy: { join: 'open', sealed: true } }));
      const cx2 = g2.json.cx, d2 = [heavy.id.did];
      for (let i = 1; i < ke.MAX_SEALS; i++) { const p = await person(); clock += 10; const j = await post('/c/crowd2/events', await ev(p, cx2, 'member-join', {})); if (j.status !== 200) { ok('person ' + i + ' joins the second constellation', false, j.text.slice(0, 120)); break; } d2.push(p.id.did); }
      ok('a second constellation of ' + ke.MAX_SEALS + ', owned by an author with all ' + kd.ENCRYPTION_VERSIONS_MAX + ' mail key versions published', g2.status === 200 && d2.length === ke.MAX_SEALS);
      const big2 = await keyChange({ space: cx2, epoch: 1, prev: null, reason: 'create', dids: d2 }), hm = await ev(heavy, cx2, 'epoch', big2.body), hsent = JSON.stringify({ msg: hm.msg, bundle: hm.bundle, copies: big2.copies });
      const per = Math.round(JSON.stringify(big2.copies).length / ke.MAX_SEALS), base = hsent.length - JSON.stringify(big2.copies).length;
      console.log('     measured (the worst case for one request): with all ' + kd.ENCRYPTION_VERSIONS_MAX + ' mail key versions published, the request for ' + ke.MAX_SEALS + ' people is ' + hsent.length + ' bytes against the limit of ' + 512 * 1024 + ' (' + (512 * 1024 - hsent.length) + ' bytes to spare; each copy is ' + per + ' bytes, so the most such an author can send is about ' + Math.floor((512 * 1024 - base) / per) + ', and for the light author of the first run about ' + Math.floor((512 * 1024 - (sent.length - JSON.stringify(big.copies).length)) / per) + ')');
      clock += 10;
      const hr = await post('/c/crowd2/events', { msg: hm.msg, bundle: hm.bundle, copies: big2.copies });
      ok('the key change for all ' + ke.MAX_SEALS + ' people, from that author, goes through the real route (' + hsent.length + ' bytes of the ' + 512 * 1024 + ')', hr.status === 200, String(hr.status) + ' ' + hr.text.slice(0, 160));
      // one person more than fits: the same author with the copies of 310 people is told it is too large, plainly
      const over = await keyChange({ space: cx2, epoch: 2, prev: hr.json && hr.json.receipt && hr.json.receipt.event, reason: 'rekey', dids: d2.concat(Array.from({ length: 10 }, (_, i) => fakeDid(9000 + i))) }), om = await ev(heavy, cx2, 'epoch', over.body);
      const ro = await post('/c/crowd2/events', { msg: om.msg, bundle: om.bundle, copies: over.copies });
      ok('and a request that is over the limit gets a plain refusal (413), not a failure of the host', ro.status === 413 && /too large/.test(ro.json.error), String(ro.status) + ' ' + ro.text.slice(0, 120));
    }
  } finally { await Hs.close(); fs.rmSync(root, { recursive: true, force: true }); }

  done('epoch');
})().catch((e) => { console.error(e); process.exitCode = 1; });
