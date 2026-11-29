'use strict';
// No browser, no network: a constellation's log. A home host orders events; a remote host (or a person's device) that only holds a
// copy checks every entry itself. The "hostile host" parts sign receipts it should not, to see what a reader does about them.
const { ok, refuses, done } = require('./helpers/check.js');
const kd = require('../vendor/keo-did.js');
const cl = require('../lib/clog.js');
const hk = require('../lib/hostkey.js');
const st = require('../lib/statement.js');
const names = require('../lib/names.js');
const { LogBook } = require('../lib/logbook.js');
const I = require('./helpers/identity.js');

const HOST = 'tinylil.world', AUD = names.originOf(HOST);
const T0 = Date.UTC(2026, 10, 29, 12, 0, 0), SEC = 1000, MIN = 60 * SEC, HOUR = 60 * MIN;
const clone = (x) => JSON.parse(JSON.stringify(x));

(async () => {
  const hostKey = await hk.generateHostKey();
  let clock = T0;
  const book = new LogBook(), pin = (d, l) => book.offer(d, l);
  const people = {};
  for (const n of ['alice', 'bob', 'carol', 'dave', 'mallory']) {
    const id = await I.makeIdentity({ time: T0 - 2 * HOUR });
    people[n] = { id, cert: await I.signInCert(id, { aud: AUD, now: T0 - 5 * MIN }) };
  }
  const { alice, bob, carol, dave, mallory } = people;

  // the home host's own copy
  let state = cl.emptyState(HOST); const entries = [], bundles = {};
  const hctx = () => ({ host: HOST, hostKey, pin, now: clock });
  // a statement from `who` for this constellation; fields can be overridden to make a bad one
  const stmt = (who, type, body, o) => { o = o || {}; return I.statement(who.id, who.cert, { purpose: o.purpose || cl.EVENT_PURPOSE, aud: o.aud || AUD, cx: o.cx === undefined ? state.cx : o.cx, type, body }, { time: o.time === undefined ? clock : o.time, device: o.device }); };
  const send = async (who, type, body, o) => {
    clock += SEC;
    const s = await stmt(who, type, body, o);
    const r = await cl.submit(state, s.msg, s.bundle, hctx());
    if (r.ok) { state = r.state; entries.push(r.entry); bundles[s.msg.hello.bundle] = s.bundle; }
    return r;
  };
  const GEN = { name: 'snacks', host: HOST, policy: { join: 'open' } };

  // ---- starting
  await refuses('nothing but a genesis may start a constellation', send(alice, 'post', { kind: 'text', text: 'hi' }, { cx: null }), 'no constellation yet');
  await refuses('a genesis for another host', send(alice, 'genesis', { name: 'snacks', host: 'example.org', policy: { join: 'open' } }, { cx: null }), 'another host');
  await refuses('a genesis with a reserved name', send(alice, 'genesis', { name: 'admin', host: HOST, policy: { join: 'open' } }, { cx: null }), 'kept for the host');
  await refuses('a genesis with a join policy that is not one', send(alice, 'genesis', { name: 'snacks', host: HOST, policy: { join: 'anyone' } }, { cx: null }), 'way to join');
  await refuses('a genesis with a field it should not have', send(alice, 'genesis', { name: 'snacks', host: HOST, policy: { join: 'open' }, admin: 'alice' }, { cx: null }), 'not described');
  await refuses('a genesis that names a constellation', send(alice, 'genesis', GEN, { cx: 'abc' }), 'no constellation yet');
  await refuses('a login statement used as an event', send(alice, 'genesis', GEN, { cx: null, purpose: 'keo-host-session' }), 'something else');
  await refuses('an event addressed to another host', send(alice, 'genesis', GEN, { cx: null, aud: names.originOf('example.org') }), 'another host');
  ok('nothing was recorded by all those refusals', state.seq === 0 && entries.length === 0);

  let r = await send(alice, 'genesis', GEN, { cx: null });
  ok('a genesis starts the constellation', r.ok === true && state.seq === 1 && state.name === 'snacks' && state.members[alice.id.did].role === 'owner', JSON.stringify(r.error));
  ok('its id is the hash of the genesis statement', state.cx === (await st.helloHash(entries[0].msg.hello)) && entries[0].receipt.cx === state.cx);
  ok('the first receipt points at nothing', entries[0].receipt.prev === null && entries[0].receipt.seq === 1);
  await refuses('it can be started once only', send(bob, 'genesis', GEN, { cx: null }), 'started once');

  // ---- joining and posting
  await refuses('a non-member cannot post', send(bob, 'post', { kind: 'text', text: 'hello' }), 'Only a member');
  r = await send(bob, 'member-join', {});
  ok('anybody may join an open constellation', r.ok === true && state.members[bob.id.did].role === 'member');
  await refuses('joining twice', send(bob, 'member-join', {}), 'already in');
  r = await send(bob, 'post', { kind: 'text', text: 'first!' });
  ok('a member posts', r.ok === true && state.posts.length === 1 && state.posts[0].did === bob.id.did && state.posts[0].text === 'first!');
  await refuses('a post of nothing', send(bob, 'post', { kind: 'text', text: '' }), 'not a post');
  await refuses('a post over the limit', send(bob, 'post', { kind: 'text', text: 'x'.repeat(cl.MAX_TEXT + 1) }), 'not a post');
  ok('a post at the limit', (await send(bob, 'post', { kind: 'text', text: 'x'.repeat(cl.MAX_TEXT) })).ok === true);
  await refuses('a post of another kind', send(bob, 'post', { kind: 'html', text: '<b>' }), 'not a post');
  await refuses('a post with an extra field', send(bob, 'post', { kind: 'text', text: 'a', admin: true }), 'not a post');
  await refuses('a post whose text is not text', send(bob, 'post', { kind: 'text', text: { a: 1 } }), 'not a post');
  await refuses('a post to another constellation', send(bob, 'post', { kind: 'text', text: 'a' }, { cx: 'x'.repeat(43) }), 'another constellation');

  // ---- who may add and remove whom
  await refuses('a member may not add somebody', send(bob, 'member-add', { did: carol.id.did }), 'owner or an admin');
  r = await send(alice, 'member-add', { did: carol.id.did, role: 'admin' });
  ok('the owner adds an admin', r.ok === true && state.members[carol.id.did].role === 'admin');
  r = await send(carol, 'member-add', { did: dave.id.did });
  ok('an admin adds a member', r.ok === true && state.members[dave.id.did].role === 'member');
  await refuses('an admin may not add an admin', send(carol, 'member-add', { did: mallory.id.did, role: 'admin' }), 'Only the owner');
  await refuses('adding somebody already in', send(alice, 'member-add', { did: bob.id.did }), 'already in');
  await refuses('adding a DID that is not one', send(alice, 'member-add', { did: 'did:keo:nope' }), 'who to add');
  await refuses('adding with a role that does not exist', send(alice, 'member-add', { did: mallory.id.did, role: 'god' }), 'not a role');
  await refuses('an admin may not remove the owner', send(carol, 'member-remove', { did: alice.id.did }), 'owner cannot');
  await refuses('nobody may remove the owner', send(alice, 'member-remove', { did: alice.id.did }), 'owner cannot');
  await refuses('a member may not remove another member', send(bob, 'member-remove', { did: dave.id.did }), 'may not remove');
  await refuses('removing somebody who is not in', send(alice, 'member-remove', { did: mallory.id.did }), 'not in');
  const bobLeaves = await send(dave, 'member-remove', { did: dave.id.did });
  ok('a member may leave', bobLeaves.ok === true && !state.members[dave.id.did]);
  await refuses('and then cannot post', send(dave, 'post', { kind: 'text', text: 'still here?' }), 'Only a member');
  r = await send(carol, 'member-remove', { did: bob.id.did });
  ok('an admin removes a member', r.ok === true && !state.members[bob.id.did]);
  await refuses('an admin may not remove another admin', (async () => { await send(alice, 'member-add', { did: dave.id.did, role: 'admin' }); return send(carol, 'member-remove', { did: dave.id.did }); })(), 'may not remove');
  r = await send(alice, 'member-remove', { did: dave.id.did });
  ok('the owner removes an admin', r.ok === true);

  // ---- a reader replays the whole log and ends in the same place
  const readerBook = new LogBook(), rctx = { host: HOST, hostKeyZ32: hostKey.publicZ32, pin: (d, l) => readerBook.offer(d, l) };
  const full = await cl.replay(entries, bundles, rctx);
  ok('a remote host replays the log and finds nothing disputed', full.ok === true && full.entries === entries.length && full.disputed.length === 0, JSON.stringify(full.error || full.disputed));
  ok('...and ends with exactly the home host\'s state (members, posts, head)', full.ok && kd.canonicalJson(full.state) === kd.canonicalJson(state));
  { // incremental: a copy that already holds the first half takes the rest
    const half = entries.length >> 1, p1 = await cl.replay(entries.slice(0, half), bundles, rctx);
    let s2 = p1.state, good = true;
    for (const e of entries.slice(half)) { const x = await cl.verifyEntry(s2, e, bundles, rctx); if (!x.ok || !x.applied) { good = false; break; } s2 = x.state; }
    ok('a copy catches up from where it was', good && kd.canonicalJson(s2) === kd.canonicalJson(state)); }
  { const wrong = await hk.generateHostKey(); const b2 = new LogBook();
    const x = await cl.replay(entries, bundles, { host: HOST, hostKeyZ32: wrong.publicZ32, pin: (d, l) => b2.offer(d, l) });
    ok('a reader with another host key accepts nothing', x.ok === false && x.at === 1 && /did not sign/.test(x.error), JSON.stringify(x)); }

  // ---- tampering with a copy
  const rep = async (list, bl) => { const b = new LogBook(); return cl.replay(list, bl || bundles, { host: HOST, hostKeyZ32: hostKey.publicZ32, pin: (d, l) => b.offer(d, l) }); };
  { const e = clone(entries); e[3].msg.hello.body.text = 'edited'; const x = await rep(e);
    ok('refused: a post edited after the host received it', x.ok === false && x.at === 4 && /different event/.test(x.error), JSON.stringify(x)); }
  { const e = clone(entries); [e[2], e[3]] = [e[3], e[2]]; const x = await rep(e);
    ok('refused: two entries swapped', x.ok === false && x.at === 3 && /follow/.test(x.error), JSON.stringify(x)); }
  { const e = clone(entries); e.splice(4, 1); const x = await rep(e);
    ok('refused: an entry dropped from the middle', x.ok === false && x.at === 5, JSON.stringify(x)); }
  { const e = clone(entries); e[2].receipt.receivedAt = new Date(T0 - HOUR).toISOString(); const x = await rep(e);
    ok('refused: a receipt\'s time changed (its signature no longer holds)', x.ok === false && x.at === 3 && /did not sign/.test(x.error), JSON.stringify(x)); }
  { const x = await rep(entries.slice(1)); ok('refused: a log that starts at entry 2', x.ok === false && x.at === 1, JSON.stringify(x)); }
  { const e = clone(entries); e[1].msg.sig = kd.b64u(crypto.getRandomValues(new Uint8Array(64))); const x = await rep(e);
    ok('a copy whose entry has a damaged author signature: the host\'s receipt still holds, so the entry is disputed, not applied', x.ok === true && x.disputed.length >= 1 && x.disputed[0].seq === 2 && !x.state.members[bob.id.did], JSON.stringify(x.disputed)); }
  { const b = Object.assign({}, bundles); delete b[entries[1].msg.hello.bundle]; const x = await rep(entries, b);
    ok('a copy sent without an author\'s proof: those entries are disputed (the reader may ask for the proof), nothing is applied for them', x.ok === true && x.disputed.some((d) => /proof was not sent/.test(d.error)) && !x.state.members[bob.id.did]); }

  // ---- a host that signs what it should not
  const forge = async (st0, msg, bundle, o) => {
    o = o || {};
    const id = await st.helloHash(msg.hello);
    const rc = { v: 1, type: 'receipt', host: o.host || HOST, cx: st0.seq === 0 ? id : st0.cx, seq: st0.seq + 1, prev: o.prev === undefined ? st0.head : o.prev, event: id, receivedAt: new Date(o.at || clock).toISOString() };
    return { receipt: rc, rsig: await hk.signHost(hostKey.privateKey, cl.RECEIPT_PURPOSE, rc), msg };
  };
  { // the host takes in a post by a non-member (mallory) and signs a receipt for it
    clock += SEC; const s = await stmt(mallory, 'post', { kind: 'text', text: 'buy my stuff' });
    const e = await forge(state, s.msg, s.bundle);
    const x = await cl.verifyEntry(full.state, e, Object.assign({}, bundles, { [s.msg.hello.bundle]: s.bundle }), rctx);
    ok('a signed receipt does not make a non-member\'s post count: the reader disputes it and the chain goes on', x.ok === true && x.applied === false && x.state.seq === state.seq + 1 && x.state.posts.length === state.posts.length && /Only a member/.test(x.error), JSON.stringify(x.error)); }
  { // the host re-inserts an old post (a replay of a statement already in the log)
    const old = entries.find((e) => e.msg.hello.type === 'post');
    const e = await forge(state, old.msg); clock += SEC;
    const x = await cl.verifyEntry(full.state, e, bundles, rctx);
    ok('a post replayed by the host is disputed (already in the log)', x.ok === true && x.applied === false && /already in the log/.test(x.error), x.error); }
  { // the host gives an entry a date earlier than the one before it (to bring back an expired certificate or a removed device)
    clock += SEC; const s = await stmt(carol, 'post', { kind: 'text', text: 'late' });
    const e = await forge(state, s.msg, s.bundle, { at: T0 - HOUR });
    const x = await cl.verifyEntry(full.state, e, Object.assign({}, bundles, { [s.msg.hello.bundle]: s.bundle }), rctx);
    ok('refused: a receipt dated before the one before it', x.ok === false && /dated before/.test(x.error), x.error); }
  { // the host dates an entry far in the future
    clock += SEC; const s = await stmt(carol, 'post', { kind: 'text', text: 'future' });
    const e = await forge(state, s.msg, s.bundle, { at: clock + 3 * HOUR });
    const x = await cl.verifyEntry(full.state, e, Object.assign({}, bundles, { [s.msg.hello.bundle]: s.bundle }), Object.assign({}, rctx, { now: clock }));
    ok('refused: a receipt dated in the future when the reader has a clock', x.ok === false && /future/.test(x.error), x.error); }
  { // a genesis the host forges for a constellation the owner never made: the statement is still the owner's, so it must say so
    const fresh = cl.emptyState(HOST); const s = await stmt(mallory, 'genesis', { name: 'fake', host: HOST, policy: { join: 'open' } }, { cx: null });
    const e = await forge(fresh, s.msg, s.bundle);
    const x = await cl.verifyEntry(fresh, e, { [s.msg.hello.bundle]: s.bundle }, rctx);
    ok('a host can only start a constellation in the name of somebody who asked: this one is mallory\'s own genesis, so mallory owns it', x.ok && x.applied && x.state.members[mallory.id.did].role === 'owner'); }

  { // a host that signs a receipt with the right number but a wrong link to the one before, or in another host's name
    clock += SEC; const s = await stmt(carol, 'post', { kind: 'text', text: 'relinked' });
    const b2 = Object.assign({}, bundles, { [s.msg.hello.bundle]: s.bundle });
    const wrongPrev = await forge(state, s.msg, s.bundle, { prev: 'A'.repeat(43) });
    let x = await cl.verifyEntry(full.state, wrongPrev, b2, rctx);
    ok('refused: a signed receipt with the right number and a wrong link to the one before', x.ok === false && /does not point/.test(x.error), x.error);
    const noPrev = await forge(state, s.msg, s.bundle, { prev: null });
    x = await cl.verifyEntry(full.state, noPrev, b2, rctx);
    ok('refused: a receipt that claims to follow nothing in the middle of a log', x.ok === false && /does not point/.test(x.error), x.error);
    const otherHost = await forge(state, s.msg, s.bundle, { host: 'example.org' });
    x = await cl.verifyEntry(full.state, otherHost, b2, rctx);
    ok('refused: a receipt in the name of another host, even signed by the host key', x.ok === false && /another host/.test(x.error), x.error);
    const good = await forge(state, s.msg, s.bundle);
    x = await cl.verifyEntry(full.state, good, b2, rctx);
    ok('control: the same entry with the right link and name is applied', x.ok === true && x.applied === true, x.error); }
  { // a constellation joined by invitation only
    let s3 = cl.emptyState(HOST); const b3 = new LogBook();
    const put = async (who, type, body, cx) => { clock += SEC; const m = await I.statement(who.id, who.cert, { purpose: cl.EVENT_PURPOSE, aud: AUD, cx: cx === undefined ? s3.cx : cx, type, body }, { time: clock });
      const x = await cl.submit(s3, m.msg, m.bundle, { host: HOST, hostKey, pin: (d, l) => b3.offer(d, l), now: clock }); if (x.ok) s3 = x.state; return x; };
    ok('a constellation by invitation is started', (await put(alice, 'genesis', { name: 'private', host: HOST, policy: { join: 'invite' } }, null)).ok === true && s3.policy.join === 'invite');
    await refuses('nobody joins it on their own', put(bob, 'member-join', {}), 'invitation');
    ok('the owner invites somebody', (await put(alice, 'member-add', { did: bob.id.did })).ok === true);
    ok('who then posts', (await put(bob, 'post', { kind: 'text', text: 'invited' })).ok === true && s3.posts.length === 1); }

  // ---- two histories (equivocation)
  { const snap = clone(state); // the host gives two readers a different entry for the same place
    clock += SEC; const s1 = await stmt(carol, 'post', { kind: 'text', text: 'version one' }), s2 = await stmt(carol, 'post', { kind: 'text', text: 'version two' });
    const e1 = await forge(snap, s1.msg), e2 = await forge(snap, s2.msg);
    const c1 = await cl.chainOf(entries.concat([e1])), c2 = await cl.chainOf(entries.concat([e2]));
    ok('two readers who compare chains see a fork at the entry', cl.compareChains(c1, c2).status === 'fork' && cl.compareChains(c1, c2).at === entries.length + 1);
    const q = await cl.equivocation(e1, e2, hostKey.publicZ32);
    ok('the two receipts are a proof the host signed two histories', q.ok === true && q.seq === snap.seq + 1 && q.host === HOST, JSON.stringify(q));
    ok('...and the proof needs no trust in whoever shows it (it checks the host\'s signatures)', (await cl.equivocation(e1, Object.assign({}, e2, { rsig: e1.rsig }), hostKey.publicZ32)).ok === false);
    ok('a receipt is not equivocation with itself', (await cl.equivocation(e1, e1, hostKey.publicZ32)).ok === false);
    ok('receipts for different places are not equivocation', (await cl.equivocation(entries[0], entries[1], hostKey.publicZ32)).ok === false);
    ok('chains: same, extended, shorter, new', cl.compareChains(c1, c1).status === 'same' && cl.compareChains(c1.slice(0, 3), c1).status === 'extended' && cl.compareChains(c1, c1.slice(0, 3)).status === 'shorter' && cl.compareChains(null, c1).status === 'new'); }

  // ---- time: offline authors and removed devices
  { let st2 = cl.emptyState(HOST); const en2 = [], bu2 = {}, b3 = new LogBook(); let t = T0 + 10 * HOUR;
    const erin = await I.makeIdentity({ time: t - 9 * HOUR }), E = { id: erin, cert: await I.signInCert(erin, { aud: AUD, now: t - 8 * HOUR }) };   // valid until t + 4 h
    const put = async (type, body, o) => { o = o || {}; const s = await I.statement(erin, o.cert || E.cert, { purpose: cl.EVENT_PURPOSE, aud: AUD, cx: st2.cx, type, body }, { time: o.time === undefined ? t : o.time, device: o.device });
      const x = await cl.submit(st2, s.msg, s.bundle, { host: HOST, hostKey, pin: (d, l) => b3.offer(d, l), now: o.now === undefined ? t : o.now }); if (x.ok) { st2 = x.state; en2.push(x.entry); bu2[s.msg.hello.bundle] = s.bundle; } return x; };
    ok('erin\'s genesis', (await put('genesis', { name: 'quiet', host: HOST, policy: { join: 'open' } })).ok === true);
    // written offline 5 hours before it arrives, inside the 12-hour certificate
    ok('a post written offline five hours ago is taken in', (await put('post', { kind: 'text', text: 'offline note' }, { time: t - 5 * HOUR + 1, now: t + SEC })).ok === true);
    await refuses('a post claiming to be written 25 hours ago is too old for the queue', put('post', { kind: 'text', text: 'ancient' }, { time: t - 25 * HOUR, now: t + 2 * SEC }), 'too old');
    // the device is removed, then an offline post made BEFORE the removal arrives AFTER it
    await I.logDeviceEvent(erin, 'remove', { deviceId: erin.devEntry.id, time: t + MIN });
    const late = await I.statement(erin, E.cert, { purpose: cl.EVENT_PURPOSE, aud: AUD, cx: st2.cx, type: 'post', body: { kind: 'text', text: 'from the lost device' } }, { time: t + 30 * SEC });
    // (the host must know of the removal to refuse: it learns the longer log from another statement, or from the owner)
    await b3.offer(erin.did, erin.log);
    await refuses('a post by a device whose removal the host already knows of, arriving after the removal', cl.submit(st2, late.msg, late.bundle, { host: HOST, hostKey, pin: (d, l) => b3.offer(d, l), now: t + 5 * MIN }), 'removed');
    ok('...but the same post is taken in when it arrives before the removal', (await cl.submit(st2, late.msg, late.bundle, { host: HOST, hostKey, pin: (d, l) => b3.offer(d, l), now: t + 40 * SEC })).ok === true);
    // a reader replaying that accepted post later, knowing the removal, still applies it (received before the removal)
    const acc = await cl.submit(st2, late.msg, late.bundle, { host: HOST, hostKey, pin: (d, l) => b3.offer(d, l), now: t + 40 * SEC });
    const l2 = await cl.replay(en2.concat([acc.entry]), Object.assign({}, bu2, { [late.msg.hello.bundle]: late.bundle }), { host: HOST, hostKeyZ32: hostKey.publicZ32, pin: (d, l) => b3.offer(d, l) });
    ok('a reader that knows of the removal still applies what was received before it', l2.ok === true && l2.disputed.length === 0 && l2.state.posts.length === 2, JSON.stringify(l2.disputed));
  }

  done('clog');
})().catch((e) => { console.error('CRASH', e); process.exit(1); });
