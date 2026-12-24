'use strict';
// Does the extension's membership reducer (keowebputer shell/keo-cxstate.js) do with every event what this host's own reader does (lib/clog.js verifyEntry)?
// The two are separate code, so a rule changed in one and not the other would otherwise show up only as a key change a person's device made and the host refused.
// Each event is signed as a real author, given a host receipt and judged by the host's reader on the full state; the SAME event ({ id, type, cx, who, body }, which
// is what the reducer is given) goes to the reducer. After every event the two are compared: applied or not, the sentence if not, and the whole state that matters
// (who is in with their numbers, the key number and id, who waits for a key, whether somebody left, the refused events, the ids seen). A long seeded random run
// covers the odd cases; a few fixed cases cover the cap and the names. At checkpoints the reducer's plan of the next key change is put to the HOST: the change it
// names must be accepted, it must say a change is due exactly when the host's state says so, and it says posting is allowed exactly when the host takes a post.
// Needs the extension repository: KEO_REPO=<path to keowebputer>. A statement that the host disputes for a reason the reducer cannot see (a bad signature, an
// expired certificate) is NOT in this run: every statement here is valid, so every difference is a difference in the rules about who is in.
const path = require('path');
const { ok, done } = require('./helpers/check.js');
if (!process.env.KEO_REPO) { console.log('skip cxstate agreement (KEO_REPO not set)'); done('cxstate-agreement'); return; }
const cs = require(path.join(process.env.KEO_REPO, 'shell', 'keo-cxstate.js'));
const kd = require('../vendor/keo-did.js');
const ke = require('../vendor/keo-epoch.js');
const cl = require('../lib/clog.js');
const hk = require('../lib/hostkey.js');
const st = require('../lib/statement.js');
const names = require('../lib/names.js');
const { LogBook } = require('../lib/logbook.js');
const I = require('./helpers/identity.js');

const HOST = 'tinylil.world', AUD = names.originOf(HOST);
const T0 = Date.UTC(2026, 11, 2, 12, 0, 0), SEC = 1000, MIN = 60 * SEC, HOUR = 60 * MIN;
const Z = 'ybndrfg8ejkmcpqxot1uwisza345h769';
const fakeDid = (i) => 'did:keo:' + Array.from({ length: 52 }, (_, k) => Z[(i * 7 + k * 3) % 32]).join('') + ':' + String(i).padStart(43, 'A');
const rnd = (n) => crypto.getRandomValues(new Uint8Array(n));
const mulberry = (a) => () => { a = (a + 0x6D2B79F5) | 0; let t = Math.imul(a ^ (a >>> 15), 1 | a); t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t; return ((t ^ (t >>> 14)) >>> 0) / 4294967296; };

// what is compared of a state: the parts the host's reader and the reducer both keep (the host's also holds a chain head, the time of the last receipt and the
// posts, which have nothing to do with who is in)
const view = (s) => kd.canonicalJson(JSON.parse(JSON.stringify({ cx: s.cx, name: s.name, policy: s.policy, seq: s.seq, members: s.members, seen: s.seen, disputed: s.disputed, epoch: s.epoch, epochPending: s.epochPending, epochFresh: s.epochFresh })));

(async () => {
  const hostKey = await hk.generateHostKey();
  const book = new LogBook(), pin = (d, l) => book.offer(d, l);
  const rctx = { host: HOST, hostKeyZ32: hostKey.publicZ32, pin };
  const pool = [];
  // The first eight have a mail key in their inception, the last two none: a join into a private constellation is refused for the missing key, by both.
  for (let i = 0; i < 10; i++) { const id = await I.makeIdentity({ time: T0 - 2 * HOUR, mailKey: i < 8 }); pool.push({ id, did: id.did, cert: await I.signInCert(id, { aud: AUD, now: T0 - 5 * MIN }) }); }

  // one constellation judged by both. `go(who, type, body, o)` makes the statement, the receipt, asks the host's reader and the reducer, compares.
  const sim = () => {
    const S = { hs: cl.emptyState(HOST), ss: cs.emptyState(HOST), clock: T0, n: 0, bad: [], msgs: [] };
    S.go = async (who, type, body, o) => {
      o = o || {}; S.clock += SEC; S.n++;
      const cxv = o.cx !== undefined ? o.cx : (type === 'genesis' ? null : S.hs.cx);
      const s = o.again || await I.statement(who.id, who.cert, { purpose: cl.EVENT_PURPOSE, aud: AUD, cx: cxv, type, body }, { time: S.clock });
      const id = await st.helloHash(s.msg.hello);
      const rc = { v: 1, type: 'receipt', host: HOST, cx: S.hs.seq === 0 ? id : S.hs.cx, seq: S.hs.seq + 1, prev: S.hs.head, event: id, receivedAt: new Date(S.clock).toISOString() };
      const entry = { receipt: rc, rsig: await hk.signHost(hostKey.privateKey, cl.RECEIPT_PURPOSE, rc), msg: s.msg };
      const x = await cl.verifyEntry(S.hs, entry, { [s.msg.hello.bundle]: s.bundle }, rctx);
      // a reducer that throws is a difference to be named, not a crash of the whole run
      let y;
      try { y = await cs.apply(S.ss, { id, type: s.msg.hello.type, cx: s.msg.hello.cx, who: who.did, keyed: !!who.id.log.inception.state.encryption, body: s.msg.hello.body }); } catch (e) { y = { ok: false, error: 'it threw: ' + (e && e.message) }; }
      S.msgs.push({ who, s });
      const note = (m) => { if (S.bad.length < 3) S.bad.push('event ' + S.n + ' (' + type + '): ' + m); };
      if (!x.ok) { note('the host\'s reader refused the entry itself: ' + x.error); return { x, y }; }
      S.hs = x.state;
      if (!y.ok) { note('the reducer would not take it: ' + y.error); return { x, y }; }
      S.ss = y.state;
      if (y.applied !== x.applied) note('host applied=' + x.applied + ' (' + x.error + '), reducer applied=' + y.applied + ' (' + y.error + ')');
      else if (!x.applied && y.error !== x.error) note('different words: host "' + x.error + '", reducer "' + y.error + '"');
      if (view(S.hs) !== view(S.ss)) note('the states differ: host ' + view(S.hs).slice(0, 400) + ' reducer ' + view(S.ss).slice(0, 400));
      return { x, y, id };
    };
    // the host's verdict on a statement that is NOT taken in: judged on a copy, so nothing changes
    S.probe = async (who, type, body) => {
      const s = await I.statement(who.id, who.cert, { purpose: cl.EVENT_PURPOSE, aud: AUD, cx: S.hs.cx, type, body }, { time: S.clock + 1 });
      const id = await st.helloHash(s.msg.hello);
      const rc = { v: 1, type: 'receipt', host: HOST, cx: S.hs.cx, seq: S.hs.seq + 1, prev: S.hs.head, event: id, receivedAt: new Date(S.clock + 1).toISOString() };
      const x = await cl.verifyEntry(S.hs, { receipt: rc, rsig: await hk.signHost(hostKey.privateKey, cl.RECEIPT_PURPOSE, rc), msg: s.msg }, { [s.msg.hello.bundle]: s.bundle }, rctx);
      return x.ok && x.applied === true;
    };
    return S;
  };
  const epochBody = async (S, reason, dids, o) => {
    o = o || {};
    // a constellation that is not private (or whose first event was refused) has no key state: the body is then simply the one a first key change would be
    const ep0 = S.hs.epoch || { n: 0, id: null }, pol = S.hs.policy || {};
    const n = o.epoch !== undefined ? o.epoch : ep0.n + 1, history = o.history !== undefined ? o.history : !!pol.history;
    const b = { v: 1, suite: ke.SEAL_SUITE, space: S.hs.cx || kd.b64u(rnd(32)), epoch: n, prev: o.prev !== undefined ? o.prev : (n === 1 ? null : (ep0.id || kd.b64u(rnd(32)))), reason, history, members: { count: dids.length, hash: dids.length ? await ke.membersHash(dids.slice().sort()) : kd.b64u(rnd(32)) }, root: kd.b64u(rnd(32)) };
    if (history && n > 1) b.chain = kd.b64u(rnd(48));
    return b;
  };
  const sealedPost = (n) => ({ kind: 'sealed', sealed: { v: 1, suite: ke.BODY_SUITE, epoch: n, salt: kd.b64u(rnd(16)), ct: kd.b64u(rnd(40)) } });

  // ---- the plan, put to the host
  async function checkPlan(S, tag) {
    const problems = [];
    const hs = S.hs;
    if (hs.cx === null) return problems;
    const p = cs.plan(S.ss), sealed = !!hs.policy.sealed;
    if (!sealed) { if (p.sealed !== false) problems.push('plan says private for a constellation that is not'); return problems; }
    const due = hs.epoch.n === 0 || hs.epochFresh || hs.epochPending.length > 0;
    if (p.sealed !== true || p.due !== due) problems.push('plan due=' + p.due + ' but the host\'s state says ' + due);
    const owner = S.msgs[0] && S.msgs[0].who;
    if (!owner || !hs.members[owner.did] || hs.members[owner.did].role !== 'owner') return problems;
    if (p.due) {
      if (JSON.stringify(p.sealedTo) !== JSON.stringify(p.sealedTo.slice().sort())) problems.push('plan lists the people out of order (the library wants them strictly ascending)');
      const ok1 = await S.probe(owner, 'epoch', await epochBody(S, p.reason, p.sealedTo, { epoch: p.epoch, prev: p.prev, history: p.history }));
      if (!ok1) problems.push('the host refuses the key change plan names (' + p.reason + ' for ' + p.sealedTo.length + ')');
      // a list one person longer, and one person shorter, must not be what the host takes
      const extra = fakeDid(900 + S.n), longer = p.sealedTo.concat(extra).sort();
      if (await S.probe(owner, 'epoch', await epochBody(S, p.reason, longer, { epoch: p.epoch, prev: p.prev, history: p.history }))) problems.push('the host takes a list with a stranger added to the planned one');
      if (p.sealedTo.length > 1 && await S.probe(owner, 'epoch', await epochBody(S, p.reason, p.sealedTo.slice(1), { epoch: p.epoch, prev: p.prev, history: p.history }))) problems.push('the host takes a list with one person left out of the planned one');
    }
    const post = await S.probe(owner, 'post', sealedPost(Math.max(1, hs.epoch.n)));
    if (post !== cs.canPost(S.ss)) problems.push('canPost=' + cs.canPost(S.ss) + ' but the host ' + (post ? 'takes' : 'refuses') + ' a post');
    return problems.map((m) => tag + ': ' + m);
  }

  // ================================================================ names
  {
    const R = mulberry(7), alpha = 'abcdefghijklmnopqrstuvwxyz0123456789-ABC_';
    const list = Array.from(names.RESERVED).concat(['', 'a', 'ab', 'abc', 'a-b', 'a--b', '-ab', 'ab-', 'a'.repeat(31), 'a'.repeat(32), 'a'.repeat(33), 'Garden', 'garden', 'ünï', 'xn--abc', 'abc ', ' abc', 'a.b', 'a/b', 7, null, undefined, {}, []]);
    for (let i = 0; i < 3000; i++) list.push(Array.from({ length: Math.floor(R() * 36) }, () => alpha[Math.floor(R() * alpha.length)]).join(''));
    const diff = list.filter((n) => cs.nameError(n) !== names.nameError(n));
    ok('the reducer and the host give the same verdict and sentence for ' + list.length + ' names (the kept words, the edges of the length, the characters, and random text)', diff.length === 0, JSON.stringify(diff.slice(0, 5)));
  }

  // ================================================================ the first event, in every shape it can be wrong
  {
    const good = (o) => ({ name: 'first-room', host: HOST, policy: Object.assign({ join: 'invite', sealed: true }, o) });
    const without = (f) => { const b = good(); f(b); return b; };
    const variants = [
      ['private, invitation', good()], ['private, open', good({ join: 'open' })], ['private, past shared', good({ history: true })], ['private, past not shared', good({ history: false })],
      ['not private, no flags', good({ sealed: undefined })], ['not private, both flags no', good({ sealed: false, history: false })],
      ['not private, past shared', good({ sealed: false, history: true })], ['no flag but a past shared', good({ sealed: undefined, history: true })],
      ['another home', Object.assign(good(), { host: 'other.example' })], ['no home', without((b) => { delete b.host; })],
      ['a way to join that does not exist', good({ join: 'closed' })], ['no way to join', without((b) => { delete b.policy.join; })],
      ['sealed is text', good({ sealed: 'yes' })], ['history is a number', good({ history: 1 })], ['history is null', good({ history: null })],
      ['a policy field too many', good({ color: 'red' })], ['a field too many', Object.assign(good(), { extra: 1 })], ['a bad name', Object.assign(good(), { name: 'WWW' })],
      ['a kept name', Object.assign(good(), { name: 'admin' })], ['a double hyphen', Object.assign(good(), { name: 'a--b' })], ['no name', without((b) => { delete b.name; })],
      ['no policy', without((b) => { delete b.policy; })], ['a policy that is a list', Object.assign(good(), { policy: [] })],
    ];
    const bad = []; let applied = 0;
    for (const [label, body] of variants) {
      const S = sim(); const r = await S.go(pool[0], 'genesis', body);
      if (r.x && r.x.applied) applied++;
      if (S.bad.length) bad.push(label + ': ' + S.bad[0]);
      // whatever happened, a second first event is refused by both, and the numbering is the same
      await S.go(pool[1], 'genesis', good());
      if (S.bad.length && !bad.some((b) => b.startsWith(label))) bad.push(label + ' (the second first event): ' + S.bad[0]);
    }
    ok('a first event in ' + variants.length + ' shapes (' + applied + ' of them valid): the host\'s reader and the reducer agree on each, in the same words, and on what follows', bad.length === 0 && applied >= 6 && applied < variants.length, JSON.stringify(bad.slice(0, 3)) + ' applied ' + applied);
  }

  // ================================================================ a seeded random run
  const SEEDS = +(process.env.CX_SEEDS || 24), EVENTS = +(process.env.CX_EVENTS || 110);
  let events = 0, applied = 0, sealedRuns = 0, planned = 0, lastKeyChanges = 0, ownerAdds = 0, ownerAddsApplied = 0, ownerRemovals = 0, ownerRemovalsApplied = 0;
  for (let seed = 1; seed <= SEEDS; seed++) {
    const R = mulberry(seed * 7919), pick = (a) => a[Math.floor(R() * a.length)], chance = (p) => R() < p;
    // A public post (a postcard in the clear): mostly a good card, else one of the ways a card or its body can be wrong, and the two sizes at the cap.
    const para = (t) => ({ type: 'paragraph', content: [{ type: 'text', text: t }] });
    const goodCard = () => ({ v: 1, kind: 'postcard', title: 'Hi', doc: { type: 'doc', content: [para('some words')] } });
    const sizedCard = (n) => { const c = goodCard(); c.title = ''; c.doc.content = [para('x'.repeat(15000)), para('')]; c.doc.content[1].content[0].text = 'x'.repeat(n - Buffer.byteLength(JSON.stringify(c))); return c; };
    const cardPost = () => {
      const c = goodCard();
      switch (pick(['good', 'good', 'good', 'nowords', 'kind', 'field', 'picture', 'link', 'notcard', 'extra', 'nocard', 'exact', 'over'])) {
        case 'nowords': c.doc.content = [{ type: 'paragraph' }]; break;
        case 'kind': c.kind = 'poster'; break;
        case 'field': c.admin = 1; break;
        case 'picture': c.doc.content.push({ type: 'image', attrs: { src: 'x' } }); break;
        case 'link': c.doc.content = [{ type: 'paragraph', content: [{ type: 'text', text: 'a', marks: [{ type: 'link', attrs: { href: 'javascript:alert(1)' } }] }] }]; break;
        case 'notcard': return { kind: 'card', card: 'hello' };
        case 'extra': return { kind: 'card', card: c, text: 'a' };
        case 'nocard': return { kind: 'card' };
        case 'exact': return { kind: 'card', card: sizedCard(32000) };
        case 'over': return { kind: 'card', card: sizedCard(32001) };
      }
      return { kind: 'card', card: c };
    };
    const S = sim(), policy = { join: pick(['open', 'invite']), sealed: seed % 3 !== 0 ? true : false, history: undefined };
    if (policy.sealed && chance(0.5)) policy.history = true;
    if (!policy.sealed) delete policy.history;
    const owner = pool[0];
    const genBody = { name: 'room-' + seed, host: HOST, policy: Object.assign({}, policy) };
    if (seed % 11 === 0) genBody.policy.sealed = 'yes';                // a first event that does not apply: everything after it is refused
    await S.go(owner, 'genesis', genBody);
    const problems = [];
    for (let k = 0; k < EVENTS; k++) {
      const hs = S.hs, members = Object.keys(hs.members);
      const actor = chance(0.55) && members.length ? pool.find((p) => p.did === pick(members)) || pick(pool) : chance(0.5) ? owner : pick(pool);
      const poolDid = () => pick(pool).did, anyTarget = () => (chance(0.8) ? poolDid() : chance(0.7) ? fakeDid(1 + Math.floor(R() * 40)) : 'nobody');
      const roll = R();
      if (roll < 0.06) {
        const body = { did: chance(0.9) ? (members.length ? pick(members) : poolDid()) : anyTarget() }; if (chance(0.04)) body.role = 'owner'; if (chance(0.03)) body.extra = 1;
        const r = await S.go(actor, 'owner-add', body); ownerAdds++; if (r.x && r.x.applied) ownerAddsApplied++;
      } else if (roll < 0.20) {
        const body = { did: anyTarget() }; const r = R(); if (r < 0.5) body.role = chance(0.9) ? pick(['member', 'admin']) : pick(['owner', 'root']); if (chance(0.03)) body.extra = 1;
        await S.go(actor, 'member-add', body);
      } else if (roll < 0.28) await S.go(actor, 'member-join', chance(0.97) ? {} : { x: 1 });
      else if (roll < 0.40) {
        const target = chance(0.3) ? actor.did : pick((chance(0.9) ? members.filter((d) => d !== owner.did) : members).concat(members.length ? [] : [poolDid()]));
        const wasOwner = hs.members[target] && hs.members[target].role === 'owner';
        const r = await S.go(actor, 'member-remove', { did: target }); if (wasOwner) { ownerRemovals++; if (r.x && r.x.applied) ownerRemovalsApplied++; }
      } else if (roll < 0.62 && (hs.policy && hs.policy.sealed ? true : chance(0.15))) {
        const sealed = !!(hs.policy && hs.policy.sealed), n0 = sealed ? hs.epoch.n : 0;
        const sensible = sealed && hs.members[actor.did] ? (n0 === 0 ? 'create' : hs.epochFresh ? pick(['remove', 'rekey']) : hs.epochPending.length ? 'add' : pick(['rekey', 'remove'])) : pick(['create', 'add', 'remove', 'rekey']);
        const reason = chance(0.65) ? sensible : pick(['create', 'add', 'remove', 'rekey']);
        const want = sealed ? (reason === 'add' ? hs.epochPending.slice().sort() : members.slice().sort()) : [actor.did];
        const list = chance(0.62) ? want : (() => { const l = new Set(chance(0.5) ? want : []); for (let i = 0, c = 1 + Math.floor(R() * 4); i < c; i++) l.add(anyTarget()); return Array.from(l).filter((d) => kd.parseDid(d)).sort(); })();
        const o = {};
        if (chance(0.12)) o.epoch = (sealed ? n0 : 0) + pick([0, 2, 5]);
        if (chance(0.08)) o.prev = kd.b64u(rnd(32));
        if (chance(0.08)) o.history = !(hs.policy && hs.policy.history);
        const body = await epochBody(S, reason, list, Object.assign({ epoch: (sealed ? n0 : 0) + 1 }, o));
        if (chance(0.07)) body.members.count += pick([1, -1]);          // the right hash of the right people, said to be for another number
        await S.go(actor, 'epoch', body);
      } else if (roll < 0.93) {
        const isSealed = !!(hs.policy && hs.policy.sealed), asSealed = chance(0.9) ? isSealed : !isSealed;
        if (!asSealed && chance(0.3)) await S.go(actor, 'post', cardPost());
        else if (!asSealed) await S.go(actor, 'post', { kind: 'text', text: chance(0.9) ? 'hello' : pick(['', 'x'.repeat(8000), 'x'.repeat(8001)]) });
        else await S.go(actor, 'post', sealedPost(chance(0.8) && hs.epoch ? Math.max(1, hs.epoch.n) : 1 + Math.floor(R() * 4)));
      } else if (roll < 0.95) await S.go(actor, 'genesis', { name: 'again-' + k, host: HOST, policy: { join: 'open', sealed: false } }, { cx: chance(0.5) ? null : undefined });
      else if (roll < 0.98 && S.msgs.length > 1) { const m = pick(S.msgs.slice(1)); await S.go(m.who, m.s.msg.hello.type, m.s.msg.hello.body, { again: m.s, cx: m.s.msg.hello.cx }); }
      else await S.go(actor, pick(['member-add', 'post', 'epoch']), pick([{ did: poolDid() }, { kind: 'text', text: 'wrong place' }]), { cx: kd.b64u(rnd(32)) });
      if (k % 6 === 5) problems.push(...(await checkPlan(S, 'seed ' + seed + ' after ' + (k + 1))));
    }
    problems.push(...(await checkPlan(S, 'seed ' + seed + ' at the end')));
    const sealed = !!(S.hs.policy && S.hs.policy.sealed);
    events += S.n; applied += S.hs.seq - S.hs.disputed.length; if (sealed) { sealedRuns++; lastKeyChanges += S.hs.epoch.n; }
    ok('seed ' + seed + ' (' + (sealed ? 'private' : policy.sealed ? 'first event refused' : 'not private') + ', ' + (S.hs.policy ? S.hs.policy.join : '-') + '): ' + S.n + ' events, the host\'s reader and the reducer agree on every one, and the plan agrees with the host', S.bad.length === 0 && problems.length === 0, JSON.stringify(S.bad.concat(problems).slice(0, 3)));
  }
  ok('owners were made and taken off in the random run: ' + ownerAdds + ' owner-adds (' + ownerAddsApplied + ' applied), ' + ownerRemovals + ' removals of an owner (' + ownerRemovalsApplied + ' applied)', ownerAddsApplied >= 10 && ownerRemovalsApplied >= 3, ownerAdds + ' ' + ownerAddsApplied + ' ' + ownerRemovals + ' ' + ownerRemovalsApplied);
  ok('the random run was not trivial: ' + events + ' events, ' + applied + ' of them applied, ' + sealedRuns + ' private constellations holding ' + lastKeyChanges + ' key changes in all', events >= SEEDS * EVENTS && applied > events / 4 && sealedRuns >= SEEDS / 2 && lastKeyChanges >= SEEDS, events + ' ' + applied + ' ' + sealedRuns + ' ' + lastKeyChanges);

  // ================================================================ rooms: a parent, settings, a look
  // Neither side can see the parent's people (only the home host can), so what is compared is the rest: the shape of a room's first event, the settings and
  // the look, who may change them, a sealed look's key rules, and a room that does not keep its chat.
  {
    const gen = (o) => Object.assign({ name: 'rm-shape', host: HOST, policy: { join: 'open' }, parent: 'the-parent' }, o);
    const shapes = [
      ['a room', gen()], ['a room with settings', gen({ room: { voice: true, video: true, ephemeral: true } })], ['a room with settings all off', gen({ room: { voice: false, video: false, ephemeral: false } })],
      ['a room with an empty set of settings', gen({ room: {} })], ['video without voice', gen({ room: { video: true } })], ['video with voice off', gen({ room: { voice: false, video: true } })],
      ['a setting that is text', gen({ room: { voice: 'yes' } })], ['a setting that is null', gen({ room: { ephemeral: null } })], ['a setting too many', gen({ room: { voice: true, cover: 'x' } })],
      ['settings that are a list', gen({ room: [] })], ['settings that are text', gen({ room: 'voice' })], ['settings and no parent', (() => { const g = gen({ room: { voice: true } }); delete g.parent; return g; })()],
      ['a parent that is a number', gen({ parent: 5 })], ['a parent that is null', gen({ parent: null })], ['a parent that is a list', gen({ parent: ['a'] })], ['a parent with a capital', gen({ parent: 'Parent' })],
      ['a parent that is a kept name', gen({ parent: 'admin' })], ['a parent that is empty', gen({ parent: '' })], ['a parent with a double hyphen', gen({ parent: 'a--b' })],
      ['a private room', gen({ policy: { join: 'invite', sealed: true } })], ['a private room with the past shared', gen({ policy: { join: 'invite', sealed: true, history: true } })],
      ['a room that names itself as its parent', gen({ parent: 'rm-shape' })], ['a field too many', gen({ cover: 'x' })]
    ];
    const bad = []; let took = 0;
    for (const [label, body] of shapes) {
      const S = sim(); const r = await S.go(pool[0], 'genesis', body);
      if (r.x && r.x.applied) took++;
      if (S.bad.length) bad.push(label + ': ' + S.bad[0]);
    }
    ok('a room\'s first event in ' + shapes.length + ' shapes (' + took + ' valid): the host\'s reader and the reducer agree on each, in the same words, and on the state', bad.length === 0 && took >= 6 && took < shapes.length, JSON.stringify(bad.slice(0, 3)) + ' took ' + took);

    let roomEvents = 0, roomSets = 0, roomSetsApplied = 0, ephemeralRefusals = 0, sealedLooks = 0, archives = 0, archivesApplied = 0, restoresApplied = 0, archivedRefusals = 0;
    const sealedLook = (n) => ({ v: 1, suite: ke.BODY_SUITE, epoch: n, salt: kd.b64u(rnd(16)), ct: kd.b64u(rnd(chance0() ? 40 : 3000)) });
    let chanceR = mulberry(4242); const chance0 = () => chanceR() < 0.85;
    for (let seed = 1; seed <= 14; seed++) {
      const R = mulberry(seed * 104729), pick = (a) => a[Math.floor(R() * a.length)], chance = (p) => R() < p;
      const sealedRoom = seed % 2 === 0, owner = pool[0];
      const S = sim();
      await S.go(owner, 'genesis', { name: 'rm-' + seed, host: HOST, policy: { join: pick(['open', 'invite']), sealed: sealedRoom }, parent: 'the-parent', room: chance(0.5) ? { voice: chance(0.5), ephemeral: chance(0.3) } : undefined });
      const problems = [];
      for (let k = 0; k < 70; k++) {
        const hs = S.hs, members = Object.keys(hs.members);
        const actor = chance(0.6) && members.length ? pool.find((p) => p.did === pick(members)) || pick(pool) : chance(0.5) ? owner : pick(pool);
        const roll = R();
        if (roll < 0.22) {
          const body = {};
          const flag = (name) => { const v = R(); if (v < 0.35) return; body[name] = v < 0.7 ? true : v < 0.97 ? false : pick(['yes', 1, null]); };
          flag('voice'); flag('video'); flag('ephemeral');
          if (chance(0.3)) body.join = chance(0.9) ? pick(['open', 'invite']) : 'anyone';
          if (hs.policy && hs.policy.sealed) {
            const n0 = hs.epoch ? hs.epoch.n : 0;
            if (chance(0.93)) body.sealed = sealedLook(chance(0.85) ? Math.max(1, n0) : 1 + Math.floor(R() * 4));
            if (chance(0.05)) body.title = 'in the clear';
            if (chance(0.03)) delete body.sealed;
            sealedLooks++;
          } else {
            if (chance(0.7)) body.title = chance(0.85) ? 'Room ' + k : pick(['', 'x'.repeat(81), 'a\nb', ' padded', 5, 'x'.repeat(80)]);
            if (chance(0.5)) body.activity = chance(0.85) ? 'Jamming' : pick(['', 'y'.repeat(41), 'y'.repeat(40), 'two\nlines', null]);
            if (chance(0.4)) body.pinned = chance(0.9) ? chance(0.5) : 'yes';
            if (chance(0.04)) body.cover = 'data:image/png;base64,AAAA';
            if (chance(0.04)) body.sealed = sealedLook(1);
          }
          roomSets++;
          const r = await S.go(actor, 'room-set', body);
          if (r.x && r.x.applied) roomSetsApplied++;
        } else if (roll < 0.34) await S.go(actor, 'member-add', { did: pick(pool).did });
        else if (roll < 0.40) await S.go(actor, 'member-join', {});
        else if (roll < 0.46) await S.go(actor, 'member-remove', { did: chance(0.3) ? actor.did : pick(members.length ? members : [pick(pool).did]) });
        else if (roll < 0.62 && sealedRoom) {
          const n0 = hs.epoch ? hs.epoch.n : 0;
          const reason = n0 === 0 ? 'create' : hs.epochFresh ? 'remove' : hs.epochPending.length ? 'add' : 'rekey';
          const want = reason === 'add' ? hs.epochPending.slice().sort() : members.slice().sort();
          await S.go(actor, 'epoch', await epochBody(S, reason, chance(0.85) ? want : [pick(pool).did]));
        } else if (roll < 0.95) {
          const before = S.hs.seq - S.hs.disputed.length;
          const r = await S.go(actor, 'post', sealedRoom ? sealedPost(chance(0.8) && hs.epoch ? Math.max(1, hs.epoch.n) : 1) : { kind: 'text', text: 'hello' });
          if (r.x && !r.x.applied && /does not keep its chat/.test(r.x.error || '')) ephemeralRefusals++;
          if (r.x && !r.x.applied && /is archived/.test(r.x.error || '')) archivedRefusals++;
        } else if (roll < 0.99) {
          // archive and restore: mostly the move that changes something, sometimes the one that does nothing, a body that is wrong, or a person with no right
          const body = { archived: chance(0.85) ? !hs.archived : !!hs.archived };
          if (chance(0.06)) body.archived = pick(['yes', 1, null, undefined]);
          if (chance(0.05)) body.why = 'x';
          if (chance(0.03)) delete body.archived;
          archives++;
          const r = await S.go(chance(0.75) ? owner : actor, 'room-archive', body);
          if (r.x && r.x.applied) { archivesApplied++; if (body.archived === false) restoresApplied++; }
        } else await S.go(actor, 'room-set', {});
        roomEvents++;
        if (k % 10 === 9) problems.push(...(await checkPlan(S, 'room seed ' + seed)));
      }
      ok('room seed ' + seed + ' (' + (sealedRoom ? 'private' : 'not private') + '): the host\'s reader and the reducer agree on every event, in the same words, on the whole state and on the plan', S.bad.length === 0 && problems.length === 0, JSON.stringify(S.bad.concat(problems).slice(0, 3)));
    }
    ok('the room run was not trivial: ' + roomEvents + ' events, ' + roomSets + ' changes of a room (' + roomSetsApplied + ' taken, ' + sealedLooks + ' for private rooms), ' + ephemeralRefusals + ' posts refused for a room that keeps no chat', roomSets > 60 && roomSetsApplied > 15 && ephemeralRefusals > 0, roomSets + ' ' + roomSetsApplied + ' ' + ephemeralRefusals);
    ok('the room run archived and restored: ' + archives + ' archive events, ' + archivesApplied + ' taken (' + restoresApplied + ' restores), ' + archivedRefusals + ' events refused because the room was archived', archives > 25 && archivesApplied > 12 && restoresApplied > 3 && archivedRefusals > 3, archives + ' ' + archivesApplied + ' ' + restoresApplied + ' ' + archivedRefusals);
  }

  // ================================================================ the cap, by add and by join
  for (const how of ['add', 'join']) {
    const S = sim();
    await S.go(pool[0], 'genesis', { name: 'big-' + how, host: HOST, policy: { join: how === 'join' ? 'open' : 'invite', sealed: true } });
    for (let i = 1; i < cs.MAX_SEALED_MEMBERS; i++) {
      if (how === 'add') await S.go(pool[0], 'member-add', { did: fakeDid(2000 + i) });
      else { const who = pool[1 + (i % 7)]; if (S.hs.members[who.did]) await S.go(pool[0], 'member-add', { did: fakeDid(2000 + i) }); else await S.go(who, 'member-join', {}); }
    }
    const full = Object.keys(S.hs.members).length;
    // the next join is by somebody who is NOT in (a join by one who is in would be refused for that, not for the cap)
    const outsider = { id: await I.makeIdentity({ time: T0 - 2 * HOUR, mailKey: true }) }; outsider.did = outsider.id.did; outsider.cert = await I.signInCert(outsider.id, { aud: AUD, now: T0 - 5 * MIN });
    const CAP = 'This private constellation already holds as many people as it may.';
    const r1 = await S.go(pool[0], 'member-add', { did: fakeDid(5000) }), r2 = await S.go(outsider, 'member-join', {});
    ok('the cap (' + how + '): ' + full + ' people are in, the next add is refused by both in the cap\'s words' + (how === 'join' ? ', and so is the next join (an open constellation)' : '') + ', and nothing differs',
      full === cs.MAX_SEALED_MEMBERS && r1.x.applied === false && r1.x.error === CAP && S.bad.length === 0 && r2.x.applied === false && (how !== 'join' || r2.x.error === CAP), JSON.stringify([full, r1.x.error, r2.x.error, S.bad]));
    const p = cs.plan(S.ss);
    ok('the cap (' + how + '): the first key is planned for all ' + full + ' and the host takes it', p.reason === 'create' && p.sealedTo.length === full && (await S.probe(pool[0], 'epoch', await epochBody(S, p.reason, p.sealedTo, { epoch: 1, prev: null }))));
  }
  // The join rule on its own: a private open constellation takes a person with a mail key and refuses one without, in the same words at both; a constellation
  // that is not private takes both. A person whose log shows no key at the join and who is refused is not stuck with a place in the table.
  {
    const KEY = 'To join a private constellation your identity must have a mail key published; the key is how the group key reaches you.';
    const S = sim(); await S.go(pool[0], 'genesis', { name: 'keyed-join', host: HOST, policy: { join: 'open', sealed: true } });
    const no = await S.go(pool[8], 'member-join', {}), yes = await S.go(pool[1], 'member-join', {});
    ok('a private open constellation: a join with no mail key is refused by both in the same words and leaves nobody pending; one with a key is taken', no.x.applied === false && no.x.error === KEY && yes.x.applied === true
      && !S.hs.members[pool[8].did] && !S.ss.members[pool[8].did] && S.hs.epochPending.length === 1 && S.ss.epochPending.length === 1 && S.bad.length === 0, JSON.stringify([no.x, yes.x, S.bad]));
    const P = sim(); await P.go(pool[0], 'genesis', { name: 'plain-join', host: HOST, policy: { join: 'open' } });
    const p9 = await P.go(pool[9], 'member-join', {});
    ok('a constellation that is not private takes a join with no mail key, at both', p9.x.applied === true && P.bad.length === 0, JSON.stringify([p9.x, P.bad]));
    // a reducer that is not told (no keyed at all) fails shut
    ok('the reducer given no word on a mail key refuses a join into a private constellation', (await (async () => {
      const g = await cs.apply(cs.emptyState(HOST), { id: 'g', type: 'genesis', cx: null, who: pool[0].did, body: { name: 'nokey-test', host: HOST, policy: { join: 'open', sealed: true } } });
      const r = await cs.apply(g.state, { id: 'j', type: 'member-join', cx: 'g', who: pool[1].did, body: {} });
      return r.ok && r.applied === false && r.error === KEY;
    })()), 'not refused');
  }
  // Owners, in fixed order: the host's reader and the reducer give the same answer, in the same words, for each step. (What depends on the parent's people is the host's alone and
  // is tested in the host's own tests/owners.test.js.)
  {
    const S = sim(); await S.go(pool[0], 'genesis', { name: 'owners-fixed', host: HOST, policy: { join: 'open' } });
    for (let i = 1; i <= 9; i++) await S.go(pool[i], 'member-join', {});
    const step = async (label, who, type, body, applied, needle) => {
      const r = await S.go(who, type, body);
      ok('owners: ' + label, r.x.applied === applied && (applied || String(r.x.error).indexOf(needle) >= 0) && S.bad.length === 0, JSON.stringify([r.x, r.y, S.bad]));
    };
    await step('a member cannot make an owner', pool[1], 'owner-add', { did: pool[2].did }, false, 'Only an owner');
    await S.go(pool[0], 'member-add', { did: pool[1].did, role: 'admin' });      // already in: refused, both
    await step('an owner makes an owner', pool[0], 'owner-add', { did: pool[1].did }, true);
    await step('...not twice', pool[0], 'owner-add', { did: pool[1].did }, false, 'already an owner');
    await step('...nor somebody who is not in', pool[0], 'owner-add', { did: fakeDid(3) }, false, 'not in');
    await step('...nor with a field too many', pool[0], 'owner-add', { did: pool[2].did, role: 'owner' }, false, 'who to make an owner');
    await step('an owner may take another owner off', pool[0], 'member-remove', { did: pool[1].did }, true);
    await step('a person who was taken off is not in, so cannot be made an owner', pool[0], 'owner-add', { did: pool[1].did }, false, 'not in');
    await S.go(pool[1], 'member-join', {});
    await step('...once back in', pool[0], 'owner-add', { did: pool[1].did }, true);
    await step('an owner may leave while another remains', pool[1], 'member-remove', { did: pool[1].did }, true);
    await S.go(pool[1], 'member-join', {});
    for (let i = 1; i <= 7; i++) await S.go(pool[0], 'owner-add', { did: pool[i].did });
    ok('owners: eight are owners', Object.keys(S.hs.members).filter((d) => S.hs.members[d].role === 'owner').length === 8 && S.bad.length === 0, JSON.stringify(S.bad));
    await step('a ninth is refused in the same words', pool[0], 'owner-add', { did: pool[8].did }, false, 'at most 8');
        for (let i = 1; i <= 7; i++) await S.go(pool[0], 'member-remove', { did: pool[i].did });
    ok('owners: the others were taken off, one owner is left', Object.keys(S.hs.members).filter((d) => S.hs.members[d].role === 'owner').length === 1 && S.bad.length === 0, JSON.stringify(S.bad));
    await step('the last owner cannot leave', pool[0], 'member-remove', { did: pool[0].did }, false, 'The owner cannot be removed or leave');
    await step('a member cannot make herself an owner', pool[8], 'owner-add', { did: pool[8].did }, false, 'Only an owner');
    await S.go(pool[0], 'member-add', { did: pool[5].did, role: 'admin' });      // 5 is already in as a member: refused, both
    {
      const A = sim(); await A.go(pool[0], 'genesis', { name: 'owners-admin', host: HOST, policy: { join: 'invite' } });
      await A.go(pool[0], 'member-add', { did: pool[2].did, role: 'admin' }); await A.go(pool[0], 'member-add', { did: pool[3].did });
      const other = await A.go(pool[2], 'owner-add', { did: pool[3].did }), self = await A.go(pool[2], 'owner-add', { did: pool[2].did });
      ok('owners: an admin may not make another an owner but may make herself one where no parent is known; both sides say and do the same', other.x.applied === false && /Only an owner/.test(other.x.error) && self.x.applied === true && A.ss.members[pool[2].did].role === 'owner' && A.bad.length === 0, JSON.stringify([other.x, self.x, A.bad]));
    }
    ok('owners: both sides hold the same people and roles at the end', JSON.stringify(Object.keys(S.hs.members).sort().map((d) => [d, S.hs.members[d].role])) === JSON.stringify(Object.keys(S.ss.members).sort().map((d) => [d, S.ss.members[d].role])) && S.bad.length === 0);
  }
  done('cxstate-agreement');
})().catch((e) => { console.error('CRASH', e); process.exit(2); });
