'use strict';
// A constellation's log: the shared space's history, ordered by its home host, every event signed by the person who made it.
//
//   event    an author's statement (statement.js, purpose 'keo-cx-event') { type, cx, body }, signed from their device.
//   receipt  the HOME host's signed record that it took an event in as number `seq`, after receipt `prev`. The receipts form a hash
//            chain, so the host cannot reorder, drop or insert an event later without breaking the chain for anyone who saw it.
//   entry    { receipt, rsig, msg } with the author's proof (bundle) stored beside it by reference.
//
// Who is trusted with what (the point of the design, compared to a host that simply stores rows):
//   - The author's HOST (the one the person registered with) cannot forge their posts: the signature is the person's device key.
//   - The HOME host orders events and says when they arrived. It can refuse, delay or withhold, and it can lie about order or show
//     two readers two histories (equivocate): the chain makes that provable (equivocation), it does not make it impossible.
//   - A REMOTE host that only keeps a copy for its own members checks every entry itself (verifyEntry): the home host's signature on
//     the receipt, the chain, the author's statement as of the moment it was received, and the rule that lets this author do this
//     (who may add whom, who may post). It never has to believe the home host about who was allowed to do what.
//
// Time: an author may be offline for hours, so an event is judged as of the host's receipt, not as of now (statement.js `received`),
// and receipts may not go back in time (a late entry cannot be dated earlier to resurrect an expired certificate).
//
// What this does NOT settle (see DESIGN.md): two readers behind the same log disagree if one has heard that an author's device was
// removed and the other has not (the entry is `disputed` for one and applied for the other); moving a constellation to another
// home host; content larger than a small text event (large and collaborative content are separate objects, referenced by hash).
const kd = require('../vendor/keo-did.js');
const ke = require('../vendor/keo-epoch.js');
const cardlib = require('../vendor/keo-cxpost.js');
const cr = require('../vendor/keo-cxroom.js');
const hostkey = require('./hostkey.js');
const names = require('./names.js');
const st = require('./statement.js');

const EVENT_PURPOSE = 'keo-cx-event', RECEIPT_PURPOSE = 'cx-receipt';
const EVENT_QUEUE_MS = 24 * 60 * 60 * 1000;
const MAX_TEXT = 8000;
// A SEALED constellation (policy.sealed) keeps its posts under a group key that only its members hold (keo-epoch.js, the vendored library). The host
// never holds or sees a key: it checks that each `epoch` event has the right SHAPE and gives a key to the right PEOPLE, and it refuses a sealed post
// until a key exists that was made after the last change in who is in. A sealed post's text is at most MAX_TEXT characters of up to four bytes each.
// MAX_SEALED_MEMBERS is the most people one key change may be made for, so it is also the most a sealed constellation may hold. The key change's copies
// travel in the one request that carries the event (MAX_BODY in server.js): measured, 306 people fit beside a small proof of the author and fewer beside a
// large one (see DESIGN.md section 17).
const MAX_SEALED_MEMBERS = ke.MAX_SEALS, MAX_SEALED_BYTES = MAX_TEXT * 4;
const TYPES = ['genesis', 'member-add', 'member-join', 'member-remove', 'owner-add', 'post', 'epoch', 'room-set', 'room-archive'];
const JOIN_POLICIES = ['open', 'invite'];
const ROLES = ['member', 'admin'];
// A constellation starts with one owner (whoever made it) and an owner may make others (`owner-add`). The most it may have is small on purpose: the host lists the owners
// of a room whenever somebody tries to leave its parent, and an owner is a person who can take anybody else off, so a long list would be a long list of such people.
const MAX_OWNERS = 8;

const enc = new TextEncoder();
const clone = (x) => structuredClone(x);
async function receiptHash(r) { return kd.b64u(await kd.sha256(enc.encode(kd.canonicalJson(r)))); }

// A state has a small part (who is in, where the chain ends) and two parts that only ever grow: `seen` (every event id taken in, so that a
// replayed event is refused) and `posts` (every post's text). A READER keeps all of it (a full state). A HOME HOST keeps only the small part
// (`light`): it asks the database whether it knows an event (ctx.knows) and the posts are in its entries table, so the row it rewrites for each
// post does not grow with the log. A state without `seen` is judged by ctx.knows alone; a host that gives no ctx.knows would accept replays.
// A light state also keeps no member list: the host holds those in their own table (one row per member) and answers `ctx.member(did)`, and
// `memberCount` stands in for the list's length. Without that, every post rewrote the whole list (measured: the store's part of a post went from
// about 1 ms at 10 members to 21 ms at 10,000 and 320 ms at 100,000). A light state given no ctx.member sees nobody as a member, so it refuses
// everything but a first event (it fails shut; a missing ctx.knows, by contrast, would let a replay through).
function emptyState(host, o) {
  const light = !!(o && o.light);
  const s = { host, cx: null, name: null, policy: null, seq: 0, head: null, lastReceived: 0, disputed: [] };
  if (light) s.memberCount = 0; else { s.members = {}; s.seen = {}; s.posts = []; }
  return s;
}

// How an entry reads and changes who is in. A state that holds its members is changed in place; one that does not (a light state) is told
// by the entry's `changes` list, which the host writes to its members table in the same transaction as the entry.
const memberOf = (state, ctx, did) => (state.members ? state.members[did] : ctx.member ? ctx.member(did) : undefined);
function setMember(s, ch, did, v) { if (s.members) s.members[did] = v; else { s.memberCount++; ch.push({ did, role: v.role, seq: v.seq }); } }
function delMember(s, ch, did) { if (s.members) delete s.members[did]; else { s.memberCount--; ch.push({ did, remove: true }); } }

// A person who is already in becomes an owner: nothing else about them changes (a light state's member count does not move; the host's table is told by the change).
function setRole(s, ch, did, role, seq) { if (s.members) s.members[did] = { role, seq }; else ch.push({ did, role, seq }); }
// The owners, as a list of DIDs: from a full state's members, or from the host (ctx.owners) for a light one. null when it cannot be told: a rule that needs the list then
// refuses, so a caller that forgets to give it fails shut.
function ownersOf(state, ctx) {
  if (state.members) return Object.keys(state.members).filter((d) => state.members[d].role === 'owner');
  return ctx.owners ? ctx.owners() : null;
}

const memberTotal = (state) => (state.members ? Object.keys(state.members).length : state.memberCount);
const isObj = (x) => x && typeof x === 'object' && !Array.isArray(x);
const exactKeys = (o, allowed) => Object.keys(o).every((k) => allowed.indexOf(k) >= 0);

// Decides whether this statement may be applied to `state`. Resolves { ok: true, apply(state, cx) } or { ok: false, error }.
// ctx: { host, pin, maxQueue? }. `receivedMs` is when the home host took it in.
async function judge(state, msg, bundle, receivedMs, ctx) {
  const fail = (m) => ({ ok: false, error: m });
  const v = await st.verifyStatement(msg, bundle, { audience: names.originOf(ctx.host), purposes: [EVENT_PURPOSE], now: receivedMs, received: receivedMs, maxQueue: ctx.maxQueue || EVENT_QUEUE_MS, pin: ctx.pin });
  if (!v.ok) return fail(v.error);
  const h = v.hello, who = v.did, id = await st.helloHash(h), seq = state.seq + 1;
  if (TYPES.indexOf(h.type) < 0) return fail('That is not a kind of event.');
  if (!isObj(h.body)) return fail('That event has no body.');
  if ((state.seen && state.seen[id]) || (ctx.knows && ctx.knows(id))) return fail('That event is already in the log.');
  const me = memberOf(state, ctx, who);
  // A room's people must be people of its parent at the moment they come in (see the genesis), and they must still be while they act: a person taken out of
  // the parent (or who left it) stays in the room's list, so that the room's owner or an admin can take them out and, in a private room, make a fresh key, but
  // the host takes nothing else from them (a post, an add, a key change, a setting) and gives them no call (server.js callTicket). They may still take
  // themselves out of the room. Only the home host can see the parent's people, so a reader with no ctx.parent does not ask: this is a rule of what the
  // host takes in, never of what a log means, and nothing it refuses is ever in a log.
  const inParent = (did) => { if (state.parent === undefined || !ctx.parent) return true; const p = ctx.parent(state.parent); return !!(p && p.member(did)); };
  let effect;
  if (h.type === 'genesis') {
    if (state.seq !== 0) return fail('A constellation is started once.');
    if (h.cx !== null) return fail('A first event belongs to no constellation yet.');
    const b = h.body;
    if (!exactKeys(b, ['name', 'host', 'policy', 'parent', 'room']) || !isObj(b.policy) || !exactKeys(b.policy, ['join', 'sealed', 'history'])) return fail('That constellation is not described properly.');
    const ne = names.nameError(b.name);
    if (ne) return fail(ne);
    if (b.host !== ctx.host) return fail('That constellation names another host as its home.');
    // A ROOM is a constellation with a `parent`: the name of a constellation on this same host. The link is a rule of the HOME HOST, not of the log: only
    // the host can look at the parent's people (ctx.parent), so a reader that holds this log alone, and a mirror, take the field as it stands and check only
    // its shape. A host that gives no ctx.parent is such a reader. The host's own rules for a room: the parent is a constellation here that is not itself a
    // room, whoever starts the room is an owner or an admin of it, and a room of a private constellation is private too (otherwise a plain post in the room
    // would put in the open what its constellation keeps closed).
    if (b.parent !== undefined) {
      const pe = typeof b.parent === 'string' ? names.nameError(b.parent) : 'A room names the constellation it belongs to.';
      if (pe) return fail(pe);
      if (ctx.parent) {
        const p = ctx.parent(b.parent);
        if (!p) return fail('There is no such constellation here to make a room in.');
        if (p.room) return fail('A room cannot hold rooms.');
        const pm = p.member(who);
        if (!pm || (pm.role !== 'owner' && pm.role !== 'admin')) return fail('Only an owner or an admin of a constellation may make a room in it.');
        if (p.sealed && !b.policy.sealed) return fail('A room of a private constellation must be private too.');
      }
    }
    // A room's settings the host enforces (keo-cxroom.js): voice, video, whether its chat is kept. A room's look (title, activity line, pinned) is set after
    // the genesis by a `room-set`, because in a private room it is sealed under a key that does not exist yet.
    if (b.room !== undefined) {
      if (b.parent === undefined) return fail('Only a room has those settings.');
      if (!isObj(b.room) || !exactKeys(b.room, cr.MECHANICS)) return fail('That room is not described properly.');
      const rw = cr.mechanicsError(b.room);
      if (rw) return fail(rw);
    }
    if (JOIN_POLICIES.indexOf(b.policy.join) < 0) return fail('That is not a way to join.');
    for (const k of ['sealed', 'history']) if (b.policy[k] !== undefined && typeof b.policy[k] !== 'boolean') return fail('That constellation is not described properly.');
    if (b.policy.history && !b.policy.sealed) return fail('Only a private constellation has a past to share with new members.');
    // the state holds only what is on: a constellation made as before is byte for byte what it was
    effect = (s, cx, ch) => {
      s.cx = cx; s.name = b.name; s.policy = { join: b.policy.join };
      if (b.parent !== undefined) s.parent = b.parent;
      if (b.room !== undefined) { const m = cr.mechanicsOf(b.room); if (Object.keys(m).length) s.room = m; }   // only what is on, like the policy
      if (b.policy.sealed) { s.policy.sealed = true; if (b.policy.history) s.policy.history = true; s.epoch = { n: 0, id: null }; s.epochPending = []; s.epochFresh = false; }
      setMember(s, ch, who, { role: 'owner', seq });
    };
  } else {
    if (state.cx === null) return fail('There is no constellation yet.');
    if (h.cx !== state.cx) return fail('That event is for another constellation.');
    const b = h.body;
    // somebody who is not in the room is told the room's own words below (so a join, which only a person who is not in can make, is not judged here); a person leaving the room by themselves is always let go
    if (me && !(h.type === 'member-remove' && b.did === who) && !inParent(who)) return fail('You are no longer in the constellation this room belongs to, so you can do nothing more in it except leave.');
    // An ARCHIVED room (`room-archive`) is read-only: it takes no post, no addition, no join and no change of its settings until it is restored. People may still leave or
    // be taken off, owners may still be made, and a key change may still be made (a person who left must not keep a key that is never renewed): those change who is in, not
    // what the room says.
    if (state.archived && (h.type === 'post' || h.type === 'member-add' || h.type === 'member-join' || h.type === 'room-set')) return fail('This room is archived. Restore it first.');
    if (h.type === 'member-add') {
      if (!exactKeys(b, ['did', 'role']) || !kd.parseDid(b.did)) return fail('That does not say who to add.');
      const role = b.role === undefined ? 'member' : b.role;
      if (ROLES.indexOf(role) < 0) return fail('That is not a role.');
      if (!me || (me.role !== 'owner' && me.role !== 'admin')) return fail('Only an owner or an admin may add somebody.');
      if (role === 'admin' && me.role !== 'owner') return fail('Only the owner may add an admin.');
      if (memberOf(state, ctx, b.did)) return fail('That person is already in.');
      if (!inParent(b.did)) return fail('Only people in the constellation this room belongs to may be added to it.');
      if (state.policy.sealed && memberTotal(state) >= MAX_SEALED_MEMBERS) return fail('This private constellation already holds as many people as it may.');
      effect = (s, cx, ch) => { setMember(s, ch, b.did, { role, seq }); if (s.policy.sealed) s.epochPending.push(b.did); };
    } else if (h.type === 'member-join') {
      if (!exactKeys(b, [])) return fail('A join says nothing more.');
      if (state.policy.join !== 'open') return fail('This constellation is joined by invitation.');
      if (me) return fail('You are already in.');
      if (!inParent(who)) return fail('To join this room you must be in the constellation it belongs to.');
      if (state.policy.sealed && memberTotal(state) >= MAX_SEALED_MEMBERS) return fail('This private constellation already holds as many people as it may.');
      // A private constellation's key reaches a person sealed to their mail key, and the host cannot ask anybody else for it later: somebody who joins with no
      // published key would leave every key change that must include them impossible to make until they are removed. The author's own verified identity
      // is part of this statement, so this is checked here and the same way by every reader. (An admin's add names only a DID: that case is the adder's check.)
      if (state.policy.sealed && !(v.state && v.state.encryption)) return fail('To join a private constellation your identity must have a mail key published; the key is how the group key reaches you.');
      effect = (s, cx, ch) => { setMember(s, ch, who, { role: 'member', seq }); if (s.policy.sealed) s.epochPending.push(who); };
    } else if (h.type === 'member-remove') {
      if (!exactKeys(b, ['did']) || !kd.parseDid(b.did)) return fail('That does not say who to remove.');
      const target = memberOf(state, ctx, b.did);
      if (!target) return fail('That person is not in.');
      const self = b.did === who;
      if (target.role === 'owner') {
        // An owner leaves, or is taken off, only while another owner remains: the last owner can neither. Who may take an owner off is an owner, never an admin; and the host
        // lets an owner take another one off a ROOM only when that one is no longer in the constellation the room belongs to (below), because that is the one case where
        // the room has an owner who cannot act and nobody else can end it. A reader that holds the log alone does not know the parent's people, so for it this is the owner's rule only.
        const owners = ownersOf(state, ctx);
        if (!owners || owners.length < 2) return fail('The owner cannot be removed or leave.');
        if (!self) {
          if (!me || me.role !== 'owner') return fail('You may not remove that person.');
          if (ctx.parent && (state.parent === undefined || inParent(b.did))) return fail(state.parent === undefined ? 'An owner of a constellation cannot be taken off by another owner.' : 'That owner is still in the constellation this room belongs to, so only they can leave.');
        }
      } else if (!self && !(me && (me.role === 'owner' || (me.role === 'admin' && target.role === 'member')))) return fail('You may not remove that person.');
      // Leaving a constellation while owning a room of it: the room would be left with an owner who is no longer in the parent and can do nothing there but leave, so the
      // host does not take the leaving unless somebody else who owns the room is still in this constellation (ctx.ownsRooms: the rooms of this one where that is not so).
      if (self && ctx.ownsRooms && state.name !== null) {
        const rooms = ctx.ownsRooms(state.name, who);
        if (rooms.length) return fail('You own ' + (rooms.length === 1 ? 'the room ' + rooms[0] : rooms.length + ' rooms, among them ' + rooms[0]) + ' in this constellation, and nobody else who owns ' + (rooms.length === 1 ? 'it' : 'them') + ' is still in it. Make another owner of ' + (rooms.length === 1 ? 'it' : 'them') + ' before you leave.');
      }
      effect = (s, cx, ch) => { delMember(s, ch, b.did); if (s.policy.sealed) { s.epochPending = s.epochPending.filter((d) => d !== b.did); s.epochFresh = true; } };
    } else if (h.type === 'owner-add') {
      // An owner makes somebody who is already in an owner too. One more way in, for a room whose owners have all left its parent (a rule of the host, as the parent link is): an
      // ADMIN of the room makes THEMSELVES an owner, so that somebody who can act is there to take the ones who left off and renew a private room's key. A person made an
      // owner of a room must be in its parent. Nothing about the key changes: the person already holds it.
      if (!exactKeys(b, ['did']) || !kd.parseDid(b.did)) return fail('That does not say who to make an owner.');
      const target = memberOf(state, ctx, b.did);
      if (!target) return fail('That person is not in.');
      if (target.role === 'owner') return fail('That person is already an owner.');
      const owners = ownersOf(state, ctx);
      if (!owners) return fail('This host cannot tell who owns it, so nobody can be made an owner.');
      if (owners.length >= MAX_OWNERS) return fail('A constellation may have at most ' + MAX_OWNERS + ' owners.');
      if (!me || me.role !== 'owner') {
        if (!(me && me.role === 'admin' && b.did === who)) return fail('Only an owner may make somebody an owner.');
        if (ctx.parent) {
          if (state.parent === undefined) return fail('Only an owner may make somebody an owner.');
          if (owners.some((d) => inParent(d))) return fail('This room still has an owner in the constellation it belongs to, so only an owner may make somebody an owner.');
        }
      }
      if (!inParent(b.did)) return fail('Only people in the constellation this room belongs to may be made owners of it.');
      effect = (s, cx, ch) => setRole(s, ch, b.did, 'owner', target.seq);
    } else if (h.type === 'epoch') {
      // Who the key is given to is checked here; the keys themselves are never opened. A fresh key (create, remove, rekey) goes to everybody who is in,
      // and an add (the key stepped on one way from the last) goes to exactly the people added since the last epoch. An add after somebody left is
      // refused: stepping on would let the one who left work the next key out.
      if (!state.policy.sealed) return fail('This constellation is not private, so it has no key.');
      if (!me || (me.role !== 'owner' && me.role !== 'admin')) return fail('Only an owner or an admin may change the key.');
      const last = state.epoch, why = ke.epochError(b, { space: state.cx, epoch: last.n + 1, prev: last.id, maxSeals: MAX_SEALED_MEMBERS });
      if (why) return fail('That key change ' + why + '.');
      if (b.history !== !!state.policy.history) return fail('That key change does not keep to whether new members read the past.');
      // The event does not list the people (nor hold the copies): it names how many and a hash of who. The host works the list out from what IT holds and
      // compares: so a mirror, which never sees the copies, checks this too.
      let expected;
      if (b.reason === 'add') {
        if (state.epochFresh) return fail('Somebody has left, so the key must be made fresh, not stepped on.');
        expected = state.epochPending.slice().sort();
      } else {
        expected = state.members ? Object.keys(state.members).sort() : (ctx.memberList ? ctx.memberList().slice().sort() : null);
        if (!expected) return fail('This host cannot list who is in.');
      }
      const wrong = b.reason === 'add' ? 'That key change must give the key to exactly the people added since the last one.' : 'That key change must give the key to everybody who is in.';
      let theirs = null;
      try { theirs = expected.length ? await ke.membersHash(expected) : null; } catch (e) { theirs = null; }
      if (theirs === null || b.members.count !== expected.length || b.members.hash !== theirs) return fail(wrong);
      effect = (s) => { s.epoch = { n: b.epoch, id }; s.epochPending = []; s.epochFresh = false; };
    } else if (h.type === 'room-archive') {
      // Archiving takes a room off every list and makes it read-only; restoring undoes it. By the room's owner or an admin, nothing else in the body, and only a change
      // (archiving an archived room, or restoring one that is not, is refused so that the log holds no event that did nothing). Only a room can be archived.
      if (state.parent === undefined) return fail('Only a room can be archived.');
      if (!me || (me.role !== 'owner' && me.role !== 'admin')) return fail('Only an owner or an admin may archive or restore the room.');
      if (!exactKeys(b, ['archived']) || typeof b.archived !== 'boolean') return fail('That is not an archive or a restore.');
      if (b.archived === !!state.archived) return fail(b.archived ? 'This room is already archived.' : 'This room is not archived.');
      effect = (s) => { if (b.archived) s.archived = true; else delete s.archived; };
    } else if (h.type === 'room-set') {
      // The settings of a room, all at once (a field left out is off; `join`, left out, is unchanged), by the room's owner or an admin. The settings the host
      // enforces are in the clear. The look is in the clear in a room that is not private; in a private one it is a sealed body, checked for its shape and
      // its key as a post is, and opened only by the room's people.
      if (state.parent === undefined) return fail('Only a room has settings.');
      if (!me || (me.role !== 'owner' && me.role !== 'admin')) return fail('Only an owner or an admin may change the room.');
      const sealedRoom = !!state.policy.sealed;
      if (!exactKeys(b, sealedRoom ? ['voice', 'video', 'ephemeral', 'join', 'sealed'] : ['voice', 'video', 'ephemeral', 'join', 'title', 'activity', 'pinned'])) return fail('That is not a change to a room.');
      const rw = cr.mechanicsError(b);
      if (rw) return fail(rw);
      if (b.join !== undefined && JOIN_POLICIES.indexOf(b.join) < 0) return fail('That is not a way to join.');
      if (sealedRoom) {
        if (ke.bodyError(b.sealed, cr.MAX_LOOK_BYTES)) return fail('That is not a change to a room.');
        if (state.epoch.n === 0) return fail('This room has no key yet.');
        if (state.epochFresh || state.epochPending.length) return fail('The key has not been renewed since people came or left; try again in a moment.');
        if (b.sealed.epoch !== state.epoch.n) return fail('That change is sealed under another key.');
      } else {
        const look = {};
        for (const k of cr.LOOK_FIELDS) if (b[k] !== undefined) look[k] = b[k];
        const lw = cr.lookError(look);
        if (lw) return fail(lw);
      }
      // `look` is the place in the log of the entry that holds the look (a reader fetches it from there; the state does not carry it, so that the row a host
      // rewrites for every post stays small)
      effect = (s) => { const m = cr.mechanicsOf(b); m.look = seq; s.room = m; if (b.join !== undefined) s.policy.join = b.join; };
    } else {
      if (!me) return fail('Only a member may post.');
      if (state.room && state.room.ephemeral) return fail('This room does not keep its chat.');
      if (state.policy.sealed) {
        if (!exactKeys(b, ['kind', 'sealed']) || b.kind !== 'sealed' || ke.bodyError(b.sealed, MAX_SEALED_BYTES)) return fail('That is not a post.');
        if (state.epoch.n === 0) return fail('This constellation has no key yet.');
        if (state.epochFresh || state.epochPending.length) return fail('The key has not been renewed since people came or left; try again in a moment.');
        if (b.sealed.epoch !== state.epoch.n) return fail('That post is sealed under another key.');
        effect = (s) => { if (s.posts) s.posts.push({ seq, did: who, sealed: b.sealed }); };
      } else if (isObj(b) && b.kind === 'card') {
        // A PUBLIC post: a postcard in the clear, which everybody who can read the log can read. The host checks its shape with the same function a
        // device uses (vendor/keo-cxpost.js), and its size by the limit a sealed post has, so that what is posted here is always something a device draws.
        if (!exactKeys(b, ['kind', 'card'])) return fail('That is not a post.');
        const why = cardlib.cardError(b.card);
        if (why) return fail(why);
        if (Buffer.byteLength(JSON.stringify(b.card)) > cardlib.MAX_POST_BYTES) return fail('That card is too long to post.');
        effect = (s) => { if (s.posts) s.posts.push({ seq, did: who, card: b.card }); };
      } else {
        if (!exactKeys(b, ['kind', 'text']) || b.kind !== 'text' || typeof b.text !== 'string' || b.text.length < 1 || b.text.length > MAX_TEXT) return fail('That is not a post.');
        effect = (s) => { if (s.posts) s.posts.push({ seq, did: who, text: b.text }); };
      }
    }
  }
  return { ok: true, id, apply: (s, cx, ch) => { effect(s, cx, ch); if (s.seen) s.seen[id] = seq; } };
}

// A reader's side: checks one entry against the state so far. -> { ok: true, state, applied, error? } or { ok: false, error } (a
// STRUCTURAL fault: the host's own signature, chain or hashes are wrong, which an honest host never produces). An entry whose
// statement or rule fails is `applied: false` and recorded in state.disputed: the chain is still the host's true record of what it
// took in, so it still advances; the entry just has no effect.
// ctx: { host, hostKeyZ32, pin, now? (ms; receipts dated beyond now + skew are refused when given), inPlace?, knows?, member? }; bundles: { [ref]: bundle }.
// ctx.member(did) -> { role, seq } or undefined: who is in, for a light state (which holds no list). A light state's result also carries `changes`,
// the members set ({ did, role, seq }) or removed ({ did, remove: true }) by the entry, for the host to write with it.
// By default `state` is left as it was and the result is a copy (the whole state is copied: cost grows with the log, so this is for tests and
// for one-off checks). With ctx.inPlace the result IS `state`, changed, and nothing is copied: for a caller that never goes back to the old
// state (a host that reloads its row for every request, a pull, a replay). All checks happen before the first change, so a refusal
// (`ok: false`) leaves it untouched, but after an exception that is caught here an in-place caller must drop the state. ctx.knows(id) says
// whether an event id is already in the log, for a light state that holds no `seen` (see emptyState).
async function verifyEntry(state, entry, bundles, ctx) {
  const fail = (m) => ({ ok: false, error: m });
  try {
    const r = entry && entry.receipt;
    if (!isObj(r) || r.v !== 1 || r.type !== 'receipt' || typeof entry.rsig !== 'string' || !isObj(entry.msg) || !isObj(entry.msg.hello)) return fail('That is not a log entry.');
    if (r.host !== ctx.host) return fail('That receipt is from another host.');
    if (r.seq !== state.seq + 1) return fail('That receipt does not follow the last one (seq).');
    if (r.prev !== state.head) return fail('That receipt does not point at the last one (prev).');
    if (!(await hostkey.verifyHost(ctx.hostKeyZ32, RECEIPT_PURPOSE, r, entry.rsig))) return fail('The host did not sign that receipt.');
    const received = Date.parse(r.receivedAt);
    if (!(received > 0)) return fail('That receipt has no time.');
    if (received < state.lastReceived) return fail('That receipt is dated before the one before it.');
    if (ctx.now !== undefined && received > ctx.now + st.SKEW_MS) return fail('That receipt is dated in the future (check the clock).');
    const id = await st.helloHash(entry.msg.hello);
    if (r.event !== id) return fail('That receipt is for a different event.');
    if (r.cx !== (r.seq === 1 ? id : state.cx)) return fail('That receipt is for another constellation.');
    const bundle = bundles && bundles[entry.msg.hello.bundle];
    const head = await receiptHash(r);
    const j = bundle ? await judge(state, entry.msg, bundle, received, ctx) : null;   // judge only reads `state`
    const next = ctx.inPlace ? state : clone(state);
    next.seq = r.seq; next.head = head; next.lastReceived = received;
    if (!bundle) {
      next.disputed.push({ seq: r.seq, error: 'the author\'s proof was not sent' });
      return { ok: true, state: next, applied: false, error: 'the author\'s proof was not sent' };
    }
    if (!j.ok) { next.disputed.push({ seq: r.seq, error: j.error }); return { ok: true, state: next, applied: false, error: j.error }; }
    const changes = [];
    j.apply(next, r.cx, changes);
    return { ok: true, state: next, applied: true, changes };
  } catch (e) {
    return fail('That entry could not be checked.');
  }
}

// The home host's side: judges a new statement, and if it is allowed signs a receipt for it. -> { ok: true, entry, bundle, state }
// or { ok: false, error }. Takes the entry through verifyEntry, the code every reader uses, so a host and a reader cannot disagree
// about what an entry does. ctx: { host, hostKey, pin, now, inPlace?, knows? } (the last two as for verifyEntry; with inPlace, `state` is
// changed only when the entry is taken in). ctx.owners() -> the owners' DIDs, for a light state that holds no list (an owner is only taken off, or made, while the list can be read); ctx.ownsRooms(name, did) -> the
// names of the rooms of the constellation `name` that `did` owns and where no other owner is still in `name` (a person leaving a constellation is refused while there are any).
// ctx.parent(name) is the home host's view of a constellation it holds, for the rules of a room:
// undefined when there is none, else { room (is it itself a room), sealed, member(did) -> { role, seq } or undefined }.
async function submit(state, msg, bundle, ctx) {
  const received = ctx.now, id = msg && msg.hello && (await st.helloHash(msg.hello));
  const j = await judge(state, msg, bundle, received, ctx);
  if (!j.ok) return j;
  // The copies of a key change are not in the statement (it holds a commitment to them): the host that takes the event in is handed them beside it and
  // checks that they are the ones the commitment names. A reader that only holds the log never sees them and checks the rest.
  if (msg.hello.type === 'epoch') {
    const ce = await ke.copiesError(msg.hello.body, ctx.copies);
    if (ce) return { ok: false, error: 'Those key copies are not valid: ' + ce + '.' };
  } else if (ctx.copies !== undefined) return { ok: false, error: 'Key copies go with a key change only.' };
  const receipt = { v: 1, type: 'receipt', host: ctx.host, cx: state.seq === 0 ? j.id : state.cx, seq: state.seq + 1, prev: state.head, event: id, receivedAt: new Date(received).toISOString() };
  const rsig = await hostkey.signHost(ctx.hostKey.privateKey, RECEIPT_PURPOSE, receipt);
  const entry = { receipt, rsig, msg };
  const r = await verifyEntry(state, entry, { [msg.hello.bundle]: bundle }, { host: ctx.host, hostKeyZ32: ctx.hostKey.publicZ32, pin: ctx.pin, inPlace: ctx.inPlace, knows: ctx.knows, member: ctx.member, memberList: ctx.memberList, parent: ctx.parent, owners: ctx.owners, ownsRooms: ctx.ownsRooms });
  if (!r.ok) return r;
  if (!r.applied) return { ok: false, error: r.error };
  return { ok: true, entry, bundle, state: r.state, changes: r.changes };
}

// Replays a whole log from the start. -> { ok, state, entries (how many), disputed } or { ok: false, error, at }.
// The state is built in place (every state on the way is thrown away anyway), so the cost of an entry does not grow with the log.
async function replay(entries, bundles, ctx) {
  let state = emptyState(ctx.host);
  const c = Object.assign({}, ctx, { inPlace: true });
  for (let i = 0; i < entries.length; i++) {
    const r = await verifyEntry(state, entries[i], bundles, c);
    if (!r.ok) return { ok: false, error: r.error, at: i + 1 };
    state = r.state;
  }
  return { ok: true, state, entries: entries.length, disputed: state.disputed.slice() };
}

// The receipts' hashes, in order: what two readers compare to see whether they were shown the same history.
async function chainOf(entries) { const out = []; for (const e of entries) out.push(await receiptHash(e.receipt)); return out; }
// Same rule as the identity log book (keo-did.js compareLogs), over receipt hashes.
function compareChains(kept, shown) {
  if (!kept) return { status: 'new' };
  const n = Math.min(kept.length, shown.length);
  for (let i = 0; i < n; i++) if (kept[i] !== shown[i]) return { status: 'fork', at: i + 1 };
  return { status: shown.length > kept.length ? 'extended' : shown.length === kept.length ? 'same' : 'shorter' };
}
// Two receipts of one host for the same place in one constellation that disagree: the host signed two histories. Anybody who holds
// both can show it to anybody else, and it needs no trust in the one who shows it.
async function equivocation(a, b, hostKeyZ32) {
  const ra = a && a.receipt, rb = b && b.receipt;
  if (!isObj(ra) || !isObj(rb)) return { ok: false, error: 'Not receipts.' };
  if (ra.host !== rb.host || ra.cx !== rb.cx || ra.seq !== rb.seq) return { ok: false, error: 'Those receipts are not for the same place.' };
  if (kd.canonicalJson(ra) === kd.canonicalJson(rb)) return { ok: false, error: 'Those are the same receipt.' };
  if (!(await hostkey.verifyHost(hostKeyZ32, RECEIPT_PURPOSE, ra, a.rsig)) || !(await hostkey.verifyHost(hostKeyZ32, RECEIPT_PURPOSE, rb, b.rsig))) return { ok: false, error: 'One of them is not signed by the host.' };
  return { ok: true, host: ra.host, cx: ra.cx, seq: ra.seq };
}

module.exports = { EVENT_PURPOSE, RECEIPT_PURPOSE, EVENT_QUEUE_MS, MAX_TEXT, MAX_SEALED_MEMBERS, emptyState, judge, verifyEntry, submit, replay, chainOf, compareChains, equivocation, receiptHash };
