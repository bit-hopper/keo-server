'use strict';
// Who runs this host, and how it takes in new names.
//
// An ADMIN is an identity (a DID), proved the way every other call to this host is proved: a signed statement from the person's device
// (lib/statement.js). There is no password and no separate login site: the person does it from their own webputer. There is one OWNER and
// the admins the owner adds. Both may decide who is let in; only the owner changes the admins. (Handing the host to somebody else is not built.)
//
// HOW THE FIRST OWNER IS NAMED. A host with no owner makes a one-time CODE when it starts and prints it on its console, which only the person
// who runs the host can read; `node bin/keo-server.js admin-code --data <folder>` makes a new one. The identity that presents the code in a
// signed `claim` becomes the owner, and the code is gone. The host keeps only a hash of the code, so a copy of the database does not give one
// away; a code lives for CODE_TTL_MS. It is 100 bits: guessing is not the way in, and the write rate limit makes it slower still.
//
// WHAT NEW PEOPLE MEET (the registration policy, kept in the database, `open` until an admin says otherwise):
//   open       a name is given to whoever claims it (the way a host has always worked)
//   approval   a claim is not granted: it becomes a REQUEST that the admins see. When an admin approves it, the person CLAIMS AGAIN, and that
//              claim is granted. (The host does not grant from the stored request: a record that a reader checks must rest on a claim made
//              no more than an hour before the host signed it, handles.js CLAIM_QUEUE_MS, and an approval may come days later. So the host
//              keeps only "this identity asked for this name" and the person's own device makes the fresh statement.)
//   closed     no name is given to anybody new
// An identity that holds a name here and claims it again (a refresh) is never held up by the policy.
//
// Every admin call is ONE statement to POST /admin: { msg, bundle } with purpose 'keo-host-admin' and the fields `op` and the op's own (the
// target of an op is `target` or `name`, never `did`: `did` in a statement is the one who signs). A read is a statement too, because the answers are not public.
// Replays: every statement's nonce is used once; a WRITE must also be later than the last write taken from that admin (kept in the database, so it
// holds across a restart). A read has no such rule, so that two reads made at once are not refused for arriving out of order; a read captured on the
// wire and replayed within the ten minutes it is fresh, after a restart, would be answered (the wire is TLS; there is no other way to see one).
//
// Not for: anything a person does to THEIR OWN names or constellations (those stay with their owners; an admin cannot read or change a private
// constellation, and cannot give a name to a different identity once it was given).
const nodeCrypto = require('node:crypto');
const kd = require('../vendor/keo-did.js');
const names = require('./names.js');
const st = require('./statement.js');

const ADMIN_PURPOSE = 'keo-host-admin';
const POLICIES = ['open', 'approval', 'closed'];
const CODE_ALPHABET = '0123456789ABCDEFGHJKMNPQRSTVWXYZ', CODE_LEN = 20;   // 32 symbols of 5 bits each: 100 bits (no I, L, O or U: they are not mistaken for others)
const CODE_TTL_MS = 24 * 60 * 60 * 1000;
const ADMIN_QUEUE_MS = 10 * 60 * 1000;        // how old an admin statement may be when it arrives (as the listing's)
const MAX_ADMINS = 20;
const MAX_REQUESTS = 1000;                     // rows in `requests` (waiting, approved and declined together)
const PENDING_KEEP_MS = 90 * 24 * 60 * 60 * 1000, DECIDED_KEEP_MS = 30 * 24 * 60 * 60 * 1000;   // an unanswered request, and an answer (approval or decline), are forgotten after this
const REQUESTS_PAGE = 200, NAMES_PAGE = 100;

// A code as a person types it: capitals, any dashes and spaces, O read as 0 and I or L as 1 (as Crockford's base 32). null when it cannot be one.
function normalizeCode(s) {
  if (typeof s !== 'string' || s.length > 64) return null;
  const t = s.toUpperCase().replace(/[^0-9A-Z]/g, '').replace(/O/g, '0').replace(/[IL]/g, '1');
  return t.length === CODE_LEN && [...t].every((c) => CODE_ALPHABET.indexOf(c) >= 0) ? t : null;
}
function newCode() {
  const b = nodeCrypto.randomBytes(CODE_LEN);
  let t = '';
  for (let i = 0; i < CODE_LEN; i++) t += CODE_ALPHABET[b[i] & 31];   // 256 is a multiple of 32, so every symbol is equally likely
  return t.match(/.{5}/g).join('-');
}
const hashCode = (norm) => nodeCrypto.createHash('sha256').update('keo-host-admin-code\n' + norm).digest('hex');

// o: { store, host, origin, clock () => ms, pin (the log book's offer), lock (key, fn), firstUse (nonce => bool) }
function makeAdmin(o) {
  const { store, host, origin, clock } = o;
  const OPS = {};   // op name -> { role: null | 'admin' | 'owner' (who may), write: bool, run }. Per host: the ops close over this host's store
  const fail = (status, error) => ({ status, error });
  const okay =(body) => ({ status: 200, body: Object.assign({ ok: true }, body) });

  const registration = () => { const p = store.meta('registration'); return POLICIES.indexOf(p) >= 0 ? p : 'open'; };

  // Makes a fresh code if there is no owner (and replaces any earlier one: only the hash was kept, so an old one cannot be shown again). -> the code, or null.
  function issueCode() {
    if (store.hasOwner()) return null;
    const code = newCode();
    store.setMeta('admin-code', JSON.stringify({ hash: hashCode(normalizeCode(code)), time: clock() }));
    return code;
  }

  // ---- registration
  // Called by the host's claim path for a claim that is NOT a refresh of a name the identity holds, once the claim itself has checked out and the
  // name is free for this identity. -> null (go on and grant), or { status, error } / { status, body } to answer with instead.
  function admission(name, did) {
    const now = clock();
    store.pruneRequests(now - PENDING_KEEP_MS, now - DECIDED_KEEP_MS);
    const policy = registration();
    if (policy === 'closed') return fail(403, 'This host is not taking new names at the moment.');
    if (store.nameKeptFor(name, did)) return fail(409, 'That name is being kept for somebody else.');
    if (policy === 'open') return null;
    const mine = store.request(did);
    if (mine && mine.name === name) {
      if (mine.status === 'approved') return null;
      if (mine.status === 'declined') return fail(403, 'The people who run this host declined that name for you.');
      return { status: 202, body: { ok: true, pending: true, name, address: names.handleText(name, host) } };
    }
    if (!mine && store.countRequests() >= MAX_REQUESTS) return fail(503, 'This host has too many requests waiting; try again later.');
    store.askForName(did, name, now);
    return { status: 202, body: { ok: true, pending: true, name, address: names.handleText(name, host) } };
  }
  // The name was granted: the request that led to it is done.
  const granted = (did) => store.dropRequest(did);

  // ---- the calls
  // `ctx` = { v (the verified statement), role (null, 'admin' or 'owner'), h (its fields) }
  const needTarget = (h) => {
    if (h.target !== undefined) return kd.parseDid(h.target) ? { did: h.target } : { error: 'That is not an identity.' };
    if (typeof h.name === 'string') {
      const ne = names.nameError(h.name); if (ne) return { error: ne };
      const rec = store.handle(h.name);
      return rec && rec.status === 'active' ? { did: rec.did } : { error: 'Nobody holds that name here.' };
    }
    return { error: 'Say who: a name here, or an identity.' };
  };

  OPS.me = { role: null, write: false, run: (c) => okay({ host, role: c.role, claimable: !store.hasOwner(), registration: c.role ? registration() : undefined }) };

  OPS.claim = { role: null, write: true, run: (c) => {
    if (store.hasOwner()) return fail(409, 'This host already has an owner.');
    const norm = normalizeCode(c.h.code), kept = store.meta('admin-code');
    let k = null; try { k = kept ? JSON.parse(kept) : null; } catch (e) { k = null; }
    const refuse = fail(403, 'That code is not right, or it has run out. Whoever runs the host can make a new one.');
    if (!norm || !k || typeof k.hash !== 'string' || !(clock() - k.time <= CODE_TTL_MS)) return refuse;
    const a = Buffer.from(hashCode(norm), 'hex'), b = Buffer.from(k.hash, 'hex');
    if (a.length !== b.length || !nodeCrypto.timingSafeEqual(a, b)) return refuse;
    try { store.addAdmin(c.v.did, 'owner', clock(), null); } catch (e) { if (e && e.conflict) return fail(409, 'This host already has an owner.'); throw e; }
    store.setMeta('admin-code', '');
    return okay({ role: 'owner' });
  } };

  OPS['set-policy'] = { role: 'admin', write: true, run: (c) => {
    if (POLICIES.indexOf(c.h.policy) < 0) return fail(422, 'Say open, approval or closed.');
    store.setMeta('registration', c.h.policy);
    return okay({ registration: c.h.policy });
  } };

  OPS.requests = { role: 'admin', write: false, run: () => {
    const now = clock();
    store.pruneRequests(now - PENDING_KEEP_MS, now - DECIDED_KEEP_MS);
    const rows = store.requests(REQUESTS_PAGE);
    return okay({ registration: registration(), total: store.countRequests(), requests: rows.map((r) => ({ target: r.did, name: r.name, status: r.status, time: new Date(r.time).toISOString() })) });
  } };

  OPS.decide = { role: 'admin', write: true, run: (c) => {
    const h = c.h;
    if (!kd.parseDid(h.target) || typeof h.name !== 'string' || typeof h.accept !== 'boolean') return fail(422, 'Say whose request, which name, and accept true or false.');
    const r = store.request(h.target);
    if (!r || r.name !== h.name) return fail(404, 'There is no such request.');
    if (h.accept) {
      // free for THAT identity, as the claim path judges it (a name once given to another identity is never given out again)
      const ex = store.handle(h.name);
      if (ex && ex.did !== h.target) return fail(409, ex.status === 'active' ? 'That name is taken.' : 'That name was used before and is not given out again.');
      if (store.nameKeptFor(h.name, h.target)) return fail(409, 'That name is already approved for somebody else.');
    }
    store.decideRequest(h.target, h.name, h.accept ? 'approved' : 'declined', clock(), c.v.did);
    return okay({ target: h.target, name: h.name, status: h.accept ? 'approved' : 'declined' });
  } };

  OPS.names = { role: 'admin', write: false, run: (c) => {
    const h = c.h, after = h.after === undefined ? '' : h.after;
    if (typeof after !== 'string' || !/^[a-z0-9-]{0,32}$/.test(after)) return fail(422, 'That is not a place in the list.');
    const limit = Math.min(NAMES_PAGE, Math.max(1, Number.isInteger(h.limit) ? h.limit : NAMES_PAGE));
    const rows = store.handlesAfter(after, limit + 1), entries = rows.slice(0, limit).map((r) => ({ name: r.name, target: r.did, status: r.status, time: r.time }));
    return okay({ entries, next: rows.length > limit ? entries[entries.length - 1].name : null });
  } };

  OPS.admins = { role: 'admin', write: false, run: () => okay({ admins: store.admins().map((a) => ({ target: a.did, role: a.role, added: new Date(a.added).toISOString() })) }) };

  OPS['add-admin'] = { role: 'owner', write: true, run: (c) => {
    const t = needTarget(c.h);
    if (t.error) return fail(422, t.error);
    const have = store.admin(t.did);
    if (have) return okay({ target: t.did, role: have.role });
    if (store.countAdmins() >= MAX_ADMINS) return fail(422, 'A host has at most ' + MAX_ADMINS + ' admins.');
    try { store.addAdmin(t.did, 'admin', clock(), c.v.did); } catch (e) { if (e && e.conflict) return okay({ target: t.did, role: 'admin' }); throw e; }
    return okay({ target: t.did, role: 'admin' });
  } };

  OPS['remove-admin'] = { role: 'owner', write: true, run: (c) => {
    const t = needTarget(c.h);
    if (t.error) return fail(422, t.error);
    const have = store.admin(t.did);
    if (!have) return fail(404, 'That identity is not an admin here.');
    if (have.role === 'owner') return fail(422, 'The owner cannot be removed.');
    store.removeAdmin(t.did);
    return okay({ target: t.did, role: null });
  } };

  const RANK = { admin: 1, owner: 2 };
  // One admin call. -> { status, body } or { status, error }
  async function handle(msg, bundle) {
    const v = await st.verifyStatement(msg, bundle, { audience: origin, purposes: [ADMIN_PURPOSE], now: clock(), received: clock(), maxQueue: ADMIN_QUEUE_MS, pin: o.pin });
    if (!v.ok) return fail(422, v.error);
    const h = v.hello, op = typeof h.op === 'string' && Object.prototype.hasOwnProperty.call(OPS, h.op) ? OPS[h.op] : null;
    if (!op) return fail(422, 'That is not something an admin can ask.');
    if (!o.firstUse(v.nonce)) return fail(409, 'That statement was already used.');
    const adm = store.admin(v.did), role = adm ? adm.role : null;
    if (op.role && !(role && RANK[role] >= RANK[op.role])) return fail(403, op.role === 'owner' ? 'Only the owner of this host may do that.' : 'Only the people who run this host may do that.');
    const c = { v, h, role };
    if (!op.write) return op.run(c);
    return o.lock('admin', async () => {
      const lastKey = 'admin-at:' + v.did, last = parseInt(store.meta(lastKey) || '0', 10) || 0;
      if (v.time <= last) return fail(409, 'A later statement from you was already taken.');
      const r = await op.run(c);
      if (r.status === 200) store.setMeta(lastKey, String(v.time));
      return r;
    });
  }

  return { handle, admission, granted, issueCode, registration };
}

module.exports = { makeAdmin, normalizeCode, newCode, hashCode, ADMIN_PURPOSE, POLICIES, CODE_TTL_MS, MAX_ADMINS, MAX_REQUESTS, REQUESTS_PAGE, NAMES_PAGE, PENDING_KEEP_MS, DECIDED_KEEP_MS };
