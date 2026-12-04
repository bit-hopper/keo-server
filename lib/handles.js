'use strict';
// name@host: a host's signed statement that it granted a name to a DID, and the person's signed claim it rests on.
//
// Two signatures, so that neither side can bind a name by itself:
//   claim        the person's statement to this host, purpose 'keo-host-claim', fields { name }. Made from their device under a
//                certificate for THIS host. Without it a host could attach any name to any DID it has heard of.
//   attestation  the host's signed record { v: 2, host, name, did, claim (hash of the claim statement), seq, status, time }.
//                Without it anybody could say a host granted them a name.
// A verifier holding both, the host's pinned key and the identity log checks the binding with no call to the host.
//
// What it proves: that the host, at `time`, bound `name` to this DID with the DID's own consent. It does not prove the host still
// does: a record has NO expiry (it used to carry one, and the host's stored copy then stopped verifying a week after the claim, with nothing
// to make a new one). Whether the host still stands behind a name is asked of the host, live, whenever it matters; a copy somebody kept is
// only what the host said at `time`, and `seq` is how a later `released` record outranks an earlier `active` one.
// LEAVING a name is what a person sees of a `released` record: the name is dead for good (the host never grants it to a different identity,
// and answers "gone", not "no such name"); the same identity may take it again, which raises `seq` and makes it `active`. The wire words
// (release, released) are older than that meaning and are kept as they are; they are renamed together with the `moved` ending, not before.
// MOVING a name to another host is a `moved` record: it says, signed by this host, "this person went to name@otherhost". The pointer `to` is
// the person's own signed word (the move statement carries it), but THIS host never looked at the other host, so a pointer proves only what
// the person said to this host. A reader who follows it must ask the other host, live, and find the SAME identity there before believing it.
// A moved name is dead here exactly as a left one is (never given to a different identity); the same identity may take it back, which makes
// it `active` again and drops the pointer. A move to the same host is refused: that is a different name, not a transfer.
// Who somebody IS stays the DID.
//
// Not decided here: whether one DID may hold several names on a host, and what a host charges. Those are a host's policy; this file
// only checks that what a host publishes is internally honest.
const kd = require('../vendor/keo-did.js');
const hostkey = require('./hostkey.js');
const names = require('./names.js');
const st = require('./statement.js');

const CLAIM_PURPOSE = 'keo-host-claim', RELEASE_PURPOSE = 'keo-host-release', MOVE_PURPOSE = 'keo-host-move';
const ATT_PURPOSE = 'handle';
const ATT_VERSION = 2;                   // version 1 carried an `exp`; those records are not read any more (a clean break, decided 2026-12-03)
const CLAIM_QUEUE_MS = 60 * 60 * 1000;     // a claim is judged as of the host's time; it may have been made up to an hour earlier

// null when `to` is an address a name of THIS host may move to (name@otherhost, in its one canonical spelling), else a sentence.
function moveTargetError(to, host, dev) {
  if (typeof to !== 'string') return 'Say where the name moves to (name@host).';
  const p = names.parseAddress(to, { dev: !!dev });
  if (p.error) return p.error;
  if (p.kind !== 'handle' || names.handleText(p.name, p.host) !== to) return 'Say where the name moves to as name@host.';
  if (p.host === host) return 'That is this host: a move goes to another host.';
  return null;
}

// The host's side of registering (or of releasing, with purpose RELEASE_PURPOSE and status 'released'). `claim` = { msg, bundle } as a person's device built it. Resolves { ok, attestation, sig } or
// { ok: false, error }. The caller has already decided the name is free (that needs storage) and passes `seq` (1 for a new name).
async function grant(o) {
  const e = names.nameError(o.name);
  if (e) return { ok: false, error: e };
  const origin = names.originOf(o.host);
  const v = await st.verifyStatement(o.claim.msg, o.claim.bundle, { audience: origin, purposes: [o.purpose || CLAIM_PURPOSE], now: o.now, received: o.now, maxQueue: CLAIM_QUEUE_MS, pin: o.pin });
  if (!v.ok) return { ok: false, error: v.error };
  if (v.hello.name !== o.name) return { ok: false, error: 'The claim is for a different name.' };
  const att = { v: ATT_VERSION, type: 'handle', host: o.host, name: o.name, did: v.did, claim: await st.helloHash(o.claim.msg.hello), seq: o.seq || 1,
    status: o.status || 'active', time: new Date(o.now).toISOString() };
  if (att.status === 'moved') {
    const te = moveTargetError(v.hello.to, o.host, o.dev);
    if (te) return { ok: false, error: te };
    att.to = v.hello.to;
  }
  return { ok: true, attestation: att, sig: await hostkey.signHost(o.hostKey.privateKey, ATT_PURPOSE, att), nonce: v.nonce };
}

// A reader's side. rec = { attestation, sig, claim: { msg, bundle } (not needed for a released record) }.
// opts: { host, name (what was asked for), hostKeyZ32 (the pinned key), now, pin }. Resolves { ok, did, status, seq } or { ok: false, error }.
async function verifyRecord(rec, opts) {
  const fail = (m) => ({ ok: false, error: m });
  try {
    const a = rec && rec.attestation;
    if (!a || typeof a !== 'object' || a.v !== ATT_VERSION || a.type !== 'handle' || typeof rec.sig !== 'string') return fail('That is not a handle record.');
    if (a.host !== opts.host || a.name !== opts.name) return fail('That record is for another address.');
    if (a.status !== 'active' && a.status !== 'released' && a.status !== 'moved') return fail('That record has an unknown status.');
    // a pointer only on a moved record, and every moved record has one
    if (a.status === 'moved') { if (moveTargetError(a.to, a.host, opts.dev)) return fail('That record has no valid place it moved to.'); }
    else if (a.to !== undefined) return fail('That record has a place it moved to, but is not a moved record.');
    if (!Number.isInteger(a.seq) || a.seq < 1) return fail('That record has a bad sequence number.');
    if (!kd.parseDid(a.did)) return fail('That record names no identity.');
    if (!(await hostkey.verifyHost(opts.hostKeyZ32, ATT_PURPOSE, a, rec.sig))) return fail('The host did not sign that record.');
    const t = Date.parse(a.time);
    if (!(t > 0)) return fail('That record has bad dates.');
    if (t > opts.now + st.SKEW_MS) return fail('That record is dated in the future (check the clock).');
    if (a.status === 'released') return { ok: true, did: a.did, status: 'released', seq: a.seq };
    if (a.status === 'moved') return { ok: true, did: a.did, status: 'moved', seq: a.seq, to: a.to };
    const c = rec.claim;
    if (!c || !c.msg || !c.bundle) return fail('That record comes without the claim it rests on.');
    if (a.claim !== (await st.helloHash(c.msg.hello))) return fail('The claim is not the one the host recorded.');
    const v = await st.verifyStatement(c.msg, c.bundle, { audience: names.originOf(opts.host), purposes: [CLAIM_PURPOSE], now: opts.now, received: t, maxQueue: CLAIM_QUEUE_MS, pin: opts.pin });
    if (!v.ok) return fail('The person\'s claim does not hold: ' + v.error);
    if (v.did !== a.did) return fail('The claim is by another identity than the record names.');
    if (v.hello.name !== a.name) return fail('The claim is for a different name.');
    return { ok: true, did: a.did, status: 'active', seq: a.seq };
  } catch (e) {
    return fail('That record could not be checked.');
  }
}

// Of two records for one name, the one to believe (higher seq); a reader that has seen a record keeps it and refuses to go back.
function newer(a, b) { return (b.attestation.seq > a.attestation.seq) ? b : a; }

module.exports = { RELEASE_PURPOSE, MOVE_PURPOSE, CLAIM_PURPOSE, moveTargetError, ATT_PURPOSE, ATT_VERSION, grant, verifyRecord, newer };
