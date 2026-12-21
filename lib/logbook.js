'use strict';
// The log book: the longest verified identity log this host has seen for each DID, and WHEN it first saw each of its events.
// A log carries nothing that says it is the newest, so a device that was removed could show the log from before its removal. The
// book is what closes that: a shorter log is not taken as the present state, and one that disagrees with what is kept is refused.
// Same rule as the extension's (keo-did.js compareLogs). The caller verifies a log BEFORE offering it.
//
// First-seen times: the time inside a log event is whatever the owner of the identity wrote, so on its own it cannot say when a device
// was removed (the owner can date a removal in the past and so deny what the device said since: DESIGN.md section 15, finding 2). What
// this book can say is when IT first saw the event, and a removal counts from the later of the two (statement.js removalTimes). Every offer
// that brings events the book did not have stamps them with this book's clock; the stamps are kept beside the log and returned as
// `seenAt` (one entry per event of the log in force: a number, or null where it is not known, e.g. an entry kept before stamps existed,
// which is then judged by the event's own time alone).
//
// This one keeps its records in memory (tests, and a host's first run); a host that restarts must keep them on disk, because a book
// that forgets on restart forgets exactly the removals it exists to remember.
const kd = require('../vendor/keo-did.js');

// the log as the rest of the code knows it, without the book's own stamps
// (an identity with post-quantum keys also has `pqHead`, the attestation of the end of its log: kept with the log, or a kept log could not be checked again)
const plain = (v) => { const o = { inception: v.inception, sigs: v.sigs, events: v.events || [] }; if (v.pqHead !== undefined) o.pqHead = v.pqHead; return o; };
// one stamp per event of `v`: what was kept, then null for any the record has no stamp for
const stamps = (v) => (v.events || []).map((e, i) => (v.seenAt && typeof v.seenAt[i] === 'number' ? v.seenAt[i] : null));

class LogBook {
  // max: the most identities this book will learn (a host's disk is not unlimited, and an identity costs nothing to make); a DID already in the book is never refused for it
  // now: () => ms, the clock that stamps first sights (a host passes its own, so that a test's simulated time and the stamps agree)
  constructor(store, max, now) { this.store = store || new Map(); this.max = max || 0; this.n = null; this.now = now || Date.now; }
  count() { if (this.n === null) this.n = this.store.count ? this.store.count() : this.store.size; return this.n; }
  // -> { status: 'new' | 'same' | 'extended' | 'shorter' | 'fork' | 'full', kept?, seenAt? } ('full': a new identity and the book is at its limit; nothing is kept).
  // 'new' and 'extended' keep the shown log. `seenAt` belongs to the log in force: the shown one, or `kept` when the shown one is shorter.
  async offer(did, log) {
    const kept = this.store.get(did) || null;
    if (!kept && this.max && this.count() >= this.max) return { status: 'full' };
    const r = kd.compareLogs(kept, log);
    if (r.status === 'new') this.n = this.count() + 1;
    if (r.status === 'new' || r.status === 'extended') {
      const t = this.now(), had = kept ? stamps(kept) : [], events = log.events || [];
      const seenAt = events.map((e, i) => (i < had.length ? had[i] : t));
      this.store.set(did, JSON.parse(JSON.stringify(Object.assign(plain(log), { events, seenAt }))));
      r.seenAt = seenAt;
    } else if (kept && r.status !== 'fork') {
      r.seenAt = stamps(kept);
      if (r.status === 'shorter') r.kept = plain(kept);
    }
    return r;
  }
  get(did) { const v = this.store.get(did); return v ? plain(v) : null; }
}
module.exports = { LogBook };
