'use strict';
// The log book: the longest verified identity log this host has seen for each DID.
// A log carries nothing that says it is the newest, so a device that was removed could show the log from before its removal. The
// book is what closes that: a shorter log is not taken as the present state, and one that disagrees with what is kept is refused.
// Same rule as the extension's (keo-did.js compareLogs). The caller verifies a log BEFORE offering it.
//
// This one keeps its records in memory (tests, and a host's first run); a host that restarts must keep them on disk, because a book
// that forgets on restart forgets exactly the removals it exists to remember.
const kd = require('../vendor/keo-did.js');

class LogBook {
  // max: the most identities this book will learn (a host's disk is not unlimited, and an identity costs nothing to make); a DID already in the book is never refused for it
  constructor(store, max) { this.store = store || new Map(); this.max = max || 0; this.n = null; }
  count() { if (this.n === null) this.n = this.store.count ? this.store.count() : this.store.size; return this.n; }
  // -> { status: 'new' | 'same' | 'extended' | 'shorter' | 'fork' | 'full', kept? } ('full': a new identity and the book is at its limit; nothing is kept). 'new' and 'extended' keep the shown log.
  async offer(did, log) {
    const kept = this.store.get(did) || null;
    if (!kept && this.max && this.count() >= this.max) return { status: 'full' };
    const r = kd.compareLogs(kept, log);
    if (r.status === 'new') this.n = this.count() + 1;
    if (r.status === 'new' || r.status === 'extended') this.store.set(did, JSON.parse(JSON.stringify({ inception: log.inception, sigs: log.sigs, events: log.events || [] })));
    if (r.status === 'shorter') r.kept = kept;
    return r;
  }
  get(did) { return this.store.get(did) || null; }
}
module.exports = { LogBook };
