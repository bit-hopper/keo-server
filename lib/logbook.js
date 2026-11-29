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
  constructor(store) { this.store = store || new Map(); }
  // -> { status: 'new' | 'same' | 'extended' | 'shorter' | 'fork', kept? }. 'new' and 'extended' keep the shown log.
  async offer(did, log) {
    const kept = this.store.get(did) || null;
    const r = kd.compareLogs(kept, log);
    if (r.status === 'new' || r.status === 'extended') this.store.set(did, JSON.parse(JSON.stringify({ inception: log.inception, sigs: log.sigs, events: log.events || [] })));
    if (r.status === 'shorter') r.kept = kept;
    return r;
  }
  get(did) { return this.store.get(did) || null; }
}
module.exports = { LogBook };
