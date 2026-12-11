'use strict';
// Who is speaking in one call, as the relay tells it to everybody. Pure: no media, no timers of its own, the clock is passed in, so every rule can be tested.
//
// The media server reports, every interval, the few audio producers that were above its threshold (and, once, that nobody is). From that this keeps a short list of
// ACTIVE speakers, newest entry first:
//   - somebody reported loud is active at once and goes to the front (a person already active keeps their place while they keep talking, so two people talking
//     together do not swap places every report);
//   - somebody not reported loud for `holdMs` is dropped (a pause between two sentences is not the end of speaking);
//   - at most `max` are active: when a newcomer would be one too many, the one who was loud longest ago goes.
// It never says what the person said or how loud: only who, in order. `change()` is how callers learn that the list is different from the one they last saw.
class Speakers {
  // o: { max (3), holdMs (2000) }
  constructor(o) {
    o = o || {};
    this.max = o.max || 3; this.holdMs = o.holdMs === undefined ? 2000 : o.holdMs;
    this.active = [];                 // ids, newest entry first
    this.lastLoud = new Map();        // id -> the time it was last reported loud
    this.seen = '';                   // the list as the caller last saw it
  }
  // `ids` were reported above the threshold, loudest first, at time `t`.
  report(ids, t) {
    for (const id of ids.slice().reverse()) {          // the loudest ends up in front
      this.lastLoud.set(id, t);
      if (this.active.indexOf(id) < 0) this.active.unshift(id);
    }
    this.drop(t);
    while (this.active.length > this.max) {            // the one who was loud longest ago goes; of equals, the one who entered earliest
      let worst = this.active.length - 1;
      for (let i = this.active.length - 1; i >= 0; i--) if (this.lastLoud.get(this.active[i]) < this.lastLoud.get(this.active[worst])) worst = i;
      this.forget(this.active[worst]);
    }
    return this.change();
  }
  // drops everybody who has been quiet for longer than the hold
  expire(t) { this.drop(t); return this.change(); }
  drop(t) { for (const id of this.active.slice()) if (t - this.lastLoud.get(id) > this.holdMs) this.forget(id); }
  remove(id) { this.forget(id); return this.change(); }
  forget(id) { const i = this.active.indexOf(id); if (i >= 0) this.active.splice(i, 1); this.lastLoud.delete(id); }
  // the time at which somebody next stops being active if nobody is heard again, or null
  nextExpiry() {
    let at = null;
    for (const id of this.active) { const e = this.lastLoud.get(id) + this.holdMs + 1; if (at === null || e < at) at = e; }
    return at;
  }
  // true when the list differs from the one the caller last saw (and the caller has now seen this one)
  change() { const now = this.active.join(','); const c = now !== this.seen; this.seen = now; return c; }
  list() { return this.active.slice(); }
}

module.exports = { Speakers };
