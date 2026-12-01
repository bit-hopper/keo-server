'use strict';
// A token bucket per key: `capacity` tokens at most, refilled at `perSec` tokens a second. take(key) spends one (or `cost`) or says how long to wait.
//
// What it is for: stopping ONE client (an address, or an identity) from using up the host's work. What it is NOT: a defence against many clients
// at once, or against an attacker who can change address at will (an identity costs nothing to make, so a limit per identity does not slow
// whoever makes a new one each time; it limits the cost of one identity's repeated requests, such as follows).
//
// The table of keys is bounded: when it holds `maxKeys`, the key that has gone longest without a request is forgotten, which gives that client
// a full bucket again. So an attacker with a lot of addresses can wash other clients' buckets out; it cannot make the table grow.
class Limiter {
  constructor(o) {
    this.capacity = o.capacity; this.perSec = o.perSec; this.now = o.now || Date.now; this.maxKeys = o.maxKeys || 10000;
    this.keys = new Map();   // key -> { tokens, at }; a Map keeps insertion order, and a key is re-inserted when it is used, so the first one is the oldest
  }
  // -> { ok: true } or { ok: false, retryAfterMs }
  take(key, cost) {
    cost = cost === undefined ? 1 : cost;
    const now = this.now();
    let b = this.keys.get(key);
    if (b) { this.keys.delete(key); b.tokens = Math.min(this.capacity, b.tokens + Math.max(0, now - b.at) / 1000 * this.perSec); b.at = now; }
    else b = { tokens: this.capacity, at: now };
    this.keys.set(key, b);
    if (this.keys.size > this.maxKeys) this.keys.delete(this.keys.keys().next().value);
    if (b.tokens >= cost) { b.tokens -= cost; return { ok: true }; }
    return { ok: false, retryAfterMs: Math.ceil((cost - b.tokens) / this.perSec * 1000) };
  }
  size() { return this.keys.size; }
}

module.exports = { Limiter };
