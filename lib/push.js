'use strict';
// Push federation: POKE AND PULL.
//
// A follower (host B) keeps a verified copy of a constellation whose home is host A (mirror.js). Until now the copy changed only when
// somebody on B asked B to follow again. Here A tells B when the constellation moved, and B fetches.
//
//   B subscribes at A     B signs { home: A, host: B, name, time } with its HOST key; A fetches B's host record, pins B's key, checks the signature,
//                         and keeps B in a list (at most so many per constellation). Only the holder of B's key can put B on A's list.
//   A pokes B             after A takes an entry in, it sends each subscriber `{ host: A, name }` and nothing else. No entry travels in a poke.
//   B pulls               a poke only makes B run the pull it always runs: the home host's key pinned, every entry checked, nothing kept unless all of
//                         it holds. So a forged poke can do nothing but cause a pull from the REAL home host, and B limits how often.
//
// This file holds the parts that need no network and no database of their own: the subscription message, the Notifier (A's side: a queue of
// pokes, a few at a time, one pending per subscriber, a subscriber dropped after a run of failures) and the PullScheduler (B's side: a poke
// or a timer asks for a pull; at most one pull per copy at a time, a pull asked for during a pull runs once more after it, a minimum gap
// between pulls of one copy, a cap on pulls at once). server.js does the wiring.
//
// What this does NOT do: retry a poke (the follower's timer is the retry: PullScheduler.every), prove to A that B still follows (a subscription
// lasts until pokes fail, see FAIL_LIMIT), push to hosts nobody subscribed, or carry entries (so a follower behind a firewall that A cannot
// reach is served by its timer alone).
const hostkey = require('./hostkey.js');
const names = require('./names.js');

const SUB_PURPOSE = 'keo-fed-subscribe';
const SUB_MAX_AGE_MS = 5 * 60 * 1000;     // how old (or how far ahead) a subscription's own time may be
const MAX_SUBSCRIBERS = 100;              // per constellation
const FAIL_LIMIT = 10;                    // pokes in a row that did not get through before a subscriber is dropped
const POKE_PARALLEL = 8, PULL_PARALLEL = 4, PULL_GAP_MS = 2000;

const isObj = (x) => x && typeof x === 'object' && !Array.isArray(x);

// B's side: the message that asks `home` to tell this host about `name`. -> { msg, sig }
async function makeSubscription(hostKey, o) {
  const msg = { v: 1, home: o.home, host: o.host, name: o.name, time: new Date(o.now).toISOString() };
  return { msg, sig: await hostkey.signHost(hostKey.privateKey, SUB_PURPOSE, msg) };
}

// A's side, the part that needs no network: is this a well-formed, fresh subscription addressed to us? -> null, or a sentence.
// (The signature is checked by the caller against the key in B's own host record, which only the caller can fetch.)
function subscriptionError(sub, o) {
  if (!isObj(sub) || !isObj(sub.msg) || typeof sub.sig !== 'string') return 'That is not a subscription.';
  const m = sub.msg;
  if (Object.keys(m).sort().join(',') !== 'home,host,name,time,v' || m.v !== 1) return 'That is not a subscription.';
  if (typeof m.home !== 'string' || typeof m.host !== 'string' || typeof m.name !== 'string' || typeof m.time !== 'string') return 'That is not a subscription.';
  if (m.home !== o.home) return 'That subscription is for another host.';
  if (o.name !== undefined && m.name !== o.name) return 'That subscription is for another constellation.';
  if (m.host === o.home) return 'A host does not subscribe to itself.';
  const he = names.hostError(m.host, { dev: !!o.dev }); if (he) return he;
  const ne = names.nameError(m.name); if (ne) return ne;
  const t = Date.parse(m.time);
  if (!(t > 0)) return 'That subscription has no time.';
  if (Math.abs(o.now - t) > SUB_MAX_AGE_MS) return 'That subscription is too old or dated in the future (check the clock).';
  return null;
}

// A's side: tells subscribers. o: { store, post (async (subscriberHost, name) => boolean: did the poke get through), max (parallel pokes), failLimit }
class Notifier {
  constructor(o) { this.store = o.store; this.post = o.post; this.max = o.max || POKE_PARALLEL; this.failLimit = o.failLimit === undefined ? FAIL_LIMIT : o.failLimit; this.jobs = new Map(); this.waiting = []; this.active = new Set(); this.closed = false; this.sent = 0; this.dropped = 0; }
  // the constellation `name` took an entry in
  notify(name) { if (this.closed) return; for (const s of this.store.subsOf(name)) this.queue(name, s.host); }
  queue(name, host) {
    const key = name + '\n' + host, cur = this.jobs.get(key);
    if (cur) { cur.again = true; return; }          // one poke pending per subscriber is enough: it asks for everything there is by then
    this.jobs.set(key, { again: false }); this.waiting.push({ key, name, host }); this.pump();
  }
  pump() {
    while (!this.closed && this.active.size < this.max && this.waiting.length) {
      const w = this.waiting.shift(), p = this.run(w).then(() => { this.active.delete(p); this.pump(); });
      this.active.add(p);
    }
  }
  async run(w) {
    let okay = false;
    try { okay = !!(await this.post(w.host, w.name)); } catch (e) { okay = false; }
    const job = this.jobs.get(w.key); this.jobs.delete(w.key);
    if (this.closed) return;                       // the store may be closed
    this.sent++;
    let dropped = false;
    try { dropped = this.store.subResult(w.name, w.host, okay, this.failLimit); } catch (e) { return; }
    if (dropped) this.dropped++;
    if (job && job.again && !dropped) this.queue(w.name, w.host);
  }
  // stops taking work; resolves when the pokes already on their way have finished
  async close() { this.closed = true; this.waiting = []; await Promise.allSettled(Array.from(this.active)); }
  // resolves when nothing is queued or on its way (for tests)
  async idle() { while (this.jobs.size || this.active.size) await Promise.allSettled(Array.from(this.active).concat([new Promise((r) => setTimeout(r, 5))])); }
}

// B's side: decides WHEN a copy is pulled. o: { run (async (host, name) => any: does the pull), gapMs, max (pulls at once) }
class PullScheduler {
  constructor(o) { this.run = o.run; this.gap = o.gapMs === undefined ? PULL_GAP_MS : o.gapMs; this.max = o.max || PULL_PARALLEL; this.copies = new Map(); this.active = new Set(); this.closed = false; this.timer = null; this.pulls = 0; }
  // somebody (a poke, the timer, a follow) wants this copy looked at
  poke(host, name) {
    if (this.closed) return;
    const key = host + '\n' + name; let c = this.copies.get(key);
    if (!c) { c = { host, name, running: false, again: false, last: -Infinity, queued: false, timer: null }; this.copies.set(key, c); }
    if (c.running) { c.again = true; return; }       // a pull is on its way: it may have missed this, so one more after it
    if (c.queued) return;
    c.queued = true; this.arm(c, Math.max(0, c.last + this.gap - Date.now()));
  }
  // a pull that did not go through here (a person's follow) just happened: the gap counts from now, so a poke right after it does not pull twice
  noted(host, name) {
    const key = host + '\n' + name; let c = this.copies.get(key);
    if (!c) { c = { host, name, running: false, again: false, last: -Infinity, queued: false, timer: null }; this.copies.set(key, c); }
    c.last = Date.now();
  }
  arm(c, wait) {
    c.timer = setTimeout(() => { c.timer = null; this.start(c); }, wait); if (c.timer.unref) c.timer.unref();
  }
  start(c) {
    if (this.closed) return;
    if (this.active.size >= this.max) { this.arm(c, 50); return; }   // too many at once: try again shortly (still one pull queued for this copy)
    c.queued = false; c.running = true; c.again = false;
    const p = Promise.resolve().then(() => this.run(c.host, c.name)).catch(() => {}).then(() => {
      this.pulls++; c.running = false; c.last = Date.now(); this.active.delete(p);
      // (the record of the copy stays, with its last time, so that the gap holds for the next poke; the server only pokes copies it holds)
      if (c.again && !this.closed) { c.again = false; this.poke(c.host, c.name); }
    });
    this.active.add(p);
  }
  // look at every copy in `list` (({host, name}) array) now and then. Returns a stop function. A tick pokes them all; the gap and the cap spread the work.
  every(ms, list) {
    if (!(ms > 0) || this.closed) return () => {};
    const t = setInterval(() => { for (const x of list()) this.poke(x.host, x.name); }, ms); if (t.unref) t.unref();
    this.timer = t; return () => clearInterval(t);
  }
  async close() {
    this.closed = true; if (this.timer) clearInterval(this.timer);
    for (const c of this.copies.values()) if (c.timer) clearTimeout(c.timer);
    await Promise.allSettled(Array.from(this.active));
  }
  // resolves when no pull is queued or running (for tests)
  async idle() { while (this.active.size || Array.from(this.copies.values()).some((c) => c.queued || c.running)) await new Promise((r) => setTimeout(r, 5)); }
}

module.exports = { SUB_PURPOSE, SUB_MAX_AGE_MS, MAX_SUBSCRIBERS, FAIL_LIMIT, POKE_PARALLEL, PULL_PARALLEL, PULL_GAP_MS, makeSubscription, subscriptionError, Notifier, PullScheduler };
