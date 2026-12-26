'use strict';
// A host over HTTP. Plain node:http, one SQLite file, no framework.
//
//   GET  /.well-known/keo/host.json          the host's signed key record (people and other hosts pin the key)
//   POST /session                            { msg, bundle }  open a session           -> { sid, expires }
//   GET  /whoami                             (session request) who the host thinks is asking
//   POST /handles                            { msg, bundle }  claim a name             -> the signed record
//   POST /handles/release                    { msg, bundle }  LEAVE a name (the word on the wire is still "release"): the name is dead for
//                                                             good, nobody else is ever given it, the same identity may take it again -> the signed record
//   POST /handles/move                       { msg, bundle }  as release, and the signed statement carries `to` (name@otherhost): the record says the
//                                                             person moved there. This host never asks the other host; a reader does
//   GET  /.well-known/keo/id/<name>          the record, the claim it rests on and the person's identity log (public)
//   POST /c/<name>/events                    { msg, bundle }  an event for a constellation this host is HOME for
//   GET  /c/<name>                           a summary (and whether its owner has it listed)
//   GET  /c/<name>/log?after=<n>&limit=<m>   entries after n, with the authors' proofs (public in v0: see DESIGN.md)
//   POST /c/<name>/listing                   { msg, bundle }  the OWNER puts the constellation in this host's listing, or takes it out
//   POST /c/<name>/call                      { msg, bundle }  a MEMBER asks for a ticket to join this constellation's call at the host's relay (404 unless the host runs
//                                                             one; DEV ONLY for now, see lib/relay-ticket.js and DESIGN.md section 20) -> { ticket, relay, expires }
//   GET  /listing?q=<text>&after=<name>&limit=<m>   the constellations whose owners listed them, by name (public; none is listed until its owner says so)
//   GET  /registration                       how this host takes in new names: open, approval or closed (public)
//   POST /admin                              { msg, bundle }  one call of the people who run this host (lib/admin.js): claim the host with its one-time code,
//                                                             who is asking for names and the decisions, the policy, the list of names, the admins
//   GET  name.<host>/                        the person's page, drawn by the host with no script (lib/page.js)
//   GET  /@<name>                            the same page, for a host with no wildcard name (every name then shares the host's origin, so nothing here may run scripts)
//   GET  /@<name>/preview.png                the picture a link preview shows: the page's header (banner, round picture, name, address, bio, badges) drawn as one 1200 x 630 PNG (lib/previewimage.js)
//   GET  /@<name>/manifest                   what the person published: { seq, statement: { msg, bundle } }, the signed statement that carries the manifest (lib/publish.js)
//   GET  /@<name>/check                      the page a visitor opens to have their own browser check the signed page (lib/check.js); its fixed files are at GET /check/<file>.js
//   GET  /@<name>/pieces/<hash>              one picture the published manifest names, by the SHA-256 of its bytes (hex)
//   POST /@<name>/manifest                   { msg, bundle }  the person publishes a manifest: it is served at once if every piece is held, else it waits and the answer says what is missing
//   POST /@<name>/pieces/<hash>?offset=<n>   the bytes of a missing piece, in order, at most 256 KiB at a time, with Authorization: Bearer <the upload ticket the answer above gave>
//
// No cookies and no ambient credentials anywhere: what makes a call count is a signature in the body or in the Authorization
// header ("keo-req <base64url JSON of { hello, sig }>", sessions.js). That is why every response may say Access-Control-Allow-Origin: *.
// If a cookie is ever added, that header must go.
//
// What is serialised: events for one constellation are taken in ONE AT A TIME (a promise chain per name), because a home host's
// order is the whole point and two writers racing would make two receipts for one place, which is exactly what a reader treats as
// the host lying about its own history.
const http = require('http');
const fs = require('fs');
const path = require('path');
const kd = require('../vendor/keo-did.js');
const names = require('./names.js');
const hostkey = require('./hostkey.js');
const hd = require('./handles.js');
const clog = require('./clog.js');
const ke = require('../vendor/keo-epoch.js');
const st = require('./statement.js');
const { LogBook } = require('./logbook.js');
const { Sessions, SESSION_PURPOSE } = require('./session.js');
const { Store } = require('./store.js');
const mirror = require('./mirror.js');
const push = require('./push.js');
const { Limiter } = require('./limiter.js');
const { makeAdmin, delistKey } = require('./admin.js');
const relayTicket = require('./relay-ticket.js');
const { makePublish } = require('./publish.js');
const page = require('./page.js');
const previewImage = require('./previewimage.js');
const check = require('./check.js');
const zlib = require('node:zlib');

const MAX_BODY = 512 * 1024, DRAIN_MAX = 64 * 1024 * 1024;
const MAX_PAGE = 200;
// The listing: what the owner says to this host (purpose, fields { name, listed }), how old such a statement may be when it arrives, and the page sizes
const LISTING_PURPOSE = 'keo-cx-listing', LISTING_QUEUE_MS = 10 * 60 * 1000;
const LISTING_PAGE = 50, LISTING_QUERY_MAX = 64;
// A member's request to join a call through this host's relay (lib/relay-ticket.js): the purpose, and how old such a statement may be when it arrives.
// It is short because the statement is made for this one request and a ticket is made at once; there is nothing to write offline.
const CALL_PURPOSE = 'keo-call-join', CALL_QUEUE_MS = 2 * 60 * 1000;
// The rooms of a constellation: a member's signed request for the ones they may see (purpose, fields { name }), how old such a statement may be when it arrives, and
// the page size. Short for the same reason as a call ticket: the statement is made for this one request.
const ROOMS_PURPOSE = 'keo-cx-rooms', ROOMS_QUEUE_MS = 2 * 60 * 1000, ROOMS_PAGE = 50, ROOMS_BATCH = 100;
// How many people one request for a constellation's names may name (each answer carries the person's claim and their identity's log, so it is the dear part)
const NAMES_ASK = 20;

// What one client may ask of a host, and how long the host waits for one. A REAL host (not --dev) has these on; a --dev host has none of the rate
// limits unless it is given some (tests send hundreds of requests from one address). `perSec` is the refill rate of a token bucket (limiter.js).
//   read     every GET, per client address        write   every POST, per client address        follow   a federation pull, per identity
//   book     the most identities the log book learns (0 = no limit)
//   headers  ms to receive the request headers    request  ms to receive the whole request (the body is at most 512 KB)    keepAlive  ms an idle connection is kept
//   upload   POST /@name/pieces/..., per client address (apart from `write`: a picture comes in several requests, each of at most 256 KiB)
//   poke     POST /federation/poke, per client address (apart from `write`: a busy home host may poke one follower about many constellations)
const DEFAULT_LIMITS = { read: { capacity: 200, perSec: 20 }, write: { capacity: 30, perSec: 2 }, upload: { capacity: 20, perSec: 5 }, poke: { capacity: 200, perSec: 20 }, follow: { capacity: 5, perSec: 5 / 3600 }, preview: { capacity: 4, perSec: 0.1 }, previewAll: { capacity: 10, perSec: 0.25 }, book: 200000 };
// How often a follower looks at its copies by itself, and how a home host pokes. A --dev host has no timer unless given one (tests drive the timing).
//   repullMs  the timer (0 = none)   pullGapMs  least time between two pulls of one copy   pokeTimeoutMs  how long one poke may take   maxSubscribers  per constellation
const DEFAULT_FEDERATION = { repullMs: 10 * 60 * 1000, pullGapMs: push.PULL_GAP_MS || 2000, pokeTimeoutMs: 5000, maxSubscribers: push.MAX_SUBSCRIBERS };
const DEFAULT_TIMEOUTS = { headers: 10000, request: 30000, keepAlive: 5000 };

// opts: { dataDir, port (0 = any), host (default: localhost:<port> with dev), dev, now (() => ms), bind (default 127.0.0.1),
//         resolve (host name => base URL of another host, for federation; default https://<host>),
//         federation: { timeoutMs, maxText, allowPrivate (default: dev), dnsResolve (tests: a fake DNS) } (limits on what a home host may take of this host's time and memory;
//         allowPrivate false = never connect to a private, loopback or other special-use address, see netguard.js),
//         limits (false: none; an object: { read, write, follow: { capacity, perSec }, book } over the defaults, which a --dev host does not have),
//         relay ({ secret (bytes, at least 32: the one the relay program shares), url (where members reach the relay), ttlMs (default 60 s, at most 5 min),
//         evictRetryMs (waits between the tries of an eviction, default [1000, 4000]: so at most three tries) }:
//         switches ON the route that hands a member a ticket for a call, and makes this host tell the relay (POST <url>/v1/evict) whenever it takes an event that
//         removes a member; without it that route answers 404 and nothing else changes. DEV ONLY for now: no screen asks for it, and the relay does not yet protect
//         the media end to end),
//         timeouts ({ headers, request, keepAlive } in ms), trustProxy (true: the client is the LAST address in X-Forwarded-For, which only a proxy
//         you run may be allowed to set; false, the default: the address of the connection, and that header is ignored) }
async function start(opts) {
  const clock = opts.now || Date.now;
  fs.mkdirSync(opts.dataDir, { recursive: true });
  const store = new Store(path.join(opts.dataDir, 'host.sqlite'));

  // the signing key: a 32-byte seed in its own file, made on first run
  const seedFile = path.join(opts.dataDir, 'host-key.seed');
  let seed;
  if (fs.existsSync(seedFile)) seed = Buffer.from(fs.readFileSync(seedFile, 'utf8').trim(), 'hex');
  else { seed = Buffer.from(crypto.getRandomValues(new Uint8Array(32))); fs.writeFileSync(seedFile, seed.toString('hex') + '\n', { mode: 0o600 }); }
  if (seed.length !== 32) throw new Error('keo-server: host-key.seed is not 32 bytes');
  const hostKey = await hostkey.hostKeyFromSeed(new Uint8Array(seed));

  const timeouts = Object.assign({}, DEFAULT_TIMEOUTS, opts.timeouts || {});
  const lim = opts.limits === false ? {} : Object.assign({}, opts.dev && !opts.limits ? {} : DEFAULT_LIMITS, opts.limits || {});
  // Node looks for connections past their time only every connectionsCheckingInterval (30 s unless told), so a short timeout would not be one
  const server = http.createServer({ connectionsCheckingInterval: Math.max(250, Math.min(5000, timeouts.headers / 2)) });
  server.headersTimeout = timeouts.headers; server.requestTimeout = timeouts.request; server.keepAliveTimeout = timeouts.keepAlive;
  await new Promise((res, rej) => { server.once('error', rej); server.listen(opts.port || 0, opts.bind || '127.0.0.1', res); });
  const port = server.address().port;
  const host = opts.host || (opts.dev ? 'localhost:' + port : null);
  const herr = host && names.hostError(host, { dev: !!opts.dev });
  if (!host || herr) { server.close(); store.close(); throw new Error('keo-server: ' + (herr || 'a host name is needed (--host)')); }
  const origin = names.originOf(host);
  // the call relay: off unless it is given its shared secret and its address (see `relay` above); a bad setting stops the start, never a half-switched-on route
  const relay = opts.relay || null;
  const evictTimers = new Set();      // the waits between the tries of an eviction, cleared when the host closes
  let closed = false;                 // set when the host closes: an eviction that was on its way then neither waits again nor writes on the log
  if (relay) {
    const rerr = relayTicket.secretError(relay.secret)
      || (typeof relay.url !== 'string' || !/^https?:\/\/[^\s\/]+(\/\S*)?$/.test(relay.url) || relay.url.length > 300 ? 'the relay address must be an http or https address' : null)
      || (relay.ttlMs !== undefined && !(relay.ttlMs > 0 && relay.ttlMs <= relayTicket.MAX_TTL_MS) ? 'a ticket may live at most ' + relayTicket.MAX_TTL_MS / 1000 + ' seconds' : null);
    if (rerr) { server.close(); store.close(); throw new Error('keo-server: relay: ' + rerr); }
  }

  if (!store.meta('created')) store.setMeta('created', new Date(clock()).toISOString());
  const record = await hostkey.hostRecord(host, hostKey, store.meta('created'), true);
  const book = new LogBook(store.bookStore(), lim.book, clock);
  const pin = (did, log) => book.offer(did, log);
  const pins = new hostkey.HostPins(store.hostPinStore());
  const sessions = new Sessions({ host, pin, now: clock });
  const seenNonces = new Map();            // for one-shot statements (claims, events): a nonce is kept for as long as it could still be fresh
  const locks = new Map();
  const mk = (b) => b && new Limiter({ capacity: b.capacity, perSec: b.perSec, now: clock });
  const limiters = { read: mk(lim.read), write: mk(lim.write), upload: mk(lim.upload), poke: mk(lim.poke), follow: mk(lim.follow), preview: mk(lim.preview), previewAll: mk(lim.previewAll) };
  const fed = Object.assign({}, DEFAULT_FEDERATION, opts.dev ? { repullMs: 0 } : {}, opts.federation || {});
  // what a request to another host is held to (mirror.getJson); `who` is what the other side is called in the messages
  const fedLim = (who, over) => Object.assign({ who, timeoutMs: fed.timeoutMs, maxText: fed.maxText, allowPrivate: fed.allowPrivate !== undefined ? fed.allowPrivate : !!opts.dev, dnsResolve: fed.dnsResolve }, over);
  const clientOf = (req) => {
    if (opts.trustProxy) { const f = String(req.headers['x-forwarded-for'] || '').split(',').map((x) => x.trim()).filter(Boolean); if (f.length) return f[f.length - 1]; }
    return req.socket.remoteAddress || 'unknown';
  };

  // ---- small helpers
  const cors = { 'Access-Control-Allow-Origin': '*', 'Access-Control-Allow-Headers': 'authorization, content-type', 'Access-Control-Allow-Methods': 'GET, POST, OPTIONS', 'Cache-Control': 'no-store' };
  function send(res, status, obj, type) {
    const body = type ? String(obj) : JSON.stringify(obj);
    res.writeHead(status, Object.assign({ 'Content-Type': type || 'application/json; charset=utf-8', 'Content-Length': Buffer.byteLength(body), 'X-Content-Type-Options': 'nosniff' }, cors));
    res.end(body);
  }
  const err = (res, status, message) => send(res, status, { ok: false, error: message });
  function readBody(req) {
    return new Promise((resolve, reject) => {
      const chunks = []; let n = 0;
      // Past the limit the rest is read and thrown away, so the answer reaches a client that is still sending (closing the socket at once
      // resets it and the 413 is lost); a sender that keeps going past DRAIN_MAX is cut off.
      req.on('data', (c) => { n += c.length; if (n > DRAIN_MAX) return req.destroy(); if (n > MAX_BODY) { if (n - c.length <= MAX_BODY) reject(Object.assign(new Error('That is too large.'), { status: 413 })); } else chunks.push(c); });
      req.on('end', () => resolve(Buffer.concat(chunks)));
      req.on('error', reject);
    });
  }
  function parseStatementBody(buf) {
    let o;
    try { o = JSON.parse(buf.toString('utf8')); } catch (e) { return { error: 'That is not JSON.' }; }
    if (!o || typeof o !== 'object' || !o.msg || typeof o.msg !== 'object' || !o.bundle || typeof o.bundle !== 'object') return { error: 'Send { msg, bundle }.' };
    return { msg: o.msg, bundle: o.bundle, copies: o.copies };
  }
  // a one-shot statement's nonce may be used once
  const nonceSeen = (nonce) => seenNonces.has(nonce);
  function firstUse(nonce) {
    const now = clock();
    for (const [n, at] of seenNonces) if (at < now - 2 * 60 * 60 * 1000) seenNonces.delete(n);
    if (seenNonces.has(nonce)) return false;
    seenNonces.set(nonce, now);
    return true;
  }
  function lock(key, fn) {
    const prev = locks.get(key) || Promise.resolve();
    const next = prev.then(fn, fn);
    locks.set(key, next.catch(() => {}));
    return next;
  }
  // who runs this host and who it lets in (lib/admin.js). A host with no owner makes a one-time code now, for whoever runs it to read on the console.
  const pubs = makePublish({ store, host, origin, clock, pin, lock, firstUse });
  const admin = makeAdmin({ store, host, origin, clock, pin, lock, firstUse, publish: pubs });
  const adminCode = admin.issueCode();
  async function authed(req, body) {
    const h = req.headers.authorization || '';
    const m = /^keo-req ([A-Za-z0-9_-]+)$/.exec(h);
    if (!m) return { ok: false, error: 'Sign the request (Authorization: keo-req ...).' };
    let msg;
    try { msg = JSON.parse(Buffer.from(kd.unb64u(m[1])).toString('utf8')); } catch (e) { return { ok: false, error: 'That Authorization header is not valid.' }; }
    return sessions.check(msg, { method: req.method, path: req.url, body });
  }

  // ---- the work
  // mode: 'claim' (default), 'release' (LEAVE the name) or 'move' (leave it with a pointer to name@otherhost, which the statement carries as `to`)
  async function claimName(msg, bundle, mode) {
    const release = mode === 'release' || mode === 'move';
    const name = msg && msg.hello && msg.hello.name;
    const ne = names.nameError(name);
    if (ne) return { status: 400, error: ne };
    return lock('handle:' + name, async () => {
      const existing = store.handle(name);
      const seq = existing ? existing.seq + 1 : 1;
      const g = await hd.grant({ host, hostKey, name, claim: { msg, bundle }, now: clock(), seq, pin, dev: !!opts.dev,
        purpose: mode === 'move' ? hd.MOVE_PURPOSE : release ? hd.RELEASE_PURPOSE : hd.CLAIM_PURPOSE, status: mode === 'move' ? 'moved' : release ? 'released' : 'active' });
      if (!g.ok) return { status: 422, error: g.error };
      if (!firstUse(g.nonce)) return { status: 409, error: 'That statement was already used.' };
      const did = g.attestation.did;
      if (release) {
        if (!existing || existing.status !== 'active' || existing.did !== did) return { status: 409, error: 'You do not hold that name.' };
      } else {
        // A name that was ever granted never goes to a different identity, even after its holder left: somebody who has the address must never reach a stranger by it.
        // The same identity may take it back (the row stays, with its signed released record, so a reader sees "gone", not "free").
        if (existing && existing.did !== did) return { status: 409, error: existing.status === 'active' ? 'That name is taken.' : 'That name was used before and is not given out again.' };
        const other = store.activeHandleOf(did);
        if (other && other.name !== name) return { status: 409, error: 'This host gives one name to each identity (you hold ' + other.name + ').' };
        // Whether this host is taking new names (open, by approval or closed). Claiming again a name one already holds is a refresh and is never held up.
        if (!(existing && existing.did === did && existing.status === 'active')) { const a = admin.admission(name, did); if (a) return a; }
      }
      const rec = { attestation: g.attestation, sig: g.sig };
      if (!release) rec.claim = { msg, bundle };
      try { store.putHandle(name, did, seq, g.attestation.status, rec, existing ? existing.seq : 0); }
      catch (e) { if (e && e.conflict) return { status: 409, error: 'That name was being granted at the same moment by another request; try again.' }; throw e; }
      // a name that was left or moved has nothing published any more (the same lock publishing takes, so nothing is added afterwards)
      if (release) pubs.dropPublished(name);
      if (!release) admin.granted(did);
      return { status: 200, body: { ok: true, record: rec, address: names.handleText(name, host), web: names.webHandleOf(name, host) } };
    });
  }

  function identityRecord(name) {
    const h = store.handle(name);
    if (!h) return null;
    const out = { ok: true, host, hostKey: record, record: h.record };
    if (h.status === 'active') out.log = store.bookStore().get(h.did) || null;
    return out;
  }

  // What clog's rules for a room (ctx.parent) may see of the constellation a room belongs to: only constellations this host is home for. Read without the
  // parent's own lock, so it is the parent's people as of this moment; a person who leaves a moment later stays in a room they were let into.
  const parentView = (pname) => {
    const p = store.cx(pname);
    if (!p) return undefined;
    return { room: p.state.parent !== undefined, sealed: !!(p.state.policy && p.state.policy.sealed), member: (did) => store.member(p.cx, did) };
  };

  // The rooms of the constellation `pname` that `did` owns and where no OTHER owner is still in `pname` (clog's ctx.ownsRooms): a person who owns such a room may not leave
  // `pname`, because the room would be left with an owner who can do nothing in it. Read at this moment, like parentView.
  const ownsRooms = (pname, did) => {
    const p = store.cx(pname);
    if (!p) return [];
    const out = [];
    for (const r of store.roomsOwnedBy(pname, did)) {
      if (!store.ownerList(r.cx).some((d) => d !== did && store.member(p.cx, d))) out.push(r.name);
    }
    return out;
  };

  // The per-name lock orders writers INSIDE this process. Another process on the same file can still get in first; the database then refuses
  // the second receipt for a place (unique constraint), and the event is judged again against the state that process left. A few tries cover
  // any real contention; after that the sender is told the host is busy (503), never that it failed (500).
  async function submitEvent(name, msg, bundle, copies) {
    const ne = names.nameError(name);
    if (ne) return { status: 400, error: ne };
    return lock('cx:' + name, async () => {
      const h = msg && msg.hello;
      for (let attempt = 0; attempt < 8; attempt++) {
        const row = store.cx(name);
        const state = row ? row.state : clog.emptyState(host, { light: true });
        if (!row) {
          if (!h || h.type !== 'genesis') return { status: 404, error: 'There is no such constellation here.' };
          if (!h.body || h.body.name !== name) return { status: 400, error: 'The name in the address and in the genesis differ.' };
        }
        // the state was just read for this request and is dropped if the save fails, so it is changed in place (no copy of it per entry)
        const r = await clog.submit(state, msg, bundle, { host, hostKey, pin, now: clock(), inPlace: true, copies, knows: (id) => !!row && store.hasEvent(row.cx, id), member: (did) => (row ? store.member(row.cx, did) : undefined), memberList: () => (row ? store.memberList(row.cx) : []), parent: parentView, owners: () => (row ? store.ownerList(row.cx) : []), ownsRooms });
        if (!r.ok) return { status: 422, error: r.error };
        if (nonceSeen(msg.hello.nonce)) return { status: 409, error: 'That statement was already used.' };
        try { store.saveEntry(name, r.state, r.entry, msg.hello.bundle, bundle, !row, r.changes, msg.hello.type === 'epoch' ? { epoch: msg.hello.body.epoch, body: msg.hello.body, copies } : null); }
        catch (e) { if (/UNIQUE constraint failed/.test(String(e && e.message))) continue; throw e; }
        firstUse(msg.hello.nonce);
        notifier.notify(name);   // tell the hosts that follow it (push.js): a poke, never the entry
        if (msg.hello.type === 'member-remove' && msg.hello.body && typeof msg.hello.body.did === 'string') {
          tellRelay(r.state.cx, msg.hello.body.did);
          if (r.state.parent === undefined) tellRelayOfRooms(name, msg.hello.body.did);
        }
        return { status: 200, body: { ok: true, seq: r.entry.receipt.seq, receipt: r.entry.receipt, rsig: r.entry.rsig, cx: r.state.cx } };
      }
      return { status: 503, error: 'The host is busy with that constellation; try again.' };
    });
  }

  // TELLING THE RELAY A MEMBER IS GONE. When an event that removes a member (they were taken out, or they left) has been taken and kept, the relay is handed an eviction for
  // that identity in that constellation (lib/relay-ticket.js makeEvict), so it drops them from the call at once and refuses tickets made for them up to now. This runs AFTER the
  // answer to the person who made the event has been decided and is never waited for: a relay that is down, slow or wrong never makes a removal fail or late. It is tried up to
  // three times (a refused answer or no answer counts as a failure); after that the failure is written on the host's own log and the call stays as it was, so the person can
  // still be heard until the call ends or the next eviction. A removal of a member of a room is told for that room's call; a removal from a constellation is also told, by
  // tellRelayOfRooms, for the call of every room of it that the person is in (a room's own log keeps the person until its owner takes them out, but they are no longer in
  // the parent, and the host gives them no call).
  function tellRelay(cx, did) {
    if (!relay) return;
    const waits = Array.isArray(relay.evictRetryMs) ? relay.evictRetryMs : [1000, 4000];
    let tries = 0;
    const attempt = async () => {
      tries++;
      try {
        const t = relayTicket.makeEvict(relay.secret, { host, cx, did, now: clock(), ttlMs: relay.ttlMs });
        const res = await fetch(relay.url.replace(/\/+$/, '') + '/v1/evict', { method: 'POST', headers: { Authorization: 'Bearer ' + t.token }, signal: AbortSignal.timeout(5000) });
        const body = await res.json().catch(() => null);
        if (res.ok && body && body.ok === true) return;
        throw new Error('the relay answered ' + res.status);
      } catch (e) {
        if (closed) return;
        if (tries <= waits.length) {
          const h = setTimeout(() => { evictTimers.delete(h); attempt(); }, waits[tries - 1]);
          if (h.unref) h.unref();
          evictTimers.add(h);
        } else console.error('keo-server: could not tell the call relay that a member was removed, after ' + tries + ' tries (' + (e && e.message || e) + '): that person may stay in a call until it ends');
      }
    };
    attempt();
  }

  // A person who left or was taken out of the constellation `name` is no longer in the parent of its rooms: told to the relay for each room they are in, so that the
  // call of that room drops them and tickets made for them stop working, as for a removal from the room itself. The rooms are read a page at a time; a room the person
  // is not in sends nothing.
  function tellRelayOfRooms(name, did) {
    let last = '';
    for (;;) {
      const batch = store.roomsAfter(name, last, ROOMS_BATCH);
      for (const rm of batch) { last = rm.name; if (store.member(rm.cx, did)) tellRelay(rm.cx, did); }
      if (batch.length < ROOMS_BATCH) return;
    }
  }

  // ---- federation: copies of other hosts' constellations, and telling the hosts that keep copies of ours (push.js)
  const baseOf = (h) => (opts.resolve ? opts.resolve(h) : names.originOf(h));
  const subKey = (h, n) => 'sub:' + h + '/' + n;      // meta: when this host last got itself onto that home host's list
  // one verified pull of a copy; one at a time per copy (follow, a poke and the timer can all ask)
  const pullMirror = (h, n) => lock('mirror:' + h + '/' + n, () => mirror.pull({ store, host: h, name: n, pins, pin, resolve: opts.resolve, now: clock, dev: !!opts.dev,
    timeoutMs: fed.timeoutMs, maxText: fed.maxText, allowPrivate: fed.allowPrivate !== undefined ? fed.allowPrivate : !!opts.dev, dnsResolve: fed.dnsResolve }));
  // ask the home host to tell this host when the constellation moves. True when it said yes; a no is not an error (the timer still looks).
  async function subscribeAt(h, n) {
    try {
      const sub = await push.makeSubscription(hostKey, { home: h, host, name: n, now: clock() });
      const r = await mirror.getJson(baseOf(h) + '/c/' + encodeURIComponent(n) + '/federation/subscribe', fedLim('the home host', { timeoutMs: fed.pokeTimeoutMs, maxText: 4096 }), JSON.stringify(sub));
      if (r.error) return false;
      store.setMeta(subKey(h, n), new Date(clock()).toISOString());
      return true;
    } catch (e) { return false; }
  }
  // what the scheduler runs for a copy: the pull, and, once it works, getting onto the home host's list if this host is not on it yet
  async function pullAndSubscribe(h, n) {
    const r = await pullMirror(h, n);
    if (r.ok && !store.meta(subKey(h, n))) r.subscribed = await subscribeAt(h, n); else if (r.ok) r.subscribed = true;
    return r;
  }
  const scheduler = new push.PullScheduler({ run: pullAndSubscribe, gapMs: fed.pullGapMs });
  const stopTimer = scheduler.every(fed.repullMs, () => store.listMirrors());
  const notifier = new push.Notifier({ store, failLimit: fed.failLimit,
    post: async (subHost, n) => !(await mirror.getJson(baseOf(subHost) + '/federation/poke', fedLim('the follower', { timeoutMs: fed.pokeTimeoutMs, maxText: 4096 }), JSON.stringify({ host, name: n }))).error });

  // The owner of a constellation this host is home for puts it in this host's listing, or takes it out. The listing is the host's own directory, not part
  // of the constellation's log (a mirror does not copy it and a reader does not need it), so the proof is the owner's signed statement to THIS host, judged
  // against the members this host holds. A constellation is never listed by anything else, and a host's upgrade lists nothing (store.js).
  // A statement must be LATER than the last one taken for this name (its time is kept, in the database). That one rule is the replay check: the same statement
  // again, and a copy of an old "list" played back over a later "unlist", are both not later, and it holds across a restart, which a table of nonces in memory would not.
  async function setListing(name, msg, bundle) {
    const ne = names.nameError(name);
    if (ne) return { status: 400, error: ne };
    return lock('cx:' + name, async () => {
      const row = store.cx(name);
      if (!row) return { status: 404, error: 'There is no such constellation here.' };
      const v = await st.verifyStatement(msg, bundle, { audience: origin, purposes: [LISTING_PURPOSE], now: clock(), received: clock(), maxQueue: LISTING_QUEUE_MS, pin });
      if (!v.ok) return { status: 422, error: v.error };
      if (v.hello.name !== name) return { status: 422, error: 'That statement is for a different constellation.' };
      if (typeof v.hello.listed !== 'boolean') return { status: 422, error: 'Say whether the constellation is listed.' };
      const me = store.member(row.cx, v.did);
      if (!me || me.role !== 'owner') return { status: 422, error: 'Only the owner may list or unlist a constellation.' };
      // an admin took it off this host's listing and has not said it may come back (lib/admin.js unlist). Taking it off again is always allowed.
      if (v.hello.listed === true && store.meta(delistKey(name))) return { status: 403, error: 'The people who run this host took this constellation off the list.' };
      const lastKey = 'listing-at:' + name, last = parseInt(store.meta(lastKey) || '0', 10) || 0;
      if (v.time <= last) return { status: 409, error: 'A later statement about this was already taken.' };
      store.setListed(name, v.hello.listed); store.setMeta(lastKey, String(v.time));
      return { status: 200, body: { ok: true, name, listed: v.hello.listed } };
    });
  }
  // A member asks to join a call through this host's relay. The host does the identity work and the relay does none (lib/relay-ticket.js): the person's signed
  // statement is checked as for any request, they must be a member of a constellation THIS host is home for (a mirror's membership is not the host's to vouch
  // for), a room must carry voice, and the answer is a ticket good for about a minute that the relay checks with the secret it shares with this host.
  // A statement is used once (its nonce), so a ticket cannot be had twice from one request.
  async function callTicket(name, msg, bundle) {
    if (!relay) return { status: 404, error: 'This host runs no call relay.' };
    const ne = names.nameError(name);
    if (ne) return { status: 400, error: ne };
    const row = store.cx(name);
    if (!row) return { status: 404, error: 'There is no such constellation here.' };
    const v = await st.verifyStatement(msg, bundle, { audience: origin, purposes: [CALL_PURPOSE], now: clock(), received: clock(), maxQueue: CALL_QUEUE_MS, pin });
    if (!v.ok) return { status: 422, error: v.error };
    if (v.hello.name !== name) return { status: 422, error: 'That statement is for a different constellation.' };
    if (!store.member(row.cx, v.did)) return { status: 422, error: 'Only a member of this constellation may join its call.' };
    const s = row.state, isRoom = s.parent !== undefined;
    if (isRoom && s.archived) return { status: 403, error: 'This room is archived, so it has no calls.' };
    if (isRoom && !(s.room && s.room.voice === true)) return { status: 403, error: 'This room has no calls.' };
    // a room's people who are no longer in its parent get no ticket (a removal from the parent writes nothing in the room's log: see clog.js and tellRelayOfRooms)
    if (isRoom) { const p = parentView(s.parent); if (!p || !p.member(v.did)) return { status: 422, error: 'You are no longer in the constellation this room belongs to, so you cannot join its call.' }; }
    if (!firstUse(v.nonce)) return { status: 409, error: 'That statement was already used.' };
    const t = relayTicket.makeTicket(relay.secret, { host, name, cx: row.cx, did: v.did, video: !isRoom || s.room.video === true, now: clock(), ttlMs: relay.ttlMs });
    return { status: 200, body: { ok: true, ticket: t.ticket, relay: relay.url, expires: new Date(t.expires).toISOString(), name, host } };
  }
  // One page of the listing. Nothing in an entry is an id, a key or a DID: the same things the summary of a constellation says, for the ones whose owners chose
  // to be found. `next` is the name to pass as `after` for the following page, or null at the end.
  function listingPage(text, after, limit) {
    const rows = store.listedAfter(text, after, limit + 1);
    const entries = rows.slice(0, limit).map((r) => { const s = r.state; return { name: r.name, members: s.members ? Object.keys(s.members).length : s.memberCount, join: s.policy.join, sealed: !!s.policy.sealed, history: !!s.policy.history }; });
    return { ok: true, host, entries, next: rows.length > limit ? entries[entries.length - 1].name : null };
  }

  // One page of the rooms of the constellation `parent` (a row of the store), as `who` may see them: `who` is a DID the host has just verified, or null for anybody.
  //   A room that is not private is seen by everybody (its log is public).
  //   A private room is seen by its own members, and, when anyone in its parent may join it (`join` open), by the people of its parent, who could join it. Otherwise
  //   it is not in the answer and nothing in the answer says it exists: a private constellation's rooms are not a list a stranger can read.
  // An entry is what the summary of a constellation says plus the settings of the room that are on: no id, no key, no DID, and not the look (a private room's look is
  // sealed in its log and a reader opens it there). `next` is the name to pass as `after` for the following page, or null at the end. A room has no rooms: its answer is empty.
  function roomsPage(parent, who, after, limit) {
    const out = [];
    let last = after, more = false;
    if (parent.state.parent === undefined) {
      for (;;) {
        const batch = store.roomsAfter(parent.name, last, ROOMS_BATCH);
        for (const r of batch) {
          last = r.name;
          const s = r.state, sealed = !!(s.policy && s.policy.sealed);
          // An ARCHIVED room is in no list but its own managers' signed one, where it carries `archived: true` (the only entry with that field), so that they can restore it.
          if (s.archived) { const mm = who !== null ? store.member(r.cx, who) : null; if (!(mm && (mm.role === 'owner' || mm.role === 'admin'))) continue; }
          const seen = !sealed || (who !== null && (!!store.member(r.cx, who) || (s.policy.join === 'open' && !!store.member(parent.cx, who))));
          if (!seen) continue;
          if (out.length === limit) { more = true; break; }
          const m = s.room || {};
          out.push({ name: r.name, members: s.members ? Object.keys(s.members).length : s.memberCount, join: s.policy.join, sealed, history: !!s.policy.history,
            voice: m.voice === true, video: m.video === true, ephemeral: m.ephemeral === true });
          if (s.archived) out[out.length - 1].archived = true;
        }
        if (more || batch.length < ROOMS_BATCH) break;
      }
    }
    return { ok: true, host, name: parent.name, entries: out, next: more ? out[out.length - 1].name : null };
  }
  // The paging of a rooms request: `after` is a constellation name, `limit` at most one page
  function roomsPaging(url) {
    const after = url.searchParams.get('after') || '';
    if (!/^[a-z0-9-]{0,32}$/.test(after)) return { error: 'That is not a place in the list of rooms.' };
    return { after, limit: Math.min(ROOMS_PAGE, Math.max(1, parseInt(url.searchParams.get('limit') || String(ROOMS_PAGE), 10) || ROOMS_PAGE)) };
  }
  // A person's signed request for the rooms of a constellation they may see. Anybody who proves who they are may ask; what comes back is only what that identity may
  // see (roomsPage), so the proof decides nothing but which private rooms are in the answer. A statement is used once (its nonce), so a page needs a statement of its own.
  async function roomsFor(name, url, msg, bundle) {
    const ne = names.nameError(name);
    if (ne) return { status: 400, error: ne };
    const pg = roomsPaging(url);
    if (pg.error) return { status: 400, error: pg.error };
    const row = store.cx(name);
    if (!row) return { status: 404, error: 'There is no such constellation here.' };
    const v = await st.verifyStatement(msg, bundle, { audience: origin, purposes: [ROOMS_PURPOSE], now: clock(), received: clock(), maxQueue: ROOMS_QUEUE_MS, pin });
    if (!v.ok) return { status: 422, error: v.error };
    if (v.hello.name !== name) return { status: 422, error: 'That statement is for a different constellation.' };
    if (!firstUse(v.nonce)) return { status: 409, error: 'That statement was already used.' };
    return { status: 200, body: roomsPage(row, v.did, pg.after, pg.limit) };
  }

  function logPage(name, after, limit) {
    const row = store.cx(name);
    if (!row) return null;
    const entries = store.entriesAfter(row.cx, after, limit);
    const bundles = {};
    for (const e of entries) { const ref = e.msg.hello.bundle; if (!bundles[ref]) bundles[ref] = store.bundle(ref); }
    return { ok: true, host, hostKey: record, name, cx: row.cx, seq: row.state.seq, head: row.state.head, entries, bundles };
  }

  // The page of a person's name, shared by name.<host> and <host>/@name: what they published, drawn as plain HTML (lib/page.js), or just the name when nothing is
  // published. No script, no style from outside, no request to another site (the policy says so), so it may share an origin with every other name on the host.
  // `base` is where the page's own pictures are: '' on name.<host>, '/@name' on the host's own address.
  function pagePage(res, name, idr, base) {
    const sp = pubs.servedPage(name);
    // the origin the page is served at, for the addresses in the link preview's tags: the host's own for /@name, the person's own name.<host> for the other
    const html = page.render({ name, host, did: idr.record.attestation.did, base, origin: base ? origin : origin.replace('://', '://' + name + '.'), manifest: sp ? sp.manifest : null });
    res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8', 'Content-Security-Policy': page.CSP, 'X-Content-Type-Options': 'nosniff', 'Referrer-Policy': 'no-referrer', 'Cache-Control': 'no-store' });
    return res.end(html);
  }
  // The picture a person gets for a banner when they published none: drawn from the person's DID alone (lib/page.js), the seed the app uses, so the picture never changes; made once and kept
  // (making one takes about a third of a second), the newest 200 names. Served gzipped when asked for, as a picture with no script allowed.
  const bannerOf = page.keep(200, (did) => { const svg = Buffer.from(page.bannerSvg(did)); return { svg, gz: zlib.gzipSync(svg) }; });
  function defaultBanner(req, res, did) {
    const b = bannerOf(did);
    const gz = /\bgzip\b/.test(String(req.headers['accept-encoding'] || ''));
    const body = gz ? b.gz : b.svg;
    res.writeHead(200, Object.assign({}, cors, { 'Content-Type': 'image/svg+xml', 'Content-Length': body.length, 'Vary': 'Accept-Encoding', 'X-Content-Type-Options': 'nosniff', 'Content-Security-Policy': "default-src 'none'; style-src 'unsafe-inline'; sandbox", 'Cache-Control': 'public, max-age=3600' }, gz ? { 'Content-Encoding': 'gzip' } : {}));
    return res.end(body);
  }
  // The picture a link to a page shows (lib/previewimage.js): the page's header drawn as one PNG. Drawing one takes a third of a second to about a second and this host does
  // nothing else meanwhile, so it is drawn when first asked for and kept for the newest 200 versions of pages (a new version of the page is a new key), and only the drawing is
  // limited, for one client and for every client together: a picture already kept is sent as often as it is asked for. A fault in the drawing gives the plain card (the name and
  // the default pictures, nothing the person wrote) and not an error. opts.previewCompose is the drawing function, given so that a test can make it fail.
  const previewKept = new Map();
  const previewDraw = opts.previewCompose || previewImage.compose;
  function previewPng(req, res, pn, idr) {
    const did = idr.record.attestation.did, sp = pubs.servedPage(pn), key = pn + ' ' + did + ' ' + (sp ? sp.seq : 0);
    let body = previewKept.get(key);
    if (!body) {
      const wait = (t) => { res.setHeader('Retry-After', String(Math.max(1, Math.ceil(t.retryAfterMs / 1000)))); return err(res, 429, 'Too many pictures are being drawn; wait a moment.'); };
      const own = limiters.preview && limiters.preview.take(clientOf(req));
      if (own && !own.ok) return wait(own);
      const all = limiters.previewAll && limiters.previewAll.take('all');
      if (all && !all.ok) return wait(all);
      const v = page.view(sp && sp.manifest), bytes = (hash) => { const pc = hash && pubs.servedPiece(pn, hash); return pc ? Buffer.from(pc.data) : null; };
      let made;
      try { made = previewDraw({ name: pn, host, did, manifest: sp ? sp.manifest : null, avatar: bytes(v.picture), banner: bytes(v.banner) }); }
      catch (e) { made = previewDraw({ name: pn, host, did, manifest: null, avatar: null, banner: null }); }
      body = made.png;
      previewKept.set(key, body);
      if (previewKept.size > 200) previewKept.delete(previewKept.keys().next().value);
    }
    res.writeHead(200, Object.assign({}, cors, { 'Content-Type': 'image/png', 'Content-Length': body.length, 'X-Content-Type-Options': 'nosniff', 'Content-Security-Policy': "default-src 'none'; sandbox", 'Cache-Control': 'public, max-age=3600' }));
    return res.end(body);
  }
  // The page that lets a visitor's own browser check the signed page (lib/check.js): fixed HTML, its own policy (scripts from this host's own fixed files only), the name the only variable.
  function checkPage(res, name, base) {
    res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8', 'Content-Security-Policy': check.CSP, 'X-Content-Type-Options': 'nosniff', 'Referrer-Policy': 'no-referrer', 'Cache-Control': 'no-store' });
    return res.end(check.html({ name, host, base }));
  }
  // One of the checker's fixed files (the host's own judging code and the glue), by its served name; the same on every address of the host.
  function checkFile(req, res, served) {
    const f = check.file(served, req.headers['accept-encoding'], req.headers['if-none-match']);
    if (!f) return err(res, 404, 'No such file.');
    res.writeHead(f.status, f.headers);
    return res.end(f.body);
  }
  // What is published at an ACTIVE name, for name.<host> and <host>/@name alike: sub is '' (the page), 'manifest', 'check' (the visitor's own check), 'banner.svg', 'preview.png' or a picture's hash (64 hex digits).
  // Every answer is the page, data or a picture with no script allowed: all names on a host without wildcard names share the host's origin.
  function publishedAt(req, res, pn, idr, sub, base) {
    if (sub === '') return pagePage(res, pn, idr, base);
    if (sub === 'check') return checkPage(res, pn, base);
    if (sub === 'manifest') { const s = pubs.served(pn); return s ? send(res, 200, Object.assign({ ok: true, host, name: pn }, s)) : err(res, 404, 'Nothing is published at that name.'); }
    if (sub === 'banner.svg') return defaultBanner(req, res, idr.record.attestation.did);
    if (sub === 'preview.png') return previewPng(req, res, pn, idr);
    const pc = pubs.servedPiece(pn, sub);
    if (!pc) return err(res, 404, 'No such picture there.');
    // named by its own hash, so it never changes: it may be kept. Never shown as a page and never run: the type is the manifest's own image type, sniffing is off, and the sandbox leaves no script a way in.
    res.writeHead(200, Object.assign({}, cors, { 'Content-Type': pc.mime, 'Content-Length': pc.data.length, 'X-Content-Type-Options': 'nosniff', 'Content-Security-Policy': "default-src 'none'; sandbox", 'Cache-Control': 'public, max-age=31536000, immutable' }));
    return res.end(Buffer.from(pc.data));
  }
  // A name in a path (<host>/@name): "" when it is not the name of anybody
  const pathName = (t) => { try { return decodeURIComponent(t).toLowerCase(); } catch (e) { return ''; } };

  const handler = async (req, res) => {
    if (req.method === 'OPTIONS') { res.writeHead(204, cors); return res.end(); }
    { const l = limiters[req.method === 'POST' ? (req.url.split('?')[0] === '/federation/poke' ? 'poke' : /^\/@[^\/?]+\/pieces\//.test(req.url) ? 'upload' : 'write') : 'read'], t = l && l.take(clientOf(req));
      if (t && !t.ok) {
        // the body is read and dropped first, so that a client still sending it gets the answer instead of a reset (as for a 413)
        if (req.method === 'POST') await readBody(req).catch(() => {});
        res.setHeader('Retry-After', String(Math.max(1, Math.ceil(t.retryAfterMs / 1000))));
        return err(res, 429, 'Too many requests from you; wait a moment.');
      } }
    const url = new URL(req.url, 'http://x');
    const p = url.pathname;
    const hostHeader = String(req.headers.host || '').toLowerCase();
    let m;
    // Link previews and some checkers ask with HEAD first: the page, its data and its pictures answer it as they answer GET (the server leaves the body off).
    const pageRead = req.method === 'GET' || req.method === 'HEAD';

    // a person's own address: name.<host>
    const webName = hostHeader !== host ? names.splitWebHost(hostHeader, host) : null;
    if (webName) {
      const idr = identityRecord(webName);
      if (!idr) return send(res, 404, 'No such page.', 'text/plain; charset=utf-8');
      // A name somebody LEFT is gone, not free: it answers 410 (a name that never existed answers 404), and its signed record, which says so, is
      // still read at the well-known path so that a reader can tell the two apart with proof. No page and no identity is shown for it.
      if (idr.record.attestation.status !== 'active') {
        if (req.method === 'GET' && p === '/.well-known/keo/id') return send(res, 200, idr);
        const mv = idr.record.attestation;
        if (mv.status === 'moved') return send(res, 410, 'That name moved to ' + mv.to + '. It is gone from this host for good and is not given out again.', 'text/plain; charset=utf-8');
        return send(res, 410, 'That name was left. It is gone for good and is not given out again.', 'text/plain; charset=utf-8');
      }
      if (pageRead && (p === '/' || p === '/index.html')) return publishedAt(req, res, webName, idr, '', '');
      if (pageRead && (m = /^\/(?:(manifest|banner\.svg|check|preview\.png)|pieces\/([0-9a-f]{64}))$/.exec(p))) return publishedAt(req, res, webName, idr, m[1] || m[2], '');
      if (req.method === 'GET' && (m = /^\/check\/([a-z0-9.-]{1,40})$/.exec(p))) return checkFile(req, res, m[1]);
      if (req.method === 'GET' && p === '/.well-known/keo/id') return send(res, 200, idr);
      return err(res, 404, 'No such page.');
    }

    // what a person published, by name, on a host with no wildcard name: the page, the signed statement with the manifest, and its pictures (lib/publish.js, lib/page.js).
    if (pageRead && (m = /^\/@([^\/]+)(?:\/(manifest|banner\.svg|check|preview\.png)|\/pieces\/([0-9a-f]{64}))?$/.exec(p))) {
      const pn = pathName(m[1]), idr = names.nameError(pn) === null ? identityRecord(pn) : null;
      if (!idr) return send(res, 404, 'No such page.', 'text/plain; charset=utf-8');
      if (idr.record.attestation.status !== 'active') return send(res, 410, idr.record.attestation.status === 'moved' ? 'That name moved to ' + idr.record.attestation.to + '. It is gone from this host for good and is not given out again.' : 'That name was left. It is gone for good and is not given out again.', 'text/plain; charset=utf-8');
      return publishedAt(req, res, pn, idr, m[2] || m[3] || '', '/@' + pn);
    }
    if (req.method === 'GET' && (m = /^\/check\/([a-z0-9.-]{1,40})$/.exec(p))) return checkFile(req, res, m[1]);
    if (req.method === 'GET' && p === '/.well-known/keo/host.json') return send(res, 200, record);
    if (req.method === 'GET' && (m = /^\/\.well-known\/keo\/id\/([^\/]+)$/.exec(p))) {
      const idr = identityRecord(decodeURIComponent(m[1]).toLowerCase());
      return idr ? send(res, 200, idr) : err(res, 404, 'No such name here.');
    }
    // a copy this host keeps of a constellation whose home is another host: /mirror/<home host>/<name>[/log]
    if (req.method === 'GET' && (m = /^\/mirror\/([^\/]+)\/([^\/]+)(\/log)?$/.exec(p))) {
      const rh = decodeURIComponent(m[1]), rn = decodeURIComponent(m[2]), mir = store.mirror(rh, rn);
      if (!mir) return err(res, 404, 'This host holds no copy of that.');
      const s2 = mir.state;
      if (!m[3]) return send(res, 200, { ok: true, mirroredBy: host, home: rh, name: rn, cx: mir.cx, seq: s2.seq, head: s2.head, members: Object.keys(s2.members).length, posts: s2.posts.length, disputed: s2.disputed.length, homeKey: mir.hostKeyZ32, stopped: !!store.meta(mirror.forkKey(rh, rn)) });
      const after = Math.max(0, parseInt(url.searchParams.get('after') || '0', 10) || 0);
      const limit = Math.min(MAX_PAGE, Math.max(1, parseInt(url.searchParams.get('limit') || String(MAX_PAGE), 10) || MAX_PAGE));
      const entries = store.mentriesAfter(rh, mir.cx, after, limit), bundles = {};
      for (const e of entries) { const ref = e.msg.hello.bundle; if (!bundles[ref]) bundles[ref] = store.bundle(ref); }
      // homeKey is what this copy was made under. A reader must get the home host's key from the home host, not from here.
      return send(res, 200, { ok: true, mirroredBy: host, host: rh, homeKey: mir.hostKeyZ32, name: rn, cx: mir.cx, seq: s2.seq, head: s2.head, entries, bundles });
    }
    // how this host takes in new names: open, approval or closed (public: a person's client says so before asking for a name)
    if (req.method === 'GET' && p === '/registration') return send(res, 200, { ok: true, host, registration: admin.registration() });
    if (req.method === 'GET' && p === '/listing') {
      const text = (url.searchParams.get('q') || '').trim().toLowerCase();
      if (text.length > LISTING_QUERY_MAX) return err(res, 400, 'That search is too long.');
      const after = url.searchParams.get('after') || '';
      if (!/^[a-z0-9-]{0,32}$/.test(after)) return err(res, 400, 'That is not a place in the listing.');
      const limit = Math.min(LISTING_PAGE, Math.max(1, parseInt(url.searchParams.get('limit') || String(LISTING_PAGE), 10) || LISTING_PAGE));
      return send(res, 200, listingPage(text, after, limit));
    }
    if (req.method === 'GET' && (m = /^\/c\/([^\/]+)$/.exec(p))) {
      const row = store.cx(decodeURIComponent(m[1]));
      if (!row) return err(res, 404, 'There is no such constellation here.');
      const s = row.state;
      const out = { ok: true, host, name: s.name, cx: row.cx, seq: s.seq, head: s.head, policy: s.policy, members: s.members ? Object.keys(s.members).length : s.memberCount, listed: store.listed(row.name) };
      if (s.parent !== undefined) out.parent = s.parent;   // a room says which constellation it belongs to; any other constellation's answer is as it was
      if (s.archived) out.archived = true;                 // a room that was archived and not restored (clog.js `room-archive`); absent otherwise
      if (s.room !== undefined) out.room = s.room;         // its settings that are on, and where in the log its look is (`look`)
      return send(res, 200, out);
    }
    // a member's own copy of one key change, with the path that leads it to the root in the log (the log entry holds only the root). Public, like the log:
    // a copy is sealed to its member's key and says nothing to anybody else. Each answer rebuilds the tree over the epoch's copies (measured: about 50 ms
    // for 300 people), which the read limit is what bounds.
    if (req.method === 'GET' && (m = /^\/c\/([^\/]+)\/epoch\/(\d{1,10})\/copy\/([^\/]+)$/.exec(p))) {
      const row = store.cx(decodeURIComponent(m[1]));
      if (!row) return err(res, 404, 'There is no such constellation here.');
      const ep = store.epoch(row.cx, parseInt(m[2], 10));
      if (!ep) return err(res, 404, 'There is no such key change here.');
      let dl; try { dl = await ke.copyFor(ep.body, ep.copies, decodeURIComponent(m[3])); } catch (e) { return err(res, 404, 'That key change has no copy for that person.'); }
      return send(res, 200, { ok: true, host, name: row.name, cx: row.cx, epoch: ep.body.epoch, download: dl });
    }
    if (req.method === 'GET' && (m = /^\/c\/([^\/]+)\/log$/.exec(p))) {
      const after = Math.max(0, parseInt(url.searchParams.get('after') || '0', 10) || 0);
      const limit = Math.min(MAX_PAGE, Math.max(1, parseInt(url.searchParams.get('limit') || String(MAX_PAGE), 10) || MAX_PAGE));
      const page = logPage(decodeURIComponent(m[1]), after, limit);
      return page ? send(res, 200, page) : err(res, 404, 'There is no such constellation here.');
    }
    // The names this host has given to PEOPLE OF ONE CONSTELLATION, so that a reader can write name@host where the log has only a DID. For each DID asked about
    // (at most NAMES_ASK, comma separated) that is a member of this constellation now and holds an active name here: the host's signed record WITH the person's
    // own claim it rests on, exactly what GET /.well-known/keo/id/<name> gives, so the reader checks it as handles.verifyRecord does and takes nothing on the
    // host's word. A DID that is not a member, holds no name, or is not a DID is simply not in the answer: this route does not say which. It answers only about
    // the people of a constellation this host is home for, never about a DID in general, so it adds nothing a reader could not already learn from the public log
    // and the public name page; a former member's name is not given (the person is no longer in the table it reads).
    // The rooms anybody may see (see roomsPage): the rooms that are not private. The people who may see more ask with a signed request (POST, below).
    if (req.method === 'GET' && (m = /^\/c\/([^\/]+)\/rooms$/.exec(p))) {
      const row = store.cx(decodeURIComponent(m[1]));
      if (!row) return err(res, 404, 'There is no such constellation here.');
      const pg = roomsPaging(url);
      if (pg.error) return err(res, 400, pg.error);
      return send(res, 200, roomsPage(row, null, pg.after, pg.limit));
    }
    if (req.method === 'GET' && (m = /^\/c\/([^\/]+)\/names$/.exec(p))) {
      const row = store.cx(decodeURIComponent(m[1]));
      if (!row) return err(res, 404, 'There is no such constellation here.');
      const asked = (url.searchParams.get('dids') || '').split(',').filter((x) => x.length > 0);
      if (asked.length > NAMES_ASK) return err(res, 400, 'Ask about at most ' + NAMES_ASK + ' people at a time.');
      const out = {};
      for (const did of asked) {
        if (out[did] || !kd.parseDid(did) || !store.member(row.cx, did)) continue;
        const h = store.activeHandleOf(did);
        if (h && h.record && h.record.attestation && h.record.claim) out[did] = h.record;
      }
      return send(res, 200, { ok: true, host, name: row.name, names: out });
    }

    if (req.method === 'POST' || (req.method === 'GET' && p === '/whoami')) {
      const body = await readBody(req);
      if (req.method === 'GET') {
        const a = await authed(req, body);
        return a.ok ? send(res, 200, { ok: true, did: a.did, deviceId: a.deviceId }) : err(res, 401, a.error);
      }
      if (p === '/federation/follow') {
        const a = await authed(req, body);
        if (!a.ok) return err(res, 401, a.error);
        let o; try { o = JSON.parse(body.toString('utf8')); } catch (e) { return err(res, 400, 'That is not JSON.'); }
        if (!o || typeof o.host !== 'string' || typeof o.name !== 'string') return err(res, 400, 'Send { host, name }.');
        if (o.host === host) return err(res, 400, 'That constellation is already here.');
        { const t = limiters.follow && limiters.follow.take(a.did);
          if (t && !t.ok) { res.setHeader('Retry-After', String(Math.max(1, Math.ceil(t.retryAfterMs / 1000)))); return err(res, 429, 'You have asked this host to fetch from other hosts too often; wait a while.'); } }
        const r = await pullAndSubscribe(o.host, o.name);       // `subscribed` in the answer: whether the home host will now tell this host about new entries
        scheduler.noted(o.host, o.name);
        return send(res, r.ok ? 200 : (r.fork || r.keyChanged || r.structural ? 502 : 422), r);
      }
      // A home host's poke: "that constellation moved". Nothing in it is believed; it only asks for the pull this host would make anyway,
      // and only for a copy this host holds (and not a stopped one). The answer does not say whether it did anything.
      if (p === '/federation/poke') {
        let o; try { o = JSON.parse(body.toString('utf8')); } catch (e) { return err(res, 400, 'That is not JSON.'); }
        if (!o || typeof o.host !== 'string' || typeof o.name !== 'string' || names.hostError(o.host, { dev: !!opts.dev }) || names.nameError(o.name)) return err(res, 400, 'Send { host, name }.');
        if (store.hasMirror(o.host, o.name) && !store.meta(mirror.forkKey(o.host, o.name))) scheduler.poke(o.host, o.name);
        return send(res, 202, { ok: true });
      }
      // A follower's request to be told about a constellation this host is home for. Signed with the follower's HOST key; this host fetches the
      // follower's host record to learn that key (and pins it, as for any host), so only the holder of that key can put a host on the list.
      if ((m = /^\/c\/([^\/]+)\/federation\/subscribe$/.exec(p))) {
        const name = decodeURIComponent(m[1]);
        let sub; try { sub = JSON.parse(body.toString('utf8')); } catch (e) { return err(res, 400, 'That is not JSON.'); }
        if (!store.hasCx(name)) return err(res, 404, 'There is no such constellation here.');
        const se = push.subscriptionError(sub, { home: host, name, now: clock(), dev: !!opts.dev });
        if (se) return err(res, 422, se);
        const hr = await mirror.getJson(baseOf(sub.msg.host) + '/.well-known/keo/host.json', fedLim('the follower', { timeoutMs: fed.pokeTimeoutMs, maxText: 65536 }));   // (a stranger's request: a short wait and a small answer)
        if (hr.error) return err(res, 422, hr.error);
        const re = await hostkey.hostRecordError(hr.json, sub.msg.host);
        if (re) return err(res, 422, re);
        if (pins.offer(sub.msg.host, hr.json.key).status === 'changed') return err(res, 409, 'That host\'s key is not the one pinned for it.');
        if (!(await hostkey.verifyHost(hr.json.key, push.SUB_PURPOSE, sub.msg, sub.sig))) return err(res, 401, 'That subscription is not signed by the host it names.');
        if (!store.addSub(name, sub.msg.host, hr.json.key, clock(), fed.maxSubscribers)) return err(res, 422, 'This host tells as many followers of that constellation as it will.');
        return send(res, 200, { ok: true });
      }
      if (p === '/session') {
        const s = parseStatementBody(body);
        if (s.error) return err(res, 400, s.error);
        const o = await sessions.open(s.msg, s.bundle);
        return o.ok ? send(res, 200, { ok: true, sid: o.sid, expires: new Date(o.expires).toISOString(), did: o.did }) : err(res, 401, o.error);
      }
      if (p === '/handles' || p === '/handles/release' || p === '/handles/move') {
        const s = parseStatementBody(body);
        if (s.error) return err(res, 400, s.error);
        const r = await claimName(s.msg, s.bundle, p === '/handles/release' ? 'release' : p === '/handles/move' ? 'move' : 'claim');
        return r.body ? send(res, r.status, r.body) : err(res, r.status, r.error);
      }
      if (p === '/admin') {
        const s = parseStatementBody(body);
        if (s.error) return err(res, 400, s.error);
        const r = await admin.handle(s.msg, s.bundle);
        return r.body ? send(res, r.status, r.body) : err(res, r.status, r.error);
      }
      if ((m = /^\/c\/([^\/]+)\/listing$/.exec(p))) {
        const s = parseStatementBody(body);
        if (s.error) return err(res, 400, s.error);
        const r = await setListing(decodeURIComponent(m[1]), s.msg, s.bundle);
        return r.body ? send(res, r.status, r.body) : err(res, r.status, r.error);
      }
      if ((m = /^\/c\/([^\/]+)\/rooms$/.exec(p))) {
        const s = parseStatementBody(body);
        if (s.error) return err(res, 400, s.error);
        const r = await roomsFor(decodeURIComponent(m[1]), url, s.msg, s.bundle);
        return r.body ? send(res, r.status, r.body) : err(res, r.status, r.error);
      }
      if ((m = /^\/c\/([^\/]+)\/call$/.exec(p))) {
        const s = parseStatementBody(body);
        if (s.error) return err(res, 400, s.error);
        const r = await callTicket(decodeURIComponent(m[1]), s.msg, s.bundle);
        return r.body ? send(res, r.status, r.body) : err(res, r.status, r.error);
      }
      // a person publishes to their name: the signed manifest, then the bytes of the pictures it names that this host does not hold yet (lib/publish.js)
      if ((m = /^\/@([^\/]+)\/manifest$/.exec(p))) {
        const s = parseStatementBody(body);
        if (s.error) return err(res, 400, s.error);
        const r = await pubs.publish(pathName(m[1]), s.msg, s.bundle);
        return r.body ? send(res, r.status, r.body) : err(res, r.status, r.error);
      }
      if ((m = /^\/@([^\/]+)\/pieces\/([^\/]+)$/.exec(p))) {
        const t = /^Bearer ([A-Za-z0-9_-]{16,64})$/.exec(req.headers.authorization || ''), off = url.searchParams.get('offset');
        if (!t) return err(res, 401, 'Send the upload ticket (Authorization: Bearer ...).');
        const r = await pubs.chunk(pathName(m[1]), m[2], /^\d{1,12}$/.test(off || '') ? +off : NaN, t[1], body);
        return r.body ? send(res, r.status, r.body) : err(res, r.status, r.error);
      }
      if ((m = /^\/c\/([^\/]+)\/events$/.exec(p))) {
        const s = parseStatementBody(body);
        if (s.error) return err(res, 400, s.error);
        const r = await submitEvent(decodeURIComponent(m[1]), s.msg, s.bundle, s.copies);
        return r.body ? send(res, r.status, r.body) : err(res, r.status, r.error);
      }
    }
    return err(res, 404, 'Not found.');
  };
  server.on('request', (req, res) => {
    handler(req, res).catch((e) => {
      // a client that hangs up in the middle of a request is not an error of the host's
      if (e && (e.message === 'aborted' || e.code === 'ECONNRESET')) return;
      if (res.headersSent) { try { res.end(); } catch (e2) { /* gone */ } return; }
      if (e && e.status === 413) { res.setHeader('Connection', 'close'); return err(res, 413, 'That is too large.'); }
      console.error('keo-server: ' + (e && e.stack || e));
      err(res, 500, 'Something went wrong on the host.');
    });
  });

  return {
    host, origin, port, url: 'http://127.0.0.1:' + port, hostKey, record, store, sessions, book, server, limits: lim, timeouts,
    scheduler, notifier, admin,
    // the one-time code that names this host's owner, when it has none (the command line prints it); null when it has one. Never stored in the clear.
    adminCode,
    // stop taking requests, let the pulls and pokes already on their way finish (they use the store), then close the store
    close: async () => {
      stopTimer();
      closed = true;
      for (const h of evictTimers) clearTimeout(h);
      evictTimers.clear();
      await new Promise((res) => { server.closeAllConnections && server.closeAllConnections(); server.close(() => res()); });
      await scheduler.close(); await notifier.close();
      store.close();
    }
  };
}

module.exports = { start, MAX_BODY, SESSION_PURPOSE, LISTING_PURPOSE, LISTING_PAGE, CALL_PURPOSE, ROOMS_PURPOSE, ROOMS_PAGE };
