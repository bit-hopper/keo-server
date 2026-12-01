'use strict';
// A host over HTTP. Plain node:http, one SQLite file, no framework.
//
//   GET  /.well-known/keo/host.json          the host's signed key record (people and other hosts pin the key)
//   POST /session                            { msg, bundle }  open a session           -> { sid, expires }
//   GET  /whoami                             (session request) who the host thinks is asking
//   POST /handles                            { msg, bundle }  claim a name             -> the signed record
//   POST /handles/release                    { msg, bundle }  give a name back         -> the signed record
//   GET  /.well-known/keo/id/<name>          the record, the claim it rests on and the person's identity log (public)
//   POST /c/<name>/events                    { msg, bundle }  an event for a constellation this host is HOME for
//   GET  /c/<name>                           a summary
//   GET  /c/<name>/log?after=<n>&limit=<m>   entries after n, with the authors' proofs (public in v0: see DESIGN.md)
//   GET  name.<host>/                        the person's page (a stub for now)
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
const st = require('./statement.js');
const { LogBook } = require('./logbook.js');
const { Sessions, SESSION_PURPOSE } = require('./session.js');
const { Store } = require('./store.js');
const mirror = require('./mirror.js');
const { Limiter } = require('./limiter.js');

const MAX_BODY = 512 * 1024, DRAIN_MAX = 64 * 1024 * 1024;
const MAX_PAGE = 200;

// What one client may ask of a host, and how long the host waits for one. A REAL host (not --dev) has these on; a --dev host has none of the rate
// limits unless it is given some (tests send hundreds of requests from one address). `perSec` is the refill rate of a token bucket (limiter.js).
//   read     every GET, per client address        write   every POST, per client address        follow   a federation pull, per identity
//   book     the most identities the log book learns (0 = no limit)
//   headers  ms to receive the request headers    request  ms to receive the whole request (the body is at most 512 KB)    keepAlive  ms an idle connection is kept
const DEFAULT_LIMITS = { read: { capacity: 200, perSec: 20 }, write: { capacity: 30, perSec: 2 }, follow: { capacity: 5, perSec: 5 / 3600 }, book: 200000 };
const DEFAULT_TIMEOUTS = { headers: 10000, request: 30000, keepAlive: 5000 };

// opts: { dataDir, port (0 = any), host (default: localhost:<port> with dev), dev, now (() => ms), bind (default 127.0.0.1),
//         resolve (host name => base URL of another host, for federation; default https://<host>),
//         federation: { timeoutMs, maxText, allowPrivate (default: dev), dnsResolve (tests: a fake DNS) } (limits on what a home host may take of this host's time and memory;
//         allowPrivate false = never connect to a private, loopback or other special-use address, see netguard.js),
//         limits (false: none; an object: { read, write, follow: { capacity, perSec }, book } over the defaults, which a --dev host does not have),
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

  if (!store.meta('created')) store.setMeta('created', new Date(clock()).toISOString());
  const record = await hostkey.hostRecord(host, hostKey, store.meta('created'), true);
  const book = new LogBook(store.bookStore(), lim.book);
  const pin = (did, log) => book.offer(did, log);
  const pins = new hostkey.HostPins(store.hostPinStore());
  const sessions = new Sessions({ host, pin, now: clock });
  const seenNonces = new Map();            // for one-shot statements (claims, events): a nonce is kept for as long as it could still be fresh
  const locks = new Map();
  const mk = (b) => b && new Limiter({ capacity: b.capacity, perSec: b.perSec, now: clock });
  const limiters = { read: mk(lim.read), write: mk(lim.write), follow: mk(lim.follow) };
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
    return { msg: o.msg, bundle: o.bundle };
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
  async function authed(req, body) {
    const h = req.headers.authorization || '';
    const m = /^keo-req ([A-Za-z0-9_-]+)$/.exec(h);
    if (!m) return { ok: false, error: 'Sign the request (Authorization: keo-req ...).' };
    let msg;
    try { msg = JSON.parse(Buffer.from(kd.unb64u(m[1])).toString('utf8')); } catch (e) { return { ok: false, error: 'That Authorization header is not valid.' }; }
    return sessions.check(msg, { method: req.method, path: req.url, body });
  }

  // ---- the work
  async function claimName(msg, bundle, release) {
    const name = msg && msg.hello && msg.hello.name;
    const ne = names.nameError(name);
    if (ne) return { status: 400, error: ne };
    return lock('handle:' + name, async () => {
      const existing = store.handle(name);
      const seq = existing ? existing.seq + 1 : 1;
      const g = await hd.grant({ host, hostKey, name, claim: { msg, bundle }, now: clock(), seq, pin, purpose: release ? hd.RELEASE_PURPOSE : hd.CLAIM_PURPOSE, status: release ? 'released' : 'active' });
      if (!g.ok) return { status: 422, error: g.error };
      if (!firstUse(g.nonce)) return { status: 409, error: 'That statement was already used.' };
      const did = g.attestation.did;
      if (release) {
        if (!existing || existing.status !== 'active' || existing.did !== did) return { status: 409, error: 'You do not hold that name.' };
      } else {
        if (existing && existing.status === 'active' && existing.did !== did) return { status: 409, error: 'That name is taken.' };
        const other = store.activeHandleOf(did);
        if (other && other.name !== name) return { status: 409, error: 'This host gives one name to each identity (you hold ' + other.name + ').' };
      }
      const rec = { attestation: g.attestation, sig: g.sig };
      if (!release) rec.claim = { msg, bundle };
      try { store.putHandle(name, did, seq, g.attestation.status, rec, existing ? existing.seq : 0); }
      catch (e) { if (e && e.conflict) return { status: 409, error: 'That name was being granted at the same moment by another request; try again.' }; throw e; }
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

  // The per-name lock orders writers INSIDE this process. Another process on the same file can still get in first; the database then refuses
  // the second receipt for a place (unique constraint), and the event is judged again against the state that process left. A few tries cover
  // any real contention; after that the sender is told the host is busy (503), never that it failed (500).
  async function submitEvent(name, msg, bundle) {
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
        const r = await clog.submit(state, msg, bundle, { host, hostKey, pin, now: clock(), inPlace: true, knows: (id) => !!row && store.hasEvent(row.cx, id), member: (did) => (row ? store.member(row.cx, did) : undefined) });
        if (!r.ok) return { status: 422, error: r.error };
        if (nonceSeen(msg.hello.nonce)) return { status: 409, error: 'That statement was already used.' };
        try { store.saveEntry(name, r.state, r.entry, msg.hello.bundle, bundle, !row, r.changes); }
        catch (e) { if (/UNIQUE constraint failed/.test(String(e && e.message))) continue; throw e; }
        firstUse(msg.hello.nonce);
        return { status: 200, body: { ok: true, seq: r.entry.receipt.seq, receipt: r.entry.receipt, rsig: r.entry.rsig, cx: r.state.cx } };
      }
      return { status: 503, error: 'The host is busy with that constellation; try again.' };
    });
  }

  function logPage(name, after, limit) {
    const row = store.cx(name);
    if (!row) return null;
    const entries = store.entriesAfter(row.cx, after, limit);
    const bundles = {};
    for (const e of entries) { const ref = e.msg.hello.bundle; if (!bundles[ref]) bundles[ref] = store.bundle(ref); }
    return { ok: true, host, hostKey: record, name, cx: row.cx, seq: row.state.seq, head: row.state.head, entries, bundles };
  }

  const handler = async (req, res) => {
    if (req.method === 'OPTIONS') { res.writeHead(204, cors); return res.end(); }
    { const l = limiters[req.method === 'POST' ? 'write' : 'read'], t = l && l.take(clientOf(req));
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

    // a person's own address: name.<host>
    const webName = hostHeader !== host ? names.splitWebHost(hostHeader, host) : null;
    if (webName) {
      const idr = identityRecord(webName);
      if (!idr || idr.record.attestation.status !== 'active') return send(res, 404, 'No such page.', 'text/plain; charset=utf-8');
      if (req.method === 'GET' && (p === '/' || p === '/index.html')) {
        const esc = (s) => String(s).replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
        const html = '<!doctype html><meta charset="utf-8"><title>' + esc(webName) + '</title><h1>' + esc(webName) + '</h1><p>' + esc(names.handleText(webName, host)) + '</p><p><code>' + esc(idr.record.attestation.did) + '</code></p>';
        res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8', 'Content-Security-Policy': "default-src 'none'; style-src 'unsafe-inline'", 'X-Content-Type-Options': 'nosniff', 'Cache-Control': 'no-store' });
        return res.end(html);
      }
      if (req.method === 'GET' && p === '/.well-known/keo/id') return send(res, 200, idr);
      return err(res, 404, 'No such page.');
    }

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
    if (req.method === 'GET' && (m = /^\/c\/([^\/]+)$/.exec(p))) {
      const row = store.cx(decodeURIComponent(m[1]));
      if (!row) return err(res, 404, 'There is no such constellation here.');
      const s = row.state;
      return send(res, 200, { ok: true, host, name: s.name, cx: row.cx, seq: s.seq, head: s.head, policy: s.policy, members: s.members ? Object.keys(s.members).length : s.memberCount });
    }
    if (req.method === 'GET' && (m = /^\/c\/([^\/]+)\/log$/.exec(p))) {
      const after = Math.max(0, parseInt(url.searchParams.get('after') || '0', 10) || 0);
      const limit = Math.min(MAX_PAGE, Math.max(1, parseInt(url.searchParams.get('limit') || String(MAX_PAGE), 10) || MAX_PAGE));
      const page = logPage(decodeURIComponent(m[1]), after, limit);
      return page ? send(res, 200, page) : err(res, 404, 'There is no such constellation here.');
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
        const r = await lock('mirror:' + o.host + '/' + o.name, () => mirror.pull({ store, host: o.host, name: o.name, pins, pin, resolve: opts.resolve, now: clock, dev: !!opts.dev, timeoutMs: opts.federation && opts.federation.timeoutMs, maxText: opts.federation && opts.federation.maxText, allowPrivate: opts.federation && opts.federation.allowPrivate !== undefined ? opts.federation.allowPrivate : !!opts.dev, dnsResolve: opts.federation && opts.federation.dnsResolve }));
        return send(res, r.ok ? 200 : (r.fork || r.keyChanged || r.structural ? 502 : 422), r);
      }
      if (p === '/session') {
        const s = parseStatementBody(body);
        if (s.error) return err(res, 400, s.error);
        const o = await sessions.open(s.msg, s.bundle);
        return o.ok ? send(res, 200, { ok: true, sid: o.sid, expires: new Date(o.expires).toISOString(), did: o.did }) : err(res, 401, o.error);
      }
      if (p === '/handles' || p === '/handles/release') {
        const s = parseStatementBody(body);
        if (s.error) return err(res, 400, s.error);
        const r = await claimName(s.msg, s.bundle, p === '/handles/release');
        return r.body ? send(res, r.status, r.body) : err(res, r.status, r.error);
      }
      if ((m = /^\/c\/([^\/]+)\/events$/.exec(p))) {
        const s = parseStatementBody(body);
        if (s.error) return err(res, 400, s.error);
        const r = await submitEvent(decodeURIComponent(m[1]), s.msg, s.bundle);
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
    close: () => new Promise((res) => { server.closeAllConnections && server.closeAllConnections(); server.close(() => { store.close(); res(); }); })
  };
}

module.exports = { start, MAX_BODY, SESSION_PURPOSE };
