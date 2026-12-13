'use strict';
// The relay's HTTP face. Plain node:http, no framework, no WebSocket: what the relay tells a person travels as server-sent events on one long GET, and what a
// person asks of it travels as small POSTs. No cookie and no ambient credential anywhere: the GET carries a TICKET (made by the host, lib/relay-ticket.js) as a
// bearer, every POST carries the session id the first event handed out. That is why every answer may say Access-Control-Allow-Origin: *.
//
//   GET  /v1/events   Authorization: Bearer <ticket>   the stream of events (see protocol.js); the first is `hello`
//   POST /v1/rpc      Authorization: Bearer <sid>      { op, args } -> { ok, result } | { ok: false, error }
//   POST /v1/evict    Authorization: Bearer <eviction>  the HOST's word that a person is no longer a member: they are dropped from the call and tickets made for them up to
//                     then are refused (lib/relay-ticket.js makeEvict); { ok, dropped }
//   GET  /v1/health                                    { ok: true } (says nothing about rooms or people)
//
// A ticket is used once. Who is in which room is decided by the ticket alone: the relay never sees a person's identity statement, a key or a log.
const http = require('node:http');
const crypto = require('node:crypto');
const { verifyTicket, verifyEvict, MAX_TTL_MS, SKEW_MS } = require('../vendor/relay-ticket.js');
const { Room } = require('./room.js');
const { LIMITS, callError, RpcError, Bucket } = require('./protocol.js');

const CORS = { 'Access-Control-Allow-Origin': '*', 'Access-Control-Allow-Headers': 'authorization, content-type', 'Access-Control-Allow-Methods': 'GET, POST, OPTIONS', 'Access-Control-Max-Age': '600', 'Cache-Control': 'no-store', 'X-Content-Type-Options': 'nosniff' };
const NO_E2EE = 'This relay does not yet protect the media end to end: the people running it can see every call. It will only start when told so in words (allowUnencryptedMedia / --allow-unencrypted-media). That switch is for developers; nobody else should be given calls through this relay.';

// cfg: { host (the keo host whose tickets are taken), secret (bytes), engine, maxPeers (8), maxRooms (16), port (0), bind ('127.0.0.1'), now, log (level, text),
//        heartbeatMs (15000), maxBuffer (bytes a slow reader may be behind by, 256 KB), allowUnencryptedMedia,
//        lastN ({ audio: 3, video: 4 }: the most of each kind that flows to one person at once), speakers ({ max: 3, holdMs: 2000 }: who is told as speaking) }
async function createRelay(cfg) {
  if (cfg.allowUnencryptedMedia !== true) throw new Error(NO_E2EE);
  if (!cfg.engine || typeof cfg.host !== 'string' || !cfg.host) throw new Error('A relay needs a media engine and the host name its tickets are for.');
  const now = cfg.now || Date.now, log = cfg.log || (() => {});
  const maxPeers = cfg.maxPeers || 8, maxRooms = cfg.maxRooms || 16, heartbeatMs = cfg.heartbeatMs === undefined ? 15000 : cfg.heartbeatMs, maxBuffer = cfg.maxBuffer || 256 * 1024;
  const rooms = new Map(), opening = new Map(), sessions = new Map(), seenJti = new Map();
  // People the host has told this relay are no longer members, by constellation id and identity: a ticket made for them at or before the eviction is refused for as long as
  // such a ticket could still be good (its own life is at most MAX_TTL_MS, and the relay's clock may differ by SKEW_MS). One made AFTER it (the person was added again)
  // is not held back: the host would not have made it for a non-member. At most MAX_EVICTED entries; the oldest go first.
  const evicted = new Map(), MAX_EVICTED = 5000;
  const heldBack = (t) => { const h = evicted.get(t.cx + '\0' + t.did); return !!h && h.until > now() && t.iat <= h.iat; };

  const sendJson = (res, status, obj) => { const b = JSON.stringify(obj); res.writeHead(status, Object.assign({ 'Content-Type': 'application/json; charset=utf-8', 'Content-Length': Buffer.byteLength(b) }, CORS)); res.end(b); };
  const fail = (res, status, message) => sendJson(res, status, { ok: false, error: message });
  const bearer = (req) => { const m = /^Bearer ([A-Za-z0-9_.-]+)$/.exec(req.headers.authorization || ''); return m ? m[1] : null; };

  async function roomFor(t) {
    for (let attempt = 0; attempt < 3; attempt++) {
      const have = rooms.get(t.cx);
      if (have && !have.closing) return have;
      if (opening.has(t.cx)) { const r = await opening.get(t.cx); if (!r.closing) return r; continue; }
      if (rooms.size + opening.size >= maxRooms) throw new RpcError(503, 'The relay has as many calls as it will take.');
      const p = (async () => {
        const room = new Room({ id: t.cx, name: t.name, host: t.host, engineRoom: null, maxPeers, log, lastN: cfg.lastN, speakers: cfg.speakers, now,
          onEmpty: (r) => { if (rooms.get(r.id) === r) rooms.delete(r.id); r.close('empty').catch((e) => log('error', 'closing an empty room: ' + (e && e.message))); } });
        room.engineRoom = await cfg.engine.createRoom(t.cx, (ev) => room.engineEvent(ev));
        rooms.set(t.cx, room);
        return room;
      })();
      opening.set(t.cx, p);
      try { return await p; } finally { opening.delete(t.cx); }
    }
    throw new RpcError(503, 'That call is busy; try again.');
  }

  // ---- the event stream
  function openStream(req, res) {
    const ticket = bearer(req);
    const v = ticket ? verifyTicket(cfg.secret, ticket, { host: cfg.host, now: now() }) : { ok: false, error: 'Send the ticket the host gave you (Authorization: Bearer ...).' };
    if (!v.ok) return fail(res, 401, v.error);
    const t = v.t;
    for (const [j, exp] of seenJti) if (exp <= now()) seenJti.delete(j);
    if (seenJti.has(t.jti)) return fail(res, 401, 'That ticket was already used. Ask the host for another.');
    seenJti.set(t.jti, t.exp);
    if (heldBack(t)) return fail(res, 403, 'You are no longer a member of this call. Ask the host for another ticket only once you have been added again.');
    if (sessions.size >= maxRooms * maxPeers) return fail(res, 503, 'The relay is full.');
    roomFor(t).then((room) => {
      if (req.destroyed || res.destroyed) return;
      // an eviction may have arrived while the room was being opened
      if (heldBack(t)) {
        // the room may have been opened only for this person: nobody else is in it, and nothing else would ever close it
        if (room.size === 0 && !room.closing) { room.closing = true; if (rooms.get(room.id) === room) rooms.delete(room.id); room.close('empty').catch((e) => log('error', 'closing an empty room: ' + (e && e.message))); }
        return fail(res, 403, 'You are no longer a member of this call. Ask the host for another ticket only once you have been added again.');
      }
      const conn = { n: 0, dead: false, res, sid: crypto.randomBytes(18).toString('base64url'), room, peer: null, bucket: new Bucket(LIMITS.rate.capacity, LIMITS.rate.perSec, now) };
      const send = (type, data) => {
        if (conn.dead) return;
        try {
          res.write('event: ' + type + '\ndata: ' + JSON.stringify(Object.assign({ n: conn.n++ }, data)) + '\n\n');
          if (type === 'closed') { conn.dead = true; res.end(); }
          else if (res.writableLength > maxBuffer) { log('warn', 'a reader fell too far behind; dropping it'); conn.dead = true; res.destroy(); }
        } catch (e) { conn.dead = true; }
      };
      let peer;
      try { peer = room.join(t.did, t.video, send); } catch (e) { if (e instanceof RpcError) return fail(res, e.status, e.message); throw e; }
      conn.peer = peer; sessions.set(conn.sid, conn);
      res.writeHead(200, Object.assign({ 'Content-Type': 'text/event-stream; charset=utf-8', 'Connection': 'keep-alive', 'X-Accel-Buffering': 'no' }, CORS));
      send('hello', Object.assign(room.hello(peer), { sid: conn.sid }));
      res.on('close', () => { conn.dead = true; sessions.delete(conn.sid); room.leave(peer, 'disconnected').catch((e) => log('error', 'leaving: ' + (e && e.message))); });
    }).catch((e) => {
      if (res.headersSent) { try { res.destroy(); } catch (x) { /* gone */ } return; }
      if (e instanceof RpcError) return fail(res, e.status, e.message);
      log('error', 'opening a stream: ' + (e && e.stack || e)); fail(res, 500, 'The relay could not start that call.');
    });
  }
  const beat = heartbeatMs > 0 ? setInterval(() => { for (const c of sessions.values()) if (!c.dead) { try { c.res.write(':hb\n\n'); } catch (e) { c.dead = true; } } }, heartbeatMs) : null;
  if (beat) beat.unref();

  // ---- the calls
  function readBody(req) {
    return new Promise((resolve, reject) => {
      const chunks = []; let n = 0;
      req.on('data', (c) => { n += c.length; if (n > LIMITS.body) { reject(new RpcError(413, 'That is too large.')); req.removeAllListeners('data'); req.resume(); } else chunks.push(c); });
      req.on('end', () => resolve(Buffer.concat(chunks)));
      req.on('error', reject);
    });
  }
  async function rpc(req, res) {
    const conn = sessions.get(bearer(req));
    if (!conn || conn.dead) return fail(res, 401, 'There is no call for that session. Join again.');
    let body;
    try { body = await readBody(req); } catch (e) { if (e instanceof RpcError) { res.setHeader('Connection', 'close'); return fail(res, e.status, e.message); } throw e; }
    let o; try { o = JSON.parse(body.toString('utf8')); } catch (e) { return fail(res, 400, 'That is not JSON.'); }
    if (!o || typeof o !== 'object' || Array.isArray(o)) return fail(res, 400, 'Send { op, args }.');
    const ce = callError(o.op, o.args);
    if (ce) return fail(res, 400, ce);
    if (!conn.bucket.take()) return fail(res, 429, 'Too many calls; slow down.');
    try {
      const result = await conn.room.rpc(conn.peer, o.op, o.args === undefined ? {} : o.args);
      sendJson(res, 200, { ok: true, result });
    } catch (e) {
      if (e instanceof RpcError) return fail(res, e.status, e.message);
      // mediasoup throws a TypeError for a description it does not accept (the client's fault), anything else is the media layer's own trouble
      if (e instanceof TypeError) { log('warn', 'a client sent ' + o.op + ' that the media layer refused: ' + e.message); return fail(res, 400, 'The media server did not accept that.'); }
      log('error', o.op + ' failed: ' + (e && e.stack || e)); fail(res, 500, 'The media server could not do that.');
    }
  }

  // The host's word that somebody is no longer a member. Only the host can make one (the secret), each is used once, and it does nothing to anybody else: it drops that identity
  // from that constellation's call, if they are in it, and holds back their older tickets. Answers { ok, dropped } (dropped: they were in the call and were taken out).
  async function evict(req, res) {
    const token = bearer(req);
    const v = token ? verifyEvict(cfg.secret, token, { host: cfg.host, now: now() }) : { ok: false, error: 'Send the eviction the host made (Authorization: Bearer ...).' };
    if (!v.ok) return fail(res, 401, v.error);
    const e = v.e;
    for (const [j, exp] of seenJti) if (exp <= now()) seenJti.delete(j);
    if (seenJti.has(e.jti)) return fail(res, 401, 'That eviction was already used.');
    seenJti.set(e.jti, e.exp);
    for (const [k, h] of evicted) if (h.until <= now()) evicted.delete(k);
    const key = e.cx + '\0' + e.did, old = evicted.get(key);
    evicted.delete(key);
    evicted.set(key, { iat: old && old.iat > e.iat ? old.iat : e.iat, until: e.iat + MAX_TTL_MS + SKEW_MS });
    while (evicted.size > MAX_EVICTED) evicted.delete(evicted.keys().next().value);
    let dropped = false;
    const room = rooms.get(e.cx);
    if (room && !room.closing) { const peer = room.byDid.get(e.did); if (peer) { await room.leave(peer, 'removed'); dropped = true; } }
    log('info', 'an eviction was taken' + (dropped ? ': somebody was taken out of a call' : ''));
    sendJson(res, 200, { ok: true, dropped });
  }

  const server = http.createServer((req, res) => {
    const path = req.url.split('?')[0];
    const go = async () => {
      if (req.method === 'OPTIONS') { res.writeHead(204, CORS); return res.end(); }
      if (req.method === 'GET' && path === '/v1/events') return openStream(req, res);
      if (req.method === 'POST' && path === '/v1/rpc') return rpc(req, res);
      if (req.method === 'POST' && path === '/v1/evict') return evict(req, res);
      if (req.method === 'GET' && path === '/v1/health') return sendJson(res, 200, { ok: true });
      return fail(res, 404, 'Not found.');
    };
    go().catch((e) => { log('error', 'request: ' + (e && e.stack || e)); if (!res.headersSent) fail(res, 500, 'Something went wrong in the relay.'); else try { res.destroy(); } catch (x) { /* gone */ } });
  });
  server.headersTimeout = 10000; server.requestTimeout = 30000; server.keepAliveTimeout = 5000;
  await new Promise((resolve, reject) => { server.once('error', reject); server.listen(cfg.port || 0, cfg.bind || '127.0.0.1', resolve); });
  const port = server.address().port;

  return {
    server, port, url: 'http://127.0.0.1:' + port, rooms, sessions,
    // end every call and stop taking requests; the engine is the caller's to close
    close: async () => {
      if (beat) clearInterval(beat);
      for (const r of [...rooms.values()]) await r.close('relay-stopping');
      rooms.clear();
      for (const c of [...sessions.values()]) { c.dead = true; try { c.res.end(); } catch (e) { /* gone */ } }
      await new Promise((resolve) => { server.closeAllConnections && server.closeAllConnections(); server.close(() => resolve()); });
    }
  };
}

module.exports = { createRelay, NO_E2EE };
