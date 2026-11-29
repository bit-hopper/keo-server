'use strict';
// A session with a host: one full statement to open it, then a short signature on every request.
//
// Why not send the whole proof every time: the identity log and certificate are kilobytes, and a mailbox poll is a few hundred
// bytes. Why not hand out a bearer token: a token that is stolen from a log, a proxy or a browser's memory is the person for as
// long as it lives. Here the session id only NAMES the session; every request is signed by the device key that opened it, over the
// method, the path and the hash of the body, so a copied request cannot be turned into another, and a copied id alone is nothing.
//
//   open:     POST /session   body: { msg, bundle }  purpose 'keo-host-session'  -> { sid, expires }
//   request:  headers say sid; the request is { hello: { v, purpose: 'keo-host-req', aud, sid, method, path, bodyHash, time, nonce }, sig }
//
// A session ends at the earliest of: the certificate's expiry, one hour, and a call to dropDid / dropWhere (the host calls it when
// the log book learns a longer log that removes the device).
// Not for: the first request of a session (that is `open`), or anything that must be judged later as the host's own record: a
// stored post is a full statement (clog.js), not a session request.
const kd = require('../vendor/keo-did.js');
const names = require('./names.js');
const st = require('./statement.js');

const subtle = globalThis.crypto.subtle;
const SESSION_PURPOSE = 'keo-host-session', REQUEST_PURPOSE = 'keo-host-req';
const SESSION_MAX_MS = 60 * 60 * 1000;
const NONCE_KEEP_MS = 2 * 60 * 1000 + 2 * st.SKEW_MS;     // a nonce is remembered for as long as a request with it could still be fresh
const MAX_NONCES = 1000;

class Sessions {
  // opts: { host, pin, now () }
  constructor(opts) {
    this.host = opts.host; this.origin = names.originOf(opts.host); this.pin = opts.pin; this.clock = opts.now || Date.now;
    this.byId = new Map(); this.seenOpen = new Map();
  }
  async open(msg, bundle) {
    const now = this.clock();
    const v = await st.verifyStatement(msg, bundle, { audience: this.origin, purposes: [SESSION_PURPOSE], now, pin: this.pin });
    if (!v.ok) return v;
    for (const [n, at] of this.seenOpen) if (at < now - NONCE_KEEP_MS) this.seenOpen.delete(n);
    if (this.seenOpen.has(v.nonce)) return { ok: false, error: 'That statement was already used.' };
    this.seenOpen.set(v.nonce, now);
    const sid = kd.b64u(crypto.getRandomValues(new Uint8Array(18)));
    const expires = Math.min(Date.parse(bundle.cert.exp), now + SESSION_MAX_MS);
    this.byId.set(sid, { sid, did: v.did, deviceId: v.deviceId, deviceJwk: st.jwkText(bundle.cert.devicePubKeyJwk), jwk: bundle.cert.devicePubKeyJwk, expires, nonces: new Map() });
    return { ok: true, sid, expires, did: v.did, deviceId: v.deviceId };
  }
  // `actual` is what the host really received: { method, path, body (bytes) }; the signed fields must match it.
  async check(msg, actual) {
    const fail = (m) => ({ ok: false, error: m });
    try {
      const now = this.clock(), h = msg && msg.hello;
      if (!h || typeof h !== 'object' || typeof msg.sig !== 'string' || h.v !== 1 || h.purpose !== REQUEST_PURPOSE) return fail('That is not a keo request.');
      if (h.aud !== this.origin) return fail('That request is for another host.');
      const s = this.byId.get(h.sid);
      if (!s) return fail('There is no such session.');
      if (!(s.expires > now)) { this.byId.delete(s.sid); return fail('That session has ended.'); }
      if (typeof h.nonce !== 'string' || !/^[A-Za-z0-9_-]{16,32}$/.test(h.nonce)) return fail('That request has a bad nonce.');
      const t = Date.parse(h.time);
      if (!(t > now - 2 * 60 * 1000) || t > now + st.SKEW_MS) return fail('That request is not fresh.');
      if (h.method !== actual.method || h.path !== actual.path) return fail('That request was signed for a different call.');
      if (h.bodyHash !== kd.b64u(await kd.sha256(actual.body || new Uint8Array(0)))) return fail('That request\'s body was changed.');
      const key = await subtle.importKey('jwk', { kty: s.jwk.kty, crv: s.jwk.crv, x: s.jwk.x, y: s.jwk.y }, { name: 'ECDSA', namedCurve: 'P-256' }, false, ['verify']);
      let ok = false;
      try { ok = await subtle.verify({ name: 'ECDSA', hash: 'SHA-256' }, key, kd.unb64u(msg.sig), st.signedBytes(h)); } catch (e) { ok = false; }
      if (!ok) return fail('That request\'s signature does not match.');
      // checked last so a bad signature cannot fill the table with nonces
      for (const [n, at] of s.nonces) if (at < now - NONCE_KEEP_MS) s.nonces.delete(n);
      if (s.nonces.has(h.nonce)) return fail('That request was already made.');
      if (s.nonces.size >= MAX_NONCES) return fail('Too many requests; slow down.');
      s.nonces.set(h.nonce, now);
      return { ok: true, did: s.did, deviceId: s.deviceId, hello: h };
    } catch (e) { return fail('That request could not be checked.'); }
  }
  dropWhere(fn) { let n = 0; for (const [id, s] of this.byId) if (fn(s)) { this.byId.delete(id); n++; } return n; }
  dropDid(did) { return this.dropWhere((s) => s.did === did); }
  // End the sessions of devices a log now says were removed. `removed` is a Map from st.removalTimes(log).
  dropRemoved(did, removed) { return this.dropWhere((s) => s.did === did && removed.has(s.deviceJwk) && removed.get(s.deviceJwk) <= this.clock()); }
}

module.exports = { Sessions, SESSION_PURPOSE, REQUEST_PURPOSE, SESSION_MAX_MS };
