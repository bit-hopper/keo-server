'use strict';
// The ticket a host hands a member who wants to join a call, and what the call relay does with it.
//
// WHY A TICKET. The relay (the sibling program keo-sfu) runs media code that parses packets from strangers, so it must not hold the host's
// signing key and must not carry the code that checks a person's identity (keo-did.js, statements, the log book). The host does that
// work: it checks the person's signed statement and that they are a member of the constellation, from the log it holds, and then
// hands over a ticket the relay can check with ONE shared secret and nothing else. The relay learns exactly what the ticket says: which
// host, which constellation, which identity, until when.
//
// A SECOND KIND OF TOKEN, THE EVICTION. A ticket says who may come in; it cannot take anybody out. When the host takes an event that removes a member, it
// hands the relay an eviction (makeEvict): "this identity is no longer let into this constellation's call, and is to be dropped from it". It is made with the same
// secret under another prefix ("e1.") and another context string, so a ticket is never an eviction and an eviction is never a ticket. Whoever can read the secret file
// could already make tickets and can now also send evictions: the secret already means "may speak for this host to this relay".
//
// WHAT A TICKET IS NOT. It is not a signature of the host's key (the secret is symmetric and lives in a file both programs read; the
// host key never leaves the host). It does not say the person is STILL a member after it was made (a ticket lives a minute, and a person removed
// in the meantime is dropped by an eviction, not by the ticket). It is not a proof of identity to anybody but the relay that shares the secret.
//
// Format: "k1." + base64url(JSON payload) + "." + base64url(HMAC-SHA256 over "keo-call-ticket\0" + the payload text as sent).
// This file has no dependency but node:crypto and is copied byte for byte into keo-sfu (vendor/relay-ticket.js; its hash is recorded
// there and checked by a test), so a host and a relay cannot disagree about a ticket.
const crypto = require('node:crypto');

const PREFIX = 'k1.', CONTEXT = 'keo-call-ticket\0', EVICT_PREFIX = 'e1.', EVICT_CONTEXT = 'keo-call-evict\0';
const MIN_SECRET = 32;                       // bytes
const MAX_TTL_MS = 5 * 60 * 1000;            // longest life a ticket may claim; the relay refuses a longer one even with a good tag
const SKEW_MS = 2 * 60 * 1000;               // how far ahead of the relay's clock a ticket may have been made
const MAX_TICKET = 2048;                     // characters
const FIELD_RE = { host: /^[a-z0-9.:-]{1,253}$/, name: /^[a-z0-9-]{1,64}$/, cx: /^[A-Za-z0-9_-]{16,128}$/, jti: /^[A-Za-z0-9_-]{16,32}$/ };
const DID_MAX = 256;

const b64u = (buf) => Buffer.from(buf).toString('base64url');
function mac(secret, payloadText, context) { return crypto.createHmac('sha256', secret).update((context || CONTEXT) + payloadText).digest(); }
function secretError(secret) {
  if (!(secret instanceof Uint8Array)) return 'The relay secret must be bytes.';
  if (secret.length < MIN_SECRET) return 'The relay secret must be at least ' + MIN_SECRET + ' bytes.';
  return null;
}

// fields: { host, name, cx, did, video (false: the call may carry audio only, as in a room without video; default true), now (ms), ttlMs }.
// Returns { ticket, expires (ms), jti }. `jti` is made here (a ticket is used once by the relay).
function makeTicket(secret, fields) {
  const se = secretError(secret);
  if (se) throw new Error(se);
  const f = fields || {};
  if (!FIELD_RE.host.test(f.host || '') || !FIELD_RE.name.test(f.name || '') || !FIELD_RE.cx.test(f.cx || '')) throw new Error('A ticket needs a host, a constellation name and its id.');
  if (typeof f.did !== 'string' || !f.did || f.did.length > DID_MAX) throw new Error('A ticket needs the identity it is for.');
  const ttl = f.ttlMs === undefined ? 60 * 1000 : f.ttlMs;
  if (!(ttl > 0 && ttl <= MAX_TTL_MS)) throw new Error('A ticket may live at most ' + MAX_TTL_MS / 1000 + ' seconds.');
  const now = f.now === undefined ? Date.now() : f.now;
  const payload = { v: 1, host: f.host, name: f.name, cx: f.cx, did: f.did, video: f.video !== false, jti: b64u(crypto.randomBytes(16)), iat: now, exp: now + ttl };
  const text = b64u(Buffer.from(JSON.stringify(payload), 'utf8'));
  return { ticket: PREFIX + text + '.' + b64u(mac(secret, text)), expires: payload.exp, jti: payload.jti };
}

// opts: { host (the host name this relay serves tickets for), now (ms) }. Returns { ok: true, t: payload } or { ok: false, error }.
// It does NOT remember a ticket was used: that is the caller's job (a ticket is single use, and only the caller can hold the list).
function verifyTicket(secret, ticket, opts) {
  const fail = (m) => ({ ok: false, error: m });
  const o = opts || {};
  const se = secretError(secret);
  if (se) return fail(se);
  if (typeof ticket !== 'string' || ticket.length > MAX_TICKET || ticket.indexOf(PREFIX) !== 0) return fail('That is not a call ticket.');
  const parts = ticket.slice(PREFIX.length).split('.');
  if (parts.length !== 2 || !/^[A-Za-z0-9_-]+$/.test(parts[0]) || !/^[A-Za-z0-9_-]+$/.test(parts[1])) return fail('That is not a call ticket.');
  const want = mac(secret, parts[0]);
  let got; try { got = Buffer.from(parts[1], 'base64url'); } catch (e) { return fail('That is not a call ticket.'); }
  if (got.length !== want.length || !crypto.timingSafeEqual(got, want)) return fail('That ticket was not made by this relay\'s host.');
  let t;
  try { t = JSON.parse(Buffer.from(parts[0], 'base64url').toString('utf8')); } catch (e) { return fail('That is not a call ticket.'); }
  // the tag is good, so the host wrote this; the checks below catch a host's own mistake and a ticket meant for something else
  if (!t || typeof t !== 'object' || t.v !== 1) return fail('That ticket is of a kind this relay does not know.');
  for (const k of ['host', 'name', 'cx', 'jti']) if (typeof t[k] !== 'string' || !FIELD_RE[k].test(t[k])) return fail('That ticket is damaged.');
  if (typeof t.did !== 'string' || !t.did || t.did.length > DID_MAX || typeof t.video !== 'boolean') return fail('That ticket is damaged.');
  if (!Number.isFinite(t.iat) || !Number.isFinite(t.exp) || t.exp <= t.iat || t.exp - t.iat > MAX_TTL_MS) return fail('That ticket is damaged.');
  if (o.host !== undefined && t.host !== o.host) return fail('That ticket is for another host.');
  const now = o.now === undefined ? Date.now() : o.now;
  if (t.iat > now + SKEW_MS) return fail('That ticket is dated in the future (check the clocks).');
  if (t.exp <= now) return fail('That ticket has run out.');
  return { ok: true, t };
}

// An eviction: the host's word to the relay that `did` is no longer to be in the call of constellation `cx`, and that no ticket made for that person up to `iat` is to be
// taken any more (the relay holds that for as long as such a ticket could still be good). fields: { host, cx, did, now (ms), ttlMs (default 60 s, at most MAX_TTL_MS) }.
// It names no constellation NAME: the relay knows rooms by `cx`, and a name could be reused. Returns { token, expires (ms), jti }.
function makeEvict(secret, fields) {
  const se = secretError(secret);
  if (se) throw new Error(se);
  const f = fields || {};
  if (!FIELD_RE.host.test(f.host || '') || !FIELD_RE.cx.test(f.cx || '')) throw new Error('An eviction needs a host and a constellation id.');
  if (typeof f.did !== 'string' || !f.did || f.did.length > DID_MAX) throw new Error('An eviction needs the identity it is for.');
  const ttl = f.ttlMs === undefined ? 60 * 1000 : f.ttlMs;
  if (!(ttl > 0 && ttl <= MAX_TTL_MS)) throw new Error('An eviction may live at most ' + MAX_TTL_MS / 1000 + ' seconds.');
  const now = f.now === undefined ? Date.now() : f.now;
  const payload = { v: 1, host: f.host, cx: f.cx, did: f.did, jti: b64u(crypto.randomBytes(16)), iat: now, exp: now + ttl };
  const text = b64u(Buffer.from(JSON.stringify(payload), 'utf8'));
  return { token: EVICT_PREFIX + text + '.' + b64u(mac(secret, text, EVICT_CONTEXT)), expires: payload.exp, jti: payload.jti };
}

// opts: { host, now }. Returns { ok: true, e: payload } or { ok: false, error }. Like verifyTicket it does not remember that a token was used: the caller does.
function verifyEvict(secret, token, opts) {
  const fail = (m) => ({ ok: false, error: m });
  const o = opts || {};
  const se = secretError(secret);
  if (se) return fail(se);
  if (typeof token !== 'string' || token.length > MAX_TICKET || token.indexOf(EVICT_PREFIX) !== 0) return fail('That is not an eviction.');
  const parts = token.slice(EVICT_PREFIX.length).split('.');
  if (parts.length !== 2 || !/^[A-Za-z0-9_-]+$/.test(parts[0]) || !/^[A-Za-z0-9_-]+$/.test(parts[1])) return fail('That is not an eviction.');
  const want = mac(secret, parts[0], EVICT_CONTEXT);
  let got; try { got = Buffer.from(parts[1], 'base64url'); } catch (x) { return fail('That is not an eviction.'); }
  if (got.length !== want.length || !crypto.timingSafeEqual(got, want)) return fail('That eviction was not made by this relay' + String.fromCharCode(39) + 's host.');
  let e;
  try { e = JSON.parse(Buffer.from(parts[0], 'base64url').toString('utf8')); } catch (x) { return fail('That is not an eviction.'); }
  if (!e || typeof e !== 'object' || e.v !== 1) return fail('That eviction is of a kind this relay does not know.');
  for (const k of ['host', 'cx', 'jti']) if (typeof e[k] !== 'string' || !FIELD_RE[k].test(e[k])) return fail('That eviction is damaged.');
  if (typeof e.did !== 'string' || !e.did || e.did.length > DID_MAX) return fail('That eviction is damaged.');
  if (!Number.isFinite(e.iat) || !Number.isFinite(e.exp) || e.exp <= e.iat || e.exp - e.iat > MAX_TTL_MS) return fail('That eviction is damaged.');
  if (o.host !== undefined && e.host !== o.host) return fail('That eviction is for another host.');
  const now = o.now === undefined ? Date.now() : o.now;
  if (e.iat > now + SKEW_MS) return fail('That eviction is dated in the future (check the clocks).');
  if (e.exp <= now) return fail('That eviction has run out.');
  return { ok: true, e };
}

module.exports = { makeTicket, verifyTicket, makeEvict, verifyEvict, secretError, MIN_SECRET, MAX_TTL_MS, SKEW_MS, PREFIX, EVICT_PREFIX };
