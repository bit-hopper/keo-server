'use strict';
// A signed statement to a host: "this identity, from this device, says this to this host, at this time".
//
// It is the one thing a host accepts as proof of who is speaking: a sign-in, a claim on a name, a post in a constellation, a
// mailbox request. It reuses what the extension already signs and verifies (keo-did.js: the identity log; the device certificate
// of a session, keo-hello.js certError) so that the shell can sign one with the code it has. Three differences, all deliberate:
//
//   1. The statement does not carry the proof. `hello.bundle` is the hash of a separate BUNDLE { did, inception, inceptionSigs,
//      events?, cert } (the identity log and the device's certificate), which travels beside it and is stored once for many
//      statements. A post would otherwise carry several kilobytes of log.
//   2. The certificate is for the HOST: cert.aud is the host's origin (names.originOf) or a list of origins that includes it, and hello.aud is that origin. A certificate made for
//      the extension's own origin is refused here, so signing in to one host never gives another host (or the shell's own pages)
//      anything to replay.
//   3. A statement can be judged LATER, as of the moment a host received it (`opts.received`). A post written offline and sent hours
//      later must stay valid after the 12-hour certificate it was made under has expired, and it must stay refusable if the device
//      was removed before it arrived.
//
// What a valid statement says: someone holding this identity's passkey-delegated device key made exactly these words for this host
// and no earlier than the certificate allows. It does not say the host may rely on the words (the host decides that), and it says
// nothing about a NAME: names are the host's to grant, the DID is what is proven.
//
// The signature is over canonicalJson(hello), exactly what keo-hello.js signedBytes returns, so the shell signs it with the code
// it already has (signWithDevice), and the bytes are those of the whole statement including its purpose.
// Loaded by the host with require(), and by a visitor's browser as a plain script (window.keoStatement, served at /check/statement.js after keo-did.js and keo-pq.js, see
// lib/check.js), so that a visitor's check of a signed page is judged by the very code the host used. The wrapper changes nothing inside; it must not grow anything
// that needs Node (no require beyond the one line below, no process, no fs).
(function (root, factory) {
  if (typeof module === 'object' && module.exports) module.exports = factory(require('../vendor/keo-did.js'));
  else root.keoStatement = factory(root.keoDid);
})(typeof globalThis !== 'undefined' ? globalThis : this, function (kd) {

const subtle = globalThis.crypto.subtle;
const enc = new TextEncoder();

const SKEW_MS = 2 * 60 * 1000;                              // how far a clock may be ahead
const MAX_CERT_MS = 13 * 60 * 60 * 1000;                    // a session lasts 12 hours; a certificate that claims more is refused
const FIRST_SESSION_MS = 12 * 60 * 60 * 1000 + 30 * 60 * 1000;  // as keo-hello.js: what a log-vouched certificate may run after the device was listed
const MAX_AUD = 16;                                         // hosts one certificate may name
const NONCE_RE = /^[A-Za-z0-9_-]{16,32}$/;

const plainJwk = (j) => ({ kty: j.kty, crv: j.crv, x: j.x, y: j.y });
const jwkText = (j) => kd.canonicalJson(plainJwk(j));
const signedBytes = (hello) => enc.encode(kd.canonicalJson(hello));
async function bundleRef(bundle) { return kd.b64u(await kd.sha256(enc.encode(kd.canonicalJson(bundle)))); }
async function helloHash(hello) { return kd.b64u(await kd.eventHash(hello)); }
async function deviceIdOf(jwk) { return kd.b64u(await kd.sha256(enc.encode(jwkText(jwk)))); }

// When (ms) the log removed each device, keyed by the device's public key. A device is removed by its own event or together with
// its authority key; either way the event's time is when. Read only from a log that has been verified.
// `seenAt` (optional, one entry per event: when the log book FIRST SAW that event, a number or null): the event's own time is whatever the
// owner of the identity wrote, so it can be set in the past. With `seenAt` a removal counts from the LATER of its own time and the time it
// was first seen, so a removal cannot reach back over anything this host or reader received before it knew of the removal (the effect
// of a back-dated removal is then limited to what is received after it was first seen, which is refused anyway). Without it, or where an
// entry is null, the event's own time is used alone (what a reader with no book has: that is the old behaviour, and it can be back-dated).
function removalTimes(log, seenAt) {
  const idToJwk = new Map(), out = new Map();
  const st = log.inception && log.inception.state;
  ((st && st.devices) || []).forEach((d) => idToJwk.set(d.id, d.jwk));
  (log.events || []).forEach((x, i) => {
    const e = x && x.event;
    if (!e) return;
    if (e.add && e.add.device) idToJwk.set(e.add.device.id, e.add.device.jwk);
    if (e.remove && e.remove.deviceId && idToJwk.has(e.remove.deviceId)) {
      const own = Date.parse(e.time), seen = seenAt && seenAt[i];
      out.set(jwkText(idToJwk.get(e.remove.deviceId)), typeof seen === 'number' && seen > own ? seen : own);
    }
  });
  return out;
}
// The time (ms) at which the log lists this device: the inception's own time or the first event that adds it. null if never.
function listedAt(devJwk, log) {
  const want = jwkText(devJwk), has = (l) => (l || []).some((d) => d && d.jwk && jwkText(d.jwk) === want);
  if (has(log.inception.state.devices)) return Date.parse(log.inception.time);
  for (const x of log.events || []) { const e = x && x.event; if (e && e.add && e.add.device && has([e.add.device])) return Date.parse(e.time); }
  return null;
}

// null when the certificate stands for `device` at time `t` (ms), else a sentence. `state` and `log` are those of the log in force;
// `seenAt` says when the log book first saw each of that log's events (see removalTimes).
async function certError(cert, bundleLog, state, did, t, received, audience, seenAt) {
  if (!cert || typeof cert !== 'object' || cert.v !== 1 || cert.did !== did) return 'the delegation is not for this identity';
  const exp = Date.parse(cert.exp), iat = Date.parse(cert.issuedAt);
  if (!(iat > 0) || !(exp > 0)) return 'the delegation has no dates';
  if (!(exp > t)) return 'the delegation had expired when the statement was made';
  if (!(iat <= t + SKEW_MS)) return 'the delegation is dated after the statement';
  if (exp - iat > MAX_CERT_MS) return 'the delegation lasts longer than a session may';
  // One passkey prompt covers every host the person is registered with: `aud` is one origin or a list of them (at most MAX_AUD). Every
  // host that gets the certificate sees the whole list, which is what a person gives up for one prompt. It does not let one host act
  // for another: each statement also names its own host (hello.aud), is signed by the device key, and is refused anywhere else.
  const auds = Array.isArray(cert.aud) ? cert.aud : [cert.aud];
  if (auds.length < 1 || auds.length > MAX_AUD || !auds.every((a) => typeof a === 'string')) return 'the delegation names no usable host';
  if (auds.indexOf(audience) < 0) return 'the delegation is for another host';
  if (!Array.isArray(cert.scope) || cert.scope.indexOf('sign') < 0) return 'the delegation does not allow signing';
  const dj = cert.devicePubKeyJwk;
  if (!kd.isPublicEcJwk(dj)) return 'the device key is malformed';
  // A device the log removed before the host received the statement is refused whatever vouches for it. One removed AFTER it was
  // received is not: the statement was good when the host took it in.
  const gone = removalTimes(bundleLog, seenAt).get(jwkText(dj));
  if (gone !== undefined && gone <= received) return 'the device had been removed from the identity';
  if ((state.revokedDevices || []).some((d) => jwkText(d.jwk) === jwkText(dj)) && gone === undefined) return 'the device has been removed from the identity';
  const key = state.authority.keys.filter((k) => k.id === cert.authorityKeyId)[0];
  if (!key) return 'the delegation names an authority key the identity does not have';
  if (cert.via === 'inception' || cert.via === 'log') {
    // No signature stands behind the dates of this kind, so it may only cover the first session made when the device was listed.
    const from = cert.via === 'inception' ? bundleLog.inception.state.devices : state.devices;
    if (!(from || []).some((d) => jwkText(d.jwk) === jwkText(dj))) return 'the device is not listed in the identity\'s ' + (cert.via === 'inception' ? 'inception' : 'log');
    const at = listedAt(dj, bundleLog);
    if (!(at > 0) || !(exp <= at + FIRST_SESSION_MS)) return 'the device\'s first session has run out (it must sign in again with its passkey)';
    return null;
  }
  if (cert.via !== undefined) return 'the delegation is of an unknown kind';
  const bare = {};
  Object.keys(cert).forEach((k) => { if (k !== 'assertion') bare[k] = cert[k]; });
  const ok = cert.assertion && (await kd.verifySignature(cert.assertion, key, await kd.eventHash(bare), 'session'));
  return ok ? null : 'the delegation\'s passkey signature does not verify';
}

// msg = { hello, sig }; bundle = { did, inception, inceptionSigs, events?, cert }.
// opts: { audience (this host's origin, required), purposes (the purposes this call accepts, required),
//         now (ms), received (ms, when the host took it in; default now), maxQueue (ms, how old the statement's own time may be
//         when received; default 5 minutes for a live request, a caller that judges stored statements gives more),
//         pin (async (did, log) => { status, kept? }: the log book; give it always on a host) }
// Resolves { ok: true, did, deviceId, hello, time, nonce, state, seq, behind? } or { ok: false, error }.
// It does not remember nonces: the caller does, because a nonce is only a replay guard for as long as it is kept.
async function verifyStatement(msg, bundle, opts) {
  opts = opts || {};
  const fail = (m) => ({ ok: false, error: m });
  try {
    if (!opts.audience || !Array.isArray(opts.purposes)) return fail('verifyStatement was not told what to accept');
    const now = opts.now === undefined ? Date.now() : opts.now;
    const received = opts.received === undefined ? now : opts.received;
    const maxQueue = opts.maxQueue === undefined ? 5 * 60 * 1000 : opts.maxQueue;
    const h = msg && msg.hello;
    if (!h || typeof h !== 'object' || typeof msg.sig !== 'string' || h.v !== 1) return fail('That is not a keo statement.');
    if (opts.purposes.indexOf(h.purpose) < 0) return fail('That statement is for something else.');
    if (h.aud !== opts.audience) return fail('That statement is for another host.');
    if (typeof h.nonce !== 'string' || !NONCE_RE.test(h.nonce)) return fail('That statement has a bad nonce.');
    if (!bundle || typeof bundle !== 'object' || typeof h.bundle !== 'string' || h.bundle !== (await bundleRef(bundle))) return fail('The proof does not match the statement.');
    if (typeof h.did !== 'string' || bundle.did !== h.did) return fail('The proof is for another identity.');
    const t = Date.parse(h.time);
    if (!(t > received - maxQueue)) return fail('That statement is too old.');
    if (t > received + SKEW_MS) return fail('That statement is dated in the future (check the clock).');

    let log = { inception: bundle.inception, sigs: bundle.inceptionSigs, events: bundle.events || [] };
    // An identity with post-quantum keys must show the attestation of the end of its log (kd.verifyCurrent); the bundle is covered by the statement's hash, so
    // the attestation cannot be cut out or swapped afterwards. The log handed to the book carries it, so the book keeps it with the log.
    if (bundle.pqHead !== undefined) log.pqHead = bundle.pqHead;
    const v = await kd.verifyCurrent(log);
    if (!v.ok) return fail('The identity does not verify: ' + v.error);
    if (v.did !== h.did) return fail('The identity does not match its proof.');
    let state = v.state, behind = false, seenAt = null;
    if (opts.pin) {
      const r = await opts.pin(h.did, log);
      const status = r && r.status;
      seenAt = (r && r.seenAt) || null;   // when the book first saw each event of the log in force (a pin that gives none judges removals by the events' own times)
      if (status === 'shorter') {
        // An older copy of a log the host already keeps. Not a reason to refuse an honest device that missed a later event, but
        // nothing it shows is taken as the present state: the kept, newer log decides, so a removed device is refused as removed.
        const kv = r.kept && (await kd.verifyCurrent(r.kept, h.did));
        if (!kv || !kv.ok) return fail('The identity\'s kept log could not be used to check this one.');
        state = kv.state; log = r.kept; behind = true;
      } else if (status === 'fork') return fail('That identity\'s history disagrees with what this host has already seen of it.');
      else if (status === 'full') return fail('This host is not taking in new identities at the moment.');
      else if (status !== 'new' && status !== 'same' && status !== 'extended') return fail('That identity could not be checked against what this host already knows of it.');
    }
    const ce = await certError(bundle.cert, log, state, h.did, t, received, opts.audience, seenAt);
    if (ce) return fail('The device is not vouched for: ' + ce + '.');
    // An identity whose log names post-quantum keys needs the post-quantum halves of the delegation and of the device's signature as well (the passkey and the
    // device key alone are what a forger of classical signatures has). `state` is the log in force, the kept one when this one is behind.
    const PQ = state.pq ? kd.pqLib() : null;
    if (state.pq) {
      if (!PQ) return fail('This identity has post-quantum keys and this host cannot check them.');
      const pce = await PQ.certPqError(bundle.cert, state.pq);
      if (pce) return fail('The device is not vouched for: ' + pce + '.');
    }
    const devKey = await subtle.importKey('jwk', plainJwk(bundle.cert.devicePubKeyJwk), { name: 'ECDSA', namedCurve: 'P-256' }, false, ['verify']);
    let sigOk = false;
    try { sigOk = await subtle.verify({ name: 'ECDSA', hash: 'SHA-256' }, devKey, kd.unb64u(msg.sig), signedBytes(h)); } catch (e) { sigOk = false; }
    if (!sigOk) return fail('The signature does not match.');
    if (PQ) {
      const pde = await PQ.devicePqError(msg.pq, 'statement', signedBytes(h), state, bundle.cert.devicePubKeyJwk);
      if (pde) return fail('The signature is not enough for this identity: ' + pde + '.');
    }
    const out = { ok: true, did: h.did, deviceId: await deviceIdOf(bundle.cert.devicePubKeyJwk), hello: h, time: t, nonce: h.nonce, state, seq: v.seq };
    if (behind) out.behind = true;
    return out;
  } catch (e) {
    return fail('That statement could not be checked.');
  }
}

return { MAX_AUD, SKEW_MS, MAX_CERT_MS, FIRST_SESSION_MS, signedBytes, bundleRef, helloHash, deviceIdOf, removalTimes, verifyStatement, jwkText };
});
