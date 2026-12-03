'use strict';
// Makes keo identities, certificates and signed statements the way the extension does, with no browser: a WebAuthn assertion is
// imitated (an ES256 key signs authenticatorData || SHA-256(clientDataJSON), in DER), as tests/keo-did-test.js in the extension
// repository does. This is a stand-in for the shell: a green run here says the HOST accepts what these helpers build, and the
// same bytes as the shell builds ONLY as far as the formats were copied right (keo-identity.js signIn, keo-hello.js signedBytes).
// tests/shell-agreement.test.js compares the two when the extension repository is available.
const kd = require('../../vendor/keo-did.js');
const st = require('../../lib/statement.js');

const subtle = globalThis.crypto.subtle;
const enc = new TextEncoder();
const iso = (ms) => new Date(ms).toISOString();
const plain = (j) => ({ kty: j.kty, crv: j.crv, x: j.x, y: j.y });
const rnd = (n) => crypto.getRandomValues(new Uint8Array(n));

function rawToDer(raw) {
  const int = (b) => { let i = 0; while (i < b.length - 1 && b[i] === 0) i++; b = b.slice(i); if (b[0] & 0x80) b = Buffer.concat([Buffer.from([0]), b]); return Buffer.concat([Buffer.from([0x02, b.length]), b]); };
  const body = Buffer.concat([int(Buffer.from(raw.slice(0, 32))), int(Buffer.from(raw.slice(32)))]);
  return Buffer.concat([Buffer.from([0x30, body.length]), body]);
}
async function makeAssertion(privateKey, challengeBytes, type) {
  const authenticatorData = rnd(37);
  const clientDataJSON = enc.encode(JSON.stringify({ type: type || 'webauthn.get', challenge: kd.b64u(challengeBytes), origin: 'chrome-extension://test' }));
  const input = Buffer.concat([Buffer.from(authenticatorData), Buffer.from(await kd.sha256(clientDataJSON))]);
  const raw = new Uint8Array(await subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, privateKey, input));
  return { authenticatorData: kd.b64u(authenticatorData), clientDataJSON: kd.b64u(clientDataJSON), signature: kd.b64u(rawToDer(raw)) };
}
async function p256() { const pair = await subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify']); return { pair, jwk: plain(await subtle.exportKey('jwk', pair.publicKey)) }; }

// An identity created at `time` (ms) with one passkey-like authority key and one device key listed in its inception.
async function makeIdentity(opts) {
  opts = opts || {};
  const time = opts.time || Date.now();
  const disc = await kd.ed25519FromSeed(rnd(32));
  const auth = await p256(), dev = await p256();
  const keyId = kd.b64u(rnd(16));
  const devEntry = { id: await st.deviceIdOf(dev.jwk), jwk: dev.jwk, addedAt: iso(time) };
  const inception = { v: 1, type: 'inception', seq: 0, prev: null, time: iso(time), state: {
    authority: { threshold: 1, keys: [{ id: keyId, jwk: auth.jwk, rpId: 'testid', kind: 'platform', addedAt: iso(time) }] },
    devices: [devEntry], next: null, recovery: { guardians: [], threshold: 2, delayDays: 3 }, discovery: { key: disc.publicZ32, version: 1 },
    services: [], claims: { handles: [] }, revoked: [] } };
  // A first mail key in the inception, as a new identity carries it: the right SHAPE (what the host checks), not a usable key.
  if (opts.mailKey) inception.state.encryption = { alg: 'x-wing', version: 1, key: kd.b64u(rnd(1216)) };
  const H = await kd.eventHash(inception);
  const sigs = { discovery: kd.b64u(new Uint8Array(await subtle.sign({ name: 'Ed25519' }, disc.privateKey, H))), authority: [Object.assign({ keyId }, await makeAssertion(auth.pair.privateKey, H))] };
  return { did: kd.didFor(disc.publicZ32, kd.b64u(H)), keyId, auth, dev, devEntry, log: { inception, sigs, events: [] } };
}

// The certificate a sign-in makes for a host (keo-identity.js signIn, with aud = the host's origin): the passkey signs H(cert).
async function signInCert(id, o) {
  const now = o.now === undefined ? Date.now() : o.now, ttl = o.ttl === undefined ? 12 * 3600 * 1000 : o.ttl;
  const bare = { v: 1, did: id.did, devicePubKeyJwk: (o.device || id.dev).jwk, issuedAt: iso(now), exp: iso(now + ttl), aud: o.aud, scope: ['world:read', 'world:write', 'sign'], authorityKeyId: id.keyId };
  const key = o.authKey || id.auth;
  return Object.assign({}, bare, { assertion: Object.assign({ keyId: id.keyId }, await makeAssertion(key.pair.privateKey, await kd.eventHash(bare))) });
}
// The no-prompt certificate of a device the inception lists (cert.via 'inception').
function inceptionCert(id, o) {
  const now = o.now === undefined ? Date.now() : o.now;
  return { v: 1, via: 'inception', did: id.did, devicePubKeyJwk: id.dev.jwk, authorityKeyId: id.keyId, issuedAt: iso(now), exp: iso(now + (o.ttl === undefined ? 12 * 3600 * 1000 : o.ttl)), aud: o.aud, scope: ['world:read', 'world:write', 'sign'] };
}
const bundleOf = (id, cert) => ({ did: id.did, inception: id.log.inception, inceptionSigs: id.log.sigs, events: id.log.events.slice(), cert });

// A statement from this identity's device: { msg: { hello, sig }, bundle }. `fields` are the statement's own (purpose, aud, ...).
async function statement(id, cert, fields, o) {
  o = o || {};
  const bundle = bundleOf(id, cert);
  const hello = Object.assign({ v: 1, time: iso(o.time === undefined ? Date.now() : o.time), did: id.did, nonce: kd.b64u(rnd(12)) }, fields);
  hello.bundle = o.bundleRef || (await st.bundleRef(bundle));
  const devPriv = (o.device || id.dev).pair.privateKey;
  const sig = kd.b64u(new Uint8Array(await subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, devPriv, st.signedBytes(hello))));
  return { msg: { hello, sig }, bundle };
}

// A log event signed by the identity's authority key: add or remove a device. Appends to id.log.events and returns the event.
async function logDeviceEvent(id, kind, o) {
  const evs = id.log.events, prev = evs.length ? evs[evs.length - 1].event : id.log.inception;
  let e;
  if (kind === 'remove') e = await kd.removeDeviceEvent(prev, o.deviceId, iso(o.time));
  else e = await kd.addDeviceEvent(prev, o.device, iso(o.time));
  const H = await kd.eventHash(e);
  evs.push({ event: e, sigs: { authority: [Object.assign({ keyId: id.keyId }, await makeAssertion(id.auth.pair.privateKey, H))] } });
  return e;
}
async function newDevice(time) { const d = await p256(); return Object.assign(d, { entry: { id: await st.deviceIdOf(d.jwk), jwk: d.jwk, addedAt: iso(time) } }); }

module.exports = { makeIdentity, signInCert, inceptionCert, bundleOf, statement, logDeviceEvent, newDevice, makeAssertion, iso, rnd };
