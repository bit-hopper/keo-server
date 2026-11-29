'use strict';
// The host's own key. A host signs what it vouches for: that it granted a name to a DID (handles.js), and that it received and
// ordered a constellation's event (clog.js). Other hosts and people's devices check those signatures against the host's key, which
// they learn from `/.well-known/keo/host.json` (a self-signed record) and then PIN: the first key seen for a host name stays, and a
// different one later is refused rather than believed. (Same trust the log book gives identity logs: first seen wins, and a
// change is something a person is told about, not something that happens quietly.)
//
// What the key does not do: it is not the host's TLS certificate, and it does not make a name resolve. DNS and TLS say "this is
// the machine that answers for tinylil.world"; this key says "this machine, and nobody who merely reached it later, signed that".
// Rotation is NOT designed yet: a host that loses its key is a new host to everyone who pinned the old one.
const kd = require('../vendor/keo-did.js');

const subtle = globalThis.crypto.subtle;
const enc = new TextEncoder();
const LABEL = 'keo/host/v1';

async function generateHostKey() {
  const pair = await subtle.generateKey({ name: 'Ed25519' }, true, ['sign', 'verify']);
  const pub = new Uint8Array(await subtle.exportKey('raw', pair.publicKey));
  return { privateKey: pair.privateKey, publicZ32: kd.z32encode(pub) };
}
// Rebuilds a key from the 32-byte seed a host keeps on disk.
async function hostKeyFromSeed(seed) { const k = await kd.ed25519FromSeed(seed); return { privateKey: k.privateKey, publicZ32: k.publicZ32 }; }

// What is signed: label 0x00 purpose 0x00 canonicalJson(obj). The purpose keeps a signature made for a receipt from ever standing
// for a handle record, and the label keeps any of them from standing for something another protocol signs.
function message(purpose, obj) {
  const a = enc.encode(LABEL), b = enc.encode(purpose), c = enc.encode(kd.canonicalJson(obj));
  const out = new Uint8Array(a.length + 1 + b.length + 1 + c.length);
  out.set(a, 0); out[a.length] = 0; out.set(b, a.length + 1); out[a.length + 1 + b.length] = 0; out.set(c, a.length + b.length + 2);
  return out;
}
async function signHost(privateKey, purpose, obj) { return kd.b64u(new Uint8Array(await subtle.sign({ name: 'Ed25519' }, privateKey, message(purpose, obj)))); }
async function verifyHost(publicZ32, purpose, obj, sig) {
  try {
    const raw = kd.z32decode(publicZ32);
    if (raw.length !== 32 || kd.z32encode(raw) !== publicZ32) return false;
    const key = await subtle.importKey('raw', raw, { name: 'Ed25519' }, false, ['verify']);
    return await subtle.verify({ name: 'Ed25519' }, key, kd.unb64u(sig), message(purpose, obj));
  } catch (e) { return false; }
}

// The record a host publishes: { v, host, key, created, handleDomain, sig }. `handleDomain` says the host gives each person a name
// of their own, name.host (so a name.host address is worth asking about). Self-signed: it proves the key's holder wrote it, nothing
// more; what makes a person believe it is that the record came from https://host/ and that the key is then pinned.
async function hostRecord(host, key, created, handleDomain) {
  const body = { v: 1, host, key: key.publicZ32, created, handleDomain: !!handleDomain };
  return Object.assign({}, body, { sig: await signHost(key.privateKey, 'host-record', body) });
}
// -> null when good, else a sentence. `expectHost` is the host name the record was fetched from.
async function hostRecordError(rec, expectHost) {
  if (!rec || typeof rec !== 'object' || rec.v !== 1 || typeof rec.sig !== 'string') return 'That is not a keo host record.';
  if (rec.host !== expectHost) return 'That host record is for another host.';
  const body = { v: rec.v, host: rec.host, key: rec.key, created: rec.created, handleDomain: rec.handleDomain };
  if (!(await verifyHost(rec.key, 'host-record', body, rec.sig))) return 'That host record is not signed by its own key.';
  return null;
}

// Pins host keys: the first key seen for a host stays. -> { status: 'new' | 'same' | 'changed' }.
class HostPins {
  constructor(store) { this.store = store || new Map(); }
  offer(host, keyZ32) {
    const kept = this.store.get(host);
    if (!kept) { this.store.set(host, keyZ32); return { status: 'new' }; }
    return { status: kept === keyZ32 ? 'same' : 'changed', kept };
  }
}

module.exports = { generateHostKey, hostKeyFromSeed, signHost, verifyHost, hostRecord, hostRecordError, HostPins };
