// Sealing one encoded media frame under a key only the people in the call hold, so the relay (which forwards frames and cannot read them) learns nothing of the picture or
// the sound. Pure functions over WebCrypto: no DOM, no worker, no network, so the same file runs in a browser worker and in Node's tests. The format and its limits are in
// keo-server DESIGN.md section 21; this file is the only place that knows the format.
//
//   frame on the wire = clear prefix | header (13 bytes) | AES-256-GCM(ciphertext) | tag (16 bytes)
//   header            = version 1 (1 byte) | epoch (u32) | stream id (u32) | counter (u32), big-endian
//   clear prefix      = the first bytes the relay needs to read to find key frames: video 10 bytes of a key frame and 3 of a delta frame, audio 1 byte (VP8 and Opus only).
//                       They are not hidden but they are authenticated (the additional data of the seal), so changing one makes the frame fail to open.
//
// What this does NOT do: choose a key (the caller holds the group key and says which epoch it is), authenticate WHICH member sent a frame (anybody with the group key can make
// a frame for any sender: the tag proves "somebody with the group key"), hide a key frame's first bytes, or stop a relay from dropping or delaying frames. A receiver that cannot
// open a frame returns null and the caller must DROP it: passing a sealed frame to a decoder makes the audio decoder produce noise.
export const VERSION = 1, HEADER_BYTES = 13, TAG_BYTES = 16, KEY_BYTES = 32, OVERHEAD = HEADER_BYTES + TAG_BYTES;
export const LABEL = 'keo-call-frame-v1';
const MAX_COUNTER = 0xffffffff, REPLAY_WINDOW = 256, MAX_DERIVED = 8;
const enc = new TextEncoder();
const subtle = () => globalThis.crypto.subtle;

// How many bytes at the start of a frame stay in the clear. kind: 'audio' | 'video'; frameType: 'key' | 'delta' for video (the browser's own word for it). Anything else
// (a codec that is not VP8 or Opus has other prefixes) is refused with null: guessing a prefix would either hide what the relay needs or leave in the clear what it does not.
export function clearBytes(kind, frameType) {
  if (kind === 'audio') return 1;
  if (kind === 'video') return frameType === 'key' ? 10 : frameType === 'delta' ? 3 : null;
  return null;
}

const u32 = (n) => Number.isInteger(n) && n >= 0 && n <= 0xffffffff;
function put32(a, at, n) { a[at] = n >>> 24; a[at + 1] = (n >>> 16) & 255; a[at + 2] = (n >>> 8) & 255; a[at + 3] = n & 255; }
function get32(a, at) { return ((a[at] << 24) | (a[at + 1] << 16) | (a[at + 2] << 8) | a[at + 3]) >>> 0; }

// The info the frame key is made from: everything that must make two keys differ. Lengths are written in front of each text so that two different tuples can never give the same bytes.
function info(space, epoch, did, kind, sid) {
  const parts = [LABEL, space, String(epoch), did, kind, String(sid)].map((s) => enc.encode(s));
  let n = 0; for (const p of parts) n += 2 + p.length;
  const out = new Uint8Array(n); let at = 0;
  for (const p of parts) { out[at++] = p.length >> 8; out[at++] = p.length & 255; out.set(p, at); at += p.length; }
  return out;
}
const textOk = (s) => typeof s === 'string' && s.length > 0 && enc.encode(s).length < 1000;
const kindOk = (k) => k === 'audio' || k === 'video';

// The frame key for one (space, epoch, sender, kind, stream): HKDF-SHA-256 over the 32-byte group key of that epoch. -> a CryptoKey that can only seal and open.
export async function deriveFrameKey(groupKey, { space, epoch, did, kind, sid }) {
  if (!(groupKey instanceof Uint8Array) || groupKey.length !== KEY_BYTES) throw new Error('The group key must be 32 bytes.');
  if (!textOk(space) || !textOk(did) || !kindOk(kind) || !u32(epoch) || !u32(sid)) throw new Error('The frame key needs a space, an epoch, a sender, a kind and a stream id.');
  const base = await subtle().importKey('raw', groupKey, 'HKDF', false, ['deriveKey']);
  return subtle().deriveKey({ name: 'HKDF', hash: 'SHA-256', salt: new Uint8Array(0), info: info(space, epoch, did, kind, sid) }, base, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
}

function nonce(sid, counter) { const iv = new Uint8Array(12); put32(iv, 0, sid); put32(iv, 8, counter); return iv; }

// A sealer for ONE track of ONE sender. `sid` is chosen at random here unless the test gives one: it must differ for every track a sender starts under the same group key,
// because the counter starts at 0 and a (key, nonce) pair must never repeat. `groupKey` is wiped by the caller, not here (this object keeps only the derived key).
export async function makeSealer({ groupKey, space, epoch, did, kind, sid, counter }) {
  if (sid === undefined) { const r = new Uint32Array(1); globalThis.crypto.getRandomValues(r); sid = r[0]; }
  let n = counter === undefined ? 0 : counter;
  if (!u32(n)) throw new Error('The counter must be a whole number below 2^32.');
  const key = await deriveFrameKey(groupKey, { space, epoch, did, kind, sid });
  return {
    epoch, sid,
    get counter() { return n; },
    // bytes: the encoded frame; clear: how many bytes stay in the clear (clearBytes). -> the sealed frame, or throws (it never returns the frame unsealed)
    async seal(bytes, clear) {
      if (!(bytes instanceof Uint8Array)) throw new Error('A frame is bytes.');
      if (!Number.isInteger(clear) || clear < 0 || clear > bytes.length) throw new Error('The clear prefix is longer than the frame.');
      if (n >= MAX_COUNTER) throw new Error('This stream has sent as many frames as one key may seal: start a new stream.');
      const c = n++;
      const out = new Uint8Array(clear + HEADER_BYTES + (bytes.length - clear) + TAG_BYTES);
      out.set(bytes.subarray(0, clear), 0);
      out[clear] = VERSION; put32(out, clear + 1, epoch); put32(out, clear + 5, sid); put32(out, clear + 9, c);
      const ct = new Uint8Array(await subtle().encrypt({ name: 'AES-GCM', iv: nonce(sid, c), additionalData: out.subarray(0, clear + HEADER_BYTES), tagLength: TAG_BYTES * 8 }, key, bytes.subarray(clear)));
      out.set(ct, clear + HEADER_BYTES);
      return out;
    }
  };
}

// An opener for the frames of ONE sender's track kind. keyFor(epoch) gives the 32-byte group key of that epoch, or null when this person does not hold it. The opener
// derives a frame key the first time it sees a (epoch, stream id) and keeps the last few; it keeps a replay window per stream. open() never throws on a hostile frame: it
// returns { ok: true, bytes } or { ok: false, reason } where reason is one of 'short', 'version', 'epoch' (no key held), 'replay', 'tag'.
export function makeOpener({ keyFor, space, did, kind }) {
  if (typeof keyFor !== 'function' || !textOk(space) || !textOk(did) || !kindOk(kind)) throw new Error('An opener needs a key function, a space, a sender and a kind.');
  const derived = new Map(), windows = new Map();     // `${epoch}/${sid}` -> CryptoKey | replay window
  async function frameKey(epoch, sid, gk) {
    const id = epoch + '/' + sid;
    if (derived.has(id)) { const k = derived.get(id); derived.delete(id); derived.set(id, k); return k; }
    const k = await deriveFrameKey(gk, { space, epoch, did, kind, sid });
    derived.set(id, k);
    while (derived.size > MAX_DERIVED) { const old = derived.keys().next().value; derived.delete(old); windows.delete(old); }
    return k;
  }
  return {
    get cached() { return derived.size; },       // how many frame keys are held (a bound a test can see)
    async open(bytes, clear) {
      if (!(bytes instanceof Uint8Array) || !Number.isInteger(clear) || clear < 0) return { ok: false, reason: 'short' };
      if (bytes.length < clear + HEADER_BYTES + TAG_BYTES) return { ok: false, reason: 'short' };
      if (bytes[clear] !== VERSION) return { ok: false, reason: 'version' };
      const epoch = get32(bytes, clear + 1), sid = get32(bytes, clear + 5), counter = get32(bytes, clear + 9);
      let gk = null;
      try { gk = keyFor(epoch); } catch (e) { gk = null; }      // a caller's lookup that throws must not end the stream: no key
      if (!(gk instanceof Uint8Array) || gk.length !== KEY_BYTES) return { ok: false, reason: 'epoch' };
      const id = epoch + '/' + sid;
      const w = windows.get(id);
      if (w && (counter + REPLAY_WINDOW <= w.highest || w.seen.has(counter))) return { ok: false, reason: 'replay' };
      let pt;
      try {
        const key = await frameKey(epoch, sid, gk);
        pt = new Uint8Array(await subtle().decrypt({ name: 'AES-GCM', iv: nonce(sid, counter), additionalData: bytes.subarray(0, clear + HEADER_BYTES), tagLength: TAG_BYTES * 8 }, key, bytes.subarray(clear + HEADER_BYTES)));
      } catch (e) { return { ok: false, reason: 'tag' }; }
      // the window is updated only after the frame opened: a frame that fails to open must not use up a counter
      const win = windows.get(id) || { highest: -1, seen: new Set() };
      windows.set(id, win);
      win.seen.add(counter); if (counter > win.highest) win.highest = counter;
      for (const c of win.seen) if (c + REPLAY_WINDOW <= win.highest) win.seen.delete(c);
      const out = new Uint8Array(clear + pt.length); out.set(bytes.subarray(0, clear), 0); out.set(pt, clear);
      return { ok: true, bytes: out };
    }
  };
}
