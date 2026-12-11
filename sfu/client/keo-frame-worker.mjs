// The worker that seals and opens the encoded frames of a call (RTCRtpScriptTransform). One worker serves every sender and receiver of one call; it is built into a single
// script (esbuild, iife) and started by the page that makes the call. The page gives it the group keys by message and never receives them back; a transform's options carry only
// { role: 'send' | 'receive', kind: 'audio' | 'video', did } (the sender's identity: our own for a sender, the one the relay named for a receiver). Format and limits: DESIGN.md section 21.
//
// The rule this file exists to keep: a frame that cannot be sealed or opened is DROPPED. It is never passed on, because a sender would then put a clear frame on the wire
// and a receiver would hand sealed bytes to a decoder (which makes the audio decoder produce noise). No key, a failure of any kind, a frame type the prefix is not known for: dropped and counted.
import { clearBytes, makeSealer, makeOpener, KEY_BYTES } from './keo-frame-crypto.mjs';

let space = null, current = null;                 // the space (constellation) the call is in and the epoch senders seal under
const keys = new Map();                           // epoch -> Uint8Array(32): every epoch key this person holds for the space
const counts = { sealed: 0, opened: 0, dropped: {} };
const drop = (why) => { counts.dropped[why] = (counts.dropped[why] || 0) + 1; };
const validKeys = (o) => o && typeof o === 'object' && Object.keys(o).every((e) => /^\d+$/.test(e) && o[e] instanceof Uint8Array && o[e].length === KEY_BYTES);

self.onmessage = (e) => {
  const m = e.data || {};
  if (m.type === 'keys') {
    // all or nothing: a message with a bad key leaves what the worker holds as it was
    if (typeof m.space !== 'string' || !m.space || !Number.isInteger(m.current) || !validKeys(m.keys) || !m.keys[m.current]) return self.postMessage({ type: 'error', id: m.id, error: 'bad keys' });
    for (const k of keys.values()) k.fill(0);
    keys.clear(); for (const e2 of Object.keys(m.keys)) keys.set(Number(e2), m.keys[e2]);
    space = m.space; current = m.current;
    self.postMessage({ type: 'keys', id: m.id, space, current, epochs: [...keys.keys()] });
  } else if (m.type === 'wipe') {
    for (const k of keys.values()) k.fill(0);
    keys.clear(); space = null; current = null;
    self.postMessage({ type: 'wiped', id: m.id });
  } else if (m.type === 'counts') {
    self.postMessage({ type: 'counts', id: m.id, counts: JSON.parse(JSON.stringify(counts)), space, current, epochs: [...keys.keys()] });
  }
};

self.onrtctransform = (event) => {
  const t = event.transformer, o = t.options || {};
  const kind = o.kind, role = o.role, did = o.did;
  const good = (kind === 'audio' || kind === 'video') && (role === 'send' || role === 'receive') && typeof did === 'string' && did;
  let sealer = null, sealerEpoch = null, opener = null, openerSpace = null;
  const stream = new TransformStream({
    async transform(frame, controller) {
      try {
        if (!good) return drop('options');
        if (space === null || current === null) return drop('no key');
        const isVideo = frame.type !== undefined;
        if ((kind === 'video') !== isVideo) return drop('kind');
        const clear = clearBytes(kind, frame.type);
        const data = new Uint8Array(frame.data);
        if (clear === null || data.length < clear) return drop('prefix');
        if (role === 'send') {
          const k = keys.get(current);
          if (!k) return drop('no key');
          if (!sealer || sealerEpoch !== current) { sealer = await makeSealer({ groupKey: k, space, epoch: current, did, kind }); sealerEpoch = current; }
          let out;
          try { out = await sealer.seal(data, clear); } catch (e) { sealer = null; return drop('seal'); }      // a stream that ran out of counter starts a new one with the next frame
          frame.data = out.buffer; controller.enqueue(frame); counts.sealed++;
        } else {
          if (!opener || openerSpace !== space) { opener = makeOpener({ keyFor: (epoch) => keys.get(epoch) || null, space, did, kind }); openerSpace = space; }
          const r = await opener.open(data, clear);
          if (!r.ok) return drop(r.reason);
          frame.data = r.bytes.buffer; controller.enqueue(frame); counts.opened++;
        }
      } catch (e) { drop('error'); }
    }
  });
  t.readable.pipeThrough(stream).pipeTo(t.writable).catch(() => { /* the track ended */ });
};
