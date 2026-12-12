// The browser side of a call at a keo-sfu relay: signalling over server-sent events and small POSTs (see lib/relay.js and lib/protocol.js), media through
// mediasoup-client. It takes a TICKET the host made for this person (POST /c/<name>/call on the keo host), never an identity: the relay does not know how to read one.
//
//   const call = await joinCall({ relay: 'https://relay.example', ticket, e2ee: { worker, space, epoch, keys } });
//   call.on('peer-joined' | 'peer-left' | 'producer-added' | 'producer-removed' | 'consumer-layers' | 'closed' | 'lost', (data) => ...)
//   await call.send({ audio: track, video: track, simulcast: [{ rid, scaleResolutionDownBy, maxBitrate }, ...] })
//   const { consumer, track } = await call.consume(producerId, { spatialLayer })        // resumed for you
//   await call.setLayers(consumerId, spatialLayer)       await call.leave()
//
// FRAME ENCRYPTION (DESIGN.md section 21). Media is sent and taken only when the call has a key: `e2ee` = { worker, space, epoch, keys } where `worker` is a Worker running
// client/keo-frame-worker.mjs (built into one script by the caller), `space` the constellation's address, `epoch` the epoch to seal under and `keys` { epoch: Uint8Array(32) } for
// every epoch the person holds. The keys go to the worker by message and the worker never gives them back. `unencrypted: true` is a DEVELOPER switch that sends and takes media in the
// clear (the relay still has to be started with --allow-unencrypted-media); without either, send() and consume() refuse. A frame the worker cannot seal or open is dropped, so a person
// without the right key gets no picture and no sound rather than noise.
//
// LAST-N (DESIGN.md section 22). The relay lets at most `call.hello.room.lastN.video` video and `.audio` audio streams flow to one person at once (resumeConsumer is refused beyond that),
// and tells everybody who is speaking (`call.state.speakers`, the 'speakers' event). `call.follow()` applies the rules for you: it takes every stream paused, and keeps flowing the pinned
// person, the people speaking and the last ones who did, with the best layer for the pinned or most recent speaker and the smallest for the rest (client/keo-lastn.mjs).
//   const f = call.follow({ pinned, kinds });   // `kinds` (['audio']) limits which kinds are taken at all; default both  f.on('flow', ({ peer, kind, flowing, track, full }) => ...);  f.pin(peerId | null);  f.entries();  f.stop();
// Or choose yourself: consume(id, { paused: true }), then call.resume(consumerId) and call.pause(consumerId).
//
// What it does NOT do: draw anything, hold or fetch keys, or prove which member sent a frame.
// A call is over for good when the stream ends: 'closed' (the relay said so, with a reason) or 'lost' (the connection broke with no word); join again with a NEW ticket.
import { Device } from 'mediasoup-client';
import { chooseForwarded } from './keo-lastn.mjs';

export class RelayError extends Error { constructor(status, message) { super(message); this.status = status; } }

// fetch + a streaming body, read as server-sent events. Resolves with the first event (hello) once the relay has let us in.
async function openStream(relay, ticket, onEvent, onEnd, signal, fetchFn) {
  const res = await fetchFn(relay.replace(/\/$/, '') + '/v1/events', { headers: { Authorization: 'Bearer ' + ticket, Accept: 'text/event-stream' }, signal });
  if (res.status !== 200) { let m = 'The relay refused (' + res.status + ').'; try { m = (await res.json()).error || m; } catch (e) { /* not JSON */ } throw new RelayError(res.status, m); }
  const reader = res.body.getReader(), dec = new TextDecoder();
  (async () => {
    let buf = '';
    try {
      for (;;) {
        const { value, done } = await reader.read(); if (done) break;
        buf += dec.decode(value, { stream: true });
        let i; while ((i = buf.indexOf('\n\n')) >= 0) {
          const raw = buf.slice(0, i); buf = buf.slice(i + 2);
          const m = /^event: (.+)\ndata: (.+)$/s.exec(raw); if (m) { let d; try { d = JSON.parse(m[2]); } catch (e) { continue; } onEvent(m[1], d); }
        }
      }
    } catch (e) { /* the connection broke */ }
    onEnd();
  })();
}

export async function joinCall({ relay, ticket, fetch: fetchFn, e2ee, unencrypted }) {
  fetchFn = fetchFn || ((...a) => globalThis.fetch(...a));
  const handlers = new Map(), abort = new AbortController();
  let sid = null, ended = false, expectN = 0, resolveHello, rejectHello;
  const first = new Promise((res, rej) => { resolveHello = res; rejectHello = rej; });
  const state = { peers: new Map(), producers: new Map(), speakers: [] };    // what the relay has said: peer id -> { did }, producer id -> { peer, kind, layers }, who is speaking (peer ids, newest first)
  const emit = (type, data) => { for (const f of handlers.get(type) || []) { try { f(data); } catch (e) { console.error(e); } } };
  let closedReason = null;
  const onEvent = (type, data) => {
    if (data.n !== expectN) { ended = true; emit('lost', { reason: 'An event was missed.' }); abort.abort(); return; }    // events are numbered: a gap means the picture of the room can no longer be trusted
    expectN++;
    if (type === 'hello') {
      sid = data.sid; for (const p of data.peers) state.peers.set(p.peer, p); for (const p of data.producers) state.producers.set(p.producer, p); state.speakers = Array.isArray(data.speakers) ? data.speakers.slice() : []; return resolveHello(data);
    }
    if (type === 'peer-joined') state.peers.set(data.peer, data);
    else if (type === 'peer-left') state.peers.delete(data.peer);
    else if (type === 'producer-added') state.producers.set(data.producer, data);
    else if (type === 'producer-removed') state.producers.delete(data.producer);
    else if (type === 'speakers') state.speakers = Array.isArray(data.peers) ? data.peers.slice() : [];
    else if (type === 'closed') { closedReason = data.reason; ended = true; }
    emit(type, data);
  };
  const onEnd = () => { if (ended) return; ended = true; if (!sid) rejectHello(new RelayError(0, 'The relay could not be reached.')); else emit('lost', { reason: 'The connection to the relay broke.' }); };
  const opened = openStream(relay, ticket, onEvent, onEnd, abort.signal, fetchFn);
  opened.catch((e) => { ended = true; rejectHello(e instanceof RelayError ? e : new RelayError(0, 'The relay could not be reached.')); });
  const hello = await first;

  const rpc = async (op, args) => {
    if (ended) throw new RelayError(410, closedReason ? 'The call is over (' + closedReason + ').' : 'The call is over.');
    let res; try { res = await fetchFn(relay.replace(/\/$/, '') + '/v1/rpc', { method: 'POST', headers: { Authorization: 'Bearer ' + sid, 'Content-Type': 'application/json' }, body: JSON.stringify({ op, args: args || {} }) }); }
    catch (e) { throw new RelayError(0, 'The relay could not be reached.'); }
    let j = null; try { j = await res.json(); } catch (e) { /* not JSON */ }
    if (!res.ok || !j || !j.ok) throw new RelayError(res.status, (j && j.error) || 'The relay refused (' + res.status + ').');
    return j.result;
  };

  // the worker's answers to the page's messages, by id
  let msgId = 0; const waiting = new Map();
  const ask = (msg) => new Promise((res, rej) => { const id = ++msgId; waiting.set(id, { res, rej }); e2ee.worker.postMessage(Object.assign({ id }, msg)); setTimeout(() => { if (waiting.delete(id)) rej(new Error('The frame worker did not answer.')); }, 10000); });
  if (e2ee) {
    if (typeof RTCRtpScriptTransform === 'undefined') throw new RelayError(0, 'This browser cannot encrypt call media (no frame transforms), so the call is not joined.');
    if (!e2ee.worker || typeof e2ee.worker.postMessage !== 'function') throw new RelayError(0, 'The call needs a frame worker.');
    e2ee.worker.addEventListener('message', (ev) => { const w = ev.data && waiting.get(ev.data.id); if (w) { waiting.delete(ev.data.id); if (ev.data.type === 'error') w.rej(new Error(ev.data.error)); else w.res(ev.data); } });
    await ask({ type: 'keys', space: e2ee.space, current: e2ee.epoch, keys: e2ee.keys });
  }
  const needKey = () => { if (!e2ee && unencrypted !== true) throw new RelayError(0, 'This call has no key, so no media is sent or taken in the clear.'); };

  const device = new Device();
  await device.load({ routerRtpCapabilities: hello.rtpCapabilities });
  let sendT = null, recvT = null, sendP = null, recvP = null;
  const makeTransport = async (direction) => {
    const p = await rpc('createTransport', { direction });
    const t = direction === 'send' ? device.createSendTransport(p) : device.createRecvTransport(p);
    t.on('connect', ({ dtlsParameters }, ok, bad) => rpc('connectTransport', { transportId: t.id, dtlsParameters }).then(() => ok(), bad));
    if (direction === 'send') t.on('produce', ({ kind, rtpParameters }, ok, bad) => rpc('produce', { transportId: t.id, kind, rtpParameters }).then((r) => ok({ id: r.id }), bad));
    return t;
  };
  const producers = new Map(), consumers = new Map();
  // One transport of each kind, made once however many calls ask for it at the same moment (the relay refuses a second: two consumes started together must share the first's).
  const sender = () => sendP || (sendP = makeTransport('send').then((t) => (sendT = t), (e) => { sendP = null; throw e; }));
  const receiver = () => recvP || (recvP = makeTransport('recv').then((t) => (recvT = t), (e) => { recvP = null; throw e; }));

  const call = {
    hello, state, device,
    get ended() { return ended; },
    on(type, f) { if (!handlers.has(type)) handlers.set(type, new Set()); handlers.get(type).add(f); return () => handlers.get(type).delete(f); },
    rpc,
    // { audio, video: MediaStreamTrack, simulcast: encodings for the video (up to three, lowest first), codecOptions }
    async send(o) {
      needKey();
      const st = await sender();
      const out = {};
      // the transform is attached the moment the sender exists, before a frame flows: the hook is called by the library right after it makes the sender
      const seal = (kind) => e2ee ? (s) => { s.transform = new RTCRtpScriptTransform(e2ee.worker, { role: 'send', kind, did: hello.you }); } : undefined;
      if (o.video) out.video = await st.produce({ track: o.video, encodings: o.simulcast, codecOptions: o.codecOptions, onRtpSender: seal('video') });
      if (o.audio) out.audio = await st.produce({ track: o.audio, onRtpSender: seal('audio') });
      for (const k of Object.keys(out)) producers.set(out[k].id, out[k]);
      return out;
    },
    async stopSending(kind) { for (const [id, p] of producers) if (p.kind === kind) { producers.delete(id); p.close(); await rpc('closeProducer', { producerId: id }); } },
    async consume(producerId, o) {
      needKey();
      // whose key the frames are opened with: the identity the relay named for the producer's owner
      const prod = state.producers.get(producerId), owner = prod && state.peers.get(prod.peer);
      if (e2ee && !(owner && typeof owner.did === 'string' && owner.did)) throw new RelayError(404, 'The relay has not said whose that is.');
      const rt = await receiver();
      const info = await rpc('consume', { transportId: rt.id, producerId, rtpCapabilities: device.rtpCapabilities, spatialLayer: o && o.spatialLayer });
      const open = e2ee ? (r) => { r.transform = new RTCRtpScriptTransform(e2ee.worker, { role: 'receive', kind: info.kind, did: owner.did }); } : undefined;
      const consumer = await rt.consume({ id: info.id, producerId, kind: info.kind, rtpParameters: info.rtpParameters, onRtpReceiver: open });
      consumers.set(consumer.id, consumer);
      if (!(o && o.paused)) await rpc('resumeConsumer', { consumerId: consumer.id });
      return { consumer, track: consumer.track, info };
    },
    // flowing or not: the relay refuses a resume beyond hello.room.lastN (409)
    resume(consumerId) { return rpc('resumeConsumer', { consumerId }); },
    pause(consumerId) { return rpc('pauseConsumer', { consumerId }); },
    setLayers(consumerId, spatialLayer, temporalLayer) { return rpc('setLayers', temporalLayer === undefined ? { consumerId, spatialLayer } : { consumerId, spatialLayer, temporalLayer }); },
    async closeConsumer(consumerId) { const c = consumers.get(consumerId); consumers.delete(consumerId); if (c) c.close(); await rpc('closeConsumer', { consumerId }); },
    // new keys for the worker (a removal made a new epoch): all or nothing, resolves with what the worker now holds
    setKeys({ epoch, keys }) { if (!e2ee) return Promise.reject(new Error('This call has no frame worker.')); return ask({ type: 'keys', space: e2ee.space, current: epoch, keys }); },
    // what the worker has done so far: { sealed, opened, dropped: { reason: n } }, and the epochs it holds (no key material)
    workerCounts() { return e2ee ? ask({ type: 'counts' }) : Promise.resolve(null); },
    follow(o) { return follow(call, hello, state, o || {}); },
    async stats() { const out = { send: sendT ? await sendT.getStats() : null, recv: recvT ? await recvT.getStats() : null }; return out; },
    async leave() {
      if (!ended) { try { await rpc('leave', {}); } catch (e) { /* already gone */ } }
      ended = true; abort.abort(); if (sendT) sendT.close(); if (recvT) recvT.close();
      if (e2ee) { try { e2ee.worker.postMessage({ type: 'wipe' }); } catch (e) { /* the worker is gone */ } }
    }
  };
  return call;
}

// The controller behind call.follow(). One pass at a time: a pass pauses what should stop BEFORE it resumes what should start, so the relay's limit is never reached by the pass itself.
function follow(call, hello, state, o) {
  const limits = { audio: hello.room.lastN.audio, video: hello.room.lastN.video };
  const entries = new Map();             // producer id -> { producer, peer, kind, layers, consumer, track, info, flowing, layer }
  const handlers = new Map(), offs = [];
  let pinned = o.pinned || null, prev = { audio: [], video: [] }, running = false, again = false, stopped = false;
  const fire = (type, d) => { for (const f of handlers.get(type) || []) { try { f(d); } catch (e) { console.error(e); } } };
  // a call about a stream whose sender went meanwhile is answered "not there": expected, not worth telling anybody
  const fail = (op, e, x) => { if (e && e.status === 404 && x && x.producer && !entries.has(x.producer)) return; fire('error', { op, peer: x && x.peer, kind: x && x.kind, message: e && e.message, status: e && e.status }); };
  const flow = (e, on) => { e.flowing = on; fire('flow', { producer: e.producer, peer: e.peer, kind: e.kind, flowing: on, consumer: e.consumer, track: e.track, full: e.layer !== undefined && e.layer === e.layers - 1 }); };

  async function step() {
    const ready = (kind, peer) => [...entries.values()].some((e) => e.consumer && e.peer === peer && e.kind === kind);
    const others = [...state.peers.values()].filter((p) => p.peer !== hello.peer).map((p) => ({ peer: p.peer, audio: ready('audio', p.peer), video: ready('video', p.peer) }));
    const pick = chooseForwarded({ others, speakers: state.speakers, pinned, prev, limits, fullUpTo: o.fullUpTo });
    prev = { audio: pick.audio, video: pick.video };
    const want = (e) => (e.kind === 'audio' ? pick.audio : pick.video).indexOf(e.peer) >= 0;
    const all = [...entries.values()].filter((e) => e.consumer);
    for (const e of all) if (entries.get(e.producer) === e && e.flowing && !want(e)) { try { await call.pause(e.consumer.id); flow(e, false); } catch (x) { fail('pause', x, e); } }
    for (const e of all) {
      if (entries.get(e.producer) !== e || !want(e)) continue;
      if (e.kind === 'video' && e.layers > 1) {
        const l = pick.full.indexOf(e.peer) >= 0 ? e.layers - 1 : 0;
        if (e.layer !== l) { try { await call.setLayers(e.consumer.id, l); e.layer = l; } catch (x) { fail('setLayers', x, e); } }
      }
      if (!e.flowing) { try { await call.resume(e.consumer.id); flow(e, true); } catch (x) { fail('resume', x, e); } }
    }
  }
  async function apply() {
    if (running) { again = true; return; }
    running = true;
    try { do { again = false; if (!stopped && !call.ended) await step(); } while (again && !stopped); }
    catch (e) { fail('apply', e); }
    finally { running = false; }
  }
  async function take(p) {
    if (entries.has(p.producer) || p.peer === hello.peer) return;
    if (o.kinds && o.kinds.indexOf(p.kind) < 0) return;                  // a page that draws no video asks for ['audio']: the other kind is never taken
    const e = { producer: p.producer, peer: p.peer, kind: p.kind, layers: p.layers || 1, consumer: null, track: null, info: null, flowing: false, layer: undefined };
    entries.set(p.producer, e);
    try {
      const r = await call.consume(p.producer, { paused: true, spatialLayer: p.kind === 'video' && e.layers > 1 ? 0 : undefined });
      if (stopped || entries.get(p.producer) !== e) { try { await call.closeConsumer(r.consumer.id); } catch (x) { /* gone with the producer */ } return; }
      e.consumer = r.consumer; e.track = r.track; e.info = r.info; if (e.layers > 1) e.layer = 0;
    } catch (x) { entries.delete(p.producer); fail('consume', x, e); return; }
    apply();
  }
  const on = (type, f) => { if (!handlers.has(type)) handlers.set(type, new Set()); handlers.get(type).add(f); return () => handlers.get(type).delete(f); };
  offs.push(call.on('producer-added', (p) => { take(p); }));
  offs.push(call.on('producer-removed', (p) => { const e = entries.get(p.producer); entries.delete(p.producer); if (e && e.consumer) { try { e.consumer.close(); } catch (x) { /* already closed */ } if (e.flowing) flow(e, false); } apply(); }));
  offs.push(call.on('peer-left', () => { apply(); }));
  offs.push(call.on('speakers', () => { apply(); }));
  for (const p of state.producers.values()) take(p);
  return {
    on,
    entries: () => [...entries.values()].filter((e) => e.consumer).map((e) => ({ producer: e.producer, peer: e.peer, kind: e.kind, flowing: e.flowing, layer: e.layer, consumer: e.consumer, track: e.track })),
    pin(peer) { pinned = peer || null; return apply(); },
    stop() { stopped = true; for (const f of offs) f(); }
  };
}
