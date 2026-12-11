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
// What it does NOT do: choose whom to watch (that is the caller's, slice 4 adds last-N and speaker rules), draw anything, hold or fetch keys, or prove which member sent a frame.
// A call is over for good when the stream ends: 'closed' (the relay said so, with a reason) or 'lost' (the connection broke with no word); join again with a NEW ticket.
import { Device } from 'mediasoup-client';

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
  const state = { peers: new Map(), producers: new Map() };    // what the relay has said: peer id -> { did }, producer id -> { peer, kind, layers }
  const emit = (type, data) => { for (const f of handlers.get(type) || []) { try { f(data); } catch (e) { console.error(e); } } };
  let closedReason = null;
  const onEvent = (type, data) => {
    if (data.n !== expectN) { ended = true; emit('lost', { reason: 'An event was missed.' }); abort.abort(); return; }    // events are numbered: a gap means the picture of the room can no longer be trusted
    expectN++;
    if (type === 'hello') {
      sid = data.sid; for (const p of data.peers) state.peers.set(p.peer, p); for (const p of data.producers) state.producers.set(p.producer, p); return resolveHello(data);
    }
    if (type === 'peer-joined') state.peers.set(data.peer, data);
    else if (type === 'peer-left') state.peers.delete(data.peer);
    else if (type === 'producer-added') state.producers.set(data.producer, data);
    else if (type === 'producer-removed') state.producers.delete(data.producer);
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
  let sendT = null, recvT = null;
  const makeTransport = async (direction) => {
    const p = await rpc('createTransport', { direction });
    const t = direction === 'send' ? device.createSendTransport(p) : device.createRecvTransport(p);
    t.on('connect', ({ dtlsParameters }, ok, bad) => rpc('connectTransport', { transportId: t.id, dtlsParameters }).then(() => ok(), bad));
    if (direction === 'send') t.on('produce', ({ kind, rtpParameters }, ok, bad) => rpc('produce', { transportId: t.id, kind, rtpParameters }).then((r) => ok({ id: r.id }), bad));
    return t;
  };
  const producers = new Map(), consumers = new Map();

  const call = {
    hello, state, device,
    get ended() { return ended; },
    on(type, f) { if (!handlers.has(type)) handlers.set(type, new Set()); handlers.get(type).add(f); return () => handlers.get(type).delete(f); },
    rpc,
    // { audio, video: MediaStreamTrack, simulcast: encodings for the video (up to three, lowest first), codecOptions }
    async send(o) {
      needKey();
      if (!sendT) sendT = await makeTransport('send');
      const out = {};
      // the transform is attached the moment the sender exists, before a frame flows: the hook is called by the library right after it makes the sender
      const seal = (kind) => e2ee ? (s) => { s.transform = new RTCRtpScriptTransform(e2ee.worker, { role: 'send', kind, did: hello.you }); } : undefined;
      if (o.video) out.video = await sendT.produce({ track: o.video, encodings: o.simulcast, codecOptions: o.codecOptions, onRtpSender: seal('video') });
      if (o.audio) out.audio = await sendT.produce({ track: o.audio, onRtpSender: seal('audio') });
      for (const k of Object.keys(out)) producers.set(out[k].id, out[k]);
      return out;
    },
    async stopSending(kind) { for (const [id, p] of producers) if (p.kind === kind) { producers.delete(id); p.close(); await rpc('closeProducer', { producerId: id }); } },
    async consume(producerId, o) {
      needKey();
      // whose key the frames are opened with: the identity the relay named for the producer's owner
      const prod = state.producers.get(producerId), owner = prod && state.peers.get(prod.peer);
      if (e2ee && !(owner && typeof owner.did === 'string' && owner.did)) throw new RelayError(404, 'The relay has not said whose that is.');
      if (!recvT) recvT = await makeTransport('recv');
      const info = await rpc('consume', { transportId: recvT.id, producerId, rtpCapabilities: device.rtpCapabilities, spatialLayer: o && o.spatialLayer });
      const open = e2ee ? (r) => { r.transform = new RTCRtpScriptTransform(e2ee.worker, { role: 'receive', kind: info.kind, did: owner.did }); } : undefined;
      const consumer = await recvT.consume({ id: info.id, producerId, kind: info.kind, rtpParameters: info.rtpParameters, onRtpReceiver: open });
      consumers.set(consumer.id, consumer);
      await rpc('resumeConsumer', { consumerId: consumer.id });
      return { consumer, track: consumer.track, info };
    },
    setLayers(consumerId, spatialLayer, temporalLayer) { return rpc('setLayers', temporalLayer === undefined ? { consumerId, spatialLayer } : { consumerId, spatialLayer, temporalLayer }); },
    async closeConsumer(consumerId) { const c = consumers.get(consumerId); consumers.delete(consumerId); if (c) c.close(); await rpc('closeConsumer', { consumerId }); },
    // new keys for the worker (a removal made a new epoch): all or nothing, resolves with what the worker now holds
    setKeys({ epoch, keys }) { if (!e2ee) return Promise.reject(new Error('This call has no frame worker.')); return ask({ type: 'keys', space: e2ee.space, current: epoch, keys }); },
    // what the worker has done so far: { sealed, opened, dropped: { reason: n } }, and the epochs it holds (no key material)
    workerCounts() { return e2ee ? ask({ type: 'counts' }) : Promise.resolve(null); },
    async stats() { const out = { send: sendT ? await sendT.getStats() : null, recv: recvT ? await recvT.getStats() : null }; return out; },
    async leave() {
      if (!ended) { try { await rpc('leave', {}); } catch (e) { /* already gone */ } }
      ended = true; abort.abort(); if (sendT) sendT.close(); if (recvT) recvT.close();
      if (e2ee) { try { e2ee.worker.postMessage({ type: 'wipe' }); } catch (e) { /* the worker is gone */ } }
    }
  };
  return call;
}
