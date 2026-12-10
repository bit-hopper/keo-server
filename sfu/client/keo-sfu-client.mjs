// The browser side of a call at a keo-sfu relay: signalling over server-sent events and small POSTs (see lib/relay.js and lib/protocol.js), media through
// mediasoup-client. It takes a TICKET the host made for this person (POST /c/<name>/call on the keo host), never an identity: the relay does not know how to read one.
//
//   const call = await joinCall({ relay: 'https://relay.example', ticket });
//   call.on('peer-joined' | 'peer-left' | 'producer-added' | 'producer-removed' | 'consumer-layers' | 'closed' | 'lost', (data) => ...)
//   await call.send({ audio: track, video: track, simulcast: [{ rid, scaleResolutionDownBy, maxBitrate }, ...] })
//   const { consumer, track } = await call.consume(producerId, { spatialLayer })        // resumed for you
//   await call.setLayers(consumerId, spatialLayer)       await call.leave()
//
// What it does NOT do: choose whom to watch (that is the caller's, slice 4 adds last-N and speaker rules), draw anything, or encrypt frames (slice 3).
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

export async function joinCall({ relay, ticket, fetch: fetchFn }) {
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
      if (!sendT) sendT = await makeTransport('send');
      const out = {};
      if (o.video) out.video = await sendT.produce({ track: o.video, encodings: o.simulcast, codecOptions: o.codecOptions });
      if (o.audio) out.audio = await sendT.produce({ track: o.audio });
      for (const k of Object.keys(out)) producers.set(out[k].id, out[k]);
      return out;
    },
    async stopSending(kind) { for (const [id, p] of producers) if (p.kind === kind) { producers.delete(id); p.close(); await rpc('closeProducer', { producerId: id }); } },
    async consume(producerId, o) {
      if (!recvT) recvT = await makeTransport('recv');
      const info = await rpc('consume', { transportId: recvT.id, producerId, rtpCapabilities: device.rtpCapabilities, spatialLayer: o && o.spatialLayer });
      const consumer = await recvT.consume({ id: info.id, producerId, kind: info.kind, rtpParameters: info.rtpParameters });
      consumers.set(consumer.id, consumer);
      await rpc('resumeConsumer', { consumerId: consumer.id });
      return { consumer, track: consumer.track, info };
    },
    setLayers(consumerId, spatialLayer, temporalLayer) { return rpc('setLayers', temporalLayer === undefined ? { consumerId, spatialLayer } : { consumerId, spatialLayer, temporalLayer }); },
    async closeConsumer(consumerId) { const c = consumers.get(consumerId); consumers.delete(consumerId); if (c) c.close(); await rpc('closeConsumer', { consumerId }); },
    async stats() { const out = { send: sendT ? await sendT.getStats() : null, recv: recvT ? await recvT.getStats() : null }; return out; },
    async leave() {
      if (!ended) { try { await rpc('leave', {}); } catch (e) { /* already gone */ } }
      ended = true; abort.abort(); if (sendT) sendT.close(); if (recvT) recvT.close();
    }
  };
  return call;
}
