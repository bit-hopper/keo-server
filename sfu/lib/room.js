'use strict';
// One call: who is in it, what each person may do, and what everybody else is told. It knows nothing of HTTP and nothing of the media server: the media
// server is an `engineRoom` (the interface is written out at the end of this file) and each person is a `send(type, data)` function.
//
// The rules (all checked here, never left to the media server):
//   - a person is a DID from a ticket; one connection per DID in a room, at most `maxPeers` people;
//   - a person touches only their own transports, producers and consumers (an id of somebody else's is "not found", not "forbidden": it does not say it exists);
//   - a send transport carries produce, a receive transport carries consume, each at most once per peer and connected only once;
//   - at most one audio and one video producer per person, and no video where the ticket says the room carries none;
//   - a person consumes only what other people of THIS room produce, each producer at most once;
//   - when a person goes (leaves, loses the connection, loses their media), everything of theirs is closed and everyone is told;
//   - LAST-N: at most `lastN.audio` audio and `lastN.video` video consumers of one person are flowing (resumed) at once, whoever they choose: that is what keeps the packets
//     leaving the media server bounded in a big call. Which ones is the person's choice (client/keo-lastn.mjs), made easier by the `speakers` the relay tells everybody.
const { LIMITS, RpcError } = require('./protocol.js');
const { Speakers } = require('./speakers.js');

const DEFAULT_LAST_N = { audio: 3, video: 4 };

class Peer {
  constructor(id, did, send) {
    this.id = id; this.did = did; this.send = send; this.closed = false;
    this.transports = new Map();      // id -> { direction, connected }
    this.producers = new Map();       // id -> kind
    this.consumers = new Map();       // id -> producerId
    this.consuming = new Set();       // producer ids this person already consumes
    this.kinds = new Map();           // consumer id -> 'audio' | 'video'
    this.flowing = new Set();         // consumer ids that are resumed now
    this.canVideo = true;
    this.chain = Promise.resolve(); this.queued = 0;   // this person's calls run one after another
  }
}

class Room {
  // o: { id (the constellation id), name, host, engineRoom, maxPeers, log (fn), onEmpty (fn(room)),
  //      lastN ({ audio, video }, the most that flow to one person at once), speakers ({ max, holdMs }), now (fn), setTimer (fn(f, ms) -> handle), clearTimer (fn(handle)) }
  constructor(o) {
    this.id = o.id; this.name = o.name; this.host = o.host; this.engineRoom = o.engineRoom; this.maxPeers = o.maxPeers;
    this.log = o.log || (() => {}); this.onEmpty = o.onEmpty || (() => {});
    this.lastN = Object.assign({}, DEFAULT_LAST_N, o.lastN || {});
    this.now = o.now || Date.now;
    this.setTimer = o.setTimer || ((f, ms) => { const h = setTimeout(f, ms); if (h.unref) h.unref(); return h; }); this.clearTimer = o.clearTimer || clearTimeout;
    this.speakers = new Speakers(o.speakers); this.speakerTimer = null;
    this.peers = new Map();           // peer id -> Peer
    this.byDid = new Map();           // did -> Peer
    this.producers = new Map();       // producer id -> { peer, kind, layers }
    this.closing = false;
    this.seq = 0;
  }
  get size() { return this.peers.size; }

  // Takes a person in. Synchronous on purpose: the snapshot in `hello` and the person's place in `peers` are made in one step, so that nothing that happens
  // meanwhile is missed by the snapshot and also not sent twice. Returns the peer, or throws an RpcError.
  join(did, canVideo, send) {
    if (this.closing) throw new RpcError(503, 'That call is ending.');
    if (this.byDid.has(did)) throw new RpcError(409, 'You are already in this call from another window.');
    if (this.peers.size >= this.maxPeers) throw new RpcError(429, 'This call is full.');
    const peer = new Peer('p' + (++this.seq) + '-' + Math.random().toString(36).slice(2, 8), did, send);
    peer.canVideo = canVideo !== false;
    const others = [...this.peers.values()];
    this.peers.set(peer.id, peer); this.byDid.set(did, peer);
    for (const o of others) o.send('peer-joined', { peer: peer.id, did });
    return peer;
  }
  hello(peer) {
    return {
      v: 1, peer: peer.id, you: peer.did,
      room: { name: this.name, host: this.host, maxPeers: this.maxPeers, video: peer.canVideo, lastN: { audio: this.lastN.audio, video: this.lastN.video } },
      speakers: this.speakers.list(),
      peers: [...this.peers.values()].filter((p) => p !== peer).map((p) => ({ peer: p.id, did: p.did })),
      producers: [...this.producers.entries()].filter(([, v]) => v.peer !== peer).map(([id, v]) => ({ producer: id, peer: v.peer.id, kind: v.kind, layers: v.layers })),
      rtpCapabilities: this.engineRoom.rtpCapabilities
    };
  }

  // The engine tells the room things the room did not ask for (a transport died, a consumer's layers changed).
  engineEvent(ev) {
    if (ev && ev.type === 'levels') return this.heard(ev.volumes);
    const peer = ev && this.peers.get(ev.peerId);
    if (!peer || peer.closed) return;
    if (ev.type === 'transport-lost') { this.leave(peer, 'media-lost').catch((e) => this.log('error', 'leave after media loss: ' + (e && e.message))); return; }
    if (ev.type === 'consumer-layers') { if (peer.consumers.has(ev.consumerId)) peer.send('consumer-layers', { consumer: ev.consumerId, spatial: ev.spatial, temporal: ev.temporal }); return; }
    if (ev.type === 'consumer-closed') { const pid = peer.consumers.get(ev.consumerId); if (pid !== undefined) { peer.consumers.delete(ev.consumerId); peer.consuming.delete(pid); peer.kinds.delete(ev.consumerId); peer.flowing.delete(ev.consumerId); } return; }
    if (ev.type === 'producer-closed') this.dropProducer(peer, ev.producerId);
  }
  // The media server says which audio producers were loud in the last interval (loudest first). Only audio producers of people in this room count.
  heard(volumes) {
    const ids = [];
    for (const v of Array.isArray(volumes) ? volumes : []) { const p = v && this.producers.get(v.producerId); if (p && p.kind === 'audio' && !p.peer.closed) ids.push(p.peer.id); }
    this.speakersChanged(this.speakers.report(ids, this.now()));
  }
  // tells everybody when the list changed, and sets a timer for the moment somebody next stops counting as speaking (the media server says nothing more once it is quiet)
  speakersChanged(changed) {
    if (changed) { const list = this.speakers.list(); for (const o of this.peers.values()) o.send('speakers', { peers: list }); }
    if (this.speakerTimer) { this.clearTimer(this.speakerTimer); this.speakerTimer = null; }
    const at = this.speakers.nextExpiry();
    if (at !== null && !this.closing) this.speakerTimer = this.setTimer(() => { this.speakerTimer = null; this.speakersChanged(this.speakers.expire(this.now())); }, Math.max(1, at - this.now()));
  }
  dropProducer(peer, producerId) {
    if (!peer.producers.has(producerId)) return false;
    const kind = peer.producers.get(producerId);
    peer.producers.delete(producerId); this.producers.delete(producerId);
    if (kind === 'audio') this.speakersChanged(this.speakers.remove(peer.id));
    for (const o of this.peers.values()) if (o !== peer) o.send('producer-removed', { producer: producerId, peer: peer.id });
    return true;
  }

  async leave(peer, reason) {
    if (peer.closed) return;
    peer.closed = true;
    this.peers.delete(peer.id); if (this.byDid.get(peer.did) === peer) this.byDid.delete(peer.did);
    this.speakersChanged(this.speakers.remove(peer.id));
    for (const id of [...peer.producers.keys()]) { peer.producers.delete(id); this.producers.delete(id); for (const o of this.peers.values()) o.send('producer-removed', { producer: id, peer: peer.id }); }
    for (const o of this.peers.values()) o.send('peer-left', { peer: peer.id });
    try { peer.send('closed', { reason: reason || 'left' }); } catch (e) { /* the connection is already gone */ }
    try { await this.engineRoom.closePeer(peer.id); } catch (e) { this.log('error', 'closing the media of a person who left: ' + (e && e.message)); }
    if (this.peers.size === 0 && !this.closing) { this.closing = true; this.onEmpty(this); }
  }
  async close(reason) {
    this.closing = true;
    if (this.speakerTimer) { this.clearTimer(this.speakerTimer); this.speakerTimer = null; }
    for (const p of [...this.peers.values()]) { p.closed = true; try { p.send('closed', { reason: reason || 'ended' }); } catch (e) { /* gone */ } }
    this.peers.clear(); this.byDid.clear(); this.producers.clear();
    try { await this.engineRoom.close(); } catch (e) { this.log('error', 'closing a room: ' + (e && e.message)); }
  }

  // One call of one person. Throws an RpcError for a refusal the person should read; anything else thrown is the media server's and is turned into a plain 500 by the caller.
  // A person's calls are taken strictly one at a time, in the order they arrived: a check made before an await is still true after it, and two calls sent
  // together cannot both pass a "not yet" check. A person who has more waiting than LIMITS.queuedCalls is refused.
  rpc(peer, op, a) {
    if (peer.queued >= LIMITS.queuedCalls) return Promise.reject(new RpcError(429, 'Too many calls at once.'));
    peer.queued++;
    // A media-server failure in a call whose person has gone meanwhile is the expected result of closing their things under it, not a fault: say "gone", not 500.
    const run = peer.chain.then(() => this.run(peer, op, a)).catch((e) => { if (peer.closed && !(e instanceof RpcError)) throw new RpcError(410, 'You are no longer in this call.'); throw e; });
    peer.chain = run.then(() => { peer.queued--; }, () => { peer.queued--; });
    return run;
  }
  async run(peer, op, a) {
    const alive = () => { if (peer.closed) throw new RpcError(410, 'You are no longer in this call.'); };
    alive();
    const own = (map, id) => { if (!map.has(id)) throw new RpcError(404, 'That is not yours or does not exist.'); return map.get(id); };
    // A consumer whose sender has just gone is still held here until the media server says it closed it. A call about it is "not there", before the media server is asked and
    // also when the sender goes while it is being asked (the media server then fails on a consumer that no longer exists, which is not the person's fault nor a fault to log).
    const gone = () => new RpcError(404, 'That is not yours or does not exist.');
    const viaConsumer = async (id, f) => {
      const pid = own(peer.consumers, id);
      if (!this.producers.has(pid)) throw gone();
      try { return await f(); } catch (e) { if (!(e instanceof RpcError) && !this.producers.has(pid)) throw gone(); throw e; }
    };
    switch (op) {
      case 'createTransport': {
        if (peer.transports.size >= LIMITS.transportsPerPeer || [...peer.transports.values()].some((t) => t.direction === a.direction)) throw new RpcError(409, 'You already have that transport.');
        const t = await this.engineRoom.createTransport(peer.id, a.direction);
        if (peer.closed) { await this.engineRoom.closePeer(peer.id); alive(); }
        peer.transports.set(t.id, { direction: a.direction, connected: false });
        return t;
      }
      case 'connectTransport': {
        const t = own(peer.transports, a.transportId);
        if (t.connected) throw new RpcError(409, 'That transport is already connected.');
        t.connected = true;     // before the await: a second connect arriving meanwhile is refused too
        try { await this.engineRoom.connectTransport(a.transportId, a.dtlsParameters); } catch (e) { t.connected = false; throw e; }
        return {};
      }
      case 'produce': {
        const t = own(peer.transports, a.transportId);
        if (t.direction !== 'send') throw new RpcError(409, 'Send with a send transport.');
        if (a.kind === 'video' && !peer.canVideo) throw new RpcError(403, 'This call carries no video.');
        const have = () => [...peer.producers.values()].filter((k) => k === a.kind).length;
        if (have() >= LIMITS.producersPerKind) throw new RpcError(409, 'You already send ' + a.kind + '.');
        const p = await this.engineRoom.produce(a.transportId, a.kind, a.rtpParameters);
        if (peer.closed) { await this.engineRoom.closePeer(peer.id); alive(); }
        peer.producers.set(p.id, a.kind); this.producers.set(p.id, { peer, kind: a.kind, layers: p.layers });
        for (const o of this.peers.values()) if (o !== peer) o.send('producer-added', { producer: p.id, peer: peer.id, kind: a.kind, layers: p.layers });
        return { id: p.id, layers: p.layers };
      }
      case 'closeProducer': {
        own(peer.producers, a.producerId);
        await this.engineRoom.closeProducer(a.producerId);
        this.dropProducer(peer, a.producerId);
        return {};
      }
      case 'consume': {
        const t = own(peer.transports, a.transportId);
        if (t.direction !== 'recv') throw new RpcError(409, 'Receive with a receive transport.');
        const src = this.producers.get(a.producerId);
        if (!src || src.peer === peer) throw new RpcError(404, 'That is not yours or does not exist.');
        if (peer.consuming.has(a.producerId)) throw new RpcError(409, 'You already receive that.');
        if (peer.consumers.size >= LIMITS.consumersPerPeer) throw new RpcError(429, 'You receive as much as is allowed.');
        peer.consuming.add(a.producerId);       // before the await, so two asks at once make one consumer
        let c;
        try { c = await this.engineRoom.consume(a.transportId, a.producerId, a.rtpCapabilities, a.spatialLayer); }
        catch (e) { peer.consuming.delete(a.producerId); throw e; }
        if (peer.closed || !this.producers.has(a.producerId)) { try { await this.engineRoom.closeConsumer(c.id); } catch (e) { /* closed with its peer */ } peer.consuming.delete(a.producerId); if (peer.closed) alive(); throw new RpcError(404, 'That is not yours or does not exist.'); }
        peer.consumers.set(c.id, a.producerId); peer.kinds.set(c.id, c.kind);
        return { id: c.id, producerId: a.producerId, kind: c.kind, type: c.type, rtpParameters: c.rtpParameters, layers: src.layers };
      }
      case 'resumeConsumer': {
        own(peer.consumers, a.consumerId);
        if (peer.flowing.has(a.consumerId)) return {};      // already flowing: nothing to count twice
        const kind = peer.kinds.get(a.consumerId);
        if ([...peer.flowing].filter((id) => peer.kinds.get(id) === kind).length >= this.lastN[kind]) throw new RpcError(409, 'This call sends you as much ' + kind + ' as it will at once (' + this.lastN[kind] + '). Pause one first.');
        await viaConsumer(a.consumerId, () => this.engineRoom.resumeConsumer(a.consumerId));
        if (peer.consumers.has(a.consumerId)) peer.flowing.add(a.consumerId);     // not if it was closed while the media server was resuming it
        return {};
      }
      case 'pauseConsumer': {
        await viaConsumer(a.consumerId, () => this.engineRoom.pauseConsumer(a.consumerId));      // the slot is given back only once the media server has really stopped it
        peer.flowing.delete(a.consumerId);
        return {};
      }
      case 'setLayers': {
        await viaConsumer(a.consumerId, () => this.engineRoom.setLayers(a.consumerId, a.spatialLayer, a.temporalLayer === undefined ? 2 : a.temporalLayer));
        return {};
      }
      case 'closeConsumer': {
        const pid = own(peer.consumers, a.consumerId);
        await this.engineRoom.closeConsumer(a.consumerId);
        peer.consumers.delete(a.consumerId); peer.consuming.delete(pid); peer.kinds.delete(a.consumerId); peer.flowing.delete(a.consumerId);
        return {};
      }
      case 'leave': await this.leave(peer, 'left'); return {};
      default: throw new RpcError(400, 'That is not a call this relay knows.');
    }
  }
}

// THE MEDIA SERVER INTERFACE (what lib/engine-mediasoup.js implements; any other media server must offer the same). `engine.createRoom(id, onEvent)` gives an
// engineRoom with these members, all promises unless said:
//   rtpCapabilities                         (a property) what the room's router can carry, as the client's media library wants it
//   createTransport(peerId, direction)      -> { id, iceParameters, iceCandidates, dtlsParameters }
//   connectTransport(transportId, dtlsParameters)
//   produce(transportId, kind, rtpParameters)      -> { id, layers }  (layers: how many simulcast layers the sender sends)
//   closeProducer(producerId)
//   consume(transportId, producerId, rtpCapabilities, spatialLayer?)   -> { id, kind, type, rtpParameters }  (created paused; at the asked layer when there is one)
//   resumeConsumer(id)   pauseConsumer(id)   setLayers(id, spatial, temporal)   closeConsumer(id)
//   closePeer(peerId)                       closes everything that person has
//   close()                                 closes the whole room
//   stats()                                 (synchronous) { transports, producers, consumers }: what the media server holds, so a test can see nothing is left behind
// and calls onEvent({ type, peerId, ... }) for: 'transport-lost' { transportId }, 'consumer-layers' { consumerId, spatial, temporal }, 'consumer-closed' { consumerId },
// 'producer-closed' { producerId }, 'levels' { volumes: [{ producerId, volume }] } (the audio producers that were loud in the last interval, loudest first; no peerId).
// Nothing is said when nobody is: the room ends a person's turn by its own timer, so the media server's "silence" is not used.

module.exports = { Room, Peer };
