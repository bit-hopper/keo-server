'use strict';
// A stand-in for the media server, following the interface at the end of lib/room.js, so the room's and the relay's rules can be tested with no media at all.
// It keeps what it was asked to hold (so a test can see that nothing is left behind), can be told to fail or to wait, and can send the room the events a
// real media server sends. It is NOT a model of mediasoup: it checks nothing a real one would.
class FakeRoom {
  constructor(id, onEvent, engine) {
    this.id = id; this.onEvent = onEvent; this.engine = engine; this.n = 0; this.closed = false;
    this.rtpCapabilities = { codecs: [{ mimeType: 'audio/opus' }, { mimeType: 'video/VP8' }] };
    this.transports = new Map(); this.producers = new Map(); this.consumers = new Map();   // id -> { peerId, ... }
    this.calls = [];     // [op, ...args] in the order the room made them
    this.fail = {};      // op -> Error to throw
    this.gate = {};      // op -> a promise the call waits for (a test resolves it)
  }
  stats() { return { transports: this.transports.size, producers: this.producers.size, consumers: this.consumers.size }; }
  async step(op, args) {
    this.calls.push([op].concat(args));
    if (this.gate[op]) await this.gate[op];
    if (this.fail[op]) throw this.fail[op];
  }
  async createTransport(peerId, direction) { await this.step('createTransport', [peerId, direction]); const id = 'tr' + (++this.n); this.transports.set(id, { peerId, direction }); return { id, iceParameters: { u: 1 }, iceCandidates: [], dtlsParameters: { fingerprints: [] } }; }
  async connectTransport(id, dtls) { await this.step('connectTransport', [id, dtls]); }
  async produce(transportId, kind, rtpParameters) {
    await this.step('produce', [transportId, kind, rtpParameters]);
    const t = this.transports.get(transportId); if (!t) throw new Error('no such transport');
    const id = 'pr' + (++this.n), layers = kind === 'video' ? Math.max(1, (rtpParameters.encodings || []).length) : 1;
    this.producers.set(id, { peerId: t.peerId, kind, layers }); return { id, layers };
  }
  async closeProducer(id) { await this.step('closeProducer', [id]); this.dropProducer(id); }
  dropProducer(id) {
    this.producers.delete(id);
    for (const [cid, c] of [...this.consumers]) if (c.producerId === id) { this.consumers.delete(cid); this.onEvent({ type: 'consumer-closed', peerId: c.peerId, consumerId: cid }); }
  }
  async consume(transportId, producerId, caps, spatial) {
    await this.step('consume', [transportId, producerId, spatial]);
    const t = this.transports.get(transportId), p = this.producers.get(producerId); if (!t || !p) throw new Error('no such transport or producer');
    const id = 'co' + (++this.n); this.consumers.set(id, { peerId: t.peerId, producerId, spatial, resumed: false, layers: null });
    return { id, kind: p.kind, type: p.layers > 1 ? 'simulcast' : 'simple', rtpParameters: { codecs: [], encodings: [{ ssrc: 1 }] } };
  }
  async resumeConsumer(id) { await this.step('resumeConsumer', [id]); this.consumers.get(id).resumed = true; }
  async pauseConsumer(id) { await this.step('pauseConsumer', [id]); this.consumers.get(id).resumed = false; }
  async setLayers(id, spatial, temporal) { await this.step('setLayers', [id, spatial, temporal]); this.consumers.get(id).layers = { spatial, temporal }; }
  async closeConsumer(id) { await this.step('closeConsumer', [id]); this.consumers.delete(id); }
  async closePeer(peerId) {
    this.calls.push(['closePeer', peerId]);
    for (const [id, p] of [...this.producers]) if (p.peerId === peerId) this.dropProducer(id);
    for (const [id, c] of [...this.consumers]) if (c.peerId === peerId) this.consumers.delete(id);
    for (const [id, t] of [...this.transports]) if (t.peerId === peerId) this.transports.delete(id);
  }
  async close() { this.calls.push(['close']); this.closed = true; this.transports.clear(); this.producers.clear(); this.consumers.clear(); }
  // what a real media server sends up on its own
  emit(ev) { this.onEvent(ev); }
}
class FakeEngine {
  constructor() { this.rooms = []; this.failCreate = null; }
  async createRoom(id, onEvent) { if (this.failCreate) throw this.failCreate; const r = new FakeRoom(id, onEvent, this); this.rooms.push(r); return r; }
  async close() { this.closed = true; }
}
module.exports = { FakeEngine, FakeRoom };
