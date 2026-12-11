'use strict';
// The media server behind the interface at the end of room.js: mediasoup, one worker process (one core) and one router per room.
// Nothing outside this file names mediasoup. What it takes from the outside is already checked (protocol.js, room.js); what it adds is the rules that
// only the media layer can judge: how many layers a sender may send, whether a person's device can receive a producer, and the bit-rate ceilings.
const mediasoup = require('mediasoup');
const { RpcError } = require('./protocol.js');

// What the first version carries: opus for audio and VP8 for video (the codecs the capacity measurements were made with). VP9, AV1 and H.264 are not offered.
const MEDIA_CODECS = [
  { kind: 'audio', mimeType: 'audio/opus', clockRate: 48000, channels: 2 },
  { kind: 'video', mimeType: 'video/VP8', clockRate: 90000 }
];
const MAX_LAYERS = 3;

class MediasoupEngine {
  // o: { workerBin (a path already checked by worker-bin.js), listenIp, announceIp (what a browser is told to send to; null = the listen address),
  //      rtcMinPort, rtcMaxPort, maxIncomingBitrate (bit/s per sender, default 6 Mb/s), initialOutgoingBitrate, logLevel, onDied (fn(error)),
  //      speakerIntervalMs (how often loud audio is looked for, default 500), speakerThresholdDb (quieter than this is not speech, default -60) }
  static async create(o) {
    const worker = await mediasoup.createWorker({ logLevel: o.logLevel || 'warn', rtcMinPort: o.rtcMinPort, rtcMaxPort: o.rtcMaxPort, workerBin: o.workerBin });
    return new MediasoupEngine(worker, o);
  }
  constructor(worker, o) {
    this.worker = worker; this.o = o; this.rooms = new Set(); this.closed = false;
    worker.on('died', (err) => { this.closed = true; if (o.onDied) o.onDied(err); });
  }
  get pid() { return this.worker.pid; }
  async createRoom(id, onEvent) {
    if (this.closed) throw new Error('The media worker is gone.');
    const router = await this.worker.createRouter({ mediaCodecs: MEDIA_CODECS });
    const room = new MediasoupRoom(router, this.o, onEvent, () => this.rooms.delete(room));
    try { await room.watchSpeakers(); } catch (e) { router.close(); throw e; }
    this.rooms.add(room);
    return room;
  }
  async close() {
    this.closed = true;
    for (const r of [...this.rooms]) await r.close();
    this.worker.close();
  }
}

class MediasoupRoom {
  constructor(router, o, onEvent, onClose) {
    this.router = router; this.o = o; this.onEvent = onEvent || (() => {}); this.onClose = onClose;
    this.transports = new Map();     // id -> { t, peerId }
    this.producers = new Map();      // id -> { p, peerId, layers }
    this.consumers = new Map();      // id -> { c, peerId }
    this.closed = false;
  }
  get rtpCapabilities() { return this.router.rtpCapabilities; }
  // Loud audio is found by the media server itself from the level each sender puts in the RTP header (which frame encryption leaves in the clear), so this works on sealed
  // audio and reads nothing of it. The top few that were loud come as 'levels'; "nobody was" is not passed on (the room ends a turn by its own timer).
  async watchSpeakers() {
    this.levels = await this.router.createAudioLevelObserver({ maxEntries: 3, threshold: this.o.speakerThresholdDb === undefined ? -60 : this.o.speakerThresholdDb, interval: this.o.speakerIntervalMs || 500 });
    this.levels.on('volumes', (vs) => this.onEvent({ type: 'levels', volumes: vs.map((v) => ({ producerId: v.producer.id, volume: v.volume })) }));
  }
  stats() { return { transports: this.transports.size, producers: this.producers.size, consumers: this.consumers.size }; }

  async createTransport(peerId, direction) {
    const ip = this.o.listenIp || '127.0.0.1', announcedAddress = this.o.announceIp || undefined;
    const t = await this.router.createWebRtcTransport({
      listenInfos: [{ protocol: 'udp', ip, announcedAddress }, { protocol: 'tcp', ip, announcedAddress }],
      enableUdp: true, enableTcp: true, preferUdp: true,
      initialAvailableOutgoingBitrate: this.o.initialOutgoingBitrate || 8000000
    });
    if (direction === 'send') await t.setMaxIncomingBitrate(this.o.maxIncomingBitrate || 6000000);
    this.transports.set(t.id, { t, peerId });
    t.observer.on('close', () => this.transports.delete(t.id));
    // a transport whose secure channel failed or was closed (the tab went away, the network died) is the end of that person's media
    t.on('dtlsstatechange', (state) => { if (state === 'failed' || state === 'closed') this.onEvent({ type: 'transport-lost', peerId, transportId: t.id }); });
    return { id: t.id, iceParameters: t.iceParameters, iceCandidates: t.iceCandidates, dtlsParameters: t.dtlsParameters };
  }
  tr(id) { const x = this.transports.get(id); if (!x) throw new RpcError(404, 'That is not yours or does not exist.'); return x.t; }
  async connectTransport(id, dtlsParameters) { await this.tr(id).connect({ dtlsParameters }); }

  async produce(transportId, kind, rtpParameters) {
    const enc = rtpParameters.encodings;
    if (!Array.isArray(enc) || enc.length < 1 || enc.length > (kind === 'video' ? MAX_LAYERS : 1)) throw new RpcError(400, 'That is more layers than this relay takes.');
    const x = this.transports.get(transportId);
    if (!x) throw new RpcError(404, 'That is not yours or does not exist.');
    const p = await x.t.produce({ kind, rtpParameters });
    const layers = enc.length;
    this.producers.set(p.id, { p, peerId: x.peerId, layers });
    p.observer.on('close', () => this.producers.delete(p.id));
    if (kind === 'audio' && this.levels) await this.levels.addProducer({ producerId: p.id });
    p.on('transportclose', () => this.onEvent({ type: 'producer-closed', peerId: x.peerId, producerId: p.id }));
    return { id: p.id, layers };
  }
  async closeProducer(id) { const x = this.producers.get(id); if (x) x.p.close(); }

  async consume(transportId, producerId, rtpCapabilities, spatialLayer) {
    const x = this.transports.get(transportId), src = this.producers.get(producerId);
    if (!x || !src) throw new RpcError(404, 'That is not yours or does not exist.');
    if (!this.router.canConsume({ producerId, rtpCapabilities })) throw new RpcError(409, 'Your device cannot receive that.');
    // a layer is only asked of a sender that sends layers; for a single layer the question has no meaning
    const preferredLayers = spatialLayer !== undefined && src.layers > 1 ? { spatialLayer: Math.min(spatialLayer, src.layers - 1), temporalLayer: 2 } : undefined;
    const c = await x.t.consume({ producerId, rtpCapabilities, paused: true, preferredLayers });
    this.consumers.set(c.id, { c, peerId: x.peerId });
    c.observer.on('close', () => this.consumers.delete(c.id));
    c.on('producerclose', () => this.onEvent({ type: 'consumer-closed', peerId: x.peerId, consumerId: c.id }));
    c.on('layerschange', (l) => this.onEvent({ type: 'consumer-layers', peerId: x.peerId, consumerId: c.id, spatial: l ? l.spatialLayer : null, temporal: l ? l.temporalLayer : null }));
    return { id: c.id, kind: c.kind, type: c.type, rtpParameters: c.rtpParameters };
  }
  cs(id) { const x = this.consumers.get(id); if (!x) throw new RpcError(404, 'That is not yours or does not exist.'); return x.c; }
  async resumeConsumer(id) { await this.cs(id).resume(); }
  async pauseConsumer(id) { await this.cs(id).pause(); }
  async setLayers(id, spatial, temporal) {
    const c = this.cs(id);
    if (c.type === 'simple') throw new RpcError(409, 'That sender sends one layer.');
    await c.setPreferredLayers({ spatialLayer: spatial, temporalLayer: temporal });
  }
  async closeConsumer(id) { const x = this.consumers.get(id); if (x) x.c.close(); }

  // closing a person's transports closes their producers and consumers with them
  async closePeer(peerId) { for (const { t, peerId: pid } of [...this.transports.values()]) if (pid === peerId) t.close(); }
  async close() {
    if (this.closed) return; this.closed = true;
    this.router.close();
    this.transports.clear(); this.producers.clear(); this.consumers.clear();
    this.onClose();
  }
}

module.exports = { MediasoupEngine, MediasoupRoom, MEDIA_CODECS, MAX_LAYERS };
