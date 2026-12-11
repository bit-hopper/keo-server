'use strict';
// What a client may say to the relay, and how much. This is the interface keo defines: the messages below do not name the media server underneath (the blobs
// `rtpParameters`, `rtpCapabilities`, `dtlsParameters` and the transport answers are the media layer's and pass through untouched; everything else is ours),
// so a different media server can sit behind the same messages.
//
// THE CALLS (POST /v1/rpc with { op, args }, the session id as the bearer; each answers { ok: true, result } or { ok: false, error }):
//   createTransport { direction: 'send' | 'recv' }                                  -> the transport's answer: { id, iceParameters, iceCandidates, dtlsParameters }
//   connectTransport { transportId, dtlsParameters }                                 -> {}
//   produce { transportId, kind: 'audio' | 'video', rtpParameters }                  -> { id, layers }
//   closeProducer { producerId }                                                     -> {}
//   consume { transportId, producerId, rtpCapabilities, spatialLayer? }              -> { id, producerId, kind, type, rtpParameters, layers }   (starts paused)
//   resumeConsumer { consumerId }                                                    -> {}   (409 when that many of that kind already flow to you: hello.room.lastN says how many)
//   pauseConsumer { consumerId }                                                     -> {}   (gives the slot back)
//   setLayers { consumerId, spatialLayer, temporalLayer? }                           -> {}
//   closeConsumer { consumerId }                                                     -> {}
//   leave {}                                                                         -> {}
// THE EVENTS (GET /v1/events, server-sent events, the ticket as the bearer): hello, peer-joined, peer-left, producer-added, producer-removed, consumer-layers, speakers, closed.
//   speakers { peers: [peer id] }: who is speaking now, newest first; sent when the list changes (hello carries the first one as `speakers`), to everybody including the speakers.
// Each event's data is a JSON object with `n`, a number that rises by one for each event of that connection (hello is 0): a client that sees a gap knows it missed one.
const ID_RE = /^[A-Za-z0-9_-]{1,64}$/;
const isObj = (x) => x !== null && typeof x === 'object' && !Array.isArray(x);
const isId = (x) => typeof x === 'string' && ID_RE.test(x);
const isLayer = (x) => Number.isInteger(x) && x >= 0 && x <= 2;

// What one peer and one room may hold. The room's size is the relay's setting (config.maxPeers); these are per peer.
const LIMITS = {
  body: 64 * 1024,               // bytes of one call; a real call is a few kilobytes (rtpParameters of a simulcast video are the largest, about 3)
  transportsPerPeer: 2,          // one to send with, one to receive with
  producersPerKind: 1,           // one audio and one video (a second video for a shared screen comes with the screen)
  consumersPerPeer: 64,
  queuedCalls: 32,               // calls of one peer waiting their turn
  rate: { capacity: 60, perSec: 20 }
};

// exact keys: a call carries what it needs and nothing else, so a field a later version gives meaning to cannot arrive early
function keys(a, required, optional) {
  if (!isObj(a)) return false;
  const ks = Object.keys(a);
  return required.every((k) => ks.indexOf(k) >= 0) && ks.every((k) => required.indexOf(k) >= 0 || (optional || []).indexOf(k) >= 0);
}
const VALIDATORS = {
  createTransport: (a) => keys(a, ['direction']) && (a.direction === 'send' || a.direction === 'recv'),
  connectTransport: (a) => keys(a, ['transportId', 'dtlsParameters']) && isId(a.transportId) && isObj(a.dtlsParameters),
  produce: (a) => keys(a, ['transportId', 'kind', 'rtpParameters']) && isId(a.transportId) && (a.kind === 'audio' || a.kind === 'video') && isObj(a.rtpParameters),
  closeProducer: (a) => keys(a, ['producerId']) && isId(a.producerId),
  consume: (a) => keys(a, ['transportId', 'producerId', 'rtpCapabilities'], ['spatialLayer']) && isId(a.transportId) && isId(a.producerId) && isObj(a.rtpCapabilities) && (a.spatialLayer === undefined || isLayer(a.spatialLayer)),
  resumeConsumer: (a) => keys(a, ['consumerId']) && isId(a.consumerId),
  pauseConsumer: (a) => keys(a, ['consumerId']) && isId(a.consumerId),
  setLayers: (a) => keys(a, ['consumerId', 'spatialLayer'], ['temporalLayer']) && isId(a.consumerId) && isLayer(a.spatialLayer) && (a.temporalLayer === undefined || isLayer(a.temporalLayer)),
  closeConsumer: (a) => keys(a, ['consumerId']) && isId(a.consumerId),
  leave: (a) => keys(a, [])
};
const OPS = Object.keys(VALIDATORS);

// null when the call is well formed, else a sentence
function callError(op, args) {
  if (typeof op !== 'string' || !Object.prototype.hasOwnProperty.call(VALIDATORS, op)) return 'That is not a call this relay knows.';
  return VALIDATORS[op](args === undefined ? {} : args) ? null : 'That call is not well formed.';
}

// A failure with the status the client sees. `message` is for the person: it never carries the media server's own text.
class RpcError extends Error { constructor(status, message) { super(message); this.status = status; } }

// A token bucket: `take()` is true when a call may proceed now.
class Bucket {
  constructor(capacity, perSec, now) { this.capacity = capacity; this.perSec = perSec; this.tokens = capacity; this.now = now || Date.now; this.at = this.now(); }
  take() {
    const t = this.now();
    this.tokens = Math.min(this.capacity, this.tokens + (t - this.at) / 1000 * this.perSec); this.at = t;
    if (this.tokens < 1) return false;
    this.tokens -= 1; return true;
  }
}

module.exports = { ID_RE, LIMITS, OPS, callError, isId, isObj, RpcError, Bucket };
