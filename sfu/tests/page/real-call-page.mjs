// The page the real-browser test drives (tests/real-call.mjs): joins a call with the client library, sends a drawn camera as simulcast and a tone as audio,
// takes everybody else's audio and video as they appear, and reports what arrived. The camera is a canvas (the headless build's own fake camera ends its track
// at once): same encoders and RTP path as a real camera, not a real camera.
import { joinCall } from '../../client/keo-sfu-client.mjs';

let call = null, name = '', fol = null, gainNode = null;
const log = [], mine = new Map(), got = new Map(), shownProducers = new Set();   // got: producerId -> { consumer, kind, peer }
const holder = document.createElement('div'); document.body.appendChild(holder);
const note = (s) => log.push(s);

async function takeOne(p, spatial) {
  if (got.has(p.producer)) return;
  got.set(p.producer, { pending: true });
  try {
    const r = await call.consume(p.producer, p.kind === 'video' && spatial !== undefined ? { spatialLayer: spatial } : undefined);
    got.set(p.producer, { consumer: r.consumer, kind: p.kind, peer: p.peer, info: r.info });
    const el = document.createElement(p.kind === 'video' ? 'video' : 'audio'); el.autoplay = true; el.muted = p.kind === 'video'; el.playsInline = true; if (p.kind === 'video') { el.width = 160; el.height = 90; }
    el.srcObject = new MediaStream([r.track]); holder.appendChild(el); el.play().catch(() => {});
  } catch (e) { got.delete(p.producer); note('consume failed: ' + e.message); }
}

// o: { relay, ticket, who, send, w, h, kbps: [low, mid, high], sim, startLayer, e2ee: { space, epoch, keyHex } | unencrypted: true | neither (the client must then refuse to send or take media),
//      follow: undefined (take everything the old way) | an options object for call.follow() (take what the last-N rules say), speaking: false makes the tone silent until setSpeaking(true) }
// An element is made for every stream the first time it flows, so the browser decodes it.
function show(e) {
  if (e.shown) return; e.shown = true;
  const el = document.createElement(e.kind === 'video' ? 'video' : 'audio'); el.autoplay = true; el.muted = e.kind === 'video'; el.playsInline = true; if (e.kind === 'video') { el.width = 160; el.height = 90; }
  el.srcObject = new MediaStream([e.track]); holder.appendChild(el); el.play().catch(() => {});
}
window.go = async (o) => {
  name = o.who;
  let e2ee;
  if (o.e2ee) {
    const key = new Uint8Array(o.e2ee.keyHex.match(/../g).map((h) => parseInt(h, 16)));
    e2ee = { worker: new Worker('/frame-worker.js'), space: o.e2ee.space, epoch: o.e2ee.epoch, keys: { [o.e2ee.epoch]: key } };
    window.__worker = e2ee.worker;
  }
  call = await joinCall({ relay: o.relay, ticket: o.ticket, e2ee, unencrypted: o.unencrypted === true });
  if (o.follow) {
    fol = call.follow(o.follow);
    fol.on('flow', (d) => { note('flow ' + d.kind + ' ' + d.peer + ' ' + d.flowing); const e = { kind: d.kind, track: d.track, shown: false, producer: d.producer }; if (d.flowing && !shownProducers.has(d.producer)) { shownProducers.add(d.producer); show(e); } });
    fol.on('error', (d) => note('follow error ' + JSON.stringify(d)));
  } else {
  call.on('producer-added', (p) => takeOne(p, o.startLayer));
  call.on('producer-removed', (p) => { const g = got.get(p.producer); if (g && g.consumer) { g.consumer.close(); } got.delete(p.producer); note('removed ' + p.producer); });
  }
  call.on('peer-left', (p) => note('left ' + p.peer));
  call.on('peer-joined', (p) => note('joined ' + p.peer));
  call.on('closed', (d) => note('closed ' + d.reason));
  call.on('lost', (d) => note('lost ' + d.reason));
  call.on('consumer-layers', (d) => note('layers ' + d.consumerId + ' ' + d.spatial));
  if (!o.follow) for (const p of call.hello.producers) await takeOne(p, o.startLayer);
  if (o.send && !o.e2ee && o.unencrypted !== true) { try { await call.send({ audio: null }); return { sending: false, refused: false }; } catch (e) { return { sending: false, refused: true, message: e.message }; } }
  if (!o.send) return { sending: false, you: call.hello.you };
  const { w, h, kbps } = o;
  const cv = document.createElement('canvas'); cv.width = w; cv.height = h; holder.appendChild(cv);
  const g = cv.getContext('2d'); let t = 0;
  const draw = () => { t++; g.fillStyle = `hsl(${(t * 2) % 360},50%,30%)`; g.fillRect(0, 0, w, h);
    for (let i = 0; i < 12; i++) { g.fillStyle = `hsl(${(i * 30 + t * 3) % 360},80%,60%)`; g.beginPath(); g.arc((i * 97 + t * (2 + i)) % w, (i * 53 + t * (1 + i / 2)) % h, 20 + i * 3, 0, 7); g.fill(); }
    for (let i = 0; i < 300; i++) { g.fillStyle = `rgba(${Math.random() * 255 | 0},${Math.random() * 255 | 0},${Math.random() * 255 | 0},0.5)`; g.fillRect(Math.random() * w, Math.random() * h, 3, 3); } };
  setInterval(draw, 1000 / 30); draw();
  const ac = new AudioContext(); const osc = ac.createOscillator(); const dest = ac.createMediaStreamDestination(); gainNode = ac.createGain(); gainNode.gain.value = o.speaking === false ? 0 : 1; osc.connect(gainNode); gainNode.connect(dest); osc.start(); await ac.resume();
  const vt = cv.captureStream(30).getVideoTracks()[0], at = dest.stream.getAudioTracks()[0];
  const simulcast = o.sim
    ? [{ rid: 'r0', scaleResolutionDownBy: 4, maxBitrate: kbps[0] * 1000 }, { rid: 'r1', scaleResolutionDownBy: 2, maxBitrate: kbps[1] * 1000 }, { rid: 'r2', scaleResolutionDownBy: 1, maxBitrate: kbps[2] * 1000 }]
    : [{ maxBitrate: kbps[0] * 1000 }];
  const out = await call.send({ video: vt, audio: at, simulcast, codecOptions: { videoGoogleStartBitrate: o.sim ? kbps[2] : kbps[0] } });
  return { sending: true, you: call.hello.you, videoId: out.video.id, audioId: out.audio.id };
};

window.setSpeaking = (on) => { gainNode.gain.value = on ? 1 : 0; };
window.peerId = () => call.hello.peer;
window.speakersSeen = () => call.state.speakers.slice();
window.pin = (peer) => fol.pin(peer);
// what the controller holds now, and what each stream has received so far (per consumer, so a test can tell whose picture is whose)
window.followState = async () => {
  const out = [];
  for (const e of fol.entries()) {
    const rep = await e.consumer.getStats(); let r = null;
    for (const x of rep.values()) if (x.type === 'inbound-rtp') r = x;
    out.push({ peer: e.peer, kind: e.kind, flowing: e.flowing, layer: e.layer, consumer: e.consumer.id, producer: e.producer, bytes: r ? r.bytesReceived : 0, packets: r ? r.packetsReceived : 0, dec: r && r.framesDecoded || 0, w: r && r.frameWidth || 0, samples: r && r.totalSamplesReceived || 0, level: r && r.audioLevel || 0 });
  }
  return out;
};
window.setAllLayers = async (spatial) => { for (const [, g] of got) if (g.consumer && g.kind === 'video') await call.setLayers(g.consumer.id, spatial); };
window.consumeRefused = async (producerId) => { try { await call.consume(producerId); return 'accepted'; } catch (e) { return e.status + ' ' + e.message; } };
window.rawRpc = async (op, args) => { try { return { ok: true, result: await call.rpc(op, args) }; } catch (e) { return { ok: false, status: e.status, error: e.message }; } };
window.leave = () => call.leave();
window.workerCounts = () => call.workerCounts();
// a key change in the middle of the call: hexByEpoch is { epoch: keyHex }; resolves with what the worker now holds, or rejects as the worker refuses
window.setKeys = (epoch, hexByEpoch) => { const keys = {}; for (const [e, h] of Object.entries(hexByEpoch)) keys[e] = new Uint8Array(h.match(/../g).map((x) => parseInt(x, 16))); return call.setKeys({ epoch, keys }); };
window.setKeysBad = async () => { try { await call.setKeys({ epoch: 9, keys: { 9: new Uint8Array(5) } }); return 'accepted'; } catch (e) { return 'refused: ' + e.message; } };
window.tryConsume = async (producerId) => { try { await call.consume(producerId); return 'accepted'; } catch (e) { return 'refused: ' + e.message; } };
window.producerIds = () => [...call.state.producers.keys()];
window.log = () => log.slice();
window.ended = () => call ? call.ended : null;
window.state = () => ({ peers: [...call.state.peers.keys()], producers: [...call.state.producers.keys()], consuming: [...got.entries()].filter(([, g]) => g.consumer).map(([id, g]) => ({ id, kind: g.kind, peer: g.peer, type: g.info.type })) });
window.stats = async () => {
  const s = await call.stats(), out = { inV: [], inA: [], outV: [] };
  if (s.recv) for (const r of s.recv.values()) {
    // ssrc 1234 is mediasoup's own bandwidth probe stream, not a person's video
    if (r.type === 'inbound-rtp' && r.kind === 'video' && r.ssrc !== 1234) out.inV.push({ ssrc: r.ssrc, bytes: r.bytesReceived, pk: r.packetsReceived, lost: r.packetsLost, dec: r.framesDecoded, w: r.frameWidth, h: r.frameHeight });
    if (r.type === 'inbound-rtp' && r.kind === 'audio') out.inA.push({ packets: r.packetsReceived, samples: r.totalSamplesReceived, level: r.audioLevel, energy: r.totalAudioEnergy });
  }
  if (s.send) for (const r of s.send.values()) if (r.type === 'outbound-rtp' && r.kind === 'video') out.outV.push({ rid: r.rid || '', bytes: r.bytesSent, frames: r.framesEncoded, w: r.frameWidth, h: r.frameHeight, qlr: r.qualityLimitationReason });
  return out;
};
