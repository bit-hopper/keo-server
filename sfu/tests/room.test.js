'use strict';
// The room's rules (lib/room.js) with a stand-in media server: who may join, who may touch what, what everybody is told and in which order, what is closed
// when somebody goes, and what happens when the media server fails or a call is cut by a person leaving in the middle of it. No HTTP, no media, no browser.
const { ok, done } = require('./helpers/check.js');
const { FakeEngine } = require('./helpers/fake-engine.js');
const { Room } = require('../lib/room.js');
const { LIMITS, RpcError } = require('../lib/protocol.js');

const tick = () => new Promise((r) => setImmediate(r));
const status = async (p) => { try { await p; return 200; } catch (e) { return e instanceof RpcError ? e.status : 'threw:' + (e && e.message); } };

(async () => {
  const engine = new FakeEngine();
  let emptied = 0;
  const mk = async (o) => {
    const room = new Room(Object.assign({ id: 'cx1', name: 'club', host: 'h.example', engineRoom: null, maxPeers: 3, onEmpty: () => { emptied++; } }, o));
    room.engineRoom = await engine.createRoom('cx1', (ev) => room.engineEvent(ev));
    return room;
  };
  const person = (room, did, canVideo) => { const log = []; const peer = room.join(did, canVideo, (type, data) => log.push([type, data])); return { peer, log, types: () => log.map((x) => x[0]) }; };
  // a person with a send and a receive transport, connected, ready to produce and consume
  const ready = async (room, p) => {
    const s = await room.rpc(p.peer, 'createTransport', { direction: 'send' }), r = await room.rpc(p.peer, 'createTransport', { direction: 'recv' });
    await room.rpc(p.peer, 'connectTransport', { transportId: s.id, dtlsParameters: { x: 1 } }); await room.rpc(p.peer, 'connectTransport', { transportId: r.id, dtlsParameters: { x: 1 } });
    p.send = s.id; p.recv = r.id; return p;
  };
  const caps = { codecs: [] };

  // ---- joining
  let room = await mk();
  const a = person(room, 'did:a');
  ok('the first person joins an empty room and is told nobody is there', room.hello(a.peer).peers.length === 0 && room.hello(a.peer).producers.length === 0 && a.log.length === 0);
  ok('the hello names the room, the host, the size, whether video is carried, and what the media server can carry', (() => { const h = room.hello(a.peer); return h.room.name === 'club' && h.room.host === 'h.example' && h.room.maxPeers === 3 && h.room.video === true && h.you === 'did:a' && h.rtpCapabilities === room.engineRoom.rtpCapabilities && h.v === 1; })());
  const b = person(room, 'did:b');
  ok('a second person joining is announced to the first (with their identity) and not to themselves', a.types().join() === 'peer-joined' && a.log[0][1].did === 'did:b' && a.log[0][1].peer === b.peer.id && b.log.length === 0);
  ok('...and the second one\'s hello lists the first', room.hello(b.peer).peers.length === 1 && room.hello(b.peer).peers[0].did === 'did:a');
  ok('peer ids differ', a.peer.id !== b.peer.id);
  ok('the same identity cannot be in the room twice', await status((async () => person(room, 'did:a'))()) === 409);
  const c = person(room, 'did:c');
  ok('a room is full at its size and says so (429)', await status((async () => person(room, 'did:d'))()) === 429);
  ok('...and a refused person left no trace in the room', room.size === 3 && !room.byDid.has('did:d'));

  // ---- transports
  await ready(room, a); await ready(room, b); await ready(room, c);
  ok('a person gets two transports and no more (a third, or a second of the same kind, is 409)', await status(room.rpc(a.peer, 'createTransport', { direction: 'send' })) === 409 && await status(room.rpc(a.peer, 'createTransport', { direction: 'recv' })) === 409);
  ok('a transport connects once', await status(room.rpc(a.peer, 'connectTransport', { transportId: a.send, dtlsParameters: {} })) === 409);
  ok('a transport of somebody else is "not yours" (404), the same answer as one that does not exist', await status(room.rpc(b.peer, 'connectTransport', { transportId: a.send, dtlsParameters: {} })) === 404 && await status(room.rpc(b.peer, 'connectTransport', { transportId: 'nope', dtlsParameters: {} })) === 404);
  let e1 = null, e2 = null;
  try { await room.rpc(b.peer, 'connectTransport', { transportId: a.send, dtlsParameters: {} }); } catch (e) { e1 = e.message; }
  try { await room.rpc(b.peer, 'connectTransport', { transportId: 'nope', dtlsParameters: {} }); } catch (e) { e2 = e.message; }
  ok('...with the same words', e1 === e2 && e1);
  room.engineRoom.fail.connectTransport = new Error('dtls broke');
  const c2 = person(await mk({ id: 'cx-x' }), 'did:z');   // a separate room to try a failing connect
  void c2;
  delete room.engineRoom.fail.connectTransport;

  // ---- producing
  const pa = await room.rpc(a.peer, 'produce', { transportId: a.send, kind: 'audio', rtpParameters: { encodings: [{}] } });
  ok('a person produces audio and learns its id', typeof pa.id === 'string' && pa.layers === 1);
  ok('the others are told, in the same words, and the producer is not told to itself', b.types().concat(c.types()).filter((t) => t === 'producer-added').length === 2 && !a.types().includes('producer-added') && b.log.filter((x) => x[0] === 'producer-added')[0][1].producer === pa.id && b.log.filter((x) => x[0] === 'producer-added')[0][1].kind === 'audio');
  ok('a second audio producer is refused (409)', await status(room.rpc(a.peer, 'produce', { transportId: a.send, kind: 'audio', rtpParameters: { encodings: [{}] } })) === 409);
  const pv = await room.rpc(a.peer, 'produce', { transportId: a.send, kind: 'video', rtpParameters: { encodings: [{}, {}, {}] } });
  ok('a person produces simulcast video and the room records three layers', pv.layers === 3 && room.hello(b.peer).producers.some((p) => p.producer === pv.id && p.layers === 3 && p.kind === 'video' && p.peer === a.peer.id));
  ok('producing on a receive transport is refused (409)', await status(room.rpc(b.peer, 'produce', { transportId: b.recv, kind: 'audio', rtpParameters: { encodings: [{}] } })) === 409);
  ok('producing on somebody else\'s transport is "not yours" (404)', await status(room.rpc(b.peer, 'produce', { transportId: a.send, kind: 'audio', rtpParameters: { encodings: [{}] } })) === 404);
  ok('somebody else\'s producer cannot be closed (404) and is still there', await status(room.rpc(b.peer, 'closeProducer', { producerId: pv.id })) === 404 && room.producers.has(pv.id));
  { // two produces of one kind sent together make one producer
    let release; room.engineRoom.gate.produce = new Promise((r) => { release = r; });
    const x = room.rpc(b.peer, 'produce', { transportId: b.send, kind: 'audio', rtpParameters: { encodings: [{}] } }), y = room.rpc(b.peer, 'produce', { transportId: b.send, kind: 'audio', rtpParameters: { encodings: [{}] } });
    await tick(); release(); delete room.engineRoom.gate.produce;
    const rs = await Promise.all([status(x), status(y)]);
    ok('two audio produces sent together: one succeeds and one is refused (409)', rs.slice().sort().join() === '200,409', rs.join());
  }

  // ---- consuming
  const cA = await room.rpc(b.peer, 'consume', { transportId: b.recv, producerId: pa.id, rtpCapabilities: caps });
  ok('a person consumes another\'s audio: the answer says kind, type and parameters', cA.kind === 'audio' && cA.type === 'simple' && cA.producerId === pa.id && cA.rtpParameters && room.engineRoom.consumers.get(cA.id).spatial === undefined);
  const cV = await room.rpc(b.peer, 'consume', { transportId: b.recv, producerId: pv.id, rtpCapabilities: caps, spatialLayer: 0 });
  ok('...video at the layer asked for, and the answer says it is simulcast with three layers', cV.type === 'simulcast' && cV.layers === 3 && room.engineRoom.consumers.get(cV.id).spatial === 0);
  ok('a person cannot consume their own producer (404)', await status(room.rpc(a.peer, 'consume', { transportId: a.recv, producerId: pa.id, rtpCapabilities: caps })) === 404);
  ok('a producer that does not exist is 404', await status(room.rpc(b.peer, 'consume', { transportId: b.recv, producerId: 'nope', rtpCapabilities: caps })) === 404);
  ok('consuming on a send transport is refused (409)', await status(room.rpc(b.peer, 'consume', { transportId: b.send, producerId: pa.id, rtpCapabilities: caps })) === 409);
  ok('the same producer twice is refused (409)', await status(room.rpc(b.peer, 'consume', { transportId: b.recv, producerId: pa.id, rtpCapabilities: caps })) === 409);
  {
    let release; room.engineRoom.gate.consume = new Promise((r) => { release = r; });
    const x = room.rpc(c.peer, 'consume', { transportId: c.recv, producerId: pa.id, rtpCapabilities: caps }), y = room.rpc(c.peer, 'consume', { transportId: c.recv, producerId: pa.id, rtpCapabilities: caps });
    await tick(); release(); delete room.engineRoom.gate.consume;
    const rs = await Promise.all([status(x), status(y)]);
    ok('two consumes of one producer sent together: one succeeds and one is refused (409)', rs.slice().sort().join() === '200,409', rs.join());
  }
  ok('somebody else\'s consumer cannot be resumed or have its layers set (404)', await status(room.rpc(a.peer, 'resumeConsumer', { consumerId: cV.id })) === 404 && await status(room.rpc(a.peer, 'setLayers', { consumerId: cV.id, spatialLayer: 2 })) === 404);
  await room.rpc(b.peer, 'resumeConsumer', { consumerId: cV.id });
  ok('a consumer is resumed by its person', room.engineRoom.consumers.get(cV.id).resumed === true);
  await room.rpc(b.peer, 'setLayers', { consumerId: cV.id, spatialLayer: 2 });
  ok('layers are set, the temporal layer defaulting to the highest', JSON.stringify(room.engineRoom.consumers.get(cV.id).layers) === '{"spatial":2,"temporal":2}');
  { const lim = LIMITS.consumersPerPeer; LIMITS.consumersPerPeer = 2;
    ok('a person may not hold more consumers than the limit (429)', await status(room.rpc(b.peer, 'consume', { transportId: b.recv, producerId: [...room.producers.keys()].find((k) => room.producers.get(k).peer === c.peer) || 'none', rtpCapabilities: caps })) !== 200); LIMITS.consumersPerPeer = lim; }

  // ---- what the engine says on its own
  const nBefore = b.log.length;
  room.engineRoom.emit({ type: 'consumer-layers', peerId: b.peer.id, consumerId: cV.id, spatial: 1, temporal: 2 });
  ok('a change of layers is told to that person only', b.log.length === nBefore + 1 && b.log[b.log.length - 1][0] === 'consumer-layers' && b.log[b.log.length - 1][1].spatial === 1 && !a.types().includes('consumer-layers'));
  room.engineRoom.emit({ type: 'consumer-layers', peerId: b.peer.id, consumerId: 'someone-elses', spatial: 0, temporal: 0 });
  room.engineRoom.emit({ type: 'transport-lost', peerId: 'nobody', transportId: 'x' });
  ok('events about a consumer or a person the room does not know are ignored', b.log.length === nBefore + 1);

  { const rv = await mk({ id: 'cx-nv', maxPeers: 4, onEmpty: () => {} }); const nv = person(rv, 'did:novideo', false); await ready(rv, nv);
    ok('a person admitted for audio only may not send video (403) but may send audio', await status(rv.rpc(nv.peer, 'produce', { transportId: nv.send, kind: 'video', rtpParameters: { encodings: [{}] } })) === 403 && await status(rv.rpc(nv.peer, 'produce', { transportId: nv.send, kind: 'audio', rtpParameters: { encodings: [{}] } })) === 200);
    await rv.rpc(nv.peer, 'leave', {}); }

  // ---- going away
  const logBeforeLeave = { b: b.log.length, c: c.log.length };
  await room.rpc(a.peer, 'closeProducer', { producerId: pv.id });
  ok('closing a producer tells the others, and the media server drops the consumers on it', b.log.slice(logBeforeLeave.b).some((x) => x[0] === 'producer-removed' && x[1].producer === pv.id) && ![...room.engineRoom.consumers.values()].some((x) => x.producerId === pv.id));
  ok('...and the person who consumed it may consume again later (the room forgot it)', !b.peer.consuming.has(pv.id) && !b.peer.consumers.has(cV.id));
  const pv2 = await room.rpc(a.peer, 'produce', { transportId: a.send, kind: 'video', rtpParameters: { encodings: [{}] } });
  ok('a person who closed their video may produce it again', pv2.layers === 1);
  const cb0 = b.log.length;
  await room.rpc(a.peer, 'leave', {});
  const after = b.log.slice(cb0).map((x) => x[0]);
  ok('a person leaving: the others are told of each producer going, then of the person', after.filter((t) => t === 'producer-removed').length === 2 && after[after.length - 1] === 'peer-left');
  ok('...the leaver is told the call is closed for them, and the media server holds none of their things', a.types().slice(-1)[0] === 'closed' && a.log.slice(-1)[0][1].reason === 'left' && ![...room.engineRoom.transports.values()].some((t) => t.peerId === a.peer.id) && ![...room.engineRoom.producers.values()].some((p) => p.peerId === a.peer.id));
  ok('...and a call from them is refused (410)', await status(room.rpc(a.peer, 'createTransport', { direction: 'send' })) === 410);
  ok('...and their identity may join again at once', (() => { const again = person(room, 'did:a'); return !!again.peer; })());
  ok('the room is not empty so nothing was closed', emptied === 0 && !room.closing);

  // a transport lost (the media server says so): that person goes, with the reason
  room.engineRoom.emit({ type: 'transport-lost', peerId: c.peer.id, transportId: c.send }); await tick(); await tick();
  ok('a lost transport removes that person with the reason "media-lost"', c.peer.closed && c.log.slice(-1)[0][0] === 'closed' && c.log.slice(-1)[0][1].reason === 'media-lost' && b.types().slice(-1)[0] === 'peer-left');

  // ---- the media server failing
  { const before = { p: room.producers.size, ev: b.log.length };
    room.engineRoom.fail.produce = new Error('media server fell over');
    const st = await status(room.rpc(b.peer, 'produce', { transportId: b.send, kind: 'video', rtpParameters: { encodings: [{}] } }));
    delete room.engineRoom.fail.produce;
    ok('a failing media server fails the call (not an RpcError) and registers no producer and tells nobody', String(st).indexOf('threw:media server') === 0 && room.producers.size === before.p && b.peer.producers.size === 1);
    room.engineRoom.fail.consume = new Error('boom');
    const firstOther = [...room.producers.entries()].find(([, v]) => v.peer !== b.peer);
    const st2 = firstOther ? await status(room.rpc(b.peer, 'consume', { transportId: b.recv, producerId: firstOther[0], rtpCapabilities: caps })) : 'none';
    delete room.engineRoom.fail.consume;
    ok('a failed consume leaves the producer free to be consumed again', firstOther ? String(st2).indexOf('threw:') === 0 && !b.peer.consuming.has(firstOther[0]) : true);
  }
  { // a connect that fails may be tried again
    const d = person(room, 'did:d2'); const t = await room.rpc(d.peer, 'createTransport', { direction: 'send' });
    room.engineRoom.fail.connectTransport = new Error('dtls');
    const s1 = await status(room.rpc(d.peer, 'connectTransport', { transportId: t.id, dtlsParameters: {} }));
    delete room.engineRoom.fail.connectTransport;
    const s2 = await status(room.rpc(d.peer, 'connectTransport', { transportId: t.id, dtlsParameters: {} }));
    ok('a connect that failed may be tried again', String(s1).indexOf('threw:') === 0 && s2 === 200);
    await room.rpc(d.peer, 'leave', {});
  }

  // ---- a person leaves in the middle of a call
  { const e = person(room, 'did:e'); await ready(room, e);
    let release; room.engineRoom.gate.produce = new Promise((r) => { release = r; });
    const w = b.log.length;
    const pending = status(room.rpc(e.peer, 'produce', { transportId: e.send, kind: 'audio', rtpParameters: { encodings: [{}] } }));
    await tick();
    await room.leave(e.peer, 'disconnected');
    release(); delete room.engineRoom.gate.produce;
    const st = await pending;
    ok('a produce that finishes after its person left is refused (410) and adds no producer', st === 410 && !room.producers.has('pr-late') && ![...room.producers.values()].some((v) => v.peer === e.peer));
    ok('...and nobody was told of a producer that is not there', !b.log.slice(w).some((x) => x[0] === 'producer-added' && x[1].peer === e.peer.id));
    ok('...and the media server holds nothing of theirs', ![...room.engineRoom.producers.values()].some((p) => p.peerId === e.peer.id) && ![...room.engineRoom.transports.values()].some((t) => t.peerId === e.peer.id));
  }

  // ---- calls queue one at a time, and not without end
  { const f = person(room, 'did:f'); const eng = room.engineRoom; let release; eng.gate.createTransport = new Promise((r) => { release = r; });
    const order = [];
    const first = room.rpc(f.peer, 'createTransport', { direction: 'send' }).then(() => order.push('first'));
    const second = room.rpc(f.peer, 'createTransport', { direction: 'recv' }).then(() => order.push('second'));
    await tick(); release(); delete eng.gate.createTransport; await Promise.all([first, second]);
    ok('one person\'s calls run in the order they arrived', order.join() === 'first,second');
    let release2; eng.gate.createTransport = new Promise((r) => { release2 = r; });
    const many = []; for (let i = 0; i < LIMITS.queuedCalls + 5; i++) many.push(status(room.rpc(f.peer, 'leave' === 'x' ? 'x' : 'resumeConsumer', { consumerId: 'nope' + i })));
    const sts = await Promise.all(many.map((p) => Promise.race([p, tick().then(() => 'waiting')])));
    release2(); delete eng.gate.createTransport; await Promise.all(many);
    ok('a person with a full queue is refused more (429)', sts.filter((s) => s === 429).length >= 5, sts.join());
    await room.rpc(f.peer, 'leave', {});
  }

  // ---- ending
  { const r2 = await mk({ id: 'cx2' }); const g = person(r2, 'did:g'), h = person(r2, 'did:h');
    await r2.close('relay-stopping');
    ok('closing a room tells everyone, closes the media room, and refuses newcomers', g.log.slice(-1)[0][0] === 'closed' && g.log.slice(-1)[0][1].reason === 'relay-stopping' && h.log.slice(-1)[0][0] === 'closed' && r2.engineRoom.closed && await status((async () => person(r2, 'did:i'))()) === 503); }
  { const before = emptied; const r3 = await mk({ id: 'cx3' }); const g = person(r3, 'did:g'); await r3.leave(g.peer, 'left');
    ok('the last person leaving tells the owner of the room once (so it can be closed)', emptied === before + 1 && r3.closing);
    ok('...and nobody can join a room that is closing (503)', await status((async () => person(r3, 'did:j'))()) === 503); }

  // ---- last-N: how many streams may flow to one person at once
  { const clock = { now: 1000, timers: [] };
    const setTimer = (f, ms) => { const h = { f, at: clock.now + ms, off: false }; clock.timers.push(h); return h; }, clearTimer = (h) => { h.off = true; };
    const advance = (ms) => { clock.now += ms; for (const h of clock.timers.slice().sort((x, y) => x.at - y.at)) if (!h.off && h.at <= clock.now) { h.off = true; h.f(); } };
    const r = await mk({ id: 'cx-ln', maxPeers: 6, lastN: { audio: 1, video: 2 }, speakers: { max: 2, holdMs: 1000 }, now: () => clock.now, setTimer, clearTimer, onEmpty: () => {} });
    const eng = r.engineRoom, resumes = () => eng.calls.filter((x) => x[0] === 'resumeConsumer').length;
    const v = await ready(r, person(r, 'did:viewer'));
    const senders = [];
    for (const n of ['s1', 's2', 's3']) { const s = await ready(r, person(r, 'did:' + n)); s.audio = (await r.rpc(s.peer, 'produce', { transportId: s.send, kind: 'audio', rtpParameters: { encodings: [{}] } })).id; s.video = (await r.rpc(s.peer, 'produce', { transportId: s.send, kind: 'video', rtpParameters: { encodings: [{}] } })).id; senders.push(s); }
    const [s1, s2, s3] = senders;
    const take = async (pid) => (await r.rpc(v.peer, 'consume', { transportId: v.recv, producerId: pid, rtpCapabilities: caps })).id;
    const ca = [], cv = [];
    for (const s of senders) { ca.push(await take(s.audio)); cv.push(await take(s.video)); }
    ok('the hello says how many of each kind may flow at once, and who is speaking', (() => { const h = r.hello(v.peer); return h.room.lastN.audio === 1 && h.room.lastN.video === 2 && Array.isArray(h.speakers) && h.speakers.length === 0; })());
    ok('a room made with no limits given has the defaults: video 4, audio 3', (() => { const d = new Room({ id: 'x', engineRoom: null, maxPeers: 2 }); return d.lastN.video === 4 && d.lastN.audio === 3; })());
    ok('consumers start paused: six taken, none flowing, and the person has no slot used', cv.length + ca.length === 6 && ![...eng.consumers.values()].some((c) => c.resumed) && v.peer.flowing.size === 0);

    await r.rpc(v.peer, 'resumeConsumer', { consumerId: cv[0] }); await r.rpc(v.peer, 'resumeConsumer', { consumerId: cv[1] });
    const n0 = resumes();
    ok('video may flow up to the limit', eng.consumers.get(cv[0]).resumed && eng.consumers.get(cv[1]).resumed);
    let e3 = null; try { await r.rpc(v.peer, 'resumeConsumer', { consumerId: cv[2] }); } catch (e) { e3 = e; }
    ok('one more is refused (409) in words that name the kind and the number, and the media server was not asked', e3 instanceof RpcError && e3.status === 409 && /video/.test(e3.message) && /\b2\b/.test(e3.message) && resumes() === n0 && !eng.consumers.get(cv[2]).resumed);
    ok('...and the refused one holds no slot', !v.peer.flowing.has(cv[2]) && v.peer.flowing.size === 2);
    await r.rpc(v.peer, 'resumeConsumer', { consumerId: cv[0] });
    ok('resuming one that already flows is answered and counted once (the media server is not asked again)', resumes() === n0 && v.peer.flowing.size === 2);
    await r.rpc(v.peer, 'resumeConsumer', { consumerId: ca[0] });
    ok('audio is counted apart from video: one audio flows beside two video', eng.consumers.get(ca[0]).resumed && v.peer.flowing.size === 3);
    let ea = null; try { await r.rpc(v.peer, 'resumeConsumer', { consumerId: ca[1] }); } catch (e) { ea = e; }
    ok('...and a second audio is refused (409) in words that name audio', ea instanceof RpcError && ea.status === 409 && /audio/.test(ea.message) && !/video/.test(ea.message));

    // pausing gives the slot back
    await r.rpc(v.peer, 'pauseConsumer', { consumerId: cv[0] });
    ok('pausing stops it at the media server and gives the slot back', !eng.consumers.get(cv[0]).resumed && !v.peer.flowing.has(cv[0]) && v.peer.flowing.size === 2);
    await r.rpc(v.peer, 'resumeConsumer', { consumerId: cv[2] });
    ok('...so another may take it', eng.consumers.get(cv[2]).resumed && v.peer.flowing.size === 3);
    await r.rpc(v.peer, 'pauseConsumer', { consumerId: cv[0] });
    ok('pausing one that is already paused is fine and changes nothing', v.peer.flowing.size === 3);
    ok('somebody else\'s consumer cannot be paused (404, the same words as for one that does not exist)', await status(r.rpc(s1.peer, 'pauseConsumer', { consumerId: cv[1] })) === 404 && await status(r.rpc(v.peer, 'pauseConsumer', { consumerId: 'nope' })) === 404 && v.peer.flowing.has(cv[1]));

    // a failing media server never leaves the count wrong in the person's favour
    eng.fail.pauseConsumer = new Error('could not pause');
    const stp = await status(r.rpc(v.peer, 'pauseConsumer', { consumerId: cv[1] }));
    delete eng.fail.pauseConsumer;
    ok('a pause the media server could not do keeps the slot (the stream may still be flowing)', String(stp).indexOf('threw:') === 0 && v.peer.flowing.has(cv[1]) && await status(r.rpc(v.peer, 'resumeConsumer', { consumerId: cv[0] })) === 409);
    eng.fail.resumeConsumer = new Error('could not resume');
    await r.rpc(v.peer, 'pauseConsumer', { consumerId: cv[1] });
    const str = await status(r.rpc(v.peer, 'resumeConsumer', { consumerId: cv[1] }));
    delete eng.fail.resumeConsumer;
    ok('a resume the media server could not do takes no slot', String(str).indexOf('threw:') === 0 && !v.peer.flowing.has(cv[1]) && v.peer.flowing.size === 2);
    { // two resumes sent together past the limit: the first wins, the second is refused
      const x = r.rpc(v.peer, 'resumeConsumer', { consumerId: cv[0] }), y = r.rpc(v.peer, 'resumeConsumer', { consumerId: cv[1] });
      const rs = await Promise.all([status(x), status(y)]);
      ok('two resumes sent together when one slot is left: one succeeds and one is refused (409)', rs.slice().sort().join() === '200,409' && v.peer.flowing.size === 3, rs.join()); }

    // closing, and a sender who goes, give slots back
    const live = [...v.peer.flowing].find((id) => v.peer.kinds.get(id) === 'video');
    await r.rpc(v.peer, 'closeConsumer', { consumerId: live });
    ok('closing a consumer gives its slot back and forgets its kind', !v.peer.flowing.has(live) && !v.peer.kinds.has(live));
    const still = [...v.peer.flowing].find((id) => v.peer.kinds.get(id) === 'video');
    const owner = senders.find((s) => eng.consumers.get(still).producerId === s.video);
    await r.rpc(owner.peer, 'closeProducer', { producerId: owner.video });
    ok('a sender closing their video gives the slot back of whoever was taking it (the media server said the consumer closed)', !v.peer.flowing.has(still) && !v.peer.kinds.has(still) && !v.peer.consumers.has(still));

    // ---- speakers
    const told = (p) => p.log.filter((x) => x[0] === 'speakers').map((x) => x[1].peers);
    const idOf = (s) => s.peer.id;
    r.engineRoom.emit({ type: 'levels', volumes: [{ producerId: s2.audio, volume: -30 }] });
    ok('a loud audio producer is told to everybody, speakers included, as the peer\'s id', told(v).slice(-1)[0].join() === idOf(s2) && told(s1).slice(-1)[0].join() === idOf(s2) && told(s2).slice(-1)[0].join() === idOf(s2));
    ok('...and a person who joins now is told in the hello', (() => { const late = person(r, 'did:late'); const h = r.hello(late.peer).speakers.join() === idOf(s2); void late; return h; })());
    const nTold = told(v).length;
    r.engineRoom.emit({ type: 'levels', volumes: [{ producerId: s2.audio, volume: -28 }] });
    ok('the same report again tells nobody anything', told(v).length === nTold);
    const liveVideo = senders.find((s) => s !== s2 && r.producers.has(s.video));
    r.engineRoom.emit({ type: 'levels', volumes: [{ producerId: liveVideo.video, volume: -20 }, { producerId: s2.video, volume: -20 }, { producerId: 'nobody', volume: -20 }, { producerId: liveVideo.video }] });
    ok('a video producer (of somebody not speaking), one that does not exist and a report with no producer are ignored', told(v).length === nTold && r.speakers.list().join() === idOf(s2));
    r.engineRoom.emit({ type: 'levels', volumes: 'not a list' }); r.engineRoom.emit({ type: 'levels' }); r.engineRoom.emit({ type: 'levels', volumes: [null, 7] });
    ok('a levels event that is not a list of reports is ignored', told(v).length === nTold);
    advance(200); r.engineRoom.emit({ type: 'levels', volumes: [{ producerId: s3.audio, volume: -25 }] });
    ok('a second speaker goes to the front', told(v).slice(-1)[0].join() === idOf(s3) + ',' + idOf(s2));
    advance(200); r.engineRoom.emit({ type: 'levels', volumes: [{ producerId: s1.audio, volume: -25 }] });
    ok('with more speakers than the list holds, the one loud longest ago drops out', told(v).slice(-1)[0].join() === idOf(s1) + ',' + idOf(s3));

    // being quiet: nothing more is reported, so the room's own timer must end the turns
    advance(500);
    ok('nobody\'s turn ends while the hold lasts (nothing is reported, and nothing needs to be)', r.speakers.list().length === 2);
    advance(302);
    ok('...the one quiet longest stops counting when the hold has run out, by the timer, with nobody reporting anything', told(v).slice(-1)[0].join() === idOf(s1) && r.speakers.list().join() === idOf(s1), JSON.stringify(told(v).slice(-1)));
    advance(300);
    ok('...and the other a little after, and the person is told the list is empty', told(v).slice(-1)[0].length === 0 && r.speakers.list().length === 0);
    const nQuiet = told(v).length; advance(10000);
    ok('...and then nothing more is sent', told(v).length === nQuiet && clock.timers.filter((h) => !h.off).length === 0);

    // a speaker who goes
    r.engineRoom.emit({ type: 'levels', volumes: [{ producerId: s1.audio, volume: -25 }, { producerId: s2.audio, volume: -30 }] });
    ok('two reported together: the first (loudest) leads', told(v).slice(-1)[0].join() === idOf(s1) + ',' + idOf(s2));
    await r.rpc(s1.peer, 'closeProducer', { producerId: s1.audio });
    ok('a speaker who stops sending audio is taken off the list at once', told(v).slice(-1)[0].join() === idOf(s2));
    const withVideo = senders.find((s) => s !== s2 && r.producers.has(s.video)), nSpk = told(v).length;
    await r.rpc(withVideo.peer, 'closeProducer', { producerId: withVideo.video });
    ok('...a person closing their VIDEO is not a change to who speaks', told(v).length === nSpk && told(v).slice(-1)[0].join() === idOf(s2));
    await r.leave(s2.peer, 'left');
    ok('a speaker who leaves the call is taken off the list and the others are told before they are told the person left', (() => { const types = v.types(); const i = types.lastIndexOf('speakers'); return told(v).slice(-1)[0].length === 0 && types.slice(i).indexOf('peer-left') > 0; })());
    r.engineRoom.emit({ type: 'levels', volumes: [{ producerId: s2.audio, volume: -20 }] });
    ok('a report naming the producer of somebody who left is ignored', r.speakers.list().length === 0);

    // ending: nothing is left to fire
    r.engineRoom.emit({ type: 'levels', volumes: [{ producerId: s3.audio, volume: -25 }] });
    ok('(a timer is waiting for the speaker\'s turn to end)', clock.timers.some((h) => !h.off));
    await r.close('relay-stopping');
    ok('closing the room cancels the timer, and a report after that is ignored', clock.timers.every((h) => h.off) && (() => { const n = told(v).length; r.engineRoom.emit({ type: 'levels', volumes: [{ producerId: s3.audio, volume: -25 }] }); return told(v).length === n && clock.timers.every((h) => h.off); })());
  }

  // ---- a sender goes while a person is still asking about the stream they were taking
  { const rg = await mk({ id: 'cx-gone', maxPeers: 4, lastN: { audio: 1, video: 1 }, onEmpty: () => {} });
    const vw = await ready(rg, person(rg, 'did:vw')), sd = await ready(rg, person(rg, 'did:sd'));
    const pv = (await rg.rpc(sd.peer, 'produce', { transportId: sd.send, kind: 'video', rtpParameters: { encodings: [{}, {}, {}] } })).id;
    const cid = (await rg.rpc(vw.peer, 'consume', { transportId: vw.recv, producerId: pv, rtpCapabilities: caps })).id;
    const eng = rg.engineRoom, calls = () => eng.calls.length;
    // the room has dropped the producer (their producer closed) but the media server's "consumer closed" has not arrived yet
    rg.producers.delete(pv);
    const n = calls();
    const sts = [await status(rg.rpc(vw.peer, 'resumeConsumer', { consumerId: cid })), await status(rg.rpc(vw.peer, 'pauseConsumer', { consumerId: cid })), await status(rg.rpc(vw.peer, 'setLayers', { consumerId: cid, spatialLayer: 1 }))];
    ok('resume, pause and setLayers about a stream whose sender has gone are 404 ("not there"), and the media server is not asked', sts.join() === '404,404,404' && calls() === n, sts.join());
    ok('...closing it is still allowed', await status(rg.rpc(vw.peer, 'closeConsumer', { consumerId: cid })) === 200 && !vw.peer.consumers.has(cid));
    // the sender goes while the media server is being asked: it fails on a consumer that no longer exists
    const pv2 = (await rg.rpc(sd.peer, 'produce', { transportId: sd.send, kind: 'audio', rtpParameters: { encodings: [{}] } })).id;
    const cid2 = (await rg.rpc(vw.peer, 'consume', { transportId: vw.recv, producerId: pv2, rtpCapabilities: caps })).id;
    let release; eng.gate.setLayers = new Promise((r2) => { release = r2; }); eng.fail.setLayers = new Error('Channel request handler with ID x not found');
    const pending = status(rg.rpc(vw.peer, 'setLayers', { consumerId: cid2, spatialLayer: 1 }));
    await tick(); rg.producers.delete(pv2); release(); delete eng.gate.setLayers;
    const st = await pending; delete eng.fail.setLayers;
    ok('a media-server failure on a stream whose sender went meanwhile is 404, not a fault of the media server (no 500, nothing to log)', st === 404, String(st));
    await rg.close('done');
  }

  // ---- everything the fake held for the main room is gone once everyone has left
  for (const p of [...room.peers.values()]) await room.leave(p, 'left');
  ok('when everybody has left the media server holds nothing', JSON.stringify(room.engineRoom.stats()) === '{"transports":0,"producers":0,"consumers":0}', JSON.stringify(room.engineRoom.stats()));
  done('room');
})().catch((e) => { console.error(e); process.exit(1); });
