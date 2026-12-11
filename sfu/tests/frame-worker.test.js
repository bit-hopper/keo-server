'use strict';
// The frame worker (client/keo-frame-worker.mjs) on its own: no browser, no network. The worker reads and writes the global `self` and is given transforms made of streams, so a
// stand-in `self` and a real ReadableStream and WritableStream are enough to drive it. What this file is for is what the real call (tests/real-call.mjs) cannot see:
//   - a worker that holds no key must DROP every frame, sender or receiver, never pass one on (the rule at the head of the worker);
//   - a frame of the wrong kind for its transform is dropped, not sealed;
//   - a key message that is not exactly right is refused whole and leaves the worker as it was;
//   - a wipe forgets every key and overwrites them.
// In a browser the page's message is copied into the worker, so the arrays the worker holds are its own. Here nothing is copied, so the test hands over arrays it keeps and reads
// them back after a wipe (proof that the worker overwrites what it holds), and never hands the SAME array to two key messages (the second would be zeroed by the first's replacement).
const path = require('node:path');
const { pathToFileURL } = require('node:url');
const { ok, done } = require('./helpers/check.js');

const SPACE = 'plaza@host.example', ALICE = 'did:keo:alice', BOB = 'did:keo:bob';
const key = (b) => new Uint8Array(32).fill(b);
const frameBytes = (n, seed) => { const a = new Uint8Array(n); for (let i = 0; i < n; i++) a[i] = (i * 7 + seed) & 255; return a; };
const same = (a, b) => a && b && a.length === b.length && a.every((x, i) => x === b[i]);

let n = 0;
async function boot() {                      // a fresh worker: a new module instance and a new `self`
  const posted = [];
  const selfObj = { postMessage: (m) => posted.push(m) };
  globalThis.self = selfObj;
  await import(pathToFileURL(path.join(__dirname, '..', 'client', 'keo-frame-worker.mjs')).href + '?w' + (++n));
  const w = { posted, selfObj, onmessage: selfObj.onmessage, onrtctransform: selfObj.onrtctransform, nextId: 0 };
  // a message to the worker; resolves with what it answered (or { threw } if the handler threw: a worker that throws on a hostile message has failed)
  // (the worker reaches `self` as a global when it answers, so the global is pointed at this worker's own before each message)
  w.send = (msg) => { const id = ++w.nextId, before = posted.length; globalThis.self = selfObj; try { w.onmessage({ data: Object.assign({ id }, msg) }); } catch (e) { return { threw: String(e && e.message || e) }; } return posted.slice(before).find((p) => p.id === id) || null; };
  w.counts = () => w.send({ type: 'counts' });
  w.total = () => { const c = w.counts().counts; return c.sealed + c.opened + Object.values(c.dropped).reduce((a, b) => a + b, 0); };
  // a transform for a sender or receiver: push a frame, wait until the worker has dealt with it (sealed, opened or dropped), read what came out of the other end
  w.pipe = (options) => {
    const out = []; let ctl;
    const readable = new ReadableStream({ start(c) { ctl = c; } });
    const writable = new WritableStream({ write(f) { out.push(f); } });
    w.onrtctransform({ transformer: { options, readable, writable } });
    return { out, async push(frame) { const t = w.total(); ctl.enqueue(frame); for (let i = 0; i < 2000 && w.total() === t; i++) await new Promise((r) => setImmediate(r)); return w.total() > t; } };
  };
  return w;
}
const video = (type, bytes) => ({ type, data: bytes.buffer.slice(bytes.byteOffset, bytes.byteOffset + bytes.length) });
const audio = (bytes) => ({ data: bytes.buffer.slice(bytes.byteOffset, bytes.byteOffset + bytes.length) });
const give = (w, keys, current, space) => w.send({ type: 'keys', space: space === undefined ? SPACE : space, current, keys });
const bytesOf = (f) => f ? new Uint8Array(f.data) : new Uint8Array(0);     // (a missing frame reads as empty, so a broken worker fails a named check instead of ending the run)
const u32 = (f, at) => { const b = bytesOf(f); return b.length >= at + 4 ? new DataView(b.buffer).getUint32(at) : -1; };
const dataOf = (f) => f ? f.data : new ArrayBuffer(0);

(async () => {
  // ---- a worker that never was given a key
  {
    const w = await boot();
    const s = w.pipe({ role: 'send', kind: 'video', did: ALICE }), r = w.pipe({ role: 'receive', kind: 'audio', did: ALICE });
    const v = frameBytes(300, 1), a = frameBytes(80, 2);
    ok('a sender with no key drops the frame and passes nothing on', await s.push(video('key', v)) && s.out.length === 0 && w.counts().counts.dropped['no key'] === 1, JSON.stringify(w.counts().counts));
    ok('a receiver with no key drops the frame and passes nothing on', await r.push(audio(a)) && r.out.length === 0 && w.counts().counts.dropped['no key'] === 2, JSON.stringify(w.counts().counts));
    ok('...and nothing was counted as sealed or opened', w.counts().counts.sealed === 0 && w.counts().counts.opened === 0);
  }

  // ---- the normal case, so that the refusals below are not refusing because the setup is wrong
  const w = await boot();
  const k3 = key(3);
  const ans = give(w, { 3: k3 }, 3);
  ok('keys given: the worker answers with the space, the epoch and the epochs held, and no key', ans && ans.type === 'keys' && ans.space === SPACE && ans.current === 3 && same(ans.epochs, [3]) && JSON.stringify(ans).indexOf('"3":') < 0, JSON.stringify(ans));
  const sendV = w.pipe({ role: 'send', kind: 'video', did: ALICE }), sendA = w.pipe({ role: 'send', kind: 'audio', did: ALICE });
  const recvV = w.pipe({ role: 'receive', kind: 'video', did: ALICE }), recvA = w.pipe({ role: 'receive', kind: 'audio', did: ALICE });
  const vb = frameBytes(300, 5), ab = frameBytes(80, 6);
  ok('a keyed video sender seals a key frame (29 bytes longer, the 10 clear bytes kept, the rest changed)', await sendV.push(video('key', vb)) && bytesOf(sendV.out[0]).length === 329 && same(bytesOf(sendV.out[0]).subarray(0, 10), vb.subarray(0, 10)) && !same(bytesOf(sendV.out[0]).subarray(23, 40), vb.subarray(10, 27)));
  ok('a keyed audio sender seals an audio frame (29 bytes longer)', await sendA.push(audio(ab)) && bytesOf(sendA.out[0]).length === 109);
  ok('the frame carries the epoch in its header (3, after the 10 clear bytes and the version byte)', bytesOf(sendV.out[0])[10] === 1 && u32(sendV.out[0], 11) === 3);
  ok('a receiver of the same sender opens it and gets the frame back', await recvV.push({ type: 'key', data: dataOf(sendV.out[0]) }) && same(bytesOf(recvV.out[0]), vb));
  ok('the audio frame opens too', await recvA.push({ data: dataOf(sendA.out[0]) }) && same(bytesOf(recvA.out[0]), ab));
  ok('the counts: two sealed, two opened, nothing dropped', (() => { const c = w.counts().counts; return c.sealed === 2 && c.opened === 2 && Object.keys(c.dropped).length === 0; })(), JSON.stringify(w.counts().counts));

  // ---- (gap 1) a worker that LOSES its key drops from then on: the same sender, and any sender or receiver made afterwards
  {
    const held = key(9), wk = await boot();
    give(wk, { 2: held }, 2);
    const s = wk.pipe({ role: 'send', kind: 'video', did: ALICE });
    ok('before the wipe the sender seals', await s.push(video('delta', frameBytes(120, 1))) && s.out.length === 1 && bytesOf(s.out[0]).length === 149);
    const wiped = wk.send({ type: 'wipe' });
    ok('a wipe is answered', wiped && wiped.type === 'wiped');
    ok('after the wipe the SAME sender drops its next frame and passes nothing on (no clear frame reaches the wire)', await s.push(video('delta', frameBytes(120, 2))) && s.out.length === 1 && wk.counts().counts.dropped['no key'] === 1, JSON.stringify(wk.counts().counts));
    const s2 = wk.pipe({ role: 'send', kind: 'audio', did: ALICE }), r2 = wk.pipe({ role: 'receive', kind: 'video', did: BOB });
    ok('a sender made after the wipe drops too', await s2.push(audio(frameBytes(60, 3))) && s2.out.length === 0);
    ok('a receiver made after the wipe drops too', await r2.push(video('key', frameBytes(200, 4))) && r2.out.length === 0 && wk.counts().counts.dropped['no key'] === 3, JSON.stringify(wk.counts().counts));
    give(wk, { 2: key(9) }, 2);
    ok('given a key again, the old sender seals again (a new key table is not a new sender)', await s.push(video('delta', frameBytes(120, 5))) && s.out.length === 2 && bytesOf(s.out[1]).length === 149);
  }

  // ---- (gap 2) a frame of the wrong kind for its transform is dropped
  {
    const before = w.counts().counts, dk = (c) => (c.dropped.kind || 0);
    const sa = w.pipe({ role: 'send', kind: 'audio', did: ALICE }), sv = w.pipe({ role: 'send', kind: 'video', did: ALICE });
    const ra = w.pipe({ role: 'receive', kind: 'audio', did: ALICE }), rv = w.pipe({ role: 'receive', kind: 'video', did: ALICE });
    ok('an audio sender given a video frame (it has a type) drops it and seals nothing', await sa.push(video('key', frameBytes(100, 1))) && sa.out.length === 0 && dk(w.counts().counts) === dk(before) + 1, JSON.stringify(w.counts().counts));
    ok('a video sender given an audio frame (no type) drops it and seals nothing', await sv.push(audio(frameBytes(100, 2))) && sv.out.length === 0 && dk(w.counts().counts) === dk(before) + 2);
    ok('an audio receiver given a video frame drops it', await ra.push(video('key', frameBytes(100, 3))) && ra.out.length === 0 && dk(w.counts().counts) === dk(before) + 3);
    ok('a video receiver given an audio frame drops it', await rv.push(audio(frameBytes(100, 4))) && rv.out.length === 0 && dk(w.counts().counts) === dk(before) + 4);
    ok('none of the four was counted as sealed or opened', w.counts().counts.sealed === before.sealed && w.counts().counts.opened === before.opened);
    const odd = w.pipe({ role: 'send', kind: 'video', did: ALICE });
    ok('a video frame of a type the prefix is not known for (empty) is dropped, not sealed', await odd.push(video('empty', frameBytes(100, 5))) && odd.out.length === 0 && w.counts().counts.dropped.prefix === 1, JSON.stringify(w.counts().counts));
    ok('a frame shorter than its clear prefix is dropped', await odd.push(video('key', frameBytes(6, 6))) && odd.out.length === 0 && w.counts().counts.dropped.prefix === 2);
    // the safety net: a frame the worker cannot even read (a size that makes the array constructor throw) is dropped as an error, never passed on
    const weird = w.pipe({ role: 'send', kind: 'video', did: ALICE }), e0 = (w.counts().counts.dropped.error || 0);
    ok('a frame that makes the worker throw is dropped and counted as an error, not passed on', await weird.push({ type: 'key', data: -1 }) && weird.out.length === 0 && (w.counts().counts.dropped.error || 0) === e0 + 1, JSON.stringify(w.counts().counts));
    for (const [name, o] of [['a role that is neither', { role: 'both', kind: 'video', did: ALICE }], ['a kind that is neither', { role: 'send', kind: 'text', did: ALICE }], ['no identity', { role: 'send', kind: 'video' }], ['no options', undefined]]) {
      const t = w.pipe(o), c0 = (w.counts().counts.dropped.options || 0);
      ok('a transform with ' + name + ' drops its frames', await t.push(video('key', frameBytes(100, 7))) && t.out.length === 0 && (w.counts().counts.dropped.options || 0) === c0 + 1);
    }
  }

  // ---- (gap 3) a key message that is not exactly right is refused whole and changes nothing
  {
    const wk = await boot(), k5 = key(5);
    give(wk, { 5: k5 }, 5);
    const s = wk.pipe({ role: 'send', kind: 'audio', did: ALICE });
    const state0 = JSON.stringify([wk.counts().space, wk.counts().current, wk.counts().epochs]);
    const L = (n) => new Uint8Array(n).fill(1);
    const bad = [
      ['a key of 31 bytes', { type: 'keys', space: SPACE, current: 6, keys: { 6: L(31) } }],
      ['a key of 33 bytes', { type: 'keys', space: SPACE, current: 6, keys: { 6: L(33) } }],
      ['a key that is a plain array of 32 numbers', { type: 'keys', space: SPACE, current: 6, keys: { 6: Array.from(L(32)) } }],
      ['a key that is a text of 32 characters', { type: 'keys', space: SPACE, current: 6, keys: { 6: 'a'.repeat(32) } }],
      ['a good key beside a short one', { type: 'keys', space: SPACE, current: 6, keys: { 6: L(32), 7: L(10) } }],
      ['an epoch that is not a number (x)', { type: 'keys', space: SPACE, current: 6, keys: { 6: L(32), x: L(32) } }],
      ['an epoch that is negative', { type: 'keys', space: SPACE, current: 6, keys: { 6: L(32), '-1': L(32) } }],
      ['an epoch that is a fraction', { type: 'keys', space: SPACE, current: 6, keys: { 6: L(32), '1.5': L(32) } }],
      ['a current epoch that is not among the keys', { type: 'keys', space: SPACE, current: 7, keys: { 6: L(32) } }],
      ['a current epoch that is a fraction', { type: 'keys', space: SPACE, current: 6.5, keys: { 6: L(32) } }],
      ['a current epoch that is text', { type: 'keys', space: SPACE, current: '6', keys: { 6: L(32) } }],
      ['no current epoch', { type: 'keys', space: SPACE, keys: { 6: L(32) } }],
      ['no space', { type: 'keys', current: 6, keys: { 6: L(32) } }],
      ['an empty space', { type: 'keys', space: '', current: 6, keys: { 6: L(32) } }],
      ['a space that is a number', { type: 'keys', space: 5, current: 6, keys: { 6: L(32) } }],
      ['no keys', { type: 'keys', space: SPACE, current: 6 }],
      ['keys that are null', { type: 'keys', space: SPACE, current: 6, keys: null }],
      ['keys that are a number', { type: 'keys', space: SPACE, current: 6, keys: 5 }],
      ['no keys at all (an empty table)', { type: 'keys', space: SPACE, current: 6, keys: {} }]
    ];
    for (const [name, msg] of bad) {
      const r = wk.send(msg);
      ok('refused whole: ' + name, r && !r.threw && r.type === 'error' && r.error === 'bad keys', JSON.stringify(r));
    }
    ok('after all of them the worker holds what it held (space, epoch, epochs)', JSON.stringify([wk.counts().space, wk.counts().current, wk.counts().epochs]) === state0, JSON.stringify(wk.counts()));
    ok('...and the old key still seals (the sender was not left without one)', await s.push(audio(frameBytes(60, 1))) && s.out.length === 1 && bytesOf(s.out[0]).length === 89 && u32(s.out[0], 2) === 5);
    ok('a good key change is taken: the new epoch is held beside the old one and the sender seals under it from the next frame',
      (() => { const r = give(wk, { 5: key(5), 6: key(6) }, 6); return r && r.type === 'keys' && same(r.epochs, [5, 6]) && r.current === 6; })() && await s.push(audio(frameBytes(60, 2))) && u32(s.out[1], 2) === 6);
    const rv = wk.pipe({ role: 'receive', kind: 'audio', did: ALICE });
    ok('...a frame sealed under the older epoch still opens, as the receiver keeps every epoch it holds', await rv.push({ data: dataOf(s.out[0]) }) && rv.out.length === 1 && same(bytesOf(rv.out[0]), frameBytes(60, 1)));
    // a frame sealed under an epoch the worker does not hold: drop 'epoch'
    const other = await boot(); give(other, { 9: key(9) }, 9);
    const so = other.pipe({ role: 'send', kind: 'audio', did: ALICE }); await so.push(audio(frameBytes(60, 3)));
    ok('...a frame sealed under an epoch the worker does not hold is dropped', await rv.push({ data: dataOf(so.out[0]) }) && rv.out.length === 1 && wk.counts().counts.dropped.epoch === 1, JSON.stringify(wk.counts().counts));
    // the first key table's arrays are overwritten when a new table replaces it
    const a6 = key(6), b = await boot(), mine = key(8), mine2 = key(4);
    give(b, { 1: mine }, 1); give(b, { 2: mine2 }, 2);
    ok('a key table replaced by another has its old keys overwritten (the arrays the worker held read all zero)', mine.every((x) => x === 0) && mine2.some((x) => x !== 0) && same(b.counts().epochs, [2]));
  }

  // a receiver follows the space: keys given for another space make it open frames sealed in that space (and no longer those of the old one)
  {
    const wk = await boot(), A = 'club@a.example', B = 'club@b.example';
    give(wk, { 1: key(1) }, 1, A);
    const sa = wk.pipe({ role: 'send', kind: 'audio', did: ALICE }), r = wk.pipe({ role: 'receive', kind: 'audio', did: ALICE });
    await sa.push(audio(frameBytes(60, 1)));
    ok('a receiver opens a frame sealed in its space', await r.push({ data: dataOf(sa.out[0]) }) && r.out.length === 1);
    give(wk, { 1: key(1) }, 1, B);
    const sb = wk.pipe({ role: 'send', kind: 'audio', did: ALICE });
    await sb.push(audio(frameBytes(60, 2)));
    ok('after keys for another space the SAME receiver opens a frame sealed in the new space', await r.push({ data: dataOf(sb.out[0]) }) && r.out.length === 2 && same(bytesOf(r.out[1]), frameBytes(60, 2)), JSON.stringify(wk.counts().counts));
    ok('...and drops one sealed in the old space (a bad tag)', await r.push({ data: dataOf(sa.out[0]) }) && r.out.length === 2 && wk.counts().counts.dropped.tag === 1, JSON.stringify(wk.counts().counts));
  }

  // ---- (gap 4) a wipe forgets every key and overwrites them
  {
    const wk = await boot(), ka = key(3), kb = key(4);
    give(wk, { 3: ka, 4: kb }, 4);
    ok('before the wipe the worker holds two epochs', same(wk.counts().epochs, [3, 4]) && wk.counts().space === SPACE && wk.counts().current === 4);
    const r = wk.send({ type: 'wipe' });
    ok('the wipe is answered with its id', r && r.type === 'wiped' && r.id === wk.nextId);
    ok('afterwards it holds no space, no epoch and no keys', wk.counts().space === null && wk.counts().current === null && wk.counts().epochs.length === 0, JSON.stringify(wk.counts()));
    ok('the arrays it held read all zero (overwritten, not only forgotten)', ka.every((x) => x === 0) && kb.every((x) => x === 0));
    ok('a second wipe does no harm', wk.send({ type: 'wipe' }).type === 'wiped' && wk.counts().epochs.length === 0);
    ok('the counts survive a wipe (what was done stays on record)', wk.counts().counts && typeof wk.counts().counts.sealed === 'number');
    const x = give(wk, { 7: key(7) }, 7);
    ok('keys can be given again after a wipe', x && x.type === 'keys' && same(x.epochs, [7]));
  }

  done('frame-worker');
})().catch((e) => { console.error(e); process.exitCode = 1; });
