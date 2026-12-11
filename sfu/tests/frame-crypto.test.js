'use strict';
// The sealing of one media frame (client/keo-frame-crypto.mjs): no browser, no network. The format is checked against a SECOND implementation written by hand here from the
// written format (node:crypto's HKDF and AES-GCM, not the library's WebCrypto path), then every refusal and every way a frame can be altered.
const crypto = require('node:crypto');
const path = require('node:path');
const { pathToFileURL } = require('node:url');
const { ok, done } = require('./helpers/check.js');

const gk = (b) => new Uint8Array(32).fill(b);
const SPACE = 'plaza@host.example', ALICE = 'did:keo:alice', BOB = 'did:keo:bob';
const rnd = (n) => new Uint8Array(crypto.randomBytes(n));
const eqb = (a, b) => a && b && a.length === b.length && Buffer.compare(Buffer.from(a), Buffer.from(b)) === 0;

// the second implementation: the written format, by hand
function handInfo(space, epoch, did, kind, sid) {
  const parts = ['keo-call-frame-v1', space, String(epoch), did, kind, String(sid)].map((s) => Buffer.from(s, 'utf8'));
  return Buffer.concat(parts.map((p) => Buffer.concat([Buffer.from([p.length >> 8, p.length & 255]), p])));
}
function handSeal(groupKey, { space, epoch, did, kind, sid, counter }, bytes, clear) {
  const key = Buffer.from(crypto.hkdfSync('sha256', Buffer.from(groupKey), Buffer.alloc(0), handInfo(space, epoch, did, kind, sid), 32));
  const hdr = Buffer.alloc(13); hdr[0] = 1; hdr.writeUInt32BE(epoch, 1); hdr.writeUInt32BE(sid, 5); hdr.writeUInt32BE(counter, 9);
  const iv = Buffer.alloc(12); iv.writeUInt32BE(sid, 0); iv.writeUInt32BE(counter, 8);
  const aad = Buffer.concat([Buffer.from(bytes.subarray(0, clear)), hdr]);
  const c = crypto.createCipheriv('aes-256-gcm', key, iv, { authTagLength: 16 }); c.setAAD(aad);
  const ct = Buffer.concat([c.update(Buffer.from(bytes.subarray(clear))), c.final()]);
  return new Uint8Array(Buffer.concat([aad, ct, c.getAuthTag()]));
}

(async () => {
  const F = await import(pathToFileURL(path.join(__dirname, '..', 'client', 'keo-frame-crypto.mjs')).href);
  const { clearBytes, deriveFrameKey, makeSealer, makeOpener, HEADER_BYTES, OVERHEAD } = F;
  const open = (o, b, c) => o.open(b, c);
  const mk = (over) => Object.assign({ groupKey: gk(7), space: SPACE, epoch: 3, did: ALICE, kind: 'video', sid: 1234 }, over || {});
  const opener = (keys, over) => makeOpener(Object.assign({ keyFor: (e) => keys[e] || null, space: SPACE, did: ALICE, kind: 'video' }, over || {}));

  // ---- the clear prefix
  ok('a video key frame keeps 10 bytes in the clear, a delta frame 3, an audio frame 1', clearBytes('video', 'key') === 10 && clearBytes('video', 'delta') === 3 && clearBytes('audio') === 1 && clearBytes('audio', 'key') === 1);
  ok('anything else is refused with null, not guessed (an empty frame type, no type, an unknown kind, text)', clearBytes('video', 'empty') === null && clearBytes('video') === null && clearBytes('video', 'KEY') === null && clearBytes('text', 'key') === null && clearBytes() === null && clearBytes('video', undefined) === null);
  ok('the overhead of a frame is 29 bytes (13 of header, 16 of tag)', HEADER_BYTES === 13 && OVERHEAD === 29);

  // ---- the format, against the hand-written second implementation, in both directions
  for (const [kind, type, clear] of [['video', 'key', 10], ['video', 'delta', 3], ['audio', undefined, 1]]) {
    const body = rnd(500 + clear), p = { space: SPACE, epoch: 3, did: ALICE, kind, sid: 0xdeadbeef, counter: 41 };
    const s = await makeSealer(mk({ kind, sid: 0xdeadbeef, counter: 41 }));
    const sealed = await s.seal(body, clearBytes(kind, type));
    ok('the sealed ' + kind + (type ? ' ' + type : '') + ' frame is byte for byte what the hand-written implementation makes', eqb(sealed, handSeal(gk(7), p, body, clear)));
    const o = opener({ 3: gk(7) }, { kind });
    const r = await open(o, handSeal(gk(7), p, body, clear), clear);
    ok('...and the library opens what the hand-written implementation made', r.ok === true && eqb(r.bytes, body));
  }

  // ---- round trips of every size and shape
  const so = await makeSealer(mk()), oo = opener({ 3: gk(7) });
  for (const [label, body, clear] of [['a key frame of 100 KB', rnd(100000), 10], ['a delta frame of 40 bytes', rnd(40), 3], ['a frame that is only its clear prefix', rnd(3), 3], ['a frame of 0 bytes', new Uint8Array(0), 0], ['an audio frame of 80 bytes', rnd(80), 1]]) {
    const sealed = await so.seal(body, clear), r = await oo.open(sealed, clear);
    ok(label + ': sealed to ' + (body.length + OVERHEAD) + ' bytes and opened to the same bytes', sealed.length === body.length + OVERHEAD && r.ok && eqb(r.bytes, body));
  }
  const body = rnd(2000), sealed = await (await makeSealer(mk({ sid: 5 }))).seal(body, 10);
  ok('the clear prefix is in the sealed frame as it was, and the header says version 1, the epoch, the stream and the counter', eqb(sealed.subarray(0, 10), body.subarray(0, 10)) && sealed[10] === 1 && Buffer.from(sealed).readUInt32BE(11) === 3 && Buffer.from(sealed).readUInt32BE(15) === 5 && Buffer.from(sealed).readUInt32BE(19) === 0);
  let leak = false; const sb = Buffer.from(sealed); for (let i = 10; i + 16 <= body.length; i += 7) if (sb.includes(Buffer.from(body.subarray(i, i + 16)))) leak = true;
  ok('no stretch of the plaintext after the prefix appears in the sealed frame', !leak);
  const s2 = await makeSealer(mk({ sid: 9 })), same = rnd(300);
  const f1 = await s2.seal(same, 3), f2 = await s2.seal(same, 3);
  ok('the same frame sealed twice gives different bytes, and the counter counts up', !eqb(f1, f2) && Buffer.from(f1).readUInt32BE(3 + 9) === 0 && Buffer.from(f2).readUInt32BE(3 + 9) === 1 && s2.counter === 2);
  ok('two sealers of the same sender draw different stream ids', (await makeSealer(mk({ sid: undefined }))).sid !== (await makeSealer(mk({ sid: undefined }))).sid);

  // ---- who can open it: the right key, and nothing else
  const base = await (await makeSealer(mk({ sid: 77 }))).seal(rnd(300), 3);
  const reason = async (o, f, c) => { try { return (await o.open(f, c === undefined ? 3 : c)).reason; } catch (e) { return 'THREW ' + e.message; } };
  ok('another group key does not open it (tag)', await reason(opener({ 3: gk(8) }), base) === 'tag');
  ok('the right key for another epoch is not the key (no key held: epoch)', await reason(opener({ 4: gk(7) }), base) === 'epoch');
  ok('another space does not open it', await reason(opener({ 3: gk(7) }, { space: 'plaza@other.example' }), base) === 'tag');
  ok('another sender does not open it', await reason(opener({ 3: gk(7) }, { did: BOB }), base) === 'tag');
  ok('another kind does not open it', await reason(opener({ 3: gk(7) }, { kind: 'audio' }), base) === 'tag');
  ok('a lookup of keys that throws is "no key", not an exception', await reason(makeOpener({ keyFor: () => { throw new Error('x'); }, space: SPACE, did: ALICE, kind: 'video' }), base) === 'epoch');
  ok('a lookup that returns something that is not a 32-byte key is "no key"', await reason(opener({ 3: new Uint8Array(31) }), base) === 'epoch' && await reason(opener({ 3: 'abc' }), base) === 'epoch');
  const amb1 = await (await makeSealer(mk({ space: 'ab', did: 'c', sid: 3 }))).seal(rnd(50), 3), amb2 = await (await makeSealer(mk({ space: 'a', did: 'bc', sid: 3 }))).seal(rnd(50), 3);
  ok('two different (space, sender) pairs that spell the same letters make different keys (the pieces carry their length)', await reason(opener({ 3: gk(7) }, { space: 'a', did: 'bc' }), amb1) === 'tag' && await reason(opener({ 3: gk(7) }, { space: 'ab', did: 'c' }), amb2) === 'tag');

  // ---- every byte of a frame counts
  const flips = { 'a byte of the clear prefix': 1, 'the version': 3, 'the epoch': 5, 'the stream id': 9, 'the counter': 14, 'a byte of the ciphertext': 3 + 13 + 5, 'the last byte of the tag': base.length - 1 };
  for (const [label, at] of Object.entries(flips)) { const f = base.slice(); f[at] ^= 1; const r = await reason(opener({ 3: gk(7) }), f); ok('changing ' + label + ' makes the frame fail to open (' + r + ')', r && r !== undefined && r !== 'ok'); }
  ok('a frame with the version changed is refused as another version', await reason(opener({ 3: gk(7) }), (() => { const f = base.slice(); f[3] = 2; return f; })()) === 'version');
  ok('a frame cut short is refused (short)', await reason(opener({ 3: gk(7) }), base.subarray(0, 3 + 13 + 15)) === 'short' && await reason(opener({ 3: gk(7) }), new Uint8Array(0)) === 'short');
  ok('a frame opened with the wrong prefix length fails (the prefix is read as part of the header)', ['version', 'tag', 'short', 'epoch'].includes(await reason(opener({ 3: gk(7) }), base, 10)));
  ok('a frame with a byte added at the end fails (tag)', await reason(opener({ 3: gk(7) }), (() => { const f = new Uint8Array(base.length + 1); f.set(base); return f; })()) === 'tag');
  ok('a sealed frame given a smaller clear prefix by the receiver does not open', await reason(opener({ 3: gk(7) }), base, 1) !== undefined && (await opener({ 3: gk(7) }).open(base, 1)).ok === false);

  // ---- replays
  const ss = await makeSealer(mk({ sid: 100 })), oa = opener({ 3: gk(7) }), fr = [];
  for (let i = 0; i < 5; i++) fr.push(await ss.seal(rnd(60), 3));
  ok('a frame opens once; the same frame again is a replay', (await oa.open(fr[0], 3)).ok && (await oa.open(fr[0], 3)).reason === 'replay');
  ok('frames that arrive out of order, inside the window, still open', (await oa.open(fr[3], 3)).ok && (await oa.open(fr[1], 3)).ok && (await oa.open(fr[2], 3)).ok);
  ok('...and each of them is a replay the second time', (await oa.open(fr[1], 3)).reason === 'replay' && (await oa.open(fr[3], 3)).reason === 'replay');
  const ssw = await makeSealer(mk({ sid: 101 })), ow = opener({ 3: gk(7) }); const first = await ssw.seal(rnd(60), 3);
  for (let i = 0; i < 300; i++) await ssw.seal(rnd(10), 3);
  const late = await ssw.seal(rnd(60), 3); await ow.open(late, 3);
  ok('a frame more than 256 behind the newest one is refused as a replay, even if it was never seen', (await ow.open(first, 3)).reason === 'replay');
  const so3 = await makeSealer(mk({ sid: 102 })), o3 = opener({ 3: gk(7) }); const g0 = await so3.seal(rnd(60), 3);
  const bad = g0.slice(); bad[bad.length - 1] ^= 1;
  ok('a frame that failed to open does not use up its counter: the real one still opens afterwards', (await o3.open(bad, 3)).reason === 'tag' && (await o3.open(g0, 3)).ok === true);
  const so4 = await makeSealer(mk({ sid: 103 })), o4 = opener({ 3: gk(7) });
  let allOpen = true; for (let k = 0; k < 20; k++) { const s = await makeSealer(mk({ sid: 200 + k })); const f = await s.seal(rnd(40), 3); if (!(await o4.open(f, 3)).ok) allOpen = false; }
  ok('twenty streams of one sender open one after the other (the opener keeps only the last few keys and works the rest out again)', allOpen && o4.cached <= 8 && o4.cached >= 1, o4.cached);

  // ---- the counter must not wrap
  const sx = await makeSealer(mk({ sid: 9, counter: 0xfffffffe }));
  const last = await sx.seal(rnd(20), 3);
  let wrapped = false; try { await sx.seal(rnd(20), 3); } catch (e) { wrapped = /new stream/.test(e.message); }
  ok('the last counter value is not used: a stream that reached the end refuses to seal more, in words', Buffer.from(last).readUInt32BE(3 + 9) === 0xfffffffe && wrapped);
  let big = false; try { await makeSealer(mk({ counter: 2 ** 32 })); } catch (e) { big = true; }
  ok('a start counter that does not fit is refused', big);

  // ---- what the library refuses to be given
  const throws = async (f) => { try { await f(); return false; } catch (e) { return true; } };
  ok('a group key that is not 32 bytes (or not bytes) is refused', await throws(() => deriveFrameKey(new Uint8Array(31), { space: SPACE, epoch: 3, did: ALICE, kind: 'video', sid: 1 })) && await throws(() => deriveFrameKey('x'.repeat(32), { space: SPACE, epoch: 3, did: ALICE, kind: 'video', sid: 1 })) && await throws(() => deriveFrameKey(Array(32).fill(1), { space: SPACE, epoch: 3, did: ALICE, kind: 'video', sid: 1 })));
  const bads = [{ space: '' }, { space: 5 }, { did: '' }, { kind: 'text' }, { epoch: -1 }, { epoch: 1.5 }, { epoch: 2 ** 32 }, { sid: -1 }, { sid: 2 ** 32 }, { space: 'x'.repeat(1000) }];
  let allRefused = true; for (const b of bads) if (!(await throws(() => makeSealer(mk(b))))) { allRefused = false; console.error('not refused:', JSON.stringify(b)); }
  ok('a space, sender, kind, epoch or stream id that is empty, the wrong type, negative, fractional or too big is refused (' + bads.length + ' cases)', allRefused);
  ok('an epoch of 2^32-1 is fine', (await (await makeSealer(mk({ epoch: 0xffffffff }))).seal(rnd(20), 3)).length === 20 + OVERHEAD);
  const keyArr = gk(7), sealerK = await makeSealer(mk({ sid: 31, groupKey: keyArr })); keyArr.fill(0);
  const afterWipe = await sealerK.seal(rnd(20), 3);
  ok('the group key is not kept by the sealer: after the caller zeroes its array the sealer still seals, and the frame opens under the real key', (await opener({ 3: gk(7) }).open(afterWipe, 3)).ok === true);
  const dk = await deriveFrameKey(gk(7), { space: SPACE, epoch: 3, did: ALICE, kind: 'video', sid: 1 });
  ok('a frame key cannot be read back out and can only seal and open', dk.extractable === false && dk.usages.slice().sort().join() === 'decrypt,encrypt' && await throws(() => crypto.webcrypto.subtle.exportKey('raw', dk)));
  ok('a sealer refuses what is not bytes, a negative prefix and a prefix longer than the frame', await throws(() => so.seal('abc', 1)) && await throws(() => so.seal(new Uint8Array(5), -1)) && await throws(() => so.seal(new Uint8Array(5), 6)) && await throws(() => so.seal(new Uint8Array(5), 1.5)));
  ok('an opener refuses to be made without a lookup, a space, a sender or a kind', await throws(() => makeOpener({ space: SPACE, did: ALICE, kind: 'video' })) && await throws(() => makeOpener({ keyFor: () => null, space: '', did: ALICE, kind: 'video' })) && await throws(() => makeOpener({ keyFor: () => null, space: SPACE, did: ALICE, kind: 'x' })));
  ok('an opener given what is not bytes, or a negative prefix, answers "short" and does not throw', (await oo.open('abc', 1)).reason === 'short' && (await oo.open(new Uint8Array(100), -1)).reason === 'short' && (await oo.open(null, 1)).reason === 'short');

  done('frame-crypto');
})().catch((e) => { console.error('CRASHED', e); process.exit(1); });
