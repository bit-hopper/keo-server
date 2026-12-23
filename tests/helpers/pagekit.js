'use strict';
// A real host on a loopback port with a person who has PUBLISHED a page through the real routes, for the tests of the visitor page (tests/page.test.js) and for
// looking at it in a browser. The manifest is made by the extension's own file (vendor/keo-manifest.js), the pictures are real PNGs made here (a browser can
// draw them), and the person is imitated the way every test here does (tests/helpers/identity.js: no passkey, no browser).
const fs = require('fs'), path = require('path'), zlib = require('zlib');
const { start } = require('../../lib/server.js');
const hd = require('../../lib/handles.js');
const pb = require('../../lib/publish.js');
const M = require('../../vendor/keo-manifest.js');
const I = require('./identity.js');

const SEC = 1000, MIN = 60 * SEC, HOUR = 60 * MIN;
// A PNG of w by h pixels, each pixel given by fn(x, y) -> [r, g, b]: signature, header, one compressed data chunk, end.
function png(w, h, fn) {
  const raw = Buffer.alloc((w * 3 + 1) * h);
  for (let y = 0; y < h; y++) { raw[y * (w * 3 + 1)] = 0; for (let x = 0; x < w; x++) { const c = fn(x, y); raw.set(c, y * (w * 3 + 1) + 1 + x * 3); } }
  const chunk = (type, data) => { const t = Buffer.from(type), len = Buffer.alloc(4), crc = Buffer.alloc(4); len.writeUInt32BE(data.length); crc.writeUInt32BE(zlib.crc32(Buffer.concat([t, data])) >>> 0); return Buffer.concat([len, t, data, crc]); };
  const ihdr = Buffer.alloc(13); ihdr.writeUInt32BE(w, 0); ihdr.writeUInt32BE(h, 4); ihdr[8] = 8; ihdr[9] = 2;
  return new Uint8Array(Buffer.concat([Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]), chunk('IHDR', ihdr), chunk('IDAT', zlib.deflateSync(raw)), chunk('IEND', Buffer.alloc(0))]));
}
const dataUrl = (mime, b) => 'data:' + mime + ';base64,' + Buffer.from(b).toString('base64');

// -> { H, call, claim, publishPage, person, clock }
// extra: more options for the host (for example { port, host } to give it a name with dots)
async function kit(dir, extra) {
  fs.mkdirSync(dir, { recursive: true });
  let clock = (extra && extra.startAt) || Date.now();      // extra.startAt: the host's clock starts then (to make a page that was signed long ago)
  const H = await start(Object.assign({ dataDir: dir, dev: true, now: () => clock }, extra, { startAt: undefined }));
  const call = async (method, p, o) => {
    o = o || {};
    const r = await fetch(H.url + p, { method, headers: o.headers, body: o.raw !== undefined ? o.raw : o.body !== undefined ? JSON.stringify(o.body) : undefined });
    const text = o.binary ? null : await r.text(); let json = null;
    try { json = JSON.parse(text); } catch (e) { /* not JSON */ }
    return { status: r.status, json, text, headers: r.headers, res: r };
  };
  const person = () => I.makeIdentity({ time: clock - 2 * HOUR });
  const say = async (who, fields, o) => I.statement(who, await I.signInCert(who, { aud: H.origin, now: clock - MIN }), Object.assign({ aud: H.origin }, fields), Object.assign({ time: clock }, o));
  const claim = async (who, name) => { clock += SEC; return call('POST', '/handles', { body: await say(who, { purpose: hd.CLAIM_PURPOSE, name }) }); };
  // input: { seq, payload, visibility, badges, bytes: { picture, banner } (the picture bytes, which the data: addresses in payload must be made from) }
  // -> the answer of the last request; the page is live when it says so
  async function publishPage(who, name, input) {
    const built = M.build({ did: who.did, seq: input.seq || 1, time: new Date(clock).toISOString(), profile: { payload: input.payload || {}, visibility: input.visibility || {} }, badges: input.badges });
    clock += SEC;
    let r = await call('POST', '/@' + name + '/manifest', { body: await say(who, { purpose: M.PURPOSE, name, manifest: built.manifest }) });
    if (r.status !== 200) return r;
    if (r.json.live) return r;
    const token = r.json.upload.token;
    for (const n of r.json.need) {
      const bytes = built.pieces[n.hash];
      for (let at = n.received || 0; at < bytes.length; at += pb.CHUNK_MAX) {
        r = await call('POST', '/@' + name + '/pieces/' + n.hash + '?offset=' + at, { raw: Buffer.from(bytes.slice(at, at + pb.CHUNK_MAX)), headers: { 'content-type': 'application/octet-stream', authorization: 'Bearer ' + token } });
        if (r.status !== 200) return r;
      }
    }
    return r;
  }
  return { H, call, claim, person, publishPage, say, advance: (ms) => { clock += ms; }, close: () => H.close && H.close() };
}

// The person the screenshots and the visitor-page tests are made of: every kind of thing a manifest holds, all public.
function richInput() {
  const pic = png(240, 240, (x, y) => [60 + (x >> 2), 150 + (y >> 3), 230 - (x >> 3)]);
  const ban = png(1200, 168, (x, y) => [250 - (y >> 1), 200 + ((x >> 6) & 7) * 6, 215 + (((x + y) >> 5) & 3) * 8]);
  const all = {}; ['displayName', 'pronouns', 'bio', 'links', 'sunSign', 'moonSign', 'risingSign', 'ethAddress', 'socialAccounts', 'orbit', 'avatarUrl', 'bannerUrl'].forEach((k) => { all[k] = 'anyone'; });
  return {
    seq: 1,
    payload: {
      displayName: 'Bell', pronouns: 'she/her', bio: 'artist\nmakes small loud things',
      links: [{ label: 'My site', url: 'https://example.org/bell' }, { label: '', url: 'https://www.example.net/shop/' }],
      sunSign: 'Virgo', moonSign: 'Scorpio', risingSign: 'Leo', ethAddress: '0x' + 'ab12'.repeat(10),
      socialAccounts: [{ platform: 'github', url: 'https://github.com/bell' }],
      orbit: { status: { label: 'Booked', emoji: '💋' }, spotlights: [{ label: 'Bestie', handle: 'ada@keo.example' }, { label: 'Neighbour', handle: 'cy' }] },
      avatarUrl: dataUrl('image/png', pic), bannerUrl: dataUrl('image/png', ban)
    },
    visibility: all,
    badges: [
      { id: 'place01', kind: 'place', label: 'San Francisco, CA', visibility: 'anyone' },
      { id: 'transit1', kind: 'transit', agency: 'Caltrain', label: 'Express', color: '#A6192E', textColor: '#FFFFFF', visibility: 'anyone' },
      { id: 'transit2', kind: 'transit', agency: 'BART', label: 'Orange Line', color: '#F7941D', textColor: '#1A1A1A', visibility: 'anyone' },
      { id: 'transit3', kind: 'transit', label: '72', color: '#1D4E89', textColor: '#FFFFFF', visibility: 'anyone' },
      { id: 'team0001', kind: 'team', label: 'Valkyries', abbr: 'GSV', color: '#B19CD9', textColor: '#1A1A1A', visibility: 'anyone' },
      { id: 'school01', kind: 'school', label: 'Mission High', color: '#2F6B3B', textColor: '#FFFFFF', visibility: 'anyone' },
      { id: 'library1', kind: 'library', label: 'Mission Library', abbr: 'SFPL', visibility: 'anyone' }
    ],
    pictures: { pic, ban }
  };
}

module.exports = { kit, png, dataUrl, richInput };
