'use strict';
// lib/imagecodec.js with no browser: the PNG writer and reader (every colour type, depth and filter, built here by a second, plain writer), the refusals, a JPEG made
// by a real browser (tests/helpers/avatar-fixture.jpg, a synthetic 300 x 300 picture) read, cut short and damaged, and the cutting and shrinking of a picture.
// The reader's agreement with a browser on many JPEGs and PNGs is tests/imagecodec-browser.test.js.
const fs = require('fs'), path = require('path'), zlib = require('zlib');
const { ok, done } = require('./helpers/check.js');
const codec = require('../lib/imagecodec.js');

const throws = (f) => { try { f(); return null; } catch (e) { return e; } };
const refuses = (name, f, needle) => { const e = throws(f); ok(name, e instanceof Error && (!needle || e.message.indexOf(needle) >= 0), e ? e.message : 'no error'); };
const sig = Buffer.from([137, 80, 78, 71, 13, 10, 26, 10]);
function chunk(type, data) { const l = Buffer.alloc(4); l.writeUInt32BE(data.length); const b = Buffer.concat([Buffer.from(type, 'latin1'), data]), c = Buffer.alloc(4); c.writeUInt32BE(codec.crc32(b)); return Buffer.concat([l, b, c]); }
// A plain PNG writer for the test: rows is a list of byte rows (already packed for the depth), filter[y] is which of the five filters to apply to row y.
function mkpng(w, h, depth, ct, rows, filters, extra) {
  extra = extra || {};
  const chans = { 0: 1, 2: 3, 3: 1, 4: 2, 6: 4 }[ct], bpp = Math.max(1, chans * depth >> 3), stride = rows[0].length, raw = [];
  for (let y = 0; y < h; y++) {
    const f = filters ? filters[y] : 0, out = Buffer.alloc(stride + 1); out[0] = f;
    for (let i = 0; i < stride; i++) {
      const x = rows[y][i], a = i >= bpp ? rows[y][i - bpp] : 0, b = y ? rows[y - 1][i] : 0, c = y && i >= bpp ? rows[y - 1][i - bpp] : 0;
      let p = 0;
      if (f === 1) p = a; else if (f === 2) p = b; else if (f === 3) p = (a + b) >> 1; else if (f === 4) { const q = a + b - c, pa = Math.abs(q - a), pb = Math.abs(q - b), pc = Math.abs(q - c); p = pa <= pb && pa <= pc ? a : pb <= pc ? b : c; }
      out[i + 1] = (x - p) & 255;
    }
    raw.push(out);
  }
  const ihdr = Buffer.alloc(13); ihdr.writeUInt32BE(w, 0); ihdr.writeUInt32BE(h, 4); ihdr[8] = depth; ihdr[9] = ct; ihdr[12] = extra.interlace || 0;
  const parts = [sig, chunk('IHDR', ihdr)];
  if (extra.plte) parts.push(chunk('PLTE', Buffer.from(extra.plte)));
  if (extra.trns) parts.push(chunk('tRNS', Buffer.from(extra.trns)));
  parts.push(chunk('IDAT', zlib.deflateSync(Buffer.concat(raw))), chunk('IEND', Buffer.alloc(0)));
  return Buffer.concat(parts);
}
const eq = (img, list) => list.every((v, i) => img.rgba[i] === v);

// ---- crc and the writer
ok('crc32 of the standard test string', codec.crc32(Buffer.from('123456789')) === 0xcbf43926);
{
  const w = 17, h = 13, rgb = Buffer.alloc(w * h * 3); let s = 12345;
  for (let i = 0; i < rgb.length; i++) { s = (s * 1103515245 + 12345) & 0x7fffffff; rgb[i] = i % 7 < 3 ? (s >> 8) & 255 : (i >> 3) & 255; }
  const png = codec.pngEncode(w, h, rgb), back = codec.pngDecode(png);
  ok('a PNG written by pngEncode starts with the PNG signature', sig.equals(png.subarray(0, 8)));
  ok('pngEncode then pngDecode gives the same size', back.w === w && back.h === h);
  let same = true; for (let i = 0; i < w * h; i++) for (let k = 0; k < 3; k++) if (back.rgba[i * 4 + k] !== rgb[i * 3 + k]) same = false;
  ok('pngEncode then pngDecode gives the same pixels (random rows, all four filters in play)', same);
  ok('and every pixel is opaque', back.rgba.every((v, i) => i % 4 !== 3 || v === 255));
  const flat = Buffer.alloc(40 * 30 * 3, 200), fp = codec.pngEncode(40, 30, flat);
  ok('a flat picture compresses to far less than its raw size', fp.length < 200, String(fp.length));
  { // the effort level: 6 unless asked (level 9 took seven times as long on a photograph for a file 4% smaller); the zlib header's second byte records the level asked for
    const idatHead = (p) => { let o = 8; while (o < p.length) { const len = p.readUInt32BE(o); if (p.toString('latin1', o + 4, o + 8) === 'IDAT') return [p[o + 8], p[o + 9]]; o += 12 + len; } return null; };
    const a6 = codec.pngEncode(w, h, rgb), a9 = codec.pngEncode(w, h, rgb, 9), a1 = codec.pngEncode(w, h, rgb, 1);
    ok('pngEncode: the level is 6 unless asked, and any level reads back to the same pixels', idatHead(a6).join() === '120,156' && idatHead(a9).join() === '120,218' && idatHead(a1).join() === '120,1' && [a6, a9, a1].every((p) => Buffer.compare(Buffer.from(codec.pngDecode(p).rgba), Buffer.from(back.rgba)) === 0), [a6, a9, a1].map((p) => idatHead(p)).join(' | '));
  }
  refuses('pngEncode refuses bytes that are not w * h * 3', () => codec.pngEncode(4, 4, Buffer.alloc(10)), 'w * h * 3');
  // the writer's filter bytes against a reader written here straight from the PNG specification (not against pngDecode, which could share a mistake with the writer):
  // 0 none, 1 sub, 2 up, 3 average, 4 paeth. A picture whose rows are noise, a ramp, flat rows that change by row and a diagonal makes the writer use more than one.
  {
    const rw = 64, rh = 40, src = Buffer.alloc(rw * rh * 3); let q = 7;
    for (let y = 0; y < rh; y++) for (let x = 0; x < rw; x++) for (let k = 0; k < 3; k++) {
      let v;
      if (y < 8) { q = (q * 1103515245 + 12345) & 0x7fffffff; v = (q >> 8) & 255; } else if (y < 16) v = (x * 3 + k) & 255; else if (y < 24) v = (y * 9 + k * 5) & 255;
      else if (y < 32) v = ((x + y) * 4 + k) & 255; else v = (x * 4 + y * 4 + (x & y ? 20 : 0) + k) & 255;
      src[(y * rw + x) * 3 + k] = v;
    }
    const png = codec.pngEncode(rw, rh, src), idat = []; let p = 8;
    while (p < png.length) { const len = png.readUInt32BE(p); if (png.toString('latin1', p + 4, p + 8) === 'IDAT') idat.push(png.subarray(p + 8, p + 8 + len)); p += 12 + len; }
    const raw = zlib.inflateSync(Buffer.concat(idat)), stride = rw * 3, out = Buffer.alloc(stride * rh), used = new Set();
    for (let y = 0; y < rh; y++) {
      const f = raw[y * (stride + 1)]; used.add(f);
      for (let i = 0; i < stride; i++) {
        const x = raw[y * (stride + 1) + 1 + i], a = i >= 3 ? out[y * stride + i - 3] : 0, b = y ? out[(y - 1) * stride + i] : 0, c = y && i >= 3 ? out[(y - 1) * stride + i - 3] : 0;
        const pp = a + b - c, pa = Math.abs(pp - a), pb = Math.abs(pp - b), pc = Math.abs(pp - c);
        out[y * stride + i] = (x + (f === 0 ? 0 : f === 1 ? a : f === 2 ? b : f === 3 ? (a + b) >> 1 : f === 4 ? (pa <= pb && pa <= pc ? a : pb <= pc ? b : c) : NaN)) & 255;
      }
    }
    ok('the writer uses the sub, up and paeth filters on such a picture, and only filter bytes the specification defines (0, 1, 2, 4)', [1, 2, 4].every((f) => used.has(f)) && [...used].every((f) => [0, 1, 2, 4].indexOf(f) >= 0), [...used].join(','));
    ok('a reader written from the specification gets exactly the picture back from the bytes the writer made', out.equals(src));
  }
}

// ---- every colour type, depth and filter
{
  const f5 = [0, 1, 2, 3, 4];
  let img = codec.pngDecode(mkpng(2, 5, 8, 2, [[10, 20, 30, 40, 50, 60], [11, 22, 33, 44, 55, 66], [1, 2, 3, 4, 5, 6], [200, 100, 50, 25, 12, 6], [9, 9, 9, 8, 8, 8]], f5));
  ok('RGB, 8 bits, all five filters, one on each row', eq(img, [10, 20, 30, 255, 40, 50, 60, 255, 11, 22, 33, 255, 44, 55, 66, 255, 1, 2, 3, 255, 4, 5, 6, 255, 200, 100, 50, 255, 25, 12, 6, 255, 9, 9, 9, 255, 8, 8, 8, 255]));
  img = codec.pngDecode(mkpng(2, 5, 8, 6, [[1, 2, 3, 4, 5, 6, 7, 8], [9, 10, 11, 12, 13, 14, 15, 16], [200, 1, 2, 255, 3, 4, 5, 0], [0, 0, 0, 0, 255, 255, 255, 255], [7, 7, 7, 7, 8, 8, 8, 8]], f5));
  ok('RGBA, 8 bits, all five filters', eq(img, [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 200, 1, 2, 255, 3, 4, 5, 0, 0, 0, 0, 0, 255, 255, 255, 255, 7, 7, 7, 7, 8, 8, 8, 8]));
  img = codec.pngDecode(mkpng(3, 2, 8, 0, [[0, 128, 255], [10, 20, 30]], [4, 3]));
  ok('gray, 8 bits', eq(img, [0, 0, 0, 255, 128, 128, 128, 255, 255, 255, 255, 255, 10, 10, 10, 255, 20, 20, 20, 255, 30, 30, 30, 255]));
  img = codec.pngDecode(mkpng(2, 1, 8, 4, [[100, 50, 200, 255]], [0]));
  ok('gray with alpha, 8 bits', eq(img, [100, 100, 100, 50, 200, 200, 200, 255]));
  img = codec.pngDecode(mkpng(2, 1, 16, 2, [[1, 99, 2, 98, 3, 97, 4, 96, 5, 95, 6, 94]], [0]));
  ok('RGB, 16 bits: the high byte is kept', eq(img, [1, 2, 3, 255, 4, 5, 6, 255]));
  img = codec.pngDecode(mkpng(2, 1, 16, 0, [[77, 1, 200, 255]], [0]));
  ok('gray, 16 bits', eq(img, [77, 77, 77, 255, 200, 200, 200, 255]));
  img = codec.pngDecode(mkpng(4, 1, 2, 0, [[0b00011011]], [0]));
  ok('gray, 2 bits: 0, 1, 2, 3 become 0, 85, 170, 255', eq(img, [0, 0, 0, 255, 85, 85, 85, 255, 170, 170, 170, 255, 255, 255, 255, 255]));
  img = codec.pngDecode(mkpng(3, 1, 1, 0, [[0b10100000]], [0]));
  ok('gray, 1 bit', eq(img, [255, 255, 255, 255, 0, 0, 0, 255, 255, 255, 255, 255]));
  img = codec.pngDecode(mkpng(3, 1, 4, 3, [[0x01, 0x20]], [0], { plte: [255, 0, 0, 0, 255, 0, 0, 0, 255], trns: [255, 128] }));
  ok('palette, 4 bits, with a transparency table that covers only the first two entries', eq(img, [255, 0, 0, 255, 0, 255, 0, 128, 0, 0, 255, 255]));
  img = codec.pngDecode(mkpng(2, 1, 8, 3, [[1, 0]], [0], { plte: [9, 8, 7, 1, 2, 3] }));
  ok('palette, 8 bits, no transparency table', eq(img, [1, 2, 3, 255, 9, 8, 7, 255]));
}

// ---- what a PNG reader must refuse
{
  const good = mkpng(2, 2, 8, 2, [[1, 2, 3, 4, 5, 6], [7, 8, 9, 10, 11, 12]], [0, 0]);
  refuses('not a PNG', () => codec.pngDecode(Buffer.from('hello world, this is not a picture at all at all')), 'not a PNG');
  refuses('an empty buffer', () => codec.pngDecode(Buffer.alloc(0)));
  refuses('a PNG cut off in its data', () => codec.pngDecode(good.subarray(0, good.length - 20)));
  refuses('an interlaced PNG', () => codec.pngDecode(mkpng(2, 2, 8, 2, [[1, 2, 3, 4, 5, 6], [7, 8, 9, 10, 11, 12]], [0, 0], { interlace: 1 })), 'interlaced');
  {   // a filter byte of 9: rebuild the IDAT by hand
    const ihdr = Buffer.alloc(13); ihdr.writeUInt32BE(1, 0); ihdr.writeUInt32BE(1, 4); ihdr[8] = 8; ihdr[9] = 0;
    const bad = Buffer.concat([sig, chunk('IHDR', ihdr), chunk('IDAT', zlib.deflateSync(Buffer.from([9, 5]))), chunk('IEND', Buffer.alloc(0))]);
    refuses('a filter byte that is not 0 to 4', () => codec.pngDecode(bad), 'filter');
  }
  {   // a header that claims 60000 x 60000: refused before anything is allocated for it
    const ihdr = Buffer.alloc(13); ihdr.writeUInt32BE(60000, 0); ihdr.writeUInt32BE(60000, 4); ihdr[8] = 8; ihdr[9] = 2;
    const huge = Buffer.concat([sig, chunk('IHDR', ihdr), chunk('IDAT', zlib.deflateSync(Buffer.alloc(10))), chunk('IEND', Buffer.alloc(0))]);
    const t0 = Date.now(), e = throws(() => codec.pngDecode(huge));
    ok('a PNG that claims 60000 x 60000 is refused as too large', e instanceof Error && /too large/.test(e.message) && Date.now() - t0 < 200, e && e.message);
  {   // the pixel cap by itself (both sides are under the side limit): 4 megapixels, a memory cap, exact at the edge
    const hdr = (w, h) => { const i = Buffer.alloc(13); i.writeUInt32BE(w, 0); i.writeUInt32BE(h, 4); i[8] = 8; i[9] = 2; return Buffer.concat([sig, chunk('IHDR', i), chunk('IDAT', zlib.deflateSync(Buffer.alloc(10))), chunk('IEND', Buffer.alloc(0))]); };
    ok('the cap the reader holds is 4 megapixels and 4096 on a side', codec.MAX_PIXELS === 4000000 && codec.MAX_SIDE === 4096, codec.MAX_PIXELS + ' ' + codec.MAX_SIDE);
    let t0 = Date.now(), e = throws(() => codec.pngDecode(hdr(2001, 2000)));
    ok('a PNG of 2001 x 2000 (one column over 4 megapixels) is refused as too large, at once', e instanceof Error && /too large/.test(e.message) && Date.now() - t0 < 200, e && e.message);
    e = throws(() => codec.pngDecode(hdr(4000, 1001)));
    ok('...a wide one of 4000 x 1001 too', e instanceof Error && /too large/.test(e.message), e && e.message);
    e = throws(() => codec.pngDecode(hdr(2000, 2000)));
    ok('a PNG of exactly 2000 x 2000 passes the size check (it fails later for its data, not for its size)', e instanceof Error && !/too large|no size/.test(e.message), e && e.message);
    e = throws(() => codec.pngDecode(hdr(4096, 976)));
    ok('...and 4096 x 976, the widest that fits', e instanceof Error && !/too large|no size/.test(e.message), e && e.message);
    e = throws(() => codec.pngDecode(hdr(5000, 100)));
    ok('a long thin PNG of 5000 x 100 (half a megapixel, but over 4096 on a side) is refused as too large: the side limit stands on its own', e instanceof Error && /too large/.test(e.message), e && e.message);
    e = throws(() => codec.pngDecode(hdr(4096, 100)));
    ok('...and 4096 x 100 is not refused for its size', e instanceof Error && !/too large|no size/.test(e.message), e && e.message);
    const flat = Buffer.alloc(2000 * 2000 * 3, 120);
    let img4 = null; e = throws(() => { img4 = codec.pngDecode(Buffer.from(codec.pngEncode(2000, 2000, flat))); });
    ok('a real 2000 x 2000 PNG (exactly 4 megapixels) is read whole', e === null && img4.w === 2000 && img4.h === 2000 && img4.rgba.length === 2000 * 2000 * 4 && img4.rgba[0] === 120 && img4.rgba[3] === 255, e ? e.message : img4 && (img4.w + 'x' + img4.h));
  }
    ihdr.writeUInt32BE(0, 0);
    refuses('a PNG with no width', () => codec.pngDecode(Buffer.concat([sig, chunk('IHDR', ihdr), chunk('IDAT', zlib.deflateSync(Buffer.alloc(10))), chunk('IEND', Buffer.alloc(0))])), 'no size');
  }
  {   // data that inflates to far more than the header says: stopped at the size the header allows
    const ihdr = Buffer.alloc(13); ihdr.writeUInt32BE(2, 0); ihdr.writeUInt32BE(2, 4); ihdr[8] = 8; ihdr[9] = 2;
    const bomb = Buffer.concat([sig, chunk('IHDR', ihdr), chunk('IDAT', zlib.deflateSync(Buffer.alloc(50 * 1000 * 1000))), chunk('IEND', Buffer.alloc(0))]);
    const t0 = Date.now();
    refuses('data that inflates to 50 MB for a 2 x 2 picture', () => codec.pngDecode(bomb));
    ok('and it is stopped quickly', Date.now() - t0 < 1500, String(Date.now() - t0));
  }
  refuses('a palette picture with no palette', () => codec.pngDecode(mkpng(1, 1, 8, 3, [[0]], [0])), 'palette');
  refuses('a palette index past the palette', () => codec.pngDecode(mkpng(1, 1, 8, 3, [[5]], [0], { plte: [1, 2, 3] })), 'palette');
  refuses('a bit depth that the colour type does not allow', () => codec.pngDecode(mkpng(1, 1, 4, 2, [[0, 0]], [0])), 'bit depth');
  refuses('a chunk whose length runs past the end', () => { const b = Buffer.from(good); b.writeUInt32BE(0x7fffffff, 33); return codec.pngDecode(b); }, 'past');
}

// ---- the JPEG from a browser
const fx = fs.readFileSync(path.join(__dirname, 'helpers', 'avatar-fixture.jpg'));
{
  const t0 = Date.now(), img = codec.jpegDecode(fx), took = Date.now() - t0;
  ok('the fixture JPEG reads as 300 x 300', img.w === 300 && img.h === 300);
  ok('a 300 x 300 JPEG reads in well under a second', took < 1000, took + ' ms');
  const px = (x, y) => [0, 1, 2].map((k) => img.rgba[(y * 300 + x) * 4 + k]);
  const near = (a, b, d) => a.every((v, i) => Math.abs(v - b[i]) <= d);
  // the browser's own reading of the same bytes (made once with tests/helpers/avatar-fixture.jpg when it was saved)
  ok('a pixel inside the red square is the browser\'s red (224, 31, 32) to within 3', near(px(60, 60), [224, 31, 32], 3), px(60, 60).join(','));
  ok('a pixel inside the white disc is white', near(px(210, 80), [255, 255, 255], 3), px(210, 80).join(','));
  ok('a pixel inside the yellow square is the browser\'s (240, 209, 33) to within 3', near(px(240, 240), [240, 209, 33], 3), px(240, 240).join(','));
  const quad = [[124.8, 104.8, 140.6], [119.8, 180.1, 206.5], [80, 159, 193.7], [157.5, 176.9, 124.9]];
  [[0, 0], [150, 0], [0, 150], [150, 150]].forEach(([x0, y0], qi) => {
    const s = [0, 0, 0]; for (let y = y0; y < y0 + 150; y++) for (let x = x0; x < x0 + 150; x++) for (let k = 0; k < 3; k++) s[k] += img.rgba[(y * 300 + x) * 4 + k];
    ok('quarter ' + (qi + 1) + ' has the browser\'s average colour to within 1 level', near(s.map((v) => v / 22500), quad[qi], 1), s.map((v) => (v / 22500).toFixed(1)).join(','));
  });
  ok('every pixel is opaque', img.rgba.every((v, i) => i % 4 !== 3 || v === 255));
  const viaDecode = codec.decode(fx);
  ok('decode() picks the JPEG reader by its first bytes', viaDecode.w === 300);
  ok('decode() picks the PNG reader by its first bytes', codec.decode(codec.pngEncode(2, 2, Buffer.alloc(12))).w === 2);
  refuses('decode() says so for a WebP picture', () => codec.decode(Buffer.concat([Buffer.from('RIFF'), Buffer.alloc(4), Buffer.from('WEBPVP8 '), Buffer.alloc(20)])), 'WebP');
  refuses('decode() says so for something else', () => codec.decode(Buffer.from('GIF89a' + 'x'.repeat(30))), 'not read');
}

// ---- JPEGs it must refuse, and damage it must survive
{
  const sof = fx.indexOf(Buffer.from([0xff, 0xc0]));
  ok('the fixture has a baseline frame header to patch', sof > 0);
  const patch = (off, val) => { const b = Buffer.from(fx); b[sof + off] = val; return b; };
  refuses('a progressive JPEG (the frame marker changed to progressive)', () => codec.jpegDecode(patch(1, 0xc2)), 'progressive');
  refuses('a JPEG of 12 bits', () => codec.jpegDecode(patch(4, 12)), '8 bits');
  refuses('a JPEG of four colours', () => codec.jpegDecode(patch(9, 4)), 'colours');
  { const b = Buffer.from(fx); b.writeUInt16BE(60000, sof + 5); b.writeUInt16BE(60000, sof + 7); const t0 = Date.now(), e = throws(() => codec.jpegDecode(b)); ok('a JPEG that claims 60000 x 60000 is refused as too large, quickly', e instanceof Error && /too large/.test(e.message) && Date.now() - t0 < 200, e && e.message); }
  { const b = Buffer.from(fx); b.writeUInt16BE(2000, sof + 5); b.writeUInt16BE(2001, sof + 7); const e = throws(() => codec.jpegDecode(b)); ok('a JPEG that claims 2001 x 2000 (over 4 megapixels, both sides under the limit) is refused as too large', e instanceof Error && /too large/.test(e.message), e && e.message);
    const c = Buffer.from(fx); c.writeUInt16BE(2000, sof + 5); c.writeUInt16BE(2000, sof + 7); const e2 = throws(() => codec.jpegDecode(c)); ok('...and one of exactly 2000 x 2000 passes the size check (it fails later, for its data)', e2 instanceof Error && !/too large|no size/.test(e2.message), e2 && e2.message); }
  { const b = Buffer.from(fx); b.writeUInt16BE(0, sof + 5); refuses('a JPEG with no height', () => codec.jpegDecode(b), 'no size'); }
  refuses('not a JPEG', () => codec.jpegDecode(Buffer.from('nothing here at all')), 'not a JPEG');
  refuses('a JPEG with only its first two bytes', () => codec.jpegDecode(Buffer.from([0xff, 0xd8])));
  refuses('a JPEG with the tables and frame but no scan', () => codec.jpegDecode(fx.subarray(0, fx.indexOf(Buffer.from([0xff, 0xda])))), 'no end');

  // cut at many places and damaged at many places: it returns a picture or throws an Error, quickly, and never anything else
  let bad = 0, errors = 0, pictures = 0; const t0 = Date.now();
  const tryIt = (b) => { try { const r = codec.jpegDecode(b); if (r && r.w > 0) pictures++; else bad++; } catch (e) { if (e instanceof Error && e.constructor === Error) errors++; else bad++; } };
  for (let n = 0; n < fx.length; n += 37) tryIt(fx.subarray(0, n));
  let s = 99;
  const rnd = () => { s = (s * 1103515245 + 12345) & 0x7fffffff; return s; };
  for (let i = 0; i < 500; i++) { const b = Buffer.from(fx); const k = 1 + (rnd() % 3); for (let j = 0; j < k; j++) b[rnd() % b.length] ^= 1 << (rnd() % 8); tryIt(b); }
  ok(Math.ceil(fx.length / 37) + ' cuts and 500 damaged copies of the JPEG: each gives a picture or a plain Error, nothing else', bad === 0, bad + ' odd results');
  ok('both outcomes happened (so the test saw refusals and survivals)', errors > 20 && pictures > 20, errors + ' refused, ' + pictures + ' read');
  ok('and all of them took under 30 seconds', Date.now() - t0 < 30000, String(Date.now() - t0));
}

// ---- cutting and shrinking
{
  const mk = (w, h, f) => { const rgba = new Uint8Array(w * h * 4); for (let y = 0; y < h; y++) for (let x = 0; x < w; x++) { const c = f(x, y); rgba.set([c[0], c[1], c[2], c[3] === undefined ? 255 : c[3]], (y * w + x) * 4); } return { w, h, rgba }; };
  const same = codec.coverRgb(mk(4, 3, (x, y) => [x * 50, y * 80, 7]), 4, 3);
  ok('the same size gives the same pixels', same[0] === 0 && same[3] === 50 && same[(1 * 4 + 2) * 3 + 1] === 80 && same[(2 * 4 + 3) * 3] === 150 && same[(2 * 4 + 3) * 3 + 2] === 7);
  const half = codec.coverRgb(mk(8, 8, (x, y) => ((x + y) % 2 ? [200, 0, 0] : [0, 0, 0])), 4, 4);
  ok('a fine chequer shrunk to half size is the average of what it covers (100)', half.every((v, i) => i % 3 !== 0 || v === 100) && half.every((v, i) => i % 3 === 0 || v === 0), Array.from(half.slice(0, 3)).join(','));
  const lr = mk(100, 50, (x) => (x < 50 ? [255, 0, 0] : [0, 0, 255])), tall = codec.coverRgb(lr, 20, 40);
  ok('a wide picture cut for a tall space keeps its middle: red on the left, blue on the right', tall[(20 * 20 + 2) * 3] === 255 && tall[(20 * 20 + 17) * 3 + 2] === 255, Array.from(tall.slice((20 * 20 + 2) * 3, (20 * 20 + 2) * 3 + 3)).join(','));
  ok('and the cut is the middle half: the seam falls in the middle of the output', tall[(20 * 20 + 9) * 3] === 255 && tall[(20 * 20 + 10) * 3 + 2] === 255);
  const big = codec.coverRgb(mk(2, 2, (x, y) => [x * 255, y * 255, 0]), 8, 8);
  ok('a small picture drawn larger is read smoothly between its pixels', big[(0 * 8 + 0) * 3] === 0 && big[(0 * 8 + 7) * 3] === 255 && big[(0 * 8 + 3) * 3] > 60 && big[(0 * 8 + 3) * 3] < 140, Array.from(big.slice(0, 24)).filter((v, i) => i % 3 === 0).join(','));
  const clear = codec.coverRgb(mk(2, 2, () => [0, 0, 0, 0]), 2, 2);
  ok('a picture that is not opaque is drawn over white', clear.every((v) => v === 255));
  const half2 = codec.coverRgb(mk(2, 1, () => [0, 0, 0, 128]), 1, 1);
  ok('and a half transparent one is half way to white', Math.abs(half2[0] - 127) <= 1, String(half2[0]));
  ok('the result is always tw * th * 3 bytes', codec.coverRgb(mk(7, 5, () => [1, 2, 3]), 13, 3).length === 13 * 3 * 3);
}

done('imagecodec');
