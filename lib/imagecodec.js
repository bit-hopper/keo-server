'use strict';
// Just enough picture reading and writing for the link-preview picture (lib/previewimage.js), with nothing but Node: a PNG writer, a PNG reader, a JPEG reader
// and a resizer. The host has no image library and takes none on purpose.
//
// What it reads is what people published: the profile window's cropper makes JPEGs (a canvas's own, so baseline, one scan), and the manifest allows PNG and WebP too. So:
//   PNG   8 or 16 bits, every colour type, not interlaced.        JPEG  baseline or extended sequential, 8 bits, one or three components, any sampling.
//   WebP, progressive JPEG, arithmetic coding, CMYK, interlaced PNG: refused with an Error that says so; the caller draws without that picture.
// Every reader works on bytes a stranger signed and published, so each one: refuses a picture over MAX_SIDE on a side or MAX_PIXELS in all BEFORE it allocates
// for it, checks every length against the bytes it has, and throws an Error (never anything else, never a hang) on anything it does not understand. It must not
// be used to read a picture for any purpose that needs the exact pixels a browser would give: the JPEG upsampling and rounding differ by a few levels.
const zlib = require('zlib');

// The cap is 4 megapixels, and it is a memory cap: a card's pictures are decoded and held while it is drawn, at about 5 to 6 MB of the process's peak for every
// megapixel (measured on one machine, in a fresh process that only reads the pictures: a card with two flat 12 megapixel pictures peaked at 199 MB, with two of
// 4 megapixels at 124 MB, with none at 76 MB). What the profile window makes is 300 x 300 and 834 x 160, about thirty times under the cap; a picture over it is left
// out of the card like any other the reader cannot use.
const MAX_SIDE = 4096, MAX_PIXELS = 4 * 1000 * 1000;
const fail = (m) => { throw new Error(m); };
function checkSize(w, h) {
  if (!(w >= 1 && h >= 1)) fail('the picture has no size');
  if (w > MAX_SIDE || h > MAX_SIDE || w * h > MAX_PIXELS) fail('the picture is too large to read');
}

// ---------------------------------------------------------------------------------------------------------------------------------------------------------------
// PNG
// ---------------------------------------------------------------------------------------------------------------------------------------------------------------
const CRC_TABLE = (() => { const t = new Uint32Array(256); for (let n = 0; n < 256; n++) { let c = n; for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1; t[n] = c >>> 0; } return t; })();
function crc32(buf) { let c = 0xffffffff; for (let i = 0; i < buf.length; i++) c = CRC_TABLE[(c ^ buf[i]) & 255] ^ (c >>> 8); return (c ^ 0xffffffff) >>> 0; }
function chunk(type, data) {
  const len = Buffer.alloc(4); len.writeUInt32BE(data.length);
  const body = Buffer.concat([Buffer.from(type, 'latin1'), data]), crc = Buffer.alloc(4); crc.writeUInt32BE(crc32(body));
  return Buffer.concat([len, body, crc]);
}
const SIG = Buffer.from([137, 80, 78, 71, 13, 10, 26, 10]);

// rgb: w * h * 3 bytes. Each row gets the filter (none, sub, up, paeth) with the smallest sum of absolute values, the usual guess at what compresses best.
// `level` is zlib's effort, 6 unless asked: on a 1200 x 630 photograph level 9 took 1.7 s against 0.25 s at level 6 for a file 4% smaller (one machine, measured), and the
// host does nothing else while it draws a picture.
function pngEncode(w, h, rgb, level) {
  if (rgb.length !== w * h * 3) fail('pngEncode: the bytes are not w * h * 3');
  const bpp = 3, stride = w * bpp, raw = Buffer.alloc((stride + 1) * h), cand = [Buffer.alloc(stride), Buffer.alloc(stride), Buffer.alloc(stride), Buffer.alloc(stride)];
  for (let y = 0; y < h; y++) {
    const row = rgb.subarray(y * stride, y * stride + stride), prev = y ? rgb.subarray((y - 1) * stride, y * stride) : null;
    for (let i = 0; i < stride; i++) {
      const a = i >= bpp ? row[i - bpp] : 0, b = prev ? prev[i] : 0, c = prev && i >= bpp ? prev[i - bpp] : 0, x = row[i];
      const p = a + b - c, pa = Math.abs(p - a), pb = Math.abs(p - b), pc = Math.abs(p - c);
      cand[0][i] = x; cand[1][i] = (x - a) & 255; cand[2][i] = (x - b) & 255; cand[3][i] = (x - (pa <= pb && pa <= pc ? a : pb <= pc ? b : c)) & 255;
    }
    let best = 0, bestSum = Infinity;
    for (let f = 0; f < 4; f++) { let s = 0; const cf = cand[f]; for (let i = 0; i < stride; i++) { const v = cf[i]; s += v < 128 ? v : 256 - v; } if (s < bestSum) { bestSum = s; best = f; } }
    raw[y * (stride + 1)] = best === 3 ? 4 : best; cand[best].copy(raw, y * (stride + 1) + 1);   // candidate 3 is the Paeth filter, whose byte in a PNG is 4 (3 is Average)
  }
  const ihdr = Buffer.alloc(13); ihdr.writeUInt32BE(w, 0); ihdr.writeUInt32BE(h, 4); ihdr[8] = 8; ihdr[9] = 2;
  return Buffer.concat([SIG, chunk('IHDR', ihdr), chunk('IDAT', zlib.deflateSync(raw, { level: level === undefined ? 6 : level })), chunk('IEND', Buffer.alloc(0))]);
}

// -> { w, h, rgba } (rgba: Uint8Array, 4 bytes a pixel). The checksums of the chunks are not checked: a damaged picture shows damaged, which is all a checksum would say.
function pngDecode(buf) {
  if (buf.length < 33 || !SIG.equals(buf.subarray(0, 8))) fail('not a PNG picture');
  let p = 8, ihdr = null, plte = null, trns = null; const idat = [];
  while (p + 8 <= buf.length) {
    const len = buf.readUInt32BE(p), type = buf.toString('latin1', p + 4, p + 8);
    if (len > buf.length - p - 12) fail('a PNG chunk runs past the end');
    const d = buf.subarray(p + 8, p + 8 + len);
    if (type === 'IHDR') ihdr = d; else if (type === 'PLTE') plte = d; else if (type === 'tRNS') trns = d; else if (type === 'IDAT') idat.push(d); else if (type === 'IEND') break;
    p += 12 + len;
  }
  if (!ihdr || ihdr.length < 13 || !idat.length) fail('a PNG with no header or no data');
  const w = ihdr.readUInt32BE(0), h = ihdr.readUInt32BE(4), depth = ihdr[8], ct = ihdr[9], inter = ihdr[12];
  checkSize(w, h);
  if (inter !== 0) fail('an interlaced PNG is not read');
  const chans = { 0: 1, 2: 3, 3: 1, 4: 2, 6: 4 }[ct];
  if (!chans) fail('a PNG colour type that is not known');
  if (!((ct === 3 && [1, 2, 4, 8].indexOf(depth) >= 0) || (ct === 0 && [1, 2, 4, 8, 16].indexOf(depth) >= 0) || (ct !== 3 && ct !== 0 && (depth === 8 || depth === 16)))) fail('a PNG bit depth that is not allowed');
  if (ct === 3 && !plte) fail('a palette PNG with no palette');
  const bits = chans * depth, stride = Math.ceil(w * bits / 8), bpp = Math.max(1, bits >> 3), need = (stride + 1) * h;
  let raw;
  try { raw = zlib.inflateSync(Buffer.concat(idat), { maxOutputLength: need }); } catch (e) { fail('the PNG data does not inflate'); }
  if (raw.length < need) fail('the PNG data is short');
  const img = Buffer.alloc(stride * h);
  for (let y = 0; y < h; y++) {
    const f = raw[y * (stride + 1)], src = y * (stride + 1) + 1, dst = y * stride, up = (y - 1) * stride;
    if (f > 4) fail('a PNG filter that is not known');
    for (let i = 0; i < stride; i++) {
      const x = raw[src + i], a = i >= bpp ? img[dst + i - bpp] : 0, b = y ? img[up + i] : 0, c = y && i >= bpp ? img[up + i - bpp] : 0;
      let v;
      if (f === 0) v = x; else if (f === 1) v = x + a; else if (f === 2) v = x + b; else if (f === 3) v = x + ((a + b) >> 1);
      else { const pp = a + b - c, pa = Math.abs(pp - a), pb = Math.abs(pp - b), pc = Math.abs(pp - c); v = x + (pa <= pb && pa <= pc ? a : pb <= pc ? b : c); }
      img[dst + i] = v & 255;
    }
  }
  const out = new Uint8Array(w * h * 4);
  const sample = (y, x, c) => {   // channel c of pixel x in row y, as 0..255 (16 bit: the high byte), or the raw index for 1, 2 and 4 bits
    const row = y * stride;
    if (depth === 8) return img[row + x * chans + c];
    if (depth === 16) return img[row + (x * chans + c) * 2];
    const per = 8 / depth, byte = img[row + Math.floor(x / per)], shift = 8 - depth * (x % per + 1);
    return (byte >> shift) & ((1 << depth) - 1);
  };
  for (let y = 0; y < h; y++) for (let x = 0; x < w; x++) {
    const o = (y * w + x) * 4;
    if (ct === 3) { const i = sample(y, x, 0); if (i * 3 + 2 >= plte.length) fail('a palette index past the palette'); out[o] = plte[i * 3]; out[o + 1] = plte[i * 3 + 1]; out[o + 2] = plte[i * 3 + 2]; out[o + 3] = trns && i < trns.length ? trns[i] : 255; }
    else if (ct === 0) { let g = sample(y, x, 0); if (depth < 8) g = Math.round(g * 255 / ((1 << depth) - 1)); out[o] = out[o + 1] = out[o + 2] = g; out[o + 3] = 255; }
    else if (ct === 4) { const g = sample(y, x, 0); out[o] = out[o + 1] = out[o + 2] = g; out[o + 3] = sample(y, x, 1); }
    else { out[o] = sample(y, x, 0); out[o + 1] = sample(y, x, 1); out[o + 2] = sample(y, x, 2); out[o + 3] = ct === 6 ? sample(y, x, 3) : 255; }
  }
  return { w, h, rgba: out };
}

// ---------------------------------------------------------------------------------------------------------------------------------------------------------------
// JPEG (baseline and extended sequential, Huffman, 8 bits)
// ---------------------------------------------------------------------------------------------------------------------------------------------------------------
const ZIGZAG = Int32Array.from([0, 1, 8, 16, 9, 2, 3, 10, 17, 24, 32, 25, 18, 11, 4, 5, 12, 19, 26, 33, 40, 48, 41, 34, 27, 20, 13, 6, 7, 14, 21, 28, 35, 42, 49, 56, 57, 50, 43, 36, 29, 22, 15, 23, 30, 37, 44, 51, 58, 59, 52, 45, 38, 31, 39, 46, 53, 60, 61, 54, 47, 55, 62, 63]);
const IDCT_T = (() => { const t = new Float64Array(64); for (let x = 0; x < 8; x++) for (let u = 0; u < 8; u++) t[x * 8 + u] = (u === 0 ? Math.SQRT1_2 : 1) / 2 * Math.cos((2 * x + 1) * u * Math.PI / 16); return t; })();

function huffTable(counts, symbols) {
  const maxcode = new Int32Array(18).fill(-1), valptr = new Int32Array(17), mincode = new Int32Array(17);
  let code = 0, k = 0;
  for (let l = 1; l <= 16; l++) { valptr[l] = k; mincode[l] = code; code += counts[l - 1]; k += counts[l - 1]; maxcode[l] = counts[l - 1] ? code - 1 : -1; code <<= 1; }
  return { maxcode, valptr, mincode, symbols };
}

function idct(coef, out, outOff, stride) {   // coef: 64 numbers (row v, column u) already multiplied by the quantisation table; writes 8 x 8 samples
  const tmp = new Float64Array(64);
  for (let v = 0; v < 8; v++) for (let x = 0; x < 8; x++) { let s = 0; for (let u = 0; u < 8; u++) { const c = coef[v * 8 + u]; if (c) s += IDCT_T[x * 8 + u] * c; } tmp[v * 8 + x] = s; }
  for (let x = 0; x < 8; x++) for (let y = 0; y < 8; y++) {
    let s = 0; for (let v = 0; v < 8; v++) s += IDCT_T[y * 8 + v] * tmp[v * 8 + x];
    s = Math.round(s + 128); out[outOff + y * stride + x] = s < 0 ? 0 : s > 255 ? 255 : s;
  }
}

function jpegDecode(buf) {
  if (buf.length < 4 || buf[0] !== 0xff || buf[1] !== 0xd8) fail('not a JPEG picture');
  const qt = [], dcT = [], acT = [];
  let p = 2, frame = null, restart = 0, adobe = -1, scans = 0;
  const u16 = (o) => { if (o + 2 > buf.length) fail('a JPEG that stops short'); return buf.readUInt16BE(o); };
  for (;;) {
    while (p < buf.length && buf[p] !== 0xff) p++;
    while (p < buf.length && buf[p] === 0xff) p++;
    if (p >= buf.length) fail('a JPEG with no end');
    const m = buf[p++];
    if (m === 0xd9) break;
    if (m === 0x00 || m === 0x01 || (m >= 0xd0 && m <= 0xd8)) continue;
    const len = u16(p), end = p + len;
    if (len < 2 || end > buf.length) fail('a JPEG segment that runs past the end');
    const seg = buf.subarray(p + 2, end);
    if (m === 0xdb) {
      let o = 0;
      while (o < seg.length) {
        const pq = seg[o] >> 4, id = seg[o] & 15; o++;
        if (id > 3 || pq > 1 || o + (pq ? 128 : 64) > seg.length) fail('a bad JPEG quantisation table');
        const t = new Int32Array(64);
        for (let k = 0; k < 64; k++) { t[k] = pq ? seg.readUInt16BE(o) : seg[o]; o += pq ? 2 : 1; }
        qt[id] = t;
      }
    } else if (m === 0xc4) {
      let o = 0;
      while (o < seg.length) {
        if (o + 17 > seg.length) fail('a bad JPEG Huffman table');
        const cls = seg[o] >> 4, id = seg[o] & 15, counts = seg.subarray(o + 1, o + 17); let n = 0;
        for (let i = 0; i < 16; i++) n += counts[i];
        if (id > 3 || cls > 1 || n > 256 || o + 17 + n > seg.length) fail('a bad JPEG Huffman table');
        (cls ? acT : dcT)[id] = huffTable(counts, seg.subarray(o + 17, o + 17 + n));
        o += 17 + n;
      }
    } else if (m === 0xdd) { restart = seg.length >= 2 ? seg.readUInt16BE(0) : 0; }
    else if (m === 0xee) { if (seg.length >= 12 && seg.toString('latin1', 0, 5) === 'Adobe') adobe = seg[11]; }
    else if (m === 0xc0 || m === 0xc1) {
      if (frame) fail('a JPEG with two frames');
      if (seg.length < 6 || seg[0] !== 8) fail('a JPEG that is not 8 bits');
      const h = seg.readUInt16BE(1), w = seg.readUInt16BE(3), n = seg[5];
      checkSize(w, h);
      if ((n !== 1 && n !== 3) || seg.length < 6 + n * 3) fail('a JPEG with a number of colours that is not read');
      const comps = []; let hmax = 1, vmax = 1;
      for (let i = 0; i < n; i++) {
        const id = seg[6 + i * 3], hs = seg[7 + i * 3] >> 4, vs = seg[7 + i * 3] & 15, tq = seg[8 + i * 3];
        if (hs < 1 || hs > 4 || vs < 1 || vs > 4 || tq > 3) fail('a bad JPEG component');
        comps.push({ id, h: hs, v: vs, tq, pred: 0 }); hmax = Math.max(hmax, hs); vmax = Math.max(vmax, vs);
      }
      const mcux = Math.ceil(w / (8 * hmax)), mcuy = Math.ceil(h / (8 * vmax));
      for (const c of comps) { c.bw = mcux * c.h; c.bh = mcuy * c.v; c.pw = c.bw * 8; c.plane = new Uint8Array(c.pw * c.bh * 8); c.cw = Math.ceil(w * c.h / hmax); c.ch = Math.ceil(h * c.v / vmax); }
      frame = { w, h, comps, hmax, vmax, mcux, mcuy };
    } else if (m >= 0xc2 && m <= 0xcf && m !== 0xc4 && m !== 0xc8 && m !== 0xcc) fail('this kind of JPEG (progressive, lossless or arithmetic) is not read');
    else if (m === 0xda) {
      if (!frame) fail('a JPEG scan before its frame');
      const ns = seg[0];
      if (ns < 1 || ns > frame.comps.length || seg.length < 1 + ns * 2 + 3) fail('a bad JPEG scan');
      const sc = [];
      for (let i = 0; i < ns; i++) {
        const c = frame.comps.find((x) => x.id === seg[1 + i * 2]), t = seg[2 + i * 2];
        if (!c || sc.indexOf(c) >= 0) fail('a JPEG scan of a component it does not have');
        c.td = dcT[t >> 4]; c.ta = acT[t & 15]; c.q = qt[c.tq];
        if (!c.td || !c.ta || !c.q) fail('a JPEG scan that lacks a table');
        sc.push(c);
      }
      p = end;
      p = scan(buf, p, frame, sc, restart);
      scans++;
      continue;
    }
    p = end;
  }
  if (!frame || !scans) fail('a JPEG with no picture in it');
  const { w, h, comps, hmax, vmax } = frame;
  // every component's value at every pixel: a bilinear read of its plane when it is smaller than the picture
  const planes = comps.map((c) => {
    const sx = c.h / hmax, sy = c.v / vmax, xs = new Int32Array(w * 2), xw = new Float32Array(w), out = new Uint8Array(w * h);
    for (let x = 0; x < w; x++) { let u = (x + 0.5) * sx - 0.5; if (u < 0) u = 0; if (u > c.cw - 1) u = c.cw - 1; const i0 = Math.floor(u); xs[x * 2] = i0; xs[x * 2 + 1] = Math.min(i0 + 1, c.cw - 1); xw[x] = u - i0; }
    for (let y = 0; y < h; y++) {
      let v = (y + 0.5) * sy - 0.5; if (v < 0) v = 0; if (v > c.ch - 1) v = c.ch - 1;
      const j0 = Math.floor(v), j1 = Math.min(j0 + 1, c.ch - 1), fy = v - j0, r0 = j0 * c.pw, r1 = j1 * c.pw;
      for (let x = 0; x < w; x++) {
        const fx = xw[x], a = c.plane[r0 + xs[x * 2]] * (1 - fx) + c.plane[r0 + xs[x * 2 + 1]] * fx, b = c.plane[r1 + xs[x * 2]] * (1 - fx) + c.plane[r1 + xs[x * 2 + 1]] * fx;
        out[y * w + x] = Math.round(a * (1 - fy) + b * fy);
      }
    }
    return out;
  });
  const rgba = new Uint8Array(w * h * 4), clamp = (v) => (v < 0 ? 0 : v > 255 ? 255 : Math.round(v));
  for (let i = 0; i < w * h; i++) {
    const o = i * 4;
    if (planes.length === 1) { rgba[o] = rgba[o + 1] = rgba[o + 2] = planes[0][i]; }
    else if (adobe === 0) { rgba[o] = planes[0][i]; rgba[o + 1] = planes[1][i]; rgba[o + 2] = planes[2][i]; }
    else { const y = planes[0][i], cb = planes[1][i] - 128, cr = planes[2][i] - 128; rgba[o] = clamp(y + 1.402 * cr); rgba[o + 1] = clamp(y - 0.344136 * cb - 0.714136 * cr); rgba[o + 2] = clamp(y + 1.772 * cb); }
    rgba[o + 3] = 255;
  }
  return { w, h, rgba };
}

// One scan: decodes the entropy-coded data that starts at p into the components' planes and returns where it ended (at the next marker).
function scan(buf, p, frame, sc, restart) {
  let bitBuf = 0, bitCnt = 0, n = 0;
  const readBit = () => {
    if (bitCnt === 0) {
      if (p >= buf.length) fail('a JPEG that stops in its data');
      const b = buf[p++];
      if (b === 0xff) { const b2 = buf[p]; if (b2 === 0) p++; else fail('a JPEG marker where data was expected'); }
      bitBuf = b; bitCnt = 8;
    }
    bitCnt--; return (bitBuf >> bitCnt) & 1;
  };
  const receive = (k) => { let v = 0; for (let i = 0; i < k; i++) v = (v << 1) | readBit(); return v; };
  const extend = (v, k) => (k === 0 ? 0 : v < (1 << (k - 1)) ? v - (1 << k) + 1 : v);
  const huff = (t) => { let code = readBit(), l = 1; while (l <= 16 && code > t.maxcode[l]) { code = (code << 1) | readBit(); l++; } if (l > 16) fail('a bad JPEG code'); return t.symbols[t.valptr[l] + code - t.mincode[l]]; };
  const coef = new Float64Array(64);
  const block = (c, bx, by) => {
    coef.fill(0);
    const t = huff(c.td);
    if (t > 15) fail('a bad JPEG difference');
    const d = t === 0 ? 0 : extend(receive(t), t);
    c.pred += d; coef[0] = c.pred * c.q[0];
    for (let k = 1; k < 64;) {
      const rs = huff(c.ta), s = rs & 15, r = rs >> 4;
      if (s === 0) { if (r < 15) break; k += 16; continue; }
      k += r; if (k > 63) fail('a bad JPEG run');
      coef[ZIGZAG[k]] = extend(receive(s), s) * c.q[k]; k++;
    }
    idct(coef, c.plane, by * 8 * c.pw + bx * 8, c.pw);
  };
  const endInterval = () => {   // a restart marker: drop the bits left in the byte, find the marker, start the predictions again
    bitCnt = 0;
    while (p < buf.length && buf[p] === 0xff && buf[p + 1] === 0xff) p++;
    if (p + 1 >= buf.length || buf[p] !== 0xff || buf[p + 1] < 0xd0 || buf[p + 1] > 0xd7) fail('a JPEG restart marker that is missing');
    p += 2; for (const c of frame.comps) c.pred = 0;
  };
  for (const c of frame.comps) c.pred = 0;
  if (sc.length === 1) {
    const c = sc[0], bw = Math.ceil(c.cw / 8), bh = Math.ceil(c.ch / 8);
    for (let by = 0; by < bh; by++) for (let bx = 0; bx < bw; bx++) { if (restart && n && n % restart === 0) endInterval(); block(c, bx, by); n++; }
  } else {
    for (let my = 0; my < frame.mcuy; my++) for (let mx = 0; mx < frame.mcux; mx++) {
      if (restart && n && n % restart === 0) endInterval();
      for (const c of sc) for (let v = 0; v < c.v; v++) for (let h = 0; h < c.h; h++) block(c, mx * c.h + h, my * c.v + v);
      n++;
    }
  }
  bitCnt = 0;
  return p;
}

// ---------------------------------------------------------------------------------------------------------------------------------------------------------------
// What kind of picture bytes are, and reading any of the kinds that are read.
// ---------------------------------------------------------------------------------------------------------------------------------------------------------------
function decode(buf) {
  if (buf.length > 8 && buf[0] === 0x89 && buf[1] === 0x50) return pngDecode(buf);
  if (buf.length > 3 && buf[0] === 0xff && buf[1] === 0xd8) return jpegDecode(buf);
  if (buf.length > 12 && buf.toString('latin1', 0, 4) === 'RIFF' && buf.toString('latin1', 8, 12) === 'WEBP') fail('a WebP picture is not read');
  return fail('a kind of picture that is not read');
}

// A picture cut to the shape tw : th (the middle of it, as CSS object-fit: cover does) and drawn at tw x th, over white where it is not opaque.
// Larger to smaller: every output pixel is the average of the source it covers; smaller to larger: a bilinear read. -> Uint8Array of tw * th * 3 (red, green, blue).
function coverRgb(img, tw, th) {
  const { w, h, rgba } = img, k = Math.max(tw / w, th / h), cw = tw / k, ch = th / k, x0 = (w - cw) / 2, y0 = (h - ch) / 2, out = new Uint8Array(tw * th * 3);
  const px = (x, y, c) => { const o = (y * w + x) * 4, a = rgba[o + 3] / 255; return rgba[o + c] * a + 255 * (1 - a); };
  for (let y = 0; y < th; y++) for (let x = 0; x < tw; x++) {
    const sx0 = x0 + x / k, sx1 = x0 + (x + 1) / k, sy0 = y0 + y / k, sy1 = y0 + (y + 1) / k;
    for (let c = 0; c < 3; c++) {
      let v;
      if (k < 1) {   // a box average with fractional edges
        let sum = 0, wt = 0;
        for (let yy = Math.floor(sy0); yy < Math.min(h, Math.ceil(sy1)); yy++) {
          const wy = Math.min(yy + 1, sy1) - Math.max(yy, sy0);
          for (let xx = Math.floor(sx0); xx < Math.min(w, Math.ceil(sx1)); xx++) { const wx = Math.min(xx + 1, sx1) - Math.max(xx, sx0), ww = wx * wy; sum += px(xx, yy, c) * ww; wt += ww; }
        }
        v = wt ? sum / wt : 255;
      } else {
        const u = Math.min(w - 1, Math.max(0, (sx0 + sx1) / 2 - 0.5)), t = Math.min(h - 1, Math.max(0, (sy0 + sy1) / 2 - 0.5)), i0 = Math.floor(u), j0 = Math.floor(t), i1 = Math.min(w - 1, i0 + 1), j1 = Math.min(h - 1, j0 + 1), fx = u - i0, fy = t - j0;
        v = (px(i0, j0, c) * (1 - fx) + px(i1, j0, c) * fx) * (1 - fy) + (px(i0, j1, c) * (1 - fx) + px(i1, j1, c) * fx) * fy;
      }
      out[(y * tw + x) * 3 + c] = Math.round(v);
    }
  }
  return out;
}

module.exports = { pngEncode, pngDecode, jpegDecode, decode, coverRgb, crc32, MAX_SIDE, MAX_PIXELS };
