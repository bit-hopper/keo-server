'use strict';
// Makes assets/preview-font.json, the letters the link-preview picture (lib/previewimage.js) is drawn with.
// Usage: node tools/make-preview-font.js <regular .woff> <bold .woff>
//
// Why a file of outlines and not a font file: the picture is drawn by this host with nothing but Node, so it needs the shapes of the letters in a form it can
// fill itself. The input is the Latin part of Inter (SIL Open Font License 1.1, see assets/preview-font-LICENSE.txt) in its plain WOFF form (a table directory
// whose tables are zlib-compressed, so Node can open it); the output keeps, for each character in KEEP, its advance width and its outline as straight lines and
// quadratic curves in font units (SVG path text, whole numbers). Kerning, hinting and every other table are dropped, so the letters are spaced a little
// more loosely than a browser sets them. Run once when the font changes; the output is committed. Not part of the running host.
const fs = require('fs'), zlib = require('zlib'), path = require('path');

// What the picture can say: basic Latin, the Latin-1 letters, and the punctuation people put in a name or a line about themselves. Anything else is not drawn.
const KEEP = [[0x20, 0x7e], [0xa0, 0xff], [0x131, 0x131], [0x152, 0x153], [0x2013, 0x2014], [0x2018, 0x201a], [0x201c, 0x201e], [0x2022, 0x2022], [0x2026, 0x2026], [0x20ac, 0x20ac], [0x2122, 0x2122]];
const wanted = (cp) => KEEP.some((r) => cp >= r[0] && cp <= r[1]);

function readWoff(buf) {
  if (buf.toString('latin1', 0, 4) !== 'wOFF') throw new Error('not a WOFF file');
  const n = buf.readUInt16BE(12), t = {};
  for (let i = 0; i < n; i++) {
    const o = 44 + i * 20, tag = buf.toString('latin1', o, o + 4), off = buf.readUInt32BE(o + 4), comp = buf.readUInt32BE(o + 8), orig = buf.readUInt32BE(o + 12);
    const raw = buf.subarray(off, off + comp);
    t[tag] = comp < orig ? zlib.inflateSync(raw) : raw;
    if (t[tag].length !== orig) throw new Error('table ' + tag + ' has the wrong length');
  }
  return t;
}

function cmapOf(b) {   // format 4 (and 12 when there is one): code point -> glyph number
  const n = b.readUInt16BE(2), map = new Map();
  let best = null;
  for (let i = 0; i < n; i++) {
    const pid = b.readUInt16BE(4 + i * 8), eid = b.readUInt16BE(6 + i * 8), off = b.readUInt32BE(8 + i * 8), fmt = b.readUInt16BE(off);
    if ((pid === 3 && eid === 1 && fmt === 4) || (pid === 0 && fmt === 4)) best = best || off;
  }
  if (best === null) throw new Error('no format 4 cmap');
  const segX2 = b.readUInt16BE(best + 6), ends = best + 14, starts = ends + segX2 + 2, deltas = starts + segX2, ranges = deltas + segX2;
  for (let s = 0; s < segX2 / 2; s++) {
    const end = b.readUInt16BE(ends + s * 2), start = b.readUInt16BE(starts + s * 2), delta = b.readInt16BE(deltas + s * 2), ro = b.readUInt16BE(ranges + s * 2);
    for (let c = start; c <= end && c !== 0xffff; c++) {
      let g;
      if (ro === 0) g = (c + delta) & 0xffff;
      else { g = b.readUInt16BE(ranges + s * 2 + ro + (c - start) * 2); if (g) g = (g + delta) & 0xffff; }
      if (g) map.set(c, g);
    }
  }
  return map;
}

// One glyph as a list of contours, each a list of points { x, y, on }, composites flattened (offsets only; a glyph placed by matching points is refused).
function glyphPoints(t, loca, long, gid, depth) {
  if (depth > 6) throw new Error('composite glyphs nest too deep');
  const a = long ? t.loca.readUInt32BE(gid * 4) : t.loca.readUInt16BE(gid * 2) * 2, z = long ? t.loca.readUInt32BE(gid * 4 + 4) : t.loca.readUInt16BE(gid * 2 + 2) * 2;
  if (z === a) return [];
  const g = t.glyf.subarray(a, z), nc = g.readInt16BE(0);
  if (nc >= 0) {
    let p = 10;
    const ends = []; for (let i = 0; i < nc; i++) { ends.push(g.readUInt16BE(p)); p += 2; }
    const np = nc ? ends[nc - 1] + 1 : 0, il = g.readUInt16BE(p); p += 2 + il;
    const flags = [];
    while (flags.length < np) { const f = g[p++]; flags.push(f); if (f & 8) { let r = g[p++]; while (r--) flags.push(f); } }
    const xs = [], ys = [];
    let v = 0;
    for (let i = 0; i < np; i++) { const f = flags[i]; if (f & 2) { const d = g[p++]; v += f & 16 ? d : -d; } else if (!(f & 16)) { v += g.readInt16BE(p); p += 2; } xs.push(v); }
    v = 0;
    for (let i = 0; i < np; i++) { const f = flags[i]; if (f & 4) { const d = g[p++]; v += f & 32 ? d : -d; } else if (!(f & 32)) { v += g.readInt16BE(p); p += 2; } ys.push(v); }
    const out = []; let s = 0;
    for (const e of ends) { const c = []; for (let i = s; i <= e; i++) c.push({ x: xs[i], y: ys[i], on: !!(flags[i] & 1) }); out.push(c); s = e + 1; }
    return out;
  }
  let p = 10, out = [], more = true;
  while (more) {
    const f = g.readUInt16BE(p), idx = g.readUInt16BE(p + 2); p += 4;
    let dx, dy;
    if (f & 1) { dx = g.readInt16BE(p); dy = g.readInt16BE(p + 2); p += 4; } else { dx = g.readInt8(p); dy = g.readInt8(p + 1); p += 2; }
    if (!(f & 2)) throw new Error('a composite glyph placed by matching points');
    let m = [1, 0, 0, 1];
    if (f & 8) { const s = g.readInt16BE(p) / 16384; m = [s, 0, 0, s]; p += 2; }
    else if (f & 0x40) { m = [g.readInt16BE(p) / 16384, 0, 0, g.readInt16BE(p + 2) / 16384]; p += 4; }
    else if (f & 0x80) { m = [g.readInt16BE(p) / 16384, g.readInt16BE(p + 2) / 16384, g.readInt16BE(p + 4) / 16384, g.readInt16BE(p + 6) / 16384]; p += 8; }
    for (const c of glyphPoints(t, loca, long, idx, depth + 1)) out.push(c.map((q) => ({ x: Math.round(q.x * m[0] + q.y * m[2] + dx), y: Math.round(q.x * m[1] + q.y * m[3] + dy), on: q.on })));
    more = !!(f & 0x20);
  }
  return out;
}

// A TrueType contour (on and off curve points; two off points in a row have an on point halfway between them) as path text of lines and quadratic curves.
function contourPath(c) {
  if (c.length < 2) return '';
  const pts = c.slice();
  // start on an on point; if there is none, start halfway between the first two off points
  let i0 = pts.findIndex((q) => q.on), start;
  if (i0 < 0) { start = { x: (pts[0].x + pts[1].x) / 2, y: (pts[0].y + pts[1].y) / 2, on: true }; pts.unshift(start); pts.push(start); i0 = 0; }
  else { const rot = pts.slice(i0).concat(pts.slice(0, i0)); pts.length = 0; rot.forEach((q) => pts.push(q)); pts.push(pts[0]); start = pts[0]; }
  const r = (v) => Math.round(v * 2) / 2;
  let d = 'M' + r(start.x) + ' ' + r(start.y), off = null;
  for (let i = 1; i < pts.length; i++) {
    const q = pts[i];
    if (q.on) { d += off ? 'Q' + r(off.x) + ' ' + r(off.y) + ' ' + r(q.x) + ' ' + r(q.y) : 'L' + r(q.x) + ' ' + r(q.y); off = null; }
    else { if (off) { const mx = (off.x + q.x) / 2, my = (off.y + q.y) / 2; d += 'Q' + r(off.x) + ' ' + r(off.y) + ' ' + r(mx) + ' ' + r(my); } off = q; }
  }
  return d + 'Z';
}

function convert(file) {
  const t = readWoff(fs.readFileSync(file));
  const upm = t.head.readUInt16BE(18), long = t.head.readInt16BE(50) === 1, nh = t.hhea.readUInt16BE(34), asc = t.hhea.readInt16BE(4), desc = t.hhea.readInt16BE(6);
  const cmap = cmapOf(t.cmap), glyphs = {};
  for (const [cp, gid] of cmap) {
    if (!wanted(cp)) continue;
    const adv = t.hmtx.readUInt16BE(Math.min(gid, nh - 1) * 4);
    glyphs[cp] = [adv, glyphPoints(t, null, long, gid, 0).map(contourPath).join('')];
  }
  return { upm, asc, desc, glyphs };
}

if (require.main === module) {
  const [reg, bold] = process.argv.slice(2);
  if (!reg || !bold) { console.error('usage: node tools/make-preview-font.js <regular .woff> <bold .woff>'); process.exit(2); }
  const a = convert(reg), b = convert(bold);
  if (a.upm !== b.upm) throw new Error('the two weights have different units per em');
  const out = { license: 'Inter, SIL Open Font License 1.1; see preview-font-LICENSE.txt', upm: a.upm, asc: a.asc, desc: a.desc, w400: a.glyphs, w700: b.glyphs };
  const dest = path.join(__dirname, '..', 'assets', 'preview-font.json');
  fs.mkdirSync(path.dirname(dest), { recursive: true });
  fs.writeFileSync(dest, JSON.stringify(out));
  console.log('wrote', dest, fs.statSync(dest).size, 'bytes;', Object.keys(a.glyphs).length, 'and', Object.keys(b.glyphs).length, 'characters');
}
module.exports = { convert };
