'use strict';
// The picture a chat app or a feed shows when a link to a person's page is shared (served at /@name/preview.png, named in the page's og:image tag): the page's own
// header drawn as one 1200 x 630 PNG, the shape those apps show best. A banner strip across the top, the round picture over its lower edge, then the name, the
// name@host line, the start of the bio and the badge row, as the page draws them.
//
// It is drawn here, by this host, with nothing but Node (no image library, no font library, no browser):
//   the banner      the person's published banner (a JPEG or PNG, read by lib/imagecodec.js) or, if there is none, the lines lib/page.js draws for the page,
//                   drawn again as anti-aliased lines in the same place the page puts them (the middle of the page's own banner, cut to this shape);
//   the picture     the person's published picture (cut round) or the default blockie;
//   the letters     outlines of Inter's Latin letters (assets/preview-font.json, made by tools/make-preview-font.js; licence in assets/), filled by the area-coverage
//                   rule that gives every pixel the exact share of it the outline covers. No kerning, no hinting: the letters sit a little looser than a browser's;
//   the badges      the page's own shapes (pill, crest, pin, shield, stamp) with its colours.
// What it cannot draw it leaves out and does not guess at: a picture it cannot read (a WebP, a progressive JPEG) is a plain light disc (picture) or the page's
// own lines (banner); a character that Inter's Latin set lacks (Chinese, Arabic, emoji) ends the bio there with an ellipsis, leaves out the badge or the pronouns
// that hold it, and makes a display name give way to the web name, which is always plain letters. Nothing a person wrote ever reaches the output except as the
// shapes of those letters.
//
// The file is kept to BUDGET bytes: a photograph does not compress, so when the full-colour picture is larger the strip (and the round picture) are drawn with fewer
// levels of each colour until it fits (`parts.levels` says how many bits were kept). Lines and flat colour never need it.
//
// compose(o) takes a third of a second and up to about a second for a heavy photograph, and does not yield: the server keeps what it made (server.js) and limits how
// often it makes one, so a name costs that once per version of its page.
const fs = require('fs'), path = require('path');
const codec = require('./imagecodec.js');
const page = require('./page.js');

const W = page.PREVIEW_W, H = page.PREVIEW_H, STRIP = 300, BUDGET = 300 * 1000;
const hex = (c, fallback) => (typeof c === 'string' && /^#[0-9A-Fa-f]{6}$/.test(c) ? c : fallback);
const rgbOf = (h) => [parseInt(h.slice(1, 3), 16), parseInt(h.slice(3, 5), 16), parseInt(h.slice(5, 7), 16)];
const GROUND = rgbOf(page.GROUND), WHITE = [255, 255, 255];   // the ground is the page's own banner ground, so that the card cannot drift from the page
const clamp01 = (v) => (v < 0 ? 0 : v > 1 ? 1 : v);

// ---------------------------------------------------------------------------------------------------------------------------------------------------------------
// The canvas: red, green and blue as floats, so that many soft edges laid over one another round once, at the end.
// ---------------------------------------------------------------------------------------------------------------------------------------------------------------
function newCanvas(w, h, bg) {
  const d = new Float32Array(w * h * 3);
  for (let i = 0; i < w * h; i++) { d[i * 3] = bg[0]; d[i * 3 + 1] = bg[1]; d[i * 3 + 2] = bg[2]; }
  return { w, h, d };
}
// mask: mw * mh coverage (0 to 1) whose top left pixel lies at (ox, oy) on the canvas; color laid over at coverage * alpha
function paint(cv, mask, mw, mh, ox, oy, color, alpha) {
  const x0 = Math.max(0, -ox), x1 = Math.min(mw, cv.w - ox), y0 = Math.max(0, -oy), y1 = Math.min(mh, cv.h - oy);
  for (let y = y0; y < y1; y++) for (let x = x0; x < x1; x++) {
    const c = mask[y * mw + x] * alpha;
    if (c <= 0) continue;
    const o = ((oy + y) * cv.w + ox + x) * 3;
    cv.d[o] += (color[0] - cv.d[o]) * c; cv.d[o + 1] += (color[1] - cv.d[o + 1]) * c; cv.d[o + 2] += (color[2] - cv.d[o + 2]) * c;
  }
}
// bits: 0 keeps every level; 5 or 4 keep that many bits of each colour in the strip and over the round picture (white stays white), which is where photographs are
function toRgb(cv, bits) {
  const out = Buffer.alloc(cv.w * cv.h * 3), L = bits ? (1 << bits) - 1 : 0, avEnd = AV.y + 2 * AV.R;
  for (let y = 0; y < cv.h; y++) for (let x = 0; x < cv.w; x++) {
    const soft = L && (y < STRIP || (y < avEnd && x >= AV.x && x < AV.x + 2 * AV.R)), o = (y * cv.w + x) * 3;
    for (let c = 0; c < 3; c++) { let v = Math.round(cv.d[o + c]); v = v < 0 ? 0 : v > 255 ? 255 : v; out[o + c] = soft ? Math.round(Math.round(v * L / 255) * 255 / L) : v; }
  }
  return out;
}

// ---------------------------------------------------------------------------------------------------------------------------------------------------------------
// Outlines: SVG path text -> straight pieces -> the share of each pixel inside.
// ---------------------------------------------------------------------------------------------------------------------------------------------------------------
// One path as absolute segments: ['M', x, y], ['L', x, y], ['Q', cx, cy, x, y], ['C', c1x, c1y, c2x, c2y, x, y], ['Z']. Arcs become cubic curves. Only the commands the
// page's icons and the font data use are read; anything else is an Error, not a guess.
const NUM = /[+-]?(?:\d+\.?\d*|\.\d+)(?:[eE][+-]?\d+)?/g;
const ARGS = { M: 2, L: 2, H: 1, V: 1, C: 6, S: 4, Q: 4, T: 2, A: 7, Z: 0 };
const pathCache = new Map();
function parsePath(d) {
  if (pathCache.has(d)) return pathCache.get(d);
  const segs = [], re = /([MmLlHhVvCcSsQqTtAaZz])([^MmLlHhVvCcSsQqTtAaZz]*)/g;
  let m, cx = 0, cy = 0, sx = 0, sy = 0, lastC = null, lastQ = null;
  while ((m = re.exec(d))) {
    const cmd = m[1], up = cmd.toUpperCase(), rel = cmd !== up, args = (m[2].match(NUM) || []).map(Number), n = ARGS[up];
    if (n === 0) { segs.push(['Z']); cx = sx; cy = sy; lastC = lastQ = null; continue; }
    if (!args.length || args.length % n) throw new Error('a path command with the wrong number of numbers: ' + cmd);
    for (let i = 0; i < args.length; i += n) {
      const a = args.slice(i, i + n), ox = rel ? cx : 0, oy = rel ? cy : 0;
      let nc = null, nq = null;
      if (up === 'M' && i === 0) { cx = a[0] + ox; cy = a[1] + oy; sx = cx; sy = cy; segs.push(['M', cx, cy]); }
      else if (up === 'L' || up === 'M') { cx = a[0] + ox; cy = a[1] + oy; segs.push(['L', cx, cy]); }
      else if (up === 'H') { cx = a[0] + ox; segs.push(['L', cx, cy]); }
      else if (up === 'V') { cy = a[0] + oy; segs.push(['L', cx, cy]); }
      else if (up === 'C') { segs.push(['C', a[0] + ox, a[1] + oy, a[2] + ox, a[3] + oy, a[4] + ox, a[5] + oy]); nc = [a[2] + ox, a[3] + oy]; cx = a[4] + ox; cy = a[5] + oy; }
      else if (up === 'S') { const r = lastC ? [2 * cx - lastC[0], 2 * cy - lastC[1]] : [cx, cy]; segs.push(['C', r[0], r[1], a[0] + ox, a[1] + oy, a[2] + ox, a[3] + oy]); nc = [a[0] + ox, a[1] + oy]; cx = a[2] + ox; cy = a[3] + oy; }
      else if (up === 'Q') { segs.push(['Q', a[0] + ox, a[1] + oy, a[2] + ox, a[3] + oy]); nq = [a[0] + ox, a[1] + oy]; cx = a[2] + ox; cy = a[3] + oy; }
      else if (up === 'T') { const r = lastQ ? [2 * cx - lastQ[0], 2 * cy - lastQ[1]] : [cx, cy]; segs.push(['Q', r[0], r[1], a[0] + ox, a[1] + oy]); nq = r; cx = a[0] + ox; cy = a[1] + oy; }
      else if (up === 'A') { for (const c of arcToCubics(cx, cy, a[0], a[1], a[2], a[3], a[4], a[5] + ox, a[6] + oy)) segs.push(c); cx = a[5] + ox; cy = a[6] + oy; }
      lastC = nc; lastQ = nq;
    }
  }
  pathCache.set(d, segs);
  return segs;
}

// An SVG arc as cubic curves (the endpoint-to-centre conversion of the SVG specification, F.6.5, then pieces of at most a quarter turn).
function arcToCubics(x1, y1, rx, ry, rotDeg, large, sweep, x2, y2) {
  if (rx === 0 || ry === 0 || (x1 === x2 && y1 === y2)) return [['L', x2, y2]];
  rx = Math.abs(rx); ry = Math.abs(ry);
  const phi = rotDeg * Math.PI / 180, cp = Math.cos(phi), sp = Math.sin(phi), dx = (x1 - x2) / 2, dy = (y1 - y2) / 2;
  const x1p = cp * dx + sp * dy, y1p = -sp * dx + cp * dy, lam = (x1p * x1p) / (rx * rx) + (y1p * y1p) / (ry * ry);
  if (lam > 1) { const s = Math.sqrt(lam); rx *= s; ry *= s; }
  const num = rx * rx * ry * ry - rx * rx * y1p * y1p - ry * ry * x1p * x1p, den = rx * rx * y1p * y1p + ry * ry * x1p * x1p;
  const co = (large === sweep ? -1 : 1) * Math.sqrt(Math.max(0, num / den)), cxp = co * rx * y1p / ry, cyp = -co * ry * x1p / rx;
  const cx = cp * cxp - sp * cyp + (x1 + x2) / 2, cy = sp * cxp + cp * cyp + (y1 + y2) / 2;
  const ang = (ux, uy, vx, vy) => { const a = Math.atan2(ux * vy - uy * vx, ux * vx + uy * vy); return a; };
  const th1 = ang(1, 0, (x1p - cxp) / rx, (y1p - cyp) / ry);
  let dth = ang((x1p - cxp) / rx, (y1p - cyp) / ry, (-x1p - cxp) / rx, (-y1p - cyp) / ry);
  if (!sweep && dth > 0) dth -= 2 * Math.PI; else if (sweep && dth < 0) dth += 2 * Math.PI;
  const n = Math.max(1, Math.ceil(Math.abs(dth) / (Math.PI / 2) - 1e-9)), step = dth / n, k = 4 / 3 * Math.tan(step / 4), out = [];
  const at = (t) => [cx + rx * Math.cos(t) * cp - ry * Math.sin(t) * sp, cy + rx * Math.cos(t) * sp + ry * Math.sin(t) * cp];
  const dv = (t) => [-rx * Math.sin(t) * cp - ry * Math.cos(t) * sp, -rx * Math.sin(t) * sp + ry * Math.cos(t) * cp];
  for (let i = 0; i < n; i++) {
    const t0 = th1 + i * step, t1 = t0 + step, p0 = at(t0), p3 = at(t1), d0 = dv(t0), d1 = dv(t1);
    out.push(['C', p0[0] + k * d0[0], p0[1] + k * d0[1], p3[0] - k * d1[0], p3[1] - k * d1[1], p3[0], p3[1]]);
  }
  out[out.length - 1][5] = x2; out[out.length - 1][6] = y2;
  return out;
}

// Segments -> closed polylines in pixels: (x, y) of the path becomes (x * sx + tx, y * sy + ty). Curves are cut into pieces about 3 pixels long.
function flatten(segs, sx, sy, tx, ty) {
  const polys = []; let cur = null, px = 0, py = 0;
  const X = (x) => x * sx + tx, Y = (y) => y * sy + ty;
  const end = () => { if (cur && cur.length >= 3) polys.push(cur); cur = null; };
  for (const s of segs) {
    if (s[0] === 'M') { end(); px = X(s[1]); py = Y(s[2]); cur = [[px, py]]; }
    else if (s[0] === 'Z') { end(); }
    else if (!cur) continue;
    else if (s[0] === 'L') { px = X(s[1]); py = Y(s[2]); cur.push([px, py]); }
    else if (s[0] === 'Q') {
      const c = [X(s[1]), Y(s[2])], e = [X(s[3]), Y(s[4])], len = Math.hypot(c[0] - px, c[1] - py) + Math.hypot(e[0] - c[0], e[1] - c[1]), n = Math.min(24, Math.max(2, Math.ceil(len / 3)));
      for (let i = 1; i <= n; i++) { const t = i / n, u = 1 - t; cur.push([u * u * px + 2 * u * t * c[0] + t * t * e[0], u * u * py + 2 * u * t * c[1] + t * t * e[1]]); }
      px = e[0]; py = e[1];
    } else if (s[0] === 'C') {
      const c1 = [X(s[1]), Y(s[2])], c2 = [X(s[3]), Y(s[4])], e = [X(s[5]), Y(s[6])], len = Math.hypot(c1[0] - px, c1[1] - py) + Math.hypot(c2[0] - c1[0], c2[1] - c1[1]) + Math.hypot(e[0] - c2[0], e[1] - c2[1]), n = Math.min(32, Math.max(3, Math.ceil(len / 3)));
      for (let i = 1; i <= n; i++) { const t = i / n, u = 1 - t; cur.push([u * u * u * px + 3 * u * u * t * c1[0] + 3 * u * t * t * c2[0] + t * t * t * e[0], u * u * u * py + 3 * u * u * t * c1[1] + 3 * u * t * t * c2[1] + t * t * t * e[1]]); }
      px = e[0]; py = e[1];
    }
  }
  end();
  return polys;
}

// How much of each pixel of a w x h grid the polylines cover (nonzero winding, taking the larger of the two where a shape's own pieces overlap): the signed-area
// accumulation of font-rs: every edge adds the area it sweeps to the pixels it crosses, and a running sum along the row turns those into coverage.
function coverage(w, h, polys) {
  const st = w + 2, acc = new Float32Array(st * h);
  for (const poly of polys) {
    for (let i = 0; i < poly.length; i++) {
      let [x0, y0] = poly[i], [x1, y1] = poly[(i + 1) % poly.length];
      if (y0 === y1) continue;
      const dir = y0 < y1 ? 1 : -1;
      if (dir < 0) { let t = x0; x0 = x1; x1 = t; t = y0; y0 = y1; y1 = t; }
      const dxdy = (x1 - x0) / (y1 - y0);
      let x = x0, ys = y0;
      if (ys < 0) { x -= ys * dxdy; ys = 0; }
      const ye = Math.min(y1, h);
      for (let y = Math.floor(ys); y < ye && y < h; y++) {
        const dy = Math.min(y + 1, y1) - Math.max(y, y0), xn = x + dxdy * dy, d = dy * dir;
        let a = Math.min(Math.max(x, 0), w), b = Math.min(Math.max(xn, 0), w);
        if (a > b) { const t = a; a = b; b = t; }
        const af = Math.floor(a), ai = af, bc = Math.ceil(b), bi = bc, row = y * st;
        if (bi <= ai + 1) { const xmf = 0.5 * (a + b) - af; acc[row + ai] += d - d * xmf; acc[row + ai + 1] += d * xmf; }
        else {
          const s = 1 / (b - a), a0f = a - af, a0 = 0.5 * s * (1 - a0f) * (1 - a0f), b1f = b - bc + 1, am = 0.5 * s * b1f * b1f;
          acc[row + ai] += d * a0;
          if (bi === ai + 2) acc[row + ai + 1] += d * (1 - a0 - am);
          else {
            const a1 = s * (1.5 - a0f);
            acc[row + ai + 1] += d * (a1 - a0);
            for (let xi = ai + 2; xi < bi - 1; xi++) acc[row + xi] += d * s;
            const a2 = a1 + (bi - ai - 3) * s;
            acc[row + bi - 1] += d * (1 - a2 - am);
          }
          acc[row + bi] += d * am;
        }
        x = xn;
      }
    }
  }
  const out = new Float32Array(w * h);
  for (let y = 0; y < h; y++) { let sum = 0; for (let x = 0; x < w; x++) { sum += acc[y * st + x]; const v = Math.abs(sum); out[y * w + x] = v > 1 ? 1 : v; } }
  return out;
}

// ---------------------------------------------------------------------------------------------------------------------------------------------------------------
// Letters
// ---------------------------------------------------------------------------------------------------------------------------------------------------------------
let FONT = null;
function font() { return FONT || (FONT = JSON.parse(fs.readFileSync(path.join(__dirname, '..', 'assets', 'preview-font.json'), 'utf8'))); }
const face = (bold) => font()[bold ? 'w700' : 'w400'];
const has = (ch, bold) => Object.prototype.hasOwnProperty.call(face(bold), ch.codePointAt(0));
// the text with every character the font has no letter for taken out, and runs of white space made one space
function drawable(text, bold) {
  let out = '';
  for (const ch of String(text == null ? '' : text).replace(/[\s\u0000-\u001f\u007f-\u009f]+/g, ' ')) if (has(ch, bold)) out += ch;
  return out.replace(/ +/g, ' ').trim();
}
const allDrawable = (text, bold) => { for (const ch of String(text)) if (ch !== ' ' && !has(ch, bold)) return false; return true; };
// the text as far as its first character the font lacks, with an ellipsis if that cut something off (so that nothing is left out from the middle of a sentence)
function drawableHead(text, bold) {
  const t = String(text == null ? '' : text).replace(/[\s\u0000-\u001f\u007f-\u009f]+/g, ' ').trim();
  let out = '';
  for (const ch of t) { if (ch !== ' ' && !has(ch, bold)) return out.trim() ? out.trim() + '\u2026' : ''; out += ch; }
  return out.trim();
}
function measure(text, size, bold) { const f = face(bold), s = size / font().upm; let w = 0; for (const ch of text) { const g = f[ch.codePointAt(0)]; if (g) w += g[0] * s; } return w; }
// the text cut so that it fits `max` pixels, with an ellipsis if it had to be cut
function fit(text, size, bold, max) {
  if (measure(text, size, bold) <= max) return text;
  const chars = Array.from(text);
  while (chars.length && measure(chars.join('').replace(/\s+$/, '') + '\u2026', size, bold) > max) chars.pop();
  return chars.join('').replace(/\s+$/, '') + '\u2026';
}
// at most `lines` lines of words, each within `max`; what does not fit ends the last line with an ellipsis
function wrap(text, size, bold, max, lines) {
  const words = text.split(' ').filter(Boolean), out = [];
  if (lines < 2) return lines === 1 && words.length ? [fit(words.join(' '), size, bold, max)] : [];   // (the loop below ends at lines - 1 lines and the rest, so it needs two or more)
  let line = '';
  for (let i = 0; i < words.length; i++) {
    const t = line ? line + ' ' + words[i] : words[i];
    if (measure(t, size, bold) <= max || !line) { line = t; continue; }
    out.push(line); line = words[i];
    if (out.length === lines - 1) { line = words.slice(i).join(' '); break; }
  }
  if (line) out.push(line);
  if (out.length) out[out.length - 1] = fit(out[out.length - 1], size, bold, max);
  return out;
}
// where the baseline of a line of text of this size lies in a box of height lineH whose top is y (centred, as a browser centres the font's own ascent and descent)
const baselineIn = (y, lineH, size) => y + (lineH - (font().asc - font().desc) * size / font().upm) / 2 + font().asc * size / font().upm;
function drawText(cv, text, x, baseline, size, bold, color, alpha) {
  if (!text) return 0;
  const f = face(bold), s = size / font().upm, width = measure(text, size, bold);
  const left = Math.floor(x) - 2, top = Math.floor(baseline - font().asc * s) - 2, w = Math.ceil(width) + 6, h = Math.ceil((font().asc - font().desc) * s) + 6;
  const polys = [];
  let pen = x - left;
  for (const ch of text) {
    const g = f[ch.codePointAt(0)];
    if (!g) continue;
    if (g[1]) for (const p of flatten(parsePath(g[1]), s, -s, pen, baseline - top)) polys.push(p);
    pen += g[0] * s;
  }
  paint(cv, coverage(w, h, polys), w, h, left, top, color, alpha === undefined ? 1 : alpha);
  return width;
}

// ---------------------------------------------------------------------------------------------------------------------------------------------------------------
// Shapes
// ---------------------------------------------------------------------------------------------------------------------------------------------------------------
// A shape given by its signed distance to the edge (negative inside): coverage by the distance of the pixel's centre, one pixel of softness.
function shape(cv, x, y, w, h, dist, color, alpha, gate) {
  const x0 = Math.floor(x), y0 = Math.floor(y), mw = Math.ceil(w) + 2, mh = Math.ceil(h) + 2, mask = new Float32Array(mw * mh);
  for (let j = 0; j < mh; j++) for (let i = 0; i < mw; i++) {
    const px = x0 + i + 0.5 - x, py = y0 + j + 0.5 - y;
    if (gate && !gate(px, py)) continue;
    mask[j * mw + i] = clamp01(0.5 - dist(px, py));
  }
  paint(cv, mask, mw, mh, x0, y0, color, alpha === undefined ? 1 : alpha);
}
const roundRectDist = (w, h, r) => (px, py) => { const qx = Math.abs(px - w / 2) - (w / 2 - r), qy = Math.abs(py - h / 2) - (h / 2 - r); return Math.hypot(Math.max(qx, 0), Math.max(qy, 0)) + Math.min(Math.max(qx, qy), 0) - r; };
const discDist = (cx, cy, r) => (px, py) => Math.hypot(px - cx, py - cy) - r;
function roundRect(cv, x, y, w, h, r, color, alpha, gate) { shape(cv, x, y, w, h, roundRectDist(w, h, Math.min(r, w / 2, h / 2)), color, alpha, gate); }
function disc(cv, cx, cy, r, color, alpha) { shape(cv, cx - r, cy - r, 2 * r, 2 * r, discDist(r, r, r), color, alpha); }
function icon(cv, name, x, y, px, color) {
  const d = page.ICON[name], w = Math.ceil(px) + 2;
  paint(cv, coverage(w, w, flatten(parsePath(d), px / 24, px / 24, 0, 0)), w, w, Math.round(x), Math.round(y), color, 1);
}

// ---------------------------------------------------------------------------------------------------------------------------------------------------------------
// The banner
// ---------------------------------------------------------------------------------------------------------------------------------------------------------------
// The page's own lines, as the page's banner shows them in a strip of this shape: the page's banner (BANNER_W x BANNER_H) cut to the middle of this shape and scaled
// up to fill it, exactly as its CSS (object-fit: cover) does. Each level is one coverage map (the larger of its segments' coverage) laid over in the level's colour.
function drawLines(cv, did) {
  const map = page.bannerMap(did), s = Math.max(W / page.BANNER_W, STRIP / page.BANNER_H), cropX = (page.BANNER_W - W / s) / 2, cropY = (page.BANNER_H - STRIP / s) / 2;
  const mask = new Float32Array(W * STRIP);
  for (const st of map.strokes) {
    if (!st.lines.length) continue;
    mask.fill(0);
    const hw = st.width * s / 2;
    for (const ln of st.lines) {
      const pts = ln.pts.map((p) => [(p[0] - cropX) * s, (p[1] - cropY) * s]), n = pts.length, last = ln.closed ? n : n - 1;
      for (let i = 0; i < last; i++) {
        const a = pts[i], b = pts[(i + 1) % n], x0 = Math.max(0, Math.floor(Math.min(a[0], b[0]) - hw - 1)), x1 = Math.min(W - 1, Math.ceil(Math.max(a[0], b[0]) + hw + 1));
        const y0 = Math.max(0, Math.floor(Math.min(a[1], b[1]) - hw - 1)), y1 = Math.min(STRIP - 1, Math.ceil(Math.max(a[1], b[1]) + hw + 1));
        if (x0 > x1 || y0 > y1) continue;
        const dx = b[0] - a[0], dy = b[1] - a[1], l2 = dx * dx + dy * dy;
        for (let y = y0; y <= y1; y++) for (let x = x0; x <= x1; x++) {
          const px = x + 0.5 - a[0], py = y + 0.5 - a[1], t = l2 ? clamp01((px * dx + py * dy) / l2) : 0, dd = Math.hypot(px - t * dx, py - t * dy), c = clamp01(hw + 0.5 - dd);
          if (c > mask[y * W + x]) mask[y * W + x] = c;
        }
      }
    }
    paint(cv, mask, W, STRIP, 0, 0, rgbOf(hex(st.color, '#888888')), st.alpha === undefined ? 1 : st.alpha);
  }
}
function drawBanner(cv, did, bannerBytes) {
  for (let y = 0; y < STRIP; y++) for (let x = 0; x < W; x++) { const o = (y * W + x) * 3; cv.d[o] = GROUND[0]; cv.d[o + 1] = GROUND[1]; cv.d[o + 2] = GROUND[2]; }
  if (bannerBytes) {
    try {
      const rgb = codec.coverRgb(codec.decode(bannerBytes), W, STRIP);
      for (let i = 0; i < W * STRIP * 3; i++) cv.d[i] = rgb[i];
      return 'picture';
    } catch (e) { /* a banner that cannot be read: the page's own lines are drawn instead */ }
  }
  drawLines(cv, did);
  return 'lines';
}

// ---------------------------------------------------------------------------------------------------------------------------------------------------------------
// The round picture
// ---------------------------------------------------------------------------------------------------------------------------------------------------------------
const AV = { x: 56, y: STRIP - 110, R: 108, ring: 8 };   // outer radius, the white ring's width
function hslToRgb(css) {
  const m = /^hsl\(([\d.]+),([\d.]+)%,([\d.]+)%\)$/.exec(css);
  if (!m) throw new Error('hslToRgb: not an hsl() colour');
  const h = (+m[1] % 360) / 60, s = +m[2] / 100, l = +m[3] / 100, c = (1 - Math.abs(2 * l - 1)) * s, x = c * (1 - Math.abs((h % 2) - 1)), k = l - c / 2;
  return (h < 1 ? [c, x, 0] : h < 2 ? [x, c, 0] : h < 3 ? [0, c, x] : h < 4 ? [0, x, c] : h < 5 ? [x, 0, c] : [c, 0, x]).map((v) => Math.round((v + k) * 255));
}
function drawAvatar(cv, did, hasPicture, picBytes) {
  const R = AV.R, r = R - AV.ring, cx = AV.x + R, cy = AV.y + R, d = 2 * r;
  disc(cv, cx, cy, R, WHITE, 1);
  let rgb = null, how = 'blockie';
  if (hasPicture) {
    how = 'unread';
    try { rgb = codec.coverRgb(codec.decode(picBytes), d, d); how = 'picture'; } catch (e) { /* a picture that cannot be read: a plain light disc */ }
    if (!rgb) { rgb = Buffer.alloc(d * d * 3); for (let i = 0; i < d * d; i++) { rgb[i * 3] = 0xe8; rgb[i * 3 + 1] = 0xe6; rgb[i * 3 + 2] = 0xec; } }
  } else {
    const g = page.identicon(did), cols = [g.bg, g.fg, g.spot].map(hslToRgb), cell = d / 8;
    rgb = Buffer.alloc(d * d * 3);
    for (let y = 0; y < d; y++) for (let x = 0; x < d; x++) { const c = cols[g.cells[Math.min(7, Math.floor(y / cell))][Math.min(7, Math.floor(x / cell))]], o = (y * d + x) * 3; rgb[o] = c[0]; rgb[o + 1] = c[1]; rgb[o + 2] = c[2]; }
  }
  const x0 = cx - r, y0 = cy - r;
  for (let y = 0; y < d; y++) for (let x = 0; x < d; x++) {
    const c = clamp01(r + 0.5 - Math.hypot(x + 0.5 - r, y + 0.5 - r));
    if (c <= 0) continue;
    const o = ((y0 + y) * cv.w + x0 + x) * 3, s = (y * d + x) * 3;
    cv.d[o] += (rgb[s] - cv.d[o]) * c; cv.d[o + 1] += (rgb[s + 1] - cv.d[o + 1]) * c; cv.d[o + 2] += (rgb[s + 2] - cv.d[o + 2]) * c;
  }
  return how;
}

// ---------------------------------------------------------------------------------------------------------------------------------------------------------------
// The badges: the page's shapes (lib/page.js badgeHtml and its style) at 1.5 times their size
// ---------------------------------------------------------------------------------------------------------------------------------------------------------------
const K = 1.5, BH = 32 * K;
function badgeBox(b) {   // { w, draw(cv, x, y) } or null when there is nothing to say
  const plain = (t) => t === undefined || t === null || t === '' || allDrawable(String(t).replace(/\s+/g, ' ').trim(), true);
  if (!plain(b.label) || !plain(b.agency) || !plain(b.abbr)) return null;   // a badge with a letter the font lacks is left out whole, not drawn with the letter missing
  const label = drawable(b.label, true), agency = drawable(b.agency, true), abbr = drawable(b.abbr, true).slice(0, 4), tsize = 12.5 * K, ink0 = '#241f2c';
  const fill = rgbOf(hex(b.color, '#6B5E8A')), ink = rgbOf(hex(b.textColor, '#FFFFFF')), inkDark = rgbOf(ink0);
  const cut = (t, n) => Array.from(t).slice(0, n).join('');
  if (b.kind === 'place') {
    const t = fit(cut(label, 40), tsize, true, 420); if (!t) return null;
    const w = 10 * K + 13 * K + 7 * K + measure(t, tsize, true) + 13 * K;
    return { w, draw(cv, x, y) { roundRect(cv, x, y, w, BH, BH / 2, rgbOf('#fbe4ee'), 1); icon(cv, 'pin', x + 10 * K, y + (BH - 13 * K) / 2, 13 * K, rgbOf('#C2447F')); drawText(cv, t, x + 10 * K + 13 * K + 7 * K, baselineIn(y, BH, tsize), tsize, true, inkDark); } };
  }
  if (b.kind === 'library') {
    const a = abbr; if (!a) return null;
    return { w: BH, draw(cv, x, y) {
      const c = rgbOf('#7d5c33'), cx = x + BH / 2, cy = y + BH / 2, R = BH / 2;
      shape(cv, x, y, BH, BH, discDist(BH / 2, BH / 2, R), rgbOf('#fbf4e6'), 1);
      // the dashed ring: sixteen dashes
      shape(cv, x, y, BH, BH, (px, py) => Math.abs(Math.hypot(px - BH / 2, py - BH / 2) - (R - 1.5 * K)) - 0.75 * K, c, 1, (px, py) => Math.floor(((Math.atan2(py - BH / 2, px - BH / 2) + Math.PI) / (2 * Math.PI)) * 32) % 2 === 0);
      icon(cv, 'book', cx - 5.5 * K, cy - 13 * K, 11 * K, c);
      const fs = 9.5 * K, tw = measure(a, fs, true); drawText(cv, a, cx - tw / 2, cy + 11 * K, fs, true, c);
    } };
  }
  if (b.kind === 'transit') {
    const line = fit(cut(drawable(b.label, true), 24), tsize, true, 300), ag = fit(cut(agency, 24), 11 * K, true, 260);
    if (!line && !ag) return null;
    const agW = ag ? measure(ag, 11 * K, true) + 20 * K : 0, lnW = line ? measure(line, tsize, true) + 24 * K : 0, w = agW + lnW, r = 8 * K;
    return { w, draw(cv, x, y) {
      roundRect(cv, x, y, w, BH, r, fill, 1);
      if (ag && line) roundRect(cv, x, y, w, BH, r, [0, 0, 0], 0.24, (px) => px < agW);
      if (ag) drawText(cv, ag, x + 10 * K, baselineIn(y, BH, 11 * K), 11 * K, true, ink);
      if (line) drawText(cv, line, x + agW + 12 * K, baselineIn(y, BH, tsize), tsize, true, ink);
    } };
  }
  if (b.kind === 'team') {
    const t = fit(cut(label, 40), tsize, true, 420); if (!t) return null;
    const crest = 22 * K, w = 5 * K + crest + 8 * K + measure(t, tsize, true) + 14 * K;
    return { w, draw(cv, x, y) {
      roundRect(cv, x, y, w, BH, BH / 2, fill, 1);
      disc(cv, x + 5 * K + crest / 2, y + BH / 2, crest / 2, ink, 1);
      const fs = 8.5 * K, tw = measure(abbr, fs, true); drawText(cv, abbr, x + 5 * K + crest / 2 - tw / 2, baselineIn(y + (BH - crest) / 2, crest, fs), fs, true, fill);
      drawText(cv, t, x + 5 * K + crest + 8 * K, baselineIn(y, BH, tsize), tsize, true, ink);
    } };
  }
  // a school, and the shape of anything else
  const t = fit(cut(label, 40), tsize, true, 420); if (!t) return null;
  const w = 11 * K + 13 * K + 7 * K + measure(t, tsize, true) + 13 * K;
  return { w, draw(cv, x, y) { roundRect(cv, x, y, w, BH, 8 * K, fill, 1); icon(cv, 'shield', x + 11 * K, y + (BH - 13 * K) / 2, 13 * K, ink); drawText(cv, t, x + 11 * K + 13 * K + 7 * K, baselineIn(y, BH, tsize), tsize, true, ink); } };
}

// ---------------------------------------------------------------------------------------------------------------------------------------------------------------
// The picture
// ---------------------------------------------------------------------------------------------------------------------------------------------------------------
// o: { name, host, did, manifest (a manifest the page's `check` accepted, or null), avatar (the bytes of the published picture, or null), banner (the same) }
// -> { png: Buffer, parts: { banner: 'picture' | 'lines', avatar: 'picture' | 'blockie' | 'unread', title: the words drawn as the name, bio: the lines drawn, badges: how many,
//      address: the line under the name as drawn, badges: how many drawn, more: how many the "+n" pill says were left out (0 when there is none),
//      levels: bits of each colour kept in the strip, 8 unless the file would have been over BUDGET } }
function compose(o) {
  const v = page.view(o.manifest), f = v.fields, cv = newCanvas(W, H, WHITE);
  const parts = { banner: drawBanner(cv, o.did, o.banner || null) };
  parts.avatar = drawAvatar(cv, o.did, !!v.picture, o.avatar || null);
  const x0 = AV.x + 2 * AV.R + 36, maxW = W - 56 - x0;
  let y = STRIP + 16;
  // the name: the display name if every character of it is one the font has, else the web name
  const shown = f.displayName && allDrawable(String(f.displayName).replace(/\s+/g, ' ').trim(), true) && String(f.displayName).trim() ? String(f.displayName).replace(/\s+/g, ' ').trim() : o.name;
  const title = fit(shown, 54, true, maxW);
  parts.title = title;
  drawText(cv, title, x0, baselineIn(y, 62, 54), 54, true, [0x2a, 0x24, 0x38]);
  y += 62 + 4;
  const pron = f.pronouns && allDrawable(String(f.pronouns), false) ? ' \u00b7 ' + Array.from(String(f.pronouns).replace(/\s+/g, ' ').trim()).slice(0, 24).join('') : '';
  parts.address = fit(o.name + '@' + o.host + pron, 28, false, maxW);
  drawText(cv, parts.address, x0, baselineIn(y, 36, 28), 28, false, [0x6f, 0x68, 0x88]);
  y += 36 + 18;
  const bio = f.bio ? wrap(drawableHead(String(f.bio), false), 28, false, maxW, 2) : [];
  parts.bio = bio;
  for (const line of bio) { drawText(cv, line, x0, baselineIn(y, 39, 28), 28, false, [0x5b, 0x54, 0x70]); y += 39; }
  if (bio.length) y += 14;
  // the badge row: as many as fit in one line (room kept for a "+n" pill when some are left out), then the "+n"
  const boxes = v.badges.map(badgeBox).filter(Boolean), gap = 8 * K, right = x0 + maxW;
  const more = (n) => { const t = '+' + n, w = measure(t, 12.5 * K, true) + 26 * K; return { w, n, draw(c, px, py) { roundRect(c, px, py, w, BH, BH / 2, rgbOf('#efecf4'), 1); drawText(c, t, px + 13 * K, baselineIn(py, BH, 12.5 * K), 12.5 * K, true, rgbOf('#5b5470')); } }; };
  let x = x0, drawn = 0;
  parts.more = 0;
  for (let i = 0; i < boxes.length; i++) {
    const left = boxes.length - i, room = left > 1 ? more(left - 1).w + gap : 0;
    if (x + boxes[i].w + room <= right) { boxes[i].draw(cv, x, y); x += boxes[i].w + gap; drawn++; }
    else { const m = more(left); m.draw(cv, x, y); parts.more = m.n; break; }   // it fits: the box before it kept room for this very pill (and the first box has the whole row); parts.more is the number the pill says
  }
  parts.badges = drawn;
  let png = null;
  for (const bits of [0, 5, 4]) { parts.levels = bits || 8; png = codec.pngEncode(W, H, toRgb(cv, bits)); if (png.length <= BUDGET) break; }
  return { png, parts };
}

module.exports = { compose, drawText, disc, roundRect, W, H, STRIP, BUDGET, coverage, flatten, parsePath, measure, drawable, wrap, fit, newCanvas, paint, toRgb, hslToRgb };
