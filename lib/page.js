'use strict';
// The PAGE a visitor sees at host/@name and name.host: what the person published (their signed manifest, vendor/keo-manifest.js) drawn as plain HTML and CSS,
// in the look of the homestar a person sees in keo (the kernel's Homestar: the hero with the banner and round picture, the badge row, the chips).
//
// NO SCRIPT, nothing from outside. Every name on a host without wildcard names shares the host's origin, so a page there must not run anything that the person's
// data could steer. The page is therefore text made on the host from the stored manifest: every value is escaped, links are http(s) only, pictures are the person's
// published pieces served by the host (named by their hash) or a default drawn here, and the policy that goes with the page (CSP below) allows no script, no frame,
// no form and no request to another site. Pieces and the default banner are separate answers (an <img> cannot carry script, and they are served with a sandbox).
//
// WHAT IT SHOWS is only what a manifest holds, and only the people's own words in it: name, pronouns, bio, the three signs, links, accounts, a wallet address,
// the status and spotlights of the orbit, the picture, the banner and the badges. Postcards, worlds, the map and the sky are not in a manifest and are not drawn
// (no empty panels for them). The orbit's MEMBERS are never published: the "Spotlights" panel is the up to three names the person chose to name there.
//
// THE DEFAULTS (a banner with no picture, a round picture with no picture) are the kernel's own, ported: the contour map of BannerLines.js and the blockie of
// PostCardUtils.js identiconDataUrl, seeded by the person's DID, which is what the app seeds them by for an identity on a device (its "handle" there is the DID), so the app and this page draw the same pictures. They are made from the seed alone (no random source, no clock), so
// the same name always gets the same picture. tests/page.test.js runs the kernel's code, when a copy of the extension repository is given, and compares.
//
// What this file must NOT be used for: judging a manifest (vendor/keo-manifest.js does that: `render` is given one `check` has accepted, or null), checking a
// signature (the host did when the statement arrived), or reading anything from a disk or a request. It returns text (and, for the link preview's picture, the bytes of a PNG).
const zlib = require('zlib');
const M = require('../vendor/keo-manifest.js');

// ---- what the page is served with. The picture pieces and the banner have their own (a sandbox); this is for the page itself.
const CSP = "default-src 'none'; style-src 'unsafe-inline'; img-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'";

const esc = (s) => String(s).replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
// cut to `max` characters (whole characters, not halves of a pair) with an ellipsis, as the kernel's trunc does
const trunc = (s, max) => { const a = Array.from(String(s == null ? '' : s)); return a.length > max ? a.slice(0, max - 1).join('').replace(/\s+$/, '') + '…' : a.join(''); };
const HEX = /^#[0-9A-Fa-f]{6}$/;
const hex = (c, fallback) => (typeof c === 'string' && HEX.test(c) ? c : fallback);
// a link is shown only when it is a plain http or https address (the manifest already insists; this is the second lock, on what is written into a page)
function safeHref(u) {
  u = String(u == null ? '' : u).trim();
  if (!/^https?:\/\/[^\s\u0000-\u001f]+$/i.test(u)) return '';
  try { const p = new URL(u); return p.protocol === 'http:' || p.protocol === 'https:' ? u : ''; } catch (e) { return ''; }
}

// ================================================================================================================================================
// The default banner: a contour map in six colours. The LOOK is the kernel's BannerLines.js (six bands from green, the lowest ground, to blue, the highest;
// one whole colour per level; a heavier line every fifth level; the same ground colour and weights). The TERRAIN is new: the kernel's is built from round
// gaussian hills, whose contours are circles around every hill, and this one is not. Here the height is gradient noise (a few octaves) stretched along a
// seeded direction and bent by a domain warp, so the lines run across the banner like the ground does on a real map. A slope (TILT, in banner heights,
// across the whole banner, seeded direction and skew) is added so that the ground has few peaks and pits at all: without it noise has a hill every few hundred
// pixels and the contour of a lone hill is round whatever the noise. With it most lines cross the banner and closed ones are rare (0.03 a map over 300 names).
// Even so, a closed line can come out round, so every candidate map is MEASURED: each closed line is chained from the marching
// squares segments and its circularity (4 pi area / perimeter squared: 1 for a circle, 0.84 for an ellipse twice as long as wide) is taken; a map with a
// round line is dropped for the next candidate of the same seed (up to MAX_TRIES, in a fixed order, so the same name always gets the same map; MAX_ROUND 0.7 is an ellipse about three times as long as wide). Tiny closed
// lines (under MIN_LOOP long) are not drawn: they read as dots. Made from the seed alone (no random source, no clock).
// The kernel's own banner is still the old hills, so a person's default banner in the app and on their page differ until the kernel takes this over.
// ================================================================================================================================================
const COLORS = ['#27a327', '#e3a000', '#ff661c', '#ef2946', '#d822d2', '#00a1de'];
const GROUND = '#fffafc';
const TAU = Math.PI * 2, LINE_WEIGHT = 1.4, CELL = 3;
const BANNER_W = 1240, BANNER_H = 168;      // the hero is at most 1240 wide; the picture is cover-fitted into it
const MIN_LOOP = 40, MAX_ROUND = 0.7, MAX_TRIES = 24, TILT = 1.4;

// the seeded stream the kernel uses for its pictures (the same text gives the same numbers)
function seededRnd(seedStr) {
  const seed = String(seedStr == null ? '?' : seedStr).toLowerCase();
  const rs = [0, 0, 0, 0];
  for (let i = 0; i < seed.length; i++) { rs[i % 4] = ((rs[i % 4] << 5) - rs[i % 4]) + seed.charCodeAt(i); rs[i % 4] |= 0; }
  const rnd = () => {
    const t = rs[0] ^ (rs[0] << 11);
    rs[0] = rs[1]; rs[1] = rs[2]; rs[2] = rs[3];
    rs[3] = (rs[3] ^ (rs[3] >> 19) ^ t ^ (t >> 8));
    return (rs[3] >>> 0) / ((1 << 31) >>> 0);
  };
  for (let w = 0; w < 24; w++) rnd();       // a short seed leaves the state near zero; warm it up
  return rnd;
}
const band = (t) => COLORS[Math.min(COLORS.length - 1, Math.floor(Math.max(0, Math.min(1, t)) * COLORS.length))];

// 2D gradient noise (Perlin's), its permutation and gradient directions made from the stream: about -0.7 to 0.7, smooth, no grid look
const GRADS = Array.from({ length: 16 }, (_, k) => [Math.cos(k / 16 * TAU), Math.sin(k / 16 * TAU)]);
function gradientNoise(r) {
  const perm = Array.from({ length: 256 }, (_, i) => i);
  for (let i = 255; i > 0; i--) { const j = Math.floor(r() * (i + 1)); const t = perm[i]; perm[i] = perm[j]; perm[j] = t; }
  const P = new Uint8Array(512); for (let i = 0; i < 512; i++) P[i] = perm[i & 255];
  const fade = (t) => t * t * t * (t * (t * 6 - 15) + 10);
  return (x, y) => {
    const xi = Math.floor(x), yi = Math.floor(y), xf = x - xi, yf = y - yi, X = xi & 255, Y = yi & 255;
    const d = (hx, hy, dx, dy) => { const g = GRADS[P[P[hx] + hy] & 15]; return g[0] * dx + g[1] * dy; };
    const u = fade(xf), v = fade(yf);
    const a = d(X, Y, xf, yf), b = d(X + 1, Y, xf - 1, yf), c = d(X, Y + 1, xf, yf - 1), e = d(X + 1, Y + 1, xf - 1, yf - 1);
    const lo = a + u * (b - a), hi = c + u * (e - c);
    return lo + v * (hi - lo);
  };
}
// The height field of candidate `attempt` of a seed, as a function of (x, y) in picture pixels. Features are about 1.5 to 3.5 banner heights across, longer
// along a seeded direction (tilted at most about 26 degrees from the banner's length), and the whole plane is bent by two warps.
function heightField(seed, h, attempt) {
  const r = seededRnd(String(seed) + '/contour/' + attempt);
  const n0 = gradientNoise(r), n1 = gradientNoise(r), n2 = gradientNoise(r);
  const tilt = (r() - 0.5) * 0.9, co = Math.cos(tilt), si = Math.sin(tilt);
  const ox = r() * 1000, oy = r() * 1000;
  const Lx = h * (2.4 + r() * 1.2), Ly = h * (1.5 + r() * 0.9);
  const warpL = h * (2.5 + r() * 1.5), warpA = h * (0.9 + r() * 0.7);
  const sign = r() < 0.5 ? 1 : -1, skew = (r() - 0.5) * 3, W = h * (BANNER_W / BANNER_H);   // the slope runs one way or the other, and is skewed by up to 1.5 heights across the width
  return (x, y) => {
    const X = x + warpA * n1(x / warpL + ox, y / warpL + oy), Y = y + warpA * n2(x / warpL - oy, y / warpL + ox);
    const u = X * co + Y * si, v = -X * si + Y * co;
    return TILT * sign * (y / h + skew * (x / W - 0.5)) + n0(u / Lx + ox, v / Ly + oy) + 0.5 * n0(u / (Lx * 0.47) + oy, v / (Ly * 0.47) + ox) + 0.22 * n0(u / (Lx * 0.21) + ox * 2, v / (Ly * 0.21) + oy * 2);
  };
}
function sample(w, h, fn) {
  const cols = Math.ceil(w / CELL) + 2, rows = Math.ceil(h / CELL) + 2;
  const f = new Float32Array(cols * rows); let lo = Infinity, hi = -Infinity;
  for (let j = 0; j < rows; j++) for (let i = 0; i < cols; i++) { const v = fn(i * CELL, j * CELL); f[j * cols + i] = v; if (v < lo) lo = v; if (v > hi) hi = v; }
  return { f, cols, rows, lo, hi };
}
// Marching squares at one level, chained into lines. Corner bits: top-left 8, top-right 4, bottom-right 2, bottom-left 1 (set when the corner is above the
// level); cell edges 0 top, 1 right, 2 bottom, 3 left; the two saddle cases (5 and 10) are two separate segments. Every cell edge has a number, the same from
// either cell that shares it, so segments are joined exactly. -> [{ pts: [[x, y], ...], closed }]
const CASES = { 1: [3, 2], 2: [2, 1], 3: [3, 1], 4: [0, 1], 5: [0, 1, 3, 2], 6: [0, 2], 7: [3, 0], 8: [3, 0], 9: [0, 2], 10: [3, 0, 2, 1], 11: [0, 1], 12: [3, 1], 13: [2, 1], 14: [3, 2] };
function contourLines(F, lv) {
  const { cols, rows, f } = F, vBase = cols * rows, segs = [], at = new Map(), pt = new Map();
  const link = (id, s) => { const a = at.get(id); if (a) a.push(s); else at.set(id, [s]); };
  for (let j = 0; j < rows - 1; j++) for (let i = 0; i < cols - 1; i++) {
    const tl = f[j * cols + i], tr = f[j * cols + i + 1], br = f[(j + 1) * cols + i + 1], bl = f[(j + 1) * cols + i];
    const cs = (tl > lv ? 8 : 0) | (tr > lv ? 4 : 0) | (br > lv ? 2 : 0) | (bl > lv ? 1 : 0);
    if (cs === 0 || cs === 15) continue;
    const x0 = i * CELL, y0 = j * CELL;
    const ids = [j * cols + i, vBase + j * cols + i + 1, (j + 1) * cols + i, vBase + j * cols + i];
    const E = [[x0 + CELL * (lv - tl) / (tr - tl), y0], [x0 + CELL, y0 + CELL * (lv - tr) / (br - tr)], [x0 + CELL * (lv - bl) / (br - bl), y0 + CELL], [x0, y0 + CELL * (lv - tl) / (bl - tl)]];
    const pr = CASES[cs];
    for (let s = 0; s < pr.length; s += 2) {
      const a = ids[pr[s]], b = ids[pr[s + 1]], k = segs.length;
      segs.push([a, b]); pt.set(a, E[pr[s]]); pt.set(b, E[pr[s + 1]]); link(a, k); link(b, k);
    }
  }
  const used = new Uint8Array(segs.length), out = [];
  const other = (e, cur) => { const l = at.get(cur); if (!l) return -1; for (const k of l) if (!used[k]) return k; return -1; };
  for (let k0 = 0; k0 < segs.length; k0++) {
    if (used[k0]) continue;
    used[k0] = 1;
    const chain = [segs[k0][0], segs[k0][1]];
    let closed = false;
    for (;;) {                                                   // forward from the end
      const cur = chain[chain.length - 1], k = other(null, cur);
      if (k < 0) break;
      used[k] = 1;
      const nx = segs[k][0] === cur ? segs[k][1] : segs[k][0];
      chain.push(nx);
      if (nx === chain[0]) { closed = true; break; }
    }
    if (!closed) for (;;) {                                      // then backward from the start
      const cur = chain[0], k = other(null, cur);
      if (k < 0) break;
      used[k] = 1;
      chain.unshift(segs[k][0] === cur ? segs[k][1] : segs[k][0]);
    }
    out.push({ pts: chain.map((id) => pt.get(id)), closed });
  }
  return out;
}
// area, length, 4 pi area / length^2, and the ratio of the long to the short axis of a closed line
function shapeOf(pts) {
  let A = 0, P = 0, cx = 0, cy = 0;
  const n = pts.length - 1;                                      // the last point repeats the first
  for (let i = 0; i < n; i++) { const a = pts[i], b = pts[i + 1]; A += a[0] * b[1] - b[0] * a[1]; P += Math.hypot(b[0] - a[0], b[1] - a[1]); cx += a[0]; cy += a[1]; }
  A = Math.abs(A) / 2; cx /= n; cy /= n;
  let sxx = 0, syy = 0, sxy = 0;
  for (let i = 0; i < n; i++) { const dx = pts[i][0] - cx, dy = pts[i][1] - cy; sxx += dx * dx; syy += dy * dy; sxy += dx * dy; }
  const tr = sxx + syy, det = sxx * syy - sxy * sxy, d = Math.sqrt(Math.max(0, tr * tr / 4 - det)), l1 = tr / 2 + d, l2 = Math.max(1e-9, tr / 2 - d);
  return { area: A, length: P, round: P > 0 ? 4 * Math.PI * A / (P * P) : 0, aspect: Math.sqrt(l1 / l2) };
}
// One candidate map: the levels' lines, the tiny closed ones left out, and the roundest closed line there is (0 when none).
function candidate(seed, w, h, attempt) {
  const F = sample(w, h, heightField(seed, h, attempt));
  const levels = h > 100 ? 34 : 22, strokes = []; let worst = 0;
  for (let L = 1; L <= levels; L++) {
    const lv = F.lo + (F.hi - F.lo) * L / (levels + 1), index = L % 5 === 0, lines = [];
    for (const ln of contourLines(F, lv)) {
      if (ln.closed) { const s = shapeOf(ln.pts); if (s.length < MIN_LOOP) continue; if (s.round > worst) worst = s.round; }
      lines.push(ln);
    }
    strokes.push({ color: band(L / (levels + 1)), alpha: index ? 1 : 0.7, width: index ? LINE_WEIGHT * 1.5 : LINE_WEIGHT * 0.7, lines });
  }
  return { strokes, worst, attempt };
}
// The map of a seed: the first candidate with no round closed line, else the one whose roundest line is least round.
function bannerMap(seed, w, h) {
  w = w || BANNER_W; h = h || BANNER_H;
  let best = null;
  for (let a = 0; a < MAX_TRIES; a++) { const c = candidate(seed, w, h, a); if (c.worst <= MAX_ROUND) return c; if (!best || c.worst < best.worst) best = c; }
  return best;
}
const num = (v) => String(Math.round(v * 10) / 10);
// the banner as an SVG picture of its own size: one path per level
function bannerSvg(seed, w, h) {
  w = w || BANNER_W; h = h || BANNER_H;
  let body = '';
  for (const s of bannerMap(seed, w, h).strokes) {
    if (!s.lines.length) continue;
    const d = s.lines.map((ln) => 'M' + ln.pts.map((p) => num(p[0]) + ' ' + num(p[1])).join('L') + (ln.closed ? 'Z' : '')).join('');
    body += '<path d="' + d + '" stroke="' + s.color + '" stroke-opacity="' + s.alpha + '" stroke-width="' + Math.round(s.width * 100) / 100 + '"/>';
  }
  return '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ' + w + ' ' + h + '" width="' + w + '" height="' + h + '" preserveAspectRatio="xMidYMid slice">' +
    '<rect width="' + w + '" height="' + h + '" fill="' + GROUND + '"/><g fill="none" stroke-linecap="round" stroke-linejoin="round">' + body + '</g></svg>';
}

// ================================================================================================================================================
// The default round picture: the blockie of the kernel's PostCardUtils.js identiconDataUrl, 8 by 8 cells mirrored, three colours from the seed.
// ================================================================================================================================================
function identicon(seed) {
  const s = String(seed || '?').toLowerCase(), SZ = 8, rs = [0, 0, 0, 0];
  for (let i = 0; i < s.length; i++) { rs[i % 4] = ((rs[i % 4] << 5) - rs[i % 4]) + s.charCodeAt(i); rs[i % 4] |= 0; }
  const rnd = () => {
    const t = rs[0] ^ (rs[0] << 11);
    rs[0] = rs[1]; rs[1] = rs[2]; rs[2] = rs[3];
    rs[3] = (rs[3] ^ (rs[3] >> 19) ^ t ^ (t >> 8));
    return (rs[3] >>> 0) / ((1 << 31) >>> 0);
  };
  const hsl = () => 'hsl(' + Math.floor(rnd() * 360) + ',' + (rnd() * 60 + 40) + '%,' + ((rnd() + rnd() + rnd() + rnd()) * 25) + '%)';
  const fg = hsl(), bg = hsl(), spot = hsl(), half = Math.ceil(SZ / 2), cells = [];
  for (let r = 0; r < SZ; r++) {
    const row = [];
    for (let x = 0; x < half; x++) row.push(Math.floor(rnd() * 2.3));
    cells.push(row.concat(row.slice(0, SZ - half).reverse()));
  }
  return { fg, bg, spot, cells };
}
// The same blockie as a PNG, for the places that cannot show an SVG: a link preview. Chat apps and feeds take a PNG or a JPEG as the picture of a shared link
// and ignore an SVG, so a person who published no picture of their own would have none. Square, PREVIEW_PX on a side, every cell the same size. Made with
// nothing but zlib: one colour per pixel, no filter, no interlace. The colours are the SVG's, turned from the hsl() text into red, green and blue as a
// browser turns them (rounded to a whole number).
const PREVIEW_PX = 512;
const CRC_TABLE = (() => { const t = new Uint32Array(256); for (let n = 0; n < 256; n++) { let c = n; for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1; t[n] = c >>> 0; } return t; })();
function crc32(buf) { let c = 0xffffffff; for (let i = 0; i < buf.length; i++) c = CRC_TABLE[(c ^ buf[i]) & 255] ^ (c >>> 8); return (c ^ 0xffffffff) >>> 0; }
function pngChunk(type, data) {
  const len = Buffer.alloc(4); len.writeUInt32BE(data.length);
  const body = Buffer.concat([Buffer.from(type, 'latin1'), data]), crc = Buffer.alloc(4); crc.writeUInt32BE(crc32(body));
  return Buffer.concat([len, body, crc]);
}
function hslToRgb(css) {
  const m = /^hsl\(([\d.]+),([\d.]+)%,([\d.]+)%\)$/.exec(css);
  if (!m) throw new Error('hslToRgb: not an hsl() colour');
  const h = (+m[1] % 360) / 60, s = +m[2] / 100, l = +m[3] / 100, c = (1 - Math.abs(2 * l - 1)) * s, x = c * (1 - Math.abs((h % 2) - 1)), k = l - c / 2;
  const [r, g, b] = h < 1 ? [c, x, 0] : h < 2 ? [x, c, 0] : h < 3 ? [0, c, x] : h < 4 ? [0, x, c] : h < 5 ? [x, 0, c] : [c, 0, x];
  return [r, g, b].map((v) => Math.round((v + k) * 255));
}
function identiconPng(seed, px) {
  px = px || PREVIEW_PX;
  const g = identicon(seed), cell = px / 8, rgb = [g.bg, g.fg, g.spot].map(hslToRgb);
  const stride = px * 3 + 1, raw = Buffer.alloc(stride * px);   // each row starts with its filter byte, 0 (none)
  for (let y = 0; y < px; y++) {
    const row = g.cells[Math.floor(y / cell)], at = y * stride;
    for (let x = 0; x < px; x++) { const c = rgb[row[Math.floor(x / cell)]], o = at + 1 + x * 3; raw[o] = c[0]; raw[o + 1] = c[1]; raw[o + 2] = c[2]; }
  }
  const ihdr = Buffer.alloc(13); ihdr.writeUInt32BE(px, 0); ihdr.writeUInt32BE(px, 4); ihdr[8] = 8; ihdr[9] = 2;   // 8 bits a colour, red green blue
  return Buffer.concat([Buffer.from([137, 80, 78, 71, 13, 10, 26, 10]), pngChunk('IHDR', ihdr), pngChunk('IDAT', zlib.deflateSync(raw, { level: 9 })), pngChunk('IEND', Buffer.alloc(0))]);
}
function identiconSvg(seed) {
  const g = identicon(seed);
  let rects = '';
  g.cells.forEach((row, y) => row.forEach((v, x) => { if (v) rects += '<rect x="' + x + '" y="' + y + '" width="1" height="1" fill="' + (v === 1 ? g.fg : g.spot) + '"/>'; }));
  return '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 8 8" shape-rendering="crispEdges" aria-hidden="true"><rect width="8" height="8" fill="' + g.bg + '"/>' + rects + '</svg>';
}

// ================================================================================================================================================
// What a manifest says, as the page needs it.
// ================================================================================================================================================
const SIGNS = ['Aries', 'Taurus', 'Gemini', 'Cancer', 'Leo', 'Virgo', 'Libra', 'Scorpio', 'Sagittarius', 'Capricorn', 'Aquarius', 'Pisces'];
const GLYPHS = ['♈︎', '♉︎', '♊︎', '♋︎', '♌︎', '♍︎', '♎︎', '♏︎', '♐︎', '♑︎', '♒︎', '♓︎'];
function view(m) {
  const v = { fields: {}, status: null, spotlights: [], picture: null, banner: null, badges: [] };
  if (!m) return v;
  for (const it of m.items) {
    if (it.kind === 'field') v.fields[it.id] = it.value;
    else if (it.kind === 'orbit') { v.status = it.value.status || null; v.spotlights = it.value.spotlights || []; }
    else if (it.kind === 'picture') v.picture = it.hash;
    else if (it.kind === 'banner') v.banner = it.hash;
    else if (it.kind === 'badge') v.badges.push(Object.assign({ id: it.id }, it.value));
  }
  return v;
}

// ---- the badge row (the shapes of the kernel's HomestarBadges.js: place, transit, team, school, library stamp; the colours are the kernel's)
const ICON = {
  pin: 'M12 2C8.13 2 5 5.13 5 9c0 5.25 7 13 7 13s7-7.75 7-13c0-3.87-3.13-7-7-7zm0 9.5a2.5 2.5 0 0 1 0-5 2.5 2.5 0 0 1 0 5z',
  shield: 'M12 1 3 5v6c0 5.55 3.84 10.74 9 12 5.16-1.26 9-6.45 9-12V5l-9-4z',
  book: 'M21 5c-1.11-.35-2.33-.5-3.5-.5-1.95 0-4.05.4-5.5 1.5-1.45-1.1-3.55-1.5-5.5-1.5S2.45 4.9 1 6v14.65c0 .25.25.5.5.5.1 0 .15-.05.25-.05C3.1 20.45 5.05 20 6.5 20c1.95 0 4.05.4 5.5 1.5 1.35-.85 3.8-1.5 5.5-1.5 1.65 0 3.35.3 4.75 1.05.1.05.15.05.25.05.25 0 .5-.25.5-.5V6c-.6-.45-1.25-.75-2-1zm0 13.5c-1.1-.35-2.3-.5-3.5-.5-1.7 0-4.15.65-5.5 1.5V8c1.35-.85 3.8-1.5 5.5-1.5 1.2 0 2.4.15 3.5.5v11.5z',
  group: 'M16 11c1.66 0 2.99-1.34 2.99-3S17.66 5 16 5c-1.66 0-3 1.34-3 3s1.34 3 3 3zm-8 0c1.66 0 2.99-1.34 2.99-3S9.66 5 8 5C6.34 5 5 6.34 5 8s1.34 3 3 3zm0 2c-2.33 0-7 1.17-7 3.5V19h14v-2.5c0-2.33-4.67-3.5-7-3.5zm8 0c-.29 0-.62.02-.97.05 1.16.84 1.97 1.97 1.97 3.45V19h6v-2.5c0-2.33-4.67-3.5-7-3.5z'
};
const icon = (name, px, color) => '<svg class="ic" viewBox="0 0 24 24" width="' + px + '" height="' + px + '" fill="' + color + '" aria-hidden="true"><path d="' + ICON[name] + '"/></svg>';
// which of the two stamp tilts a badge gets: a stable pick from its id, as the kernel does (-6 or +5 degrees)
const tiltFor = (id) => { let s = 0; for (const ch of String(id)) s += ch.charCodeAt(0); return s % 2 ? -6 : 5; };
const fullName = (b) => [b.agency, b.label].filter(Boolean).join(' ');
function badgeHtml(b) {
  const name = esc(b.kind === 'transit' ? fullName(b) : b.label || ''), at = ' role="img" aria-label="' + name + '" title="' + name + '"';
  if (b.kind === 'place') return '<span class="b place"' + at + '>' + icon('pin', 13, '#C2447F') + '<span>' + esc(trunc(b.label, 40)) + '</span></span>';
  if (b.kind === 'library') return '<span class="b stamp"' + at + ' style="transform:rotate(' + tiltFor(b.id) + 'deg)">' + icon('book', 11, '#7D5C33') + '<span>' + esc(b.abbr || '') + '</span></span>';
  const fill = hex(b.color, '#6B5E8A'), ink = hex(b.textColor, '#FFFFFF'), st = ' style="background:' + fill + ';color:' + ink + '"';
  if (b.kind === 'transit') {
    const line = String(b.label || ''), heavy = /^\d+[A-Za-z]?$/.test(line) ? ' num' : '';
    if (b.agency && line) return '<span class="b transit"' + at + st + '><span class="ag">' + esc(trunc(b.agency, 24)) + '</span><span class="ln' + heavy + '">' + esc(trunc(line, 24)) + '</span></span>';
    if (b.agency) return '<span class="b transit"' + at + st + '><span class="ag only">' + esc(trunc(b.agency, 24)) + '</span></span>';
    return '<span class="b transit"' + at + st + '><span class="ln only' + heavy + '">' + esc(trunc(line, 24)) + '</span></span>';
  }
  if (b.kind === 'team') return '<span class="b team"' + at + st + '><span class="crest" style="background:' + ink + ';color:' + fill + '">' + esc(b.abbr || '') + '</span><span>' + esc(trunc(b.label, 40)) + '</span></span>';
  return '<span class="b school"' + at + st + '>' + icon('shield', 13, ink) + '<span>' + esc(trunc(b.label, 40)) + '</span></span>';   // school, and the shape of anything else
}

// The muted text colour is a little darker than the kernel's (#7a7390 is 4.25 to 1 on the page colour; this is 4.96 to 1), so that every small text clears 4.5 to 1.
const ago = (iso) => String(iso).slice(0, 16).replace('T', ' ') + ' UTC';
const shortDid = (d) => (d.length > 36 ? d.slice(0, 20) + '…' + d.slice(-12) : d);

const STYLE = `
*{box-sizing:border-box}
html{-webkit-text-size-adjust:100%}
body{margin:0;background:#faf8fc;color:#2a2438;font:14px/1.45 "Atkinson Hyperlegible",system-ui,-apple-system,"Segoe UI",Roboto,Helvetica,Arial,sans-serif}
.page{max-width:1240px;margin:0 auto;padding:24px}
.hero{position:relative;background:#fff;border:1px solid #e8e6ec;border-radius:18px;overflow:hidden}
.banner{display:block;width:100%;height:168px;object-fit:cover;background:#fffafc}
.avatar{position:absolute;left:24px;top:114px;width:108px;height:108px;border-radius:50%;border:4px solid #fff;overflow:hidden;background:#fff}
.avatar img,.avatar svg{display:block;width:100%;height:100%;object-fit:cover}
.avatar svg{image-rendering:pixelated}
.body{padding:10px 24px 22px 152px;min-height:74px}
h1{margin:0;font-size:26px;line-height:34px;font-weight:700;overflow-wrap:anywhere}
.sub{margin-top:2px;color:#6f6888;font-size:14px;overflow-wrap:anywhere}
.bio{margin:10px 0 0;max-width:68ch;color:#5b5470;white-space:pre-line;overflow-wrap:anywhere}
.nothing{margin:12px 0 0;color:#6f6888}
.badges{display:flex;flex-wrap:wrap;gap:10px 8px;margin:12px 0 0;align-items:center}
.b{display:inline-flex;align-items:center;height:32px;max-width:100%;font-size:12.5px;font-weight:600;color:#241f2c;white-space:nowrap;overflow:hidden}
.b>span:last-child{overflow:hidden;text-overflow:ellipsis}
.ic{flex:none}
.place{gap:7px;padding:0 13px 0 10px;border-radius:16px;background:#fbe4ee}
.school{gap:7px;padding:0 13px 0 11px;border-radius:8px}
.team{gap:8px;padding:0 14px 0 5px;border-radius:16px}
.crest{flex:none;display:flex;align-items:center;justify-content:center;width:22px;height:22px;border-radius:50%;font-size:8.5px;font-weight:800;letter-spacing:0}
.transit{border-radius:8px}
.transit .ag{padding:0 10px;height:100%;display:flex;align-items:center;background:rgba(0,0,0,.24);font-size:11px;font-weight:700;letter-spacing:.04em}
.transit .ln{padding:0 12px}
.transit .num{font-weight:800}
.transit .only.ag{background:none}
.stamp{flex-direction:column;justify-content:center;gap:0;width:36px;height:36px;padding:0;border-radius:50%;background:#fbf4e6;border:1.5px dashed #7d5c33;color:#7d5c33;font:700 9.5px/1 Georgia,"Times New Roman",serif;letter-spacing:.03em}
.stamp>span:last-child{margin-top:1px}
.chips{display:flex;flex-wrap:wrap;gap:6px 8px;margin:12px 0 0}
.chip{display:inline-flex;align-items:center;height:24px;max-width:100%;padding:0 12px;border-radius:12px;background:#fdebf3;color:#cc0057;font-size:12px;text-decoration:none;white-space:nowrap}
.chip>span{overflow:hidden;text-overflow:ellipsis}
a.chip:hover{background:#fce0ec}
.chip.sign{gap:6px;padding:0 12px 0 9px;background:#f7f6f9;box-shadow:inset 0 0 0 1px #e8e6ec;font-weight:700}
.chip>.sy{flex:none;overflow:visible;color:#cc0057;font-weight:400;line-height:1}
.chip>.sy.sun{font-size:17px}
.chip>.sy.moon,.chip>.sy.rising{-webkit-text-stroke:.6px currentColor}
.e0{color:#c43818}
.e1{color:#267842}
.e2{color:#007694}
.e3{color:#5f4ac4}
a:focus-visible{outline:2px solid #cc0057;outline-offset:2px}
.side{display:grid;grid-template-columns:290px;gap:20px;margin-top:20px}
.panel{background:#f9f6fd;border:1px solid #e8e0f4;border-radius:14px;padding:14px 16px}
.panel h2{display:flex;align-items:center;gap:10px;margin:0;font-size:15px;line-height:22px}
.panel ul{list-style:none;margin:10px 0 0;padding:0}
.panel li{display:flex;gap:8px;align-items:baseline;padding:4px 0;overflow-wrap:anywhere}
.lab{flex:none;padding:0 8px;border-radius:10px;background:#fdebf3;color:#cc0057;font-size:11px;line-height:18px}
.foot{margin-top:20px;color:#6f6888;font-size:12px;line-height:1.6}
.foot code{font:11px/1.5 ui-monospace,Menlo,Consolas,monospace;overflow-wrap:anywhere}
.foot a{color:#cc0057}
.verify{margin:12px 0 0}
.foot a.btn{display:inline-block;padding:7px 14px;margin-right:8px;border-radius:10px;background:#23794a;color:#fff;font-size:13px;font-weight:700;text-decoration:none}
.foot a.btn:hover{background:#1c633c}
@media (max-width:640px){
 .page{padding:12px}
 .avatar{left:16px}
 .body{padding:62px 16px 18px}
 .side{grid-template-columns:1fr}
}
`.replace(/\n\s*/g, '\n').trim();

// What a chat app or a feed shows when a link to the page is shared: the tags it reads from the head (the og: family, which nearly all of them read, and the one
// twitter:card tag that picks the small square card). Only what the page itself shows: the name, the bio (cut to a short line) and the picture. The
// address and the picture's address are written in full (a preview is fetched from elsewhere, so a path would lead nowhere) and only when the caller says what
// origin the page is served at. The picture is the person's own when they published one (a jpeg, png or webp, whatever its shape), else the PNG of
// the default blockie, which is the same picture the page itself draws.
function previewTags(o, v, shown, at) {
  const f = v.fields, base = o.base || '', abs = o.origin ? o.origin + base : null;
  const title = f.displayName ? trunc(f.displayName, 40) + ' (' + at + ')' : at;
  const bio = f.bio ? trunc(String(f.bio).replace(/\s+/g, ' ').trim(), 200) : '';
  const about = bio || (o.manifest ? at : 'A name held on ' + o.host + '.');
  const m = (k, val) => '<meta ' + (k.indexOf('og:') === 0 ? 'property' : 'name') + '="' + k + '" content="' + esc(val) + '">';
  let t = m('description', about) + m('og:type', 'profile') + m('og:site_name', o.host) + m('og:title', title) + m('og:description', about) + m('twitter:card', 'summary');
  if (abs) {
    t += m('og:url', base ? abs : o.origin + '/');
    t += m('og:image', v.picture ? abs + '/pieces/' + v.picture : abs + '/preview.png') + m('og:image:alt', 'Picture of ' + trunc(shown, 40));
    if (!v.picture) t += m('og:image:width', PREVIEW_PX) + m('og:image:height', PREVIEW_PX);
  }
  return t;
}

// o: { name, host, did, base ('' or '/@name': where this page's own resources are), origin? (where the page is served: 'https://host' or 'https://name.host', no slash at the end;
// without it the preview tags carry no addresses), manifest (a manifest `check` accepted, or null), nameText? }
function render(o) {
  const name = o.name, base = o.base || '', v = view(o.manifest), f = v.fields;
  const shown = f.displayName || name, at = name + '@' + o.host;
  const banner = v.banner ? base + '/pieces/' + v.banner : base + '/banner.svg';
  const avatar = v.picture ? '<img src="' + esc(base + '/pieces/' + v.picture) + '" alt="">' : identiconSvg(o.did);
  let body = '<h1>' + esc(trunc(shown, 40)) + '</h1><div class="sub">' + esc(at) + (f.pronouns ? ' · ' + esc(trunc(f.pronouns, 24)) : '') + '</div>';
  if (f.bio) body += '<p class="bio">' + esc(f.bio) + '</p>';
  if (v.badges.length) body += '<div class="badges">' + v.badges.map(badgeHtml).join('') + '</div>';
  const chips = [];
  if (v.status && v.status.label) chips.push('<span class="chip"><span>' + esc((v.status.emoji ? v.status.emoji + ' ' : '') + trunc(v.status.label, 16)) + '</span></span>');
  // The three signs are coloured as the profile card colours them: the Sun, Moon and Rising marks in the card's pink, the sign itself by its element (the
  // signs run fire, earth, air, water round the zodiac, so the position modulo four picks it; the four colours are the card's `ELEMENT_RGB`). The Sun's mark
  // is drawn larger because its glyph is a small circled dot beside the moon and the arrow.
  [['sun', '☉', f.sunSign], ['moon', '☽', f.moonSign], ['rising', '↑', f.risingSign]].forEach((p) => {
    const i = SIGNS.indexOf(p[2]);
    if (i >= 0) chips.push('<span class="chip sign"><span class="sy ' + p[0] + '">' + p[1] + '</span><span class="e' + (i % 4) + '">' + GLYPHS[i] + ' ' + SIGNS[i] + '</span></span>');
  });
  (f.links || []).slice(0, 5).forEach((l) => { const u = safeHref(l && l.url); if (u) chips.push('<a class="chip" href="' + esc(u) + '" rel="noopener noreferrer nofollow ugc" target="_blank"><span>↗ ' + esc(trunc(l.label || u.replace(/^https?:\/\/(www\.)?/i, ''), 28)) + '</span></a>'); });
  (f.socialAccounts || []).forEach((a) => { const u = safeHref(a && a.url); if (u && /^[a-z0-9]{1,24}$/.test(String(a.platform))) chips.push('<a class="chip" href="' + esc(u) + '" rel="noopener noreferrer nofollow ugc" target="_blank"><span>↗ ' + esc(a.platform) + '</span></a>'); });
  if (typeof f.ethAddress === 'string' && /^0x[a-fA-F0-9]{40}$/.test(f.ethAddress)) chips.push('<span class="chip" title="' + esc(f.ethAddress) + '"><span>Wallet ' + esc(f.ethAddress.slice(0, 6) + '…' + f.ethAddress.slice(-4)) + '</span></span>');
  if (chips.length) body += '<div class="chips">' + chips.join('') + '</div>';
  if (!o.manifest) body += '<p class="nothing">Nothing is published here yet.</p>';
  else if (!v.badges.length && !chips.length && !f.bio && !f.displayName && !f.pronouns) body += '<p class="nothing">This person has published very little so far.</p>';
  let side = '';
  if (v.spotlights.length) side = '<div class="side"><section class="panel"><h2>' + icon('group', 18, '#cc0057') + 'Spotlights</h2><ul>' + v.spotlights.map((s) => '<li><span class="lab">' + esc(trunc(s.label, 10)) + '</span><span>@' + esc(trunc(s.handle, 64)) + '</span></li>').join('') + '</ul></section></div>';
  let foot = '<p>';
  if (o.manifest) foot += 'Published by ' + esc(at) + ' · version ' + o.manifest.seq + ' · signed ' + esc(ago(o.manifest.time)) + '. ';
  foot += 'Identity <code>' + esc(o.did) + '</code>. ';
  if (o.manifest) foot += 'This page is drawn by the host from what the person signed; the host checked the signature when it arrived and nothing on this page runs in your browser. <a href="' + esc(base + '/manifest') + '">The signed data</a>.';
  else foot += 'The host holds this name for the person above.';
  foot += '</p>';
  // The opt-in check (lib/check.js): a plain link to a page of its own, so that this page never runs anything. It says what it does before it is followed.
  if (o.manifest) foot += '<p class="verify"><a class="btn" href="' + esc(base + '/check') + '">Check it yourself</a> <span>Opens a page that runs code in your browser to check the signature here, instead of trusting this host.</span></p>';
  return '<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="referrer" content="no-referrer"><meta name="color-scheme" content="light">' + previewTags(o, v, shown, at) +
    '<title>' + esc(trunc(shown, 40) + ' · ' + at) + '</title><style>' + STYLE + '</style></head><body><main class="page"><div class="hero">' +
    '<img class="banner" src="' + esc(banner) + '" alt=""><div class="avatar">' + avatar + '</div><div class="body">' + body + '</div></div>' + side +
    '<div class="foot">' + foot + '</div></main></body></html>';
}

// A small memory of the last `max` things made by make(key): asking again for a key gives the same thing without making it again; the oldest made is let go first.
// Used for the drawn banners (making one takes about a third of a second). make must not depend on anything but its key.
function keep(max, make) {
  const m = new Map();
  return (key) => {
    if (m.has(key)) return m.get(key);
    const v = make(key);
    m.set(key, v);
    if (m.size > max) m.delete(m.keys().next().value);
    return v;
  };
}

module.exports = { keep, render, view, bannerSvg, bannerMap, candidate, shapeOf, contourLines, identicon, identiconSvg, identiconPng, PREVIEW_PX, badgeHtml, safeHref, CSP, STYLE, BANNER_W, BANNER_H, COLORS, GROUND, MIN_LOOP, MAX_ROUND };
