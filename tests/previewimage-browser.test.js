'use strict';
// The link-preview picture (lib/previewimage.js) against a real browser's own drawing. The host draws the picture with nothing but Node, so five things are asked of a browser:
//   1. it reads the PNG the host writes (every row filter in play, a photograph, flat colour, lines) to exactly the pixels the host's own reader gives (a PNG is lossless);
//   2. outlines: the host's way from an outline (the letters of the font, the page's icons, arcs of every kind) to the share of each pixel it covers is the browser's, since
//      the browser is given the SAME outlines as path text and fills them itself;
//   3. text: a line of text drawn by the host (the font's outlines, its advances) is the line the browser draws from the same outlines and advances;
//   4. the page's own lines: the banner the host draws for a name with none is the page's banner SVG as this browser shows it in a box of the card's shape (object-fit: cover);
//   5. shapes: the host's discs (the round picture, the crest) and rounded rectangles (the badges) are where the browser fills them, edge by edge.
// A browser draws with its own anti-aliasing (Skia fills a path with a few samples per pixel, the host computes the exact share), so 2 to 4 are compared by their mean difference
// and by how many pixels differ by a lot, with limits measured on this machine (printed) and set with room for another browser version, not for a fault. Needs a copy of
// playwright-core: KEO_PLAYWRIGHT_DIR=<folder that holds node_modules/playwright-core> node tests/previewimage-browser.test.js. Without it the file says so and counts nothing.
const fs = require('fs'), path = require('path');
const { ok, done } = require('./helpers/check.js');
const dir = process.env.KEO_PLAYWRIGHT_DIR;
if (!dir) { console.log('previewimage-browser: not run (set KEO_PLAYWRIGHT_DIR to a folder holding node_modules/playwright-core): 0 checks passed'); process.exit(0); }
const { chromium } = require(path.join(dir, 'node_modules', 'playwright-core'));
const M = require('../vendor/keo-manifest.js');
const pv = require('../lib/previewimage.js');
const page = require('../lib/page.js');
const codec = require('../lib/imagecodec.js');
const font = require('../assets/preview-font.json');
const { dataUrl, richInput } = require('./helpers/pagekit.js');

// ---- run in the page (sent as source text): fill outlines the way a browser does and give back the share of each pixel covered, as one byte
const FILL = ({ items }) => items.map((it) => {
  const c = document.createElement('canvas'); c.width = it.w; c.height = it.h;
  const g = c.getContext('2d', { willReadFrequently: true });
  g.fillStyle = '#000';
  for (const p of it.paths) { g.setTransform(p.sx, 0, 0, p.sy, p.tx, p.ty); g.fill(new Path2D(p.d), 'nonzero'); }
  const d = g.getImageData(0, 0, it.w, it.h).data, a = new Uint8Array(it.w * it.h);
  for (let i = 0; i < a.length; i++) a[i] = d[i * 4 + 3];
  let s = ''; for (let i = 0; i < a.length; i += 8192) s += String.fromCharCode.apply(null, a.subarray(i, i + 8192));
  return btoa(s);
});
// ---- discs and rounded rectangles filled the way a browser fills them, given back as the share of each pixel covered, one byte
const SHAPES = ({ items }) => items.map((it) => {
  const c = document.createElement('canvas'); c.width = it.w; c.height = it.h;
  const g = c.getContext('2d', { willReadFrequently: true }); g.fillStyle = '#000'; g.beginPath();
  if (it.kind === 'disc') g.arc(it.cx, it.cy, it.r, 0, 2 * Math.PI); else g.roundRect(it.x, it.y, it.bw, it.bh, it.r);
  g.fill();
  const d = g.getImageData(0, 0, it.w, it.h).data, a = new Uint8Array(it.w * it.h);
  for (let i = 0; i < a.length; i++) a[i] = d[i * 4 + 3];
  let s = ''; for (let i = 0; i < a.length; i += 8192) s += String.fromCharCode.apply(null, a.subarray(i, i + 8192));
  return btoa(s);
});
// ---- the browser's reading of PNGs: each drawn on a canvas and handed back as red, green, blue, alpha bytes
const DECODE = async ({ pngs }) => {
  const out = [];
  for (const b64 of pngs) {
    const img = new Image(); img.src = 'data:image/png;base64,' + b64; await img.decode();
    const c = document.createElement('canvas'); c.width = img.naturalWidth; c.height = img.naturalHeight;
    const g = c.getContext('2d', { willReadFrequently: true }); g.drawImage(img, 0, 0);
    const d = g.getImageData(0, 0, c.width, c.height).data;
    let s = ''; for (let i = 0; i < d.length; i += 8192) s += String.fromCharCode.apply(null, d.subarray(i, i + 8192));
    out.push({ w: c.width, h: c.height, px: btoa(s) });
  }
  return out;
};
// ---- the page's banner as the browser shows it in a box of the card's strip: an <img> of the SVG, filling 1200 by 300 and cut to the middle (object-fit: cover)
const BANNER = async ({ svg }) => {
  const img = new Image(); img.style.cssText = 'display:block;width:1200px;height:300px;object-fit:cover'; img.src = 'data:image/svg+xml;base64,' + svg; document.body.appendChild(img); await img.decode();
  // draw the element as it is laid out: the same box on a canvas, cut as object-fit: cover cuts
  const c = document.createElement('canvas'); c.width = 1200; c.height = 300; const g = c.getContext('2d', { willReadFrequently: true });
  const k = Math.max(1200 / img.naturalWidth, 300 / img.naturalHeight), sw = 1200 / k, sh = 300 / k;
  g.drawImage(img, (img.naturalWidth - sw) / 2, (img.naturalHeight - sh) / 2, sw, sh, 0, 0, 1200, 300);
  const d = g.getImageData(0, 0, 1200, 300).data; let s = ''; for (let i = 0; i < d.length; i += 8192) s += String.fromCharCode.apply(null, d.subarray(i, i + 8192));
  img.remove();
  return btoa(s);
};
const bytes = (b64) => Buffer.from(b64, 'base64');
const stat = (a, b, n) => { let sum = 0, big = 0, worst = 0; for (let i = 0; i < n; i++) { const d = Math.abs(a(i) - b(i)); sum += d; if (d > 64) big++; if (d > worst) worst = d; } return { mean: sum / n, big: big / n, worst }; };

(async () => {
  const browser = await chromium.launch({ channel: 'chromium', headless: true });
  try {
    const ctx = await browser.newContext({ viewport: { width: 1300, height: 700 }, deviceScaleFactor: 1 });
    const pg = await ctx.newPage();
    await pg.setContent('<!doctype html><html><body style="margin:0"></body></html>');
    const errs = []; pg.on('pageerror', (e) => errs.push(String(e)));

    // ================================================================================================================
    // 1. The browser reads the host's PNGs to exactly the host's own pixels
    // ================================================================================================================
    const ri = richInput();
    const mk = (payload, badges, did) => { const b = M.build({ did: did || 'did:keo:previewtest', seq: 1, time: '2026-12-23T10:00:00.000Z', profile: { payload, visibility: Object.fromEntries(Object.keys(payload).map((k) => [k, 'anyone'])) }, badges: badges || [] }), man = M.check(b.manifest), pi = man.items.find((i) => i.kind === 'picture'), bn = man.items.find((i) => i.kind === 'banner'); return { man, avatar: pi ? Buffer.from(b.pieces[pi.hash]) : null, banner: bn ? Buffer.from(b.pieces[bn.hash]) : null }; };
    const noise = (w, h, sigma) => { let s = 12345; const rnd = () => { s = (s * 1664525 + 1013904223) >>> 0; return s / 4294967296; }, g = () => { let a = 0; for (let i = 0; i < 6; i++) a += rnd(); return (a - 3) * 1.4; }; const b = Buffer.alloc(w * h * 3); for (let y = 0; y < h; y++) for (let x = 0; x < w; x++) { const base = [120 + 80 * Math.sin(x / 90 + y / 70), 130 + 70 * Math.sin(x / 60 - y / 40), 110 + 90 * Math.cos(x / 130 + y / 30)]; for (let c = 0; c < 3; c++) b[(y * w + x) * 3 + c] = Math.max(0, Math.min(255, Math.round(base[c] + g() * sigma))); } return codec.pngEncode(w, h, b); };
    const rich = mk(ri.payload, ri.badges), grainy = mk({ displayName: 'Photo', bio: 'grain', avatarUrl: dataUrl('image/png', noise(160, 160, 1)), bannerUrl: dataUrl('image/png', noise(1240, 168, 1)) });
    const cards = {
      'a full page (picture, banner, badges)': pv.compose({ name: 'bell', host: 'keo.example', did: 'did:keo:previewtest', manifest: rich.man, avatar: rich.avatar, banner: rich.banner }),
      'a grainy photograph, drawn with fewer levels': pv.compose({ name: 'photo', host: 'keo.example', did: 'did:keo:photo', manifest: grainy.man, avatar: grainy.avatar, banner: grainy.banner }),
      'a name with nothing (lines and a blockie)': pv.compose({ name: 'quiet', host: 'keo.example', did: 'did:keo:quiet', manifest: null, avatar: null, banner: null })
    };
    const names = Object.keys(cards), got = await pg.evaluate(DECODE, { pngs: names.map((n) => cards[n].png.toString('base64')) });
    // which row filters each card really uses (so that "every filter in play" is a fact about these files and not a hope)
    const filtersOf = (png) => { let o = 8; const idat = []; while (o < png.length) { const len = png.readUInt32BE(o), t = png.toString('latin1', o + 4, o + 8); if (t === 'IDAT') idat.push(png.subarray(o + 8, o + 8 + len)); o += 12 + len; } const raw = require('zlib').inflateSync(Buffer.concat(idat)), stride = 1200 * 3 + 1, used = new Set(); for (let y = 0; y < 630; y++) used.add(raw[y * stride]); return [...used].sort().join(''); };
    for (let i = 0; i < names.length; i++) {
      const png = cards[names[i]].png, mine = codec.pngDecode(png), theirs = bytes(got[i].px);
      let diff = 0; for (let k = 0; k < mine.rgba.length; k++) if (mine.rgba[k] !== theirs[k]) diff++;
      ok('the browser reads ' + names[i] + ' to the very pixels the host\'s own reader gives (' + got[i].w + ' by ' + got[i].h + ', all ' + mine.rgba.length / 4 + ' of them), the row filters in use being ' + filtersOf(png).split('').join(' '), got[i].w === 1200 && got[i].h === 630 && diff === 0, diff + ' values differ');
    }
    const used = new Set(names.flatMap((n) => filtersOf(cards[n].png).split('')));
    ok('...across the three cards the rows use the sub, up and paeth filters (1, 2 and 4: paeth is the one that was once written with the wrong number and garbled a picture) and never "average" (3), which the writer does not make', used.has('1') && used.has('2') && used.has('4') && !used.has('3') && [...used].every((f) => '0124'.includes(f)), [...used].sort().join(' '));

    // ================================================================================================================
    // 2. Outlines: the host's coverage of a path is the browser's fill of it
    // ================================================================================================================
    const items = [], meta = [];
    const add = (label, w, h, paths) => { items.push({ w, h, paths }); meta.push(label); };
    for (const [k, d] of Object.entries(page.ICON)) for (const px of [20, 64]) add('icon ' + k + ' at ' + px, px + 2, px + 2, [{ d, sx: px / 24, sy: px / 24, tx: 0, ty: 0 }]);
    // arcs of every kind (large, small, both sweeps, a turned ellipse, radii too small, a closed shape of two arcs, a relative arc)
    const arcs = ['M10 50A40 40 0 1 1 90 50A40 40 0 1 1 10 50Z', 'M10 50A40 25 30 1 1 90 60Z', 'M10 50A40 25 30 0 1 90 60L10 90Z', 'M10 50A40 25 30 1 0 90 60L10 90Z', 'M10 50A40 25 30 0 0 90 60L10 90Z', 'M10 90A5 5 0 0 1 90 90L50 10Z', 'M20 20a30 20 -20 1 1 60 10l-30 50z', 'M30 30A30 30 0 0 1 70 30 30 30 0 0 1 70 70 30 30 0 0 1 30 70 30 30 0 0 1 30 30Z'];
    arcs.forEach((d, i) => add('arc ' + i, 102, 102, [{ d, sx: 1, sy: 1, tx: 0, ty: 0 }]));
    // curves of the other kinds (quadratic, smooth quadratic, cubic, smooth cubic, horizontal and vertical lines)
    ['M10 80Q50 0 90 80T170 80', 'M10 80C10 10 60 10 60 80S110 150 110 80', 'M5 5H95V95H5Z', 'M5 5h90v90h-90z M30 30h40v40h-40z'].forEach((d, i) => add('curve ' + i, 180, 100, [{ d, sx: 1, sy: 1, tx: 0, ty: 0 }]));
    // every letter of the font that a name or a line of words can hold, at the two sizes the card uses, bold and regular
    const chars = Array.from(new Set(Array.from('Bell Ada Lovelace abcdefghijklmnopqrstuvwxyz ABCDEFGHIJKLMNOPQRSTUVWXYZ 0123456789 @&%$#()[]{}<>/\\|*+=~^_-.,;:!?\'"“”’–—…·éèñçÅøß€™')));
    for (const bold of [true, false]) for (const size of [28, 54]) {
      const f = font[bold ? 'w700' : 'w400'], s = size / font.upm;
      for (const ch of chars) { const gl = f[ch.codePointAt(0)]; if (!gl || !gl[1]) continue; add('glyph ' + ch + (bold ? ' bold ' : ' ') + size, Math.ceil(size * 1.4), Math.ceil(size * 1.4), [{ d: gl[1], sx: s, sy: -s, tx: 4, ty: size * 1.05 }]); }
    }
    const filled = await pg.evaluate(FILL, { items });
    const bad = []; let sumMean = 0, worstMean = 0, worstBig = 0, worstName = '';
    items.forEach((it, i) => {
      const p = it.paths[0], cov = pv.coverage(it.w, it.h, pv.flatten(pv.parsePath(p.d), p.sx, p.sy, p.tx, p.ty)), theirs = bytes(filled[i]);
      const s = stat((k) => Math.round(cov[k] * 255), (k) => theirs[k], it.w * it.h);
      sumMean += s.mean; if (s.mean > worstMean) { worstMean = s.mean; worstName = meta[i]; } if (s.big > worstBig) worstBig = s.big;
      if (s.mean > 4 || s.big > 0.01) bad.push(meta[i] + ' mean ' + s.mean.toFixed(2) + ' big ' + (s.big * 100).toFixed(1) + '%');
    });
    console.log('     ' + items.length + ' outlines: mean difference ' + (sumMean / items.length).toFixed(3) + ' of 255 (worst ' + worstMean.toFixed(3) + ', ' + worstName + '), most pixels differing by over 64 in one outline ' + (worstBig * 100).toFixed(2) + '%');
    ok(items.length + ' outlines (every icon of the page at two sizes, ' + arcs.length + ' arcs, four kinds of curve, every letter of the font at two sizes in two weights) fill the pixels the browser fills from the same path text: mean difference at most 4 of 255 in each, and under 1% of pixels in any differing by over 64', bad.length === 0, bad.slice(0, 6).join('; '));
    ok('...and the average over all of them is under 0.6 of 255 (0.34 measured here) (the differences are edge anti-aliasing and nothing else)', sumMean / items.length < 0.6, (sumMean / items.length).toFixed(3));

    // ================================================================================================================
    // 3. Text: a line drawn by the host is the line the browser draws from the same outlines and advances
    // ================================================================================================================
    const lines = [['Bell', 54, true], ['Ada Lovelace', 54, true], ['bell@staging.tinylil.world \u00b7 she/her', 28, false], ['artist makes small loud things, \u201cquoted\u201d \u2013 and \u2026', 28, false], ['72  BART  Orange Line  +3', 19, true]];
    const textItems = lines.map(([text, size, bold]) => {
      const f = font[bold ? 'w700' : 'w400'], s = size / font.upm, w = Math.ceil(pv.measure(text, size, bold)) + 12, h = Math.ceil(size * 1.5), paths = []; let pen = 6;
      for (const ch of text) { const g = f[ch.codePointAt(0)]; if (!g) continue; if (g[1]) paths.push({ d: g[1], sx: s, sy: -s, tx: pen, ty: size * 1.1 }); pen += g[0] * s; }
      return { w, h, paths };
    });
    const theirText = await pg.evaluate(FILL, { items: textItems });
    let textBad = '', tMean = 0;
    lines.forEach(([text, size, bold], i) => {
      const it = textItems[i], cv = pv.newCanvas(it.w, it.h, [255, 255, 255]); pv.drawText(cv, text, 6, size * 1.1, size, bold, [0, 0, 0], 1);
      const rgb = pv.toRgb(cv), theirs = bytes(theirText[i]), s = stat((k) => 255 - rgb[k * 3], (k) => theirs[k], it.w * it.h);
      tMean += s.mean; if (s.mean > 1.5 || s.big > 0.01) textBad += JSON.stringify(text.slice(0, 16)) + ' mean ' + s.mean.toFixed(2) + ' big ' + (s.big * 100).toFixed(2) + '%; ';
    });
    console.log('     ' + lines.length + ' lines of text: mean difference ' + (tMean / lines.length).toFixed(3) + ' of 255');
    ok(lines.length + ' lines of text (two sizes of name, a bio line with quotes, dashes and an ellipsis, the badge size) are what the browser draws from the same outlines and advances: mean difference at most 1.5 of 255 and under 1% of pixels differing by over 64', textBad === '', textBad);

    // ================================================================================================================
    // 4. The page's own lines: the host's banner for a name with none is the page's SVG banner as the browser shows it in the card's box
    // ================================================================================================================
    let lineBad = '', lMean = 0, lN = 0;
    for (const did of ['did:keo:quiet', 'did:keo:abc', 'did:keo:z6Mk3QqRr', 'bell']) {
      const card = pv.compose({ name: 'x', host: 'keo.example', did, manifest: null, avatar: null, banner: null }), mine = codec.pngDecode(card.png);
      const svg = Buffer.from(page.bannerSvg(did)).toString('base64'), theirs = bytes(await pg.evaluate(BANNER, { svg }));
      // the strip except the round picture's box (and the ring that stands over it)
      let sum = 0, big = 0, n = 0;
      for (let y = 0; y < 300; y++) for (let x = 0; x < 1200; x++) {
        if (x >= 40 && x < 290 && y >= 170) continue;
        const a = (y * 1200 + x) * 4; let d = 0; for (let c = 0; c < 3; c++) d += Math.abs(mine.rgba[a + c] - theirs[a + c]);
        d /= 3; sum += d; if (d > 64) big++; n++;
      }
      lMean += sum / n; lN++;
      if (sum / n > 1.6 || big / n > 0.005) lineBad += did + ' mean ' + (sum / n).toFixed(2) + ' big ' + (100 * big / n).toFixed(2) + '%; ';
      console.log('     lines of ' + did + ': mean difference ' + (sum / n).toFixed(3) + ' of 255, ' + (100 * big / n).toFixed(2) + '% of pixels over 64');
    }
    ok('the banner the host draws for a name with none, for four seeds, is the page\'s own banner as the browser shows it in a 1200 by 300 box: mean difference at most 1.6 of 255 (0.84 to 0.96 measured, and a ground colour that is one level off in two channels alone adds 2.7) and under 0.5% of pixels differing by over 64 (every line is where the page puts it, on the page\'s own ground)', lineBad === '', lineBad);
    // and a control, so that the comparison could fail: another seed's lines are far from these
    { const card = pv.compose({ name: 'x', host: 'keo.example', did: 'did:keo:quiet', manifest: null, avatar: null, banner: null }), mine = codec.pngDecode(card.png);
      const other = bytes(await pg.evaluate(BANNER, { svg: Buffer.from(page.bannerSvg('did:keo:another')).toString('base64') }));
      let sum = 0, n = 0; for (let y = 0; y < 300; y++) for (let x = 0; x < 1200; x++) { if (x >= 40 && x < 290 && y >= 170) continue; const a = (y * 1200 + x) * 4; sum += (Math.abs(mine.rgba[a] - other[a]) + Math.abs(mine.rgba[a + 1] - other[a + 1]) + Math.abs(mine.rgba[a + 2] - other[a + 2])) / 3; n++; }
      ok('...control: the lines of another seed are measurably different (mean difference over 6 of 255, against the few tenths above)', sum / n > 6, (sum / n).toFixed(2)); }

    // ================================================================================================================
    // 5. Shapes: a disc and a rounded rectangle, at fractional places, are where the browser fills them
    // ================================================================================================================
    // The host's edge is one pixel of softness by the distance of the pixel's centre, not the exact share the letters get, so each edge pixel differs by about 19 of 255 on average
    // (measured here: 3 to 22, worst pixel 76). What would be a fault is a shape that is bigger or smaller: so the area is compared, as a shift of the edge in pixels (the signed
    // difference of the covered areas over the length of the edge). Measured here: 0.0005 to 0.098 pixel, the host's shapes being a little the larger; an edge eaten by 0.2 pixel
    // (the softness drawn from 0.3 instead of 0.5) is about -0.12 and an edge grown by 0.2 is above 0.25.
    const shapes = [
      { kind: 'disc', w: 62, h: 62, cx: 30.3, cy: 30.3, r: 24 }, { kind: 'disc', w: 224, h: 224, cx: 110.5, cy: 112.2, r: 100 }, { kind: 'disc', w: 42, h: 42, cx: 20.2, cy: 20.7, r: 11 }, { kind: 'disc', w: 230, h: 230, cx: 115, cy: 115, r: 108 },
      { kind: 'rr', w: 210, h: 60, x: 3.3, y: 3.7, bw: 200.4, bh: 48, r: 24 }, { kind: 'rr', w: 170, h: 60, x: 3.5, y: 3.5, bw: 150, bh: 48, r: 12 }, { kind: 'rr', w: 120, h: 60, x: 10.25, y: 5.6, bw: 100.7, bh: 48, r: 16.5 }, { kind: 'rr', w: 100, h: 60, x: 3, y: 3, bw: 48, bh: 48, r: 24 }
    ];
    const theirShapes = await pg.evaluate(SHAPES, { items: shapes });
    let shapeBad = '', shiftSum = 0, worstEdge = 0;
    shapes.forEach((it, i) => {
      const cv = pv.newCanvas(it.w, it.h, [255, 255, 255]);
      if (it.kind === 'disc') pv.disc(cv, it.cx, it.cy, it.r, [0, 0, 0], 1); else pv.roundRect(cv, it.x, it.y, it.bw, it.bh, it.r, [0, 0, 0], 1);
      const theirs = bytes(theirShapes[i]); let signed = 0, edgeSum = 0, edgeN = 0;
      for (let k = 0; k < it.w * it.h; k++) { const m = 255 - Math.round(cv.d[k * 3]), t = theirs[k]; signed += m - t; if ((m > 0 && m < 255) || (t > 0 && t < 255)) { edgeSum += Math.abs(m - t); edgeN++; } }
      const edge = it.kind === 'disc' ? 2 * Math.PI * it.r : 2 * (it.bw + it.bh) - (8 - 2 * Math.PI) * it.r, shift = signed / 255 / edge, edgeMean = edgeSum / edgeN;
      shiftSum += shift; if (edgeMean > worstEdge) worstEdge = edgeMean;
      if (shift < -0.03 || shift > 0.13 || edgeMean > 30) shapeBad += it.kind + ' ' + i + ': edge moved ' + shift.toFixed(3) + ' px, mean edge pixel off by ' + edgeMean.toFixed(1) + '; ';
    });
    console.log('     ' + shapes.length + ' shapes: edge moved by ' + (shiftSum / shapes.length).toFixed(3) + ' pixel on average, the worst mean difference on an edge pixel ' + worstEdge.toFixed(1) + ' of 255');
    ok(shapes.length + ' shapes (four discs and four rounded rectangles, at fractional places, the sizes of the round picture, a crest and a badge) lie where the browser fills them: each edge within -0.03 to +0.13 pixel of the browser\'s and a mean difference of at most 30 of 255 on its edge pixels', shapeBad === '', shapeBad);
    ok('...and the host\'s edge is on average between 0 and 0.1 pixel out, not a shape eaten or grown by a fraction of a pixel', shiftSum / shapes.length > 0 && shiftSum / shapes.length < 0.1, (shiftSum / shapes.length).toFixed(3));

    ok('the browser raised no error in any of this', errs.length === 0, errs.join('; '));
    await ctx.close();
  } finally { await browser.close(); }
  done('previewimage-browser (headless, one machine)');
})().catch((e) => { console.error('FAIL crashed: ' + (e && e.stack || e)); process.exit(1); });
