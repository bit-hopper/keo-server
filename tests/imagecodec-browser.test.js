'use strict';
// The picture reader of lib/imagecodec.js against a real browser's own: the browser draws test pictures and saves them as JPEG (the kind the profile window's
// cropper makes) and as PNG, decodes what it saved, and hands over both the bytes and its own pixels; the host's reader must give pixels that agree. Needs a copy of
// playwright-core: KEO_PLAYWRIGHT_DIR=<folder that holds node_modules/playwright-core> node tests/imagecodec-browser.test.js
// Without it the file says so and counts nothing.
// What "agree" means for a JPEG: the browser's decoder and this one round differently and upsample the colour planes differently, so the pictures are
// compared by their mean difference, by the largest single difference and by how many values differ by more than 12 levels; measured on this machine across the cases
// below: mean at most 0.29, largest difference 3, none over 12 (printed when ALL_STATS=1). The limits below leave room for another browser version, not for a fault.
const path = require('path');
const { ok, done } = require('./helpers/check.js');
const dir = process.env.KEO_PLAYWRIGHT_DIR;
if (!dir) { console.log('imagecodec-browser: not run (set KEO_PLAYWRIGHT_DIR to a folder holding node_modules/playwright-core): 0 checks passed'); process.exit(0); }
const { chromium } = require(path.join(dir, 'node_modules', 'playwright-core'));
const codec = require('../lib/imagecodec.js');

// Runs in the page (sent as source text, so it may use nothing from this file): draws a test picture (smooth colour, hard coloured edges, text, a fine pattern) and returns what the browser makes of it.
const MAKE = async ({ w, h, q, kind, seed }) => {
  const c = document.createElement('canvas'); c.width = w; c.height = h;
  const g = c.getContext('2d');
  const gr = g.createLinearGradient(0, 0, w, h); gr.addColorStop(0, 'hsl(' + (seed * 47 % 360) + ',70%,45%)'); gr.addColorStop(0.5, 'hsl(' + (seed * 47 % 360 + 90) + ',60%,60%)'); gr.addColorStop(1, '#888');
  g.fillStyle = gr; g.fillRect(0, 0, w, h);
  g.fillStyle = '#e02020'; g.fillRect(w * 0.1, h * 0.1, w * 0.3, h * 0.3);
  g.fillStyle = '#1040e0'; g.fillRect(w * 0.5, h * 0.5, w * 0.35, h * 0.35);
  g.fillStyle = '#fff'; g.beginPath(); g.arc(w * 0.7, h * 0.3, Math.min(w, h) * 0.18, 0, 7); g.fill();
  g.fillStyle = '#101010'; g.font = 'bold ' + Math.max(8, Math.round(h * 0.25)) + 'px sans-serif'; g.fillText('Aa 12', w * 0.08, h * 0.9);
  g.strokeStyle = 'rgba(0,0,0,.5)'; for (let i = 0; i < w; i += 3) { g.beginPath(); g.moveTo(i, h * 0.45); g.lineTo(i + 1, h * 0.55); g.stroke(); }
  const url = c.toDataURL(kind === 'png' ? 'image/png' : 'image/jpeg', q);
  const img = new Image(); img.src = url; await img.decode();
  const d = document.createElement('canvas'); d.width = img.naturalWidth; d.height = img.naturalHeight;
  const dg = d.getContext('2d', { willReadFrequently: true }); dg.drawImage(img, 0, 0);
  const px = dg.getImageData(0, 0, d.width, d.height).data;
  let bin = ''; for (let i = 0; i < px.length; i += 8192) bin += String.fromCharCode.apply(null, px.subarray(i, i + 8192));
  return { url: url.split(',')[1], px: btoa(bin), w: d.width, h: d.height };
};

// the sampling factors a JPEG's frame header names, as text such as '22,11,11' (2 by 2 for the brightness plane and 1 by 1 for the two colour planes: halved colour)
function sampling(b) {
  let o = 2;
  while (o + 4 < b.length) {
    if (b[o] !== 0xff) { o++; continue; }
    const m = b[o + 1];
    if (m === 0xc0 || m === 0xc1) { const n = b[o + 9], f = []; for (let i = 0; i < n; i++) f.push(b[o + 11 + i * 3].toString(16)); return f.join(','); }
    if (m === 0xd8 || m === 0x01 || m === 0x00 || (m >= 0xd0 && m <= 0xd7)) { o += 2; continue; }
    if (m === 0xff) { o++; continue; }
    o += 2 + b.readUInt16BE(o + 2);
  }
  return '';
}

(async () => {
  const browser = await chromium.launch({ channel: 'chromium', headless: true });
  const p = await (await browser.newContext()).newPage();
  await p.goto('about:blank');
  const cases = [];
  for (const [w, h] of [[300, 300], [834, 160], [97, 61], [16, 16], [5, 3], [1, 1], [200, 33]]) for (const q of [0.5, 0.85, 0.95, 1]) cases.push({ w, h, q, kind: 'jpeg' });
  for (const [w, h] of [[96, 96], [300, 300], [7, 5]]) cases.push({ w, h, q: 1, kind: 'png' });
  let seed = 1;
  const stats = [], seen = {};
  for (const c of cases) {
    const r = await p.evaluate(MAKE, Object.assign({ seed: seed++ }, c));
    const bytes = Buffer.from(r.url, 'base64'), ref = Buffer.from(r.px, 'base64');
    if (c.kind === 'jpeg') { const sf = sampling(bytes); seen[sf] = (seen[sf] || 0) + 1; }
    let img, err = null;
    try { img = c.kind === 'png' ? codec.pngDecode(bytes) : codec.jpegDecode(bytes); } catch (e) { err = e; }
    const name = c.kind + ' ' + c.w + 'x' + c.h + (c.kind === 'jpeg' ? ' q' + c.q : '');
    if (!img) { ok(name + ': read', false, err && err.message); continue; }
    ok(name + ': size', img.w === r.w && img.h === r.h, img.w + 'x' + img.h + ' vs ' + r.w + 'x' + r.h);
    let sum = 0, big = 0, max = 0, n = img.w * img.h;
    for (let i = 0; i < n; i++) for (let k = 0; k < 3; k++) { const d = Math.abs(img.rgba[i * 4 + k] - ref[i * 4 + k]); sum += d; if (d > 12) big++; if (d > max) max = d; }
    const mean = sum / (n * 3), frac = big / (n * 3);
    stats.push([name, mean.toFixed(3), (frac * 100).toFixed(2) + '%', max]);
    if (c.kind === 'png') ok(name + ': every pixel equal to the browser\'s', max === 0, 'max difference ' + max);
    else { ok(name + ': mean difference from the browser under 0.8 of a level', mean < 0.8, mean.toFixed(3)); ok(name + ': no value differs from the browser by more than 10', max <= 10, 'max ' + max); ok(name + ': under 0.5% of values differ by more than 12', frac < 0.005, (frac * 100).toFixed(2) + '%'); }
  }
  ok('the browser\'s test pictures cover both colour layouts (full size colour planes and half size)', !!seen['11,11,11'] && !!seen['22,11,11'], JSON.stringify(seen));
  if (process.env.ALL_STATS) for (const s of stats) console.log('stat', s.join('  '));
  await browser.close();
  done('imagecodec-browser');
})().catch((e) => { console.error(e); process.exit(1); });
