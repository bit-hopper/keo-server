'use strict';
// The visitor page in a real browser (headless), against a real host on a loopback port: it loads with and without scripts, asks only this host for anything,
// draws its pictures, fits at three widths, runs nothing a person typed, and its text is readable. Needs a copy of playwright-core:
//   KEO_PLAYWRIGHT_DIR=<folder that holds node_modules/playwright-core> node tests/page-browser.test.js
// Without it the file says so and counts nothing (the whole suite stays runnable on a machine with no browser).
const fs = require('fs'), os = require('os'), path = require('path');
const { ok, done } = require('./helpers/check.js');
const { kit, richInput } = require('./helpers/pagekit.js');

const dir = process.env.KEO_PLAYWRIGHT_DIR;
if (!dir) { console.log('page-browser: not run (set KEO_PLAYWRIGHT_DIR to a folder holding node_modules/playwright-core): 0 checks passed'); process.exit(0); }
const { chromium } = require(path.join(dir, 'node_modules', 'playwright-core'));

// WCAG contrast of the text colour against the nearest opaque ancestor background, measured in the page.
const CONTRAST = `(sel) => {
  const lum = (c) => { const v = c.map((x) => { x /= 255; return x <= 0.03928 ? x / 12.92 : Math.pow((x + 0.055) / 1.055, 2.4); }); return 0.2126 * v[0] + 0.7152 * v[1] + 0.0722 * v[2]; };
  const rgb = (s) => { const m = /rgba?\\(([^)]+)\\)/.exec(s); if (!m) return null; const p = m[1].split(',').map(Number); return { c: p.slice(0, 3), a: p.length > 3 ? p[3] : 1 }; };
  const out = [];
  document.querySelectorAll(sel).forEach((el) => {
    const t = rgb(getComputedStyle(el).color); let bg = null;
    for (let n = el; n && !bg; n = n.parentElement) { const b = rgb(getComputedStyle(n).backgroundColor); if (b && b.a === 1) bg = b; }
    if (!t || !bg) { out.push({ text: el.textContent.slice(0, 30), ratio: 0 }); return; }
    const a = lum(t.c), b = lum(bg.c); out.push({ text: el.textContent.slice(0, 30), ratio: (Math.max(a, b) + 0.05) / (Math.min(a, b) + 0.05) });
  });
  return out;
}`;

(async () => {
  const work = fs.mkdtempSync(path.join(os.tmpdir(), 'keo-pagebr-'));
  const K = await kit(work);
  const { call, claim, person, publishPage } = K;
  const bell = await person(), evil = await person(), blank = await person();
  let r = await claim(bell, 'bell'); ok('bell holds a name', r.status === 200, r.text);
  r = await claim(evil, 'evil'); ok('evil holds a name', r.status === 200, r.text);
  r = await claim(blank, 'blank'); ok('blank holds a name', r.status === 200, r.text);
  r = await publishPage(bell, 'bell', richInput()); ok('bell publishes a full page', r.status === 200 && r.json.live === true, r.text);
  r = await publishPage(evil, 'evil', { seq: 1, payload: {
    displayName: '"><svg onload="window.__ran=1;alert(1)">', bio: '<script>window.__ran=1;alert(1)</script><img src=x onerror="window.__ran=1">',
    links: [{ label: '<b>x</b>', url: 'https://e.example/?a=1&b="2"' }] },
    visibility: { displayName: 'anyone', bio: 'anyone', links: 'anyone' } });
  ok('evil publishes hostile words', r.status === 200 && r.json.live === true, r.text);

  const origin = new URL(K.H.url).origin;
  const browser = await chromium.launch({ channel: 'chromium', headless: true });
  try {
    // ---- the full page at three widths, scripts on and off
    for (const js of [true, false]) {
      for (const [w, h] of [[1280, 860], [800, 800], [390, 800]]) {
        const ctx = await browser.newContext({ viewport: { width: w, height: h }, javaScriptEnabled: js });
        const page = await ctx.newPage();
        const reqs = [], errs = [], dialogs = [];
        page.on('request', (q) => reqs.push(q.url())); page.on('pageerror', (e) => errs.push(String(e))); page.on('console', (m) => { if (m.type() === 'error') errs.push(m.text()); });
        page.on('dialog', (d) => { dialogs.push(d.message()); d.dismiss(); });
        const tag = (js ? 'js on' : 'js off') + ', ' + w + ' wide: ';
        const resp = await page.goto(K.H.url + '/@bell', { waitUntil: 'load' });
        ok(tag + 'the page loads', resp.status() === 200);
        ok(tag + 'every request is to this host', reqs.length > 0 && reqs.every((u) => u.startsWith(origin + '/')), reqs.filter((u) => !u.startsWith(origin + '/')).join(', '));
        ok(tag + 'no page error, no console error, no dialog', errs.length === 0 && dialogs.length === 0, errs.concat(dialogs).join('; '));
        const m = await page.evaluate(() => {
          const imgs = [...document.images].map((i) => ({ src: i.getAttribute('src'), w: i.naturalWidth, complete: i.complete }));
          const r = (s) => { const e = document.querySelector(s); if (!e) return null; const b = e.getBoundingClientRect(); return { x: b.x, y: b.y, w: b.width, h: b.height, r: b.right, b: b.bottom }; };
          const over = (a, b) => a && b && a.x < b.r && b.x < a.r && a.y < b.b && b.y < a.b;
          return { imgs, scroll: document.documentElement.scrollWidth, inner: window.innerWidth, h1: r('h1'), avatar: r('.avatar'), sub: r('.sub'), bio: r('.bio'), body: r('.body'), badges: document.querySelectorAll('.badges .b').length, chips: document.querySelectorAll('.chip').length, spot: !!document.querySelector('.panel'), h1Text: document.querySelector('h1').textContent,
            hero: r('.hero'), over: { h1avatar: over(r('h1'), r('.avatar')), subavatar: over(r('.sub'), r('.avatar')), bioavatar: over(r('.bio'), r('.avatar')) } };
        });
        ok(tag + 'all pictures decoded (the banner and the avatar are her own, the sizes are real)', m.imgs.length === 2 && m.imgs.every((i) => i.complete && i.w > 0), JSON.stringify(m.imgs));
        ok(tag + 'no sideways scroll', m.scroll <= m.inner, m.scroll + ' > ' + m.inner);
        ok(tag + 'her name, the line and the bio sit clear of the avatar', !m.over.h1avatar && !m.over.subavatar && !m.over.bioavatar, JSON.stringify(m.over));
        ok(tag + 'her name, seven badges, her chips and the Spotlights panel are all there', m.h1Text === 'Bell' && m.badges === 7 && m.chips >= 6 && m.spot, JSON.stringify({ h: m.h1Text, b: m.badges, c: m.chips, s: m.spot }));
        if (js) {
          const noScript = await page.evaluate(() => document.querySelectorAll('script').length);
          ok(tag + 'the page holds no script element', noScript === 0);
        }
        if (w === 1280 && js) await page.screenshot({ path: path.join(work, 'bell-1280.png'), fullPage: true });
        if (w === 390 && js) await page.screenshot({ path: path.join(work, 'bell-390.png'), fullPage: true });
        await ctx.close();
      }
    }

    // ---- the drawn defaults and the empty page
    for (const [n, text] of [['blank', /Nothing is published here yet/]]) {
      const ctx = await browser.newContext({ viewport: { width: 1280, height: 860 } });
      const page = await ctx.newPage(); const reqs = [];
      page.on('request', (q) => reqs.push(q.url()));
      await page.goto(K.H.url + '/@' + n, { waitUntil: 'load' });
      const m = await page.evaluate(() => ({ imgs: [...document.images].map((i) => ({ src: i.getAttribute('src'), w: i.naturalWidth })), text: document.body.innerText, svg: document.querySelectorAll('.avatar svg').length, scroll: document.documentElement.scrollWidth, inner: window.innerWidth }));
      ok(n + ': the drawn banner decodes (a picture drawn by the host, not a broken image)', m.imgs.length === 1 && /\/banner\.svg$/.test(m.imgs[0].src) && m.imgs[0].w > 0, JSON.stringify(m.imgs));
      ok(n + ': the blockie is drawn inline and the page says nothing is published', m.svg === 1 && text.test(m.text) && m.scroll <= m.inner);
      ok(n + ': only this host is asked', reqs.every((u) => u.startsWith(origin + '/')));
      await page.screenshot({ path: path.join(work, n + '-1280.png') });
      await ctx.close();
    }

    // ---- the same page by the name.host form (the Host header is mapped to the loopback port by the browser)
    { const host = K.H.host;
      const ctx = await browser.newContext({ viewport: { width: 1280, height: 860 } });
      const page = await ctx.newPage(); const bad = [];
      page.on('request', (q) => { if (new URL(q.url()).host !== 'bell.' + host) bad.push(q.url()); });
      // the browser itself sends any *.localhost name to this machine, so the real Host header reaches the real host
      const resp = await page.goto('http://bell.' + host + '/', { waitUntil: 'load' }).catch((e) => ({ status: () => 'error: ' + e.message }));
      const imgs = resp.status() === 200 ? await page.evaluate(() => [...document.images].map((i) => ({ src: i.getAttribute('src'), w: i.naturalWidth }))) : [];
      ok('bell.<host>: the page loads and its pictures are asked for at the root, not under /@bell, and decode', resp.status() === 200 && imgs.length === 2 && imgs.every((i) => i.src.startsWith('/pieces/') && i.w > 0), String(resp.status()) + ' ' + JSON.stringify(imgs));
      ok('bell.<host>: nothing was asked of any other host', bad.length === 0, bad.join(', '));
      await ctx.close(); }

    // ---- hostile words: nothing runs
    { const ctx = await browser.newContext({ viewport: { width: 1280, height: 860 } });
      const page = await ctx.newPage(); const dialogs = [], errs = [];
      page.on('dialog', (d) => { dialogs.push(d.message()); d.dismiss(); }); page.on('pageerror', (e) => errs.push(String(e)));
      await page.goto(K.H.url + '/@evil', { waitUntil: 'load' });
      await page.waitForTimeout(500);
      const m = await page.evaluate(() => ({ ran: window.__ran === undefined ? null : window.__ran, h1: document.querySelector('h1').textContent, bio: document.querySelector('.bio') && document.querySelector('.bio').textContent, links: [...document.querySelectorAll('a.chip')].map((a) => a.getAttribute('href')), scripts: document.querySelectorAll('script').length, svgs: document.querySelectorAll('svg[onload]').length, imgs: document.querySelectorAll('img[onerror]').length }));
      ok('hostile: no script ran, no dialog came up', m.ran === null && dialogs.length === 0 && errs.length === 0, JSON.stringify({ ran: m.ran, dialogs, errs }));
      ok('hostile: the words are shown as text and the page has no script, no onload and no onerror', m.h1.indexOf('<svg onload') > 0 && /<script>/.test(m.bio) && m.scripts === 0 && m.svgs === 0 && m.imgs === 0, JSON.stringify(m));
      ok('hostile: the web link is kept as written', m.links.length === 1 && m.links[0] === 'https://e.example/?a=1&b="2"', JSON.stringify(m.links));
      await ctx.close(); }

    // ---- the preview picture: the round picture in the card the host draws for a name that published none is the blockie the page draws itself, as this browser sees the two
    // (the card is 1200 by 630; its round picture is 200 across with its middle at 164, 298). The page's own policy does not allow a picture from a data: address, so both are
    // loaded on a blank page of this browser from what the test fetched. The cells that lie well inside the circle are compared at their middles.
    { const html = await (await fetch(K.H.url + '/@blank')).text();
      const svgText = /<div class="avatar">(<svg[\s\S]*?<\/svg>)<\/div>/.exec(html)[1].replace('<svg ', '<svg width="200" height="200" ');
      const pngB64 = Buffer.from(await (await fetch(K.H.url + '/@blank/preview.png')).arrayBuffer()).toString('base64');
      const ctx = await browser.newContext({ viewport: { width: 800, height: 600 } });
      const page = await ctx.newPage();
      const m = await page.evaluate(async (arg) => {
        const load = (src) => new Promise((res, rej) => { const i = new Image(); i.onload = () => res(i); i.onerror = () => rej(new Error('did not load')); i.src = src; });
        const sv = await load('data:image/svg+xml;charset=utf-8,' + encodeURIComponent(arg.svgText)), pn = await load('data:image/png;base64,' + arg.pngB64);
        const A = document.createElement('canvas'); A.width = 200; A.height = 200; const ga = A.getContext('2d'); ga.drawImage(sv, 0, 0, 200, 200);
        const B = document.createElement('canvas'); B.width = pn.naturalWidth; B.height = pn.naturalHeight; const gb = B.getContext('2d'); gb.drawImage(pn, 0, 0);
        let worst = 0, n = 0;
        for (let cy = 0; cy < 8; cy++) for (let cx = 0; cx < 8; cx++) {
          const u = (cx + 0.5) * 25, v = (cy + 0.5) * 25;
          if (Math.hypot(u - 100, v - 100) > 100 - 12) continue;
          const p = ga.getImageData(u, v, 1, 1).data, q = gb.getImageData(64 + u, 198 + v, 1, 1).data;
          for (let k = 0; k < 3; k++) worst = Math.max(worst, Math.abs(p[k] - q[k])); n++;
        }
        return { worst, n, w: pn.naturalWidth, h: pn.naturalHeight };
      }, { svgText, pngB64 }).catch((e) => ({ error: String(e) }));
      ok('the preview PNG decodes in a browser as 1200 by 630, and the cells of its round picture that lie inside the circle (' + (m && m.n) + ' of the 64) have the colour of the same cells of the blockie the page draws itself, within 2 of 255 in each channel', !m.error && m.w === 1200 && m.h === 630 && m.n >= 28 && m.worst <= 2, JSON.stringify(m));
      await ctx.close(); }

    // ---- readable: every kind of text against what it sits on
    { const ctx = await browser.newContext({ viewport: { width: 1280, height: 860 } });
      const page = await ctx.newPage(); await page.goto(K.H.url + '/@bell', { waitUntil: 'load' });
      const rows = await page.evaluate(`(${CONTRAST})('h1, .sub, .bio, .chip, .chip span, .lab, .panel h2, .panel li span:last-child, .foot, .foot a, .foot code, .b')`);
      const low = rows.filter((x) => x.ratio < 4.5);
      ok('contrast: ' + rows.length + ' text elements measured, each at least 4.5 to 1 against the colour under it' + (low.length ? ' (failing: ' + low.map((x) => x.text + ' ' + x.ratio.toFixed(2)).join('; ') + ')' : ''), rows.length > 20 && low.length === 0);
      await ctx.close(); }
  } finally { await browser.close(); K.close(); }
  console.log('screenshots (looked at by nobody unless you open them): ' + work);
  done('page-browser (headless, one machine)');
})().catch((e) => { console.error('FAIL crashed: ' + (e && e.stack || e)); process.exit(1); });
