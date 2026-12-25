'use strict';
// "Check it yourself" in a real browser (headless), against a real host on a loopback port: a visitor opens a person's page, follows the link, presses the button and the browser
// checks the signed data here. Run with the page honest and with every way the host's answers could be made wrong on the way (a changed manifest, a changed picture, another
// name's statement, a host that shows another identity for the name, a statement for another host, an older version, a version the host misstates), with hostile words, with
// no cryptography in the browser, with the host failing, with the name.host form, with an identity that has quantum-safe keys, and the page's own policy attacked from inside.
// Needs a copy of playwright-core (and, for the quantum-safe identity, KEO_REPO):
//   KEO_PLAYWRIGHT_DIR=<folder holding node_modules/playwright-core> [KEO_REPO=<extension repository>] [KEO_SHOTS=<folder for screenshots>] node tests/check-browser.test.js
// NOT shown: another browser, a phone, a host over TLS, a real authenticator, what a screen reader says.
const fs = require('fs'), os = require('os'), path = require('path');
const { ok, done } = require('./helpers/check.js');
const { kit, richInput } = require('./helpers/pagekit.js');
const M = require('../vendor/keo-manifest.js');
const kd = require('../vendor/keo-did.js');
const st = require('../lib/statement.js');
const hd = require('../lib/handles.js');
const check = require('../lib/check.js');

const dir = process.env.KEO_PLAYWRIGHT_DIR;
if (!dir) { console.log('check-browser: not run (set KEO_PLAYWRIGHT_DIR to a folder holding node_modules/playwright-core): 0 checks passed'); process.exit(0); }
const { chromium } = require(path.join(dir, 'node_modules', 'playwright-core'));

const CONTRAST = `() => {
  const lum = (c) => { const v = c.map((x) => { x /= 255; return x <= 0.03928 ? x / 12.92 : Math.pow((x + 0.055) / 1.055, 2.4); }); return 0.2126 * v[0] + 0.7152 * v[1] + 0.0722 * v[2]; };
  const rgb = (s) => { const m = /rgba?\\(([^)]+)\\)/.exec(s); if (!m) return null; const p = m[1].split(',').map(Number); return { c: p.slice(0, 3), a: p.length > 3 ? p[3] : 1 }; };
  const out = [];
  document.querySelectorAll('h1,h2,h3,p,li,label,a,button,code,.k,.v,.why,.hint,.files').forEach((el) => {
    if (!el.childNodes.length || ![...el.childNodes].some((n) => n.nodeType === 3 && n.textContent.trim())) return;
    if (el.closest('[hidden]') || el.getBoundingClientRect().width === 0) return;
    const t = rgb(getComputedStyle(el).color); let bg = null;
    for (let n = el; n && !bg; n = n.parentElement) { const b = rgb(getComputedStyle(n).backgroundColor); if (b && b.a === 1) bg = b; }
    if (!bg) bg = { c: [250, 248, 252] };
    if (!t) return;
    const a = lum(t.c), b = lum(bg.c); out.push({ text: el.textContent.trim().slice(0, 30), ratio: (Math.max(a, b) + 0.05) / (Math.min(a, b) + 0.05) });
  });
  return out;
}`;

(async () => {
  const T0 = Date.now();                                          // the host's clock is fixed at its start and moves only when a test moves it, so a statement made here is dated just after it
  const work = fs.mkdtempSync(path.join(os.tmpdir(), 'keo-checkbr-'));
  const shots = process.env.KEO_SHOTS || work;
  fs.mkdirSync(shots, { recursive: true });
  const K = await kit(path.join(work, 'host'));
  const { call, claim, person, publishPage } = K, H = K.H;
  const ORIGIN = H.origin;                                          // http://localhost:<port>: the address the host's statements name
  const bell = await person(), evil = await person(), blank = await person(), other = await person();
  for (const [w, n] of [[bell, 'bell'], [evil, 'evil'], [blank, 'blank'], [other, 'other']]) { const r = await claim(w, n); ok(n + ' holds a name', r.status === 200, r.text); }
  const rich = richInput();
  let r = await publishPage(bell, 'bell', rich); ok('bell publishes a full page', r.status === 200 && r.json.live, r.text);
  const HOSTILE = '"><svg onload="window.__ran=1">xx<script>window.__ran=2</script>';
  r = await publishPage(evil, 'evil', { seq: 1, payload: { displayName: HOSTILE, bio: '<img src=x onerror="window.__ran=3">\n<script>window.__ran=4</script>', links: [{ label: '<b>x</b>', url: 'https://e.example/?a=1&b="2"' }] }, visibility: { displayName: 'anyone', bio: 'anyone', links: 'anyone' } });
  ok('evil publishes hostile words', r.status === 200 && r.json.live, r.text);
  r = await publishPage(other, 'other', { seq: 1, payload: { displayName: 'Other' }, visibility: { displayName: 'anyone' } }); ok('other publishes a name', r.status === 200 && r.json.live, r.text);
  const bellJson = (await call('GET', '/@bell/manifest')).json, evilJson = (await call('GET', '/@evil/manifest')).json, otherRec = (await call('GET', '/.well-known/keo/id/other')).json;
  const manBell = bellJson.statement.msg.hello.manifest, hashPic = manBell.items.find((i) => i.kind === 'picture').hash;

  const browser = await chromium.launch({ channel: 'chromium', headless: true });
  let shotN = 0;
  const STEPS = ['data', 'signature', 'meaning', 'pieces', 'host'];
  // Opens `url`, presses the button, waits for an outcome and reads the whole result back from the page.
  async function visit(url, o) {
    o = o || {};
    const ctx = await browser.newContext({ viewport: { width: o.width || 1280, height: 900 } });
    if (o.init) await ctx.addInitScript(o.init);
    const page = await ctx.newPage();
    const reqs = [], errs = [], dialogs = [];
    page.on('request', (q) => reqs.push(q.url())); page.on('pageerror', (e) => errs.push(String(e))); page.on('dialog', (d) => { dialogs.push(d.message()); d.dismiss(); });
    page.on('console', (m) => { if (m.type() === 'error' && !/favicon|status of 404/.test(m.text() + m.location().url)) errs.push(m.text()); });
    if (o.route) await o.route(page);
    await page.goto(url, { waitUntil: 'load' });
    const before = reqs.slice();
    if (o.known) await page.fill('#keo-known', o.known);
    if (!o.noPress) {
      await page.click('#keo-run');
      await page.waitForFunction(() => { const s = document.getElementById('keo-result').getAttribute('data-state'); return s && s !== 'running'; }, null, { timeout: 60000 });
    }
    const read = () => page.evaluate(() => {
      const t = (id) => (document.getElementById(id) || {}).textContent || '';
      const steps = {};
      document.querySelectorAll('[data-step]').forEach((li) => { steps[li.getAttribute('data-step')] = { ok: li.getAttribute('data-ok'), why: li.querySelector('.why').textContent, hidden: li.hidden }; });
      return { state: document.getElementById('keo-result').getAttribute('data-state'), hidden: document.getElementById('keo-result').hidden, head: t('keo-verdict'), text: t('keo-verdict-text'), did: t('keo-did'), meta: t('keo-meta'),
        signed: [...document.querySelectorAll('#keo-signed li')].map((li) => [li.children[0].textContent, li.children[1].textContent]), steps, btn: document.getElementById('keo-run').textContent, disabled: document.getElementById('keo-run').disabled,
        scrollW: document.documentElement.scrollWidth, innerW: window.innerWidth, ran: window.__ran === undefined ? null : window.__ran };
    });
    const out = Object.assign(await read(), { ctx, page, reqs, before, errs, dialogs, read });
    return out;
  }
  const only = (rs, origin) => rs.every((u) => u.startsWith(origin + '/'));
  const stepsOk = (x, list) => list.every((k) => x.steps[k].ok === 'ok');

  try {
    // ================================================================================================================
    // 1. The visitor's way in: the person's page, the link, the checker with nothing run yet
    // ================================================================================================================
    { const ctx = await browser.newContext({ viewport: { width: 1280, height: 900 } });
      const page = await ctx.newPage(); const reqs = [];
      page.on('request', (q) => reqs.push(q.url()));
      await page.goto(ORIGIN + '/@bell', { waitUntil: 'load' });
      const link = await page.evaluate(() => { const a = document.querySelector('a.btn'); const b = a.getBoundingClientRect(), p = a.parentElement.getBoundingClientRect(); return { text: a.textContent, href: a.getAttribute('href'), parent: a.parentElement.textContent, w: b.width, h: b.height, inside: b.right <= p.right + 1 && b.left >= p.left - 1, scripts: document.querySelectorAll('script').length }; });
      ok('the person\'s page has the button "Check it yourself" and says beside it that it runs code in the browser', link.text === 'Check it yourself' && link.href === '/@bell/check' && /runs code in your browser/.test(link.parent) && link.scripts === 0, JSON.stringify(link));
      ok('...the button is a real size and sits inside the footer', link.w > 80 && link.h >= 28 && link.inside, link.w + 'x' + link.h);
      await page.screenshot({ path: path.join(shots, 'page-1280.png'), fullPage: true });
      await Promise.all([page.waitForNavigation({ waitUntil: 'load' }), page.click('a.btn')]);
      ok('a real click on it goes to the checker of that name', page.url() === ORIGIN + '/@bell/check' && /Check it yourself/.test(await page.title()), page.url());
      const after = reqs.filter((u) => u.indexOf('/check') >= 0);
      ok('with nothing pressed, only the page and its one glue file have been fetched (none of the eight judging files)', after.every((u) => /\/@bell\/check$|\/check\/check\.js$/.test(u)) && after.some((u) => /\/check\/check\.js$/.test(u)), after.join(', '));
      ok('...and the result area is hidden, the button reads "Run the check"', await page.evaluate(() => document.getElementById('keo-result').hidden && document.getElementById('keo-run').textContent === 'Run the check'));
      await page.screenshot({ path: path.join(shots, 'check-before-1280.png'), fullPage: true });
      await ctx.close(); }

    // ================================================================================================================
    // 2. An honest page
    // ================================================================================================================
    const good = await visit(ORIGIN + '/@bell/check');
    ok('honest: verified', good.state === 'verified' && good.head === 'The signature checks out', good.state + ' ' + good.head + ' ' + JSON.stringify(good.steps));
    ok('...every step is ticked, the identity step for a name is hidden because nothing was typed', stepsOk(good, STEPS) && good.steps.known.hidden === true);
    ok('...it shows the identity that signed, the version and the date', good.did === bell.did && /^Version 1 · signed \d{4}-\d\d-\d\d \d\d:\d\d UTC$/.test(good.meta), good.did + ' | ' + good.meta);
    const sv = Object.fromEntries(good.signed.map((p) => [p[0], p[1]]));
    ok('...it lists the data that was signed as plain text (name, bio, links, signs, wallet, accounts, status, spotlights, badges, picture and banner)', sv.Name === 'Bell' && sv.Pronouns === 'she/her' && sv.Bio === 'artist\nmakes small loud things' && /My site \(https:\/\/example\.org\/bell\)/.test(sv.Links) && sv['Sun sign'] === 'Virgo' && /^0xab12/.test(sv['Wallet address']) && /github: https:\/\/github\.com\/bell/.test(sv.Accounts) && /Booked/.test(sv.Status) && /Bestie: @ada@keo\.example/.test(sv.Spotlights) && /matches its hash/.test(sv.Picture) && /matches its hash/.test(sv.Banner) && good.signed.filter((p) => p[0] === 'Badge').length === 7, JSON.stringify(good.signed.slice(0, 4)));
    ok('...it does not say this is the newest, or that the identity is the person', !/newest|latest|up to date|is the person|verified (person|identity)/i.test(good.head + ' ' + good.text) && /did not compare the host's drawn page/.test(good.text));
    ok('...it asked only this host, only after the button, and for exactly the eight files, the manifest, the two pictures and the identity record', only(good.reqs, ORIGIN) && good.before.every((u) => !/\/check\/keo-/.test(u)) && check.LOAD.every((f) => good.reqs.some((u) => u.endsWith('/check/' + f))) && good.reqs.some((u) => u.endsWith('/@bell/manifest')) && good.reqs.filter((u) => /\/@bell\/pieces\//.test(u)).length === 2 && good.reqs.some((u) => u.endsWith('/.well-known/keo/id/bell')), good.reqs.filter((u) => !u.startsWith(ORIGIN + '/')).join(', '));
    ok('...the details block is shown, with the identity and the signed data in it', await good.page.evaluate(() => !document.getElementById('keo-details').hidden));
    ok('...no page error, no dialog, and the button can be pressed again', good.errs.length === 0 && good.dialogs.length === 0 && good.btn === 'Run the check again' && !good.disabled, good.errs.join('; '));
    ok('...nothing scrolls sideways at 1280', good.scrollW <= good.innerW);
    await good.page.screenshot({ path: path.join(shots, 'check-verified-1280.png'), fullPage: true });
    { const cs = await good.page.evaluate('(' + CONTRAST + ')()');
      const bad = cs.filter((c) => c.ratio < 4.5);
      ok('...its text (' + cs.length + ' pieces) all clears 4.5 to 1 against what it sits on', cs.length > 20 && bad.length === 0, bad.map((b) => b.text + ' ' + b.ratio.toFixed(2)).join('; ')); }
    // typing an identity after the run judges again at once
    await good.page.fill('#keo-known', bell.did + '  ');
    { const m = await good.read();
      ok('typing the identity that signed (with spaces round it) adds a ticked step and keeps the verdict', m.state === 'verified' && m.steps.known.ok === 'ok' && m.steps.known.hidden === false); }
    await good.page.fill('#keo-known', other.did);
    { const m = await good.read();
      ok('typing another identity makes it fail at once, in words, without running again', m.state === 'failed' && m.head === 'This is not the identity you gave' && m.steps.known.ok === 'fail' && /different identity/.test(m.steps.known.why) && /Do not take it for that person/.test(m.text)); }
    await good.page.fill('#keo-known', '');
    { const m = await good.read(); ok('emptying the box brings the plain verdict back and hides the step', m.state === 'verified' && m.steps.known.hidden === true); }
    await good.ctx.close();
    { const k = await visit(ORIGIN + '/@bell/check', { known: bell.did });
      ok('an identity typed BEFORE the run is compared in it: matching ticks, verdict stands', k.state === 'verified' && k.steps.known.ok === 'ok'); await k.ctx.close();
      const k2 = await visit(ORIGIN + '/@bell/check', { known: 'did:keo:something-else' });
      ok('...a different one fails the verdict though the signature is good', k2.state === 'failed' && k2.head === 'This is not the identity you gave' && stepsOk(k2, STEPS)); await k2.ctx.close(); }
    { const n = await visit(ORIGIN + '/@bell/check', { width: 390 });
      ok('at 390 wide: verified, nothing scrolls sideways, no error', n.state === 'verified' && n.scrollW <= n.innerW && n.errs.length === 0, n.scrollW + ' > ' + n.innerW);
      await n.page.screenshot({ path: path.join(shots, 'check-verified-390.png'), fullPage: true });
      const cs = await n.page.evaluate('(' + CONTRAST + ')()'); ok('...and its text clears 4.5 to 1', cs.length > 20 && cs.every((c) => c.ratio >= 4.5), cs.filter((c) => c.ratio < 4.5).map((c) => c.text).join('; ')); await n.ctx.close(); }

    // ================================================================================================================
    // 3. The host's answers made wrong on the way (the browser's own request interception stands in for a host or a path that lies)
    // ================================================================================================================
    const failing = async (name, route, step, needle, extra) => {
      const x = await visit(ORIGIN + '/@bell/check', { route });
      ok(name + ': it does not check out', x.state === 'failed' && x.head === 'This did not check out', x.state + ' ' + x.head + ' ' + x.text);
      ok(name + ': it fails at the right step and says why in words' + (needle ? ' (' + needle + ')' : ''), x.steps[step].ok === 'fail' && (!needle || x.steps[step].why.indexOf(needle) >= 0) && x.text === x.steps[step].why, JSON.stringify(x.steps[step]) + ' | ' + x.text);
      const order = ['data', 'signature', 'meaning', 'pieces', 'host'], at = order.indexOf(step);
      ok(name + ': the steps before it are ticked and the ones after are marked not checked', order.slice(0, at).every((k) => x.steps[k].ok === 'ok') && order.slice(at + 1).every((k) => x.steps[k].ok === 'skipped'), JSON.stringify(x.steps));
      ok(name + ': it names no identity as the signer and lists no data as signed, and shows no empty headings for them', x.did === '' && x.signed.length === 0 && await x.page.evaluate(() => document.getElementById('keo-details').hidden));
      if (extra) await extra(x);
      if (shotN < 3) await x.page.screenshot({ path: path.join(shots, 'check-failed-' + (++shotN) + '.png'), fullPage: true });
      await x.ctx.close();
      return x;
    };
    const mutate = (fn) => async (page) => { await page.route('**/@bell/manifest', async (route) => { const resp = await route.fetch(); const j = await resp.json(); fn(j); await route.fulfill({ response: resp, json: j }); }); };
    await failing('a word of the manifest changed on the way', mutate((j) => { j.statement.msg.hello.manifest.items.find((i) => i.kind === 'field' && i.id === 'bio').value = 'buy my coin'; }), 'signature', 'signature does not match');
    await failing('a signature cut off', mutate((j) => { j.statement.msg.sig = j.statement.msg.sig.slice(0, 20); }), 'signature');
    await failing('the proof swapped for another identity\'s proof', mutate((j) => { j.statement.bundle = evilJson.statement.bundle; }), 'signature', 'does not match the statement');
    await failing('a statement of another identity, under this name', async (page) => { await page.route('**/@bell/manifest', (route) => route.fulfill({ json: evilJson })); }, 'meaning', 'different name');
    await failing('the host shows another identity for the name', async (page) => { await page.route('**/.well-known/keo/id/bell', (route) => route.fulfill({ json: otherRec })); }, 'host', 'for this name, but the page was signed by', async (x) => { ok('...the sentence is short enough to read (the identities are shortened, not dumped)', x.steps.host.why.length < 200); });
    await failing('a picture swapped for other bytes', async (page) => { await page.route('**/@bell/pieces/' + hashPic, async (route) => { const resp = await route.fetch(); const b = Buffer.from(await resp.body()); b[b.length - 20] ^= 0xff; await route.fulfill({ response: resp, body: b }); }); }, 'pieces', 'hash differs');
    await failing('a picture cut short', async (page) => { await page.route('**/@bell/pieces/' + hashPic, async (route) => { const resp = await route.fetch(); await route.fulfill({ response: resp, body: Buffer.from(await resp.body()).subarray(0, 100) }); }); }, 'pieces', 'bytes');
    await failing('a picture the host does not give', async (page) => { await page.route('**/@bell/pieces/' + hashPic, (route) => route.fulfill({ status: 404, body: 'no' })); }, 'pieces', 'does not give');
    await failing('the host saying another version than the signed one', mutate((j) => { j.seq = 7; }), 'meaning', 'version 7');
    await failing('an answer that is not the signed data a host sends', async (page) => { await page.route('**/@bell/manifest', (route) => route.fulfill({ json: { ok: true, seq: 1 } })); }, 'data', 'not the signed data');
    await failing('an answer that is not even JSON', async (page) => { await page.route('**/@bell/manifest', (route) => route.fulfill({ status: 200, contentType: 'text/html', body: '<html>hello</html>' })); }, 'data', 'not the signed data');
    await failing('an extra key in the statement', mutate((j) => { j.statement.msg.hello.extra = 1; }), 'signature');
    { // the same page asked for at another address of the same host: the statement names the host's own name, so the check refuses (it cannot tell this from a host swapped for another)
      const x = await visit(H.url + '/@bell/check');
      ok('opened at an address the statement was not made for (127.0.0.1, not the host\'s name): it does not check out, and says the statement is for another host', x.state === 'failed' && x.steps.signature.ok === 'fail' && /another host/.test(x.steps.signature.why), x.state + ' ' + JSON.stringify(x.steps.signature)); await x.ctx.close(); }

    // ---- an OLDER version replayed: nobody can call it wrong, and the check must not pretend to
    { r = await publishPage(bell, 'bell', Object.assign({}, rich, { seq: 2, payload: Object.assign({}, rich.payload, { bio: 'newer words' }) })); ok('bell publishes version 2', r.status === 200 && r.json.live, r.text);
      const fresh = await visit(ORIGIN + '/@bell/check');
      ok('version 2 checks out and shows version 2 and its words', fresh.state === 'verified' && /^Version 2 /.test(fresh.meta) && fresh.signed.some((p) => p[1] === 'newer words')); await fresh.ctx.close();
      const old = await visit(ORIGIN + '/@bell/check', { route: async (page) => { await page.route('**/@bell/manifest', (route) => route.fulfill({ json: bellJson })); } });
      ok('the host showing version 1 again (a replay) still checks out, as it should, and says VERSION 1 and the old words', old.state === 'verified' && /^Version 1 /.test(old.meta) && old.signed.some((p) => p[1] === 'artist\nmakes small loud things') && !old.signed.some((p) => p[1] === 'newer words'));
      ok('...and it says it cannot know that it is the newest (the sentence is on the page, and the verdict does not say newest)', /cannot tell whether this is the newest/.test(await old.page.textContent('body')) && !/newest|latest/i.test(old.head + old.text)); await old.ctx.close(); }

    // ================================================================================================================
    // 4. Hostile words, nothing published, a host that fails, no cryptography
    // ================================================================================================================
    // ---- the checker's own requests carry no cookies, even if the visitor has some for this address
    { let seen = null;
      const x = await visit(ORIGIN + '/@bell/check', { route: async (page) => { await page.context().addCookies([{ name: 'session', value: 'secret', url: ORIGIN }]); await page.route('**/@bell/manifest', async (route) => { seen = await route.request().allHeaders(); await route.continue(); }); } });
      ok('a cookie the visitor has for this address is NOT sent with the checker\'s requests (and the check still works)', x.state === 'verified' && seen && seen.cookie === undefined, x.state + ' ' + JSON.stringify(seen && seen.cookie));
      await x.ctx.close(); }
    // ---- scripts switched off: the page says so in words instead of a button that does nothing
    { const ctx = await browser.newContext({ javaScriptEnabled: false }); const page = await ctx.newPage(); await page.goto(ORIGIN + '/@bell/check', { waitUntil: 'load' });
      const t = await page.evaluate(() => document.body.innerText);
      ok('with scripts off the page says the check needs them', /needs scripts, which your browser has switched off/.test(t), t.slice(0, 200));
      await ctx.close(); }
    { const x = await visit(ORIGIN + '/@evil/check');
      ok('hostile words: verified, and they are shown as the words they are', x.state === 'verified' && x.signed.some((p) => p[1] === HOSTILE) && x.signed.some((p) => /<script>window\.__ran=4<\/script>/.test(p[1])), JSON.stringify(x.signed.slice(0, 2)));
      const m = await x.page.evaluate(() => ({ tags: [...new Set([...document.querySelectorAll('#keo-result *')].map((e) => e.tagName))].sort(), scripts: [...document.querySelectorAll('script')].map((e) => (e.getAttribute('src') || '') + (e.textContent ? ' INLINE' : '')), imgs: document.images.length, svgs: document.querySelectorAll('svg').length }));
      ok('...no script ran, no dialog, no error, the result holds only list, text and code elements, every script on the page is one of the nine fixed files and none is inline', x.ran === null && x.dialogs.length === 0 && x.errs.length === 0 && m.tags.every((t) => ['H2', 'P', 'OL', 'LI', 'SPAN', 'H3', 'CODE', 'UL', 'DIV'].indexOf(t) >= 0) && m.scripts.length === 9 && m.scripts.every((u) => /^\/check\/[a-z0-9.-]+\.js$/.test(u)) && m.imgs === 0 && m.svgs === 0, JSON.stringify(m) + JSON.stringify(x.errs));
      ok('...its link is shown as written, as text, not made a link', x.signed.some((p) => p[0] === 'Links' && p[1] === '<b>x</b> (https://e.example/?a=1&b="2")'));
      await x.ctx.close(); }
    { const x = await visit(ORIGIN + '/@blank/check');
      ok('nothing published: it says so and that there is nothing to check, and does not call it an error or a pass', x.state === 'nothing' && x.head === 'Nothing to check' && /nothing to check/.test(x.text) && x.did === '' && x.signed.length === 0, x.state + ' ' + x.head);
      await x.ctx.close(); }
    { const x = await visit(ORIGIN + '/@bell/check', { width: 390, route: async (page) => { await page.route('**/@bell/manifest', (route) => route.fulfill({ status: 500, body: 'oops' })); } });
      ok('the host failing (500): "Could not check", not "did not check out"', x.state === 'could-not' && x.head === 'Could not check' && /error \(500\)/.test(x.text), x.state + ' ' + x.text); await x.page.screenshot({ path: path.join(shots, 'check-could-not-390.png'), fullPage: true }); await x.ctx.close(); }
    { const x = await visit(ORIGIN + '/@bell/check', { route: async (page) => { await page.route('**/@bell/manifest', (route) => route.abort()); } });
      ok('the host not answering at all: "Could not check", in words', x.state === 'could-not' && /Could not reach the host/.test(x.text), x.state + ' ' + x.text); await x.ctx.close(); }
    { const x = await visit(ORIGIN + '/@bell/check', { route: async (page) => { await page.route('**/check/keo-pq.js', (route) => route.fulfill({ status: 404, body: 'no' })); } });
      ok('one of the files not loading: "Could not check", naming the file', x.state === 'could-not' && /keo-pq\.js/.test(x.text) && !x.reqs.some((u) => /\/@bell\/manifest$/.test(u)), x.state + ' ' + x.text); await x.ctx.close(); }
    { const x = await visit(ORIGIN + '/@bell/check', { init: () => { Object.defineProperty(window.crypto, 'subtle', { value: undefined, configurable: true }); } });
      ok('a browser with no cryptography: "Could not check" with the reason, and no judging file was even fetched', x.state === 'could-not' && /does not let this page do cryptography/.test(x.text) && !x.reqs.some((u) => /\/check\/keo-/.test(u)), x.state + ' ' + x.text); await x.ctx.close(); }

    // ================================================================================================================
    // 5. The page's own policy, attacked from inside it
    // ================================================================================================================
    { const x = await visit(ORIGIN + '/@bell/check', { noPress: true });
      const m = await x.page.evaluate(async (outside) => {
        const viol = []; document.addEventListener('securitypolicyviolation', (e) => viol.push(e.violatedDirective));
        const s = document.createElement('script'); s.textContent = 'window.__inline = 1'; document.head.appendChild(s);
        const s2 = document.createElement('script'); s2.src = outside + '/check/keo-did.js'; document.head.appendChild(s2);
        let fetched = 'allowed'; try { await fetch(outside + '/.well-known/keo/host.json'); } catch (e) { fetched = 'blocked'; }
        let ws = 'allowed'; try { await new Promise((res, rej) => { const w = new WebSocket(outside.replace('http', 'ws') + '/x'); w.onerror = () => rej(new Error('blocked')); w.onopen = res; setTimeout(() => rej(new Error('blocked')), 1500); }); } catch (e) { ws = 'blocked'; }
        const im = new Image(); im.src = outside + '/x.png'; await new Promise((res) => { im.onerror = res; im.onload = res; setTimeout(res, 800); });
        await new Promise((res) => setTimeout(res, 300));
        return { inline: window.__inline === undefined, fetched, ws, viol, other: typeof window.keoDid };
      }, H.url);
      ok('inside the checker page an inline script does not run, a script from another address does not load, a request to another address is blocked, and neither is a socket or a picture', m.inline && m.fetched === 'blocked' && m.ws === 'blocked' && m.other === 'undefined' && m.viol.indexOf('script-src-elem') >= 0 && m.viol.some((d) => /^connect-src/.test(d)) && m.viol.some((d) => /^img-src|^default-src/.test(d)), JSON.stringify(m));
      await x.ctx.close(); }

    // ================================================================================================================
    // 6. The name.host form
    // ================================================================================================================
    { const sub = 'http://bell.' + H.host;                               // the browser sends any *.localhost name to this machine, so the Host header is the real one
      const ctx = await browser.newContext({ viewport: { width: 1280, height: 900 } }); const page = await ctx.newPage(); const reqs = [], errs = [];
      page.on('request', (q) => reqs.push(q.url())); page.on('pageerror', (e) => errs.push(String(e)));
      await page.goto(sub + '/', { waitUntil: 'load' });
      await Promise.all([page.waitForNavigation({ waitUntil: 'load' }), page.click('a.btn')]);
      ok('bell.<host>: the link goes to bell.<host>/check', page.url() === sub + '/check', page.url());
      await page.click('#keo-run');
      await page.waitForFunction(() => document.getElementById('keo-result').getAttribute('data-state') !== 'running', null, { timeout: 60000 });
      const m = await page.evaluate(() => ({ state: document.getElementById('keo-result').getAttribute('data-state'), why: [...document.querySelectorAll('.why')].map((e) => e.textContent).join(' '), did: document.getElementById('keo-did').textContent }));
      ok('bell.<host>: the check works there (the host\'s own address is worked out from this address) and shows her identity', m.state === 'verified' && m.did === bell.did, m.state + ' ' + m.why);
      ok('bell.<host>: it asked only bell.<host>, and its pictures and files at the root', reqs.every((u) => new URL(u).host === 'bell.' + H.host) && reqs.some((u) => u.endsWith('/manifest')) && reqs.some((u) => u.endsWith('/.well-known/keo/id')) && errs.length === 0, reqs.filter((u) => new URL(u).host !== 'bell.' + H.host).join(', '));
      await ctx.close(); }

    // ================================================================================================================
    // 6b. A host whose name has dots, as every real host does (a name with no dot cannot tell "this address" from "this address one label up")
    // ================================================================================================================
    { const net = require('net');
      const port = await new Promise((res) => { const s = net.createServer().listen(0, '127.0.0.1', () => { const p = s.address().port; s.close(() => res(p)); }); });
      const K2 = await kit(path.join(work, 'host2'), { port, host: 'keo.localhost:' + port });
      const ann = await K2.person(); r = await K2.claim(ann, 'ann'); ok('a host named keo.localhost: ann holds a name', r.status === 200, r.text);
      r = await K2.publishPage(ann, 'ann', { seq: 1, payload: { displayName: 'Ann', bio: 'dotted host' }, visibility: { displayName: 'anyone', bio: 'anyone' } }); ok('...and publishes', r.status === 200 && r.json.live, r.text);
      ok('...its statements name http://keo.localhost:<port>', K2.H.origin === 'http://keo.localhost:' + port, K2.H.origin);
      const a1 = await visit(K2.H.origin + '/@ann/check');
      ok('keo.localhost/@ann/check: verified (the host\'s address is this page\'s own origin)', a1.state === 'verified' && a1.did === ann.did && a1.signed.some((p) => p[1] === 'dotted host'), a1.state + ' ' + a1.text); await a1.ctx.close();
      const a2 = await visit('http://ann.keo.localhost:' + port + '/check');
      ok('ann.keo.localhost/check: verified (the host\'s address is worked out one label up)', a2.state === 'verified' && a2.did === ann.did, a2.state + ' ' + a2.text + ' ' + JSON.stringify(a2.steps.signature));
      ok('...and it asked only ann.keo.localhost', only(a2.reqs, 'http://ann.keo.localhost:' + port)); await a2.ctx.close();
      K2.H.close && K2.H.close(); }

    // ================================================================================================================
    // 6c. A page signed long ago (the certificate it was signed under has since run out): judged as of when it was signed
    // ================================================================================================================
    { const K3 = await kit(path.join(work, 'host3'), { startAt: Date.now() - 30 * 3600 * 1000 });
      const old = await K3.person(); r = await K3.claim(old, 'old'); ok('a host whose clock began 30 hours ago: old holds a name', r.status === 200, r.text);
      r = await K3.publishPage(old, 'old', { seq: 1, payload: { displayName: 'Old', bio: 'signed long ago' }, visibility: { displayName: 'anyone', bio: 'anyone' } }); ok('...and publishes', r.status === 200 && r.json.live, r.text);
      const sj = (await K3.call('GET', '/@old/manifest')).json, cert = sj.statement.bundle.cert;
      ok('...its certificate ran out hours ago (by the real clock), so a check judged as of now would refuse it', Date.parse(cert.exp) < Date.now() - 3600 * 1000, cert.exp);
      const o1 = await visit(K3.H.origin + '/@old/check');
      ok('the check still passes it: it is judged as of the moment it was signed, and says when', o1.state === 'verified' && o1.did === old.did && /signed \d{4}-\d\d-\d\d/.test(o1.meta) && Date.parse(o1.meta.replace(/^.*signed /, '').replace(' UTC', ':00Z').replace(' ', 'T')) < Date.now() - 24 * 3600 * 1000, o1.state + ' ' + o1.text + ' ' + o1.meta); await o1.ctx.close();
      K3.H.close && K3.H.close(); }

    // ---- a redirect is not followed: what a host answers at its data address is that answer
    { const x = await visit(ORIGIN + '/@bell/check', { route: async (page) => { await page.route('**/@bell/manifest', (route) => route.fulfill({ status: 302, headers: { location: '/@evil/manifest' } })); } });
      ok('the host answering the signed data with a redirect to another name\'s data: not followed, "Could not check"', x.state === 'could-not', x.state + ' ' + x.head + ' ' + x.text); await x.ctx.close(); }

    // ================================================================================================================
    // 7. An identity with quantum-safe keys (every new identity has them)
    // ================================================================================================================
    if (process.env.KEO_REPO) {
      const F = require(path.join(process.env.KEO_REPO, 'tests', 'pq-fixtures.js'));
      const Q = await F.makePerson({ pq: true }); const dq = Q.devices[0]; await Q.attest();
      const say = async (fields) => {
        const at = T0 + 30000, cert = await Q.cert(dq, { aud: ORIGIN, now: at - 60000 });
        const bundle = { did: Q.did, inception: Q.inception, inceptionSigs: Q.sigs, events: Q.events, cert, pqHead: Q.pqHead };
        const hello = Object.assign({ v: 1, aud: ORIGIN, nonce: kd.b64u(crypto.getRandomValues(new Uint8Array(12))), time: new Date(at).toISOString(), did: Q.did, bundle: await st.bundleRef(bundle) }, fields);
        return { msg: JSON.parse(JSON.stringify(await Q.sign(dq, hello))), bundle: JSON.parse(JSON.stringify(bundle)) };
      };
      let rq = await call('POST', '/handles', { body: await say({ purpose: hd.CLAIM_PURPOSE, name: 'quantum' }) }); ok('an identity with quantum-safe keys claims a name', rq.status === 200, rq.text);
      const built = M.build({ did: Q.did, seq: 1, time: new Date(T0 + 30000).toISOString(), profile: { payload: { displayName: 'Quinn', bio: 'safe from later machines' }, visibility: { displayName: 'anyone', bio: 'anyone' } } });
      rq = await call('POST', '/@quantum/manifest', { body: await say({ purpose: M.PURPOSE, name: 'quantum', manifest: built.manifest }) }); ok('...and publishes a page', rq.status === 200 && rq.json.live === true, rq.text);
      const sj = (await call('GET', '/@quantum/manifest')).json;
      ok('...the statement carries the device\'s post-quantum signature and the log\'s attestation (so this is the case it is meant to be)', !!sj.statement.msg.pq && !!sj.statement.bundle.pqHead && !!sj.statement.bundle.inception.state.pq);
      const t0 = Date.now();
      const x = await visit(ORIGIN + '/@quantum/check');
      const ms = Date.now() - t0;
      ok('the browser checks it, both halves, and shows her identity and words (' + ms + ' ms including the browser starting a page and loading the files, one machine)', x.state === 'verified' && x.did === Q.did && x.signed.some((p) => p[1] === 'Quinn') && stepsOk(x, STEPS) && x.errs.length === 0 && ms < 30000, x.state + ' ' + x.text + ' ' + x.errs.join(';'));
      await x.ctx.close();
      { const otherDid = evilJson.statement.msg.hello.did, base = { v: 1 };
        const foreign = M.build({ did: otherDid, seq: 1, time: new Date(T0 + 30000).toISOString(), profile: { payload: { displayName: 'Quinn' }, visibility: { displayName: 'anyone' } } });
        const sForeign = await say({ purpose: M.PURPOSE, name: 'quantum', manifest: foreign.manifest });
        const sMore = await say({ purpose: M.PURPOSE, name: 'quantum', manifest: built.manifest, extraWord: 'hello' });
        await failing2('a correctly signed statement whose list is of ANOTHER identity', '/@quantum/manifest', (j) => { j.statement = sForeign; }, 'meaning');
        await failing2('a correctly signed statement that says more than a publication does', '/@quantum/manifest', (j) => { j.statement = sMore; }, 'meaning'); }
      await failing2('the device\'s post-quantum signature taken off on the way', '/@quantum/manifest', (j) => { delete j.statement.msg.pq; }, 'signature');
      await failing2('the log\'s attestation taken off on the way (an old copy of the identity would pass as classical)', '/@quantum/manifest', (j) => { delete j.statement.bundle.pqHead; }, 'signature');
      async function failing2(name, p, fn, step) {
        const y = await visit(ORIGIN + '/@quantum/check', { route: async (page) => { await page.route('**' + p, async (route) => { const resp = await route.fetch(); const j = await resp.json(); fn(j); await route.fulfill({ response: resp, json: j }); }); } });
        ok(name + ': it does not check out, at the signature step, in words', y.state === 'failed' && y.steps[step].ok === 'fail' && y.steps[step].why.length > 10, y.state + ' ' + JSON.stringify(y.steps[step]));
        await y.ctx.close();
      }
    } else console.log('note KEO_REPO is not set: the identity with quantum-safe keys was not run');
  } finally { await browser.close(); H.close && H.close(); }
  console.log('screenshots in ' + shots);
  done('check-browser');
  process.exit(process.exitCode || 0);
})().catch((e) => { console.error('FAILED', e); process.exit(1); });
