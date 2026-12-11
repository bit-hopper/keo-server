// A real call: a REAL keo-server host (its own code, a scratch database), a REAL keo-sfu relay with the REAL media worker, and N headless browsers on real WebRTC over loopback.
//   node tests/real-call.mjs [--n 4] [--w 1280] [--h 720] [--kbps 300,900,2400] [--warm 8] [--secs 6]
// Every page takes everybody (the old way, not call.follow), so the relay is started with last-N limits too high to matter: last-N has its own test, tests/real-lastn.mjs.
// Needs the keo-server folder this package sits in (KEO_SERVER_REPO, default ..), a folder holding node_modules/playwright-core (KEO_PLAYWRIGHT_DIR, default ../../keowebputer, the extension repository next to keo-server),
// the media worker fetched (npm run fetch-worker), and `node_modules` installed here. Headless. It checks that calls WORK and what they do to each other; it is not a capacity
// measurement (loopback, one machine, a drawn camera). What it does not show is written at the end of the output.
import { createRequire } from 'node:module';
import http from 'node:http';
import net from 'node:net';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import crypto from 'node:crypto';
import { fileURLToPath } from 'node:url';
import { build } from 'esbuild';

const here = path.dirname(fileURLToPath(import.meta.url)), root = path.join(here, '..');
const arg = (k, d) => { const i = process.argv.indexOf('--' + k); return i < 0 ? d : process.argv[i + 1]; };
const N = +arg('n', 4), W = +arg('w', 1280), H = +arg('h', 720), KBPS = arg('kbps', '300,900,2400').split(',').map(Number), WARM = +arg('warm', 8), SECS = +arg('secs', 6);
const SERVER = path.resolve(root, process.env.KEO_SERVER_REPO || '..'), PW = path.resolve(root, process.env.KEO_PLAYWRIGHT_DIR || '../../keowebputer');
const req = createRequire(import.meta.url), reqPW = createRequire(path.join(PW, 'package.json')), reqSrv = createRequire(path.join(SERVER, 'package.json'));
const { chromium } = reqPW('playwright-core');
const { start } = reqSrv('./lib/server.js'), cl = reqSrv('./lib/clog.js'), I = reqSrv('./tests/helpers/identity.js');
const { ok, done } = req('./helpers/check.js');
const { MediasoupEngine } = req('../lib/engine-mediasoup.js'), { createRelay } = req('../lib/relay.js'), wb = req('../lib/worker-bin.js');
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const until = async (f, ms) => { const t0 = Date.now(); while (Date.now() - t0 < (ms || 5000)) { if (await f()) return true; await sleep(100); } return false; };
const freePort = () => new Promise((res) => { const s = net.createServer(); s.listen(0, '127.0.0.1', () => { const p = s.address().port; s.close(() => res(p)); }); });
const MIN = 60000, HOUR = 60 * MIN, PURPOSE = 'keo-call-join';

const chk = wb.check();
if (!chk.ok) { console.error(chk.error); process.exit(1); }
fs.mkdirSync(path.join(root, 'scratch'), { recursive: true });
const scratch = fs.mkdtempSync(path.join(root, 'scratch', 'real-'));
await build({ entryPoints: [path.join(here, 'page', 'real-call-page.mjs')], bundle: true, format: 'iife', outfile: path.join(scratch, 'page.js'), logLevel: 'error' });
await build({ entryPoints: [path.join(root, 'client', 'keo-frame-worker.mjs')], bundle: true, format: 'iife', outfile: path.join(scratch, 'frame-worker.js'), logLevel: 'error' });

// ---- the host and the relay
const secret = crypto.randomBytes(32), hostPort = await freePort(), relayPort = await freePort();
const engine = await MediasoupEngine.create({ workerBin: chk.path, listenIp: '127.0.0.1', rtcMinPort: 41000, rtcMaxPort: 41999, logLevel: 'warn' });
const relayLog = [];
const relay = await createRelay({ host: 'localhost:' + hostPort, secret, engine, maxPeers: Math.max(8, N + 2), lastN: { audio: 50, video: 50 }, port: relayPort, allowUnencryptedMedia: true, log: (l, t) => relayLog.push(l + ' ' + t) });
const host = await start({ dataDir: path.join(scratch, 'host'), dev: true, port: hostPort, relay: { secret, url: relay.url } });
ok('the host and the relay agree on the host\'s name', host.host === 'localhost:' + hostPort);

const SPACE = 'club@' + host.host, EPOCH = 3, KEYHEX = crypto.randomBytes(32).toString('hex'), WRONGHEX = crypto.randomBytes(32).toString('hex');
let last = 0; const now = () => (last = Math.max(last + 1, Date.now()));
const call = async (method, p, body) => { const r = await fetch(host.url + p, { method, body: body === undefined ? undefined : JSON.stringify(body) }); const text = await r.text(); let json = null; try { json = JSON.parse(text); } catch (e) { /* not JSON */ } return { status: r.status, json, text }; };
const person = async () => { const id = await I.makeIdentity({ time: Date.now() - 2 * HOUR }); return { id, cert: await I.signInCert(id, { aud: host.origin, now: Date.now() - MIN }) }; };
let cx = null;
const event = async (who, type, body) => { const m = await I.statement(who.id, who.cert, { aud: host.origin, purpose: cl.EVENT_PURPOSE, cx: type === 'genesis' ? null : cx, type, body }, { time: now() }); const r = await call('POST', '/c/club/events', m); if (r.status === 200 && type === 'genesis') cx = r.json.cx; return r; };
const ticketFor = async (who) => call('POST', '/c/club/call', await I.statement(who.id, who.cert, { aud: host.origin, purpose: PURPOSE, name: 'club' }, { time: now() }));

const people = []; for (let i = 0; i <= N + 2; i++) people.push(await person());   // the first N are the callers, then one with a wrong key and one that sends in the clear; the last is never a member
const stranger = people.pop();
ok('setup: a constellation of ' + (N + 2) + ' members', (await event(people[0], 'genesis', { name: 'club', host: host.host, policy: { join: 'open' } })).status === 200 && (await Promise.all(people.slice(1).map(async (p) => (await event(p, 'member-join', {})).status))).every((s) => s === 200));
const strangerTicket = await ticketFor(stranger);
ok('a person who is not a member is given no ticket by the host (422, with the host words)', strangerTicket.status === 422, strangerTicket.status + ' ' + strangerTicket.text);

// ---- the browsers
const srv = http.createServer((q, s) => { if (q.url === '/frame-worker.js') { s.setHeader('content-type', 'text/javascript'); return s.end(fs.readFileSync(path.join(scratch, 'frame-worker.js'))); } s.setHeader('content-type', 'text/html'); s.end('<!doctype html><title>call</title>'); });
await new Promise((r) => srv.listen(0, '127.0.0.1', r));
const pageOrigin = 'http://127.0.0.1:' + srv.address().port;
const browser = await chromium.launch({ headless: true, channel: 'chromium', args: ['--autoplay-policy=no-user-gesture-required', '--allow-loopback-in-peer-connection', '--disable-features=WebRtcHideLocalIpsWithMdns'] });
const pages = [], pageErrors = [], tickets = [];
const cpu = () => os.cpus().map((c) => c.times);
try {
  for (let i = 0; i < N; i++) {
    const page = await (await browser.newContext()).newPage();
    page.on('pageerror', (e) => pageErrors.push(i + ': ' + String(e).slice(0, 200)));
    if (process.env.SFU_DEBUG) page.on('console', (m) => console.error('[page' + i + ']', m.text().slice(0, 200)));
    await page.goto(pageOrigin); await page.addScriptTag({ path: path.join(scratch, 'page.js') });
    pages.push(page);
  }
  const joined = [];
  for (let i = 0; i < N; i++) {
    const t = await ticketFor(people[i]); tickets.push(t.json && t.json.ticket);
    if (i === 0) ok('a member gets a ticket naming this relay', t.status === 200 && t.json.relay === relay.url, t.text);
    joined.push(await pages[i].evaluate((o) => window.go(o), { relay: relay.url, ticket: t.json.ticket, who: 'p' + i, send: true, w: W, h: H, kbps: KBPS, sim: true, e2ee: { space: SPACE, epoch: EPOCH, keyHex: KEYHEX } }).catch((e) => ({ error: String(e).slice(0, 200) })));
  }
  const tJoined = Date.now() - 0;
  ok('every page joined and is sending', joined.every((j) => j && j.sending === true), JSON.stringify(joined.filter((j) => !j || !j.sending)));
  ok('the relay holds one room, with ' + N + ' people', relay.rooms.size === 1 && [...relay.rooms.values()][0].size === N);
  const reuse = await fetch(relay.url + '/v1/events', { headers: { Authorization: 'Bearer ' + tickets[0] } }); const reuseBody = await reuse.text();
  ok('a ticket that was used is refused by the relay', reuse.status === 401 && /already used/.test(reuseBody), reuse.status + ' ' + reuseBody);

  // everybody sees everybody: wait until each page has taken all the others' audio and video
  const counts = () => Promise.all(pages.map((p) => p.evaluate(() => window.state().consuming.length)));
  const takes = await until(async () => (await counts()).every((n) => n === 2 * (N - 1)), 30000);
  ok('every page takes everybody else\'s audio and video (' + 2 * (N - 1) + ' streams each)', takes, JSON.stringify(await counts()));
  ok('a sender\'s video is carried as simulcast', (await pages[0].evaluate(() => window.state().consuming.filter((c) => c.kind === 'video').map((c) => c.type))).every((t) => t === 'simulcast'));
  // a sender's top layer starts only once the browser's own bandwidth estimate has grown enough, which takes several seconds: wait for it rather than guess
  const topUp = await until(async () => (await Promise.all(pages.map((p) => p.evaluate(() => window.stats())))).every((x) => x.outV.some((l) => l.rid === 'r2' && l.bytes > 0)), 60000);
  console.log('top layer of every sender sending, seconds after every page had joined (a wait, not a measurement of the ramp): ' + topUp);
  await sleep(WARM * 1000);

  const take = () => Promise.all(pages.map((p) => p.evaluate(() => window.stats())));
  const a = await take(), c0 = cpu(), t0 = Date.now();
  await sleep(SECS * 1000);
  const b = await take(), c1 = cpu(), wall = (Date.now() - t0) / 1000;
  let busy = 0, tot = 0; c1.forEach((c, i) => { const d = (x) => c[x] - c0[i][x]; busy += d('user') + d('sys') + d('irq'); tot += d('user') + d('sys') + d('irq') + d('idle'); });
  const fps = [], kbps = [];
  let streamsOk = true, audioOk = true, layersOk = true;
  for (let i = 0; i < N; i++) {
    if (b[i].inV.length !== N - 1) streamsOk = false;
    for (const s of b[i].inV) { const s0 = a[i].inV.find((x) => x.ssrc === s.ssrc) || { bytes: 0, dec: 0 }; fps.push((s.dec - s0.dec) / wall); kbps.push((s.bytes - s0.bytes) * 8 / wall / 1000); }
    if (b[i].inA.length !== N - 1) audioOk = false;
    const rids = b[i].outV.filter((l) => l.bytes > 0).map((l) => l.rid).sort().join(); if (rids !== 'r0,r1,r2') layersOk = false;
  }
  ok('every page receives ' + (N - 1) + ' video streams and ' + (N - 1) + ' audio streams', streamsOk && audioOk, JSON.stringify(b.map((x) => ({ inA: x.inA.length, inV: x.inV.map((v) => v.ssrc + ':' + v.bytes + ':' + v.dec + ':' + v.w) }))));
  ok('every video stream is moving (at least 5 decoded frames a second, in a ' + SECS + ' s window after ' + WARM + ' s)', fps.length === N * (N - 1) && Math.min(...fps) >= 5, 'min ' + Math.min(...fps).toFixed(1));
  ok('every page really sent three simulcast layers (r0, r1, r2 all sent bytes)', layersOk, JSON.stringify(b.map((x) => x.outV.map((l) => l.rid + ':' + l.bytes + ':' + l.qlr))));
  const sorted = fps.slice().sort((x, y) => x - y), ks = kbps.slice().sort((x, y) => x - y);
  console.log('measured (one run, loopback, a drawn camera ' + W + 'x' + H + ', one machine ' + (busy / tot * 100).toFixed(0) + '% busy by the OS counters over the window): per received video stream fps min/median ' + sorted[0].toFixed(1) + '/' + sorted[sorted.length >> 1].toFixed(1) + ', kb/s min/median ' + ks[0].toFixed(0) + '/' + ks[ks.length >> 1].toFixed(0) + ', frame sizes received ' + [...new Set(b.flatMap((x) => x.inV.map((s) => s.w + 'x' + s.h)))].join(' '));

  // the layers a page asks for are the layers it gets
  await pages[0].evaluate(() => window.setAllLayers(0));
  const low = await until(async () => (await pages[0].evaluate(() => window.stats())).inV.every((s) => s.w && s.w <= W / 4 + 8), 20000);
  ok('asking for the lowest layer gives a picture a quarter of the width', low, (await pages[0].evaluate(() => window.stats())).inV.map((s) => s.w + 'x' + s.h).join(' '));
  ok('...and the relay told the page which layer it settled on', await until(async () => (await pages[0].evaluate(() => window.log())).some((l) => /^layers .* 0$/.test(l)), 5000));
  await pages[0].evaluate(() => window.setAllLayers(2));
  const high = await until(async () => (await pages[0].evaluate(() => window.stats())).inV.every((s) => s.w && s.w >= W * 0.9), 25000);
  ok('asking for the highest layer again gives the full width', high, (await pages[0].evaluate(() => window.stats())).inV.map((s) => s.w + 'x' + s.h).join(' '));

  // frame encryption: every frame above travelled sealed (the checks above are the same as ever and now hold under it)
  const bAudio = (await take()).map((x) => x.inA);
  ok('every audio stream is really decoded and loud (samples decoded, audio level above 0)', bAudio.every((as) => as.length === N - 1 && as.every((a) => a.samples > 0 && a.level > 0)), JSON.stringify(bAudio.map((as) => as.map((a) => a.samples + ':' + (a.level || 0).toFixed(2)))));
  const wc = await Promise.all(pages.map((p) => p.evaluate(() => window.workerCounts())));
  ok('every page sealed its own frames and opened everybody else (the worker counts)', wc.every((w) => w.counts.sealed > 0 && w.counts.opened > 0), JSON.stringify(wc.map((w) => w.counts)));
  ok('...and not one frame of any page was dropped (no bad tag, no missing key, no replay)', wc.every((w) => Object.keys(w.counts.dropped).length === 0), JSON.stringify(wc.map((w) => w.counts.dropped)));
  console.log('worker counts of page 0 after ' + (WARM + SECS) + ' s or more (one run): ' + JSON.stringify(wc[0].counts));

  // what the relay refuses a person who is in the call
  const mineId = joined[0].videoId;
  ok('a person cannot take their own video (404)', /^404/.test(await pages[0].evaluate((id) => window.consumeRefused(id), mineId)));
  ok('a person cannot close somebody else\'s video (404), and it keeps flowing', (await pages[1].evaluate((id) => window.rawRpc('closeProducer', { producerId: id }), mineId)).status === 404 && (await pages[2].evaluate((id) => window.state().producers.includes(id), mineId)));
  ok('a call the relay does not know is 400', (await pages[1].evaluate(() => window.rawRpc('format-disk', {}))).status === 400);

  // ---- frame encryption: what a person gets who does not hold the key, and what happens to a sender that does not seal
  const extra = async (who, o) => {
    const page = await (await browser.newContext()).newPage();
    page.on('pageerror', (e) => pageErrors.push(o.who + ': ' + String(e).slice(0, 200)));
    await page.goto(pageOrigin); await page.addScriptTag({ path: path.join(scratch, 'page.js') });
    const t = await ticketFor(who);
    const r = await page.evaluate((a) => window.go(a), Object.assign({ relay: relay.url, ticket: t.json.ticket }, o)).catch((e) => ({ error: String(e).slice(0, 200) }));
    return { page, r };
  };
  const pstats = (pg) => pg.evaluate(() => window.stats()), pcounts = (pg) => pg.evaluate(() => window.workerCounts());
  const er0 = [...relay.rooms.values()][0].engineRoom, nGone = async (nPeers) => until(() => er0.stats().transports === 2 * nPeers, 15000);
  // (1) a member who holds the WRONG key: the relay hands over every stream (it cannot tell), the page can open none
  const Wr = await extra(people[N], { who: 'wrong', send: false, e2ee: { space: SPACE, epoch: EPOCH, keyHex: WRONGHEX } });
  ok('a member with the wrong key joins and is given every stream, as the relay cannot tell a key from another', await until(async () => (await Wr.page.evaluate(() => window.state().consuming.length)) === 2 * N, 30000));
  await sleep(8000);
  const wst = await pstats(Wr.page), wcn = await pcounts(Wr.page);
  ok('...the packets of every video stream reach it (' + N + ' streams, each with packets)', wst.inV.length === N && wst.inV.every((v) => v.pk > 50), JSON.stringify(wst.inV.map((v) => v.ssrc + ':' + v.pk)));
  ok('...and it decodes no frame of any of them (no picture)', wst.inV.every((v) => v.dec === 0), JSON.stringify(wst.inV.map((v) => v.dec)));
  ok('...hears nothing: no audio sample decoded and a level of 0 on every audio stream', wst.inA.length === N && wst.inA.every((a) => a.packets > 50 && a.samples === 0 && !a.level), JSON.stringify(wst.inA));
  ok('...its worker opened no frame and dropped them for a bad tag', wcn.counts.opened === 0 && wcn.counts.dropped.tag > 100 && Object.keys(wcn.counts.dropped).every((k) => k === 'tag'), JSON.stringify(wcn.counts));
  await Wr.page.evaluate(() => window.leave());
  // (2) a developer-switch client that sends in the clear: keyed pages open none of it, and it decodes none of theirs
  const Cl = await extra(people[N + 1], { who: 'clear', send: true, unencrypted: true, w: 640, h: 360, kbps: [150, 300, 600], sim: false });
  ok('a client with the developer switch joins and sends in the clear', Cl.r && Cl.r.sending === true, JSON.stringify(Cl.r));
  ok('a keyed page takes the audio and video of the clear sender too', await until(async () => (await pages[0].evaluate(() => window.state().consuming.length)) === 2 * (N - 1) + 2, 30000));
  const dropBefore = (await pcounts(pages[0])).counts.dropped;
  await sleep(8000);
  const kst = await pstats(pages[0]), kcn = await pcounts(pages[0]), cst = await pstats(Cl.page);
  ok('a keyed page decodes the ' + (N - 1) + ' keyed videos and not the one sent in the clear (it has packets and no frames)', kst.inV.length === N && kst.inV.filter((v) => v.dec > 0).length === N - 1 && kst.inV.filter((v) => v.dec === 0 && v.pk > 20).length === 1, JSON.stringify(kst.inV.map((v) => v.ssrc + ':' + v.pk + ':' + v.dec)));
  ok('...its worker dropped the clear frames (more drops than before it came, none of them for a missing key)', Object.values(kcn.counts.dropped).reduce((a, b) => a + b, 0) > Object.values(dropBefore).reduce((a, b) => a + b, 0) && !kcn.counts.dropped['no key'], JSON.stringify([dropBefore, kcn.counts.dropped]));
  // NOT asserted: that this client decodes no frame. A VP8 decoder accepts almost any bytes, so the sealed frames it is handed may come out as noise (one stream of four did so in one run, 124 frames,
  // the other three none); what it draws is not the sender's picture because the payload is ciphertext (the unit tests show no plaintext in a sealed frame), not because the decoder refuses.
  ok('the client without a key receives the packets of all ' + N + ' keyed videos (the relay forwards what it cannot read)', cst.inV.length === N && cst.inV.every((v) => v.pk > 20), JSON.stringify(cst.inV.map((v) => v.ssrc + ':' + v.pk + ':' + v.dec)));
  console.log('the client without a key, packets:decoded frames per keyed video (an observation, one run): ' + JSON.stringify(cst.inV.map((v) => v.pk + ':' + v.dec)));
  await Cl.page.evaluate(() => window.leave());
  // (3) a client given neither a key nor the developer switch refuses to send or take anything
  const Nk = await extra(people[N], { who: 'nokey', send: true });
  const pid = await pages[0].evaluate(() => window.producerIds()[0]);
  ok('a client with neither a key nor the developer switch refuses to send, in words', Nk.r && Nk.r.refused === true && /no key/.test(Nk.r.message), JSON.stringify(Nk.r));
  ok('...and refuses to take a stream', /^refused: .*no key/.test(await Nk.page.evaluate((id) => window.tryConsume(id), pid)));
  await Nk.page.evaluate(() => window.leave());
  ok('the three extra pages are gone and the media server is back to the transports of the callers', await nGone(N));

  // ---- a key change in the middle of a call: everybody but one is given a new epoch key (as after a removal); nobody restarts, nobody leaves
  // The one left out keeps the old key and so cannot open what the others now seal; it is given the key later and must come back without restarting either.
  // (It is cut off from READING only: the others keep the old epoch's key, so what it still seals under the old epoch stays readable to them. That is the design, see DESIGN.md section 21.)
  {
    const E2 = EPOCH + 1, K2HEX = crypto.randomBytes(32).toString('hex'), out = N - 1, stay = [...Array(out).keys()];
    const dropsOf = (c) => Object.values(c.dropped).reduce((a, b) => a + b, 0);
    const window6 = async (idxs, secs) => {             // per page, per video stream: decoded frames a second over the window, and whether audio samples grew
      const a = await Promise.all(idxs.map((i) => pstats(pages[i]))); await sleep(secs * 1000); const b = await Promise.all(idxs.map((i) => pstats(pages[i])));
      return idxs.map((_, k) => ({ fps: b[k].inV.map((s) => (s.dec - (a[k].inV.find((x) => x.ssrc === s.ssrc) || { dec: 0 }).dec) / secs), audio: b[k].inA.map((x, j) => x.samples > ((a[k].inA[j] || {}).samples || 0) && x.level > 0) }));
    };
    const ans = [];
    for (const i of stay) ans.push(await pages[i].evaluate((o) => window.setKeys(o.e, o.k), { e: E2, k: { [EPOCH]: KEYHEX, [E2]: K2HEX } }));
    ok('a key change is taken by the ' + out + ' pages given it: each worker now holds both epochs and the new one is the current', ans.every((r) => r.type === 'keys' && r.current === E2 && r.epochs.length === 2 && r.epochs.includes(EPOCH) && r.epochs.includes(E2)), JSON.stringify(ans));
    const cLeft0 = await pcounts(pages[out]);
    await sleep(8000);
    const w1 = await window6([...stay, out], 6), cLeft1 = await pcounts(pages[out]), cStay = await Promise.all(stay.map((i) => pcounts(pages[i])));
    ok('after the key change every page given it still decodes every stream, those of the others and the one left out (at least 5 frames a second, no restart)', stay.every((i) => w1[i].fps.length === N - 1 && Math.min(...w1[i].fps) >= 5), JSON.stringify(stay.map((i) => w1[i].fps.map((f) => +f.toFixed(1)))));
    ok('...and still hears every stream (samples decoded, level above 0)', stay.every((i) => w1[i].audio.length === N - 1 && w1[i].audio.every(Boolean)));
    console.log('frames dropped for an unknown epoch while the keys were being handed round (an observation, one run; pages given the key one after another): ' + JSON.stringify(cStay.map((c) => c.counts.dropped.epoch || 0)));
    ok('the one left out decodes none of the other streams any more (they are sealed under the epoch it does not hold)', w1[out].fps.length === N - 1 && Math.max(...w1[out].fps) <= 0.5, JSON.stringify(w1[out].fps.map((f) => +f.toFixed(1))));
    ok('...its worker is dropping them for an unknown epoch, and for no other reason beyond what it dropped before', (cLeft1.counts.dropped.epoch || 0) > 100 && dropsOf(cLeft1.counts) - (cLeft1.counts.dropped.epoch || 0) <= dropsOf(cLeft0.counts) - (cLeft0.counts.dropped.epoch || 0) + 5, JSON.stringify([cLeft0.counts.dropped, cLeft1.counts.dropped]));
    // a key table the worker refuses (a key of the wrong length) leaves the call as it was
    const bad = await pages[0].evaluate(() => window.setKeysBad());
    ok('a key change that is not valid is refused in words and the worker keeps its keys', /^refused: .*bad keys/.test(bad) && (await pcounts(pages[0])).epochs.length === 2 && (await pcounts(pages[0])).current === E2, bad);
    // the one left out is given the keys late: it must read again, with no restart
    const late = await pages[out].evaluate((o) => window.setKeys(o.e, o.k), { e: E2, k: { [EPOCH]: KEYHEX, [E2]: K2HEX } });
    ok('the one left out is given the key later: its worker holds both epochs', late.current === E2 && late.epochs.length === 2, JSON.stringify(late));
    await sleep(6000);
    const w2 = await window6([...stay, out], 6);
    ok('...and from then on it decodes every stream again (at least 5 frames a second) with no restart', w2[out].fps.length === N - 1 && Math.min(...w2[out].fps) >= 5, JSON.stringify(w2[out].fps.map((f) => +f.toFixed(1))));
    ok('...and every other page still decodes every stream', stay.every((i) => w2[i].fps.length === N - 1 && Math.min(...w2[i].fps) >= 5));

    // ---- a second key change, handed to the pages ONE AT A TIME, seconds apart (what people do not do at the same instant: the keys reach each of them by its own route)
    // While some pages hold the new epoch and others do not, a page that holds it seals under it. A page that does not hold it yet cannot read those streams and must neither
    // stop nor break the rest: with k pages given the key, each page not yet given it reads exactly the streams of the pages not yet given it, and every page given it reads everything.
    const E3 = E2 + 1, K3HEX = crypto.randomBytes(32).toString('hex'), all = [...Array(N).keys()], allKeys = { [EPOCH]: KEYHEX, [E2]: K2HEX, [E3]: K3HEX };
    const seen0 = await Promise.all(all.map((i) => pages[i].evaluate(() => window.state().consuming.map((c) => c.id).sort().join())));
    const epochDrops = async () => Promise.all(all.map(async (i) => (await pcounts(pages[i])).counts.dropped.epoch || 0));
    for (let k = 1; k <= N; k++) {
      const r = await pages[k - 1].evaluate((o) => window.setKeys(o.e, o.k), { e: E3, k: allKeys });
      await sleep(5000);
      const d0 = await epochDrops(), w = await window6(all, 4), d1 = await epochDrops();
      const moving = (i) => w[i].fps.filter((f) => f >= 5).length, dead = (i) => w[i].fps.filter((f) => f <= 0.5).length;
      const expect = (i) => i < k ? [N - 1, 0] : [N - 1 - k, k];
      ok('second key change, ' + k + ' of ' + N + ' pages given it (' + (k < N ? 'the others still read only the old epochs' : 'everybody') + '): each page reads the streams it can and no others',
        r.current === E3 && all.every((i) => w[i].fps.length === N - 1 && moving(i) === expect(i)[0] && dead(i) === expect(i)[1]), JSON.stringify(w.map((x) => x.fps.map((f) => +f.toFixed(1)))));
      ok('...the pages not given it yet drop those frames for an unknown epoch (' + (N - k) + ' pages), the others drop none', all.every((i) => i < k ? d1[i] - d0[i] <= 5 : d1[i] - d0[i] > 50), JSON.stringify([d0, d1]));
    }
    await sleep(3000);
    const dEnd = await epochDrops(), dEnd2 = await (async () => { await sleep(3000); return epochDrops(); })();
    ok('once everybody holds the new key nothing is dropped for an unknown epoch any more', all.every((i) => dEnd2[i] - dEnd[i] <= 2), JSON.stringify([dEnd, dEnd2]));
    const seen1 = await Promise.all(all.map((i) => pages[i].evaluate(() => window.state().consuming.map((c) => c.id).sort().join())));
    ok('nobody restarted or re-joined for any of it: every page is taking the same streams as before', seen0.every((x, i) => x === seen1[i] && x.length > 0));

    // ---- a person given ONLY the newest key: somebody who joins after the key changes is given the current epoch forward only (shell/keo-epoch.js), never the older ones.
    // They read what is sealed under the newest epoch and nothing sealed under an older one. To make an older epoch appear in the call, one caller is stepped back to sealing under
    // the previous epoch (it still holds the newest key too, as a caller who had not yet taken a key change would hold only the older ones).
    const winP = async (pgs, secs) => {
      const a = await Promise.all(pgs.map(pstats)); await sleep(secs * 1000); const b = await Promise.all(pgs.map(pstats));
      return pgs.map((_, k) => ({ fps: b[k].inV.map((s) => (s.dec - (a[k].inV.find((x) => x.ssrc === s.ssrc) || { dec: 0 }).dec) / secs), audio: b[k].inA.map((x, j) => x.samples > ((a[k].inA[j] || {}).samples || 0) && x.level > 0) }));
    };
    const J = await extra(people[N], { who: 'late', send: true, w: 640, h: 360, kbps: [150, 300, 600], sim: false, e2ee: { space: SPACE, epoch: E3, keyHex: K3HEX } });
    ok('a person given only the newest key joins and sends', !!J.r && J.r.sending === true, JSON.stringify(J.r));
    const cJ0 = await pcounts(J.page);
    ok('...their worker holds that one epoch and no other', cJ0.epochs.length === 1 && cJ0.epochs[0] === E3 && cJ0.current === E3, JSON.stringify(cJ0.epochs));
    ok('...everybody is taking everybody (' + (N + 1) + ' people)', await until(async () => (await Promise.all([J.page, ...all.map((i) => pages[i])].map((pg) => pg.evaluate(() => window.state().consuming.length)))).every((c) => c === 2 * N), 30000));
    await sleep(8000);
    const pgsAll = [J.page, ...all.map((i) => pages[i])];
    const wj = await winP(pgsAll, 6);
    ok('...they read every stream of the callers, video at 5 frames a second or more and audio loud (all sealed under the newest epoch)', wj[0].fps.length === N && Math.min(...wj[0].fps) >= 5 && wj[0].audio.length === N && wj[0].audio.every(Boolean), JSON.stringify(wj[0].fps.map((f) => +f.toFixed(1))));
    ok('...and every caller reads theirs as well as the rest', all.every((i) => wj[i + 1].fps.length === N && Math.min(...wj[i + 1].fps) >= 5), JSON.stringify(all.map((i) => wj[i + 1].fps.map((f) => +f.toFixed(1)))));
    // one caller steps back to sealing under the previous epoch: those who hold it read it, the person given only the newest key does not
    await pages[1].evaluate((o) => window.setKeys(o.e, o.k), { e: E2, k: allKeys });
    await sleep(5000);
    const dJ0 = (await pcounts(J.page)).counts.dropped.epoch || 0, wm = await winP(pgsAll, 6), dJ1 = (await pcounts(J.page)).counts.dropped.epoch || 0;
    ok('a caller sealing under the previous epoch is still read by every caller who holds it (and they read the person given only the newest key)', all.every((i) => wm[i + 1].fps.length === N && Math.min(...wm[i + 1].fps) >= 5), JSON.stringify(all.map((i) => wm[i + 1].fps.map((f) => +f.toFixed(1)))));
    ok('...but not by the person given only the newest key: that one stream is lost, the other ' + (N - 1) + ' are read, and the frames are dropped for an unknown epoch', wm[0].fps.length === N && wm[0].fps.filter((f) => f >= 5).length === N - 1 && wm[0].fps.filter((f) => f <= 0.5).length === 1 && dJ1 - dJ0 > 50, JSON.stringify([wm[0].fps.map((f) => +f.toFixed(1)), dJ0, dJ1]));
    await pages[1].evaluate((o) => window.setKeys(o.e, o.k), { e: E3, k: allKeys });
    await sleep(6000);
    const wb = await winP(pgsAll, 6);
    ok('when that caller is back under the newest epoch the person given only the newest key reads every stream again', wb[0].fps.length === N && Math.min(...wb[0].fps) >= 5, JSON.stringify(wb[0].fps.map((f) => +f.toFixed(1))));
    await J.page.evaluate(() => window.leave());
    ok('the late page is gone and the media server is back to the transports of the callers', await nGone(N));

    // (written for exactly four callers: the stages below name pages 0 to 3)
    if (N === 4) {
      // ---- a removal in the middle of a key change. Callers A, B, C and D (pages 0 to 3). D is removed from the constellation: a new epoch is made for A, B and C and the rotation starts,
      // but only A has the key when a second removal (C) makes a newer epoch for A and B alone, which supersedes it. The removed are not given the newer keys; C is still owed the
      // first epoch's copy (it was a member when that was made) and takes it late. The relay does not know anybody was removed (the host does not tell it): everybody stays in the call.
      // What the keys alone then do: the removed read what is sealed under the epochs they hold and nothing under the later ones, the others read everybody (they hold the old
      // epochs too, so the removed are still READ: this is the limit named in DESIGN.md section 21, not a cut-off).
      const E4 = E3 + 1, E5 = E4 + 1, K4HEX = crypto.randomBytes(32).toString('hex'), K5HEX = crypto.randomBytes(32).toString('hex');
      const upTo = (n) => Object.fromEntries([[EPOCH, KEYHEX], [E2, K2HEX], [E3, K3HEX], [E4, K4HEX], [E5, K5HEX]].filter(([e]) => e <= n));
      const give = (i, current, tableTo) => pages[i].evaluate((o) => window.setKeys(o.e, o.k), { e: current, k: upTo(tableTo) });
      const seenR0 = await Promise.all(all.map((i) => pages[i].evaluate(() => window.state().consuming.map((c) => c.id).sort().join())));
      const stageR = async (label, expectOf) => {
        await sleep(5000);
        const d0 = await epochDrops(), w = await window6(all, 4), d1 = await epochDrops();
        const mv = (i) => w[i].fps.filter((f) => f >= 5).length, dd = (i) => w[i].fps.filter((f) => f <= 0.5).length;
        ok(label + ': each page reads exactly the streams sealed under an epoch it holds', all.every((i) => w[i].fps.length === N - 1 && mv(i) === expectOf(i)[0] && dd(i) === expectOf(i)[1]), JSON.stringify(w.map((x) => x.fps.map((f) => +f.toFixed(1)))));
        ok('...the pages that cannot read some stream drop its frames for an unknown epoch, the pages that read all drop none', all.every((i) => expectOf(i)[1] > 0 ? d1[i] - d0[i] > 50 : d1[i] - d0[i] <= 5), JSON.stringify([d0, d1]));
      };
      const A = 0, B = 1, C = 2, D = 3;
      // stage 1: D removed, rotation to the first new epoch has reached only A
      let r = await give(A, E4, E4);
      ok('the first rotation reaches A (its worker now holds epochs up to the new one and seals under it)', r.current === E4 && r.epochs.length === 4, JSON.stringify(r));
      await stageR('removal 1 (D), rotation reached A only', (i) => i === A ? [N - 1, 0] : [N - 2, 1]);
      // stage 2: C removed too; a newer epoch for A and B alone supersedes the first one, which B never took as its current
      const rA = await give(A, E5, E5), rB = await give(B, E5, E5);
      ok('the second rotation reaches A and B, B taking both new epochs at once (the first was never its current)', rA.current === E5 && rB.current === E5 && rA.epochs.length === 5 && rB.epochs.length === 5, JSON.stringify([rA.epochs, rB.epochs]));
      await stageR('removal 2 (C), second rotation reached A and B', (i) => i <= B ? [N - 1, 0] : [N - 3, 2]);
      // stage 3: C takes the first new epoch late (it is owed that copy) but not the second; D has nothing new
      const rC = await give(C, E4, E4);
      ok('C is given the first new epoch late: its worker holds it and seals under it, and holds nothing newer', rC.current === E4 && Math.max(...rC.epochs) === E4, JSON.stringify(rC.epochs));
      await stageR('the removed C takes the first new epoch late', (i) => i <= B ? [N - 1, 0] : i === C ? [N - 3, 2] : [0, N - 1]);
      const held = await Promise.all(all.map(async (i) => (await pcounts(pages[i])).epochs));
      ok('the removed never held a key newer than the one they were given: D holds nothing past the old epochs, C nothing past the first new one', Math.max(...held[D]) === E3 && Math.max(...held[C]) === E4 && Math.max(...held[A]) === E5 && Math.max(...held[B]) === E5, JSON.stringify(held));
      const seenR1 = await Promise.all(all.map((i) => pages[i].evaluate(() => window.state().consuming.map((c) => c.id).sort().join())));
      ok('nobody left or restarted: the relay never knew of the removals and every page takes the same streams as before', seenR0.every((x, i) => x === seenR1[i]) && relay.rooms.size === 1 && [...relay.rooms.values()][0].size === N);
    } else console.log('NOT run: the removal in the middle of a key change is written for four callers (this run has ' + N + ')');
  }

  // somebody leaves
  const gone = N - 1, goneId = joined[gone].you;
  const room = [...relay.rooms.values()][0], er = room.engineRoom;
  const gonePeer = idOfPeer(room, goneId);   // the room's id for them, read before they go (the room forgets it)
  await pages[gone].evaluate(() => window.leave());
  ok('when a person leaves the others are told, and their streams are dropped', await until(async () => (await Promise.all(pages.slice(0, gone).map((p) => p.evaluate((id) => { const s = window.state(); return s.consuming.every((c) => c.peer !== id) && !s.peers.includes(id); }, gonePeer)))).every(Boolean), 10000));
  ok('...and the others keep receiving the rest', await until(async () => (await Promise.all(pages.slice(0, gone).map((p) => p.evaluate(() => window.stats())))).every((s) => s.inV.length >= N - 2), 10000));
  ok('the person who left is told the call is over for them', await until(async () => (await pages[gone].evaluate(() => window.ended())) === true, 5000));
  // the worker is told to forget its keys when the page leaves (the message is ordered before this one, so the answer shows it)
  const wLeft = await pages[gone].evaluate(() => window.workerCounts()), wStay = await pcounts(pages[0]);
  ok('the page that left has had its worker wiped (no space, no epoch, no key)', wLeft && wLeft.space === null && wLeft.current === null && wLeft.epochs.length === 0, JSON.stringify(wLeft && { space: wLeft.space, current: wLeft.current, epochs: wLeft.epochs }));
  ok('...while a page still in the call holds its key (the same question, a different answer)', wStay.space === SPACE && wStay.current === EPOCH + (N === 4 ? 4 : 2) && wStay.epochs.length === (N === 4 ? 5 : 3) && Array.from({ length: N === 4 ? 5 : 3 }, (_, k) => k).every((k) => wStay.epochs.includes(EPOCH + k)), JSON.stringify({ space: wStay.space, current: wStay.current, epochs: wStay.epochs }));
  ok('the media server holds nothing of the one who left', !!gonePeer && er.stats().transports === 2 * (N - 1) && [...er.transports.values()].every((t) => t.peerId !== gonePeer));

  // everybody leaves
  for (let i = 0; i < gone; i++) await pages[i].evaluate(() => window.leave());
  ok('when everybody has left the room is closed and the media server holds nothing', await until(() => relay.rooms.size === 0 && relay.sessions.size === 0 && engine.rooms.size === 0, 10000));
  ok('no page raised an error', pageErrors.length === 0, pageErrors.join(' | '));
  ok('the relay logged no error', !relayLog.some((l) => /^error/.test(l)), relayLog.filter((l) => /^(error|warn)/.test(l)).join(' | '));
} finally {
  await browser.close().catch(() => {}); srv.close();
  await relay.close().catch(() => {}); await engine.close().catch(() => {}); await host.close().catch(() => {});
  fs.rmSync(scratch, { recursive: true, force: true });
}
console.log('NOT shown by this run: a real camera or microphone, a second machine or a real network (no loss, no NAT, no TLS), anything about CPU limits (one run, one machine), a removed member being cut off mid-call, a layer switch under a key change, a person re-added after a removal, a relay operator reading frames, a modified client sending in the clear.');
done('real-call (' + N + ' people, ' + W + 'x' + H + ')');
process.exit(process.exitCode || 0);

// the room's id for a person, by their identity (hello says who you are; the page's `you` is that identity)
function idOfPeer(room, did) { const p = room.byDid.get(did); return p ? p.id : ''; }
