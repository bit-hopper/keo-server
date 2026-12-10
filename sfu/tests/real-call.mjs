// A real call: a REAL keo-server host (its own code, a scratch database), a REAL keo-sfu relay with the REAL media worker, and N headless browsers on real WebRTC over loopback.
//   node tests/real-call.mjs [--n 4] [--w 1280] [--h 720] [--kbps 300,900,2400] [--warm 8] [--secs 6]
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

// ---- the host and the relay
const secret = crypto.randomBytes(32), hostPort = await freePort(), relayPort = await freePort();
const engine = await MediasoupEngine.create({ workerBin: chk.path, listenIp: '127.0.0.1', rtcMinPort: 41000, rtcMaxPort: 41999, logLevel: 'warn' });
const relayLog = [];
const relay = await createRelay({ host: 'localhost:' + hostPort, secret, engine, maxPeers: Math.max(8, N), port: relayPort, allowUnencryptedMedia: true, log: (l, t) => relayLog.push(l + ' ' + t) });
const host = await start({ dataDir: path.join(scratch, 'host'), dev: true, port: hostPort, relay: { secret, url: relay.url } });
ok('the host and the relay agree on the host\'s name', host.host === 'localhost:' + hostPort);

let last = 0; const now = () => (last = Math.max(last + 1, Date.now()));
const call = async (method, p, body) => { const r = await fetch(host.url + p, { method, body: body === undefined ? undefined : JSON.stringify(body) }); const text = await r.text(); let json = null; try { json = JSON.parse(text); } catch (e) { /* not JSON */ } return { status: r.status, json, text }; };
const person = async () => { const id = await I.makeIdentity({ time: Date.now() - 2 * HOUR }); return { id, cert: await I.signInCert(id, { aud: host.origin, now: Date.now() - MIN }) }; };
let cx = null;
const event = async (who, type, body) => { const m = await I.statement(who.id, who.cert, { aud: host.origin, purpose: cl.EVENT_PURPOSE, cx: type === 'genesis' ? null : cx, type, body }, { time: now() }); const r = await call('POST', '/c/club/events', m); if (r.status === 200 && type === 'genesis') cx = r.json.cx; return r; };
const ticketFor = async (who) => call('POST', '/c/club/call', await I.statement(who.id, who.cert, { aud: host.origin, purpose: PURPOSE, name: 'club' }, { time: now() }));

const people = []; for (let i = 0; i <= N; i++) people.push(await person());   // the last one is never a member
const stranger = people.pop();
ok('setup: a constellation of ' + N + ' members', (await event(people[0], 'genesis', { name: 'club', host: host.host, policy: { join: 'open' } })).status === 200 && (await Promise.all(people.slice(1).map(async (p) => (await event(p, 'member-join', {})).status))).every((s) => s === 200));
const strangerTicket = await ticketFor(stranger);
ok('a person who is not a member is given no ticket by the host (422, with the host words)', strangerTicket.status === 422, strangerTicket.status + ' ' + strangerTicket.text);

// ---- the browsers
const srv = http.createServer((q, s) => { s.setHeader('content-type', 'text/html'); s.end('<!doctype html><title>call</title>'); });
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
    joined.push(await pages[i].evaluate((o) => window.go(o), { relay: relay.url, ticket: t.json.ticket, who: 'p' + i, send: true, w: W, h: H, kbps: KBPS, sim: true }).catch((e) => ({ error: String(e).slice(0, 200) })));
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
    if (b[i].inA !== N - 1) audioOk = false;
    const rids = b[i].outV.filter((l) => l.bytes > 0).map((l) => l.rid).sort().join(); if (rids !== 'r0,r1,r2') layersOk = false;
  }
  ok('every page receives ' + (N - 1) + ' video streams and ' + (N - 1) + ' audio streams', streamsOk && audioOk, JSON.stringify(b.map((x) => ({ inA: x.inA, inV: x.inV.map((v) => v.ssrc + ':' + v.bytes + ':' + v.dec + ':' + v.w) }))));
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

  // what the relay refuses a person who is in the call
  const mineId = joined[0].videoId;
  ok('a person cannot take their own video (404)', /^404/.test(await pages[0].evaluate((id) => window.consumeRefused(id), mineId)));
  ok('a person cannot close somebody else\'s video (404), and it keeps flowing', (await pages[1].evaluate((id) => window.rawRpc('closeProducer', { producerId: id }), mineId)).status === 404 && (await pages[2].evaluate((id) => window.state().producers.includes(id), mineId)));
  ok('a call the relay does not know is 400', (await pages[1].evaluate(() => window.rawRpc('format-disk', {}))).status === 400);

  // somebody leaves
  const gone = N - 1, goneId = joined[gone].you;
  const room = [...relay.rooms.values()][0], er = room.engineRoom;
  const gonePeer = idOfPeer(room, goneId);   // the room's id for them, read before they go (the room forgets it)
  await pages[gone].evaluate(() => window.leave());
  ok('when a person leaves the others are told, and their streams are dropped', await until(async () => (await Promise.all(pages.slice(0, gone).map((p) => p.evaluate((id) => { const s = window.state(); return s.consuming.every((c) => c.peer !== id) && !s.peers.includes(id); }, gonePeer)))).every(Boolean), 10000));
  ok('...and the others keep receiving the rest', await until(async () => (await Promise.all(pages.slice(0, gone).map((p) => p.evaluate(() => window.stats())))).every((s) => s.inV.length >= N - 2), 10000));
  ok('the person who left is told the call is over for them', await until(async () => (await pages[gone].evaluate(() => window.ended())) === true, 5000));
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
console.log('NOT shown by this run: a real camera or microphone, a second machine or a real network (no loss, no NAT, no TLS), anything about CPU limits (one run, one machine), a removed member being cut off mid-call, frame encryption.');
done('real-call (' + N + ' people, ' + W + 'x' + H + ')');
process.exit(process.exitCode || 0);

// the room's id for a person, by their identity (hello says who you are; the page's `you` is that identity)
function idOfPeer(room, did) { const p = room.byDid.get(did); return p ? p.id : ''; }
