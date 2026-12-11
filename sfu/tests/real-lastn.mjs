// Last-N and speakers in a REAL call: a real keo-server host, a real keo-sfu relay with the real media worker (told to let only 2 audio and 2 video streams flow to each person), and N headless
// browsers on real WebRTC over loopback, every frame sealed. Everybody starts silent; pages take turns speaking (a tone behind a gain), and the test reads what each page really receives (frames
// decoded, picture width, per consumer) beside what the relay says flows to each person (read in the same process).
//   node tests/real-lastn.mjs [--n 4] [--w 960] [--h 540]
// Needs what tests/real-call.mjs needs (the media worker fetched, `node_modules` here, a folder holding node_modules/playwright-core: KEO_PLAYWRIGHT_DIR). Headless. It checks that the rules
// WORK; it is not a capacity measurement (loopback, one machine, a drawn camera, a tone for a voice). What it does not show is written at the end of the output.
import { createRequire } from 'node:module';
import http from 'node:http';
import net from 'node:net';
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { fileURLToPath } from 'node:url';
import { build } from 'esbuild';

const here = path.dirname(fileURLToPath(import.meta.url)), root = path.join(here, '..');
const arg = (k, d) => { const i = process.argv.indexOf('--' + k); return i < 0 ? d : process.argv[i + 1]; };
const N = +arg('n', 4), W = +arg('w', 960), H = +arg('h', 540), KBPS = [300, 900, 2400];
const LIM = { audio: 2, video: 2 }, HOLD = 1500;
if (N < 4) { console.error('this test needs at least 4 people'); process.exit(2); }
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
const scratch = fs.mkdtempSync(path.join(root, 'scratch', 'lastn-'));
await build({ entryPoints: [path.join(here, 'page', 'real-call-page.mjs')], bundle: true, format: 'iife', outfile: path.join(scratch, 'page.js'), logLevel: 'error' });
await build({ entryPoints: [path.join(root, 'client', 'keo-frame-worker.mjs')], bundle: true, format: 'iife', outfile: path.join(scratch, 'frame-worker.js'), logLevel: 'error' });

// ---- the host and the relay
const secret = crypto.randomBytes(32), hostPort = await freePort(), relayPort = await freePort();
const engine = await MediasoupEngine.create({ workerBin: chk.path, listenIp: '127.0.0.1', rtcMinPort: 42000, rtcMaxPort: 42999, logLevel: 'warn', speakerIntervalMs: 500 });
const relayLog = [];
const relay = await createRelay({ host: 'localhost:' + hostPort, secret, engine, maxPeers: N + 2, port: relayPort, allowUnencryptedMedia: true, lastN: LIM, speakers: { max: 3, holdMs: HOLD }, log: (l, t) => relayLog.push(l + ' ' + t) });
const host = await start({ dataDir: path.join(scratch, 'host'), dev: true, port: hostPort, relay: { secret, url: relay.url } });

const SPACE = 'club@' + host.host, EPOCH = 3, KEYHEX = crypto.randomBytes(32).toString('hex');
let last = 0; const now = () => (last = Math.max(last + 1, Date.now()));
const call = async (method, p, body) => { const r = await fetch(host.url + p, { method, body: body === undefined ? undefined : JSON.stringify(body) }); const text = await r.text(); let json = null; try { json = JSON.parse(text); } catch (e) { /* not JSON */ } return { status: r.status, json, text }; };
const person = async () => { const id = await I.makeIdentity({ time: Date.now() - 2 * HOUR }); return { id, cert: await I.signInCert(id, { aud: host.origin, now: Date.now() - MIN }) }; };
let cx = null;
const event = async (who, type, body) => { const m = await I.statement(who.id, who.cert, { aud: host.origin, purpose: cl.EVENT_PURPOSE, cx: type === 'genesis' ? null : cx, type, body }, { time: now() }); const r = await call('POST', '/c/club/events', m); if (r.status === 200 && type === 'genesis') cx = r.json.cx; return r; };
const ticketFor = async (who) => call('POST', '/c/club/call', await I.statement(who.id, who.cert, { aud: host.origin, purpose: PURPOSE, name: 'club' }, { time: now() }));
const people = []; for (let i = 0; i < N; i++) people.push(await person());
ok('setup: a constellation of ' + N + ' members', (await event(people[0], 'genesis', { name: 'club', host: host.host, policy: { join: 'open' } })).status === 200 && (await Promise.all(people.slice(1).map(async (p) => (await event(p, 'member-join', {})).status))).every((s) => s === 200));

// ---- what the relay itself says flows to each person (it runs in this process)
const theRoom = () => [...relay.rooms.values()][0];
let ids = [];                                    // the room's id of each page
const idx = (peerId) => ids.indexOf(peerId);
const relayFlow = (i, kind) => {                 // the pages whose `kind` stream the relay is sending to page i, sorted
  const room = theRoom(), peer = room && room.peers.get(ids[i]); if (!peer) return [];
  return [...peer.flowing].filter((cid) => peer.kinds.get(cid) === kind).map((cid) => idx(room.producers.get(peer.consumers.get(cid)).peer.id)).sort();
};
const worst = { audio: 0, video: 0 };            // the most the relay ever had flowing to one person, sampled every 100 ms for the whole run
const watcher = setInterval(() => { const room = theRoom(); if (!room) return; for (const peer of room.peers.values()) for (const k of ['audio', 'video']) { const n = [...peer.flowing].filter((cid) => peer.kinds.get(cid) === k).length; if (n > worst[k]) worst[k] = n; } }, 100);

// ---- the browsers
const srv = http.createServer((q, s) => { if (q.url === '/frame-worker.js') { s.setHeader('content-type', 'text/javascript'); return s.end(fs.readFileSync(path.join(scratch, 'frame-worker.js'))); } s.setHeader('content-type', 'text/html'); s.end('<!doctype html><title>call</title>'); });
await new Promise((r) => srv.listen(0, '127.0.0.1', r));
const pageOrigin = 'http://127.0.0.1:' + srv.address().port;
const browser = await chromium.launch({ headless: true, channel: 'chromium', args: ['--autoplay-policy=no-user-gesture-required', '--allow-loopback-in-peer-connection', '--disable-features=WebRtcHideLocalIpsWithMdns'] });
const pages = [], pageErrors = [];
const fs_ = (i) => pages[i].evaluate(() => window.followState());
const sets = async (i) => { const s = await fs_(i); const by = (k) => s.filter((e) => e.kind === k && e.flowing).map((e) => idx(e.peer)).sort(); return { audio: by('audio'), video: by('video'), all: s }; };
const J = (x) => JSON.stringify(x);
// frames and bytes a page took from each peer over `ms`, by consumer: { video: { peerIndex: { fps, w } }, audio: { peerIndex: { pps } } }
const rates = async (i, ms) => {
  const a = await fs_(i); await sleep(ms); const b = await fs_(i), sec = ms / 1000, out = { video: {}, audio: {} };
  for (const e of b) { const e0 = a.find((x) => x.consumer === e.consumer) || { dec: 0, packets: 0 }; (out[e.kind][idx(e.peer)] = e.kind === 'video' ? { fps: (e.dec - e0.dec) / sec, w: e.w, flowing: e.flowing, layer: e.layer } : { pps: (e.packets - e0.packets) / sec, flowing: e.flowing }); }
  return out;
};
const moving = (r, kind, who) => who.every((p) => r[kind][p] && (kind === 'video' ? r[kind][p].fps >= 5 : r[kind][p].pps >= 20));
const idle = (r, kind, who) => who.every((p) => !r[kind][p] || (kind === 'video' ? r[kind][p].fps <= 0.5 : r[kind][p].pps <= 1));
const others = (i) => Array.from({ length: N }, (_, k) => k).filter((k) => k !== i);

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
    const t = await ticketFor(people[i]);
    joined.push(await pages[i].evaluate((o) => window.go(o), { relay: relay.url, ticket: t.json.ticket, who: 'p' + i, send: true, w: W, h: H, kbps: KBPS, sim: true, speaking: false, follow: { fullUpTo: 1 }, e2ee: { space: SPACE, epoch: EPOCH, keyHex: KEYHEX } }).catch((e) => ({ error: String(e).slice(0, 200) })));
  }
  ok('every page joined, sealed, silent and sending', joined.every((j) => j && j.sending === true), J(joined.filter((j) => !j || !j.sending)));
  ids = await Promise.all(pages.map((p) => p.evaluate(() => window.peerId())));

  // ---- phase 0: nobody speaks: every page holds every stream (paused) and takes only the limit
  const all = 2 * (N - 1);
  ok('every page has made all ' + all + ' consumers and the controller holds them (paused until chosen)', await until(async () => (await Promise.all(pages.map((_, i) => fs_(i)))).every((s) => s.length === all), 40000), J(await Promise.all(pages.map((_, i) => fs_(i).then((s) => s.length)))) + ' ' + J(await Promise.all(pages.map((p) => p.evaluate(() => window.log().filter((l) => /error|failed/.test(l)))))));
  ok('...and each page is taking exactly 2 video and 2 audio streams (the limits), the same as the relay says it sends', await until(async () => { for (let i = 0; i < N; i++) { const s = await sets(i); if (s.video.length !== 2 || s.audio.length !== 2 || J(s.video) !== J(relayFlow(i, 'video')) || J(s.audio) !== J(relayFlow(i, 'audio'))) return false; } return true; }, 30000),
    J(await Promise.all(pages.map(async (_, i) => ({ page: await sets(i).then((s) => ({ v: s.video, a: s.audio })), relay: { v: relayFlow(i, 'video'), a: relayFlow(i, 'audio') } })))));
  const topUp = await until(async () => (await Promise.all(pages.map((p) => p.evaluate(() => window.stats())))).every((x) => x.outV.some((l) => l.rid === 'r2' && l.bytes > 0)), 60000);
  console.log('top layer of every sender sending (a wait, not a measurement of the ramp): ' + topUp);
  await sleep(4000);
  { const r = await rates(0, 5000), s = await sets(0), notTaken = others(0).filter((p) => s.video.indexOf(p) < 0), notHeard = others(0).filter((p) => s.audio.indexOf(p) < 0);
    ok('page 0 really receives the two it is given (video at 5 frames a second or more, audio packets flowing) ...', moving(r, 'video', s.video) && moving(r, 'audio', s.audio), J(r));
    ok('...and nothing at all from the others (video at most 0.5 frames a second, audio at most 1 packet a second)', idle(r, 'video', notTaken) && idle(r, 'audio', notHeard), J(r)); }
  ok('nobody is reported as speaking while everybody is silent (the relay\'s list and every page\'s copy are empty)', theRoom().speakers.list().length === 0 && (await Promise.all(pages.map((p) => p.evaluate(() => window.speakersSeen())))).every((s) => s.length === 0));

  // ---- phase 1: page N-1 starts to speak
  const A = N - 1, tSpeak = Date.now();
  await pages[A].evaluate(() => window.setSpeaking(true));
  const heard = await until(() => theRoom().speakers.list().join() === ids[A], 15000);
  const tHeard = Date.now() - tSpeak;
  ok('the relay notices the speaker from the SEALED audio (the level is in the packet header, not in the frame) and says so', heard, J(theRoom().speakers.list()));
  ok('...and every page is told, the speaker too', await until(async () => (await Promise.all(pages.map((p) => p.evaluate(() => window.speakersSeen())))).every((s) => s.join() === ids[A]), 5000));
  const tFlow0 = Date.now();
  ok('every other page now takes the speaker\'s audio and video', await until(async () => { for (const i of others(A)) { const s = await sets(i); if (s.video.indexOf(A) < 0 || s.audio.indexOf(A) < 0) return false; } return true; }, 15000));
  console.log('one run, loopback, a tone behind a gain: the relay listed the speaker ' + tHeard + ' ms after the page opened its gain, and every listener held their audio and video ' + (Date.now() - tSpeak) + ' ms after it (' + (Date.now() - tFlow0) + ' ms after the relay\'s list) (polled every 100 ms; the relay looks every 500 ms)');
  await sleep(3000);
  for (const i of others(A)) {
    const r = await rates(i, 4000), s = await sets(i);
    ok('page ' + i + ': the speaker is decoded (video 5+ fps, audio flowing) and still only 2 video and 2 audio flow', moving(r, 'video', [A]) && moving(r, 'audio', [A]) && s.video.length === 2 && s.audio.length === 2 && J(s.video) === J(relayFlow(i, 'video')), J({ r, s: { v: s.video, a: s.audio } }));
    if (i === 0) {
      const other = s.video.filter((p) => p !== A)[0];
      ok('page 0: the speaker\'s picture is the big one (the top layer, nearly the full width) and the other person\'s is the small one (a quarter)', topUp && r.video[A].w >= W * 0.9 && r.video[other].w <= W / 4 + 8 && r.video[other].w > 0, J(r.video));
    }
  }

  // ---- phase 2: the speaker stops, another starts; the first stays in view (the last N speakers)
  const B = N - 2;
  await pages[A].evaluate(() => window.setSpeaking(false)); await pages[B].evaluate(() => window.setSpeaking(true));
  ok('the relay\'s list becomes just the new speaker once the old one has been quiet for the hold', await until(() => theRoom().speakers.list().join() === ids[B], 15000), J(theRoom().speakers.list().map(idx)));
  for (const i of [0, 1].filter((x) => x !== A && x !== B)) {
    ok('page ' + i + ' takes the new speaker and KEEPS the one who just stopped (video and audio)', await until(async () => { const s = await sets(i); return s.video.indexOf(B) >= 0 && s.video.indexOf(A) >= 0 && s.audio.indexOf(B) >= 0 && s.audio.indexOf(A) >= 0; }, 15000), J(await sets(0).then((s) => ({ v: s.video, a: s.audio }))));
  }
  // ---- phase 3: a third person speaks too: the one who stopped longest ago goes
  const C = 0;
  await pages[C].evaluate(() => window.setSpeaking(true));
  ok('the relay lists both speakers, the newest first', await until(() => theRoom().speakers.list().join() === ids[C] + ',' + ids[B], 15000), J(theRoom().speakers.list().map(idx)));
  const watcher3 = 1;       // a page that is none of the speakers sees the two speakers and nobody else
  ok('a page that is not speaking takes the two people speaking now, and the one who spoke before them is let go', await until(async () => { const s = await sets(watcher3); return J(s.video) === J([C, B].sort()) && J(s.audio) === J([C, B].sort()); }, 15000), J(await sets(watcher3).then((s) => ({ v: s.video, a: s.audio }))));
  { const r = await rates(watcher3, 4000);
    ok('...really: the two are decoded, and the one let go sends that page nothing (video 0.5 fps or less, audio 1 packet a second or less)', moving(r, 'video', [C, B]) && moving(r, 'audio', [C, B]) && idle(r, 'video', [A]) && idle(r, 'audio', [A]), J(r)); }
  ok('the relay and the page agree on whom that page is sent', J((await sets(watcher3)).video) === J(relayFlow(watcher3, 'video')) && J((await sets(watcher3)).audio) === J(relayFlow(watcher3, 'audio')));

  // ---- phase 4: pinning
  const pinner = watcher3, pinned = A;
  ok('(the one pinned is not in view now)', (await sets(pinner)).video.indexOf(pinned) < 0);
  await pages[pinner].evaluate((p) => window.pin(p), ids[pinned]);
  ok('page ' + pinner + ' pins somebody out of view: their video comes at once, in place of the one claimed least, and still only 2 flow', await until(async () => { const s = await sets(pinner); return s.video.indexOf(pinned) >= 0 && s.video.length === 2; }, 15000), J(await sets(pinner).then((s) => s.video)));
  { await sleep(6000); const r = await rates(pinner, 4000), s = await sets(pinner), small = s.video.filter((p) => p !== pinned)[0];
    ok('...the pinned picture is moving and at the top layer, the other is small', r.video[pinned].fps >= 5 && topUp && r.video[pinned].w >= W * 0.9 && r.video[small].w <= W / 4 + 8, J(r.video)); }
  await pages[pinner].evaluate(() => window.pin(null));
  ok('unpinning lets them go again (the speakers come back, the pinned stays only if nobody displaces them)', await until(async () => { const s = await sets(pinner); return J(s.video) === J([C, B].sort()); }, 15000), J(await sets(pinner).then((s) => s.video)));

  // ---- phase 5: the limit is the relay's, not the page's
  { const s = await fs_(pinner), idle2 = s.find((e) => e.kind === 'video' && !e.flowing), idleA = s.find((e) => e.kind === 'audio' && !e.flowing);
    const before = { v: relayFlow(pinner, 'video'), a: relayFlow(pinner, 'audio') };
    const rv = await pages[pinner].evaluate((c) => window.rawRpc('resumeConsumer', { consumerId: c }), idle2.consumer), ra = await pages[pinner].evaluate((c) => window.rawRpc('resumeConsumer', { consumerId: c }), idleA.consumer);
    ok('a page that ignores the rules and asks the relay for a third video stream is refused (409) in words, and so for a third audio stream', rv.ok === false && rv.status === 409 && /video/.test(rv.error) && ra.ok === false && ra.status === 409 && /audio/.test(ra.error), J({ rv, ra }));
    ok('...and nothing changed for it', J(before) === J({ v: relayFlow(pinner, 'video'), a: relayFlow(pinner, 'audio') }) && J(before.v) === J((await sets(pinner)).video));
    const pa = await pages[pinner].evaluate((c) => window.rawRpc('pauseConsumer', { consumerId: c }), idle2.consumer);
    ok('pausing one that is not flowing is harmless', pa.ok === true && J(relayFlow(pinner, 'video')) === J(before.v)); }

  // ---- phase 6: everybody goes quiet: nobody is dropped, nothing changes
  const beforeQuiet = await Promise.all(pages.map(async (_, i) => { const s = await sets(i); return J({ v: s.video, a: s.audio }); }));
  for (const i of [A, B, C]) await pages[i].evaluate(() => window.setSpeaking(false));
  ok('when everybody is quiet the relay\'s list empties by itself', await until(() => theRoom().speakers.list().length === 0, 15000));
  await sleep(2000);
  const afterQuiet = await Promise.all(pages.map(async (_, i) => { const s = await sets(i); return J({ v: s.video, a: s.audio }); }));
  ok('...and nobody\'s picture or sound was taken away for it (the last speakers stay)', J(beforeQuiet) === J(afterQuiet), J({ beforeQuiet, afterQuiet }));

  // ---- phase 7: a speaker leaves in the middle of speaking
  await pages[B].evaluate(() => window.setSpeaking(true));
  ok('(a speaker is on the list again)', await until(() => theRoom().speakers.list().join() === ids[B], 15000));
  await pages[B].evaluate(() => window.leave());
  ok('a speaker who leaves is dropped from the list at once, and the relay tells the people left', await until(() => theRoom().speakers.list().length === 0 && theRoom().size === N - 1, 10000) && await until(async () => (await Promise.all(others(B).map((i) => pages[i].evaluate(() => window.speakersSeen())))).every((s) => s.length === 0), 5000));
  ok('...and the others still take 2 video and 2 audio each, none of them from the one who left', await until(async () => { for (const i of others(B)) { const s = await sets(i); const have = others(i).filter((k) => k !== B).length; if (s.video.length !== Math.min(2, have) || s.audio.length !== Math.min(2, have) || s.video.indexOf(B) >= 0 || s.audio.indexOf(B) >= 0) return false; } return true; }, 15000));

  // ---- the whole run
  ok('over the whole run the relay never had more than 2 video or 2 audio streams flowing to one person (sampled every 100 ms)', worst.video === LIM.video && worst.audio === LIM.audio, J(worst));
  const wc = await Promise.all(others(B).map((i) => pages[i].evaluate(() => window.workerCounts())));
  ok('every page that stayed sealed and opened frames, and dropped none (pausing and resuming did not break the sealing)', wc.every((w) => w.counts.sealed > 0 && w.counts.opened > 0 && Object.keys(w.counts.dropped).length === 0), J(wc.map((w) => w.counts)));
  for (const i of others(B)) await pages[i].evaluate(() => window.leave());
  ok('when everybody has left the room is closed and the media server holds nothing', await until(() => relay.rooms.size === 0 && relay.sessions.size === 0 && engine.rooms.size === 0, 10000));
  ok('no page raised an error', pageErrors.length === 0, pageErrors.join(' | '));
  ok('the relay logged no error', !relayLog.some((l) => /^error/.test(l)), relayLog.filter((l) => /^(error|warn)/.test(l)).join(' | '));
} finally {
  clearInterval(watcher);
  await browser.close().catch(() => {}); srv.close();
  await relay.close().catch(() => {}); await engine.close().catch(() => {}); await host.close().catch(() => {});
  fs.rmSync(scratch, { recursive: true, force: true });
}
console.log('NOT shown by this run: a real camera or microphone (a drawn picture and a tone behind a gain: no speech, no noise, no echo), a second machine or a real network, more than ' + N + ' people in a call, how many people one worker can carry with last-N (no capacity figure), a person who speaks only in short bursts, two people speaking at the very same moment, a browser other than the one used.');
done('real-lastn (' + N + ' people, ' + W + 'x' + H + ')');
process.exit(process.exitCode || 0);
