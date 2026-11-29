'use strict';
// Real processes: the command line, a host killed in the middle of a write, and two hosts on one database. Every child process is started
// here and stopped here by its own handle (never by name). A SIGKILL ends a process without letting it finish anything, which tests what the
// database does when the process dies; it is NOT a power cut (the operating system's file cache survives a process kill), so durability
// against a power failure is not shown by this file.
const fs = require('fs'), path = require('path'), net = require('net'), { spawn } = require('child_process');
const { DatabaseSync } = require('node:sqlite');
const { ok, done } = require('./helpers/check.js');
const { mkKit, MIN, HOUR } = require('./helpers/hostkit.js');
const hd = require('../lib/handles.js');
const cl = require('../lib/clog.js');
const names = require('../lib/names.js');
const { LogBook } = require('../lib/logbook.js');

const BIN = path.join(__dirname, '..', 'bin', 'keo-server.js');
const children = new Set();
const freePort = () => new Promise((res) => { const s = net.createServer(); s.listen(0, '127.0.0.1', () => { const p = s.address().port; s.close(() => res(p)); }); });
function run(args) {                                   // a host as a child process: resolves when it prints its listening line, or exits
  const child = spawn(process.execPath, ['--no-warnings', BIN, ...args], { stdio: ['ignore', 'pipe', 'pipe'] });
  children.add(child);
  let out = '', err = '';
  const h = { child, pid: child.pid, out: () => out, err: () => err, url: null, exited: null };
  h.exit = new Promise((res) => child.on('exit', (code, sig) => { h.exited = { code, sig }; children.delete(child); res(h.exited); }));
  child.stdout.on('data', (d) => { out += d; const m = /listening on (http:\/\/127\.0\.0\.1:\d+)/.exec(out); if (m && !h.url) { h.url = m[1]; h.resolve && h.resolve(h); } });
  child.stderr.on('data', (d) => (err += d));
  h.ready = new Promise((res) => { h.resolve = res; h.exit.then(() => res(h)); setTimeout(() => res(h), 15000); });
  h.kill = () => { try { child.kill('SIGKILL'); } catch (e) { /* gone */ } return h.exit; };
  return h;
}
const mkdir = (p) => { fs.mkdirSync(p, { recursive: true }); return p; };

(async () => {
  const root = fs.mkdtempSync(path.join(mkdir(path.join(__dirname, '..', 'scratch')), 'proc-'));
  try {
    // ================================================================================================================
    // 1. The command line
    // ================================================================================================================
    let h = run([]); let x = await h.exit;
    ok('no --data: exits with code 2 and prints how to use it', x.code === 2 && /usage/.test(h.err()), JSON.stringify(x) + h.err().slice(0, 80));
    h = run(['--data', path.join(root, 'c1'), '--host', 'localhost']); x = await h.exit;
    ok('a test host name without --dev is refused, with a sentence', x.code === 1 && /testing only/.test(h.err()), JSON.stringify(x) + h.err().slice(0, 120));
    h = run(['--data', path.join(root, 'c2')]); x = await h.exit;
    ok('no --host and no --dev: refused, and it says a host name is needed', x.code === 1 && /host name is needed/.test(h.err()), JSON.stringify(x) + h.err().slice(0, 120));
    mkdir(path.join(root, 'c3')); fs.writeFileSync(path.join(root, 'c3', 'host-key.seed'), 'abcd\n');
    h = run(['--data', path.join(root, 'c3'), '--dev']); x = await h.exit;
    ok('a seed file of the wrong size is refused rather than used', x.code === 1 && /not 32 bytes/.test(h.err()), JSON.stringify(x) + h.err().slice(0, 120));
    { const p = await freePort(); const first = run(['--data', path.join(root, 'c4'), '--dev', '--port', String(p), '--host', 'localhost:' + p]); await first.ready;
      const second = run(['--data', path.join(root, 'c5'), '--dev', '--port', String(p), '--host', 'localhost:' + p]); const sx = await second.exit;
      ok('a port that is in use is refused, and the first host is unharmed', first.url && sx.code === 1 && /EADDRINUSE|address already in use/i.test(second.err()) && (await fetch(first.url + '/.well-known/keo/host.json')).status === 200, JSON.stringify(sx) + second.err().slice(0, 140));
      await first.kill(); }
    { // a real (non-dev) host name: its origin is https, and a person whose certificate names that origin can claim a name through plain http on loopback
      const p = await freePort(); const prod = run(['--data', path.join(root, 'c6'), '--host', 'tinylil.world', '--port', String(p)]); await prod.ready;
      const rec = await (await fetch(prod.url + '/.well-known/keo/host.json')).json();
      ok('a real host name is accepted without --dev and the record names it', prod.url && rec.host === 'tinylil.world', prod.err().slice(0, 100));
      const kit = mkKit(() => ({ url: prod.url }), () => Date.now());
      const who = await kit.person([names.originOf('tinylil.world')]);
      const r = await kit.call('POST', '/handles', { body: await kit.say(who, names.originOf('tinylil.world'), { purpose: hd.CLAIM_PURPOSE, name: 'someone' }) });
      ok('...and takes a claim for https://tinylil.world: the origin in a certificate is https for a real host', r.status === 200 && r.json.address === 'someone@tinylil.world', r.text.slice(0, 120));
      const wrong = await kit.person(['http://tinylil.world']);
      const r2 = await kit.call('POST', '/handles', { body: await kit.say(wrong, 'http://tinylil.world', { purpose: hd.CLAIM_PURPOSE, name: 'someone2' }) });
      ok('...but not for http://tinylil.world', r2.status === 422 && /another host/.test(r2.json.error), r2.text.slice(0, 120));
      await prod.kill(); }

    // ================================================================================================================
    // 2. A host killed in the middle of a write, three times
    // ================================================================================================================
    { const P = await freePort(), host = 'localhost:' + P, AUD = names.originOf(host), dir = path.join(root, 'crash');
      const args = ['--data', dir, '--dev', '--port', String(P), '--host', host];
      let H = run(args); await H.ready;
      let base = H.url;
      const kit = mkKit(() => ({ url: base }), () => Date.now());
      const alice = await kit.person([AUD]);
      const post = async (cx, text) => { try { return await kit.call('POST', '/c/crash/events', { body: await kit.say(alice, AUD, { purpose: cl.EVENT_PURPOSE, cx, type: 'post', body: { kind: 'text', text } }) }); } catch (e) { return { status: 0 }; } };
      let r = await kit.call('POST', '/c/crash/events', { body: await kit.say(alice, AUD, { purpose: cl.EVENT_PURPOSE, cx: null, type: 'genesis', body: { name: 'crash', host, policy: { join: 'open' } } }) });
      const cx = r.json.cx; let acked = 1;
      ok('the constellation to be crashed is started', r.status === 200 && cx);
      const readAll = async () => { let after = 0, entries = [], bundles = {}, page; do { page = await (await fetch(base + '/c/crash/log?after=' + after + '&limit=200')).json(); entries = entries.concat(page.entries); Object.assign(bundles, page.bundles); after = entries.length ? entries[entries.length - 1].receipt.seq : 0; } while (page.entries.length === 200); return { entries, bundles, page }; };
      for (let round = 1; round <= 3; round++) {
        // four writers at once, and a kill after a random short time
        let stop = false, okSeqs = [];
        const writer = async (w) => { for (let i = 0; !stop; i++) { const q = await post(cx, 'r' + round + 'w' + w + 'n' + i); if (q.status === 200) okSeqs.push(q.json.seq); else if (q.status === 0) return; } };
        const writers = [1, 2, 3, 4].map(writer);
        await new Promise((res) => setTimeout(res, 400 + Math.floor(Math.random() * 600)));
        await H.kill(); stop = true; await Promise.all(writers);
        acked += okSeqs.length;
        // the database file, with nothing running on it
        const db = new DatabaseSync(path.join(dir, 'host.sqlite'));
        const integ = db.prepare('PRAGMA integrity_check').get(); const n = db.prepare('SELECT COUNT(*) AS c, MAX(seq) AS m FROM entries').get(); const st = JSON.parse(db.prepare('SELECT state FROM cx WHERE name = ?').get('crash').state);
        db.close();
        ok('round ' + round + ': after the kill the database passes its own integrity check', integ.integrity_check === 'ok', JSON.stringify(integ));
        ok('round ' + round + ': entries are contiguous (' + n.c + ' of them) and the stored state is the state at the last entry, not a step behind or ahead', n.c === n.m && st.seq === n.m, 'count ' + n.c + ' max ' + n.m + ' state.seq ' + st.seq);
        ok('round ' + round + ': every post the host had answered 200 to is still there (' + okSeqs.length + ' acknowledged this round)', okSeqs.every((s) => s <= n.m) && n.m >= acked, 'max acked ' + Math.max(0, ...okSeqs) + ' have ' + n.m + ' acked in total ' + acked);
        H = run(args); await H.ready; base = H.url;
        const { entries, bundles, page } = await readAll(); const book = new LogBook();
        const rep = await cl.replay(entries, bundles, { host, hostKeyZ32: page.hostKey.key, pin: (d, l) => book.offer(d, l) });
        ok('round ' + round + ': a reader replays everything the restarted host serves, clean', rep.ok === true && rep.entries === n.m && rep.disputed.length === 0, JSON.stringify(rep.error || ''));
        const q = await post(cx, 'after the crash ' + round);
        ok('round ' + round + ': the restarted host takes the next post in the right place, linked to the last receipt', q.status === 200 && q.json.seq === n.m + 1 && q.json.receipt.prev === rep.state.head, q.text.slice(0, 120));
        acked += 1;
      }
      await H.kill(); }

    // ================================================================================================================
    // 3. Two hosts (two processes) on one database
    // ================================================================================================================
    { const P = await freePort(), p1 = await freePort(), p2 = await freePort(), host = 'localhost:' + P, AUD = names.originOf(host), dir = path.join(root, 'two');
      const A = run(['--data', dir, '--dev', '--port', String(p1), '--host', host]); await A.ready;
      const B = run(['--data', dir, '--dev', '--port', String(p2), '--host', host]); await B.ready;
      ok('two processes started on one data folder', A.url && B.url && A.url !== B.url, A.err().slice(0, 100) + B.err().slice(0, 100));
      const kit = mkKit(() => ({ url: A.url }), () => Date.now());
      const alice = await kit.person([AUD]), bob = await kit.person([AUD]);
      let r = await kit.call('POST', '/c/two/events', { host: A, body: await kit.say(alice, AUD, { purpose: cl.EVENT_PURPOSE, cx: null, type: 'genesis', body: { name: 'two', host, policy: { join: 'open' } } }) });
      const cx = r.json.cx;
      await kit.call('POST', '/c/two/events', { host: B, body: await kit.say(bob, AUD, { purpose: cl.EVENT_PURPOSE, cx, type: 'member-join', body: {} }) });
      const bodies = []; for (let i = 0; i < 40; i++) bodies.push(await kit.say(i % 2 ? alice : bob, AUD, { purpose: cl.EVENT_PURPOSE, cx, type: 'post', body: { kind: 'text', text: 'p' + i } }));
      const rs = await Promise.all(bodies.map((b, i) => kit.call('POST', '/c/two/events', { host: i % 2 ? A : B, body: b })));
      const tally = {}; rs.forEach((q) => { tally[q.status] = (tally[q.status] || 0) + 1; });
      console.log('     (40 posts at once, half to each process: statuses ' + JSON.stringify(tally) + ')');
      const db = new DatabaseSync(path.join(dir, 'host.sqlite'));
      const n = db.prepare('SELECT COUNT(*) AS c, MAX(seq) AS m FROM entries').get(), st = JSON.parse(db.prepare('SELECT state FROM cx WHERE name = ?').get('two').state);
      db.close();
      const won = rs.filter((q) => q.status === 200).length;
      ok('nothing was lost or doubled: the entries are contiguous, the stored state matches the last one, and every 200 is an entry', n.c === n.m && st.seq === n.m && n.c === 2 + won, 'entries ' + n.c + ' max ' + n.m + ' state ' + st.seq + ' wins ' + won);
      const pg = await (await fetch(A.url + '/c/two/log?after=0&limit=200')).json(); const book = new LogBook();
      const rep = await cl.replay(pg.entries, pg.bundles, { host, hostKeyZ32: pg.hostKey.key, pin: (d, l) => book.offer(d, l) });
      ok('a reader replays what two processes wrote, clean', rep.ok === true && rep.disputed.length === 0, JSON.stringify(rep.error || rep.disputed));
      ok('no request was answered with a server error (a lost race is retried or refused cleanly)', !tally[500], JSON.stringify(tally));
      // names and constellations raced between the two processes
      { const ten = []; for (let i = 0; i < 10; i++) ten.push(await kit.person([AUD]));
        const bs = []; for (const p of ten) bs.push(await kit.say(p, AUD, { purpose: hd.CLAIM_PURPOSE, name: 'contested' }));
        const rs2 = await Promise.all(bs.map((b, i) => kit.call('POST', '/handles', { host: i % 2 ? A : B, body: b })));
        const t2 = {}; rs2.forEach((q) => { t2[q.status] = (t2[q.status] || 0) + 1; });
        ok('ten people claim one name at once, half through each process: exactly one gets it and nobody gets a server error', rs2.filter((q) => q.status === 200).length === 1 && !t2[500], JSON.stringify(t2));
        const d2 = new DatabaseSync(path.join(dir, 'host.sqlite')); const row = d2.prepare("SELECT did, status FROM handles WHERE name = 'contested'").all(); d2.close();
        const winner = rs2.findIndex((q) => q.status === 200);
        ok('...the one record names the winner', row.length === 1 && winner >= 0 && row[0].did === ten[winner].id.did && row[0].status === 'active'); }
      { let worst = 0, five = 0; const people = []; for (let i = 0; i < 15; i++) people.push(await kit.person([AUD]));
        const pairs = []; for (let i = 0; i < people.length; i++) pairs.push([await kit.say(people[i], AUD, { purpose: hd.CLAIM_PURPOSE, name: 'tw-' + i + 'a' }), await kit.say(people[i], AUD, { purpose: hd.CLAIM_PURPOSE, name: 'tw-' + i + 'b' })]);
        const all = await Promise.all(pairs.flatMap((pr, i) => [kit.call('POST', '/handles', { host: A, body: pr[0] }), kit.call('POST', '/handles', { host: B, body: pr[1] })]));
        five = all.filter((q) => q.status === 500).length;
        const d2 = new DatabaseSync(path.join(dir, 'host.sqlite'));
        for (const p of people) worst = Math.max(worst, d2.prepare("SELECT COUNT(*) AS c FROM handles WHERE did = ? AND status = 'active'").get(p.id.did).c);
        d2.close();
        ok('fifteen people each claim two names at once, one through each process: nobody ends with more than one active name, and no server error', worst === 1 && five === 0, 'most active names held by one person: ' + worst + ', 500s: ' + five); }
      { const a1 = await kit.person([AUD]), b1 = await kit.person([AUD]);
        const g = (who) => kit.say(who, AUD, { purpose: cl.EVENT_PURPOSE, cx: null, type: 'genesis', body: { name: 'dup', host, policy: { join: 'open' } } });
        const rs2 = await Promise.all([kit.call('POST', '/c/dup/events', { host: A, body: await g(a1) }), kit.call('POST', '/c/dup/events', { host: B, body: await g(b1) })]);
        const d2 = new DatabaseSync(path.join(dir, 'host.sqlite')); const cxRow = d2.prepare("SELECT cx FROM cx WHERE name = 'dup'").all(); const ents = cxRow.length ? d2.prepare('SELECT COUNT(*) AS c FROM entries WHERE cx = ?').get(cxRow[0].cx).c : 0; const orphans = d2.prepare("SELECT COUNT(*) AS c FROM entries WHERE cx NOT IN (SELECT cx FROM cx)").get().c; d2.close();
        ok('two people start one constellation at once, one through each process: one wins, the row and its entry agree, and no entry is left under another id (' + rs2.map((q) => q.status).join(',') + ')', rs2.filter((q) => q.status === 200).length === 1 && cxRow.length === 1 && ents === 1 && orphans === 0 && rs2.every((q) => q.status !== 500)); }
      await A.kill(); await B.kill(); }
  } finally {
    for (const c of children) { try { c.kill('SIGKILL'); } catch (e) { /* gone */ } }
    await new Promise((res) => setTimeout(res, 500));
    try { fs.rmSync(root, { recursive: true, force: true }); } catch (e) { console.log('(scratch folder not removed: ' + e.message + ')'); }
  }
  done('process');
})().catch((e) => { console.error('CRASH', e); for (const c of children) { try { c.kill('SIGKILL'); } catch (e2) { /* gone */ } } process.exit(1); });
