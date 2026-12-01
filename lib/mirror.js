'use strict';
// Keeping a copy of a constellation whose HOME is another host, so this host's own members can read it without going there.
//
// A mirror believes nothing the home host says beyond what it can check: every entry goes through clog.verifyEntry (the home host's
// signature on the receipt, the chain, the author's own signature, the rules). What it does with what it finds:
//   - a bad receipt, a broken chain, an entry that is not the one its receipt names, a page from another host: STOP. Nothing from that
//     pull is kept (one transaction, after the last entry), and the copy stays as it was.
//   - an entry whose author or rule fails (a post by a non-member, a replayed event, a missing proof): kept in the chain and recorded as
//     disputed, with no effect on the state.
//   - the host's key is not the one pinned for that host: STOP (a host that changes keys is a new host to everybody who pinned the old).
//   - a history that no longer matches what this copy already holds: each pull asks for ONE entry it already has, and if the home host's
//     answer for that place differs from the receipt held, both receipts are signed by the host and together are a proof of equivocation.
//     The copy is STOPPED (a flag in the store) until an operator clears it: it does not pick a side.
// What it cannot do: tell a host that is merely slow, or serving an older copy, from one that is withholding; notice a fork that only ever
// shows this copy ONE history (two readers must compare, clog.compareChains); stop the home host from refusing to serve it.
//
// SECURITY: this makes the host fetch an address a person chose. `resolve` maps a host name to a base URL; the default is https://<host>
// for a name that passes names.hostError. Unless o.allowPrivate (a --dev host), a name whose address is private, loopback, link-local or otherwise
// special-use is refused where the connection is made (netguard.js). Not covered there: a public host that itself forwards requests inward.
const kd = require('../vendor/keo-did.js');
const names = require('./names.js');
const hostkey = require('./hostkey.js');
const clog = require('./clog.js');
const netguard = require('./netguard.js');
const http = require('http');
const https = require('https');

const LIMIT = 200, MAX_PAGES = 5000, MAX_TEXT = 16 * 1024 * 1024, TIMEOUT_MS = 15000;

// One GET, or a POST when `post` (a string) is given. lim: { who (what to call the other side in messages, default 'the home host'), timeoutMs (the whole exchange), maxText (bytes), allowPrivate, dnsResolve (name => Promise<[{ address, family }]>; tests only: a fake DNS, the check on its answers still applies) }. -> { json } or { error, status? }.
// node:http and not fetch: the socket's `lookup` is where an address is checked against netguard (the address checked is the address connected to),
// a redirect is an error, and the answer is counted as it arrives, so one that is too large is cut off instead of being read whole first.
function getJson(url, lim, post) {
  const W = (lim && lim.who) || 'the home host', cap = (t) => t.charAt(0).toUpperCase() + t.slice(1);
  const timeout = (lim && lim.timeoutMs) || TIMEOUT_MS, maxText = (lim && lim.maxText) || MAX_TEXT;
  const te = netguard.targetError(url, lim); if (te) return Promise.resolve({ error: 'Could not reach ' + W + ' (' + te + ').' });
  return new Promise((resolve) => {
    let done = false, phase = 'connect', req;
    const finish = (r) => { if (done) return; done = true; clearTimeout(timer); try { req && req.destroy(); } catch (e) { /* gone */ } resolve(r); };
    const timer = setTimeout(() => finish({ error: phase === 'connect' ? 'Could not reach ' + W + ' (too slow).' : cap(W) + ' stopped answering (too slow).' }), timeout);
    let u; try { u = new URL(url); } catch (e) { return finish({ error: 'Could not reach ' + W + ' (not an address).' }); }
    const mod = u.protocol === 'https:' ? https : u.protocol === 'http:' ? http : null;
    if (!mod) return finish({ error: 'Could not reach ' + W + ' (not http or https).' });
    const lookup = netguard.guardedLookup({ allowPrivate: lim && lim.allowPrivate, resolve: lim && lim.dnsResolve });
    try { req = post === undefined ? mod.get(u, { agent: false, lookup, headers: { Accept: 'application/json' } }) : mod.request(u, { method: 'POST', agent: false, lookup, headers: { Accept: 'application/json', 'Content-Type': 'application/json', 'Content-Length': Buffer.byteLength(post) } }); } catch (e) { return finish({ error: 'Could not reach ' + W + ' (' + (e.code || e.name) + ').' }); }
    if (post !== undefined) req.write(post);
    if (post !== undefined) req.end();
    req.on('error', (e) => finish({ error: e.code === 'EKEOPRIVATE' ? 'The name of ' + W + ' points at an address this host does not connect to.' : phase === 'connect' ? 'Could not reach ' + W + ' (' + (e.code || e.name) + ').' : cap(W) + ' stopped answering (' + (e.code || e.name) + ').' }));
    req.on('response', (r) => {
      phase = 'body';
      if (r.statusCode >= 300 && r.statusCode < 400) return finish({ error: 'Could not reach ' + W + ' (it redirected, which is not followed).' });
      const chunks = []; let n = 0;
      r.on('data', (c) => { n += c.length; if (n > maxText) return finish({ error: cap(W) + ' sent too much.' }); chunks.push(c); });
      r.on('error', (e) => finish({ error: cap(W) + ' stopped answering (' + (e.code || e.name) + ').' }));
      r.on('aborted', () => finish({ error: cap(W) + ' stopped answering (aborted).' }));
      r.on('end', () => {
        let json; try { json = JSON.parse(Buffer.concat(chunks).toString('utf8')); } catch (e) { return finish({ error: cap(W) + ' did not answer in JSON (status ' + r.statusCode + ').' }); }
        if (post === undefined ? r.statusCode !== 200 : (r.statusCode < 200 || r.statusCode >= 300)) return finish({ error: cap(W) + ' said: ' + (json && json.error || 'status ' + r.statusCode), status: r.statusCode });
        finish({ json });
      });
    });
  });
}
const same = (a, b) => kd.canonicalJson(a) === kd.canonicalJson(b);
const forkKey = (host, name) => 'fork:' + host + '/' + name;

// o: { store, host, name, pins (hostkey.HostPins), pin (log book), resolve (host => base URL), now (() => ms), dev, timeoutMs, maxText }
// timeoutMs: how long one request to the home host may take (default 15 s); maxText: the biggest answer taken (default 16 MB).
// Resolves { ok: true, seq, added, disputed } or { ok: false, error, fork?, keyChanged?, proof? }.
async function pull(o) {
  const fail = (m, extra) => Object.assign({ ok: false, error: m }, extra);
  const he = names.hostError(o.host, { dev: !!o.dev }); if (he) return fail(he);
  const ne = names.nameError(o.name); if (ne) return fail(ne);
  if (o.store.meta(forkKey(o.host, o.name))) return fail('This copy was stopped: the home host showed two histories. An operator must clear it.', { fork: true });
  const base = o.resolve ? o.resolve(o.host) : names.originOf(o.host);
  const lim = { timeoutMs: o.timeoutMs, maxText: o.maxText, allowPrivate: o.allowPrivate, dnsResolve: o.dnsResolve };

  const hr = await getJson(base + '/.well-known/keo/host.json', lim);
  if (hr.error) return fail(hr.error);
  const re = await hostkey.hostRecordError(hr.json, o.host);
  if (re) return fail(re);
  const keyZ32 = hr.json.key;
  const pinned = o.pins.offer(o.host, keyZ32);
  if (pinned.status === 'changed') return fail('That host\'s key is not the one pinned for it.', { keyChanged: true });
  const mir = o.store.mirror(o.host, o.name);
  if (mir && mir.hostKeyZ32 !== keyZ32) return fail('That host\'s key is not the one this copy was made under.', { keyChanged: true });

  let state = mir ? mir.state : clog.emptyState(o.host);
  // in place: this state is dropped unless the whole pull is kept, and a copy per entry would make a long pull cost more for every entry
  const ctx = { host: o.host, hostKeyZ32: keyZ32, pin: o.pin, now: o.now ? o.now() : Date.now(), inPlace: true };
  const added = [], bundles = {};
  // ask for one entry we already hold, to see that the host still tells the same story about it
  const ours = state.seq > 0 ? o.store.mentriesAfter(o.host, state.cx, state.seq - 1, 1)[0] : null;
  let after = Math.max(0, state.seq - 1), overlap = state.seq > 0, pages = 0;
  for (;;) {
    if (++pages > MAX_PAGES) return fail('The home host\'s log is longer than this copy will take in one go.');
    const g = await getJson(base + '/c/' + encodeURIComponent(o.name) + '/log?after=' + after + '&limit=' + LIMIT, lim);
    if (g.error) return fail(g.error);
    const page = g.json;
    if (!page || page.host !== o.host || !page.hostKey || page.hostKey.key !== keyZ32 || !Array.isArray(page.entries) || !page.bundles || typeof page.bundles !== 'object') return fail('That page is not from the home host.');
    let list = page.entries;
    if (overlap) {
      const first = list[0];
      if (!first || !first.receipt || first.receipt.seq !== ours.receipt.seq) return fail('The home host no longer returns an entry this copy already holds (it holds fewer, or has dropped one).', { behind: true });
      if (!same(first.receipt, ours.receipt)) {
        const proof = await clog.equivocation(ours, first, keyZ32);
        if (proof.ok) {
          o.store.setMeta(forkKey(o.host, o.name), JSON.stringify({ ours, theirs: first, at: ours.receipt.seq }));
          return fail('The home host gave a different entry for a place this copy already holds: it signed two histories.', { fork: true, proof: { ours, theirs: first, host: proof.host, seq: proof.seq } });
        }
        return fail('The home host gave a different entry for a place this copy already holds, and it is not signed by the host: ' + proof.error);
      }
      list = list.slice(1); overlap = false;
    }
    for (const e of list) {
      const r = await clog.verifyEntry(state, e, page.bundles, ctx);
      if (!r.ok) return fail('Entry ' + (state.seq + 1) + ' from the home host is not valid, so nothing from this pull was kept: ' + r.error, { structural: true });
      state = r.state; added.push(e);
      const ref = e.msg.hello.bundle; if (page.bundles[ref]) bundles[ref] = page.bundles[ref];
    }
    if (page.entries.length < LIMIT) break;
    const next = page.entries[page.entries.length - 1].receipt.seq;
    if (!(next > after)) return fail('The home host is not moving forward.');
    after = next;
  }
  if (state.cx && state.name !== o.name) return fail('That constellation is called ' + state.name + ', not ' + o.name + '.');
  if (!state.cx) return fail('That host has no such constellation.');
  o.store.saveMirror(o.host, o.name, keyZ32, state, added, bundles);
  return { ok: true, seq: state.seq, added: added.length, disputed: state.disputed.length, cx: state.cx };
}

// What an operator does about a STOPPED copy (the home host showed two histories). Clearing the flag alone would do nothing: the next pull
// compares with the same receipt and stops again. So the copy is forgotten, entries and flag, and the proof of the two histories is handed back
// before it goes (the two receipts are signed by the home host; keep them if they matter). A later follow makes a new copy from what the home host
// says now, under the key pinned for it. -> { ok, proof, seq } or { ok: false, error }.
function forget(store, host, name) {
  const mir = store.mirror(host, name), flag = store.meta(forkKey(host, name));
  if (!mir && !flag) return { ok: false, error: 'This host holds no copy of that.' };
  const text = store.dropMirror(host, name, forkKey(host, name));
  let proof = null; try { proof = text ? JSON.parse(text) : null; } catch (e) { proof = { unreadable: String(text).slice(0, 200) }; }
  return { ok: true, proof, seq: mir ? mir.state.seq : null, wasStopped: !!text };
}

module.exports = { pull, forget, getJson, LIMIT, forkKey };
