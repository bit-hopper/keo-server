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
// for a name that passes names.hostError. A name that DNS points at a private address is NOT blocked here (checklist, DESIGN.md section 14).
const kd = require('../vendor/keo-did.js');
const names = require('./names.js');
const hostkey = require('./hostkey.js');
const clog = require('./clog.js');

const LIMIT = 200, MAX_PAGES = 5000, MAX_TEXT = 16 * 1024 * 1024, TIMEOUT_MS = 15000;

async function getJson(url, lim) {
  let r;
  const timeout = (lim && lim.timeoutMs) || TIMEOUT_MS, maxText = (lim && lim.maxText) || MAX_TEXT;
  try { r = await fetch(url, { signal: AbortSignal.timeout(timeout), redirect: 'error' }); } catch (e) { return { error: 'Could not reach the home host (' + (e.cause && e.cause.code || e.name) + ').' }; }
  let text;
  try { text = await r.text(); } catch (e) { return { error: 'The home host stopped answering (' + (e.name === 'TimeoutError' ? 'too slow' : e.name) + ').' }; }
  if (text.length > maxText) return { error: 'The home host sent too much.' };
  let json;
  try { json = JSON.parse(text); } catch (e) { return { error: 'The home host did not answer in JSON (status ' + r.status + ').' }; }
  if (r.status !== 200) return { error: 'The home host said: ' + (json && json.error || 'status ' + r.status), status: r.status };
  return { json };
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
  const lim = { timeoutMs: o.timeoutMs, maxText: o.maxText };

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
  const ctx = { host: o.host, hostKeyZ32: keyZ32, pin: o.pin, now: o.now ? o.now() : Date.now() };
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

module.exports = { pull, LIMIT, forkKey };
