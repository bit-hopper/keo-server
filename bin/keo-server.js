#!/usr/bin/env node
'use strict';
// node bin/keo-server.js --data <folder> --host <name> [--port <n>] [--bind <address>] [--dev] [--trust-proxy]
//   --host         the name this host answers for (tinylil.world). With --dev it may be localhost:<port> and is the default.
//   --bind         the address to listen on (default 127.0.0.1: put a TLS-terminating proxy in front for a real host)
//   --trust-proxy  the client is the LAST address in X-Forwarded-For (for the rate limits). ONLY behind a proxy you run that always sets it.
//   --relay-secret <file> --relay-url <url>   (DEV ONLY for now) run the route that hands members a ticket for a call at the relay program keo-sfu: the file holds the
//                  secret both programs share (hex, at least 32 bytes; `node bin/keo-sfu.js init` in keo-sfu makes one), the address is where members reach the relay.
//                  Without both, the host offers no calls. The relay never holds this host's key.
// node bin/keo-server.js forget-copy --data <folder> --host <home host> --name <constellation> [--save <file>]
//   forget this host's copy of a constellation whose home is another host, and the "stopped" mark on it (see lib/mirror.js forget). If the copy
//   was stopped, the proof of the two histories is printed (or saved to <file>) first. Safe while the host runs; it makes no copy by itself.
// node bin/keo-server.js admin-code --data <folder>
//   make a new one-time code for naming the host's owner (only while it has none; the host also prints one each time it starts without an owner).
// node bin/keo-server.js recover-owner --data <folder> [--yes]
//   THE LAST RESORT when every owner's identity is lost: takes EVERY owner off the host (the admins stay) and makes a new one-time code for naming a new owner.
//   Without --yes it only says what it would do and changes nothing. Run it on the machine that holds the data folder; safe while the host runs.
//   The normal protection is a second owner (an owner makes one with the `add-owner` call): use this only when there is none.
// node bin/keo-server.js release-name --data <folder> --name <name> [--for <identity>] [--yes]
//   THE LAST RESORT when the identity that holds a name is lost and its person wants the name on a new identity (no call ever gives a granted name to a different
//   identity). It deletes the name's record, so the name is free, with everything kept under it (a published page, a waiting upload, its storage limit). Without --yes it
//   only says what it would do and changes nothing. With --for <identity> the name is kept for that identity for 30 days, so a stranger cannot claim it first; without
//   it ANYBODY can claim it at once. Run it on the machine that holds the data folder; safe while the host runs.
// A real host is reached over https on the standard port; this program speaks plain http and expects that proxy.
const fs = require('fs'), path = require('path');
const args = process.argv.slice(2), get = (k) => { const i = args.indexOf(k); return i >= 0 ? args[i + 1] : undefined; };
const dataDir = get('--data');
if (args[0] === 'forget-copy') {
  const home = get('--host'), name = get('--name');
  if (!dataDir || !home || !name || !fs.existsSync(path.join(dataDir, 'host.sqlite'))) { console.error('usage: node bin/keo-server.js forget-copy --data <folder of an existing host> --host <home host> --name <constellation> [--save <file>]'); process.exit(2); }
  const { Store } = require('../lib/store.js'), mirror = require('../lib/mirror.js');
  const store = new Store(path.join(dataDir, 'host.sqlite'));
  const r = mirror.forget(store, home, name); store.close();
  if (!r.ok) { console.error(r.error); process.exit(1); }
  if (r.proof) { const text = JSON.stringify(r.proof, null, 1); if (get('--save')) fs.writeFileSync(get('--save'), text + '\n'); else console.log(text); }
  console.error('forgot the copy of ' + home + '/c/' + name + (r.seq !== null ? ' (it held ' + r.seq + ' entries)' : '') + (r.wasStopped ? '; it was stopped, the proof of the two histories is ' + (get('--save') ? 'in ' + get('--save') : 'above') : '; it was not stopped'));
  process.exit(0);
}
const CODE_NOTE = 'This host has no owner yet. To make yourself its owner, open the Host screen in your webputer and enter this code (single use, good for 24 hours):\n  ';
if (args[0] === 'admin-code') {
  if (!dataDir || !fs.existsSync(path.join(dataDir, 'host.sqlite'))) { console.error('usage: node bin/keo-server.js admin-code --data <folder of an existing host>'); process.exit(2); }
  const { Store } = require('../lib/store.js'), { makeAdmin } = require('../lib/admin.js');
  const store = new Store(path.join(dataDir, 'host.sqlite'));
  const code = makeAdmin({ store, clock: Date.now }).issueCode(); store.close();
  if (!code) { console.error('This host already has an owner, so it makes no code. If every owner is lost, "recover-owner" is the last resort.'); process.exit(1); }
  console.log(CODE_NOTE + code + '\nA code made before this one no longer works.');
  process.exit(0);
}
if (args[0] === 'recover-owner') {
  const usage = 'usage: node bin/keo-server.js recover-owner --data <folder of an existing host> [--yes]';
  if (!dataDir || !fs.existsSync(path.join(dataDir, 'host.sqlite'))) { console.error(usage); process.exit(2); }
  const { Store } = require('../lib/store.js'), { makeAdmin } = require('../lib/admin.js');
  const store = new Store(path.join(dataDir, 'host.sqlite'));
  const owners = store.owners();
  if (!owners.length) { store.close(); console.error('This host has no owner, so there is nobody to take off. "admin-code" makes the code that names one.'); process.exit(1); }
  const list = owners.map((o) => '  ' + o.did + '  (owner since ' + new Date(o.added).toISOString() + ')').join('\n');
  if (!args.includes('--yes')) {
    store.close();
    console.error('WARNING: this takes the owner of this host off. It would remove:\n' + list + '\nThey lose every owner power at once: they can no longer change the admins, the registration policy or the listing. The admins stay.\n' +
      'Use it only when no owner can sign in any more and no other owner can take them off. Nothing was changed. To go on, run it again with --yes.');
    process.exit(2);
  }
  const r = makeAdmin({ store, clock: Date.now }).recoverOwner(); store.close();
  if (!r) { console.error('This host no longer has an owner (somebody took them off just now). Nothing more was changed.'); process.exit(1); }
  console.error('WARNING: the owner of this host was taken off. Removed:\n' + r.removed.map((d) => '  ' + d).join('\n') + '\nThe host is now claimed by whoever presents the code below to it, so keep it to yourself.');
  console.log(CODE_NOTE + r.code + '\nA code made before this one no longer works.');
  process.exit(0);
}
if (args[0] === 'release-name') {
  const usage = 'usage: node bin/keo-server.js release-name --data <folder of an existing host> --name <name> [--for <identity>] [--yes]';
  const name = get('--name'), forDid = get('--for');
  if (!dataDir || !name || !fs.existsSync(path.join(dataDir, 'host.sqlite')) || (args.includes('--for') && !forDid)) { console.error(usage); process.exit(2); }
  const { Store } = require('../lib/store.js'), { makeAdmin, DECIDED_KEEP_MS } = require('../lib/admin.js');
  const store = new Store(path.join(dataDir, 'host.sqlite'));
  const yes = args.includes('--yes');
  const r = makeAdmin({ store, clock: Date.now }).releaseName(name, { forDid, apply: yes });
  const owners = store.owners();
  store.close();
  if (r.error) { console.error(r.error + (yes ? ' Nothing was changed.' : '')); process.exit(1); }
  const f = r.facts, when = (t) => { const d = new Date(t); return isNaN(d) ? String(t) : d.toISOString(); };
  const removes = ['the record of the name', f.published ? 'the page published at it' + (f.pieces ? ' (with ' + f.pieces + ' picture' + (f.pieces === 1 ? '' : 's') + ')' : '') : null, f.waiting ? 'an upload waiting for its pieces' : null, f.quotaOverride ? 'its storage limit' : null].filter(Boolean);
  const lines = ['The name ' + f.name + ' was ' + (f.status === 'active' ? 'held' : f.status === 'moved' ? 'marked as moved away' : 'marked as left') + ' by ' + f.did + ' (record ' + f.seq + (f.since ? ', since ' + when(f.since) : '') + ').',
    (yes ? 'Removed with it: ' : 'It would remove: ') + removes.join(', ') + '. Everything else of that identity (its identity log, what it owns elsewhere) stays.',
    'Afterwards "' + f.name + '" is a name nobody ever held here. A device that kept the old record will find a different holder.'];
  if (f.keptForOther) lines.push('Another identity has an approved request for this name: it would still be kept for them.');
  if (f.policy === 'closed') lines.push('This host is CLOSED to new names: nobody could claim it until the registration policy is changed (the Host screen, or a "set-policy" call).');
  if (r.keptFor) lines.push('The name would be kept for ' + r.keptFor + ': nobody else is given it for ' + Math.round(DECIDED_KEEP_MS / 86400000) + ' days, and that identity takes it from its Host screen like any new name.');
  else lines.push('The name is then free for ANYBODY to claim at once. To keep it for one identity, add --for <identity>.' + (owners.length ? ' This host\'s owners:\n' + owners.map((o) => '  ' + o.did).join('\n') : ''));
  if (!yes) {
    console.error('WARNING: this frees a name that an identity holds on this host.\n' + lines.join('\n') + '\nNothing was changed. To go on, run it again with --yes.');
    process.exit(2);
  }
  console.error('WARNING: the name ' + f.name + ' was freed.\n' + lines.slice(1).join('\n'));
  console.log('released ' + f.name + (r.keptFor ? ' (kept for ' + r.keptFor + ')' : ''));
  process.exit(0);
}
const { start } = require('../lib/server.js');
if (!dataDir) { console.error('usage: node bin/keo-server.js --data <folder> --host <name> [--port <n>] [--bind <address>] [--dev] [--trust-proxy]\n       node bin/keo-server.js forget-copy --data <folder> --host <home host> --name <constellation> [--save <file>]\n       node bin/keo-server.js admin-code --data <folder>\n       node bin/keo-server.js recover-owner --data <folder> [--yes]\n       node bin/keo-server.js release-name --data <folder> --name <name> [--for <identity>] [--yes]'); process.exit(2); }
let relay;
if (get('--relay-secret') || get('--relay-url')) {
  if (!get('--relay-secret') || !get('--relay-url') || !fs.existsSync(get('--relay-secret'))) { console.error('--relay-secret <an existing file> and --relay-url <address> go together'); process.exit(2); }
  relay = { secret: Buffer.from(fs.readFileSync(get('--relay-secret'), 'utf8').trim(), 'hex'), url: get('--relay-url') };
}
start({ dataDir, host: get('--host'), port: +(get('--port') || 0), bind: get('--bind'), dev: args.includes('--dev'), trustProxy: args.includes('--trust-proxy'), relay }).then((h) => {
  console.log('keo-server for ' + h.host + ' (' + h.origin + ') listening on ' + h.url);
  console.log('host key ' + h.hostKey.publicZ32);
  if (h.adminCode) console.log(CODE_NOTE + h.adminCode);
}).catch((e) => { console.error(e.message); process.exit(1); });
