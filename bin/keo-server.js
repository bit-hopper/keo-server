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
  if (!code) { console.error('This host already has an owner, so it makes no code.'); process.exit(1); }
  console.log(CODE_NOTE + code + '\nA code made before this one no longer works.');
  process.exit(0);
}
const { start } = require('../lib/server.js');
if (!dataDir) { console.error('usage: node bin/keo-server.js --data <folder> --host <name> [--port <n>] [--bind <address>] [--dev] [--trust-proxy]\n       node bin/keo-server.js forget-copy --data <folder> --host <home host> --name <constellation> [--save <file>]\n       node bin/keo-server.js admin-code --data <folder>'); process.exit(2); }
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
