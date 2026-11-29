#!/usr/bin/env node
'use strict';
// node bin/keo-server.js --data <folder> --host <name> [--port <n>] [--bind <address>] [--dev]
//   --host   the name this host answers for (tinylil.world). With --dev it may be localhost:<port> and is the default.
//   --bind   the address to listen on (default 127.0.0.1: put a TLS-terminating proxy in front for a real host)
// A real host is reached over https on the standard port; this program speaks plain http and expects that proxy.
const { start } = require('../lib/server.js');
const args = process.argv.slice(2), get = (k) => { const i = args.indexOf(k); return i >= 0 ? args[i + 1] : undefined; };
const dataDir = get('--data');
if (!dataDir) { console.error('usage: node bin/keo-server.js --data <folder> --host <name> [--port <n>] [--bind <address>] [--dev]'); process.exit(2); }
start({ dataDir, host: get('--host'), port: +(get('--port') || 0), bind: get('--bind'), dev: args.includes('--dev') }).then((h) => {
  console.log('keo-server for ' + h.host + ' (' + h.origin + ') listening on ' + h.url);
  console.log('host key ' + h.hostKey.publicZ32);
}).catch((e) => { console.error(e.message); process.exit(1); });
