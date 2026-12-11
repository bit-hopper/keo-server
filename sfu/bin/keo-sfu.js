#!/usr/bin/env node
'use strict';
// node bin/keo-sfu.js init --secret <file>
//   make the secret this relay and a keo-server host share (32 random bytes as hex, mode 600). Give the SAME file to the host: keo-server --relay-secret <file>.
// node bin/keo-sfu.js run --host <name> --secret <file> --allow-unencrypted-media [--port 4443] [--bind 127.0.0.1] [--listen-ip <ip>] [--announce-ip <public ip>]
//                         [--rtc-ports 40000-40199] [--max-peers 8] [--max-rooms 16] [--last-n-video 4] [--last-n-audio 3] [--log-level warn]
//   --host                       the keo host whose tickets this relay takes (tinylil.world). A ticket for another host is refused.
//   --secret                     the file `init` made.
//   --allow-unencrypted-media    REQUIRED, and meant for developers: until frame encryption is built the people running this relay can see every call.
//   --bind / --port              where the signalling listens (default 127.0.0.1:4443; put a TLS proxy in front, as for the host).
//   --listen-ip / --announce-ip  where media is received and what a browser is told to send to (the public address of a machine behind NAT or a cloud network).
//   --last-n-video / --last-n-audio   the most video and audio streams that flow to one person at once (default 4 and 3); a person may choose which, never more.
//   --exit-when-stdin-closes     stop when the input this program was started with is closed (for a program that starts it and must be able to end it).
//   --rtc-ports                  the UDP and TCP port range media uses (default 40000-40199: open exactly these in the firewall).
// The program checks the media worker against worker-hashes.json before it starts it, and does not start without a match (npm run fetch-worker).
const fs = require('node:fs'), crypto = require('node:crypto');
const args = process.argv.slice(2), cmd = args[0];
const get = (k) => { const i = args.indexOf(k); return i >= 0 ? args[i + 1] : undefined; };
const die = (m, code) => { console.error('keo-sfu: ' + m); process.exit(code || 2); };

if (cmd === 'init') {
  const file = get('--secret'); if (!file) die('usage: node bin/keo-sfu.js init --secret <file>');
  if (fs.existsSync(file)) die('that file exists; it is not overwritten (a host and relay already sharing it would stop agreeing).');
  fs.writeFileSync(file, crypto.randomBytes(32).toString('hex') + '\n', { mode: 0o600, flag: 'wx' });
  console.log('wrote ' + file + '. Give the same file to the host: keo-server ... --relay-secret ' + file + ' --relay-url <where members reach this relay>');
  process.exit(0);
}
if (cmd !== 'run') die('usage: node bin/keo-sfu.js init --secret <file>\n       node bin/keo-sfu.js run --host <name> --secret <file> --allow-unencrypted-media [options]   (see the top of this file)');

(async () => {
  const host = get('--host'), secretFile = get('--secret');
  if (!host || !secretFile) die('run needs --host and --secret.');
  let secret; try { secret = Buffer.from(fs.readFileSync(secretFile, 'utf8').trim(), 'hex'); } catch (e) { die('cannot read ' + secretFile + ': ' + e.message); }
  const se = require('../vendor/relay-ticket.js').secretError(secret); if (se) die(se);
  const num = (k, d, lo, hi) => { const v = get(k) === undefined ? d : Number(get(k)); if (!Number.isInteger(v) || v < lo || v > hi) die(k + ' must be a whole number from ' + lo + ' to ' + hi + '.'); return v; };
  const port = num('--port', 4443, 1, 65535), maxPeers = num('--max-peers', 8, 2, 50), maxRooms = num('--max-rooms', 16, 1, 1000);
  const lastN = { video: num('--last-n-video', 4, 1, 50), audio: num('--last-n-audio', 3, 1, 50) };
  const ports = /^(\d{2,5})-(\d{2,5})$/.exec(get('--rtc-ports') || '40000-40199'); if (!ports || +ports[1] > +ports[2] || +ports[2] > 65535) die('--rtc-ports must look like 40000-40199.');
  const unencrypted = args.includes('--allow-unencrypted-media');

  const wb = require('../lib/worker-bin.js'), c = wb.check();
  if (!c.ok) die(c.error, 1);
  const { MediasoupEngine } = require('../lib/engine-mediasoup.js'), { createRelay, NO_E2EE } = require('../lib/relay.js');
  if (!unencrypted) die(NO_E2EE, 1);
  const log = (level, text) => console.error(new Date().toISOString() + ' ' + level + ' ' + text);
  let relay = null, stopping = false;
  const stop = async (why, code) => { if (stopping) return; stopping = true; log('info', 'stopping: ' + why); try { if (relay) await relay.close(); await engine.close(); } catch (e) { log('error', 'while stopping: ' + e.message); } process.exit(code || 0); };
  const engine = await MediasoupEngine.create({ workerBin: c.path, listenIp: get('--listen-ip') || '127.0.0.1', announceIp: get('--announce-ip'), rtcMinPort: +ports[1], rtcMaxPort: +ports[2], logLevel: get('--log-level') || 'warn',
    onDied: (e) => { log('error', 'the media worker died: ' + (e && e.message)); stop('media worker died', 1); } });
  relay = await createRelay({ host, secret, engine, maxPeers, maxRooms, lastN, port, bind: get('--bind') || '127.0.0.1', allowUnencryptedMedia: true, log });
  log('warn', 'media is NOT end-to-end encrypted: this relay is for developers only');
  log('info', 'keo-sfu on ' + (get('--bind') || '127.0.0.1') + ':' + relay.port + ' for ' + host + '; worker ' + c.key + ' ' + c.bin.slice(0, 12) + ' (checked); media ports ' + ports[1] + '-' + ports[2]);
  process.on('SIGINT', () => stop('interrupted')); process.on('SIGTERM', () => stop('terminated'));
  // A program that starts this one and keeps its input open (the desktop app) ends the relay by closing that input, which also happens when the
  // starter dies for any reason: on some systems a signal cannot be sent to a child in a way it can answer, and a relay left behind would keep
  // its media ports and its worker. Without the flag, input is never read.
  if (args.includes('--exit-when-stdin-closes')) { process.stdin.on('end', () => stop('the program that started this one closed its input')); process.stdin.on('error', () => stop('input failed')); process.stdin.resume(); }
})().catch((e) => { console.error('keo-sfu: ' + (e && e.message || e)); process.exit(1); });
