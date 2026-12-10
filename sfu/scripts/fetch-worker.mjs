// Downloads the media worker program for this platform, checks it against the hashes recorded in worker-hashes.json, and puts it in worker/.
//   node scripts/fetch-worker.mjs             download, check the asset's hash, unpack, check the program's hash. Nothing is run.
//   node scripts/fetch-worker.mjs --record    for a platform with no record: download, print both hashes, put nothing in worker/. A person reads them and adds the entry.
//   node scripts/fetch-worker.mjs --file <a .tgz you downloaded yourself>   check and unpack that file instead of downloading (for a machine with no route to the release page)
// This script never runs the program it fetches. (mediasoup's own install does, once, to test it; that step is off here: .npmrc has ignore-scripts.)
import { createRequire } from 'node:module';
import fs from 'node:fs';
import path from 'node:path';
import zlib from 'node:zlib';

const require = createRequire(import.meta.url);
const wb = require('../lib/worker-bin.js');
const args = process.argv.slice(2), record = args.includes('--record');
const fileArg = args.indexOf('--file') >= 0 ? args[args.indexOf('--file') + 1] : null;
const MAX_ASSET = 60 * 1024 * 1024, MAX_BIN = 120 * 1024 * 1024;
const die = (m) => { console.error('fetch-worker: ' + m); process.exit(1); };

const version = wb.installedVersion(), key = wb.platformKey();
const want = JSON.parse(fs.readFileSync(path.join(wb.ROOT, 'package.json'), 'utf8')).dependencies.mediasoup;
if (want !== version) die('package.json pins mediasoup ' + want + ' but ' + version + ' is installed. Run npm install.');
const rec = wb.recorded(version, key);
if (!rec && !record) die('no worker is recorded for mediasoup ' + version + ' on ' + key + '. Download the asset yourself, read its hashes with --record, and add them to worker-hashes.json.');

let asset;
if (fileArg) asset = fs.readFileSync(fileArg);
else {
  const url = wb.assetUrl(version, key);
  console.log('downloading ' + url);
  let res;
  try { res = await fetch(url, { redirect: 'follow', signal: AbortSignal.timeout(120000) }); } catch (e) { die('the download failed: ' + (e && e.message)); }
  if (!res.ok) die('the download answered ' + res.status + ' ' + res.statusText);
  const len = Number(res.headers.get('content-length') || 0);
  if (len > MAX_ASSET) die('the file is larger than ' + MAX_ASSET + ' bytes; not taking it.');
  asset = Buffer.from(await res.arrayBuffer());
  if (asset.length > MAX_ASSET) die('the file is larger than ' + MAX_ASSET + ' bytes; not taking it.');
}
const assetHash = wb.sha256(asset);
console.log('asset sha256 ' + assetHash + ' (' + asset.length + ' bytes)');
if (rec && assetHash !== rec.asset) die('the downloaded file is NOT the one recorded (the record says ' + rec.asset + '). Nothing was unpacked.');

let tar;
try { tar = zlib.gunzipSync(asset, { maxOutputLength: MAX_BIN + 4096 }); } catch (e) { die('the file is not a valid archive: ' + (e && e.message)); }
const one = wb.onlyFileOf(tar, wb.binName());
if (one.error) die(one.error);
const binHash = wb.sha256(one.data);
console.log('program sha256 ' + binHash + ' (' + one.data.length + ' bytes)');
if (rec && binHash !== rec.bin) die('the program inside is NOT the one recorded (the record says ' + rec.bin + '). Nothing was kept.');
if (record) { console.log('\nRecord only: nothing was written. Add to worker-hashes.json under "' + version + '" -> "' + key + '":\n  { "asset": "' + assetHash + '", "bin": "' + binHash + '" }'); process.exit(0); }

fs.mkdirSync(wb.WORKER_DIR, { recursive: true });
const dest = path.join(wb.WORKER_DIR, wb.binName()), tmp = dest + '.part';
fs.writeFileSync(tmp, one.data, { mode: 0o755 });
fs.renameSync(tmp, dest);
const c = wb.check();
if (!c.ok) { try { fs.unlinkSync(dest); } catch (e) { /* gone */ } die(c.error); }
console.log('ok: ' + dest + ' is the program recorded for ' + key + '. It has not been run.');
