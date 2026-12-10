'use strict';
// Which media worker program this relay may run, and the check that it is the one we recorded.
//
// mediasoup's own install step downloads a prebuilt worker from the project's release page and RUNS it once, with no check against anything
// we know. This package turns that step off (.npmrc: ignore-scripts) and does the download itself (scripts/fetch-worker.mjs), so that a
// program is run only after its bytes match a hash recorded in worker-hashes.json. The relay checks again at every start, because the file
// sits on disk between the download and the start.
//
// What this does NOT do: it says nothing about whether the program is good, only that it is the one we recorded (trust on first use,
// see the note in worker-hashes.json). A platform with no recorded hash gets no worker: there is deliberately no way to run an unchecked one
// through this package (a person who wants one must record its hashes first, having downloaded and read it).
const fs = require('node:fs'), path = require('node:path'), os = require('node:os'), crypto = require('node:crypto');

const ROOT = path.join(__dirname, '..');
const TABLE_FILE = path.join(ROOT, 'worker-hashes.json');
const WORKER_DIR = path.join(ROOT, 'worker');
const RELEASES = 'https://github.com/versatica/mediasoup/releases/download';

// the key mediasoup's own release names use: platform-arch, and, where the platform is linux, the kernel's major number (as its npm-scripts.mjs does)
function platformKey(platform, arch, release) {
  platform = platform || os.platform(); arch = arch || os.arch(); release = release || os.release();
  return platform + '-' + arch + (platform === 'linux' ? '-kernel' + Number(String(release).split('.')[0]) : '');
}
const binName = (platform) => ((platform || os.platform()) === 'win32' ? 'mediasoup-worker.exe' : 'mediasoup-worker');
const assetName = (version, key) => 'mediasoup-worker-' + version + '-' + key + '.tgz';
const assetUrl = (version, key) => RELEASES + '/' + version + '/' + assetName(version, key);
const sha256 = (buf) => crypto.createHash('sha256').update(buf).digest('hex');
const HEX = /^[0-9a-f]{64}$/;

function loadTable(file) { return JSON.parse(fs.readFileSync(file || TABLE_FILE, 'utf8')); }
// { asset, bin } recorded for this mediasoup version and platform, or null
function recorded(version, key, table) {
  const t = (table || loadTable())[version];
  const e = t && Object.prototype.hasOwnProperty.call(t, key) ? t[key] : null;
  return e && HEX.test(e.asset) && HEX.test(e.bin) ? e : null;
}
// The mediasoup version this package installed (from the package itself, not from our package.json: the two must agree and the relay says so if not).
// (mediasoup's package.json is not readable through require: its exports map hides it, so the library's own `version` is used.)
function installedVersion() { return require('mediasoup').version; }

// Returns { ok: true, path, key, version, bin } when the program on disk is the recorded one, else { ok: false, error } in words for the person who runs the relay.
function check(o) {
  o = o || {};
  const version = o.version || installedVersion(), key = o.key || platformKey();
  const file = o.file || path.join(WORKER_DIR, binName());
  const rec = recorded(version, key, o.table);
  if (!rec) return { ok: false, error: 'No worker program is recorded for mediasoup ' + version + ' on ' + key + '. Download its asset yourself and record it (node scripts/fetch-worker.mjs --record), or run on a platform that is recorded.' };
  let buf;
  try { buf = fs.readFileSync(file); } catch (e) { return { ok: false, error: 'The worker program is not there (' + file + '). Run: npm run fetch-worker' }; }
  const got = sha256(buf);
  if (got !== rec.bin) return { ok: false, error: 'The worker program at ' + file + ' is not the one recorded for ' + key + ' (it hashes to ' + got.slice(0, 16) + '..., the record says ' + rec.bin.slice(0, 16) + '...). It is not run. Delete it and run: npm run fetch-worker' };
  return { ok: true, path: file, key, version, bin: got };
}

// A tar file read in memory: exactly the entries a worker asset has. Returns { name, data } for the single regular file inside, or { error }.
// Anything else (a second file, a folder, a link, a path with a slash or a dot-dot, a name other than the one expected) is refused: the archive comes from the network.
function onlyFileOf(tar, wantName) {
  let off = 0, found = null;
  const str = (b, a, n) => { const s = b.subarray(a, a + n); const z = s.indexOf(0); return Buffer.from(z < 0 ? s : s.subarray(0, z)).toString('utf8'); };
  while (off + 512 <= tar.length) {
    const h = tar.subarray(off, off + 512);
    if (h.every((x) => x === 0)) break;
    const name = str(h, 0, 100), type = String.fromCharCode(h[156] || 48), size = parseInt(str(h, 124, 12).trim() || '0', 8);
    if (!Number.isFinite(size) || size < 0 || off + 512 + size > tar.length) return { error: 'The archive is damaged.' };
    if (type === '0' || type === '\0') {
      const base = name.replace(/^\.\//, '');
      if (found || base !== wantName) return { error: 'The archive holds something other than ' + wantName + ' (' + name + ').' };
      found = { name: base, data: tar.subarray(off + 512, off + 512 + size) };
    } else if (type !== '5' || name.replace(/^\.\/?/, '') !== '') return { error: 'The archive holds an entry that is not a plain file (' + name + ', type ' + type + ').' };
    off += 512 + Math.ceil(size / 512) * 512;
  }
  return found || { error: 'The archive holds no ' + wantName + '.' };
}

module.exports = { ROOT, TABLE_FILE, WORKER_DIR, platformKey, binName, assetName, assetUrl, sha256, loadTable, recorded, installedVersion, check, onlyFileOf, HEX };
