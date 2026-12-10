'use strict';
// Which media worker program may run (lib/worker-bin.js): the hash check, the platform key, and the reading of the archive a worker comes in.
// No network, nothing is run. The worker on this machine is checked too if it is there (it is only downloaded by `npm run fetch-worker`).
const fs = require('node:fs'), os = require('node:os'), path = require('node:path'), zlib = require('node:zlib');
const { ok, done } = require('./helpers/check.js');
const wb = require('../lib/worker-bin.js');

const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'keo-sfu-w-'));
const V = '9.9.9', K = 'linux-x64-kernel6';
const good = Buffer.from('pretend worker program');
const table = { [V]: { [K]: { asset: 'a'.repeat(64), bin: wb.sha256(good) } } };

ok('the platform key names platform, architecture and, for linux, the kernel major number', wb.platformKey('linux', 'x64', '6.12.48+deb13-cloud-amd64') === 'linux-x64-kernel6' && wb.platformKey('win32', 'x64', '10.0.26200') === 'win32-x64' && wb.platformKey('darwin', 'arm64', '24.1.0') === 'darwin-arm64');
ok('the asset name and address follow the project\'s release naming', wb.assetName('3.34.1', 'win32-x64') === 'mediasoup-worker-3.34.1-win32-x64.tgz' && wb.assetUrl('3.34.1', 'win32-x64') === 'https://github.com/versatica/mediasoup/releases/download/3.34.1/mediasoup-worker-3.34.1-win32-x64.tgz');
ok('the program is named for the platform', wb.binName('win32') === 'mediasoup-worker.exe' && wb.binName('linux') === 'mediasoup-worker');
ok('a recorded version and platform is found, an unrecorded one is not, and an inherited key is not a record', wb.recorded(V, K, table) && !wb.recorded(V, 'win32-x64', table) && !wb.recorded('1.0.0', K, table) && !wb.recorded(V, 'constructor', table) && !wb.recorded('__proto__', K, table));
ok('a record whose hashes are not 64 hex digits is no record', !wb.recorded(V, K, { [V]: { [K]: { asset: 'zz', bin: 'a'.repeat(64) } } }) && !wb.recorded(V, K, { [V]: { [K]: { asset: 'a'.repeat(64), bin: 'A'.repeat(64) } } }));

const f = path.join(tmp, 'worker'); fs.writeFileSync(f, good);
const r = wb.check({ version: V, key: K, file: f, table });
ok('the recorded program is accepted and its path and hash given', r.ok === true && r.path === f && r.bin === wb.sha256(good));
fs.writeFileSync(f, Buffer.concat([good, Buffer.from('!')]));
const r2 = wb.check({ version: V, key: K, file: f, table });
ok('one byte changed: refused, "not run" said in words, with both hashes\' starts', r2.ok === false && /not run/.test(r2.error) && r2.error.indexOf(wb.sha256(good).slice(0, 16)) > 0);
ok('a missing program is refused in words that say what to run', wb.check({ version: V, key: K, file: path.join(tmp, 'none'), table }).error.indexOf('npm run fetch-worker') > 0);
ok('a platform with no record gets no worker, and the words say how to record one', (() => { const x = wb.check({ version: V, key: 'freebsd-x64', file: f, table }); return x.ok === false && /No worker program is recorded/.test(x.error) && /--record/.test(x.error); })());
ok('an empty file does not pass for a recorded one', (() => { fs.writeFileSync(f, ''); return wb.check({ version: V, key: K, file: f, table }).ok === false; })());

// ---- the archive
function tarEntry(name, data, type) {
  const h = Buffer.alloc(512); h.write(name, 0, 'utf8'); h.write('0000644\0', 100); h.write('0000000\0', 108); h.write('0000000\0', 116);
  h.write(data.length.toString(8).padStart(11, '0') + '\0', 124); h.write('00000000000\0', 136); h.write('        ', 148); h[156] = (type || '0').charCodeAt(0);
  let sum = 0; for (const b of h) sum += b; h.write(sum.toString(8).padStart(6, '0') + '\0 ', 148);
  return Buffer.concat([h, data, Buffer.alloc((512 - data.length % 512) % 512)]);
}
const end = Buffer.alloc(1024), W = 'mediasoup-worker';
const one = Buffer.concat([tarEntry(W, good), end]);
const g = wb.onlyFileOf(one, W);
ok('an archive holding exactly the program gives its bytes', g.name === W && Buffer.compare(g.data, good) === 0);
ok('the same with a leading ./ on the name', wb.onlyFileOf(Buffer.concat([tarEntry('./' + W, good), end]), W).name === W);
ok('a second file is refused', !!wb.onlyFileOf(Buffer.concat([tarEntry(W, good), tarEntry('extra', good), end]), W).error);
ok('the wrong name is refused', /something other/.test(wb.onlyFileOf(Buffer.concat([tarEntry('evil', good), end]), W).error));
ok('a path with a folder or dot-dot in it is refused', !!wb.onlyFileOf(Buffer.concat([tarEntry('../' + W, good), end]), W).error && !!wb.onlyFileOf(Buffer.concat([tarEntry('sub/' + W, good), end]), W).error);
ok('a link is refused', /not a plain file/.test(wb.onlyFileOf(Buffer.concat([tarEntry(W, Buffer.alloc(0), '2'), end]), W).error));
ok('an archive with no entry at all is refused', !!wb.onlyFileOf(end, W).error);
ok('an entry that claims more bytes than the archive holds is "damaged", not read', (() => { const t = Buffer.concat([tarEntry(W, good), end]); t.write('77777777777\0', 124); return /damaged/.test(wb.onlyFileOf(t, W).error); })());
ok('a size that is not a number is not read as a huge one', (() => { const t = Buffer.concat([tarEntry(W, good), end]); t.write('zzzzzzzzzzz\0', 124); const x = wb.onlyFileOf(t, W); return !!x.error || x.data.length === 0; })());
ok('a gzip round trip of the archive reads back the same program', Buffer.compare(wb.onlyFileOf(zlib.gunzipSync(zlib.gzipSync(one)), W).data, good) === 0);

// ---- the real table and, if present, the real program
const real = wb.loadTable(), v = wb.installedVersion();
ok('the package pins the mediasoup version the table is for', JSON.parse(fs.readFileSync(path.join(wb.ROOT, 'package.json'), 'utf8')).dependencies.mediasoup === v && !!real[v]);
ok('every recorded entry is well formed', Object.keys(real[v]).every((k) => wb.recorded(v, k, real)));
const key = wb.platformKey();
if (wb.recorded(v, key, real) && fs.existsSync(path.join(wb.WORKER_DIR, wb.binName()))) { const c = wb.check(); ok('the worker on this machine is the recorded one (' + key + ')', c.ok === true, c.error); }
else console.log('(no worker on this machine for ' + key + ': the real-program check was not run)');
fs.rmSync(tmp, { recursive: true, force: true });
done('worker');
