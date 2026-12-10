'use strict';
// The one file this package takes from keo-server (the call ticket) is the same bytes the host makes tickets with: its recorded hash matches the copy here,
// and, when KEO_SERVER_REPO names the keo-server folder, the copy there too. Also: the packages's own pins and the guard that keeps a media server's
// install step from running a program nobody checked.
const fs = require('node:fs'), path = require('node:path'), crypto = require('node:crypto');
const { ok, done } = require('./helpers/check.js');
const root = path.join(__dirname, '..');
const sha = (f) => crypto.createHash('sha256').update(fs.readFileSync(f)).digest('hex');
const vendor = JSON.parse(fs.readFileSync(path.join(root, 'vendor', 'VENDOR.json'), 'utf8'));

ok('the vendored ticket file matches the hash recorded for it', sha(path.join(root, 'vendor', 'relay-ticket.js')) === vendor['relay-ticket.js'].sha256);
const repo = process.env.KEO_SERVER_REPO || path.join(root, '..');   // this package sits inside keo-server
if (fs.existsSync(path.join(repo, 'lib', 'relay-ticket.js'))) ok('...and so does the copy in keo-server (nothing changed on one side only)', sha(path.join(repo, 'lib', 'relay-ticket.js')) === vendor['relay-ticket.js'].sha256);
else console.log('(no keo-server folder around this package and KEO_SERVER_REPO not set: the comparison with keo-server own copy was not run)');
const pkg = JSON.parse(fs.readFileSync(path.join(root, 'package.json'), 'utf8'));
ok('the media server is pinned to one exact version (no range)', /^\d+\.\d+\.\d+$/.test(pkg.dependencies.mediasoup) && /^\d+\.\d+\.\d+$/.test(pkg.devDependencies.esbuild) && /^\d+\.\d+\.\d+$/.test(pkg.devDependencies['mediasoup-client']));
ok('the installed media server is the pinned one', require('mediasoup').version === pkg.dependencies.mediasoup);
ok('install scripts are switched off (the media server\'s own install downloads and runs a program with no check)', /^\s*ignore-scripts\s*=\s*true\s*$/m.test(fs.readFileSync(path.join(root, '.npmrc'), 'utf8')));
ok('the worker program and the library\'s downloads are not tracked', (() => { const g = fs.readFileSync(path.join(root, '.gitignore'), 'utf8'); return /^worker\/mediasoup-worker$/m.test(g) && /^worker\/mediasoup-worker\.exe$/m.test(g) && /^node_modules\/$/m.test(g); })());
const lib = fs.readdirSync(path.join(root, 'lib')).map((f) => fs.readFileSync(path.join(root, 'lib', f), 'utf8')).join('\n');
ok('no module of the relay opens the host key, an identity log or a statement (the relay never holds what the host holds)', !/hostkey|keo-did|verifyStatement|clog|logbook/.test(lib.replace(/\/\/.*$/gm, '')));
ok('the relay takes no dependency but node and the media server', (() => { const bad = []; for (const m of lib.matchAll(/require\('([^'.][^']*)'\)/g)) if (!/^node:/.test(m[1]) && m[1] !== 'mediasoup') bad.push(m[1]); return bad.length === 0; })());
done('vendor');
