'use strict';
// No browser, no network: names, hosts and how typed addresses are read.
const { ok, done } = require('./helpers/check.js');
const n = require('../lib/names.js');

// ---- names
for (const good of ['abc', 'snacks', 'my-art', 'a1b', 'x'.repeat(32), '123']) ok('name ok: ' + good.slice(0, 12), n.nameError(good) === null);
for (const [bad, why] of [['ab', 'too short'], ['x'.repeat(33), 'too long'], ['-ab', 'leading hyphen'], ['ab-', 'trailing hyphen'], ['a--b', 'double hyphen'],
  ['xn--abc', 'encoded international name'], ['Abc', 'upper case'], ['a_b', 'underscore'], ['a.b', 'dot'], ['a b', 'space'], ['été', 'non-ASCII'], ['', 'empty'],
  ['www', 'reserved'], ['c', 'reserved and too short'], ['admin', 'reserved'], ['api', 'reserved'], ['keo', 'reserved'], [null, 'not text'], [42, 'not text']]) {
  ok('name refused: ' + String(bad).slice(0, 12) + ' (' + why + ')', n.nameError(bad) !== null);
}
ok('canonicalName lower-cases and trims', n.canonicalName('  Snacks ') === 'snacks');
ok('a typed upper-case name is still checked after canonicalName', n.nameError(n.canonicalName('SNACKS')) === null);

// ---- hosts
for (const good of ['tinylil.world', 'a.b.example.org', 'xn--bcher-kva.example']) ok('host ok: ' + good, n.hostError(good) === null);
for (const bad of ['tinylil', 'tinylil.world:8080', '-a.example', 'a-.example', 'a..example', 'Example.org', 'exa mple.org', '1.2.3.4.5', 'a.example/', '', 'x.123', 'localhost', 'localhost:9101', '127.0.0.1:9101', '999.1.1.1']) {
  ok('host refused without dev: ' + JSON.stringify(bad), n.hostError(bad) !== null);
}
for (const good of ['localhost:9101', 'a.localhost:9101', '127.0.0.1:9101', 'tinylil.world:8443']) ok('host ok with dev: ' + good, n.hostError(good, { dev: true }) === null);
for (const bad of ['999.1.1.1:80', 'localhost:0', 'localhost:99999', 'localhost:08', 'a.example:x']) ok('host refused even with dev: ' + bad, n.hostError(bad, { dev: true }) !== null);
ok('origin of a real host is https', n.originOf('tinylil.world') === 'https://tinylil.world');
ok('origin of a test host is http and keeps the port', n.originOf('localhost:9101') === 'http://localhost:9101');
ok('origin refuses what is not a host', (() => { try { n.originOf('not a host'); return false; } catch (e) { return true; } })());

// ---- addresses
const dev = { dev: true };
let r = n.parseAddress('alice@tinylil.world');
ok('handle', r.kind === 'handle' && r.name === 'alice' && r.host === 'tinylil.world', JSON.stringify(r));
r = n.parseAddress('  Alice@TinyLil.World ');
ok('handle is lower-cased and trimmed', r.kind === 'handle' && r.name === 'alice' && r.host === 'tinylil.world', JSON.stringify(r));
r = n.parseAddress('tinylil.world/c/snacks');
ok('constellation', r.kind === 'constellation' && r.name === 'snacks' && r.host === 'tinylil.world', JSON.stringify(r));
r = n.parseAddress('https://tinylil.world/c/snacks/');
ok('constellation with a scheme and a trailing slash', r.kind === 'constellation' && r.name === 'snacks', JSON.stringify(r));
r = n.parseAddress('alice.tinylil.world');
ok('web handle is only a candidate', r.kind === 'webhandle' && r.candidate === true && r.name === 'alice' && r.host === 'tinylil.world', JSON.stringify(r));
r = n.parseAddress('https://alice.tinylil.world/');
ok('web handle with a scheme', r.kind === 'webhandle' && r.name === 'alice', JSON.stringify(r));
r = n.parseAddress('alice.localhost:9101', dev);
ok('web handle on a test host', r.kind === 'webhandle' && r.name === 'alice' && r.host === 'localhost:9101', JSON.stringify(r));
r = n.parseAddress('localhost:9101/c/snacks', dev);
ok('constellation on a test host', r.kind === 'constellation' && r.host === 'localhost:9101', JSON.stringify(r));
r = n.parseAddress('alice@localhost:9101');
ok('a test host is refused without dev', r.error !== undefined);
for (const bad of ['', 'alice', 'alice@', '@tinylil.world', 'a@b@c.world', 'www@tinylil.world', 'tinylil.world/c/www', 'tinylil.world/c/', 'tinylil.world/x/snacks', 'ali ce@tinylil.world', 'https://alice@tinylil.world', 'alice@tinylil.world/c/snacks', 'x'.repeat(500), null, 7]) {
  ok('address refused: ' + JSON.stringify(bad).slice(0, 30), n.parseAddress(bad).error !== undefined);
}
// the name is checked in every form
ok('a reserved name is refused in a web handle', n.parseAddress('www.tinylil.world').error !== undefined);
ok('a double hyphen is refused in a constellation', n.parseAddress('tinylil.world/c/a--b').error !== undefined);
// two namespaces: the same word is a handle and a constellation without clash in what is parsed
ok('"snacks" is a valid handle and a valid constellation name', n.parseAddress('snacks@tinylil.world').kind === 'handle' && n.parseAddress('tinylil.world/c/snacks').kind === 'constellation');

// ---- web handle host: exactly one label below the host
ok('splitWebHost: one label', n.splitWebHost('alice.tinylil.world', 'tinylil.world') === 'alice');
ok('splitWebHost: two labels refused', n.splitWebHost('a.b.tinylil.world', 'tinylil.world') === null);
ok('splitWebHost: the host itself refused', n.splitWebHost('tinylil.world', 'tinylil.world') === null);
ok('splitWebHost: another host refused', n.splitWebHost('alice.evil.example', 'tinylil.world') === null);
ok('splitWebHost: a look-alike suffix refused', n.splitWebHost('alice-tinylil.world', 'tinylil.world') === null);
ok('splitWebHost: a reserved label refused', n.splitWebHost('www.tinylil.world', 'tinylil.world') === null);
ok('splitWebHost keeps the port', n.splitWebHost('alice.localhost:9101', 'localhost:9101') === 'alice');
ok('webHandleOf', n.webHandleOf('alice', 'tinylil.world') === 'alice.tinylil.world');
ok('handleText', n.handleText('alice', 'tinylil.world') === 'alice@tinylil.world');

done('names');
