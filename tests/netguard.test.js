'use strict';
// The host must not be made to fetch from itself or from the network behind it (SSRF). First the table of addresses (a member of each special-use range
// and the addresses just outside it), then the lookup that is handed to the socket, then a real host asked to follow a constellation on a "host" whose
// name a fake DNS points at a local web server that counts what reaches it.
const fs = require('fs'), path = require('path'), http = require('http');
const { ok, done } = require('./helpers/check.js');
const { mkKit } = require('./helpers/hostkit.js');
const { isPublicAddress, guardedLookup, targetError } = require('../lib/netguard.js');
const { start } = require('../lib/server.js');

(async () => {
  // ---- the table. Each row: address, whether this host may connect to it
  const T = [
    ['8.8.8.8', true], ['1.1.1.1', true], ['93.184.216.34', true], ['172.15.255.255', true], ['172.32.0.0', true], ['100.63.255.255', true], ['100.128.0.0', true],
    ['192.0.1.1', true], ['198.17.255.255', true], ['198.20.0.0', true], ['223.255.255.255', true], ['11.0.0.1', true], ['9.255.255.255', true], ['126.255.255.255', true], ['128.0.0.1', true],
    ['0.0.0.0', false], ['0.1.2.3', false], ['10.0.0.1', false], ['10.255.255.255', false], ['100.64.0.1', false], ['100.127.255.255', false], ['127.0.0.1', false], ['127.255.255.254', false],
    ['169.254.169.254', false], ['172.16.0.0', false], ['172.31.255.255', false], ['192.0.0.1', false], ['192.0.2.7', false], ['192.88.99.1', false], ['192.168.1.1', false],
    ['198.18.0.1', false], ['198.19.255.255', false], ['198.51.100.9', false], ['203.0.113.9', false], ['224.0.0.1', false], ['239.255.255.255', false], ['240.0.0.1', false], ['255.255.255.255', false],
    ['2606:4700:4700::1111', true], ['2001:4860:4860::8888', true], ['2a00:1450:4001:81b::200e', true], ['3fff:1000::1', true], ['2003::1', true],
    ['::', false], ['::1', false], ['fe80::1', false], ['fec0::1', false], ['fc00::1', false], ['fd12:3456::1', false], ['ff02::1', false], ['100::1', false], ['64:ff9b::7f00:1', false],
    ['2001:db8::1', false], ['2001:0:4136:e378:8000:63bf:3fff:fdd2', false], ['2002:7f00:1::1', false], ['2002:808:808::1', false], ['3fff::1', false], ['3fff:fff::1', false],
    ['::ffff:127.0.0.1', false], ['::ffff:7f00:1', false], ['::ffff:10.0.0.1', false], ['::ffff:169.254.169.254', false], ['::ffff:8.8.8.8', true], ['::ffff:808:808', true],
    ['not an address', false], ['', false], ['999.1.1.1', false], ['1.2.3', false], ['fe80::1%eth0', false]
  ];
  const wrong = T.filter(([a, want]) => isPublicAddress(a) !== want).map(([a, want]) => a + ' should be ' + (want ? 'public' : 'refused'));
  ok('the address table: ' + T.length + ' addresses, each member of a special-use range and its neighbours just outside, judged as expected', wrong.length === 0, wrong.join('; '));
  ok('an address written as a number in a URL is judged as the address it is', targetError('http://2130706433/x') !== null && targetError('http://0x7f.1/x') !== null && targetError('http://[::1]:80/x') !== null && targetError('http://[::ffff:127.0.0.1]/x') !== null && targetError('http://8.8.8.8/x') === null && targetError('http://example.org/x') === null);
  ok('...unless private addresses are allowed (a --dev host)', targetError('http://127.0.0.1:9/x', { allowPrivate: true }) === null);

  // ---- the lookup handed to the socket
  { const fake = (map) => (h) => map[h] ? Promise.resolve(map[h]) : Promise.reject(Object.assign(new Error('nx'), { code: 'ENOTFOUND' }));
    const run = (lk, h, o) => new Promise((res) => lk(h, o || {}, (e, a, f) => res({ e, a, f })));
    const lk = guardedLookup({ resolve: fake({ pub: [{ address: '93.184.216.34', family: 4 }], priv: [{ address: '10.1.2.3', family: 4 }], mixed: [{ address: '93.184.216.34', family: 4 }, { address: '127.0.0.1', family: 4 }], v6: [{ address: '::1', family: 6 }], empty: [] }) });
    let r = await run(lk, 'pub'); ok('a name with a public address gets that address', !r.e && r.a === '93.184.216.34' && r.f === 4);
    r = await run(lk, 'pub', { all: true }); ok('...also when the socket asks for all of them', !r.e && Array.isArray(r.a) && r.a[0].address === '93.184.216.34');
    r = await run(lk, 'priv'); ok('a name with a private address is refused (EKEOPRIVATE)', r.e && r.e.code === 'EKEOPRIVATE' && !r.a);
    r = await run(lk, 'mixed', { all: true }); ok('a name with one public and one private address is refused whole (it is not "use the public one")', r.e && r.e.code === 'EKEOPRIVATE');
    r = await run(lk, 'v6'); ok('a name that points at ::1 is refused', r.e && r.e.code === 'EKEOPRIVATE');
    r = await run(lk, 'empty'); ok('a name with no address is an error', r.e && r.e.code === 'ENOTFOUND');
    r = await run(lk, 'nothing'); ok('a name that does not resolve passes the resolver\'s error on', r.e && r.e.code === 'ENOTFOUND');
    const lk2 = guardedLookup({ allowPrivate: true, resolve: fake({ priv: [{ address: '10.1.2.3', family: 4 }] }) });
    r = await run(lk2, 'priv'); ok('control: with private addresses allowed the same name is used', !r.e && r.a === '10.1.2.3'); }

  // ---- a real host, a fake DNS, a local web server that counts what reaches it
  fs.mkdirSync(path.join(__dirname, '..', 'scratch'), { recursive: true });
  const root = fs.mkdtempSync(path.join(__dirname, '..', 'scratch', 'ng-'));
  let hits = 0; const inner = http.createServer((req, res) => { hits++; res.writeHead(404, { 'Content-Type': 'application/json' }); res.end('{"error":"nothing here"}'); });
  await new Promise((r) => inner.listen(0, '127.0.0.1', r)); const ip = inner.address().port;
  const clock = () => Date.now();
  const dns = { 'evil.example': [{ address: '127.0.0.1', family: 4 }], 'meta.example': [{ address: '169.254.169.254', family: 4 }], 'both.example': [{ address: '93.184.216.34', family: 4 }, { address: '127.0.0.1', family: 4 }], 'v6.example': [{ address: '::1', family: 6 }] };
  const mk = (dir, fed) => start({ dataDir: path.join(root, dir), dev: true, now: clock, resolve: (h) => (h === 'literal.example' ? 'http://127.0.0.1:' + ip : 'http://' + h + ':' + ip), federation: Object.assign({ dnsResolve: (h) => Promise.resolve(dns[h]) }, fed) });
  const follow = async (H, kit, who, sid, host) => { const b = JSON.stringify({ host, name: 'xyz' }); return kit.call('POST', '/federation/follow', { body: b, auth: await kit.authHeader(H.origin, sid, who, 'POST', '/federation/follow', b) }); };
  for (const guarded of [true, false]) {
    const H = await mk(guarded ? 'g' : 'u', { allowPrivate: !guarded });
    const kit = mkKit(() => H, clock), p = await kit.person([H.origin]);
    const sid = (await kit.call('POST', '/session', { body: await kit.say(p, H.origin, { purpose: 'keo-host-session' }) })).json.sid;
    if (guarded) {
      hits = 0;
      const rs = {}; for (const h of ['evil.example', 'meta.example', 'both.example', 'v6.example', 'literal.example']) rs[h] = await follow(H, kit, p, sid, h);
      ok('guarded: a name that points at this machine, at the metadata address, at a mix of public and private, at ::1, or a URL with the address in it, is refused, and says why',
        Object.values(rs).every((r) => r.status === 422 && /does not connect to|not one this host connects to|Could not reach/.test(r.json.error)) && /name of the home host points at an address/.test(rs['evil.example'].json.error), JSON.stringify(Object.keys(rs).map((k) => rs[k].status + ' ' + rs[k].json.error)));
      ok('guarded: nothing at all reached the local web server (it counted ' + hits + ')', hits === 0, String(hits));
    } else {
      hits = 0; const r = await follow(H, kit, p, sid, 'evil.example');
      ok('control: with private addresses allowed the same request reaches the local web server and gets its answer back', hits >= 1 && r.status === 422 && /nothing here/.test(r.json.error), hits + ' ' + r.text.slice(0, 160));
    }
    await H.close();
  }
  { // a host that is NOT --dev, with no federation setting at all: private addresses are refused by default, and the default limits are on
    const H = await start({ dataDir: path.join(root, 'real'), host: 'tinylil.world', now: clock, resolve: () => 'http://127.0.0.1:' + ip });
    const kit = mkKit(() => H, clock), p = await kit.person([H.origin]);
    const sid = (await kit.call('POST', '/session', { body: await kit.say(p, H.origin, { purpose: 'keo-host-session' }) })).json.sid;
    hits = 0; const r = await follow(H, kit, p, sid, 'other.example');
    ok('a real (not --dev) host refuses a home host at a private address with no setting needed, and nothing reaches it', hits === 0 && r.status === 422 && /Could not reach/.test(r.json.error), hits + ' ' + r.text.slice(0, 140));
    ok('...and its default limits are on (a --dev host has none of the rate limits)', !!H.limits.read && !!H.limits.write && !!H.limits.follow && H.limits.book > 0);
    await H.close(); }
  await new Promise((r) => inner.close(r));
  try { fs.rmSync(root, { recursive: true, force: true }); } catch (e) { console.log('(scratch folder not removed: ' + e.message + ')'); }
  done('netguard');
})().catch((e) => { console.error('CRASH', e); process.exit(1); });
