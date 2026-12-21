'use strict';
// When the owner of a HOST is lost (lib/admin.js, bin/keo-server.js): a second owner as the normal protection (`add-owner`, `remove-admin` on an owner, the
// last owner never taken off), and `recover-owner` on the machine that holds the data folder as the last resort. Real hosts on loopback ports with scratch
// databases and the real command line; one machine, imitated passkey assertions, no browser, no shell. The command line reads the real clock, so this test's
// clock starts at the real one and only moves a second per statement.
const fs = require('fs'), path = require('path'), { spawnSync } = require('child_process');
const { DatabaseSync } = require('node:sqlite');
const { ok, done } = require('./helpers/check.js');
const { start } = require('../lib/server.js');
const { Store } = require('../lib/store.js');
const hd = require('../lib/handles.js');
const adm = require('../lib/admin.js');
const I = require('./helpers/identity.js');

const SEC = 1000, MIN = 60 * SEC, HOUR = 60 * MIN;
const BIN = path.join(__dirname, '..', 'bin', 'keo-server.js');

(async () => {
  fs.mkdirSync(path.join(__dirname, '..', 'scratch'), { recursive: true });
  const root = fs.mkdtempSync(path.join(__dirname, '..', 'scratch', 'own-'));
  let clock = Date.now();
  const mkHost = (dir, o) => start(Object.assign({ dataDir: path.join(root, dir), dev: true, now: () => clock }, o));
  let H = await mkHost('a');
  const call = async (method, p, o) => {
    o = o || {};
    const r = await fetch(H.url + p, { method, body: o.body !== undefined ? JSON.stringify(o.body) : undefined });
    const text = await r.text(); let json = null;
    try { json = JSON.parse(text); } catch (e) { /* not JSON */ }
    return { status: r.status, json, text };
  };
  const person = () => I.makeIdentity({ time: clock - 2 * HOUR });
  const say = async (who, fields, o) => I.statement(who, await I.signInCert(who, { aud: H.origin, now: clock - MIN }), Object.assign({ aud: H.origin }, fields), Object.assign({ time: clock }, o));
  const ask = async (who, op, fields, o) => { clock += SEC; return call('POST', '/admin', { body: await say(who, Object.assign({ purpose: adm.ADMIN_PURPOSE, op }, fields), o) }); };
  const claimName = async (who, name) => { clock += SEC; return call('POST', '/handles', { body: await say(who, { purpose: hd.CLAIM_PURPOSE, name }) }); };
  const roles = (h) => Object.fromEntries((h || H).store.admins().map((a) => [a.did, a.role]));
  const ownersOf = (h) => (h || H).store.admins().filter((a) => a.role === 'owner').length;
  const run = (args) => spawnSync(process.execPath, ['--no-warnings', BIN, ...args], { encoding: 'utf8' });
  const codeIn = (out) => { const m = /\n  ([0-9A-Z]{5}(?:-[0-9A-Z]{5}){3})\n/.exec(out || ''); return m ? m[1] : null; };

  const alice = await person(), bob = await person(), carol = await person(), dan = await person(), erin = await person(), fay = await person();
  let r = await ask(alice, 'claim', { code: H.adminCode });
  ok('(set up: alice names herself the owner with the code)', r.status === 200 && ownersOf() === 1, r.text);

  // ================================================================================================================
  // 1. A second owner
  // ================================================================================================================
  r = await ask(bob, 'add-owner', { target: bob.did });
  ok('somebody who is nobody here cannot make an owner, not even themselves', r.status === 403 && !H.store.admin(bob.did), r.text);
  r = await ask(alice, 'add-admin', { target: carol.did });
  r = await ask(carol, 'add-owner', { target: carol.did });
  ok('an admin cannot make an owner, not even herself', r.status === 403 && /only the owner/i.test(r.json.error) && H.store.admin(carol.did).role === 'admin', r.text);
  r = await ask(carol, 'remove-admin', { target: alice.did });
  ok('an admin cannot take an owner off', r.status === 403 && H.store.admin(alice.did).role === 'owner', r.text);

  r = await ask(alice, 'add-owner', { target: bob.did });
  ok('an owner makes somebody who is nobody here an owner', r.status === 200 && r.json.ok === true && r.json.role === 'owner' && r.json.target === bob.did && H.store.admin(bob.did).role === 'owner', r.text);
  ok('...and the row says who made them one', H.store.admin(bob.did).by === alice.did && !isNaN(H.store.admin(bob.did).added));
  r = await ask(bob, 'me');
  ok('the second owner is told they are an owner, and that the host cannot be claimed', r.json.role === 'owner' && r.json.claimable === false && r.json.registration === 'open', r.text);
  r = await ask(alice, 'add-owner', { target: bob.did });
  ok('making an owner of an owner changes nothing and says so', r.status === 200 && r.json.role === 'owner' && ownersOf() === 2 && H.store.countAdmins() === 3, r.text);
  r = await ask(alice, 'add-owner', { target: carol.did });
  ok('an owner makes an admin an owner (the same row, not a second one)', r.status === 200 && r.json.role === 'owner' && H.store.admin(carol.did).role === 'owner' && H.store.countAdmins() === 3 && ownersOf() === 3, r.text);
  r = await ask(carol, 'add-admin', { target: dan.did });
  ok('...and she can then do what only an owner may', r.status === 200 && H.store.admin(dan.did).role === 'admin', r.text);
  r = await ask(alice, 'add-owner', { target: dan.did });
  ok('a host has at most ' + adm.MAX_OWNERS + ' owners, and says so, and changes nothing', adm.MAX_OWNERS === 3 && r.status === 422 && /at most 3 owners/.test(r.json.error) && H.store.admin(dan.did).role === 'admin' && ownersOf() === 3, r.text);
  r = await ask(alice, 'add-owner', { target: erin.did });
  ok('...also for somebody new', r.status === 422 && !H.store.admin(erin.did) && ownersOf() === 3, r.text);
  r = await ask(alice, 'add-owner', { target: bob.did });
  ok('...but making somebody an owner who already is one is fine at the cap', r.status === 200 && r.json.role === 'owner' && ownersOf() === 3, r.text);
  r = await ask(alice, 'admins');
  ok('the admins list shows the three owners first and then the admin', r.status === 200 && r.json.admins.map((a) => a.role).join() === 'owner,owner,owner,admin' && r.json.admins.slice(0, 3).map((a) => a.target).sort().join() === [alice.did, bob.did, carol.did].sort().join(), r.text);
  r = await ask(alice, 'status');
  ok('the status counts everybody who runs the host', r.json.admins === 4, r.text);

  // bad requests
  for (const [what, f] of [['nothing said', {}], ['an identity that is not one', { target: 'did:nonsense' }], ['a name nobody holds', { name: 'nobody-by-that' }], ['a name that could never exist', { name: 'X' }]]) {
    const before = ownersOf(); r = await ask(alice, 'add-owner', f);
    ok('making an owner of ' + what + ' is refused', r.status === 422 && ownersOf() === before, r.text);
  }
  r = await ask(alice, 'remove-admin', { target: carol.did });
  ok('(an owner takes another owner off: carol is nobody here again)', r.status === 200 && r.json.role === null && !H.store.admin(carol.did) && ownersOf() === 2, r.text);
  r = await claimName(erin, 'erin');
  r = await ask(alice, 'add-owner', { name: 'erin' });
  ok('an owner is made by the name the person holds here', r.status === 200 && H.store.admin(erin.did).role === 'owner' && ownersOf() === 3, r.text);

  // the cap on people who run the host does not stop an admin becoming an owner, but stops a stranger
  { const hc = await mkHost('cap'); const saved = H; H = hc;
    const own = await person(); await ask(own, 'claim', { code: hc.adminCode });
    for (let i = 0; i < adm.MAX_ADMINS - 1; i++) { const x = await person(); await ask(own, 'add-admin', { target: x.did }); }
    const stranger = await person(), existing = hc.store.admins().filter((a) => a.role === 'admin')[0].did;
    let rr = await ask(own, 'add-owner', { target: stranger.did });
    ok('with ' + adm.MAX_ADMINS + ' people running the host a stranger cannot be made an owner', hc.store.countAdmins() === adm.MAX_ADMINS && rr.status === 422 && /at most 20/.test(rr.json.error) && !hc.store.admin(stranger.did), rr.text);
    rr = await ask(own, 'add-owner', { target: existing });
    ok('...but an admin can (nobody is added)', rr.status === 200 && hc.store.admin(existing).role === 'owner' && hc.store.countAdmins() === adm.MAX_ADMINS, rr.text);
    await hc.close(); H = saved; }

  // ---- taking owners off
  r = await ask(bob, 'remove-admin', { target: alice.did });
  ok('the second owner takes the first off (a lost identity): they are nobody here at once', r.status === 200 && r.json.role === null && !H.store.admin(alice.did), r.text);
  r = await ask(alice, 'me');
  ok('...and what they were is not read from anywhere but the database: they are told they are nobody', r.json.role === null, r.text);
  for (const [op, f] of [['set-policy', { policy: 'closed' }], ['requests'], ['admins'], ['add-admin', { target: fay.did }], ['add-owner', { target: fay.did }], ['remove-admin', { target: bob.did }]]) {
    r = await ask(alice, op, f); ok('the owner who was taken off may not ' + op, r.status === 403, r.text);
  }
  ok('...and nothing changed', ownersOf() === 2 && !H.store.admin(fay.did) && (await call('GET', '/registration')).json.registration === 'open');
  r = await ask(bob, 'remove-admin', { target: erin.did });
  ok('(a second take-off: erin is gone, bob is the last owner)', r.status === 200 && ownersOf() === 1 && roles()[bob.did] === 'owner', r.text);
  r = await ask(bob, 'remove-admin', { target: bob.did });
  ok('the last owner cannot be taken off, not even by themselves, and is told what to do', r.status === 422 && /owner cannot be removed/.test(r.json.error) && /another owner/.test(r.json.error) && H.store.admin(bob.did).role === 'owner', r.text);
  await ask(bob, 'add-owner', { target: carol.did });
  r = await ask(carol, 'remove-admin', { target: carol.did });
  ok('an owner may step down while another owner stays: they are nobody here', r.status === 200 && !H.store.admin(carol.did) && ownersOf() === 1 && roles()[bob.did] === 'owner', r.text);
  r = await ask(bob, 'remove-admin', { target: bob.did });
  ok('...and then bob is the last again', r.status === 422 && ownersOf() === 1, r.text);
  // two owners remove each other at the same moment: one of them goes, never both
  await ask(bob, 'add-owner', { target: carol.did });
  { clock += SEC; const s1 = await say(bob, { purpose: adm.ADMIN_PURPOSE, op: 'remove-admin', target: carol.did }), s2 = await say(carol, { purpose: adm.ADMIN_PURPOSE, op: 'remove-admin', target: bob.did });
    const rs = await Promise.all([call('POST', '/admin', { body: s1 }), call('POST', '/admin', { body: s2 })]);
    ok('two owners taking each other off at the same moment leave one owner, and one of the calls is refused', ownersOf() === 1 && rs.filter((q) => q.status === 200).length === 1 && rs.filter((q) => q.status >= 400).length === 1, rs.map((q) => q.status + ' ' + q.text).join(' | ')); }

  // an admin is still removed as before, and an owner is not an admin to be removed by the plain call at the store
  await ask([alice, bob, carol].find((p) => p.did === H.store.admins().filter((a) => a.role === 'owner')[0].did), 'add-admin', { target: dan.did });
  ok('(the store\'s plain remove still takes an admin and never an owner)', (() => { const o = H.store.admins().filter((a) => a.role === 'owner')[0].did; return H.store.removeAdmin(o) === false && H.store.admin(o).role === 'owner' && H.store.removeAdmin(dan.did) === true; })());

  // ---- the store itself (the rules a second process on the same file meets)
  { const f = path.join(root, 'store.sqlite'), s = new Store(f), s2 = new Store(f);
    let threw = false; try { s.addAdmin('did:keo:x', 'owner', 1, null); } catch (e) { threw = !e.conflict; }
    ok('addAdmin does not make owners (they have their own rules)', threw && s.admins().length === 0);
    s.claimOwner('did:keo:one', 1);
    let conflict = false; try { s2.claimOwner('did:keo:two', 2); } catch (e) { conflict = !!e.conflict; }
    ok('a claim through a second connection on the same file is refused once there is an owner', conflict && s.admins().length === 1);
    ok('addOwner: a new row, a promotion, the same again, and the cap', s.addOwner('did:keo:two', 3, 'did:keo:one', 3) === 'added' && (s.addAdmin('did:keo:adm', 'admin', 4, null), s.addOwner('did:keo:adm', 5, 'did:keo:one', 3)) === 'promoted' &&
      s.addOwner('did:keo:adm', 6, 'x', 3) === 'already' && s.addOwner('did:keo:four', 7, 'x', 3) === 'full' && s.ownerCount() === 3 && !s.admin('did:keo:four'));
    ok('removeOwner takes owners off while one stays, as one statement (also through a second connection)', s2.removeOwner('did:keo:two') === true && s.removeOwner('did:keo:adm') === true && s2.removeOwner('did:keo:one') === false && s.removeOwner('did:keo:one') === false && s.ownerCount() === 1);
    ok('removeOwner does not touch an admin or somebody unknown', (s.addAdmin('did:keo:a2', 'admin', 8, null), s.removeOwner('did:keo:a2')) === false && s.admin('did:keo:a2').role === 'admin' && s.removeOwner('did:keo:nobody') === false);
    s.close(); s2.close(); }

  // ---- a host made before this change: its unique index is dropped when it is opened, the owner stays
  { const old = path.join(root, 'old.sqlite'), d = new DatabaseSync(old);
    d.exec("CREATE TABLE admins (did TEXT PRIMARY KEY, role TEXT NOT NULL, added INTEGER NOT NULL, by TEXT); CREATE UNIQUE INDEX admins_one_owner ON admins (role) WHERE role = 'owner'; INSERT INTO admins VALUES ('did:keo:old', 'owner', 5, NULL); CREATE TABLE meta (k TEXT PRIMARY KEY, v TEXT NOT NULL);");
    const had = d.prepare("SELECT COUNT(*) AS c FROM sqlite_master WHERE name = 'admins_one_owner'").get().c; d.close();
    const s = new Store(old), idx = s.db.prepare("SELECT COUNT(*) AS c FROM sqlite_master WHERE name = 'admins_one_owner'").get().c;
    ok('(set up: the old database had the one-owner index)', had === 1);
    ok('a database made with one owner loses the one-owner index when it is opened, and keeps its owner', idx === 0 && s.admin('did:keo:old').role === 'owner' && s.ownerCount() === 1);
    ok('...and then takes a second owner', s.addOwner('did:keo:new', 6, 'did:keo:old', 3) === 'added' && s.ownerCount() === 2);
    s.close(); const s2 = new Store(old);
    ok('...and opens again with both', s2.ownerCount() === 2); s2.close(); }

  // owners survive a restart of a real host
  { const port = H.port; const owners = H.store.admins().filter((a) => a.role === 'owner').map((a) => a.did);
    await ask([alice, bob, carol].find((p) => p.did === owners[0]), 'add-owner', { target: fay.did });
    const before = H.store.admins().filter((a) => a.role === 'owner').map((a) => a.did).sort().join();
    await H.close(); H = await mkHost('a', { port });
    ok('the owners are the same after the host is started again, and it makes no code', H.store.admins().filter((a) => a.role === 'owner').map((a) => a.did).sort().join() === before && ownersOf() === 2 && H.adminCode === null); }

  // ================================================================================================================
  // 2. The last resort: recover-owner, in the code and on the command line
  // ================================================================================================================
  { const hr = await mkHost('rec'); const saved = H; H = hr;
    const o1 = await person(), o2 = await person(), adminP = await person(), newOwner = await person();
    const first = hr.adminCode; await ask(o1, 'claim', { code: first });
    await ask(o1, 'add-owner', { target: o2.did }); await ask(o1, 'add-admin', { target: adminP.did });
    await ask(adminP, 'set-policy', { policy: 'approval' });
    ok('(set up: two owners, one admin, a code already used)', ownersOf(hr) === 2 && hr.store.countAdmins() === 3 && hr.store.meta('admin-code') === '');

    // the function: atomic, and nothing changes when it cannot finish
    const realSet = hr.store.setMeta.bind(hr.store);
    hr.store.setMeta = (k, v) => { if (k === 'owner-recovery') throw new Error('disk full (imitated)'); return realSet(k, v); };
    let threw = false; try { hr.admin.recoverOwner(); } catch (e) { threw = /disk full/.test(e.message); }
    hr.store.setMeta = realSet;
    ok('a recovery that fails half way changes nothing: the owners are still owners and no code was made', threw && ownersOf(hr) === 2 && hr.store.meta('admin-code') === '');

    const t0 = clock, rec = hr.admin.recoverOwner();
    ok('recoverOwner takes every owner off, keeps the admin, and gives a new code', rec && rec.removed.slice().sort().join() === [o1.did, o2.did].sort().join() && !hr.store.hasOwner() && roles(hr)[adminP.did] === 'admin' && hr.store.countAdmins() === 1 && /^[0-9A-Z]{5}(-[0-9A-Z]{5}){3}$/.test(rec.code), JSON.stringify(rec));
    const note = JSON.parse(hr.store.meta('owner-recovery'));
    ok('...it leaves a row saying when and who was taken off, and the database keeps only a hash of the code', note.time >= t0 && note.removed.length === 2 && note.removed.indexOf(o1.did) >= 0 && hr.store.meta('admin-code').indexOf(rec.code.replace(/-/g, '')) < 0 && hr.store.meta('admin-code').indexOf(rec.code) < 0);
    r = await ask(o1, 'me');
    ok('the old owners are nobody here at once, and the host can be claimed again', r.json.role === null && r.json.claimable === true, r.text);
    r = await ask(o2, 'set-policy', { policy: 'open' });
    ok('...and cannot change anything', r.status === 403 && (await call('GET', '/registration')).json.registration === 'approval', r.text);
    r = await ask(adminP, 'requests');
    ok('the admin who stayed still can do an admin\'s work', r.status === 200, r.text);
    r = await ask(adminP, 'add-admin', { target: fay.did });
    ok('...but cannot make admins until there is an owner', r.status === 403, r.text);
    r = await ask(o1, 'claim', { code: first });
    ok('the code the old owner used is dead', r.status === 403 && !hr.store.hasOwner(), r.text);
    r = await ask(newOwner, 'claim', { code: rec.code });
    ok('the new code names a new owner, once', r.status === 200 && r.json.role === 'owner' && ownersOf(hr) === 1 && hr.store.admin(newOwner.did).role === 'owner' && (await ask(o1, 'claim', { code: rec.code })).status === 409, r.text);
    r = await ask(newOwner, 'add-admin', { target: o1.did });
    ok('...who can again make admins, and the old owner can be one of them (or an owner again, if they choose)', r.status === 200 && roles(hr)[o1.did] === 'admin', r.text);
    await hr.close(); H = saved; }

  { const hn = await mkHost('noowner'); const code = hn.adminCode, hash = hn.store.meta('admin-code');
    ok('recoverOwner on a host with no owner returns null, writes no row and does not replace the code', hn.admin.recoverOwner() === null && hn.store.meta('owner-recovery') === null && hn.store.meta('admin-code') === hash && code === hn.adminCode);
    await hn.close(); }

  // ---- the command line
  { const dir = 'cli', hc = await mkHost(dir); const saved = H; H = hc;
    const data = path.join(root, dir);
    const o1 = await person(), o2 = await person(), newOwner = await person(), adminP = await person();
    await ask(o1, 'claim', { code: hc.adminCode }); await ask(o1, 'add-owner', { target: o2.did }); await ask(o1, 'add-admin', { target: adminP.did });
    const snapshot = () => JSON.stringify(hc.store.admins()) + '|' + hc.store.meta('admin-code') + '|' + hc.store.meta('owner-recovery');
    const before = snapshot();

    let out = run(['recover-owner', '--data', data]);
    ok('"recover-owner" without --yes changes nothing, exits 2 and prints no code', out.status === 2 && snapshot() === before && codeIn(out.stdout) === null && out.stdout === '', out.stdout + out.stderr);
    ok('...it says in capitals that it is a warning, names every owner it would take off and says how to go on', /WARNING/.test(out.stderr) && out.stderr.indexOf(o1.did) >= 0 && out.stderr.indexOf(o2.did) >= 0 && out.stderr.indexOf(adminP.did) < 0 && /--yes/.test(out.stderr) && /Nothing was changed/.test(out.stderr), out.stderr);
    ok('"recover-owner" with no host to look at says how to use it and does nothing', run(['recover-owner']).status === 2 && run(['recover-owner', '--yes']).status === 2 && run(['recover-owner', '--data', path.join(root, 'nothing-here'), '--yes']).status === 2 && !fs.existsSync(path.join(root, 'nothing-here')));
    ok('(still nothing changed)', snapshot() === before);

    clock = Math.max(clock, Date.now());
    out = run(['recover-owner', '--data', data, '--yes']);
    const code = codeIn(out.stdout);
    ok('"recover-owner --yes" takes the owners off and prints a code on the console\'s output', out.status === 0 && code && /single use/.test(out.stdout) && ownersOf(hc) === 0 && roles(hc)[adminP.did] === 'admin', out.stdout + out.stderr);
    ok('...with a warning on the error output that names who was taken off, and no code there', /WARNING/.test(out.stderr) && out.stderr.indexOf(o1.did) >= 0 && out.stderr.indexOf(o2.did) >= 0 && codeIn(out.stderr) === null && out.stderr.indexOf(code) < 0, out.stderr);
    ok('...and it leaves its row in the database', (() => { const n = JSON.parse(hc.store.meta('owner-recovery')); return n.removed.length === 2 && n.time > 0; })());
    r = await ask(o1, 'me');
    ok('the host that is RUNNING sees it at once: the old owner is nobody and the host can be claimed', r.json.role === null && r.json.claimable === true, r.text);
    r = await ask(newOwner, 'claim', { code });
    ok('...and the printed code names the new owner on the running host', r.status === 200 && r.json.role === 'owner' && hc.store.admin(newOwner.did).role === 'owner', r.text);
    out = run(['recover-owner', '--data', data]);
    ok('it lists only the new owner now', out.status === 2 && out.stderr.indexOf(newOwner.did) >= 0 && out.stderr.indexOf(o1.did) < 0, out.stderr);
    await hc.close();
    // a host with NO owner: nothing to do, and it says which command to use
    const hn = await mkHost('cli-none'); const hash = hn.store.meta('admin-code'); await hn.close();
    for (const args of [['recover-owner', '--data', path.join(root, 'cli-none')], ['recover-owner', '--data', path.join(root, 'cli-none'), '--yes']]) {
      out = run(args); const s = new Store(path.join(root, 'cli-none', 'host.sqlite'));
      ok('"recover-owner' + (args.length > 3 ? ' --yes' : '') + '" on a host with no owner says so, points to admin-code and changes nothing', out.status === 1 && /no owner/.test(out.stderr) && /admin-code/.test(out.stderr) && out.stdout === '' && s.meta('admin-code') === hash && s.meta('owner-recovery') === null, out.stdout + out.stderr);
      s.close(); }
    out = run(['admin-code', '--data', data]);
    ok('"admin-code" on a host that has an owner points to the last resort', out.status === 1 && /recover-owner/.test(out.stderr) && !/[0-9A-Z]{5}-[0-9A-Z]{5}/.test(out.stdout), out.stderr);
    H = saved; }

  await H.close();
  try { fs.rmSync(root, { recursive: true, force: true }); } catch (e) { console.log('(scratch folder not removed: ' + e.message + ')'); }
  done('host-owner');
})().catch((e) => { console.error('CRASH', e); process.exit(1); });
