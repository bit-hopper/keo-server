'use strict';
// The people who run a host (lib/admin.js): the one-time code that names the owner, who may do what, the registration policy
// (open, approval, closed) and the requests an admin answers, the list of names, and the admins. A real host on a loopback port with a scratch
// database, as listing.test.js; still one machine, no real passkey (imitated assertions).
const fs = require('fs'), os = require('os'), path = require('path'), { spawnSync } = require('child_process');
const { DatabaseSync } = require('node:sqlite');
const { ok, done } = require('./helpers/check.js');
const { start } = require('../lib/server.js');
const { Store } = require('../lib/store.js');
const hd = require('../lib/handles.js');
const adm = require('../lib/admin.js');
const cl = require('../lib/clog.js');
const I = require('./helpers/identity.js');

const SEC = 1000, MIN = 60 * SEC, HOUR = 60 * MIN, DAY = 24 * HOUR;
const BIN = path.join(__dirname, '..', 'bin', 'keo-server.js');

(async () => {
  fs.mkdirSync(path.join(__dirname, '..', 'scratch'), { recursive: true });
  const root = fs.mkdtempSync(path.join(__dirname, '..', 'scratch', 'adm-'));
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
  // a person is an identity; every statement gets a certificate made a minute ago, so the clock may move as far as a test needs
  const person = () => I.makeIdentity({ time: clock - 2 * HOUR });
  const say = async (who, fields, o) => I.statement(who, await I.signInCert(who, { aud: H.origin, now: clock - MIN }), Object.assign({ aud: H.origin }, fields), Object.assign({ time: clock }, o));
  // the clock moves on a second for every statement, so that "later" is later
  const ask = async (who, op, fields, o) => { clock += SEC; return call('POST', '/admin', { body: await say(who, Object.assign({ purpose: adm.ADMIN_PURPOSE, op }, fields), o) }); };
  const claim = async (who, name, o) => { clock += SEC; return call('POST', '/handles', { body: await say(who, { purpose: hd.CLAIM_PURPOSE, name }, o) }); };
  const requests = async (who) => (await ask(who, 'requests')).json.requests;
  const rowOf = (rows, name) => rows.filter((r) => r.name === name)[0];

  const alice = await person(), bob = await person(), carol = await person(), dan = await person();

  // ================================================================================================================
  // 1. A host with no owner makes a code, and only that code names one
  // ================================================================================================================
  const code = H.adminCode;
  ok('a host with no owner starts with a one-time code, 20 symbols in four groups', typeof code === 'string' && /^[0-9A-HJKMNP-TV-Z]{5}(-[0-9A-HJKMNP-TV-Z]{5}){3}$/.test(code), String(code));
  ok('the host keeps only a hash of it: neither the code nor its plain form is in the database', (() => { const m = H.store.meta('admin-code'); return typeof m === 'string' && m.length > 0 && m.indexOf(code) < 0 && m.indexOf(code.replace(/-/g, '')) < 0; })());
  let r = await call('GET', '/registration');
  ok('anybody may ask how the host takes in names: open until an admin says otherwise', r.status === 200 && r.json.ok && r.json.registration === 'open' && r.json.host === H.host, r.text);
  r = await ask(alice, 'me');
  ok('a person who is nobody here is told so, and that the host can still be claimed', r.status === 200 && r.json.role === null && r.json.claimable === true && r.json.registration === undefined && r.json.host === H.host, r.text);
  for (const bad of [undefined, '', 'nope', 12345, null, { code }, [code], 'x'.repeat(100), code.slice(0, -1), code + '0']) {
    r = await ask(alice, 'claim', { code: bad });
    ok('a wrong code (' + String(JSON.stringify(bad)).slice(0, 24) + ') is refused', r.status === 403 && /not right/.test(r.json.error) && !H.store.hasOwner(), r.text);
  }
  const other = adm.newCode().replace(/.$/, code.slice(-1) === '0' ? '1' : '0');
  r = await ask(alice, 'claim', { code: other });
  ok('a well-formed code that is not this host\'s is refused', r.status === 403 && !H.store.hasOwner(), r.text);
  ok('the code stays good after wrong tries', H.store.meta('admin-code').length > 0 && (await ask(alice, 'me')).json.claimable === true);
  ok('a code is read as a person types it: capitals, dashes and spaces do not matter, O is 0 and I or L is 1', adm.normalizeCode(' ' + code.toLowerCase().replace(/-/g, ' ') + ' ') === code.replace(/-/g, '') && adm.normalizeCode('OOOOO-IIIII-LLLLL-0O1IL') === '00000' + '11111' + '11111' + '00111' && adm.normalizeCode('UUUUU-UUUUU-UUUUU-UUUUU') === null);
  r = await ask(bob, 'requests');
  ok('before there is an owner, nobody may ask for the admins\' lists', r.status === 403, r.text);

  r = await ask(alice, 'claim', { code: ' ' + code.toLowerCase().replace(/-/g, ' ') });
  ok('the right code names the owner (here typed in lower case with spaces)', r.status === 200 && r.json.role === 'owner' && H.store.hasOwner() && H.store.admin(alice.did) && H.store.admin(alice.did).role === 'owner', r.text);
  ok('...and the code is gone from the database', H.store.meta('admin-code') === '');
  r = await ask(alice, 'me');
  ok('the owner is told she is the owner, and the policy', r.json.role === 'owner' && r.json.claimable === false && r.json.registration === 'open', r.text);
  r = await ask(bob, 'claim', { code });
  ok('the same code does nothing a second time', r.status === 409 && /already has an owner/.test(r.json.error) && !H.store.admin(bob.did), r.text);

  // the same statement twice: the second is refused whatever it says
  clock += SEC; const stMe = await say(alice, { purpose: adm.ADMIN_PURPOSE, op: 'me' });
  ok('a statement is taken once', (await call('POST', '/admin', { body: stMe })).status === 200 && (await call('POST', '/admin', { body: stMe })).status === 409);

  // ---- a race: two people with the right code at once
  { const hostB = await mkHost('race'); const saved = H; H = hostB;
    const x = await person(), y = await person(); clock += SEC;
    const sx = await say(x, { purpose: adm.ADMIN_PURPOSE, op: 'claim', code: hostB.adminCode }), sy = await say(y, { purpose: adm.ADMIN_PURPOSE, op: 'claim', code: hostB.adminCode });
    const rs = await Promise.all([call('POST', '/admin', { body: sx }), call('POST', '/admin', { body: sy })]);
    ok('two people presenting the right code at once: exactly one is the owner', rs.map((q) => q.status).sort().join() === '200,409' && hostB.store.admins().length === 1 && hostB.store.admins()[0].role === 'owner', rs.map((q) => q.text).join(' '));
    // ANOTHER PROCESS on the same file got in between the check and the write: simulated here by the check saying "no owner" once (the database's own rule then refuses)
    const z = await person(); hostB.store.setMeta('admin-code', JSON.stringify({ hash: adm.hashCode(adm.normalizeCode(hostB.adminCode)), time: clock }));
    // (the claim's own early look says "no owner" once; the check made inside the write's transaction is the real one and sees the owner)
    const realHas = hostB.store.hasOwner.bind(hostB.store); let lied = false;
    hostB.store.hasOwner = () => { if (!lied) { lied = true; return false; } return realHas(); };
    const late = await ask(z, 'claim', { code: hostB.adminCode });
    delete hostB.store.hasOwner;
    ok('a claim that loses to another process by the database\'s rule is refused in words, not an error', lied && late.status === 409 && /already has an owner/.test(late.json.error) && !hostB.store.admin(z.did) && hostB.store.admins().length === 1, late.text);
    await hostB.close(); H = saved; }

  // ================================================================================================================
  // 2. Who may do what
  // ================================================================================================================
  const calls = [['set-policy', { policy: 'closed' }], ['requests'], ['names'], ['admins'], ['decide', { target: dan.did, name: 'x1', accept: true }], ['add-admin', { target: carol.did }], ['remove-admin', { target: alice.did }]];
  for (const [op, f] of calls) { r = await ask(bob, op, f); ok('somebody who is not an admin may not ' + op, r.status === 403, r.text); }
  ok('...and nothing changed', (await call('GET', '/registration')).json.registration === 'open' && H.store.admins().length === 1);
  r = await ask(alice, 'add-admin', { target: carol.did });
  ok('the owner adds an admin by identity', r.status === 200 && r.json.role === 'admin' && r.json.target === carol.did && H.store.admin(carol.did).role === 'admin', r.text);
  r = await ask(alice, 'add-admin', { target: carol.did });
  ok('...adding her again changes nothing', r.status === 200 && r.json.role === 'admin' && H.store.admins().length === 2, r.text);
  r = await ask(alice, 'add-admin', { target: alice.did });
  ok('...the owner added as an admin stays the owner', r.status === 200 && r.json.role === 'owner' && H.store.admin(alice.did).role === 'owner', r.text);
  r = await ask(carol, 'me');
  ok('the admin is told she is an admin, and the policy', r.json.role === 'admin' && r.json.claimable === false && r.json.registration === 'open', r.text);
  r = await ask(carol, 'add-admin', { target: bob.did }); ok('an admin may not add admins', r.status === 403 && /only the owner/i.test(r.json.error) && !H.store.admin(bob.did), r.text);
  r = await ask(carol, 'remove-admin', { target: alice.did }); ok('...nor remove one', r.status === 403 && H.store.admin(alice.did), r.text);
  r = await ask(alice, 'remove-admin', { target: alice.did }); ok('the owner cannot be removed, not even by the owner', r.status === 422 && /owner cannot/.test(r.json.error) && H.store.hasOwner(), r.text);
  r = await ask(alice, 'remove-admin', { target: bob.did }); ok('removing somebody who is not an admin is a 404', r.status === 404, r.text);
  r = await ask(alice, 'add-admin', { target: 'did:nonsense' }); ok('an identity that is not one is refused', r.status === 422, r.text);
  r = await ask(alice, 'add-admin', {}); ok('who to add must be said', r.status === 422 && /Say who/.test(r.json.error), r.text);
  r = await ask(alice, 'add-admin', { name: 'nobody-by-that' }); ok('a name nobody holds here is refused', r.status === 422 && /Nobody holds/.test(r.json.error), r.text);
  r = await ask(alice, 'add-admin', { name: 'X' }); ok('a name that could never exist is refused with the name rule\'s words', r.status === 422, r.text);
  r = await claim(dan, 'dan');
  ok('(a person claims a name on an open host)', r.status === 200 && r.json.address === 'dan@' + H.host, r.text);
  r = await ask(alice, 'add-admin', { name: 'dan' }); ok('the owner adds an admin by the name that person holds here', r.status === 200 && r.json.target === dan.did && H.store.admin(dan.did).role === 'admin', r.text);
  r = await ask(alice, 'admins');
  ok('the admins are listed, the owner first', r.status === 200 && r.json.admins.length === 3 && r.json.admins[0].role === 'owner' && r.json.admins[0].target === alice.did && r.json.admins.slice(1).every((a) => a.role === 'admin') && r.json.admins.every((a) => !isNaN(Date.parse(a.added))), r.text);
  r = await ask(alice, 'remove-admin', { name: 'dan' }); ok('the owner removes an admin (here by name)', r.status === 200 && r.json.role === null && !H.store.admin(dan.did), r.text);
  r = await ask(dan, 'requests'); ok('...who may then do nothing', r.status === 403, r.text);
  r = await ask(carol, 'requests'); ok('...while the other admin still may', r.status === 200, r.text);
  { const ids = []; for (let i = 0; i < adm.MAX_ADMINS; i++) ids.push(await person());
    let last = null, n = H.store.countAdmins();
    for (const x of ids) { last = await ask(alice, 'add-admin', { target: x.did }); if (last.status !== 200) break; n = H.store.countAdmins(); }
    ok('a host has at most ' + adm.MAX_ADMINS + ' admins (the owner counted), and says so', last.status === 422 && n === adm.MAX_ADMINS && /at most/.test(last.json.error), n + ' ' + last.text);
    for (const x of ids) H.store.removeAdmin(x.did); }

  // ================================================================================================================
  // 3. What a statement must be
  // ================================================================================================================
  r = await call('POST', '/admin', { body: await say(alice, { purpose: 'keo-cx-listing', op: 'me' }) }); ok('a statement made for something else is refused', r.status === 422 && /something else/.test(r.json.error), r.text);
  r = await call('POST', '/admin', { body: await I.statement(alice, await I.signInCert(alice, { aud: 'http://elsewhere.example', now: clock - MIN }), { purpose: adm.ADMIN_PURPOSE, aud: 'http://elsewhere.example', op: 'me' }, { time: clock }) });
  ok('a statement for another host is refused', r.status === 422 && /another host/.test(r.json.error), r.text);
  r = await ask(alice, 'me', {}, { time: clock - 11 * MIN }); ok('a statement older than ten minutes is refused', r.status === 422 && /too old/.test(r.json.error), r.text);
  for (const op of ['nope', '', undefined, 7, '__proto__', 'constructor', 'toString', 'hasOwnProperty']) { r = await ask(alice, op); ok('an op that is not one (' + JSON.stringify(op) + ') is refused, not run', r.status === 422 && /not something an admin/.test(r.json.error), r.text); }
  r = await call('POST', '/admin', { body: { nope: 1 } }); ok('a body that is not a statement is a 400', r.status === 400, r.text);
  r = await call('POST', '/admin', { body: { msg: {}, bundle: {} } }); ok('an empty statement is a refusal, not a crash', r.status >= 400 && r.status < 500, r.text);
  // a write must be later than the last one taken from that admin; a read is not held to it
  clock += SEC; const w1 = await say(alice, { purpose: adm.ADMIN_PURPOSE, op: 'set-policy', policy: 'open' });
  clock += SEC; const w2 = await say(alice, { purpose: adm.ADMIN_PURPOSE, op: 'set-policy', policy: 'open' });
  ok('a write made after the last one is taken', (await call('POST', '/admin', { body: w2 })).status === 200);
  r = await call('POST', '/admin', { body: w1 });
  ok('a write made BEFORE the last one taken is refused (an old statement cannot be played over a later one)', r.status === 409 && /later statement/.test(r.json.error), r.text);
  clock += SEC; const rd1 = await say(alice, { purpose: adm.ADMIN_PURPOSE, op: 'admins' });
  clock += SEC; const rd2 = await say(alice, { purpose: adm.ADMIN_PURPOSE, op: 'admins' });
  ok('two reads reaching the host in the opposite order are both answered', (await call('POST', '/admin', { body: rd2 })).status === 200 && (await call('POST', '/admin', { body: rd1 })).status === 200);

  // ================================================================================================================
  // 4. Registration: open, approval, closed
  // ================================================================================================================
  const eve = await person(), frank = await person(), gus = await person(), hank = await person(), ivy = await person(), jo = await person();
  r = await ask(carol, 'set-policy', { policy: 'maybe' }); ok('a policy that is not one is refused', r.status === 422 && (await call('GET', '/registration')).json.registration === 'open', r.text);
  r = await ask(carol, 'set-policy', { policy: 'approval' });
  ok('an admin (not only the owner) changes the policy, and it is public', r.status === 200 && r.json.registration === 'approval' && (await call('GET', '/registration')).json.registration === 'approval', r.text);
  r = await claim(eve, 'eve');
  ok('with approval, a claim is not granted: it is a request, and the answer says so', r.status === 202 && r.json.ok === true && r.json.pending === true && r.json.name === 'eve' && r.json.address === 'eve@' + H.host && !r.json.record, r.text);
  ok('...no name was given and no name is on the host\'s records', (await call('GET', '/.well-known/keo/id/eve')).status === 404 && H.store.activeHandleOf(eve.did) === null);
  let rows = await requests(carol);
  ok('...the admins see the request: who, which name, waiting', rows.length === 1 && rows[0].target === eve.did && rows[0].name === 'eve' && rows[0].status === 'pending' && !isNaN(Date.parse(rows[0].time)), JSON.stringify(rows));
  r = await claim(eve, 'eve'); ok('asking again for the same name changes nothing', r.status === 202 && (await requests(carol)).length === 1);
  r = await claim(eve, 'evelyn'); rows = await requests(carol);
  ok('asking for another name replaces the request (one request for each identity)', r.status === 202 && rows.length === 1 && rows[0].name === 'evelyn' && rows[0].status === 'pending', JSON.stringify(rows));
  r = await claim(frank, 'dan'); ok('a name somebody holds is refused at once, and no request is made', r.status === 409 && /taken/.test(r.json.error) && (await requests(carol)).length === 1, r.text);
  r = await claim(frank, 'x'); ok('a name that could never exist is refused, and no request is made', r.status === 400 && (await requests(carol)).length === 1, r.text);
  r = await ask(carol, 'decide', { target: eve.did, name: 'eve', accept: true }); ok('an answer about a name she no longer asks for is a 404', r.status === 404, r.text);
  r = await ask(carol, 'decide', { target: eve.did, name: 'evelyn', accept: 'yes' }); ok('accept must be true or false', r.status === 422, r.text);
  r = await ask(carol, 'decide', { target: 'did:nonsense', name: 'evelyn', accept: true }); ok('whose request must be an identity', r.status === 422, r.text);
  r = await ask(carol, 'decide', { target: frank.did, name: 'frank', accept: true }); ok('an answer about a request nobody made is a 404', r.status === 404, r.text);
  r = await ask(carol, 'decide', { target: eve.did, name: 'evelyn', accept: false });
  ok('an admin declines it', r.status === 200 && r.json.status === 'declined' && rowOf(await requests(carol), 'evelyn').status === 'declined', r.text);
  r = await claim(eve, 'evelyn'); ok('the person is told it was declined, in words', r.status === 403 && /declined/.test(r.json.error) && !H.store.activeHandleOf(eve.did), r.text);
  r = await claim(eve, 'eve2'); rows = await requests(carol);
  ok('a different name is a new request', r.status === 202 && rows.length === 1 && rows[0].name === 'eve2' && rows[0].status === 'pending', JSON.stringify(rows));
  r = await ask(carol, 'decide', { target: eve.did, name: 'eve2', accept: true });
  ok('an admin approves it', r.status === 200 && r.json.status === 'approved' && rowOf(await requests(carol), 'eve2').status === 'approved', r.text);
  ok('...approving grants nothing yet: the name is not on the records', (await call('GET', '/.well-known/keo/id/eve2')).status === 404);
  r = await claim(hank, 'eve2'); ok('...and nobody else is given the name meanwhile', r.status === 409 && /kept for somebody else/.test(r.json.error), r.text);
  r = await claim(eve, 'eve2');
  ok('the person claims again, and the claim is granted', r.status === 200 && r.json.address === 'eve2@' + H.host && H.store.activeHandleOf(eve.did).name === 'eve2', r.text);
  ok('...the request is done: no longer listed', (await requests(carol)).length === 0);
  { const rec = (await call('GET', '/.well-known/keo/id/eve2')).json; const v = await hd.verifyRecord(rec.record, { host: H.host, name: 'eve2', hostKeyZ32: H.hostKey.publicZ32, now: clock, pin: undefined, dev: true });
    ok('...and the record verifies for a reader (the claim it rests on is fresh)', v.ok && v.did === eve.did && v.status === 'active', JSON.stringify(v)); }
  r = await claim(eve, 'eve2'); ok('claiming her own name again is a refresh, with approval on', r.status === 200 && H.store.handle('eve2').seq === 2, r.text);
  // approving takes the name only if it is still free for that person
  r = await claim(ivy, 'jack'); ok('(ivy asks for "jack")', r.status === 202);
  await ask(carol, 'set-policy', { policy: 'open' });
  r = await claim(jo, 'jack'); ok('(the host opens, and jo is given "jack")', r.status === 200);
  await ask(carol, 'set-policy', { policy: 'approval' });
  r = await ask(carol, 'decide', { target: ivy.did, name: 'jack', accept: true }); ok('approving a name that was given to somebody else meanwhile is refused', r.status === 409 && /taken/.test(r.json.error) && rowOf(await requests(carol), 'jack').status === 'pending', r.text);
  r = await ask(carol, 'decide', { target: ivy.did, name: 'jack', accept: false }); ok('...but declining it is allowed', r.status === 200);
  // two requests for one name: approving one keeps it from the other
  r = await claim(frank, 'twin'); const r2 = await claim(gus, 'twin'); ok('(two people ask for "twin")', r.status === 202 && r2.status === 202);
  r = await ask(carol, 'decide', { target: frank.did, name: 'twin', accept: true }); ok('an admin approves one', r.status === 200);
  r = await ask(carol, 'decide', { target: gus.did, name: 'twin', accept: true }); ok('...and cannot approve the same name for the other', r.status === 409 && /already approved/.test(r.json.error), r.text);
  r = await claim(gus, 'twin'); ok('...and the other is not given it by claiming again (the request stays, waiting)', r.status === 409, r.text);
  r = await ask(carol, 'decide', { target: frank.did, name: 'twin', accept: false }); ok('an approval can be taken back before it is used', r.status === 200 && rowOf(await requests(carol), 'twin') !== undefined);
  r = await claim(frank, 'twin'); ok('...and then the person is told it was declined', r.status === 403, r.text);

  // ---- closed
  r = await ask(carol, 'set-policy', { policy: 'closed' }); ok('an admin closes the host', r.status === 200 && (await call('GET', '/registration')).json.registration === 'closed', r.text);
  r = await claim(hank, 'hank'); ok('a new name is refused, in words, with no request kept', r.status === 403 && /not taking new names/.test(r.json.error) && !rowOf(await requests(carol), 'hank'), r.text);
  r = await claim(eve, 'eve2'); ok('a person who holds a name still refreshes it', r.status === 200 && H.store.handle('eve2').seq === 3, r.text);
  r = await claim(dan, 'dan'); ok('...and so does one who was an admin', r.status === 200, r.text);
  await ask(carol, 'set-policy', { policy: 'approval' });
  r = await claim(hank, 'hank'); await ask(carol, 'decide', { target: hank.did, name: 'hank', accept: true });
  await ask(carol, 'set-policy', { policy: 'closed' });
  r = await claim(hank, 'hank'); ok('closing also stops a request that was approved and not yet used', r.status === 403 && !H.store.activeHandleOf(hank.did), r.text);
  await ask(carol, 'set-policy', { policy: 'open' });
  r = await claim(hank, 'hank'); ok('...it works again when the host opens (open takes any claim; the approval row is done with)', r.status === 200 && H.store.activeHandleOf(hank.did).name === 'hank' && !rowOf(await requests(carol), 'hank'), r.text);
  r = await claim(gus, 'gusname'); ok('an open host gives a name to whoever claims it, as it always did', r.status === 200);

  // ---- requests are forgotten
  await ask(carol, 'set-policy', { policy: 'approval' });
  for (const x of H.store.requests(5000)) H.store.dropRequest(x.did);     // (the earlier tests' rows are not what this part is about)
  const kate = await person(), liam = await person(), mia = await person();
  await claim(kate, 'kate'); await claim(liam, 'liam'); await claim(mia, 'mia');
  await ask(carol, 'decide', { target: liam.did, name: 'liam', accept: true }); await ask(carol, 'decide', { target: mia.did, name: 'mia', accept: false });
  clock += 31 * DAY;
  r = await claim(liam, 'liam'); ok('an approval that is thirty days old has lapsed: claiming is a new request, not a grant', r.status === 202 && !H.store.activeHandleOf(liam.did), r.text);
  rows = await requests(carol);
  ok('...an answer is forgotten after thirty days (the decline too), and a request nobody answered is not', rows.map((x) => x.name + ':' + x.status).sort().join() === 'kate:pending,liam:pending', JSON.stringify(rows));
  clock += 60 * DAY;
  rows = await requests(carol);
  ok('a request nobody answered is forgotten after ninety days (and the host forgets it by being asked, with no claim to prompt it)', rows.map((x) => x.name).join() === 'liam', JSON.stringify(rows));

  // ---- the table is bounded
  for (const x of H.store.requests(5000)) H.store.dropRequest(x.did);
  for (let i = 0; i < adm.MAX_REQUESTS; i++) H.store.askForName('did:keo:filler' + i, 'filler' + i, clock);
  const nina = await person();
  r = await claim(nina, 'nina'); ok('a host holding as many requests as it will refuses a new person, in words', r.status === 503 && /too many requests/.test(r.json.error) && H.store.request(nina.did) === null, r.text);
  H.store.dropRequest('did:keo:filler0'); H.store.askForName(mia.did, 'mia2', clock);
  r = await claim(mia, 'mia3'); ok('...but a person who already asked may change the name', r.status === 202 && H.store.request(mia.did).name === 'mia3' && H.store.countRequests() === adm.MAX_REQUESTS, r.text);
  ok('...the list of requests is a page, not the whole table', (await requests(carol)).length === adm.REQUESTS_PAGE);
  for (const x of H.store.requests(5000)) H.store.dropRequest(x.did);

  // ================================================================================================================
  // 5. The list of names
  // ================================================================================================================
  await ask(carol, 'set-policy', { policy: 'open' });
  r = await ask(carol, 'names');
  const listed = r.json.entries.map((e) => e.name);
  ok('the admins see every name, in order, with who holds it and since when', r.status === 200 && listed.join() === listed.slice().sort().join() && listed.includes('dan') && listed.includes('eve2') && r.json.entries.every((e) => e.status === 'active' && kdParse(e.target) && !isNaN(Date.parse(e.time))) && r.json.next === null, r.text.slice(0, 300));
  function kdParse(d) { return /^did:/.test(d); }
  ok('...and the DID shown is the holder\'s', r.json.entries.find((e) => e.name === 'eve2').target === eve.did);
  r = await ask(carol, 'names', { limit: 2 }); const p2 = await ask(carol, 'names', { limit: 2, after: r.json.next });
  ok('a page of two has a place to go on from, and the next page starts after it', r.json.entries.length === 2 && r.json.next === r.json.entries[1].name && p2.json.entries[0].name > r.json.next, r.text);
  let seen = [], after = '', pages = 0;
  do { const x = await ask(carol, 'names', { limit: 3, after }); seen = seen.concat(x.json.entries.map((e) => e.name)); after = x.json.next || ''; pages++; } while (after && pages < 50);
  ok('walking the pages gives every name once', seen.join() === listed.join(), seen.join() + ' / ' + listed.join());
  r = await ask(carol, 'names', { after: 'A%' }); ok('a place that is not a name is refused', r.status === 422, r.text);
  r = await ask(carol, 'names', { after: 7 }); ok('...so is one that is not text', r.status === 422, r.text);
  r = await ask(carol, 'names', { limit: 'lots' }); ok('a limit that is not a number is the usual page', r.status === 200 && r.json.entries.length === listed.length, r.text);
  clock += SEC; await call('POST', '/handles/release', { body: await say(gus, { purpose: hd.RELEASE_PURPOSE, name: 'gusname' }) });
  r = await ask(carol, 'names'); ok('a name somebody left is listed as left (and is still not given out again)', r.json.entries.find((e) => e.name === 'gusname').status === 'released');

  // ================================================================================================================
  // 5b. The constellations on the host, the copies it keeps, its counts, and taking a constellation off the listing
  // ================================================================================================================
  const cxMake = async (who, name, policy) => { clock += SEC; return call('POST', '/c/' + name + '/events', { body: await say(who, { purpose: cl.EVENT_PURPOSE, cx: null, type: 'genesis', body: { name, host: H.host, policy } }) }); };
  const cxList = async (who, name, listed) => { clock += SEC; return call('POST', '/c/' + name + '/listing', { body: await say(who, { purpose: 'keo-cx-listing', name, listed }) }); };
  const cxNames = (rr) => rr.json.entries.map((e) => e.name);
  const cxA = (await cxMake(bob, 'alpha-club', { join: 'open' })).json.cx;
  await cxMake(bob, 'alphabet', { join: 'invite' }); await cxMake(bob, 'beta-club', { join: 'open' });
  await cxMake(bob, 'vault-gamma', { join: 'invite', sealed: true, history: true }); await cxMake(hank, 'hanks-place', { join: 'open' });
  for (const [op, f] of [['constellations'], ['copies'], ['status'], ['unlist', { name: 'alpha-club' }], ['relist', { name: 'alpha-club' }]]) {
    r = await ask(bob, op, f); ok('the owner of a constellation, who runs nothing here, may not ask for ' + op, r.status === 403, r.text);
  }
  r = await ask(carol, 'constellations');
  ok('an admin sees every constellation on the host, in name order, with how many people, how it is joined, whether it is private and whether it is listed',
    r.status === 200 && cxNames(r).join() === 'alpha-club,alphabet,beta-club,hanks-place,vault-gamma' && r.json.total === 5 && r.json.next === null && r.json.entries.every((e) => Object.keys(e).sort().join() === 'delisted,history,join,listed,members,name,sealed' && e.members === 1 && e.listed === false && e.delisted === false), r.text);
  ok('...a private one says so, and the past shared; an open and an invitation-only one say how they are joined', (() => { const e = (n) => r.json.entries.find((x) => x.name === n); return e('vault-gamma').sealed === true && e('vault-gamma').history === true && e('alpha-club').join === 'open' && e('alpha-club').sealed === false && e('alphabet').join === 'invite'; })(), r.text);
  ok('...and nothing in the answer is an identity, an id or a key', r.text.indexOf(bob.did) < 0 && r.text.indexOf(hank.did) < 0 && r.text.indexOf(cxA) < 0 && !/did:|"cx"|"head"|key/.test(r.text), r.text);
  r = await ask(carol, 'constellations', { limit: 2 }); const c2 = await ask(carol, 'constellations', { limit: 2, after: r.json.next });
  ok('a page of two has a place to go on from, and the next page starts after it', r.json.entries.length === 2 && r.json.next === 'alphabet' && c2.json.entries[0].name === 'beta-club', r.text);
  { let seenC = [], aft = '', pg = 0; do { const x = await ask(carol, 'constellations', { limit: 2, after: aft }); seenC = seenC.concat(cxNames(x)); aft = x.json.next || ''; pg++; } while (aft && pg < 20);
    ok('walking the pages gives every constellation once, and the last page has no next', seenC.join() === 'alpha-club,alphabet,beta-club,hanks-place,vault-gamma', seenC.join()); }
  r = await ask(carol, 'constellations', { after: 'A%' }); ok('a place that is not a name is refused', r.status === 422, r.text);
  r = await ask(carol, 'constellations', { after: 5 }); ok('...so is one that is not text', r.status === 422, r.text);

  await cxList(bob, 'alpha-club', true); await cxList(bob, 'beta-club', true);
  r = await ask(carol, 'constellations');
  ok('what the owners listed shows as listed', r.json.entries.filter((e) => e.listed).map((e) => e.name).join() === 'alpha-club,beta-club', r.text);
  const stateBefore = JSON.stringify(Object.assign({}, H.store.cx('alpha-club').state, { x: 0 }));
  r = await ask(carol, 'unlist', { name: 'alpha-club' });
  ok('an admin takes a constellation off the list', r.status === 200 && r.json.name === 'alpha-club' && r.json.listed === false && r.json.delisted === true, r.text);
  ok('...it is gone from the public listing and its summary says it is not listed', (await call('GET', '/listing')).json.entries.map((e) => e.name).join() === 'beta-club' && (await call('GET', '/c/alpha-club')).json.listed === false);
  ok('...nothing else of the constellation changed (its state, with its people and head, is as it was)', JSON.stringify(Object.assign({}, H.store.cx('alpha-club').state, { x: 0 })) === stateBefore && H.store.memberList(H.store.cx('alpha-club').cx).length === 1);
  r = await ask(carol, 'constellations'); ok('...and the admins see that it was taken off, not just not listed', r.json.entries.find((e) => e.name === 'alpha-club').delisted === true && r.json.entries.find((e) => e.name === 'alpha-club').listed === false && r.json.entries.find((e) => e.name === 'beta-club').delisted === false, r.text);
  r = await cxList(bob, 'alpha-club', true);
  ok('its owner may not list it again: told so in words, and it stays off the list', r.status === 403 && /took this constellation off the list/.test(r.json.error) && H.store.listed('alpha-club') === false, r.text);
  r = await cxList(bob, 'alpha-club', false); ok('...but may say it is not listed (nothing is blocked from being taken off)', r.status === 200 && r.json.listed === false, r.text);
  r = await cxList(bob, 'beta-club', false); await cxList(bob, 'beta-club', true);
  ok('a constellation nobody took off the list is listed and unlisted by its owner as before', r.status === 200 && (await call('GET', '/c/beta-club')).json.listed === true);
  r = await ask(carol, 'unlist', { name: 'alphabet' });
  ok('an admin may take one off that was never listed, so that it cannot be listed (the flag does not need a listing)', r.status === 200 && (await cxList(bob, 'alphabet', true)).status === 403 && H.store.listed('alphabet') === false);
  r = await ask(carol, 'unlist', { name: 'alpha-club' }); ok('taking it off twice is not an error', r.status === 200 && r.json.delisted === true, r.text);
  r = await ask(carol, 'unlist', { name: 'no-such-club' }); ok('a constellation that is not here is a 404', r.status === 404, r.text);
  for (const bad of [undefined, 7, null, 'X', 'a b', 'x'.repeat(40), ['alpha-club'], { name: 'alpha-club' }]) { r = await ask(carol, 'unlist', { name: bad }); ok('a constellation name that is not one (' + String(JSON.stringify(bad)).slice(0, 20) + ') is refused', r.status === 422 && H.store.listed('beta-club') === true, r.text); }
  r = await ask(carol, 'relist', { name: 'no-such-club' }); ok('allowing a constellation that is not here is a 404', r.status === 404, r.text);
  r = await ask(carol, 'relist', { name: 7 }); ok('...and a name that is not text is refused', r.status === 422, r.text);
  r = await ask(carol, 'relist', { name: 'alpha-club' });
  ok('an admin allows it again, which lists nothing by itself', r.status === 200 && r.json.delisted === false && H.store.listed('alpha-club') === false, r.text);
  r = await ask(carol, 'constellations'); ok('...the admins see it as not taken off', r.json.entries.find((e) => e.name === 'alpha-club').delisted === false && r.json.entries.find((e) => e.name === 'alpha-club').listed === false);
  r = await cxList(bob, 'alpha-club', true); ok('...and its owner may list it again', r.status === 200 && H.store.listed('alpha-club') === true, r.text);
  r = await ask(carol, 'relist', { name: 'beta-club' }); ok('allowing one that was never taken off changes nothing', r.status === 200 && H.store.listed('beta-club') === true, r.text);
  r = await ask(alice, 'unlist', { name: 'hanks-place' }); ok('the owner of the host may take one off the list too', r.status === 200, r.text);
  await ask(alice, 'relist', { name: 'hanks-place' });
  await ask(carol, 'unlist', { name: 'alphabet' });      // (left taken off: the restart below must still refuse it)

  // ---- the copies this host keeps of other hosts' constellations (written straight into the store here: tests/federation.test.js makes the real ones)
  const mirrorMod = require('../lib/mirror.js');
  const putCopy = (host, name, seq, people) => { const members = {}; for (let i = 0; i < people; i++) members['did:keo:m' + i] = { role: 'member', seq: 1 }; H.store.saveMirror(host, name, 'keyz32', { cx: 'cx-' + host + name, seq, members }, [], {}); };
  putCopy('other.example', 'club-a', 4, 2); putCopy('other.example', 'club-b', 9, 3); putCopy('third.example', 'club-c', 1, 1); putCopy('localhost:9001', 'club-d', 5, 1); putCopy('zebra.example', 'club-e', 2, 2);
  H.store.setMeta(mirrorMod.forkKey('other.example', 'club-b'), JSON.stringify({ at: 9 }));
  H.store.setMeta(mirrorMod.forkKey('zebra.example', 'club-e'), JSON.stringify({ at: 2 }));
  H.store.setMeta(mirrorMod.forkKey('gone.example', 'club-f'), JSON.stringify({ at: 1 }));    // a stopped flag with no copy behind it
  r = await ask(carol, 'copies');
  ok('an admin sees the copies: the stopped ones first (on the first page only), then the others in order', r.status === 200 && r.json.stopped.map((e) => e.host + '/' + e.name).join() === 'gone.example/club-f,other.example/club-b,zebra.example/club-e'
    && r.json.entries.map((e) => e.host + '/' + e.name).join() === 'localhost:9001/club-d,other.example/club-a,third.example/club-c' && r.json.next === null && r.json.total === 5 && r.json.stoppedCount === 3, r.text);
  ok('...each says where it is from, how far it has been read, how many people, and whether it is stopped', r.json.entries.concat(r.json.stopped).every((e) => Object.keys(e).sort().join() === 'host,members,name,seq,stopped') && r.json.stopped.every((e) => e.stopped === true) && r.json.entries.every((e) => e.stopped === false)
    && r.json.stopped.find((e) => e.name === 'club-b').seq === 9 && r.json.stopped.find((e) => e.name === 'club-b').members === 3 && r.json.entries.find((e) => e.name === 'club-d').seq === 5, r.text);
  ok('...a stopped flag with no copy behind it is shown, with nothing read', (() => { const f = r.json.stopped.find((e) => e.name === 'club-f'); return f && f.seq === 0 && f.members === 0; })());
  ok('...and nothing in it is an identity, a key or an id', !/did:|keyz32|"cx"|"head"/.test(r.text) && r.text.indexOf('cx-other.exampleclub-a') < 0, r.text);
  r = await ask(carol, 'copies', { limit: 2 }); const k2 = await ask(carol, 'copies', { limit: 2, after: r.json.next });
  ok('a page of two copies has a place to go on from, the stopped ones are on the first page only, and the next page starts after it', r.json.entries.length === 2 && r.json.next === 'other.example/club-a' && r.json.stopped.length === 3 && k2.json.stopped.length === 0 && k2.json.entries.map((e) => e.name).join() === 'club-c' && k2.json.next === null, r.text + ' | ' + k2.text);
  { let got = [], aft = '', pg = 0; do { const x = await ask(carol, 'copies', { limit: 1, after: aft }); got = got.concat(x.json.entries.map((e) => e.host + '/' + e.name)); aft = x.json.next || ''; pg++; } while (aft && pg < 20);
    ok('walking the pages one at a time gives every copy that is not stopped once', got.join() === 'localhost:9001/club-d,other.example/club-a,third.example/club-c', got.join()); }
  for (const bad of ['x', 'other.example', 'other.example/', '/club-a', 'a b/c', '../a/b', 'a/B', 'a/b/c', 7, 'a'.repeat(400) + '/b']) { r = await ask(carol, 'copies', { after: bad }); ok('a place in the copies that is not one (' + String(JSON.stringify(bad)).slice(0, 24) + ') is refused', r.status === 422, r.text); }
  mirrorMod.forget(H.store, 'other.example', 'club-b');          // what the console's forget-copy does
  r = await ask(carol, 'copies'); ok('a copy that was forgotten is gone, and no longer counted as stopped', r.json.total === 4 && r.json.stoppedCount === 2 && r.json.stopped.map((e) => e.name).join() === 'club-f,club-e' && !JSON.stringify(r.json).includes('club-b'), r.text);
  mirrorMod.forget(H.store, 'gone.example', 'club-f'); mirrorMod.forget(H.store, 'zebra.example', 'club-e');
  r = await ask(carol, 'copies'); ok('with none stopped the first page says so', r.json.stopped.length === 0 && r.json.stoppedCount === 0 && r.json.entries.length === 3, r.text);

  // ---- the counts
  r = await ask(carol, 'status');
  { const all = (await ask(carol, 'names')).json.entries, nm = (s) => all.filter((e) => e.status === s).length, rq = (await requests(carol)).filter((x) => x.status === 'pending').length, ad = (await ask(carol, 'admins')).json.admins.length;
    ok('the counts say how many names are held, left and moved, how many people run the host, how many requests wait, and the constellations and copies', r.status === 200 && r.json.registration === (await call('GET', '/registration')).json.registration && r.json.names.active === nm('active') && r.json.names.released === nm('released') && r.json.names.moved === nm('moved')
      && r.json.admins === ad && r.json.waiting === rq && r.json.constellations === 5 && r.json.listed === 2 && r.json.copies === 3 && r.json.stopped === 0, r.text + ' / ' + all.length + ' ' + rq + ' ' + ad);
    ok('...there are names to count (the check is not of zeros)', r.json.names.active >= 3 && r.json.names.released >= 1 && r.json.admins >= 2, r.text); }
  H.store.setMeta(mirrorMod.forkKey('other.example', 'club-a'), '{}');
  r = await ask(carol, 'status'); ok('...and a stopped copy is counted', r.json.stopped === 1 && r.json.copies === 3, r.text);
  H.store.dropMeta(mirrorMod.forkKey('other.example', 'club-a'));
  ok('the counts hold no identity and no key', !/did:|key/.test(JSON.stringify(r.json).replace('registration', '')), r.text);
  await ask(carol, 'set-policy', { policy: 'approval' }); r = await claim(await person(), 'waiter1'); await claim(await person(), 'waiter2');
  r = await ask(carol, 'status'); ok('a request that waits is counted (and only a waiting one)', r.json.waiting === 2, r.text);
  await ask(carol, 'decide', { target: (await requests(carol)).find((x) => x.name === 'waiter2').target, name: 'waiter2', accept: false });
  r = await ask(carol, 'status'); ok('...an answered one is not', r.json.waiting === 1, r.text);
  await ask(carol, 'set-policy', { policy: 'open' });

  // ---- many at once: the page is never more than a hundred, and a copy's page is filled across the batches it is read in
  for (let i = 0; i < 120; i++) H.store.q.insCx.run('fill-' + String(i).padStart(3, '0'), 'cxfill' + i, JSON.stringify({ policy: { join: 'open' }, memberCount: 3, seq: 1, head: 'h' }));
  r = await ask(carol, 'constellations');
  ok('with a hundred and twenty-five constellations a page is a hundred, and says where to go on', r.json.entries.length === adm.NAMES_PAGE && r.json.next === r.json.entries[99].name && r.json.total === 125, r.json.entries.length + ' ' + r.json.total);
  r = await ask(carol, 'constellations', { limit: 100000 }); ok('...a bigger page cannot be asked for', r.json.entries.length === adm.NAMES_PAGE, String(r.json.entries.length));
  r = await ask(carol, 'constellations', { limit: 0 }); const rNeg = await ask(carol, 'constellations', { limit: -4 }); ok('...a page is at least one (a limit of nothing or less is one)', !!(r.json && r.json.entries && r.json.entries.length === 1 && rNeg.json && rNeg.json.entries && rNeg.json.entries.length === 1), r.text + ' | ' + rNeg.text);
  r = await ask(carol, 'constellations', { after: 'fill-000', limit: 1 }); ok('...a state that holds only a count of its people (as a sealed one may) is shown with that count', r.json.entries[0].name === 'fill-001' && r.json.entries[0].members === 3, r.text);
  H.store.db.exec("DELETE FROM cx WHERE name LIKE 'fill-%'");
  for (let i = 0; i < 260; i++) { const nm = 'c-' + String(i).padStart(3, '0'); H.store.saveMirror('bulk.example', nm, 'keyz32', { cx: 'cxb' + i, seq: i, members: {} }, [], {}); if (i < 210 && i % 2 === 0) H.store.setMeta(mirrorMod.forkKey('bulk.example', nm), '{}'); }
  r = await ask(carol, 'copies');
  ok('105 stopped copies: the first page gives a hundred of them and says how many there are, then the others', r.json.stopped.length === adm.STOPPED_MAX && r.json.stoppedCount === 105 && r.json.total === 263 && r.json.entries.length === 100, r.json.stopped.length + ' ' + r.json.stoppedCount + ' ' + r.json.total + ' ' + r.json.entries.length);
  { const want = []; for (let i = 0; i < 260; i++) if (!(i < 210 && i % 2 === 0)) want.push('bulk.example/c-' + String(i).padStart(3, '0'));
    const got = []; let aft = '', pg = 0; do { const x = await ask(carol, 'copies', { limit: 40, after: aft }); for (const e of x.json.entries) got.push(e.host + '/' + e.name); aft = x.json.next || ''; pg++; } while (aft && pg < 40);
    ok('walking the copies forty at a time, across the batches they are read in and past the stopped ones, gives every other copy once and in order', got.filter((x) => x.startsWith('bulk.')).join() === want.join() && got.length === want.length + 3, got.length + ' ' + want.length); }
  H.store.db.exec("DELETE FROM mirrors WHERE host = 'bulk.example'; DELETE FROM meta WHERE k LIKE 'fork:bulk.example/%'");

  // ================================================================================================================
  // 6. After a restart, and an old database
  // ================================================================================================================
  const port = H.port;
  await ask(carol, 'set-policy', { policy: 'approval' }); await claim(nina, 'nina');
  await H.close(); H = await mkHost('a', { port });
  ok('a host that has an owner makes no code when it starts again', H.adminCode === null);
  r = await call('GET', '/registration'); ok('the policy is the same after a restart', r.json.registration === 'approval');
  r = await ask(alice, 'me'); ok('...so is the owner', r.json.role === 'owner' && r.json.claimable === false);
  r = await ask(carol, 'requests'); ok('...so are the admin and the requests', r.status === 200 && rowOf(r.json.requests, 'nina').status === 'pending', r.text);
  clock += SEC; const wOld = await say(carol, { purpose: adm.ADMIN_PURPOSE, op: 'set-policy', policy: 'closed' });
  clock += SEC; await call('POST', '/admin', { body: await say(carol, { purpose: adm.ADMIN_PURPOSE, op: 'set-policy', policy: 'open' }) });
  await H.close(); H = await mkHost('a', { port });
  r = await call('POST', '/admin', { body: wOld });
  ok('an older write played back after a restart is still refused (the rule is kept in the database)', r.status === 409 && (await call('GET', '/registration')).json.registration === 'open', r.text);
  r = await ask(carol, 'constellations');
  ok('a constellation an admin took off the list is still taken off after a restart, and its owner is still refused', r.json.entries.find((e) => e.name === 'alphabet').delisted === true && (await cxList(bob, 'alphabet', true)).status === 403);

  { const old = path.join(root, 'old.sqlite'), d = new DatabaseSync(old);
    d.exec("CREATE TABLE handles (name TEXT PRIMARY KEY, did TEXT NOT NULL, seq INTEGER NOT NULL, status TEXT NOT NULL, record TEXT NOT NULL); CREATE TABLE meta (k TEXT PRIMARY KEY, v TEXT NOT NULL)");
    d.close();
    const s = new Store(old);
    ok('a database from before this has no owner and no requests, and works', s.hasOwner() === false && s.admins().length === 0 && s.countRequests() === 0 && s.handlesAfter('', 10).length === 0);
    s.claimOwner('did:keo:one', 1);
    let two = false; try { s.claimOwner('did:keo:two', 2); } catch (e) { two = !!e.conflict; }
    ok('a claim is refused once there is an owner (the check is made inside the write\'s transaction; tests/host-owner.test.js also has a second connection)', two && s.admins().length === 1);
    let same = false; try { s.addAdmin('did:keo:one', 'admin', 3, null); } catch (e) { same = !!e.conflict; }
    ok('...and the same identity twice', same);
    ok('removing an owner by the plain remove does nothing', s.removeAdmin('did:keo:one') === false && s.hasOwner());
    s.close(); }

  // ================================================================================================================
  // 7. A code is made again, from the command line, while the host runs
  // ================================================================================================================
  // (the command line reads the real clock, so the test's clock goes back to it: the earlier parts moved it months ahead)
  { const clockBefore = clock; clock = Date.now(); const Hb = await mkHost('cli'); const saved = H; H = Hb;
    const first = Hb.adminCode;
    const run = (args) => spawnSync(process.execPath, ['--no-warnings', BIN, ...args], { encoding: 'utf8' });
    const out = run(['admin-code', '--data', path.join(root, 'cli')]);
    const m = /\n  ([0-9A-Z-]{23})\n/.exec(out.stdout || '');
    ok('"admin-code" prints a new code for a host with no owner', out.status === 0 && m && m[1] !== first && /single use/.test(out.stdout), (out.stdout + out.stderr).slice(0, 300));
    const who = await person(), who2 = await person();
    let rr = await ask(who, 'claim', { code: first });
    ok('...and the code it replaced no longer works, on the host that is running', rr.status === 403 && !Hb.store.hasOwner(), rr.text);
    rr = await ask(who, 'claim', { code: m[1] });
    ok('...while the new one does', rr.status === 200 && Hb.store.admin(who.did).role === 'owner', rr.text);
    const out2 = run(['admin-code', '--data', path.join(root, 'cli')]);
    ok('"admin-code" on a host that has an owner makes nothing', out2.status === 1 && /already has an owner/.test(out2.stderr) && !/[0-9A-Z]{5}-[0-9A-Z]{5}/.test(out2.stdout), out2.stdout + out2.stderr);
    ok('"admin-code" with no host to look at says how to use it', run(['admin-code']).status === 2 && run(['admin-code', '--data', path.join(root, 'nothing-here')]).status === 2);
    await Hb.close();
    // a host started again without an owner makes a different code, and the old one is dead
    const Hc = await mkHost('again'); const code1 = Hc.adminCode; await Hc.close();
    const Hd = await mkHost('again'); const code2 = Hd.adminCode; H = Hd;
    rr = await ask(who2, 'claim', { code: code1 });
    ok('a host started again with no owner has a new code, and the earlier one is dead', code1 !== code2 && rr.status === 403 && (await ask(who2, 'claim', { code: code2 })).status === 200);
    await Hd.close();
    // a code runs out
    const He = await mkHost('late'); H = He; const code3 = He.adminCode;
    clock += CODE_TTL_PLUS();
    rr = await ask(who2, 'claim', { code: code3 });
    ok('a code runs out after a day', rr.status === 403 && !He.store.hasOwner(), rr.text);
    clock -= CODE_TTL_PLUS();
    rr = await ask(who2, 'claim', { code: code3 });
    ok('...and not before', rr.status === 200, rr.text);
    await He.close(); H = saved; void clockBefore; }
  function CODE_TTL_PLUS() { return adm.CODE_TTL_MS + HOUR; }

  // ================================================================================================================
  // 8. A real host limits how often it is asked (the same write limit as every other POST)
  // ================================================================================================================
  { const Hl = await mkHost('lim', { limits: { write: { capacity: 3, perSec: 0.001 } } }); const saved = H; H = Hl;
    const x = await person(); const codes = [];
    for (let i = 0; i < 5; i++) codes.push((await ask(x, 'me')).status);
    ok('the admin route is under the host\'s write limit', codes.slice(0, 3).join() === '200,200,200' && codes[3] === 429 && codes[4] === 429, codes.join());
    await Hl.close(); H = saved; }

  await H.close();
  try { fs.rmSync(root, { recursive: true, force: true }); } catch (e) { console.log('(scratch folder not removed: ' + e.message + ')'); }
  done('admin');
})().catch((e) => { console.error('CRASH', e); process.exit(1); });
