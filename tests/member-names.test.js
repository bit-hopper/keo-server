'use strict';
// The names a host has given to the people of one constellation (GET /c/<name>/names?dids=...): what a reader needs to write name@host where the
// log has only a DID. A real host on a loopback port with a scratch database, as listing.test.js; one machine, no real passkey (imitated assertions).
const fs = require('fs'), path = require('path');
const { ok, done } = require('./helpers/check.js');
const { start } = require('../lib/server.js');
const hd = require('../lib/handles.js');
const cl = require('../lib/clog.js');
const I = require('./helpers/identity.js');

const SEC = 1000, MIN = 60 * SEC, HOUR = 60 * MIN;

(async () => {
  fs.mkdirSync(path.join(__dirname, '..', 'scratch'), { recursive: true });
  const root = fs.mkdtempSync(path.join(__dirname, '..', 'scratch', 'mn-'));
  let clock = Date.now();
  const H = await start({ dataDir: path.join(root, 'a'), dev: true, now: () => clock });
  const AUD = H.origin;
  const call = async (method, p, o) => {
    o = o || {};
    const r = await fetch(H.url + p, { method, body: o.body !== undefined ? JSON.stringify(o.body) : undefined });
    const text = await r.text(); let json = null;
    try { json = JSON.parse(text); } catch (e) { /* not JSON */ }
    return { status: r.status, json, text };
  };
  const person = async () => { const id = await I.makeIdentity({ time: clock - 2 * HOUR }); return { id, cert: await I.signInCert(id, { aud: AUD, now: clock - MIN }) }; };
  const say = (who, fields, o) => I.statement(who.id, who.cert, Object.assign({ aud: AUD }, fields), Object.assign({ time: clock }, o));
  const ev = (who, cxId, type, body) => say(who, { purpose: cl.EVENT_PURPOSE, cx: cxId, type, body });
  const send = async (who, name, cxId, type, body) => { clock += SEC; return call('POST', '/c/' + name + '/events', { body: await ev(who, cxId, type, body) }); };
  const claim = async (who, name) => { clock += SEC; return call('POST', '/handles', { body: await say(who, { purpose: hd.CLAIM_PURPOSE, name }) }); };
  const names = (qs, name) => call('GET', '/c/' + (name || 'club') + '/names' + (qs === undefined ? '' : '?dids=' + qs));
  const hostKey = (await call('GET', '/.well-known/keo/host.json')).json.key;
  const verifies = (rec, name) => hd.verifyRecord(rec, { host: H.host, name, hostKeyZ32: hostKey, now: clock, dev: true });

  const alice = await person(), bob = await person(), carol = await person(), dan = await person(), erin = await person();
  const did = (w) => w.id.did;
  ok('alice, bob and carol take names; dan and erin take none', (await claim(alice, 'alice')).status === 200 && (await claim(bob, 'bobby')).status === 200 && (await claim(carol, 'carol')).status === 200);

  const g = await send(alice, 'club', null, 'genesis', { name: 'club', host: H.host, policy: { join: 'open' } });
  const cxId = g.json.cx;
  await send(bob, 'club', cxId, 'member-join', {});
  await send(dan, 'club', cxId, 'member-join', {});
  await send(erin, 'club', cxId, 'member-join', {});
  await send(alice, 'other', null, 'genesis', { name: 'other', host: H.host, policy: { join: 'open' } });

  // ---- who is answered about
  let r = await names([did(alice), did(bob), did(carol), did(dan)].join(','));
  ok('members who hold a name are answered; a person with no name and one who is not a member are not in the answer', r.status === 200 && r.json.ok === true &&
    Object.keys(r.json.names).sort().join() === [did(alice), did(bob)].sort().join(), r.text.slice(0, 300));
  ok('the answer says which host and constellation it is for, and nothing else', r.json.host === H.host && r.json.name === 'club' && Object.keys(r.json).sort().join() === 'host,name,names,ok', Object.keys(r.json).join());
  ok('it does not carry the constellation\'s id', r.text.indexOf(cxId) < 0);
  const aliceRec = r.json.names[did(alice)], bobRec = r.json.names[did(bob)];
  ok('each record is the host\'s signed record WITH the person\'s claim, and is the same record the name page gives', aliceRec.attestation.name === 'alice' && aliceRec.attestation.did === did(alice) && !!aliceRec.claim &&
    JSON.stringify(aliceRec) === JSON.stringify((await call('GET', '/.well-known/keo/id/alice')).json.record));
  const va = await verifies(aliceRec, 'alice'), vb = await verifies(bobRec, 'bobby');
  ok('a reader holding only the host\'s key checks both records (the host\'s own checker)', va.ok && va.did === did(alice) && va.status === 'active' && vb.ok && vb.did === did(bob), JSON.stringify([va, vb]));
  ok('a record is not good for another name than its own', !(await verifies(aliceRec, 'bobby')).ok);

  // ---- what is asked
  r = await names(did(bob) + ',' + did(bob));
  ok('the same person asked twice is answered once', r.status === 200 && Object.keys(r.json.names).join() === did(bob));
  r = await names(did(bob) + ',,not-a-did,did:key:zzz,' + did(alice));
  ok('empty items and things that are not DIDs are passed over, the rest answered', r.status === 200 && Object.keys(r.json.names).sort().join() === [did(alice), did(bob)].sort().join(), r.text.slice(0, 200));
  r = await names();
  ok('asking about nobody gives an empty answer', r.status === 200 && r.json.ok === true && Object.keys(r.json.names).length === 0);
  const many = []; for (let i = 0; i < 21; i++) many.push(did(alice));
  r = await names(many.join(','));
  ok('asking about more than twenty people at once is refused', r.status === 400 && /at most 20/.test(r.json.error), r.text);
  r = await names(many.slice(0, 20).join(','));
  ok('twenty are accepted', r.status === 200 && Object.keys(r.json.names).join() === did(alice));
  r = await names(did(alice), 'nowhere-at-all');
  ok('a constellation this host does not have is a 404', r.status === 404, r.text);
  r = await names(did(bob) + ',' + did(alice), 'other');
  ok('a person who is not in THAT constellation is not answered about there, though they hold a name here (alice owns it: she is)', r.status === 200 && Object.keys(r.json.names).join() === did(alice), r.text.slice(0, 200));

  // ---- people come and go
  await send(alice, 'club', cxId, 'member-add', { did: did(carol), role: 'member' });
  r = await names(did(carol));
  ok('somebody added later is answered about from then on', Object.keys(r.json.names).join() === did(carol), r.text.slice(0, 200));
  await send(alice, 'club', cxId, 'member-remove', { did: did(bob) });
  r = await names(did(bob) + ',' + did(alice));
  ok('a person who was taken out is no longer answered about (the table it reads has no row for them)', Object.keys(r.json.names).join() === did(alice), r.text.slice(0, 200));
  clock += SEC;
  const rel = await call('POST', '/handles/release', { body: await say(alice, { purpose: hd.RELEASE_PURPOSE, name: 'alice' }) });
  r = await names(did(alice));
  ok('a person who gave their name back has none to be shown', rel.status === 200 && r.status === 200 && Object.keys(r.json.names).length === 0, rel.text.slice(0, 200) + ' / ' + r.text.slice(0, 200));
  r = await names(did(alice) + ',' + did(carol));
  ok('...and the others are still answered about', Object.keys(r.json.names).join() === did(carol));

  await H.close();
  try { fs.rmSync(root, { recursive: true, force: true }); } catch (e) { console.log('(scratch folder not removed: ' + e.message + ')'); }
  done('member-names');
})().catch((e) => { console.error('CRASH', e); process.exit(1); });
