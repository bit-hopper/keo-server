'use strict';
// The host's listing: an owner puts a constellation in it (or takes it out) with a signed statement, and anybody may search it by name.
// A real host on a loopback port with a scratch database, as server.test.js. Still one machine, no real passkey (imitated assertions).
const fs = require('fs'), os = require('os'), path = require('path');
const { ok, done } = require('./helpers/check.js');
const { start } = require('../lib/server.js');
const cl = require('../lib/clog.js');
const { Store } = require('../lib/store.js');
const { DatabaseSync } = require('node:sqlite');
const I = require('./helpers/identity.js');

const SEC = 1000, MIN = 60 * SEC, HOUR = 60 * MIN;
const PURPOSE = 'keo-cx-listing';

(async () => {
  fs.mkdirSync(path.join(__dirname, '..', 'scratch'), { recursive: true });
  const root = fs.mkdtempSync(path.join(__dirname, '..', 'scratch', 'lst-'));
  let clock = Date.now();
  const mkHost = (o) => start(Object.assign({ dataDir: path.join(root, 'a'), dev: true, now: () => clock }, o));
  let H = await mkHost();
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
  const make = async (who, name, policy) => { const r = await call('POST', '/c/' + name + '/events', { body: await ev(who, null, 'genesis', { name, host: H.host, policy }) }); return r.json.cx; };
  // clock moves on a second for every statement, so that "later" is later
  const setListed = async (who, name, listed, o) => { clock += SEC; return call('POST', '/c/' + name + '/listing', { body: await say(who, Object.assign({ purpose: PURPOSE, name, listed }, o && o.fields), o && o.stmt) }); };
  const list = async (qs) => call('GET', '/listing' + (qs ? '?' + qs : ''));
  const names = (r) => r.json.entries.map((e) => e.name);

  const alice = await person(), bob = await person(), carol = await person(), dan = await person();
  const cxA = await make(alice, 'alpha-club', { join: 'open' });
  await make(alice, 'alphabet', { join: 'invite' });
  await make(alice, 'beta-club', { join: 'open' });
  await make(alice, 'vault-gamma', { join: 'invite', sealed: true, history: true });
  await make(bob, 'bobs-place', { join: 'open' });

  // ---- nothing is listed until its owner says so
  let r = await list();
  ok('a host with constellations and no opt-in lists none', r.status === 200 && r.json.ok === true && r.json.host === H.host && r.json.entries.length === 0 && r.json.next === null, r.text);
  ok('the summary of a constellation says it is not listed (and has no other new field)', Object.keys((await call('GET', '/c/alpha-club')).json).sort().join() === 'cx,head,host,listed,members,name,ok,policy,seq' && (await call('GET', '/c/alpha-club')).json.listed === false);

  // ---- the owner's statement
  r = await setListed(alice, 'alpha-club', true);
  ok('the owner lists her constellation', r.status === 200 && r.json.ok && r.json.listed === true && r.json.name === 'alpha-club', r.text);
  ok('...and its summary now says it is listed (and one that is not listed still says so)', (await call('GET', '/c/alpha-club')).json.listed === true && (await call('GET', '/c/beta-club')).json.listed === false);
  r = await list();
  ok('it is then in the listing, with only the summary: name, members, how to join, private or not, the past shared or not', r.json.entries.length === 1 && JSON.stringify(r.json.entries[0]) === JSON.stringify({ name: 'alpha-club', members: 1, join: 'open', sealed: false, history: false }), r.text);
  ok('nothing in the listing is a DID, a key or an id', !/did:|"cx"|head|key/.test(r.text) && r.text.indexOf(cxA) < 0 && r.text.indexOf(alice.id.did) < 0, r.text);
  await call('POST', '/c/alpha-club/events', { body: await ev(bob, cxA, 'member-join', {}) });
  ok('the member count follows the constellation', (await list()).json.entries[0].members === 2);

  // ---- who may and may not
  const before = JSON.stringify((await list()).json);
  r = await setListed(bob, 'alpha-club', false);
  ok('a member who is not the owner may not unlist it', r.status === 422 && /only the owner/i.test(r.json.error) && JSON.stringify((await list()).json) === before, r.text);
  await call('POST', '/c/alpha-club/events', { body: await ev(alice, cxA, 'member-add', { did: carol.id.did, role: 'admin' }) });
  const before2 = JSON.stringify((await list()).json);
  r = await setListed(carol, 'alpha-club', false);
  ok('an admin may not either', r.status === 422 && /only the owner/i.test(r.json.error) && JSON.stringify((await list()).json) === before2 && names(await list()).join() === 'alpha-club', r.text);
  r = await setListed(dan, 'beta-club', true);
  ok('a stranger may not list one', r.status === 422 && (await list()).json.entries.length === 1, r.text);
  r = await setListed(bob, 'beta-club', true);
  ok('somebody who owns another constellation may not list this one', r.status === 422 && !names(await list()).includes('beta-club'), r.text);
  r = await setListed(alice, 'nowhere-at-all', true);
  ok('a constellation this host does not have is a 404', r.status === 404, r.text);
  r = await setListed(alice, 'x', true);
  ok('a name that could never exist is a 400', r.status === 400, r.text);
  r = await setListed(alice, 'beta-club', true, { fields: { name: 'alphabet' } });
  ok('a statement about one name sent to the address of another is refused', r.status === 422 && /different constellation/.test(r.json.error) && names(await list()).join() === 'alpha-club', r.text);
  r = await setListed(alice, 'beta-club', 'yes');
  ok('a "listed" that is not true or false is refused', r.status === 422 && /whether/.test(r.json.error), r.text);
  clock += SEC;
  r = await call('POST', '/c/beta-club/listing', { body: await say(alice, { purpose: cl.EVENT_PURPOSE, cx: null, type: 'post', body: {}, name: 'beta-club', listed: true }) });
  ok('a statement made for something else (an event) is not a listing statement', r.status === 422 && /something else/.test(r.json.error) && !names(await list()).includes('beta-club'), r.text);
  clock += SEC;
  r = await call('POST', '/c/beta-club/listing', { body: await I.statement(alice.id, alice.cert, { purpose: PURPOSE, aud: 'http://elsewhere.example', name: 'beta-club', listed: true }, { time: clock }) });
  ok('a statement for another host is refused', r.status === 422 && /another host/.test(r.json.error) && !names(await list()).includes('beta-club'), r.text);
  r = await setListed(alice, 'beta-club', true, { stmt: { time: clock - 11 * MIN } });
  ok('a statement older than ten minutes is refused', r.status === 422 && /too old/.test(r.json.error), r.text);
  r = await call('POST', '/c/beta-club/listing', { body: { msg: {}, bundle: {} } });
  ok('nothing in it is a refusal, not a crash', r.status >= 400 && r.status < 500, r.text);
  r = await call('POST', '/c/beta-club/listing', { body: { nope: 1 } });
  ok('a body that is not a statement is a 400', r.status === 400, r.text);

  // ---- a statement is used once, and an older one never beats a newer one
  clock += SEC;
  const st1 = await say(alice, { purpose: PURPOSE, name: 'beta-club', listed: true });
  r = await call('POST', '/c/beta-club/listing', { body: st1 });
  ok('listing a second one', r.status === 200 && names(await list()).join() === 'alpha-club,beta-club', r.text);
  r = await call('POST', '/c/beta-club/listing', { body: st1 });
  ok('the same statement again is refused', r.status === 409, r.text);
  clock += SEC;
  const stOff = await say(alice, { purpose: PURPOSE, name: 'beta-club', listed: false });
  r = await call('POST', '/c/beta-club/listing', { body: stOff });
  ok('the owner takes it out again', r.status === 200 && r.json.listed === false && names(await list()).join() === 'alpha-club', r.text);
  clock += SEC;
  const stOld = await say(alice, { purpose: PURPOSE, name: 'beta-club', listed: true }, { time: clock - 30 * SEC });
  r = await call('POST', '/c/beta-club/listing', { body: stOld });
  ok('a statement made BEFORE the last one taken is refused, so an old "list" cannot be played back over a later "unlist"', r.status === 409 && /later statement/.test(r.json.error) && names(await list()).join() === 'alpha-club', r.text);
  r = await setListed(alice, 'beta-club', false);
  ok('taking out what is not in is allowed and changes nothing', r.status === 200 && names(await list()).join() === 'alpha-club');

  // ---- search and pages
  await setListed(alice, 'beta-club', true); await setListed(alice, 'alphabet', true); await setListed(alice, 'vault-gamma', true); await setListed(bob, 'bobs-place', true);
  r = await list();
  ok('the listing is in name order', names(r).join() === 'alpha-club,alphabet,beta-club,bobs-place,vault-gamma', names(r).join());
  const gamma = r.json.entries.find((e) => e.name === 'vault-gamma'), ab = r.json.entries.find((e) => e.name === 'alphabet');
  ok('a private one says so, and that new people read the past; an invitation-only one says how to join', gamma.sealed === true && gamma.history === true && gamma.join === 'invite' && ab.join === 'invite' && ab.sealed === false, JSON.stringify([gamma, ab]));
  r = await list('q=alpha'); ok('a search finds names that hold the text', names(r).join() === 'alpha-club,alphabet', names(r).join());
  r = await list('q=club'); ok('...anywhere in the name, not only at the start', names(r).join() === 'alpha-club,beta-club', names(r).join());
  r = await list('q=%20ALPHA%20'); ok('...ignoring capitals and spaces around it', names(r).join() === 'alpha-club,alphabet', names(r).join());
  r = await list('q=zzz'); ok('...and says nothing found with an empty page, not an error', r.status === 200 && r.json.entries.length === 0 && r.json.next === null);
  for (const q of ['%25', '_', '%25%25%25', '*', "'%20OR%201=1--", 'a%25']) { r = await list('q=' + q); ok('a search text is plain text: ' + decodeURIComponent(q) + ' matches nothing', r.status === 200 && r.json.entries.length === 0, r.text); }
  r = await list('q=' + 'a'.repeat(65)); ok('a search longer than 64 characters is a 400', r.status === 400 && /too long/.test(r.json.error), r.text);
  r = await list('q=' + 'a'.repeat(64)); ok('...and 64 is allowed', r.status === 200);
  r = await list('limit=2'); ok('a page of two has a place to go on from', names(r).join() === 'alpha-club,alphabet' && r.json.next === 'alphabet', r.text);
  const p2 = await list('limit=2&after=' + r.json.next); ok('the next page starts after it', names(p2).join() === 'beta-club,bobs-place' && p2.json.next === 'bobs-place', p2.text);
  const p3 = await list('limit=2&after=' + p2.json.next); ok('the last page has no place to go on from', names(p3).join() === 'vault-gamma' && p3.json.next === null, p3.text);
  r = await list('limit=5'); ok('a page that holds exactly the rest has no next', r.json.entries.length === 5 && r.json.next === null, r.text);
  r = await list('limit=3&q=b'); const pq = await list('limit=3&q=b&after=' + r.json.next);
  ok('a search pages too', names(r).join() === 'alpha-club,alphabet,beta-club' && r.json.next === 'beta-club' && names(pq).join() === 'bobs-place' && pq.json.next === null, r.text + pq.text);
  r = await list('limit=0'); ok('a limit of 0 is the usual page, not nothing', r.status === 200 && r.json.entries.length === 5);
  r = await list('limit=-3'); ok('a negative limit is one that is at least one', r.status === 200 && r.json.entries.length === 1);
  r = await list('limit=junk'); ok('a limit that is not a number is the usual page', r.status === 200 && r.json.entries.length === 5);
  r = await list('after=' + 'x'.repeat(40)); ok('a place that is not a name is a 400', r.status === 400, r.text);
  r = await list('after=A%25'); ok('...so is one with other characters', r.status === 400, r.text);
  r = await list('after=zzz'); ok('a place past the end is an empty page', r.status === 200 && r.json.entries.length === 0);
  // a page is never longer than 50, however much is asked
  for (let i = 0; i < 54; i++) { const n = 'many-' + String(i).padStart(2, '0'); await make(alice, n, { join: 'open' }); await setListed(alice, n, true); }
  r = await list('limit=500'); ok('no page is longer than fifty', r.json.entries.length === 50 && r.json.next === r.json.entries[49].name, r.json.entries.length);
  let seen = [], after = '', pages = 0;
  do { const x = await list('limit=500&after=' + after); seen = seen.concat(names(x)); after = x.json.next || ''; pages++; } while (after && pages < 10);
  ok('walking the pages gives every listed name once, in order', seen.length === 59 && new Set(seen).size === 59 && seen.join() === seen.slice().sort().join(), seen.length + ' in ' + pages);
  r = await call('POST', '/listing', { body: {} }); ok('the listing cannot be written by a POST to it', r.status === 404);

  // ---- it stays after a restart, and an old database gets the column with nothing listed
  const portBefore = H.port, listedBefore = JSON.stringify((await list('limit=500')).json);
  await H.close();
  H = await mkHost({ port: portBefore });
  ok('the listing is the same after a restart', JSON.stringify((await list('limit=500')).json) === listedBefore);
  r = await setListed(alice, 'alpha-club', false);
  ok('...and an owner can still take one out, the same way', r.status === 200 && !names(await list('q=alpha')).includes('alpha-club'), r.text);
  { const old = path.join(root, 'old.sqlite'), d = new DatabaseSync(old);
    d.exec("CREATE TABLE cx (name TEXT PRIMARY KEY, cx TEXT NOT NULL, state TEXT NOT NULL); INSERT INTO cx VALUES ('kept-one', 'c1', '{\"name\":\"kept-one\",\"policy\":{\"join\":\"open\"},\"memberCount\":1}')");
    d.close();
    let s = new Store(old);
    ok('a database from before listings opens, with what it holds and nothing listed', s.cx('kept-one').cx === 'c1' && s.listed('kept-one') === false && s.listedAfter('', '', 10).length === 0);
    ok('...and a constellation in it can be listed', s.setListed('kept-one', true) === true && s.listed('kept-one') === true && s.listedAfter('', '', 10).length === 1);
    ok('...a name it does not hold changes nothing', s.setListed('nobody-here', true) === false);
    s.close(); s = new Store(old);
    ok('...opened again, the column is not added twice and the flag is kept', s.listed('kept-one') === true);
    s.close(); }

  await H.close();
  try { fs.rmSync(root, { recursive: true, force: true }); } catch (e) { console.log('(scratch folder not removed: ' + e.message + ')'); }
  done('listing');
})().catch((e) => { console.error('CRASH', e); process.exit(1); });
