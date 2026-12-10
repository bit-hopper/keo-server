'use strict';
// The list of a constellation's rooms: GET /c/<name>/rooms (what anybody may see) and the signed POST of the same route (what one identity may see).
// A room that is not private is seen by everybody; a private room by its own members and, when its parent's people may join it (`join` open), by the people of
// its parent; no other private room is in an answer, and nothing in an answer says it exists. Real host on a loopback port with a scratch database, real
// identities and statements; no browser, no real passkey, one machine.
const fs = require('fs'), os = require('os'), path = require('path');
const { ok, done } = require('./helpers/check.js');
const { start, ROOMS_PURPOSE, ROOMS_PAGE } = require('../lib/server.js');
const cl = require('../lib/clog.js');
const I = require('./helpers/identity.js');

const SEC = 1000, MIN = 60 * SEC, HOUR = 60 * MIN;

(async () => {
  fs.mkdirSync(path.join(__dirname, '..', 'scratch'), { recursive: true });
  const root = fs.mkdtempSync(path.join(__dirname, '..', 'scratch', 'roomlist-'));
  let clock = Date.now();
  const mkHost = () => start({ dataDir: path.join(root, 'a'), dev: true, now: () => clock });
  let H = await mkHost();
  const AUD = () => H.origin;
  const call = async (method, p, body) => {
    const r = await fetch(H.url + p, { method, body: body === undefined ? undefined : JSON.stringify(body) });
    const text = await r.text(); let json = null; try { json = JSON.parse(text); } catch (e) { /* not JSON */ }
    return { status: r.status, json, text };
  };
  const person = async () => { const id = await I.makeIdentity({ time: clock - 2 * HOUR }); return { id, cert: await I.signInCert(id, { aud: AUD(), now: clock - MIN }) }; };
  const cxOf = {};
  const send = async (name, who, type, body) => {
    clock += SEC;
    const m = await I.statement(who.id, who.cert, { aud: AUD(), purpose: cl.EVENT_PURPOSE, cx: type === 'genesis' ? null : cxOf[name], type, body }, { time: clock });
    const r = await call('POST', '/c/' + name + '/events', m);
    if (r.status === 200 && type === 'genesis') cxOf[name] = r.json.cx;
    if (r.status !== 200) throw new Error('the host refused ' + type + ' in ' + name + ': ' + r.text);
    return r;
  };
  const make = (name, who, join, extra) => send(name, who, 'genesis', Object.assign({ name, host: H.host, policy: Object.assign({ join }, extra && extra.policy) }, extra && extra.top));
  // a signed request for the rooms of `name`, as `who`; `fields` and `o` change what is signed (a wrong purpose, another name, an old time)
  const signed = async (name, who, q, fields, o) => {
    clock += SEC;
    const m = await I.statement(who.id, who.cert, Object.assign({ aud: AUD(), purpose: ROOMS_PURPOSE, name }, fields), Object.assign({ time: clock }, o));
    return { m, r: await call('POST', '/c/' + name + '/rooms' + (q || ''), m) };
  };
  const names = (r) => (r.json && r.json.entries ? r.json.entries.map((e) => e.name) : null);
  const same = (a, b) => JSON.stringify(a) === JSON.stringify(b);

  const alice = await person(), bob = await person(), carol = await person(), dave = await person();

  // ---- a plain parent with plain and private rooms
  await make('snacks', alice, 'open');
  await send('snacks', bob, 'member-join', {});
  await send('snacks', alice, 'member-add', { did: carol.id.did, role: 'admin' });
  await make('lounge', alice, 'open', { top: { parent: 'snacks', room: { voice: true, video: true } } });
  await make('kitchen', carol, 'invite', { top: { parent: 'snacks', room: { ephemeral: true } } });
  await send('kitchen', carol, 'member-add', { did: bob.id.did });
  await make('vault', alice, 'invite', { policy: { sealed: true, history: true }, top: { parent: 'snacks' } });
  await make('hideout', alice, 'open', { policy: { sealed: true }, top: { parent: 'snacks' } });
  await send('hideout', bob, 'member-join', {}).catch(() => null);      // a private room needs a mail key to join: bob has none, so he is not in it

  // ---- what anybody sees
  let r = await call('GET', '/c/snacks/rooms');
  ok('anybody can ask for the rooms of a constellation, with no proof', r.status === 200 && r.json.ok === true && r.json.name === 'snacks' && r.json.host === H.host, r.text);
  ok('...and sees the rooms that are not private, in name order', same(names(r), ['kitchen', 'lounge']), r.text);
  ok('...and not the private ones, nor any word saying there are some', r.text.indexOf('vault') < 0 && r.text.indexOf('hideout') < 0 && r.json.next === null, r.text);
  const lounge = r.json.entries.find((e) => e.name === 'lounge'), kitchen = r.json.entries.find((e) => e.name === 'kitchen');
  ok('an entry says the room\'s name, people, way to join, whether it is private and the settings that are on, and nothing else', same(Object.keys(lounge).sort(), ['ephemeral', 'history', 'join', 'members', 'name', 'sealed', 'video', 'voice']) &&
    same(lounge, { name: 'lounge', members: 1, join: 'open', sealed: false, history: false, voice: true, video: true, ephemeral: false }) &&
    same(kitchen, { name: 'kitchen', members: 2, join: 'invite', sealed: false, history: false, voice: false, video: false, ephemeral: true }), r.text);
  ok('nothing in the answer is an identity, a constellation id or a key', !/did:keo/.test(r.text) && !Object.values(cxOf).some((c) => r.text.indexOf(c) >= 0) && !/"(cx|key|did|copies)"/.test(r.text), r.text);
  r = await call('GET', '/c/lounge/rooms');
  ok('a room has no rooms: its answer is empty', r.status === 200 && same(names(r), []) && r.json.next === null, r.text);
  r = await call('GET', '/c/nowhere/rooms');
  ok('a constellation the host does not hold is a 404', r.status === 404, r.text);
  r = await call('GET', '/c/snacks/rooms?after=BAD!');
  ok('a place in the list that is not a name is refused', r.status === 400, r.text);

  // ---- what one identity sees, by a signed request
  let s = await signed('snacks', alice);
  ok('the owner of every room sees all of them, private ones too', s.r.status === 200 && same(names(s.r), ['hideout', 'kitchen', 'lounge', 'vault']), s.r.text);
  ok('...a private room\'s entry says it is private', s.r.json.entries.filter((e) => e.sealed).length === 2 && same(s.r.json.entries.find((e) => e.name === 'vault'), { name: 'vault', members: 1, join: 'invite', sealed: true, history: true, voice: false, video: false, ephemeral: false }), s.r.text);
  s = await signed('snacks', bob);
  ok('a person of the parent sees the rooms that are not private and the private room anybody in the parent may join, not the one that is by invitation', s.r.status === 200 && same(names(s.r), ['hideout', 'kitchen', 'lounge']), s.r.text);
  s = await signed('snacks', dave);
  ok('somebody who is not in the parent sees what a stranger sees', s.r.status === 200 && same(names(s.r), ['kitchen', 'lounge']), s.r.text);
  ok('...and the answer to a stranger holds no word of the private rooms', s.r.text.indexOf('vault') < 0 && s.r.text.indexOf('hideout') < 0);
  ok('the answers to a signed request carry no identity, id or key either', !/did:keo/.test(s.r.text) && !/"(cx|key|did|copies)"/.test(s.r.text));
  // a person added to the invitation-only private room sees it
  await send('vault', alice, 'member-add', { did: bob.id.did });
  s = await signed('snacks', bob);
  ok('a person added to a private room by invitation then sees it', same(names(s.r), ['hideout', 'kitchen', 'lounge', 'vault']), s.r.text);
  // leaving the parent: a room member who left the parent still sees the room he is in, and no longer the open private room of the parent
  await send('snacks', bob, 'member-remove', { did: bob.id.did });
  s = await signed('snacks', bob);
  ok('a person who left the parent still sees the private room they are in, and no longer the one only the parent\'s people could join', same(names(s.r), ['kitchen', 'lounge', 'vault']), s.r.text);

  // ---- the proof is checked
  const bad = async (what, fields, o, status, needle) => {
    const x = await signed('snacks', alice, '', fields, o);
    ok(what + ' is refused', x.r.status === status && (!needle || String(x.r.json && x.r.json.error).indexOf(needle) >= 0), x.r.text);
    return x;
  };
  await bad('a statement for another purpose', { purpose: 'keo-cx-listing', name: 'snacks', listed: true }, {}, 422);
  await bad('a statement for another constellation', { name: 'lounge' }, {}, 422, 'different constellation');
  {
    // made now, sent five minutes later (the host allows two): refused for its age, not for anything else about it
    clock += SEC;
    const old = await I.statement(alice.id, alice.cert, { aud: AUD(), purpose: ROOMS_PURPOSE, name: 'snacks' }, { time: clock });
    const fresh = await call('POST', '/c/snacks/rooms', Object.assign({}, old));
    ok('(control) a statement is taken when it is sent at once', fresh.status === 200, fresh.text);
    clock += SEC;
    const old2 = await I.statement(alice.id, alice.cert, { aud: AUD(), purpose: ROOMS_PURPOSE, name: 'snacks' }, { time: clock });
    clock += 5 * MIN;
    const late = await call('POST', '/c/snacks/rooms', old2);
    ok('a statement that was made five minutes ago is refused for its age', late.status === 422 && /old|late|time|queue/i.test(String(late.json && late.json.error)), late.text);
  }
  await bad('a statement for another host', { aud: 'http://elsewhere.example' }, {}, 422);
  const first = await signed('snacks', alice);
  const again = await call('POST', '/c/snacks/rooms', first.m);
  ok('the same statement sent again is refused, so a copy of a request is not a second read', first.r.status === 200 && again.status === 409, again.text);
  r = await call('POST', '/c/snacks/rooms', { msg: { hello: {} } });
  ok('a request that is not a statement is refused', r.status === 400 || r.status === 422, r.text);
  r = (await signed('nowhere', alice)).r;
  ok('a signed request for a constellation the host does not hold is a 404', r.status === 404, r.text);

  // ---- a private parent: all its rooms are private
  await make('club', alice, 'invite', { policy: { sealed: true } });
  await send('club', alice, 'member-add', { did: bob.id.did });
  await make('club-chat', alice, 'invite', { policy: { sealed: true }, top: { parent: 'club' } });
  await make('club-open', alice, 'open', { policy: { sealed: true }, top: { parent: 'club' } });
  r = await call('GET', '/c/club/rooms');
  ok('the public list of a private constellation\'s rooms is empty', r.status === 200 && same(names(r), []), r.text);
  s = await signed('club', dave);
  ok('...so is a stranger\'s', same(names(s.r), []) && s.r.text.indexOf('club-') < 0, s.r.text);
  s = await signed('club', bob);
  ok('a person of the parent sees the room they could join and not the one by invitation', same(names(s.r), ['club-open']), s.r.text);
  s = await signed('club', alice);
  ok('the owner sees both', same(names(s.r), ['club-chat', 'club-open']), s.r.text);

  // ---- pages, with rooms that are not seen in between
  await make('many', alice, 'open');
  const manyNames = [];
  for (let i = 0; i < 7; i++) {
    const n = 'room-' + String.fromCharCode(97 + i);
    manyNames.push(n);
    await make(n, alice, 'invite', { policy: i % 2 === 1 ? { sealed: true } : {}, top: { parent: 'many' } });
  }
  r = await call('GET', '/c/many/rooms?limit=2');
  ok('a page holds the most it was asked for and says where the next one starts', same(names(r), ['room-a', 'room-c']) && r.json.next === 'room-c', r.text);
  r = await call('GET', '/c/many/rooms?limit=2&after=room-c');
  ok('the next page starts after that name and the private rooms between are not in it', same(names(r), ['room-e', 'room-g']) && r.json.next === null, r.text);
  s = await signed('many', alice, '?limit=3');
  ok('the owner\'s pages are full of what the owner sees', same(names(s.r), ['room-a', 'room-b', 'room-c']) && s.r.json.next === 'room-c', s.r.text);
  s = await signed('many', alice, '?limit=3&after=room-c');
  ok('...and the last page says there is no more', same(names(s.r), ['room-d', 'room-e', 'room-f']) && s.r.json.next === 'room-f', s.r.text);
  s = await signed('many', alice, '?limit=3&after=room-f');
  ok('...to the end', same(names(s.r), ['room-g']) && s.r.json.next === null, s.r.text);
  r = await call('GET', '/c/many/rooms?limit=0');
  ok('a limit that is not a number of rooms is the page size', r.status === 200 && r.json.entries.length === 4, r.text);

  // ---- more rooms than one page
  await make('big', alice, 'open');
  for (let i = 0; i < ROOMS_PAGE + 5; i++) await make('big-' + String(i).padStart(3, '0'), alice, 'open', { top: { parent: 'big' } });
  r = await call('GET', '/c/big/rooms?limit=500');
  ok('a request for more than a page gets one page, and where the next one starts', r.status === 200 && r.json.entries.length === ROOMS_PAGE && r.json.next === 'big-' + String(ROOMS_PAGE - 1).padStart(3, '0'), r.text.slice(0, 200));
  r = await call('GET', '/c/big/rooms?after=' + r.json.next);
  ok('...and the rest comes on the next page', r.json.entries.length === 5 && r.json.next === null && r.json.entries[4].name === 'big-' + String(ROOMS_PAGE + 4).padStart(3, '0'), r.text.slice(0, 200));

  // ---- a long run of rooms nobody asking may see, then one they may: the page is still filled
  await make('wide', alice, 'open');
  for (let i = 0; i < 105; i++) await make('w-' + String(i).padStart(3, '0'), alice, 'invite', { policy: { sealed: true }, top: { parent: 'wide' } });
  await make('z-last', alice, 'open', { top: { parent: 'wide' } });
  r = await call('GET', '/c/wide/rooms');
  ok('more unseen rooms than the host reads at once do not hide the one that is seen after them', same(names(r), ['z-last']) && r.json.next === null, r.text);
  s = await signed('wide', alice, '?limit=2&after=w-102');
  ok('...and the owner reads on from the middle of them', same(names(s.r), ['w-103', 'w-104']) && s.r.json.next === 'w-104', s.r.text);

  // ---- a restart: the same answers, and the index is there
  await H.close();
  H = await mkHost();
  r = await call('GET', '/c/snacks/rooms');
  ok('after a restart the list is the same', same(names(r), ['kitchen', 'lounge']), r.text);
  const idx = H.store.db.prepare("SELECT name FROM sqlite_master WHERE type = 'index' AND name = 'cx_parent'").all();
  ok('the index of rooms by parent exists', idx.length === 1);

  await H.close();
  fs.rmSync(root, { recursive: true, force: true });
  done('room-list');
})().catch((e) => { console.error(e); process.exit(1); });
