'use strict';
// Rooms: a constellation that names a PARENT constellation on the same host. The link is a rule of the home host (it alone can see the parent's people):
// who may start a room, who may be in it, and that a room of a private constellation is private. A reader that holds only the log checks the field's
// shape and nothing more. Real host on a loopback port with a scratch database; no browser, no real passkey, one machine.
const fs = require('fs'), os = require('os'), path = require('path');
const { ok, refuses, done } = require('./helpers/check.js');
const { start } = require('../lib/server.js');
const kd = require('../vendor/keo-did.js');
const ke = require('../vendor/keo-epoch.js');
const cl = require('../lib/clog.js');
const hk = require('../lib/hostkey.js');
const st = require('../lib/statement.js');
const names = require('../lib/names.js');
const { LogBook } = require('../lib/logbook.js');
const I = require('./helpers/identity.js');

const SEC = 1000, MIN = 60 * SEC, HOUR = 60 * MIN;
const enc = new TextEncoder();
const rnd = (n) => crypto.getRandomValues(new Uint8Array(n));
// a key change as a host sees one (the sealed bytes are random: what is checked is what a host can check), and a sealed body of the right shape
const rawMembersHash = async (tos) => kd.b64u(await kd.sha256(enc.encode('keo/epoch/members/v1\u0000' + kd.canonicalJson(tos))));
const rawRoot = async (copies) => kd.b64u(await ke._tree.root(await Promise.all(copies.map((c) => ke._tree.leaf(enc.encode(kd.canonicalJson({ to: c.to, ver: c.ver, kem: c.kem, key: c.key })))))));
const keyChange = async (o) => {
  const copies = o.dids.slice().sort().map((to) => ({ to, ver: 1, kem: kd.b64u(rnd(1120)), key: kd.b64u(rnd(48)) }));
  const body = { v: 1, suite: ke.SEAL_SUITE, space: o.space, epoch: o.epoch, prev: o.prev === undefined ? null : o.prev, reason: o.reason, history: false, members: { count: copies.length, hash: await rawMembersHash(copies.map((c) => c.to)) }, root: await rawRoot(copies) };
  return { body, copies };
};
const sealedBody = (epoch, n) => ({ v: 1, suite: ke.BODY_SUITE, epoch, salt: kd.b64u(rnd(16)), ct: kd.b64u(rnd(n || 40)) });

(async () => {
  fs.mkdirSync(path.join(__dirname, '..', 'scratch'), { recursive: true });
  const root = fs.mkdtempSync(path.join(__dirname, '..', 'scratch', 'rooms-'));
  let clock = Date.now();
  const mkHost = (o) => start(Object.assign({ dataDir: path.join(root, 'a'), dev: true, now: () => clock }, o));
  let H = await mkHost();
  const AUD = H.origin;
  const call = async (method, p, body) => {
    const r = await fetch(H.url + p, { method, body: body === undefined ? undefined : JSON.stringify(body) });
    const text = await r.text(); let json = null; try { json = JSON.parse(text); } catch (e) { /* not JSON */ }
    return { status: r.status, json, text };
  };
  const person = async () => { const id = await I.makeIdentity({ time: clock - 2 * HOUR }); return { id, cert: await I.signInCert(id, { aud: AUD, now: clock - MIN }) }; };
  const cxOf = {};     // name -> constellation id
  // one event for the constellation `name`; returns the host's answer
  const send = async (name, who, type, body, copies) => {
    clock += SEC;
    const m = await I.statement(who.id, who.cert, { aud: AUD, purpose: cl.EVENT_PURPOSE, cx: type === 'genesis' ? null : cxOf[name], type, body }, { time: clock });
    const r = await call('POST', '/c/' + name + '/events', copies ? Object.assign({}, m, { copies }) : m);
    if (r.status === 200 && type === 'genesis') cxOf[name] = r.json.cx;
    return r;
  };
  const refused = (r, needle) => r.status === 422 && r.json && r.json.ok === false && (!needle || String(r.json.error).indexOf(needle) >= 0);

  const alice = await person(), bob = await person(), carol = await person(), dave = await person(), frank = await person();

  // ---- the parent: an open constellation with an owner (alice), an admin (carol) and a member (bob)
  let r = await send('snacks', alice, 'genesis', { name: 'snacks', host: H.host, policy: { join: 'open' } });
  ok('a plain constellation is started as before', r.status === 200, r.text);
  ok('...and its summary has no parent', (await call('GET', '/c/snacks')).json.parent === undefined);
  r = await send('snacks', bob, 'member-join', {});
  ok('bob joins the parent', r.status === 200, r.text);
  r = await send('snacks', alice, 'member-add', { did: carol.id.did, role: 'admin' });
  ok('the owner adds carol to the parent as an admin', r.status === 200 && (await call('GET', '/c/snacks')).json.members === 3, r.text);

  // ---- who may start a room
  r = await send('lounge', dave, 'genesis', { name: 'lounge', host: H.host, policy: { join: 'open' }, parent: 'snacks' });
  ok('somebody who is not in the parent cannot start a room in it', refused(r, 'owner or an admin'), r.text);
  ok('...and nothing was made', (await call('GET', '/c/lounge')).status === 404);
  r = await send('lounge', bob, 'genesis', { name: 'lounge', host: H.host, policy: { join: 'open' }, parent: 'snacks' });
  ok('a plain member of the parent cannot start a room in it', refused(r, 'owner or an admin'), r.text);
  r = await send('lounge', alice, 'genesis', { name: 'lounge', host: H.host, policy: { join: 'open' }, parent: 'snacks' });
  ok('the parent\'s owner starts a room', r.status === 200 && r.json.seq === 1, r.text);
  r = await call('GET', '/c/lounge');
  ok('the room\'s summary names its parent', r.status === 200 && r.json.parent === 'snacks' && r.json.members === 1 && r.json.policy.join === 'open', r.text);
  ok('the parent\'s summary is unchanged', (await call('GET', '/c/snacks')).json.parent === undefined);
  r = await send('kitchen', carol, 'genesis', { name: 'kitchen', host: H.host, policy: { join: 'invite' }, parent: 'snacks' });
  ok('an admin of the parent starts a room too', r.status === 200, r.text);

  // ---- what a parent may be
  r = await send('ghost-room', alice, 'genesis', { name: 'ghost-room', host: H.host, policy: { join: 'open' }, parent: 'nowhere' });
  ok('a room needs a parent that exists on this host', refused(r, 'no such constellation'), r.text);
  r = await send('deep-room', alice, 'genesis', { name: 'deep-room', host: H.host, policy: { join: 'open' }, parent: 'lounge' });
  ok('a room cannot be the parent of another room', refused(r, 'cannot hold rooms'), r.text);
  for (const [what, parent] of [['a number', 5], ['null', null], ['an object', { a: 1 }], ['a name with a capital', 'Snacks'], ['a reserved name', 'admin'], ['an empty name', '']]) {
    r = await send('odd-room', alice, 'genesis', { name: 'odd-room', host: H.host, policy: { join: 'open' }, parent });
    ok('a parent that is ' + what + ' is refused', refused(r), r.text);
  }
  r = await send('odd-room', alice, 'genesis', { name: 'odd-room', host: H.host, policy: { join: 'open' }, parent: 'snacks', extra: 1 });
  ok('a genesis with a field it should not have is still refused', refused(r, 'not described'), r.text);
  ok('none of those made a room', (await call('GET', '/c/odd-room')).status === 404 && (await call('GET', '/c/ghost-room')).status === 404 && (await call('GET', '/c/deep-room')).status === 404);

  // ---- who may be in a room
  r = await send('lounge', dave, 'member-join', {});
  ok('somebody who is not in the parent cannot join its open room', refused(r, 'constellation it belongs to'), r.text);
  r = await send('lounge', bob, 'member-join', {});
  ok('a member of the parent joins the open room', r.status === 200, r.text);
  r = await send('kitchen', carol, 'member-add', { did: dave.id.did });
  ok('the owner of a room cannot add somebody who is not in the parent', refused(r, 'Only people in the constellation'), r.text);
  r = await send('kitchen', carol, 'member-add', { did: bob.id.did });
  ok('...but adds one who is', r.status === 200, r.text);
  r = await send('lounge', alice, 'member-add', { did: carol.id.did, role: 'admin' });
  ok('an admin of the room can be added from the parent\'s people', r.status === 200, r.text);
  r = await send('lounge', carol, 'member-add', { did: dave.id.did });
  ok('...and an admin of the room cannot add a stranger either', refused(r, 'Only people in the constellation'), r.text);
  r = await send('lounge', bob, 'post', { kind: 'text', text: 'hello room' });
  ok('a member of the room posts as in any constellation', r.status === 200, r.text);

  // ---- leaving the parent: the person stays in the room's list (so the room's owner can take them out and, in a private room, change the key) but can do nothing there
  r = await send('snacks', bob, 'member-remove', { did: bob.id.did });
  ok('bob leaves the parent', r.status === 200 && (await call('GET', '/c/snacks')).json.members === 2, r.text);
  ok('...the list of the room still holds him (a removal from the parent writes nothing in the room)', (await call('GET', '/c/lounge')).json.members === 3);
  r = await send('lounge', bob, 'post', { kind: 'text', text: 'still here' });
  ok('he can no longer post in the room', refused(r, 'no longer in the constellation this room belongs to'), r.text);
  r = await send('lounge', bob, 'member-add', { did: frank.id.did });
  ok('...nor add anybody to it', refused(r, 'no longer in the constellation'), r.text);
  r = await send('lounge', bob, 'member-remove', { did: carol.id.did });
  ok('...nor remove anybody from it', refused(r, 'no longer in the constellation'), r.text);
  r = await send('lounge', alice, 'post', { kind: 'text', text: 'the others go on' });
  ok('the others in the room go on as before', r.status === 200, r.text);
  r = await send('lounge', alice, 'member-remove', { did: bob.id.did });
  ok('the room\'s owner takes him out', r.status === 200, r.text);
  r = await send('lounge', bob, 'member-join', {});
  ok('and he cannot come back in: he is no longer in the parent', refused(r, 'constellation it belongs to'), r.text);
  { // an admin of a room and a member who both leave the parent (an invitation-only room, so the admin can be added)
    const gina = await person(), hal = await person();
    for (const w of [gina, hal]) r = await send('snacks', w, 'member-join', {});
    r = await send('den', alice, 'genesis', { name: 'den', host: H.host, policy: { join: 'invite' }, parent: 'snacks' });
    r = await send('den', alice, 'member-add', { did: gina.id.did, role: 'admin' });
    const r2 = await send('den', alice, 'member-add', { did: hal.id.did });
    ok('(setup: gina is an admin of the room, hal a member, both in the parent)', r.status === 200 && r2.status === 200 && (await call('GET', '/c/den')).json.members === 3, r.text + r2.text);
    r = await send('den', gina, 'post', { kind: 'text', text: 'in the parent, she posts' });
    ok('while she is in the parent the admin posts', r.status === 200, r.text);
    r = await send('snacks', gina, 'member-remove', { did: gina.id.did }); ok('gina leaves the parent', r.status === 200, r.text);
    r = await send('snacks', alice, 'member-remove', { did: hal.id.did }); ok('hal is taken out of the parent', r.status === 200, r.text);
    r = await send('den', gina, 'room-set', { voice: true, video: false, ephemeral: false, join: 'invite', title: 'Mine', activity: '', pinned: false });
    ok('an admin of the room who left the parent cannot change the room', refused(r, 'no longer in the constellation'), r.text);
    r = await send('den', gina, 'member-add', { did: bob.id.did });
    ok('...cannot add anybody to it', refused(r, 'no longer in the constellation'), r.text);
    r = await send('den', gina, 'member-remove', { did: hal.id.did });
    ok('...and cannot take anybody out of it either', refused(r, 'no longer in the constellation'), r.text);
    r = await send('den', hal, 'member-remove', { did: hal.id.did });
    ok('a member who is out of the parent may still leave the room by themselves', r.status === 200, r.text);
    r = await send('den', gina, 'member-remove', { did: gina.id.did });
    ok('...and so may the admin', r.status === 200, r.text);
  }

  // ---- a private parent
  r = await send('secrets', alice, 'genesis', { name: 'secrets', host: H.host, policy: { join: 'invite', sealed: true } });
  ok('a private constellation is started', r.status === 200, r.text);
  r = await send('open-secrets', alice, 'genesis', { name: 'open-secrets', host: H.host, policy: { join: 'open' }, parent: 'secrets' });
  ok('a room of a private constellation must be private too', refused(r, 'must be private too'), r.text);
  ok('...and no room was made', (await call('GET', '/c/open-secrets')).status === 404);
  r = await send('hush', alice, 'genesis', { name: 'hush', host: H.host, policy: { join: 'invite', sealed: true }, parent: 'secrets' });
  ok('a private room of a private constellation is made', r.status === 200 && (await call('GET', '/c/hush')).json.policy.sealed === true, r.text);
  r = await send('hush-hist', alice, 'genesis', { name: 'hush-hist', host: H.host, policy: { join: 'invite', sealed: true, history: true }, parent: 'secrets' });
  ok('...also one that shares the past with new people', r.status === 200, r.text);
  r = await send('private-in-public', alice, 'genesis', { name: 'private-in-public', host: H.host, policy: { join: 'invite', sealed: true }, parent: 'snacks' });
  ok('a private room in a constellation that is not private is allowed', r.status === 200, r.text);

  // ---- a room's settings at its start (voice, video, whether its chat is kept)
  const mk = (name, room, parent) => send(name, alice, 'genesis', Object.assign({ name, host: H.host, policy: { join: 'open' }, parent: parent === undefined ? 'snacks' : parent }, room === undefined ? {} : { room }));
  r = await mk('studio', { voice: true, video: true });
  ok('a room is started with voice and video', r.status === 200, r.text);
  r = await call('GET', '/c/studio');
  ok('...and its summary says so, with no look yet', r.json.room && r.json.room.voice === true && r.json.room.video === true && r.json.room.ephemeral === undefined && r.json.room.look === undefined, r.text);
  r = await mk('mute-room', { video: true });
  ok('video without voice is refused', refused(r, 'carries voice too'), r.text);
  r = await mk('odd-flags', { voice: 'yes' });
  ok('a setting that is not yes or no is refused', refused(r, 'not a kind of room'), r.text);
  r = await mk('odd-extra', { voice: true, cover: 'x' });
  ok('a setting that is not one is refused', refused(r, 'not described'), r.text);
  r = await mk('odd-array', ['voice']);
  ok('settings that are not an object are refused', refused(r, 'not described'), r.text);
  r = await send('plain-one', alice, 'genesis', { name: 'plain-one', host: H.host, policy: { join: 'open' }, room: { voice: true } });
  ok('a constellation that is not a room has no room settings', refused(r, 'Only a room has those settings'), r.text);
  r = await mk('quiet-room', {});
  ok('a room with nothing on keeps nothing in its state', r.status === 200 && (await call('GET', '/c/quiet-room')).json.room === undefined);
  r = await mk('off-room', { voice: false, video: false, ephemeral: false });
  ok('settings that are all off are kept as nothing', r.status === 200 && (await call('GET', '/c/off-room')).json.room === undefined);
  r = await mk('talk-only', { ephemeral: true });
  ok('an ephemeral room is started', r.status === 200 && (await call('GET', '/c/talk-only')).json.room.ephemeral === true, r.text);
  r = await send('talk-only', alice, 'post', { kind: 'text', text: 'hello?' });
  ok('...and takes no post into its log', refused(r, 'does not keep its chat'), r.text);

  // ---- changing a room's settings and look (a room that is not private)
  const setRoom = (name, who, body) => send(name, who, 'room-set', body);
  r = await setRoom('lounge', carol, { voice: true });
  ok('an admin of the room changes its settings', r.status === 200, r.text);
  r = await setRoom('snacks', alice, { voice: true });
  ok('a constellation that is not a room has no settings to change', refused(r, 'Only a room has settings'), r.text);
  r = await setRoom('lounge', dave, { voice: true });
  ok('a stranger cannot change a room', refused(r, 'owner or an admin'), r.text);
  r = await send('lounge', alice, 'member-add', { did: frank.id.did });
  ok('frank is not in the parent yet, so he cannot be added', refused(r, 'Only people in the constellation'), r.text);
  r = await send('snacks', frank, 'member-join', {});
  r = await send('lounge', frank, 'member-join', {});
  ok('frank joins the parent and then the room, as an ordinary member', r.status === 200, r.text);
  r = await setRoom('lounge', frank, { voice: true });
  ok('an ordinary member cannot change the room', refused(r, 'owner or an admin'), r.text);
  r = await setRoom('lounge', alice, { voice: true, title: 'The Lounge', activity: 'Jamming', pinned: true });
  const lookSeq = r.json && r.json.seq;
  ok('the owner sets voice, a title, an activity line and a pin', r.status === 200, r.text);
  r = await call('GET', '/c/lounge');
  ok('the summary holds the settings that are on and where the look is, and no title', r.json.room && r.json.room.voice === true && r.json.room.look === lookSeq && r.json.room.title === undefined && r.json.room.activity === undefined && JSON.stringify(r.json.room).indexOf('Jamming') < 0, r.text);
  r = await call('GET', '/c/lounge/log?after=' + (lookSeq - 1) + '&limit=1');
  ok('the look is in the log entry at that place', r.status === 200 && r.json.entries.length === 1 && r.json.entries[0].msg.hello.type === 'room-set' && r.json.entries[0].msg.hello.body.title === 'The Lounge' && r.json.entries[0].msg.hello.body.activity === 'Jamming' && r.json.entries[0].msg.hello.body.pinned === true, r.text.slice(0, 200));
  r = await setRoom('lounge', alice, { voice: false, video: false, ephemeral: false, title: 'Off' });
  ok('a change that says every setting is off keeps only the place of its look', r.status === 200 && JSON.stringify(Object.keys((await call('GET', '/c/lounge')).json.room)) === '["look"]', r.text);
  r = await setRoom('lounge', alice, { title: 'Lounge two' });
  ok('a second change replaces the first: what it leaves out is off', r.status === 200 && (await call('GET', '/c/lounge')).json.room.voice === undefined, r.text);
  const bad = [['an empty title', { title: '' }, 'cannot be empty'], ['a title of a number', { title: 5 }, 'is text'], ['a title that is too long', { title: 'x'.repeat(81) }, 'at most 80'],
    ['a title with a line break', { title: 'a\nb' }, 'one line'], ['a title with spaces at the end', { title: 'a ' }, 'spaces'], ['an activity that is too long', { activity: 'x'.repeat(41) }, 'at most 40'],
    ['a pin that is not yes or no', { pinned: 'yes' }, 'yes or no'], ['video without voice', { video: true }, 'carries voice too'], ['a voice that is not yes or no', { voice: 1 }, 'not a kind of room'],
    ['a way to join that is not one', { join: 'anyone' }, 'way to join'], ['a field that is not a setting', { cover: 'data:image/png;base64,AAAA' }, 'not a change'],
    ['a sealed body in a room that is not private', { sealed: sealedBody(1) }, 'not a change']];
  for (const [what, body, needle] of bad) { r = await setRoom('lounge', alice, body); ok('a change with ' + what + ' is refused', refused(r, needle), r.text); }
  ok('a title and activity of exactly the limits are taken', (await setRoom('lounge', alice, { title: 'x'.repeat(80), activity: 'y'.repeat(40) })).status === 200);
  r = await setRoom('lounge', alice, { join: 'invite' });
  ok('the way to join is changed', r.status === 200 && (await call('GET', '/c/lounge')).json.policy.join === 'invite', r.text);
  r = await send('lounge', dave, 'member-join', {});
  ok('...and a join is now refused for being by invitation', refused(r, 'by invitation'), r.text);
  r = await setRoom('lounge', alice, { join: 'open' });
  ok('...and it is changed back', r.status === 200 && (await call('GET', '/c/lounge')).json.policy.join === 'open', r.text);
  r = await setRoom('lounge', alice, { ephemeral: true });
  ok('chat is switched off for the room', r.status === 200 && (await call('GET', '/c/lounge')).json.room.ephemeral === true, r.text);
  r = await send('lounge', frank, 'post', { kind: 'text', text: 'nobody keeps this' });
  ok('...and a post is refused', refused(r, 'does not keep its chat'), r.text);
  r = await setRoom('lounge', alice, {});
  r = await send('lounge', frank, 'post', { kind: 'text', text: 'kept again' });
  ok('switched back on, posts are taken again', r.status === 200, r.text);
  r = await call('GET', '/c/snacks');
  ok('none of this showed in the parent\'s summary', r.json.room === undefined && r.json.parent === undefined);

  // ---- a private room: the look is sealed
  r = await send('secrets', alice, 'member-add', { did: carol.id.did });
  ok('(carol is added to the private parent)', r.status === 200, r.text);
  r = await setRoom('hush', alice, { sealed: sealedBody(1) });
  ok('a private room takes no look before it has a key', refused(r, 'no key yet'), r.text);
  const kc = await keyChange({ space: cxOf.hush, epoch: 1, prev: null, reason: 'create', dids: [alice.id.did] });
  r = await send('hush', alice, 'epoch', kc.body, kc.copies);
  const epoch1 = r.json && r.json.receipt && r.json.receipt.event;
  ok('its first key is made', r.status === 200, r.text);
  r = await setRoom('hush', alice, { title: 'Secret room' });
  ok('a look in the clear is refused in a private room', refused(r, 'not a change'), r.text);
  r = await setRoom('hush', alice, { sealed: sealedBody(2) });
  ok('a look sealed under another key is refused', refused(r, 'another key'), r.text);
  r = await setRoom('hush', alice, { sealed: sealedBody(1, 5000) });
  ok('a sealed look that is too big is refused', refused(r, 'not a change'), r.text);
  r = await setRoom('hush', alice, { sealed: { v: 1, epoch: 1 } });
  ok('a sealed look that is not a sealed body is refused', refused(r, 'not a change'), r.text);
  r = await setRoom('hush', alice, {});
  ok('a private room with no look at all is refused', refused(r, 'not a change'), r.text);
  r = await setRoom('hush', bob, { sealed: sealedBody(1) });
  ok('and a stranger cannot set a look', refused(r, 'owner or an admin'), r.text);
  r = await setRoom('hush', alice, { voice: true, sealed: sealedBody(1) });
  ok('a sealed look is taken with the settings in the clear', r.status === 200, r.text);
  r = await call('GET', '/c/hush');
  const hushSeq = r.json.room && r.json.room.look;
  ok('the summary shows the settings and where the look is, and no look', r.json.room.voice === true && typeof hushSeq === 'number' && JSON.stringify(r.json).indexOf('Secret') < 0, r.text);
  r = await call('GET', '/c/hush/log?after=' + (hushSeq - 1) + '&limit=1');
  ok('the log entry holds a sealed body and no title', r.json.entries[0].msg.hello.body.sealed && r.json.entries[0].msg.hello.body.title === undefined, r.text.slice(0, 160));
  r = await send('hush', alice, 'member-add', { did: carol.id.did });
  ok('carol is added to the private room', r.status === 200, r.text);
  r = await setRoom('hush', alice, { sealed: sealedBody(1) });
  ok('a look is refused until the key has been renewed for the person just added', refused(r, 'not been renewed'), r.text);
  const kc2 = await keyChange({ space: cxOf.hush, epoch: 2, prev: epoch1, reason: 'add', dids: [carol.id.did] });
  r = await send('hush', alice, 'epoch', kc2.body, kc2.copies);
  ok('(the key is stepped on for carol)', r.status === 200, r.text);
  r = await setRoom('hush', alice, { sealed: sealedBody(2) });
  ok('...and a look is taken under the new key once it has', r.status === 200, r.text);
  { // an admin of the private room is taken out of the private parent: her key change is not taken (the owner's removal of her from the room, then a fresh key, is the way)
    const eve = await person();
    r = await send('secrets', alice, 'member-add', { did: eve.id.did }); const a1 = r.status;
    r = await send('hush', alice, 'member-add', { did: eve.id.did, role: 'admin' });
    ok('(setup: eve is in the private parent and an admin of the private room)', a1 === 200 && r.status === 200, r.text);
    r = await send('secrets', alice, 'member-remove', { did: eve.id.did });
    ok('eve is taken out of the private parent', r.status === 200, r.text);
    const kc3 = await keyChange({ space: cxOf.hush, epoch: 3, prev: null, reason: 'rekey', dids: [alice.id.did, carol.id.did, eve.id.did] });
    r = await send('hush', eve, 'epoch', kc3.body, kc3.copies);
    ok('an admin of the private room who is out of its parent cannot change its key', refused(r, 'no longer in the constellation this room belongs to'), r.text);
  }

  // ---- a restart keeps the link
  const port = H.port;
  await H.close();
  H = await mkHost({ port });
  r = await call('GET', '/c/lounge');
  ok('after a restart the room still names its parent', r.status === 200 && r.json.parent === 'snacks', r.text);
  r = await send('lounge', dave, 'member-join', {});
  ok('...and still turns a stranger away', refused(r, 'constellation it belongs to'), r.text);
  r = await send('kitchen', alice, 'member-add', { did: dave.id.did });
  ok('...and the parent\'s owner, who is not in this room, cannot add anybody to it', refused(r, 'owner or an admin'), r.text);

  // ---- a reader that holds only the log
  const log = await call('GET', '/c/lounge/log?after=0&limit=100');
  ok('the room\'s log is read like any other', log.status === 200 && log.json.entries.length >= 5, log.text.slice(0, 100));
  const book = new LogBook();
  const rr = await cl.replay(log.json.entries, log.json.bundles, { host: H.host, hostKeyZ32: H.hostKey.publicZ32, pin: (d, l) => book.offer(d, l) });
  ok('a reader replays it and ends with the same parent, members and head', rr.ok === true && rr.state.parent === 'snacks' && rr.state.seq === log.json.seq && rr.state.head === log.json.head && Object.keys(rr.state.members).length === (await call('GET', '/c/lounge')).json.members, JSON.stringify(rr.error));
  ok('...and nothing in it was disputed', rr.disputed.length === 0, JSON.stringify(rr.disputed));
  { // the rule belongs to the host: the same statements judged with no view of the parent are taken (that is what a reader and a mirror do)
    const hostKey = await hk.generateHostKey();
    const g = await I.statement(alice.id, alice.cert, { aud: AUD, purpose: cl.EVENT_PURPOSE, cx: null, type: 'genesis', body: { name: 'a-room', host: H.host, policy: { join: 'open' }, parent: 'anywhere' } }, { time: clock });
    const ctx = { host: H.host, hostKey, pin: (d, l) => book.offer(d, l), now: clock };
    const s0 = cl.emptyState(H.host);
    const a = await cl.submit(s0, g.msg, g.bundle, ctx);
    ok('with no view of the parent a room is taken as it stands (a reader checks the shape only)', a.ok === true && a.state.parent === 'anywhere', JSON.stringify(a.error));
    const g2 = await I.statement(alice.id, alice.cert, { aud: AUD, purpose: cl.EVENT_PURPOSE, cx: null, type: 'genesis', body: { name: 'b-room', host: H.host, policy: { join: 'open' }, parent: 'Not A Name' } }, { time: clock });
    await refuses('...but a parent that is not a name is refused even then', cl.submit(cl.emptyState(H.host), g2.msg, g2.bundle, ctx), 'name');
    const asked = [];
    const withParent = Object.assign({}, ctx, { parent: (n) => { asked.push(n); return { room: false, sealed: false, member: () => ({ role: 'owner', seq: 1 }) }; } });
    const g3 = await I.statement(alice.id, alice.cert, { aud: AUD, purpose: cl.EVENT_PURPOSE, cx: null, type: 'genesis', body: { name: 'c-room', host: H.host, policy: { join: 'open' }, parent: 'anywhere' } }, { time: clock });
    const b = await cl.submit(cl.emptyState(H.host), g3.msg, g3.bundle, withParent);
    ok('with a view of the parent, the parent is asked about by name', b.ok === true && asked.length > 0 && asked.every((n) => n === 'anywhere'), JSON.stringify(asked));
  }

  await H.close();
  try { fs.rmSync(root, { recursive: true, force: true }); } catch (e) { console.log('(scratch folder not removed: ' + e.message + ')'); }
  done('rooms');
})().catch((e) => { console.error('CRASH', e); process.exit(1); });
