'use strict';
// Archiving a room (`room-archive`, lib/clog.js; the summary, the lists and the call ticket in lib/server.js): an owner or an admin of a room takes it off every list
// and makes it read-only, and restores it; nothing is deleted. Real host on a loopback port with a scratch database, real identities and statements; no browser,
// no real passkey, one machine.
const fs = require('fs'), path = require('path');
const { ok, done } = require('./helpers/check.js');
const { start, ROOMS_PURPOSE } = require('../lib/server.js');
const cl = require('../lib/clog.js');
const I = require('./helpers/identity.js');

const SEC = 1000, MIN = 60 * SEC, HOUR = 60 * MIN;
const CALL = 'keo-call-join';

(async () => {
  fs.mkdirSync(path.join(__dirname, '..', 'scratch'), { recursive: true });
  const root = fs.mkdtempSync(path.join(__dirname, '..', 'scratch', 'roomarchive-'));
  let clock = Date.now();
  const RELAY = { secret: Buffer.from(crypto.getRandomValues(new Uint8Array(32))), url: 'http://127.0.0.1:7777' };
  const mkHost = () => start({ dataDir: path.join(root, 'a'), dev: true, now: () => clock, relay: RELAY });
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
    return r;
  };
  const must = async (what, p) => { const r = await p; if (r.status !== 200) throw new Error(what + ': ' + r.text); return r; };
  const make = (name, who, join, extra) => must('make ' + name, send(name, who, 'genesis', Object.assign({ name, host: H.host, policy: Object.assign({ join }, extra && extra.policy) }, extra && extra.top)));
  const rooms = async (name, who) => {
    if (!who) return call('GET', '/c/' + name + '/rooms');
    clock += SEC;
    return call('POST', '/c/' + name + '/rooms', await I.statement(who.id, who.cert, { aud: AUD(), purpose: ROOMS_PURPOSE, name }, { time: clock }));
  };
  const ticket = async (name, who) => { clock += SEC; return call('POST', '/c/' + name + '/call', await I.statement(who.id, who.cert, { aud: AUD(), purpose: CALL, name }, { time: clock })); };
  const names = (r) => (r.json && r.json.entries ? r.json.entries.map((e) => e.name) : null);
  const same = (a, b) => JSON.stringify(a) === JSON.stringify(b);
  const refused = (r, needle) => r.status === 422 && r.json && r.json.ok === false && (!needle || String(r.json.error).indexOf(needle) >= 0);
  const archive = (name, who, on) => send(name, who, 'room-archive', { archived: on });

  const alice = await person(), bob = await person(), carol = await person(), erin = await person(), dave = await person();

  // ---- a parent with an owner (alice), an admin (carol), members (bob, erin); a room with voice, a private room, a room by invitation
  await make('snacks', alice, 'open');
  for (const w of [bob, erin]) await must('join', send('snacks', w, 'member-join', {}));
  await must('add carol', send('snacks', alice, 'member-add', { did: carol.id.did, role: 'admin' }));
  await make('lounge', alice, 'open', { top: { parent: 'snacks', room: { voice: true } } });
  await must('bob in lounge', send('lounge', bob, 'member-join', {}));
  await must('carol in lounge', send('lounge', alice, 'member-add', { did: carol.id.did, role: 'admin' }));
  await make('vault', alice, 'invite', { policy: { sealed: true }, top: { parent: 'snacks' } });
  await make('annex', alice, 'open', { top: { parent: 'snacks' } });

  // ---- nothing is archived at first
  let r = await call('GET', '/c/lounge');
  ok('a room that was never archived has no `archived` in its summary', r.status === 200 && !('archived' in r.json), r.text);
  ok('...and the plain list shows every room that is not private', same(names(await rooms('snacks')), ['annex', 'lounge']));
  ok('(control) a member gets a call ticket for a room with voice', (await ticket('lounge', bob)).status === 200);

  // ---- who may archive, and what
  ok('a plain member may not archive', refused(await archive('lounge', bob, true), 'Only an owner or an admin'));
  ok('a constellation that is not a room cannot be archived', refused(await archive('snacks', alice, true), 'Only a room can be archived'));
  ok('a body that is not exactly { archived: true or false } is refused (text)', refused(await send('lounge', alice, 'room-archive', { archived: 'yes' }), 'not an archive'));
  ok('...(nothing in it)', refused(await send('lounge', alice, 'room-archive', {}), 'not an archive'));
  ok('...(a field more)', refused(await send('lounge', alice, 'room-archive', { archived: true, why: 'x' }), 'not an archive'));
  ok('a restore of a room that is not archived is refused', refused(await archive('lounge', alice, false), 'not archived'));
  ok('...and nothing of this changed the room', !('archived' in (await call('GET', '/c/lounge')).json));

  // ---- archiving
  ok('the owner of a room archives it', (await archive('lounge', alice, true)).status === 200);
  r = await call('GET', '/c/lounge');
  ok('the summary then says archived: true', r.json.archived === true, r.text);
  ok('archiving an archived room is refused', refused(await archive('lounge', alice, true), 'already archived'));
  ok('the plain list no longer shows it', same(names(await rooms('snacks')), ['annex']));
  ok('a member of the parent does not see it either', same(names(await rooms('snacks', erin)), ['annex']));
  ok('a plain member of the archived room does not see it in the signed list', same(names(await rooms('snacks', bob)), ['annex']));
  r = await rooms('snacks', alice);
  ok('its owner sees it in the signed list, and only that entry carries `archived: true`', same(names(r), ['annex', 'lounge', 'vault']) && r.json.entries.find((e) => e.name === 'lounge').archived === true && r.json.entries.filter((e) => 'archived' in e).length === 1, r.text);
  ok('...the entry says nothing else new', same(Object.keys(r.json.entries.find((e) => e.name === 'lounge')).sort(), ['archived', 'ephemeral', 'history', 'join', 'members', 'name', 'sealed', 'video', 'voice']));
  ok('an admin of the room sees it too', names(await rooms('snacks', carol)).indexOf('lounge') >= 0);
  ok('a person who is nothing in it sees what a stranger sees', same(names(await rooms('snacks', dave)), ['annex']));
  ok('the list of an anonymous reader holds no word of it', (await call('GET', '/c/snacks/rooms')).text.indexOf('lounge') < 0);

  // ---- read-only
  ok('a post is refused in an archived room', refused(await send('lounge', bob, 'post', { kind: 'text', text: 'hello' }), 'archived'));
  ok('an addition is refused', refused(await send('lounge', alice, 'member-add', { did: erin.id.did }), 'archived'));
  ok('a join is refused', refused(await send('lounge', erin, 'member-join', {}), 'archived'));
  ok('a change of settings is refused', refused(await send('lounge', alice, 'room-set', { voice: true, video: false, ephemeral: false, join: 'open', title: 'x' }), 'archived'));
  r = await ticket('lounge', bob);
  ok('no call ticket is given for an archived room', r.status === 403 && /archived/.test(r.json.error), r.text);
  r = await ticket('annex', alice);
  ok('(control) a room with no voice is refused in other words, so the archived refusal above is its own', r.status === 403 && /no calls/.test(r.json.error) && !/archived/.test(r.json.error), r.text);
  ok('a person may still leave an archived room', (await send('lounge', bob, 'member-remove', { did: bob.id.did })).status === 200);
  ok('an owner may still make another owner', (await send('lounge', alice, 'owner-add', { did: carol.id.did })).status === 200);

  // ---- a restart keeps it archived
  await H.close();
  H = await mkHost();
  for (const w of [alice, bob, carol, erin, dave]) w.cert = await I.signInCert(w.id, { aud: AUD(), now: clock - MIN });   // the host has a new address: certificates are for it
  ok('after a restart the room is still archived', (await call('GET', '/c/lounge')).json.archived === true);

  // ---- restoring: an admin of the room may
  ok('a plain member may not restore', refused(await send('lounge', erin, 'room-archive', { archived: false }), 'Only'));
  ok('an admin of the room restores it', (await send('lounge', carol, 'room-archive', { archived: false })).status === 200);
  r = await call('GET', '/c/lounge');
  ok('the summary no longer says archived', r.status === 200 && !('archived' in r.json), r.text);
  ok('the plain list shows it again', same(names(await rooms('snacks')), ['annex', 'lounge']));
  ok('the signed list of its owner carries no `archived` field on it', !('archived' in (await rooms('snacks', alice)).json.entries.find((e) => e.name === 'lounge')));
  ok('a post is taken again', (await send('lounge', carol, 'post', { kind: 'text', text: 'back' })).status === 200);
  ok('a change of settings is taken again', (await send('lounge', alice, 'room-set', { voice: true, video: false, ephemeral: false, join: 'open', title: 'Lounge' })).status === 200);
  ok('a call ticket is given again', (await ticket('lounge', carol)).status === 200);
  ok('restoring a room that is not archived is refused', refused(await archive('lounge', alice, false), 'not archived'));

  // ---- a private room can be archived and restored too, and only its own people see it
  ok('the owner archives a private room', (await archive('vault', alice, true)).status === 200);
  ok('...a member of the parent does not see it, nor does the plain list', names(await rooms('snacks', erin)).indexOf('vault') < 0 && (await call('GET', '/c/snacks/rooms')).text.indexOf('vault') < 0);
  r = await rooms('snacks', alice);
  ok('...its owner sees it, flagged', r.json.entries.find((e) => e.name === 'vault').archived === true && r.json.entries.find((e) => e.name === 'vault').sealed === true, r.text);
  ok('...and restores it', (await archive('vault', alice, false)).status === 200 && !('archived' in (await rooms('snacks', alice)).json.entries.find((e) => e.name === 'vault')));

  // ---- the log is whole: every entry is in it, the archive and the restore too
  const log = await call('GET', '/c/lounge/log?after=0');
  const kinds = log.status === 200 && log.json.entries ? log.json.entries.map((e) => e.msg.hello.type) : [];
  ok('the log of the room holds the archive and the restore, each once, in order', log.status === 200 && same(kinds.filter((k) => k === 'room-archive'), ['room-archive', 'room-archive']) && kinds.indexOf('room-archive') < kinds.lastIndexOf('room-archive'), log.text.slice(0, 200));
  ok('...and the events that were refused are not in it', kinds.filter((k) => k === 'post').length === 1, JSON.stringify(kinds));

  await H.close();
  fs.rmSync(root, { recursive: true, force: true });
  done('room-archive');
})().catch((e) => { console.error(e); process.exit(1); });
