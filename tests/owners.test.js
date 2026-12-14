'use strict';
// Owners: a constellation starts with one owner and an owner may make others (`owner-add`); an owner of a ROOM who is no longer in the room's parent can be taken off by
// another owner; an admin of such a room may make themselves an owner when every owner is out of the parent; and nobody leaves a constellation while owning a room of it
// that has no other owner still in it. Real host on a loopback port with a scratch database; no browser, no real passkey, one machine.
const fs = require('fs'), path = require('path');
const { ok, done } = require('./helpers/check.js');
const { start } = require('../lib/server.js');
const cl = require('../lib/clog.js');
const I = require('./helpers/identity.js');

const SEC = 1000, MIN = 60 * SEC, HOUR = 60 * MIN;

(async () => {
  fs.mkdirSync(path.join(__dirname, '..', 'scratch'), { recursive: true });
  const root = fs.mkdtempSync(path.join(__dirname, '..', 'scratch', 'owners-'));
  let clock = Date.now();
  const mkHost = () => start({ dataDir: path.join(root, 'a'), dev: true, now: () => clock });
  let H = await mkHost();
  const AUD = H.origin;
  const call = async (method, p, body) => {
    const r = await fetch(H.url + p, { method, body: body === undefined ? undefined : JSON.stringify(body) });
    const text = await r.text(); let json = null; try { json = JSON.parse(text); } catch (e) { /* not JSON */ }
    return { status: r.status, json, text };
  };
  const person = async () => { const id = await I.makeIdentity({ time: clock - 2 * HOUR }); return { id, cert: await I.signInCert(id, { aud: AUD, now: clock - MIN }) }; };
  const cxOf = {};
  const send = async (name, who, type, body) => {
    clock += SEC;
    const m = await I.statement(who.id, who.cert, { aud: AUD, purpose: cl.EVENT_PURPOSE, cx: type === 'genesis' ? null : cxOf[name], type, body }, { time: clock });
    const r = await call('POST', '/c/' + name + '/events', m);
    if (r.status === 200 && type === 'genesis') cxOf[name] = r.json.cx;
    return r;
  };
  const refused = (r, needle) => r.status === 422 && r.json && r.json.ok === false && (!needle || String(r.json.error).indexOf(needle) >= 0);
  const taken = (r) => r.status === 200;
  const members = async (name) => (await call('GET', '/c/' + name)).json.members;

  const alice = await person(), bob = await person(), carol = await person(), dave = await person(), erin = await person(), frank = await person(), gina = await person(), hal = await person();

  // ---- the parent 'hub': alice owner, bob and carol admins, dave, erin, frank, gina and hal members
  let r = await send('hub', alice, 'genesis', { name: 'hub', host: H.host, policy: { join: 'open' } });
  ok('(setup) the parent is made', taken(r), r.text);
  for (const w of [dave, erin, frank, gina, hal]) r = await send('hub', w, 'member-join', {});
  for (const w of [bob, carol]) r = await send('hub', alice, 'member-add', { did: w.id.did, role: 'admin' });
  ok('(setup) eight people are in the parent', (await members('hub')) === 8, String(await members('hub')));

  // ---- a room 'den' of hub owned by alice: bob an admin, carol and dave members
  r = await send('den', alice, 'genesis', { name: 'den', host: H.host, policy: { join: 'invite' }, parent: 'hub' });
  ok('(setup) alice starts the room den', taken(r), r.text);
  r = await send('den', alice, 'member-add', { did: bob.id.did, role: 'admin' });
  r = await send('den', alice, 'member-add', { did: carol.id.did });
  r = await send('den', alice, 'member-add', { did: dave.id.did });
  ok('(setup) four people are in the room', (await members('den')) === 4, String(await members('den')));

  // ---- who may make an owner
  r = await send('den', carol, 'owner-add', { did: carol.id.did });
  ok('an ordinary member cannot make themselves an owner', refused(r, 'Only an owner'), r.text);
  r = await send('den', dave, 'owner-add', { did: carol.id.did });
  ok('...nor make somebody else one', refused(r, 'Only an owner'), r.text);
  r = await send('den', bob, 'owner-add', { did: bob.id.did });
  ok('an admin cannot make themselves an owner while an owner is still in the parent', refused(r, 'still has an owner'), r.text);
  r = await send('den', bob, 'owner-add', { did: carol.id.did });
  ok('...nor make somebody else one', refused(r, 'Only an owner'), r.text);
  r = await send('den', alice, 'owner-add', { did: erin.id.did });
  ok('an owner cannot make somebody an owner who is not in the room', refused(r, 'not in'), r.text);
  r = await send('den', alice, 'owner-add', { did: alice.id.did });
  ok('...nor one who already is', refused(r, 'already an owner'), r.text);
  for (const [what, body] of [['no person', {}], ['a name that is not an identity', { did: 'nobody' }], ['an extra field', { did: carol.id.did, role: 'owner' }]]) {
    r = await send('den', alice, 'owner-add', body);
    ok('an owner-add naming ' + what + ' is refused', refused(r, 'who to make an owner'), r.text);
  }
  ok('none of those changed the room', (await members('den')) === 4);

  // ---- an owner makes another
  r = await send('den', alice, 'owner-add', { did: carol.id.did });
  ok('an owner makes carol an owner', taken(r), r.text);
  ok('...the number of people did not change', (await members('den')) === 4);
  r = await send('den', carol, 'member-remove', { did: bob.id.did });
  ok('carol now acts as an owner: she takes the admin off the room', taken(r), r.text);
  r = await send('den', carol, 'member-add', { did: bob.id.did, role: 'admin' });
  ok('...and adds him again', taken(r), r.text);
  r = await send('den', carol, 'owner-add', { did: carol.id.did });
  ok('making somebody an owner twice is refused', refused(r, 'already an owner'), r.text);

  // ---- taking an owner off
  r = await send('den', alice, 'member-remove', { did: carol.id.did });
  ok('an owner cannot take another owner off a room while that one is still in the parent', refused(r, 'still in the constellation this room belongs to'), r.text);
  r = await send('den', bob, 'member-remove', { did: carol.id.did });
  ok('an admin cannot take an owner off', refused(r, 'may not remove'), r.text);

  // ---- an owner who is out of the parent
  r = await send('hub', carol, 'member-remove', { did: carol.id.did });
  ok('carol leaves the parent: alice owns the room too and is still in it, so that is allowed', taken(r), r.text);
  r = await send('den', carol, 'post', { kind: 'text', text: 'still here' });
  ok('carol can do nothing more in the room', refused(r, 'no longer in the constellation'), r.text);
  r = await send('den', bob, 'member-remove', { did: carol.id.did });
  ok('an admin still cannot take her off', refused(r, 'may not remove'), r.text);
  r = await send('den', alice, 'member-remove', { did: carol.id.did });
  ok('the other owner takes her off the room', taken(r), r.text);
  ok('...three people are left in the room', (await members('den')) === 3, String(await members('den')));
  r = await send('den', alice, 'owner-add', { did: carol.id.did });
  ok('somebody who was taken off is not in, so cannot be made an owner', refused(r, 'not in'), r.text);
  r = await send('den', alice, 'owner-add', { did: dave.id.did });
  ok('dave is made an owner', taken(r), r.text);
  r = await send('hub', dave, 'member-remove', { did: dave.id.did });
  ok('dave leaves the parent: alice, who owns the room too, is in it', taken(r), r.text);
  r = await send('den', alice, 'owner-add', { did: dave.id.did });
  ok('dave, who is out of the parent, is already an owner', refused(r, 'already an owner'), r.text);

  // ---- the last owner
  r = await send('den', alice, 'member-remove', { did: dave.id.did });
  ok('the owner takes dave, who is out of the parent, off the room', taken(r), r.text);
  r = await send('den', alice, 'member-remove', { did: alice.id.did });
  ok('the last owner of the room cannot leave it', refused(r, 'The owner cannot be removed or leave'), r.text);
  r = await send('hub', alice, 'member-remove', { did: alice.id.did });
  ok('...nor the last owner of the parent', refused(r, 'The owner cannot be removed or leave'), r.text);

  // ---- leaving the parent while owning a room of it
  r = await send('lab', bob, 'genesis', { name: 'lab', host: H.host, policy: { join: 'invite' }, parent: 'hub' });
  ok('(setup) bob, an admin of the parent, starts the room lab', taken(r), r.text);
  r = await send('lab', bob, 'member-add', { did: erin.id.did, role: 'admin' });
  r = await send('lab', bob, 'member-add', { did: frank.id.did });
  r = await send('lab', bob, 'member-add', { did: gina.id.did });
  ok('(setup) four people are in lab', (await members('lab')) === 4, String(await members('lab')));
  const hubBefore = await members('hub');
  r = await send('hub', bob, 'member-remove', { did: bob.id.did });
  ok('bob cannot leave the parent while he alone owns a room of it', refused(r, 'You own the room lab, in this constellation, and nobody else') || refused(r, 'You own the room lab'), r.text);
  ok('...and he is still in it', (await members('hub')) === hubBefore);
  r = await send('lab', bob, 'owner-add', { did: frank.id.did });
  ok('frank is made an owner of lab', taken(r), r.text);
  r = await send('hub', bob, 'member-remove', { did: bob.id.did });
  ok('with another owner of lab in the parent, bob may leave it', taken(r), r.text);
  r = await send('hub', frank, 'member-remove', { did: frank.id.did });
  ok('frank, the one in the parent, now owns lab alone there and may not leave', refused(r, 'You own the room lab'), r.text);

  // ---- the takeover: every owner of the room is out of the parent and an admin of the room is in it
  r = await send('lab', erin, 'owner-add', { did: erin.id.did });
  ok('an admin of lab, with its owner frank still in the parent, may not make herself an owner', refused(r, 'still has an owner'), r.text);
  r = await send('hub', alice, 'member-remove', { did: frank.id.did });
  ok('the parent\'s owner takes frank out of the parent: refused only for leaving by oneself, so this goes through', taken(r), r.text);
  r = await send('lab', gina, 'owner-add', { did: gina.id.did });
  ok('an ordinary member of lab cannot take over even then', refused(r, 'Only an owner'), r.text);
  r = await send('lab', erin, 'owner-add', { did: gina.id.did });
  ok('an admin cannot make somebody else an owner even then', refused(r, 'Only an owner'), r.text);
  r = await send('lab', erin, 'owner-add', { did: erin.id.did });
  ok('every owner of lab is out of the parent: the admin who is in it makes herself an owner', taken(r), r.text);
  r = await send('lab', erin, 'member-remove', { did: frank.id.did });
  ok('...takes one owner who is out of the parent off', taken(r), r.text);
  r = await send('lab', erin, 'member-remove', { did: bob.id.did });
  ok('...and the other', taken(r), r.text);
  ok('...leaving erin and gina in lab', (await members('lab')) === 2, String(await members('lab')));
  r = await send('lab', erin, 'owner-add', { did: hal.id.did });
  ok('hal, who is in the parent but not in lab, cannot be made an owner', refused(r, 'not in'), r.text);

  r = await send('hub', gina, 'member-remove', { did: gina.id.did });
  ok('gina, who owns nothing, leaves the parent', taken(r), r.text);
  r = await send('lab', erin, 'owner-add', { did: gina.id.did });
  ok('a member of lab who is out of the parent cannot be made an owner of it', refused(r, 'Only people in the constellation this room belongs to'), r.text);

  // ---- an owner of a plain constellation is not taken off by another owner
  r = await send('hub', alice, 'owner-add', { did: bob.id.did });
  ok('the parent: bob left it, so cannot be made an owner', refused(r, 'not in'), r.text);
  r = await send('hub', alice, 'owner-add', { did: hal.id.did });
  ok('the parent: hal is made an owner', taken(r), r.text);
  r = await send('hub', alice, 'member-remove', { did: hal.id.did });
  ok('one owner of a constellation that is not a room cannot take another off', refused(r, 'cannot be taken off by another owner'), r.text);
  r = await send('hub', hal, 'member-remove', { did: alice.id.did });
  ok('...either way round', refused(r, 'cannot be taken off by another owner'), r.text);
  const ivy = await person();
  r = await send('hub', alice, 'member-add', { did: ivy.id.did, role: 'admin' });
  r = await send('hub', ivy, 'owner-add', { did: ivy.id.did });
  ok('an admin of a constellation that is not a room cannot make herself an owner, whoever is out', refused(r, 'Only an owner may make somebody an owner'), r.text);
  r = await send('hub', hal, 'member-remove', { did: hal.id.did });
  ok('...but an owner may leave while another remains', taken(r), r.text);

  // ---- the host's table survives a restart
  const portBefore = H.port;
  await H.close();
  H = await start({ dataDir: path.join(root, 'a'), dev: true, port: portBefore, now: () => clock });
  r = await send('lab', erin, 'member-add', { did: alice.id.did });
  ok('after a restart the host still knows erin owns lab (she adds somebody who is in the parent: taken)', taken(r), r.text);
  r = await send('lab', erin, 'owner-add', { did: alice.id.did });
  ok('...and that she may make an owner', taken(r), r.text);

  // ---- the most owners
  const crowd = [];
  for (let i = 0; i < 10; i++) crowd.push(await person());
  r = await send('crowd', crowd[0], 'genesis', { name: 'crowd', host: H.host, policy: { join: 'open' } });
  for (let i = 1; i < 10; i++) await send('crowd', crowd[i], 'member-join', {});
  let made = 0, lastRefusal = null;
  for (let i = 1; i < 10; i++) { r = await send('crowd', crowd[0], 'owner-add', { did: crowd[i].id.did }); if (taken(r)) made++; else { lastRefusal = r; break; } }
  ok('a constellation takes seven more owners and no more than eight in all', made === 7 && lastRefusal && refused(lastRefusal, 'at most 8'), made + ' ' + (lastRefusal && lastRefusal.text));

  await H.close();
  try { fs.rmSync(root, { recursive: true, force: true }); } catch (e) { console.log('(scratch folder not removed: ' + e.message + ')'); }
  done('owners');
})().catch((e) => { console.error('CRASH', e); process.exit(1); });
