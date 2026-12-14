'use strict';
// The ticket a member gets to join a call at the host's relay (lib/relay-ticket.js, POST /c/<name>/call in lib/server.js): off unless the host is
// given a relay; the person's signed statement is checked as for any request; only a member of a constellation this host is home for gets one;
// a room needs voice and says whether it carries video; a statement is used once; and the relay's side of the ticket (verifyTicket) refuses a
// forged, altered, expired, early or foreign one. A real host on a loopback port with a scratch database; no relay program, no browser,
// no real passkey (imitated assertions), one machine.
const fs = require('fs'), path = require('path');
const { ok, done } = require('./helpers/check.js');
const { start } = require('../lib/server.js');
const cl = require('../lib/clog.js');
const rt = require('../lib/relay-ticket.js');
const I = require('./helpers/identity.js');

const SEC = 1000, MIN = 60 * SEC, HOUR = 60 * MIN;
const PURPOSE = 'keo-call-join';

(async () => {
  fs.mkdirSync(path.join(__dirname, '..', 'scratch'), { recursive: true });
  const root = fs.mkdtempSync(path.join(__dirname, '..', 'scratch', 'relay-'));
  let clock = Date.now();
  const SECRET = Buffer.from(crypto.getRandomValues(new Uint8Array(32)));
  const RELAY = { secret: SECRET, url: 'http://127.0.0.1:7777' };
  const mkHost = (dir, o) => start(Object.assign({ dataDir: path.join(root, dir), dev: true, now: () => clock }, o));
  let H = await mkHost('off');                      // no relay
  const AUD = () => H.origin;
  const call = async (method, p, body, raw) => {
    const r = await fetch(H.url + p, { method, body: raw !== undefined ? raw : body === undefined ? undefined : JSON.stringify(body) });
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
  // the member's request for a ticket (a fresh statement each time, so a refusal is about what the test changed)
  const ask = async (name, who, fields, o) => { clock += SEC; return I.statement(who.id, who.cert, Object.assign({ aud: AUD(), purpose: PURPOSE, name }, fields), Object.assign({ time: clock }, o)); };
  const post = async (name, who, fields, o) => call('POST', '/c/' + name + '/call', await ask(name, who, fields, o));

  const alice = await person(), bob = await person(), carol = await person(), dave = await person(), mallory = await person();
  const build = async () => {
    let r = await send('club', alice, 'genesis', { name: 'club', host: H.host, policy: { join: 'open' } }); ok('setup: a plain constellation', r.status === 200, r.text);
    r = await send('club', bob, 'member-join', {}); ok('setup: bob joins', r.status === 200, r.text);
    r = await send('club', carol, 'member-join', {}); ok('setup: carol joins', r.status === 200, r.text);
    r = await send('club', dave, 'member-join', {}); r = await send('club', alice, 'member-remove', { did: dave.id.did }); ok('setup: dave joined and was taken out', r.status === 200, r.text);
  };
  await build();

  // ---- off by default
  let r = await post('club', alice, {});
  ok('a host with no relay answers 404 and says why', r.status === 404 && /no call relay/.test(r.json.error), r.text);
  ok('...and nothing else about the host changed: the summary has the same fields as before', Object.keys((await call('GET', '/c/club')).json).sort().join() === 'cx,head,host,listed,members,name,ok,policy,seq');
  await H.close();

  // ---- a bad setting stops the start
  const bad = async (label, relay, needle) => { let e = null; try { const h = await mkHost('bad-' + label.replace(/\W/g, ''), { relay }); await h.close(); } catch (x) { e = x; } ok('a bad relay setting stops the start: ' + label, e && e.message.indexOf(needle) >= 0, e && e.message); };
  await bad('a secret that is too short', { secret: Buffer.alloc(31, 1), url: RELAY.url }, 'at least 32 bytes');
  await bad('a secret that is text', { secret: 'a'.repeat(40), url: RELAY.url }, 'must be bytes');
  await bad('no address', { secret: SECRET }, 'address');
  await bad('an address that is not http', { secret: SECRET, url: 'ftp://x.example' }, 'address');
  await bad('an address with a space', { secret: SECRET, url: 'http://x y.example' }, 'address');
  await bad('a ticket life over five minutes', { secret: SECRET, url: RELAY.url, ttlMs: 6 * MIN }, 'at most 300 seconds');
  await bad('a ticket life of nothing', { secret: SECRET, url: RELAY.url, ttlMs: 0 }, 'at most 300 seconds');

  // ---- on
  H = await mkHost('on', { relay: RELAY });
  for (const k of Object.keys(cxOf)) delete cxOf[k];
  const alice2 = await person(), bob2 = await person(), carol2 = await person(), dave2 = await person(), mallory2 = await person();
  Object.assign(alice, alice2); Object.assign(bob, bob2); Object.assign(carol, carol2); Object.assign(dave, dave2); Object.assign(mallory, mallory2);   // certificates are for the new host's origin
  await build();
  r = await post('club', bob, {});
  ok('a member gets a ticket, the relay address and when it runs out', r.status === 200 && r.json.ok && typeof r.json.ticket === 'string' && r.json.relay === RELAY.url && r.json.name === 'club' && r.json.host === H.host && Date.parse(r.json.expires) === clock + 60 * SEC, r.text);
  const v = rt.verifyTicket(SECRET, r.json.ticket, { host: H.host, now: clock });
  ok('the relay side accepts it and reads exactly: this host, this constellation and its id, this identity, video allowed', v.ok && v.t.host === H.host && v.t.name === 'club' && v.t.cx === cxOf.club && v.t.did === bob.id.did && v.t.video === true && v.t.exp === Date.parse(r.json.expires), JSON.stringify(v));
  ok('the ticket holds exactly these fields and so no key, no certificate and nothing the host signed with', Object.keys(JSON.parse(Buffer.from(r.json.ticket.split('.')[1], 'base64url').toString())).sort().join() === 'cx,did,exp,host,iat,jti,name,v,video');
  const t1 = (await post('club', carol, {})).json.ticket, t2 = (await post('club', carol, {})).json.ticket;
  ok('two tickets for the same person differ (each has its own id)', t1 !== t2 && rt.verifyTicket(SECRET, t1, { now: clock }).t.jti !== rt.verifyTicket(SECRET, t2, { now: clock }).t.jti);
  ok('the host asked for no other call to anybody: the log is unchanged by a ticket', (await call('GET', '/c/club')).json.seq === 5);

  // ---- who is refused
  r = await post('club', mallory, {});
  ok('a person who is not a member is refused', r.status === 422 && /Only a member/.test(r.json.error), r.text);
  r = await post('club', dave, {});
  ok('a member who was taken out is refused', r.status === 422 && /Only a member/.test(r.json.error), r.text);
  r = await post('nowhere', alice, {});
  ok('a constellation this host does not hold is 404', r.status === 404 && /no such constellation/.test(r.json.error), r.text);
  r = await call('POST', '/c/x/call', { a: 1 });
  ok('a body that is not a statement is refused (and a name too short is refused as a name)', r.status === 400, r.text);
  r = await call('POST', '/c/club/call', undefined, 'not json');
  ok('a body that is not JSON is refused', r.status === 400 && /not JSON/.test(r.json.error), r.text);
  r = await post('club', alice, { name: 'other-club' });
  ok('a statement for another constellation is refused', r.status === 422 && /different constellation/.test(r.json.error), r.text);
  r = await post('club', alice, { purpose: 'keo-cx-listing', listed: true });
  ok('a statement made for something else (a listing) is refused: it cannot be turned into a ticket', r.status === 422 && /something else/.test(r.json.error), r.text);
  r = await post('club', alice, { aud: 'http://other.example' });
  ok('a statement for another host is refused', r.status === 422 && /another host/.test(r.json.error), r.text);
  r = await post('club', alice, {}, { time: clock - 3 * MIN });
  ok('a statement made three minutes ago is too old (the window is two)', r.status === 422 && /too old/.test(r.json.error), r.text);
  r = await post('club', alice, {}, { time: clock + 10 * MIN });
  ok('a statement dated ten minutes ahead is refused', r.status === 422 && /future/.test(r.json.error), r.text);
  { const body = await ask('club', alice, {}); const a = await call('POST', '/c/club/call', body), b = await call('POST', '/c/club/call', body);
    ok('the same statement sent twice gives one ticket and then 409', a.status === 200 && b.status === 409 && /already used/.test(b.json.error), a.text + b.text); }
  { const body = await ask('club', alice, {}); body.msg.hello.name = 'club'; body.msg.hello.did = bob.id.did;
    const x = await call('POST', '/c/club/call', body);
    ok('a statement whose words were changed after signing is refused', x.status === 422, x.text); }
  { const body = await ask('club', mallory, {}); body.bundle = (await ask('club', alice, {})).bundle;
    const x = await call('POST', '/c/club/call', body);
    ok('mallory cannot present alice\'s proof for her own statement', x.status === 422, x.text); }

  // ---- rooms
  let rr = await send('lounge', alice, 'genesis', { name: 'lounge', host: H.host, policy: { join: 'open' }, parent: 'club', room: { voice: false, video: false, ephemeral: false } });
  ok('setup: a room with no voice', rr.status === 200, rr.text);
  r = await post('lounge', alice, {});
  ok('a room with no voice has no calls (403), even for its owner', r.status === 403 && /no calls/.test(r.json.error), r.text);
  rr = await send('lounge', alice, 'room-set', { voice: true, video: false, ephemeral: false, join: 'open', title: 'Lounge', activity: 'chatting', pinned: false });
  ok('setup: the owner turns voice on', rr.status === 200, rr.text);
  r = await post('lounge', alice, {});
  ok('a room with voice gives a ticket that says video is NOT allowed', r.status === 200 && rt.verifyTicket(SECRET, r.json.ticket, { now: clock }).t.video === false && rt.verifyTicket(SECRET, r.json.ticket, { now: clock }).t.name === 'lounge', r.text);
  rr = await send('lounge', alice, 'room-set', { voice: true, video: true, ephemeral: false, join: 'open', title: 'Lounge', activity: 'chatting', pinned: false });
  r = await post('lounge', alice, {});
  ok('a room with video says video is allowed', r.status === 200 && rt.verifyTicket(SECRET, r.json.ticket, { now: clock }).t.video === true, r.text);
  r = await post('lounge', bob, {});
  ok('a member of the parent who never joined the room is not in the room, so no ticket', r.status === 422 && /Only a member/.test(r.json.error), r.text);

  // ---- a person taken out of the PARENT gets no ticket for its rooms (a removal from the parent writes nothing in the room's log)
  { const erin = await person();
    rr = await send('club', erin, 'member-join', {}); ok('setup: erin joins the parent', rr.status === 200, rr.text);
    rr = await send('lounge', erin, 'member-join', {}); ok('setup: erin joins the room', rr.status === 200, rr.text);
    r = await post('lounge', erin, {});
    ok('erin, in the parent and in the room, gets a ticket for the room', r.status === 200, r.text);
    rr = await send('club', alice, 'member-remove', { did: erin.id.did }); ok('the owner of the parent takes erin out of it', rr.status === 200, rr.text);
    r = await post('lounge', erin, {});
    ok('erin still stands in the list of the room, but gets no ticket for it', r.status === 422 && /no longer in the constellation this room belongs to, so you cannot join its call/.test(r.json.error) && (await call('GET', '/c/lounge')).json.members === 2, r.text);
    r = await post('lounge', erin, {});
    ok('...and a refused request does not use up anything: the same words again', r.status === 422 && /no longer in the constellation/.test(r.json.error), r.text);
    r = await post('lounge', alice, {});
    ok('the owner of the room, who is still in the parent, still gets one', r.status === 200, r.text);
    rr = await send('club', erin, 'member-join', {}); ok('erin joins the parent again', rr.status === 200, rr.text);
    r = await post('lounge', erin, {});
    ok('back in the parent she gets a ticket for the room again (the room never took her out)', r.status === 200, r.text); }

  // ---- the relay's side of a ticket
  const mk = (o) => rt.makeTicket(SECRET, Object.assign({ host: 'h.example', name: 'club', cx: 'A'.repeat(43), did: 'did:keo:zzz', now: clock }, o));
  const vt = (t, o) => rt.verifyTicket(SECRET, t, Object.assign({ host: 'h.example', now: clock }, o));
  const refusesT = (label, res, needle) => ok('the relay refuses ' + label, res.ok === false && res.error.indexOf(needle) >= 0, JSON.stringify(res));
  const good = mk({});
  ok('a good ticket is accepted', vt(good.ticket).ok === true);
  const [pre, pl, tag] = good.ticket.split('.');
  const flip = (s) => s.slice(0, -1) + (s.slice(-1) === 'A' ? 'B' : 'A');
  refusesT('a ticket with one character of the tag changed', vt(pre + '.' + pl + '.' + flip(tag)), 'not made by');
  refusesT('a ticket whose payload was changed (a longer life) and the old tag kept', vt(pre + '.' + Buffer.from(JSON.stringify(Object.assign(JSON.parse(Buffer.from(pl, 'base64url')), { exp: clock + 4 * MIN })), 'utf8').toString('base64url') + '.' + tag), 'not made by');
  refusesT('a ticket made with another secret', rt.verifyTicket(Buffer.alloc(32, 9), good.ticket, { host: 'h.example', now: clock }), 'not made by');
  refusesT('a ticket meant for another host', vt(good.ticket, { host: 'other.example' }), 'another host');
  refusesT('a ticket that has run out', vt(good.ticket, { now: clock + 61 * SEC }), 'run out');
  ok('...and one that has not yet', vt(good.ticket, { now: clock + 59 * SEC }).ok === true);
  refusesT('a ticket made in the future (more than two minutes ahead)', vt(mk({ now: clock + 3 * MIN }).ticket), 'future');
  ok('...a clock a minute off is allowed', vt(mk({ now: clock + 1 * MIN }).ticket).ok === true);
  for (const junk of ['', 'k1.', 'k1..', 'k1.a.b.c', 'x1.' + pl + '.' + tag, null, undefined, 42, {}, 'k1.' + pl, 'k1.' + pl + '.' + '!'.repeat(43), 'k1.' + 'a'.repeat(5000) + '.' + tag]) refusesT('junk: ' + String(junk).slice(0, 20), vt(junk), 'not a call ticket');
  // a forged payload with a good tag cannot exist without the secret, so these are the host's own mistakes: made here with the real secret and a hand-built payload
  const forge = (p) => { const text = Buffer.from(JSON.stringify(p), 'utf8').toString('base64url'); return 'k1.' + text + '.' + require('node:crypto').createHmac('sha256', SECRET).update('keo-call-ticket\0' + text).digest().toString('base64url'); };
  const base = JSON.parse(Buffer.from(pl, 'base64url').toString());
  refusesT('a tagged payload of a version it does not know', vt(forge(Object.assign({}, base, { v: 2 }))), 'kind this relay does not know');
  refusesT('a tagged payload with a life over five minutes', vt(forge(Object.assign({}, base, { exp: base.iat + 6 * MIN }))), 'damaged');
  refusesT('a tagged payload that ends before it begins', vt(forge(Object.assign({}, base, { exp: base.iat }))), 'damaged');
  refusesT('a tagged payload with no identity', vt(forge(Object.assign({}, base, { did: '' }))), 'damaged');
  refusesT('a tagged payload whose video flag is text', vt(forge(Object.assign({}, base, { video: 'yes' }))), 'damaged');
  refusesT('a tagged payload whose ticket id is too short', vt(forge(Object.assign({}, base, { jti: 'abc' }))), 'damaged');
  refusesT('a tagged payload with a constellation name that cannot be one', vt(forge(Object.assign({}, base, { name: 'Bad Name' }))), 'damaged');
  let e = null; try { rt.makeTicket(Buffer.alloc(8), { host: 'h.example', name: 'club', cx: 'A'.repeat(43), did: 'd' }); } catch (x) { e = x; }
  ok('a ticket cannot be made with a short secret', e && /at least 32/.test(e.message));
  e = null; try { mk({ ttlMs: 6 * MIN }); } catch (x) { e = x; }
  ok('...or with a life over five minutes', e && /at most 300/.test(e.message));
  e = null; try { mk({ name: 'x y' }); } catch (x) { e = x; }
  ok('...or for a name that is not one', e && /needs a host/.test(e.message));

  await H.close();
  fs.rmSync(root, { recursive: true, force: true });
  done('relay ticket');
})().catch((e) => { console.error(e); process.exit(1); });
