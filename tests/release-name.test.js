'use strict';
// The console's last resort for a NAME (bin/keo-server.js release-name, lib/admin.js releaseName, lib/store.js forgetName): the identity that holds a name is lost and its person
// wants the name on a new one. No call ever gives a granted name to a different identity, so this is the console only. Real hosts on loopback ports with scratch databases and the
// real command line; one machine, imitated passkey assertions, no browser, no shell. The command line reads the real clock, so this test's clock starts at the real one.
const fs = require('fs'), path = require('path'), { spawnSync } = require('child_process');
const { ok, done } = require('./helpers/check.js');
const { start } = require('../lib/server.js');
const { Store } = require('../lib/store.js');
const hd = require('../lib/handles.js');
const adm = require('../lib/admin.js');
const pubm = require('../lib/publish.js');
const names = require('../lib/names.js');
const I = require('./helpers/identity.js');

const SEC = 1000, MIN = 60 * SEC, HOUR = 60 * MIN;
const BIN = path.join(__dirname, '..', 'bin', 'keo-server.js');

(async () => {
  fs.mkdirSync(path.join(__dirname, '..', 'scratch'), { recursive: true });
  const root = fs.mkdtempSync(path.join(__dirname, '..', 'scratch', 'rel-'));
  let clock = Date.now();
  const dataDir = path.join(root, 'a');
  const H = await start({ dataDir, dev: true, now: () => clock });
  const call = async (method, p, o) => {
    o = o || {};
    const r = await fetch(H.url + p, { method, body: o.body !== undefined ? JSON.stringify(o.body) : undefined });
    const text = await r.text(); let json = null;
    try { json = JSON.parse(text); } catch (e) { /* not JSON */ }
    return { status: r.status, json, text };
  };
  const person = () => I.makeIdentity({ time: clock - 2 * HOUR });
  const say = async (who, fields, o) => I.statement(who, await I.signInCert(who, { aud: H.origin, now: clock - MIN }), Object.assign({ aud: H.origin }, fields), Object.assign({ time: clock }, o));
  const ask = async (who, op, fields) => { clock += SEC; return call('POST', '/admin', { body: await say(who, Object.assign({ purpose: adm.ADMIN_PURPOSE, op }, fields)) }); };
  const claim = async (who, name) => { clock += SEC; return call('POST', '/handles', { body: await say(who, { purpose: hd.CLAIM_PURPOSE, name }) }); };
  const leave = async (who, name) => { clock += SEC; return call('POST', '/handles/release', { body: await say(who, { purpose: hd.RELEASE_PURPOSE, name }) }); };
  const run = (args) => spawnSync(process.execPath, ['--no-warnings', BIN, ...args], { encoding: 'utf8' });
  const release = (name, more) => run(['release-name', '--data', dataDir, '--name', name, ...(more || [])]);
  // what a name has kept under it, as the database holds it
  const under = (name) => ({ handle: !!H.store.handle(name), pub: H.store.pub(name) !== null, pieces: H.store.pieces(name).length, pending: H.store.pending(name) !== null,
    chunks: H.store.q.chunkBytesAll.get(name).n, quota: H.store.meta(pubm.quotaKey(name)), last: H.store.meta(pubm.lastKey(name)) });
  const stock = (name) => {
    H.store.commitPub(name, { seq: 1, time: clock, msg: { n: name }, bytes: 100 }, 'ref-' + name, { b: name }, [{ hash: 'h-' + name, mime: 'image/png', size: 3, data: new Uint8Array([1, 2, 3]) }], ['h-' + name]);
    H.store.setPending(name, { seq: 2, time: clock, msg: { n: name }, bytes: 5, token: 't', expires: clock + HOUR }, 'refp-' + name, { b: name + '2' }, false);
    H.store.addChunk(name, 'h2-' + name, 0, new Uint8Array([9, 9]));
    H.store.setMeta(pubm.quotaKey(name), '1000'); H.store.setMeta(pubm.lastKey(name), String(clock));
  };
  const full = (u) => u.handle && u.pub && u.pieces === 1 && u.pending && u.chunks === 2 && u.quota === '1000' && u.last !== null;
  const empty = (u) => !u.handle && !u.pub && u.pieces === 0 && !u.pending && u.chunks === 0 && u.quota === null && u.last === null;

  const alice = await person(), bob = await person(), carol = await person(), dan = await person(), erin = await person(), fay = await person(), gina = await person(),
    hal = await person(), iris = await person(), jack = await person(), owner = await person(), kay = await person(), lee = await person();
  let r = await claim(alice, 'saint'); ok('(set up: alice holds saint)', r.status === 200, r.text);
  r = await claim(bob, 'other'); ok('(set up: bob holds other)', r.status === 200, r.text);
  stock('saint'); stock('other');
  ok('(set up: both names have a page, a waiting upload and a quota under them)', full(under('saint')) && full(under('other')));
  r = await claim(carol, 'saint');
  ok('the reason for this command: no call gives saint to somebody else', r.status === 409 && /taken/.test(r.json.error) && H.store.handle('saint').did === alice.did, r.text);
  r = await ask(owner, 'claim', { code: H.adminCode }); ok('(set up: an owner, so the preview has somebody to list)', r.status === 200, r.text);

  // ================================================================================================================
  // 1. What it says without --yes, and what it refuses
  // ================================================================================================================
  let p = release('saint');
  ok('without --yes it changes nothing, and says so, with exit 2', p.status === 2 && /Nothing was changed\. To go on, run it again with --yes\./.test(p.stderr) && full(under('saint')) && H.store.handle('saint').did === alice.did, p.stderr);
  ok('...it names the name, the holder, its state and what it would remove', /saint/.test(p.stderr) && p.stderr.indexOf(alice.did) >= 0 && /held by/.test(p.stderr) && /It would remove: the record of the name, the page published at it \(with 1 picture\), an upload waiting for its pieces, its storage limit\./.test(p.stderr), p.stderr);
  ok('...it says the name is free for anybody afterwards, and lists the host\'s owners so one can be copied into --for', /ANYBODY/.test(p.stderr) && p.stderr.indexOf(owner.did) >= 0, p.stderr);
  ok('...and an identity\'s other things are said to stay', /identity log, what it owns elsewhere\) stays/.test(p.stderr));
  p = release('saint', ['--for', owner.did]);
  ok('with --for the preview says the name is kept for that identity and for how long', p.status === 2 && /kept for did:keo:/.test(p.stderr) && p.stderr.indexOf(owner.did) >= 0 && /30 days/.test(p.stderr) && !/ANYBODY/.test(p.stderr) && full(under('saint')), p.stderr);
  p = run(['release-name', '--data', dataDir]);
  ok('no name: usage, exit 2', p.status === 2 && /usage: node bin\/keo-server\.js release-name/.test(p.stderr), p.stderr);
  p = run(['release-name', '--data', path.join(root, 'nowhere'), '--name', 'saint']);
  ok('a folder with no host: usage, exit 2', p.status === 2 && /usage/.test(p.stderr), p.stderr);
  p = release('saint', ['--for']);
  ok('--for with nothing after it: usage, exit 2, nothing changed', p.status === 2 && /usage/.test(p.stderr) && full(under('saint')), p.stderr);
  p = release('nobody-by-that', ['--yes']);
  ok('a name nobody holds is refused in words, exit 1', p.status === 1 && /Nobody holds that name here/.test(p.stderr), p.stderr);
  p = release('X', ['--yes']);
  ok('a name that could never exist is refused with the name rule\'s words (not "nobody holds it"), exit 1', p.status === 1 && p.stderr.indexOf(names.nameError('X')) >= 0 && !/Nobody holds/.test(p.stderr), p.stderr);

  // --for refusals, each with --yes: nothing may change
  H.store.askForName(dan.did, 'wanted', Date.now());
  H.store.setMeta('registration', 'open');
  for (const [what, who, re] of [['somebody that is not an identity', 'did:nonsense', /not an identity/], ['an identity that already holds another name here', bob.did, /already holds the name other/],
    ['the identity that holds the name itself', alice.did, /take the name again itself/], ['an identity with a request waiting for another name', dan.did, /request waiting for another name \(wanted\)/]]) {
    p = release('saint', ['--for', who, '--yes']);
    ok('--for ' + what + ' is refused in words and nothing is changed', p.status === 1 && re.test(p.stderr) && /Nothing was changed/.test(p.stderr) && full(under('saint')) && H.store.handle('saint').did === alice.did && full(under('other')), p.stderr);
  }
  ok('...and no audit row was written', H.store.meta('name-release:saint') === null);

  // ================================================================================================================
  // 2. Freeing a name for anybody (no --for)
  // ================================================================================================================
  p = release('saint', ['--yes']);
  ok('--yes frees the name: exit 0, one line on stdout, the warning on stderr', p.status === 0 && /^released saint\s*$/.test(p.stdout) && /WARNING: the name saint was freed/.test(p.stderr) && /Removed with it: the record of the name/.test(p.stderr), p.stdout + p.stderr);
  ok('the record and everything under it are gone: page, picture, waiting upload and its bytes, quota, last-publish time', empty(under('saint')));
  ok('another name is not touched: its record, page, picture, waiting upload, quota and last-publish time', full(under('other')) && H.store.handle('other').did === bob.did);
  const row = JSON.parse(H.store.meta('name-release:saint') || 'null');
  ok('a row in `meta` says when, who held it and in what state, and that it was kept for nobody', row && row.did === alice.did && row.status === 'active' && row.keptFor === null && Math.abs(row.time - Date.now()) < 5 * MIN, JSON.stringify(row));
  r = await call('GET', '/registration');
  ok('the running host was not stopped, and answers', r.status === 200, r.text);
  r = await claim(carol, 'saint');
  ok('a different identity now takes it, through the host\'s ordinary claim, and holds it', r.status === 200 && H.store.handle('saint').did === carol.did && H.store.handle('saint').seq === 1, r.text);
  r = await claim(alice, 'saint');
  ok('...the old holder is a stranger to it now', r.status === 409 && /taken/.test(r.json.error), r.text);
  p = release('saint', ['--yes']);
  ok('freeing the name again frees carol\'s hold on it (the command is for whoever holds it, and the preview named her)', p.status === 0 && !H.store.handle('saint'));

  // ================================================================================================================
  // 3. Keeping it for one identity (--for)
  // ================================================================================================================
  r = await claim(erin, 'dune'); stock('dune');
  p = release('dune', ['--for', fay.did, '--yes']);
  ok('--for frees the name and says it is kept for that identity', p.status === 0 && /released dune \(kept for did:keo:/.test(p.stdout) && p.stdout.indexOf(fay.did) >= 0 && empty(under('dune')), p.stdout + p.stderr);
  const rq = H.store.request(fay.did);
  ok('the keeping is an approved request of that identity for the name', rq && rq.name === 'dune' && rq.status === 'approved', JSON.stringify(rq));
  ok('the audit row carries who it was kept for', JSON.parse(H.store.meta('name-release:dune')).keptFor === fay.did);
  r = await claim(gina, 'dune');
  ok('a stranger is refused: the name is being kept', r.status === 409 && /being kept for somebody else/.test(r.json.error) && !H.store.handle('dune'), r.text);
  r = await claim(erin, 'dune');
  ok('...the old holder too', r.status === 409 && !H.store.handle('dune'), r.text);
  r = await claim(fay, 'dune');
  ok('the identity it was kept for takes it', r.status === 200 && H.store.handle('dune').did === fay.did, r.text);
  ok('...and its request is done with', H.store.request(fay.did) === null);

  // under approval, the kept-for identity is let in at once and a stranger is not asked into the queue
  r = await claim(erin, 'moss'); stock('moss');
  H.store.setMeta('registration', 'approval');
  p = release('moss', ['--for', hal.did, '--yes']);
  ok('(under the approval policy) the command works', p.status === 0 && empty(under('moss')), p.stdout + p.stderr);
  r = await claim(gina, 'moss');
  ok('...a stranger is refused outright, not put in the queue', r.status === 409 && /being kept for somebody else/.test(r.json.error) && H.store.request(gina.did) === null, r.text);
  r = await claim(hal, 'moss');
  ok('...the identity it was kept for is granted at once, not told to wait', r.status === 200 && H.store.handle('moss').did === hal.did, r.text);
  H.store.setMeta('registration', 'open');
  r = await claim(erin, 'ember'); stock('ember');
  H.store.setMeta('registration', 'closed');
  p = release('ember', ['--for', jack.did]);
  ok('(under the closed policy) the preview warns that nobody can claim it', p.status === 2 && /CLOSED to new names/.test(p.stderr), p.stderr);
  p = release('ember', ['--for', jack.did, '--yes']);
  r = await claim(jack, 'ember');
  ok('...and a closed host takes nobody, the kept-for identity included, until it is opened', p.status === 0 && r.status === 403 && /not taking new names/.test(r.json.error), r.text);
  H.store.setMeta('registration', 'open');
  r = await claim(jack, 'ember');
  ok('...opened, the identity it was kept for takes it', r.status === 200 && H.store.handle('ember').did === jack.did, r.text);

  // a name that is kept for somebody else already (an approved request) stays so, and a second --for is refused
  H.store.askForName(kay.did, 'ember', Date.now()); H.store.decideRequest(kay.did, 'ember', 'approved', Date.now(), null);
  p = release('ember');
  ok('the preview says another identity is already kept the name', p.status === 2 && /approved request for this name: it would still be kept for them/.test(p.stderr), p.stderr);
  p = release('ember', ['--for', lee.did, '--yes']);
  ok('--for another identity is refused while the name is kept for somebody else, and nothing is changed', p.status === 1 && /already being kept for another identity/.test(p.stderr) && H.store.handle('ember').did === jack.did && H.store.request(lee.did) === null, p.stderr);
  H.store.dropRequest(kay.did);

  // ================================================================================================================
  // 4. A name that was left is not free either, until this
  // ================================================================================================================
  r = await claim(iris, 'ghost'); stock('ghost');
  r = await leave(iris, 'ghost');
  ok('(set up: iris left ghost: it is dead for good, and what was published is gone)', r.status === 200 && H.store.handle('ghost').status === 'released' && !under('ghost').pub, r.text);
  r = await claim(jack, 'ghost');
  ok('(a left name is refused to everybody else)', r.status === 409 && /not given out again/.test(r.json.error), r.text);
  p = release('ghost');
  ok('the preview names it as left', p.status === 2 && /marked as left by/.test(p.stderr) && p.stderr.indexOf(iris.did) >= 0, p.stderr);
  H.store.setMeta('registration', 'open');
  const jackHolds = H.store.activeHandleOf(jack.did);
  p = release('ghost', ['--yes']);
  ok('freeing a left name works too', p.status === 0 && !H.store.handle('ghost') && JSON.parse(H.store.meta('name-release:ghost')).status === 'released', p.stderr);
  r = await claim(dan, 'ghost');
  ok('...and somebody else can then take it', r.status === 200 && H.store.handle('ghost').did === dan.did, r.text);
  ok('(jack still holds ember: nothing else moved)', !!jackHolds && H.store.handle('ember').did === jack.did);

  // ================================================================================================================
  // 5. The store: what it removes, what it leaves, and a record that changed meanwhile
  // ================================================================================================================
  { const s = new Store(path.join(root, 'store.sqlite'));
    const rec = { attestation: { time: new Date(0).toISOString() } };
    s.putHandle('n', 'did:keo:old', 3, 'active', rec, 0); s.putHandle('keep', 'did:keo:other', 1, 'active', rec, 0);
    s.askForName('did:keo:old', 'n', 1); s.decideRequest('did:keo:old', 'n', 'approved', 2, null);
    s.askForName('did:keo:third', 'elsewhere', 1);
    s.setMeta('quota:n', '5'); s.setMeta('quota:keep', '6');
    ok('forgetName on a record that changed (another seq) removes nothing', s.forgetName('n', 2, ['quota:n'], 'did:keo:old') === false && !!s.handle('n') && s.meta('quota:n') === '5' && s.request('did:keo:old') !== null);
    ok('forgetName on the record it was shown removes the name, its meta row and the holder\'s approved request', s.forgetName('n', 3, ['quota:n'], 'did:keo:old') === true && !s.handle('n') && s.meta('quota:n') === null && s.request('did:keo:old') === null);
    ok('...and not another name, its meta row or another identity\'s request', !!s.handle('keep') && s.meta('quota:keep') === '6' && s.request('did:keo:third').name === 'elsewhere');
    ok('forgetName on a name that is not there removes nothing and says so', s.forgetName('n', 3, [], 'did:keo:old') === false);
    s.askForName('did:keo:old', 'else', 1);
    s.putHandle('m', 'did:keo:old', 1, 'active', rec, 0);
    ok('the holder\'s request for ANOTHER name is not taken with the name', s.forgetName('m', 1, [], 'did:keo:old') === true && s.request('did:keo:old').name === 'else');
    s.close(); }

  await H.close();
  done('release-name');
})().catch((e) => { console.error('crashed:', e); process.exit(1); });
