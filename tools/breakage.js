'use strict';
// Breakage check for keo-server: apply one deliberate bug at a time to a COPY of the repo and see whether the tests notice.
// usage: node tools/breakage.js <keo-server dir> <work dir (scratch, made and removed)> <keowebputer dir> [regex on "<file> <name>" to run only some]
// It first runs the UNMUTATED copy and stops if that does not pass. A breakage counts as caught only if a NAMED check fails (a crash does not).
// Set KEO_SKIP (default here: scale) to leave out slow test files. The list of breakages is the array M below: add one when you add a rule.
const fs = require('fs'), path = require('path'), { spawnSync } = require('child_process');
const [src, work, ext] = process.argv.slice(2);
const M = [
  ['statement.js', "if (h.aud !== opts.audience)", "if (false)", 'statement aud check off'],
  ['statement.js', "if (cert.aud !== audience)", "if (false)", 'certificate aud check off'],
  ['statement.js', "if (exp - iat > MAX_CERT_MS)", "if (false)", 'certificate lifetime cap off'],
  ['statement.js', "if (!(exp > t))", "if (false)", 'certificate expiry off'],
  ['statement.js', "if (gone !== undefined && gone <= received)", "if (false)", 'removed-device check off'],
  ['statement.js', "if (!sigOk)", "if (false)", 'device signature check off'],
  ['statement.js', "h.bundle !== (await bundleRef(bundle))", "false", 'bundle binding off'],
  ['statement.js', "bundle.did !== h.did", "false", 'bundle DID check off'],
  ['statement.js', "else if (status === 'fork')", "else if (false)", 'log fork refusal off'],
  ['statement.js', "if (t > received + SKEW_MS)", "if (false)", 'future statement check off'],
  ['statement.js', "if (!(t > received - maxQueue))", "if (false)", 'too-old statement check off'],
  ['statement.js', "!NONCE_RE.test(h.nonce)", "false", 'nonce shape check off'],
  ['statement.js', "cert.scope.indexOf('sign') < 0", "false", 'sign scope check off'],
  ['statement.js', "!(exp <= at + FIRST_SESSION_MS)", "false", 'first-session limit off'],
  ['statement.js', "if (!(iat <= t + SKEW_MS))", "if (false)", 'certificate issued-after check off'],
  ['statement.js', "opts.purposes.indexOf(h.purpose) < 0", "false", 'purpose check off'],
  ['clog.js', "r.prev !== state.head", "false", 'receipt chain link off'],
  ['clog.js', "received < state.lastReceived", "false", 'receipt time order off'],
  ['clog.js', "r.event !== id", "false", 'receipt/event hash match off'],
  ['clog.js', "if ((state.seen && state.seen[id]) || (ctx.knows && ctx.knows(id)))", "if (false)", 'duplicate event check off'],
  ['clog.js', "(ctx.knows && ctx.knows(id))", "false", 'light state: ctx.knows ignored'],
  ['clog.js', "if (s.seen) s.seen[id] = seq;", "", 'full state: event ids no longer recorded'],
  ['clog.js', "const next = ctx.inPlace ? state : clone(state);", "const next = state;", 'default verifyEntry changes the state it is given'],
  ['clog.js', "const next = ctx.inPlace ? state : clone(state);", "const next = clone(state);", 'inPlace ignored (state copied per entry)'],
  ['server.js', "knows: (id) => !!row && store.hasEvent(row.cx, id)", "knows: () => false", 'host: duplicate check through the events table off'],
  ['store.js', "this.q.putEvent.run(state.cx, entry.receipt.event, entry.receipt.seq);", "", 'host: event ids not written to the events table'],
  ['clog.js', "if (target.role === 'owner')", "if (false)", 'owner cannot be removed off'],
  ['clog.js', "if (!me) return fail('Only a member may post.');", "", 'only members post off'],
  ['clog.js', "!(await hostkey.verifyHost(ctx.hostKeyZ32, RECEIPT_PURPOSE, r, entry.rsig))", "false", 'receipt signature check off'],
  ['clog.js', "if (role === 'admin' && me.role !== 'owner')", "if (false)", 'admin may add admin'],
  ['clog.js', "if (state.policy.join !== 'open')", "if (false)", 'invite-only join check off'],
  ['clog.js', "if (h.cx !== state.cx)", "if (false)", 'event for another constellation check off'],
  ['clog.js', "if (b.host !== ctx.host)", "if (false)", 'genesis host check off'],
  ['clog.js', "r.host !== ctx.host", "false", 'receipt host check off'],
  ['handles.js', "a.claim !== (await st.helloHash(c.msg.hello))", "false", 'claim hash match off'],
  ['handles.js', "if (v.did !== a.did)", "if (false)", 'claim DID match off'],
  ['handles.js', "if (exp - t > ATT_TTL_MS)", "if (false)", 'attestation lifetime cap off'],
  ['handles.js', "if (!(exp > opts.now))", "if (false)", 'attestation expiry off'],
  ['handles.js', "if (v.hello.name !== a.name)", "if (false)", 'claim name match off'],
  ['session.js', "h.bodyHash !== kd.b64u", "false && h.bodyHash !== kd.b64u", 'request body hash off'],
  ['session.js', "if (s.nonces.has(h.nonce))", "if (false)", 'request replay check off'],
  ['session.js', "h.method !== actual.method || h.path !== actual.path", "false", 'request method/path check off'],
  ['session.js', "if (this.seenOpen.has(v.nonce))", "if (false)", 'session-open replay check off'],
  ['session.js', "Math.min(Date.parse(bundle.cert.exp), now + SESSION_MAX_MS)", "now + SESSION_MAX_MS", 'session may outlive the certificate'],
  ['names.js', "name.indexOf('--') >= 0", "false", 'double hyphen allowed'],
  ['names.js', "if (RESERVED.has(name))", "if (false)", 'reserved names allowed'],
  ['names.js', "hostname.endsWith(tail)", "hostname.endsWith(host)", 'web handle host suffix loosened'],
  ["limiter.js", "b.tokens = Math.min(this.capacity, ", "b.tokens = Math.min(Infinity, ", "limiter: banked tokens not capped"],
  ["limiter.js", "if (this.keys.size > this.maxKeys)", "if (false)", "limiter: table of keys unbounded"],
  ["server.js", "const l = limiters[req.method === 'POST' ? 'write' : 'read'], t = l && l.take(clientOf(req));", "const l = null, t = null;", "rate limit off"],
  ["server.js", "if (opts.trustProxy) {", "if (true) {", "X-Forwarded-For trusted without being told to"],
  ["server.js", "return f[f.length - 1]; }", "return f[0]; }", "X-Forwarded-For: first address taken instead of the last"],
  ["server.js", "const t = limiters.follow && limiters.follow.take(a.did);", "const t = null;", "follow limit off"],
  ["server.js", "server.headersTimeout = timeouts.headers;", "", "headers timeout not set"],
  ["server.js", "server.requestTimeout = timeouts.request;", "", "request timeout not set"],
  ["server.js", "connectionsCheckingInterval: Math.max(250, Math.min(5000, timeouts.headers / 2))", "connectionsCheckingInterval: 30000", "timeouts only checked every 30 s"],
  ["server.js", "opts.dev && !opts.limits ? {} : DEFAULT_LIMITS", "{}", "real host has no default limits"],
  ["server.js", "allowPrivate: opts.federation && opts.federation.allowPrivate !== undefined ? opts.federation.allowPrivate : !!opts.dev", "allowPrivate: true", "real host connects to private addresses"],
  ["logbook.js", "if (!kept && this.max && this.count() >= this.max)", "if (false)", "log book has no limit"],
  ["netguard.js", "if (!o.allowPrivate) for (const a of list) if (!isPublicAddress(a.address))", "if (false) for (const a of list) if (!isPublicAddress(a.address))", "lookup does not check addresses"],
  ["netguard.js", "for (const a of list) if (!isPublicAddress(a.address))", "for (const a of list.slice(0, 1)) if (!isPublicAddress(a.address))", "lookup checks only the first address"],
  ["netguard.js", "if (net.isIP(h) && !isPublicAddress(h))", "if (false)", "an address written in a URL is not checked"],
  ["netguard.js", "['169.254.0.0', 16], ", "", "link-local (metadata) range missing"],
  ["netguard.js", "['10.0.0.0', 8], ", "", "private 10/8 range missing"],
  ["netguard.js", "if ((w[0] & 0xe000) !== 0x2000) return false;", "", "IPv6 outside global unicast allowed"],
  ["netguard.js", "return isPublicV4([w[6] >> 8", "return true || isPublicV4([w[6] >> 8", "IPv4 inside IPv6 not judged"],
  ["mirror.js", "const te = netguard.targetError(url, lim); if (te)", "const te = null; if (te)", "federation: address in a URL not checked"],
  ["mirror.js", "if (n > maxText) return finish", "if (false) return finish", "federation: answer size not counted as it arrives"],
  ["mirror.js", "if (r.statusCode >= 300 && r.statusCode < 400)", "if (false)", "federation: redirect not noticed"],
  ["mirror.js", "const text = store.dropMirror(host, name, forkKey(host, name));", "const text = null;", "forget does nothing"],
  ["store.js", "this.q.delMeta.run(flagKey);", "", "forget leaves the stopped mark"],
  ["store.js", "this.q.delMEntries.run(host, m.cx); ", "", "forget leaves the entries"],
  ['hostkey.js', "b = enc.encode(purpose), c", "b = enc.encode('x'), c", 'host signature purpose dropped'],
  ['logbook.js', "if (r.status === 'new' || r.status === 'extended')", "if (r.status === 'new')", 'log book stops learning longer logs'],
  ['statement.js', "auds.indexOf(audience) < 0", "false", 'certificate host list check off'],
  ['statement.js', "auds.length > MAX_AUD", "false", 'certificate host list cap off'],
  ['statement.js', "!auds.every((a) => typeof a === 'string')", "false", 'certificate host list type check off'],
  // who is in, one row per member (2026-11-30)
  ['clog.js', "ctx.member ? ctx.member(did) : undefined", "{ role: 'owner', seq: 0 }", 'members table: a light state sees everybody as the owner'],
  ['clog.js', "s.memberCount++; ch.push({ did, role: v.role, seq: v.seq });", "s.memberCount++;", 'members table: an added member is not reported'],
  ['clog.js', "s.memberCount--; ch.push({ did, remove: true });", "s.memberCount--;", 'members table: a removed member is not reported'],
  ['clog.js', "s.memberCount--;", "", 'members table: the count does not fall on a removal'],
  ['clog.js', "state: r.state, changes: r.changes };", "state: r.state, changes: [] };", 'members table: submit drops the changes'],
  ['server.js', "bundle, !row, r.changes)", "bundle, !row)", 'members table: the host does not save the changes'],
  ['server.js', "member: (did) => (row ? store.member(row.cx, did) : undefined) }", "member: undefined }", 'members table: the host gives no ctx.member'],
  ['server.js', ": s.memberCount });", ": 0 });", 'members table: the summary shows no count'],
  ['store.js', "if (c.remove) this.q.delMember.run(state.cx, c.did); else ", "if (false) {} else ", 'members table: a removal deletes no row'],
  ['store.js', "return r ? { role: r.role, seq: r.seq } : undefined; }", "return r ? { role: 'member', seq: r.seq } : undefined; }", 'members table: every role read back as member'],
  ['server.js', "const next = prev.then(fn, fn);", "const next = fn();", 'constellation writes no longer one at a time'],
  ['server.js', "existing.status === 'active' && existing.did !== did", "false", 'a taken name can be taken over'],
  ['server.js', "other && other.name !== name", "false", 'one name per identity off'],
  ['server.js', "existing.did !== did) return { status: 409, error: 'You do not hold that name.' }", "false) return { status: 409, error: 'You do not hold that name.' }", 'anybody may release a name'],
  ['server.js', "h.body.name !== name", "false", 'genesis/address name match off'],
  ['server.js', "if (!firstUse(g.nonce))", "if (false)", 'claim replay check off'],
  ['server.js', "default-src 'none'; ", "", 'person page policy loosened'],
  ['server.js', "names.splitWebHost(hostHeader, host)", "hostHeader.split('.')[0]", 'person page host parsing loosened'],
  ['server.js', "if (n > DRAIN_MAX) return req.destroy(); if (n > MAX_BODY)", "if (false) return req.destroy(); if (false)", 'body size limit off'],
  ['server.js', "a.ok ? send(res, 200, { ok: true, did: a.did", "true ? send(res, 200, { ok: true, did: a.did", 'whoami without a check'],
  ['mirror.js', "if (pinned.status === 'changed')", "if (false)", 'federation: host key pin off'],
  ['mirror.js', "page.host !== o.host || ", "", 'federation: page host check off'],
  ['mirror.js', "page.hostKey.key !== keyZ32", "false", 'federation: page key check off'],
  ['mirror.js', "if (!same(first.receipt, ours.receipt))", "if (false)", 'federation: rewritten history not noticed'],
  ['mirror.js', "if (o.store.meta(forkKey(o.host, o.name)))", "if (false)", 'federation: stopped copy pulls again'],
  ['mirror.js', "if (state.cx && state.name !== o.name)", "if (false)", 'federation: constellation name check off'],
  ['mirror.js', "if (!r.ok) return fail('Entry '", "if (r.ok === 'never') return fail('Entry '", 'federation: invalid entry not refused'],
  ['mirror.js', "if (!state.cx) return fail", "if (false) return fail", 'federation: copy of nothing saved'],
  ['server.js', "if (o.host === host) return err", "if (false) return err", 'federation: host follows itself'],
  ['server.js', "if (!a.ok) return err(res, 401, a.error);\n        let o;", "let o;", 'federation: follow without sign-in'],
];
const copyRepo = () => { fs.rmSync(work, { recursive: true, force: true }); fs.mkdirSync(work, { recursive: true }); for (const d of ['lib', 'tests', 'vendor', 'bin']) fs.cpSync(path.join(src, d), path.join(work, d), { recursive: true }); };
const runSuite = () => spawnSync(process.execPath, ['--no-warnings', path.join(work, 'tests', 'run-all.js')], { env: Object.assign({}, process.env, { KEO_REPO: ext, KEO_SKIP: 'scale' }), encoding: 'utf8', timeout: 240000 });
copyRepo(); const base = runSuite();
if (base.status !== 0) { console.log('BASELINE FAILS: the unmutated copy does not pass, so no result below would mean anything.\n' + (base.stdout || '').slice(-1500) + (base.stderr || '').slice(-500)); process.exit(2); }
console.log('baseline (unmutated copy) passes: ' + /(\d+) checks in/.exec(base.stdout)[0]);
let caught = 0, ran = 0; const missed = [];
const only = process.argv[5] ? new RegExp(process.argv[5]) : null;
for (const [file, from, to, name] of M) {
  if (only && !only.test(file + ' ' + name)) continue;
  copyRepo();
  const p = path.join(work, 'lib', file); let s = fs.readFileSync(p, 'utf8');
  const n = s.split(from).length - 1;
  if (n !== 1) { console.log('SETUP ERROR (' + n + ' matches): ' + name); missed.push(name + ' [setup]'); continue; }
  fs.writeFileSync(p, s.replace(from, () => to));
  ran++;
  const r = runSuite();
  const out = (r.stdout || '') + (r.stderr || '');
  const names = (out.match(/^FAIL .*$/gm) || []).slice(0, 1).map((x) => x.slice(0, 100));
  if (names.length > 0) { caught++; console.log('caught  ' + name + '  <- ' + (names[0] || 'a file failed')); } else { missed.push(name + (r.status !== 0 ? ' [suite failed with no named check: a crash]' : '')); console.log('MISSED  ' + name + (r.status !== 0 ? '  (suite failed but no named check did: a crash, not a detection)' : '')); }
}
console.log('\n' + caught + ' of ' + ran + ' breakages caught' + (missed.length ? '; not caught: ' + missed.join('; ') : ''));
