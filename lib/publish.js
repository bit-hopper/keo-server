'use strict';
// What a person PUBLISHES to a host that holds their name: a signed manifest of the public items they chose (profile fields, picture, banner, orbit,
// badges, home theme: vendor/keo-manifest.js decides what a manifest may hold) and the pieces the manifest names by hash (the picture and the banner).
// Served as DATA at host/@name; `name.host` (an origin of its own, which is what scripts would need) is not served by this file.
//
// THE ACT, in two steps, so that a person never sees half of a new manifest:
//   1. POST /@<name>/manifest   { msg, bundle }  one signed statement (purpose keo-publish-manifest) whose hello carries `name` and the manifest itself.
//      The signer must hold this name here, the manifest must be theirs and well formed, newer than the one served, and fit the name's quota. If every piece it
//      names is already held (a bio edit leaves the banner where it is), it becomes the served one at once. Otherwise it WAITS, and the answer says which pieces
//      are missing, how many bytes of each are here, and carries an UPLOAD TICKET.
//   2. POST /@<name>/pieces/<hash>?offset=<n>   the bytes (at most CHUNK_MAX), with `Authorization: Bearer <ticket>`. In order, no gaps: offset must be exactly the
//      bytes already here. When the last byte of a piece arrives it is judged against what the manifest says (size, hash, how it begins); when the last missing piece
//      is whole the waiting manifest replaces the served one and the pieces it no longer names are dropped, in ONE transaction.
// Until then the old publication is still the one served.
//
// WHY A TICKET and not a signed statement per chunk: a statement carries the identity's proof, kilobytes each time. The ticket is made when the signed manifest is
// taken, is only handed back in that answer, ends after TOKEN_MS, and lets its holder do one thing: add bytes of the pieces THAT waiting manifest names. Bytes are
// judged by their hash before they are believed, so a ticket that leaked could at worst send wrong bytes (which fail and are dropped), never other content.
// The host keeps only the ticket's hash.
//
// THE QUOTA is per name: the host owner's default (DEFAULT_QUOTA until changed), or an override for one name. What counts is the statement of the served
// manifest, its pieces, the statement of a waiting one and the bytes of its pieces that came; a manifest is refused whole when (what is served now) + (the new
// statement) + (the pieces it still needs) would pass the quota. That PEAK is checked, not only the end state, so that disk use is bounded during an upload; the
// end state (the new statement and every piece it names) is never larger than the peak, so one check covers both. The bundle (the identity's proof, kept once
// by hash for every statement the host takes) is not counted.
//
// Not for: judging what the items MEAN (the manifest file does), serving a page that RUNS anything (the visitor's page is lib/page.js, a pure function of the checked manifest that runs nothing: everything at /@name
// shares the host's origin, so only data, that page and images with no scripts may be served there), or telling other hosts (mirrors are a later piece).
const nodeCrypto = require('node:crypto');
const kd = require('../vendor/keo-did.js');
const M = require('../vendor/keo-manifest.js');
const st = require('./statement.js');
const names = require('./names.js');

const PURPOSE = M.PURPOSE;                              // 'keo-publish-manifest'
const QUEUE_MS = 10 * 60 * 1000;                        // how old a publish statement may be when it arrives (as the listing's and the admins')
const TOKEN_MS = 60 * 60 * 1000;                        // how long an upload ticket lives
const PENDING_KEEP_MS = 24 * 60 * 60 * 1000;            // a waiting manifest nobody has touched this long is forgotten with its bytes
const CHUNK_MAX = 256 * 1024;                           // the most bytes of a piece one request may carry (the host's whole body limit is 512 KB)
const DEFAULT_QUOTA = 50 * 1024 * 1024;                 // bytes per name until the owner of the host says otherwise
const QUOTA_MAX = 2 ** 40;                              // the most a quota may be set to (one tebibyte): a sanity bound, not a promise of disk
const HELLO_KEYS = ['v', 'purpose', 'aud', 'nonce', 'time', 'did', 'bundle', 'name', 'manifest'];
const HEX64 = /^[0-9a-f]{64}$/;
const sha256hex = (s) => nodeCrypto.createHash('sha256').update(s).digest('hex');
const quotaKey = (name) => 'quota:' + name, DEFAULT_KEY = 'quota-default', lastKey = (name) => 'publish-at:' + name;
// the `meta` rows that belong to ONE name (its quota override and when it last published): what the console's release of a name must take with it
const metaKeysOf = (name) => [quotaKey(name), lastKey(name)];

// o: { store, host, origin, clock () => ms, pin (the log book's offer), lock (key, fn), firstUse (nonce => bool) }
function makePublish(o) {
  const { store, origin, clock } = o;
  const fail = (status, error, more) => ({ status, error, body: more ? Object.assign({ ok: false, error }, more) : undefined });
  const mb = (n) => (n >= 1024 * 1024 ? (n / 1024 / 1024).toFixed(1).replace(/\.0$/, '') + ' MB' : Math.ceil(n / 1024) + ' KB');
  const intMeta = (k) => { const v = store.meta(k); const n = v === null ? NaN : Number(v); return Number.isSafeInteger(n) && n >= 0 && n <= QUOTA_MAX ? n : null; };

  // ---- the quota
  const defaultQuota = () => { const n = intMeta(DEFAULT_KEY); return n === null ? DEFAULT_QUOTA : n; };
  const quotaOf = (name) => { const n = intMeta(quotaKey(name)); return n === null ? defaultQuota() : n; };
  const overrideOf = (name) => intMeta(quotaKey(name));
  const usedBy = (name) => store.liveBytes(name) + store.pendingBytes(name);
  // `name` null sets the host's default; `bytes` null removes an override (the default does not go away: asking for null there puts back DEFAULT_QUOTA)
  function setQuota(name, bytes) {
    if (bytes !== null && !(Number.isSafeInteger(bytes) && bytes >= 0 && bytes <= QUOTA_MAX)) return 'A quota is a whole number of bytes from 0 to ' + QUOTA_MAX + '.';
    if (name !== null) {
      const ne = names.nameError(name);
      if (ne) return ne;
      if (bytes === null) store.dropMeta(quotaKey(name)); else store.setMeta(quotaKey(name), String(bytes));
    } else if (bytes === null) store.dropMeta(DEFAULT_KEY); else store.setMeta(DEFAULT_KEY, String(bytes));
    return null;
  }

  // ---- the name must be one somebody holds here and has not left
  function holder(name) {
    const ne = names.nameError(name);
    if (ne) return { r: fail(400, ne) };
    const h = store.handle(name);
    if (!h) return { r: fail(404, 'Nobody holds that name here.') };
    if (h.status !== 'active') return { r: fail(410, h.status === 'moved' ? 'That name moved away; nothing is published at it any more.' : 'That name was left; nothing is published at it any more.') };
    return { h };
  }
  const itemsWith = (m, hash) => m.items.filter((it) => (it.kind === 'picture' || it.kind === 'banner') && it.hash === hash);
  const heldHashes = (name) => store.pieces(name).map((p) => p.hash);

  // ---- the manifest
  // -> { status, body } or { status, error }. Runs under the name's lock (the same one claims and leaves use), so a name that is left cannot gain data afterwards.
  function publish(name, msg, bundle) {
    return o.lock('handle:' + name, async () => {
      store.dropStalePending(clock() - PENDING_KEEP_MS);
      const hh = holder(name);
      if (hh.r) return hh.r;
      const v = await st.verifyStatement(msg, bundle, { audience: origin, purposes: [PURPOSE], now: clock(), received: clock(), maxQueue: QUEUE_MS, pin: o.pin });
      if (!v.ok) return fail(422, v.error);
      const hello = v.hello;
      for (const k of Object.keys(hello)) if (HELLO_KEYS.indexOf(k) < 0) return fail(422, 'That statement says more than a publication does.');
      if (hello.name !== name) return fail(422, 'That statement is for a different name.');
      if (v.did !== hh.h.did) return fail(403, 'Only the person who holds this name may publish at it.');
      let m;
      try { m = M.check(hello.manifest); } catch (e) { return fail(422, 'That manifest is not acceptable: ' + (e && e.message || e)); }
      if (m.did !== v.did) return fail(422, 'That manifest is of another identity.');
      const lastAt = parseInt(store.meta(lastKey(name)) || '0', 10) || 0;
      if (v.time <= lastAt) return fail(409, 'A later statement about this was already taken.');
      const live = store.pub(name), pend = store.pending(name);
      let resume = false;
      try {
        if (live) {
          const c = M.compare(live.msg.hello.manifest, m);
          if (c === 'older') return fail(409, 'A newer manifest (version ' + live.seq + ') is already published.');
          if (c === 'conflict') return fail(409, 'A different manifest with version ' + live.seq + ' is already published.');
          if (c === 'same') {
            if (!o.firstUse(v.nonce)) return fail(409, 'That statement was already used.');
            store.setMeta(lastKey(name), String(v.time));
            return { status: 200, body: { ok: true, live: true, same: true, seq: live.seq, need: [] } };
          }
        }
        if (pend) {
          const c = M.compare(pend.msg.hello.manifest, m);
          if (c === 'older') return fail(409, 'A newer manifest (version ' + pend.seq + ') is already being sent.');
          if (c === 'conflict') return fail(409, 'A different manifest with version ' + pend.seq + ' is already being sent.');
          resume = c === 'same';
        }
      } catch (e) { return fail(422, 'That manifest is not acceptable: ' + (e && e.message || e)); }

      // the pieces this host already holds must be the ones the new manifest says (a stored piece is named by its hash, but its picture kind is the manifest's word)
      const held = heldHashes(name);
      try {
        for (const hash of held) for (const it of itemsWith(m, hash)) M.verifyPiece(it, store.piece(name, hash).data);
      } catch (e) { return fail(422, 'A picture this host holds does not fit that manifest: ' + (e && e.message || e)); }
      const need = M.missing(m, held);
      const msgBytes = Buffer.byteLength(JSON.stringify(msg));
      const peak = store.liveBytes(name) + msgBytes + need.reduce((n, p) => n + p.size, 0), quota = quotaOf(name);
      if (peak > quota) return fail(413, 'That would take ' + mb(peak) + ' on this host, and this name may keep ' + mb(quota) + ' (' + mb(store.liveBytes(name)) + ' is kept now). Take out something, or ask whoever runs the host for more room.');
      if (!o.firstUse(v.nonce)) return fail(409, 'That statement was already used.');
      store.setMeta(lastKey(name), String(v.time));
      const row = { seq: m.seq, time: clock(), msg, bytes: msgBytes };
      if (!need.length) {
        store.commitPub(name, Object.assign(row, { time: v.time }), hello.bundle, bundle, [], m.items.filter((it) => it.hash).map((it) => it.hash));
        return { status: 200, body: { ok: true, live: true, seq: m.seq, need: [] } };
      }
      const token = kd.b64u(nodeCrypto.randomBytes(24)), expires = clock() + TOKEN_MS;
      if (resume) store.renewPending(name, clock(), sha256hex(token), expires);
      else store.setPending(name, Object.assign(row, { token: sha256hex(token), expires }), hello.bundle, bundle, false);
      return { status: 200, body: { ok: true, live: false, seq: m.seq, need: need.map((p) => ({ hash: p.hash, size: p.size, received: store.received(name, p.hash) })), upload: { token, expires: new Date(expires).toISOString(), chunk: CHUNK_MAX } } };
    });
  }

  // ---- one chunk of one piece. `token` is what came after "Bearer ", `body` the bytes.
  function chunk(name, hash, offset, token, body) {
    if (typeof hash !== 'string' || !HEX64.test(hash)) return Promise.resolve(fail(400, 'That is not the name of a piece.'));
    if (!(Number.isSafeInteger(offset) && offset >= 0)) return Promise.resolve(fail(400, 'Say where in the piece these bytes start (offset).'));
    return o.lock('handle:' + name, async () => {
      const hh = holder(name);
      if (hh.r) return hh.r;
      const pend = store.pending(name);
      if (!pend) return fail(404, 'No manifest is waiting for pieces here. Send the manifest first.');
      const a = Buffer.from(sha256hex(typeof token === 'string' ? token : ''), 'hex'), b = Buffer.from(pend.token, 'hex');
      if (a.length !== b.length || !nodeCrypto.timingSafeEqual(a, b)) return fail(401, 'That upload ticket is not the one for the waiting manifest.');
      if (!(pend.expires > clock())) return fail(401, 'The upload ticket has run out; send the manifest again (what has come is kept).');
      const m = pend.msg.hello.manifest;
      const need = M.missing(m, heldHashes(name)).filter((p) => p.hash === hash)[0];
      if (!need) return fail(404, 'The waiting manifest does not need that piece.');
      const have = store.received(name, hash);
      if (have === need.size) return fail(409, 'That piece is already here whole.', { received: have });
      if (offset !== have) return fail(409, 'These bytes start at ' + offset + ', but ' + have + ' bytes of this piece are here. Continue from there.', { received: have });
      if (!body || body.length < 1) return fail(400, 'No bytes came.');
      if (body.length > CHUNK_MAX) return fail(413, 'At most ' + CHUNK_MAX + ' bytes of a piece may come in one request.');
      if (have + body.length > need.size) return fail(422, 'That is more bytes than the manifest says this piece has (' + need.size + ').', { received: have });
      // no quota check here: the sizes are the manifest's, and the quota was judged against them when the manifest was taken
      store.addChunk(name, hash, offset, body);
      const got = have + body.length;
      if (got === need.size) {
        const data = new Uint8Array(store.chunkData(name, hash));
        try { for (const it of itemsWith(m, hash)) M.verifyPiece(it, data); }
        catch (e) { store.dropChunks(name, hash); return fail(422, (e && e.message || 'That piece is not the one the manifest names.') + ' It was dropped; send it again from the start.', { received: 0 }); }
        store.keepWhole(name, hash, data);
      }
      const still = M.missing(m, heldHashes(name)).filter((p) => store.received(name, p.hash) !== p.size);
      if (still.length) return { status: 200, body: { ok: true, live: false, hash, received: got, size: need.size, left: still.length } };
      // the last piece is whole: the waiting manifest becomes the served one
      const add = M.missing(m, heldHashes(name)).map((p) => { const it = itemsWith(m, p.hash)[0]; return { hash: p.hash, mime: it.mime, size: p.size, data: new Uint8Array(store.chunkData(name, p.hash)) }; });
      store.commitPub(name, { seq: pend.seq, time: pend.msg.hello ? Date.parse(pend.msg.hello.time) : clock(), msg: pend.msg, bytes: pend.bytes }, pend.bundle, store.bundle(pend.bundle), add, m.items.filter((it) => it.hash).map((it) => it.hash));
      return { status: 200, body: { ok: true, live: true, seq: pend.seq, hash, received: got, size: need.size, left: 0 } };
    });
  }

  // ---- reading what is served (the caller has found the name active)
  function served(name) {
    const live = store.pub(name);
    if (!live) return null;
    return { seq: live.seq, statement: { msg: live.msg, bundle: store.bundle(live.bundle) } };
  }
  // The piece the SERVED manifest names by this hash, or null: bytes and the picture kind the manifest gave it.
  function servedPiece(name, hash) {
    if (!HEX64.test(hash)) return null;
    const live = store.pub(name);
    if (!live) return null;
    const it = itemsWith(M.check(live.msg.hello.manifest), hash)[0];
    const p = it && store.piece(name, hash);
    return p ? { mime: it.mime, data: p.data } : null;
  }
  // What the page of a name draws: the served manifest as the manifest file reads it, or null (nothing published, or a stored manifest that no longer reads, which a page then shows as nothing published).
  function servedPage(name) {
    const live = store.pub(name);
    if (!live) return null;
    try { return { seq: live.seq, manifest: M.check(live.msg.hello.manifest) }; } catch (e) { return null; }
  }
  const dropPublished = (name) => store.dropPublished(name);

  return { publish, chunk, served, servedPage, servedPiece, dropPublished, quotaOf, overrideOf, defaultQuota, setQuota, usedBy };
}

module.exports = { makePublish, metaKeysOf, quotaKey, lastKey, PURPOSE, HELLO_KEYS, QUEUE_MS, TOKEN_MS, PENDING_KEEP_MS, CHUNK_MAX, DEFAULT_QUOTA, QUOTA_MAX };
