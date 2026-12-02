// The key a private space (a constellation, a cluster or a room) is sealed under, how it is handed to the members, and the sealing of one body
// under it. Pure functions over WebCrypto and the X-Wing scheme (keo-mlkem.js): no storage, no DOM, no network, nothing that signs. Loaded as a
// plain script in the shell page (window.keoEpoch) and require()d from Node tests. NOT loaded by the shell yet: nothing in the build uses it.
//
// What this is for. A space has numbered EPOCHS. Each epoch has one random 32-byte key K(n). A body (a post's content) is sealed under a key
// made from K(n); K(n) itself is handed to each member by one log event, the `epoch` event, which holds one sealed copy per member, sealed to
// that member's published mail key (keo-mailkey.js; the key every device of that person derives from the account secret). So nobody handles
// a key: the code makes the key, seals it to the people who are in, and a member's device opens its copy. A new epoch starts whenever the people
// in the space change:
//   - someone LEAVES or is removed ('remove'), or an admin asks for a new key ('rekey'): a FRESH random key, sealed to every member who remains.
//     The one who left cannot open it. They keep what they already read; nothing can change that.
//   - someone is ADDED ('add'): K(n) = a one-way function of K(n-1). Members who hold K(n-1) work it out themselves, so the event seals the key
//     only to the people added. They cannot go backwards from K(n) to K(n-1), so with `history` off they read nothing from before they came.
//     With `history` on the event also carries K(n-1) encrypted under K(n) (`chain`), so one key opens everything before it.
//   - the first epoch ('create') is a fresh key sealed to the founding members.
// That an add is always a ratchet and a removal is always fresh is the point of the scheme: it is made structural here (makeEpoch decides the
// key from the reason, the caller cannot pick it), because a removal done by ratchet would let the removed member work the next key out.
//
// What it is NOT. No forward secrecy inside an epoch: whoever holds K(n) reads every body of that epoch. No protection from the one who makes
// an epoch event: an owner or admin who seals different keys to different members cannot be told apart from an honest one (the member whose
// copy is wrong sees a copy that will not open, and nobody else can tell). The sealed copies are made to a STATIC key (the mail key), so
// someone who records the log and LATER gets a member's account secret opens every key sealed to that member. Nothing is hidden from a host
// except the content: who is in, when, how big, which epoch. The upstream X-Wing library is not independently audited (see keo-mlkem.js).
//
// DEVIATION FROM THE DESIGN NOTE (pqc.md 9.7 item 1), and why. The note derived a body's key from K(n) and the event's id. A post's id is the
// hash of the whole signed statement, which already holds the sealed body, so it cannot be an input to sealing it. A body is therefore sealed
// under a key derived from K(n) and a random 16-byte SALT that travels with it. Two bodies share a key and nonce only if two random 128-bit
// salts collide under one K(n).
//
// THE EPOCH EVENT'S BODY (what a host stores; every part but the sealed bytes is readable by anyone, and a host checks all of it with no key):
//   { v: 1, suite: 'keo-epoch-xwing-1', space, epoch, prev, reason, history, seals: [ { to, ver, kem, key } ... ], chain? }
//   space   the space's id (a short text: letters, digits and . _ : ~ -).     epoch  1, 2, 3 ...     prev  the id of the epoch event before this one
//           (43 characters of base64url) or null for epoch 1.     reason  'create' (epoch 1 only) | 'add' | 'remove' | 'rekey'.     history  true or false.
//   seals   at most 100, strictly ascending by `to` (so there is one way to write the list and no one is listed twice);
//           to = the member's DID, ver = the version of their mail key it was sealed to, kem = 1120 bytes (the X-Wing ciphertext), key = 48 bytes
//           (K(n) under AES-256-GCM: 32 bytes and a 16-byte tag), all base64url.
//   chain   present exactly when history is true and epoch > 1: K(n-1) under AES-256-GCM, 48 bytes base64url.
//   a seal:   key and nonce = HKDF-SHA-256(secret = the X-Wing shared secret, salt = empty,
//                    info = "keo/epoch/seal/v1" 0x00 suite 0x00 space 0x00 epoch (decimal text) 0x00 to 0x00 ver (decimal text)), 44 bytes: 32 key, 12 nonce.
//             additional data = canonicalJson({ v, suite, space, epoch, prev, reason, history, to, ver, kem }).
//   the ratchet:  K(n) = HKDF-SHA-256(secret = K(n-1), salt = empty, info = "keo/epoch/ratchet/v1" 0x00 suite 0x00 space 0x00 epoch), 32 bytes.
//   the chain:    key and nonce = HKDF-SHA-256(K(n), salt empty, info = "keo/epoch/chain/v1" 0x00 suite 0x00 space 0x00 epoch), 44 bytes;
//             additional data = canonicalJson({ v, suite, space, epoch, prev }); plaintext K(n-1).
// A SEALED BODY (what goes where a post's text would):  { v: 1, suite: 'keo-space-body-1', epoch, salt, ct }   salt = 16 random bytes, ct = ciphertext and tag.
//   key and nonce = HKDF-SHA-256(K(epoch), salt empty, info = "keo/epoch/body/v1" 0x00 suite 0x00 space 0x00 epoch 0x00 salt as base64url), 44 bytes;
//   additional data = canonicalJson({ v, suite, space, epoch, author, salt }): the space and the author's DID are NOT inside the body (the signed
//   frame around it carries them) but are covered, so a body lifted into another space or put under another author's name does not open.
//
// Keys are handed to JavaScript (WebCrypto has no X-Wing): the seed and secret key made when opening a copy are overwritten when done, as are the
// shared secrets. The epoch key a function RETURNS is a plain Uint8Array that the CALLER must overwrite when it is finished with it. That removes
// the copies this file holds; it cannot remove copies the engine made.
(function (root, factory) {
  var node = typeof module === 'object' && module.exports;
  var api = factory(node ? require('./keo-did.js') : root.keoDid, function () { return node ? require('./keo-mlkem.js') : root.keoMlkem; });
  if (node) module.exports = api; else root.keoEpoch = api;
})(typeof globalThis !== 'undefined' ? globalThis : this, function (kd, loadPq) {
  'use strict';

  var subtle = globalThis.crypto.subtle, enc = new TextEncoder();
  var SEAL_SUITE = 'keo-epoch-xwing-1', BODY_SUITE = 'keo-space-body-1';
  var KEM_BYTES = 1120, TAG_BYTES = 16, KEY_BYTES = 32, SEALED_KEY_BYTES = KEY_BYTES + TAG_BYTES, SALT_BYTES = 16;
  // The most people one epoch event seals to (pqc.md 9.7 answer 2: unmeasured through a host, raise it only after a measurement), the largest
  // epoch number, and the largest body this file will seal or open (a runaway-buffer stop; the host sets its own limit).
  var MAX_SEALS = 100, MAX_EPOCH = 1000000000, MAX_BODY_PLAINTEXT = 1 << 16;
  var REASONS = ['create', 'add', 'remove', 'rekey'];
  var SPACE_RE = /^[A-Za-z0-9._:~-]{1,200}$/, EVENT_ID_RE = /^[A-Za-z0-9_-]{43}$/;
  var pqLib = null;
  function pq() { return pqLib || (pqLib = loadPq()); }

  function fail(code, msg, extra) { var e = new Error(msg); e.name = 'EpochError'; e.code = code; if (extra) Object.keys(extra).forEach(function (k) { e[k] = extra[k]; }); return e; }
  function same(a, b) { if (a.length !== b.length) return false; var d = 0; for (var i = 0; i < a.length; i++) d |= a[i] ^ b[i]; return d === 0; }
  function wipe() { for (var i = 0; i < arguments.length; i++) if (arguments[i] && arguments[i].fill) arguments[i].fill(0); }
  function isObj(x) { return !!x && typeof x === 'object' && !Array.isArray(x); }
  function onlyKeys(o, allowed) { return Object.keys(o).every(function (k) { return allowed.indexOf(k) >= 0; }); }
  function isEpoch(n) { return typeof n === 'number' && n % 1 === 0 && n >= 1 && n <= MAX_EPOCH; }
  function unb(s) { if (typeof s !== 'string' || !/^[A-Za-z0-9_-]*$/.test(s)) return null; try { var b = kd.unb64u(s); return kd.b64u(b) === s ? b : null; } catch (e) { return null; } }
  function sizedB64(s, n) { var b = unb(s); return !!b && b.length === n; }
  function isKey(k) { return k instanceof Uint8Array && k.length === KEY_BYTES; }

  async function hkdf(secret, label, parts, n) {
    var info = enc.encode([label].concat(parts.map(String)).join('\u0000'));
    var base = await subtle.importKey('raw', secret, 'HKDF', false, ['deriveBits']);
    return new Uint8Array(await subtle.deriveBits({ name: 'HKDF', hash: 'SHA-256', salt: new Uint8Array(0), info: info }, base, n * 8));
  }
  // key and nonce, 44 bytes of HKDF output split in two
  async function schedule(secret, label, parts) {
    var bits = await hkdf(secret, label, parts, 44);
    var key = await subtle.importKey('raw', bits.slice(0, 32), 'AES-GCM', false, ['encrypt', 'decrypt']);
    var iv = bits.slice(32, 44); wipe(bits);
    return { key: key, iv: iv };
  }
  async function gcmSeal(ks, header, plain) { return new Uint8Array(await subtle.encrypt({ name: 'AES-GCM', iv: ks.iv, additionalData: enc.encode(kd.canonicalJson(header)), tagLength: 128 }, ks.key, plain)); }
  async function gcmOpen(ks, header, ct) { return new Uint8Array(await subtle.decrypt({ name: 'AES-GCM', iv: ks.iv, additionalData: enc.encode(kd.canonicalJson(header)), tagLength: 128 }, ks.key, ct)); }

  function newKey() { return crypto.getRandomValues(new Uint8Array(KEY_BYTES)); }

  // K(epoch) from K(epoch - 1). One way: from the result nobody can reach the key before it.
  async function ratchetKey(previousKey, space, epoch) {
    if (!isKey(previousKey)) throw fail('input', 'A group key is 32 bytes.');
    if (typeof space !== 'string' || !SPACE_RE.test(space)) throw fail('input', 'That is not a valid group.');
    if (!isEpoch(epoch) || epoch < 2) throw fail('input', 'That is not a valid epoch to step to.');
    return hkdf(previousKey, 'keo/epoch/ratchet/v1', [SEAL_SUITE, space, epoch], KEY_BYTES);
  }

  // ---- the epoch event's body ---------------------------------------------------------------------------------------------------------
  // The shape of an epoch event's body, which a host checks with no key. null when it is well formed, otherwise a few words.
  // `expect` (optional): { space, epoch, prev, maxSeals } to hold the body to the place it is being added at.
  function epochError(b, expect) {
    expect = expect || {};
    if (!isObj(b)) return 'is not an epoch';
    if (!onlyKeys(b, ['v', 'suite', 'space', 'epoch', 'prev', 'reason', 'history', 'seals', 'chain'])) return 'has members an epoch does not';
    if (b.v !== 1) return 'is of a version that is not known';
    if (b.suite !== SEAL_SUITE) return 'uses a scheme that is not known';
    if (typeof b.space !== 'string' || !SPACE_RE.test(b.space)) return 'names no valid group';
    if (!isEpoch(b.epoch)) return 'has no valid number';
    if (b.epoch === 1 ? b.prev !== null : (typeof b.prev !== 'string' || !EVENT_ID_RE.test(b.prev))) return 'does not name the epoch before it properly';
    if (REASONS.indexOf(b.reason) < 0) return 'does not say why it was made';
    if ((b.reason === 'create') !== (b.epoch === 1)) return 'has a reason that does not fit its number';
    if (typeof b.history !== 'boolean') return 'does not say whether new members read the past';
    var wantChain = b.history && b.epoch > 1;
    if (wantChain ? !sizedB64(b.chain, SEALED_KEY_BYTES) : b.chain !== undefined) return wantChain ? 'has no valid link to the key before it' : 'has a link to the key before it that it should not have';
    var maxSeals = Math.min(expect.maxSeals || MAX_SEALS, MAX_SEALS);
    if (!Array.isArray(b.seals) || b.seals.length < 1 || b.seals.length > maxSeals) return 'seals to a number of people that is not allowed';
    for (var i = 0; i < b.seals.length; i++) {
      var s = b.seals[i];
      if (!isObj(s) || !onlyKeys(s, ['to', 'ver', 'kem', 'key']) || Object.keys(s).length !== 4) return 'has a sealed key that is not well formed';
      if (typeof s.to !== 'string' || !kd.parseDid(s.to)) return 'seals a key to someone who is not a valid identity';
      if (typeof s.ver !== 'number' || s.ver % 1 !== 0 || s.ver < 1 || s.ver > kd.ENCRYPTION_VERSIONS_MAX) return 'seals to a bad key version';
      if (!sizedB64(s.kem, KEM_BYTES) || !sizedB64(s.key, SEALED_KEY_BYTES)) return 'has a sealed key of the wrong size';
      if (i > 0 && !(b.seals[i - 1].to < s.to)) return 'does not list people in order, once each';
    }
    if (expect.space !== undefined && b.space !== expect.space) return 'is for another group';
    if (expect.epoch !== undefined && b.epoch !== expect.epoch) return 'does not have the number it should';
    if (expect.prev !== undefined && b.prev !== expect.prev) return 'does not follow the epoch it should';
    return null;
  }
  // The identities an epoch seals a key to, in the order it lists them. A host compares this with who the log says is in (all of them for a
  // 'create', 'remove' or 'rekey'; exactly the people added since the last epoch for an 'add'). Throws on a body that is not well formed.
  function sealedTo(b) { var why = epochError(b); if (why) throw fail('shape', 'This epoch ' + why + '.'); return b.seals.map(function (s) { return s.to; }); }

  function sealHeader(b, s) { return { v: b.v, suite: b.suite, space: b.space, epoch: b.epoch, prev: b.prev, reason: b.reason, history: b.history, to: s.to, ver: s.ver, kem: s.kem }; }
  function sealParts(b, s) { return [b.suite, b.space, b.epoch, s.to, s.ver]; }
  function chainHeader(b) { return { v: b.v, suite: b.suite, space: b.space, epoch: b.epoch, prev: b.prev }; }
  function chainParts(b) { return [b.suite, b.space, b.epoch]; }

  // Makes the epoch event's body for the next epoch, and the key of that epoch. Resolves to { body, key }; `key` is K(epoch), which the caller
  // keeps (sealed at rest, as it keeps everything) and overwrites when it is done.
  //   space      the space's id.           epoch   the number of the epoch being made (1 for the first).
  //   prev       the id of the epoch event before (null for the first).
  //   reason     'create' | 'add' | 'remove' | 'rekey'.        history   whether people added later read what came before.
  //   previousKey   K(epoch - 1): required for 'add' (the new key is made from it) and when history is true on any epoch after the first.
  //   recipients    [{ did, encryption }]: who the key is sealed to. For 'add' only the people added, otherwise everybody who is in after the change.
  //                 `encryption` is the entry the person's VERIFIED log publishes (verifyLog's state.encryption, or one of encryptionHistory).
  async function makeEpoch(o) {
    if (!isObj(o)) throw fail('input', 'There is nothing to make an epoch from.');
    if (typeof o.space !== 'string' || !SPACE_RE.test(o.space)) throw fail('input', 'That is not a valid group.');
    if (!isEpoch(o.epoch)) throw fail('input', 'That is not a valid epoch number.');
    if (REASONS.indexOf(o.reason) < 0) throw fail('input', 'That is not a reason for a new epoch.');
    if (typeof o.history !== 'boolean') throw fail('input', 'It must be said whether new members read the past.');
    if ((o.reason === 'create') !== (o.epoch === 1)) throw fail('input', 'Only the first epoch is a creation.');
    if (o.epoch === 1 ? o.prev !== null : (typeof o.prev !== 'string' || !EVENT_ID_RE.test(o.prev))) throw fail('input', 'The epoch before this one must be named.');
    var needPrevious = o.reason === 'add' || (o.history && o.epoch > 1);
    if (o.reason === 'create' ? o.previousKey !== undefined && o.previousKey !== null : (needPrevious && !isKey(o.previousKey))) throw fail('input', needPrevious ? 'The key before this one is needed.' : 'A first epoch has no key before it.');
    if (!Array.isArray(o.recipients) || o.recipients.length < 1) throw fail('recipients', 'There is nobody to give the key to.');
    if (o.recipients.length > MAX_SEALS) throw fail('too-many', 'That is more people than one group can hold.');
    var list = o.recipients.map(function (r) {
      if (!isObj(r) || typeof r.did !== 'string' || !kd.parseDid(r.did)) throw fail('recipients', 'Someone to give the key to is not a valid identity.');
      if (!r.encryption) throw fail('no-key', 'This person has not published a key to receive group keys with.', { did: r.did });
      var why = kd.encryptionEntryError(r.encryption);
      if (why) throw fail('bad-key', 'This person\'s key ' + why + '.', { did: r.did });
      return r;
    }).sort(function (a, b) { return a.did < b.did ? -1 : a.did > b.did ? 1 : 0; });
    for (var i = 1; i < list.length; i++) if (list[i].did === list[i - 1].did) throw fail('recipients', 'Somebody is listed twice.');

    var key = o.reason === 'add' ? await ratchetKey(o.previousKey, o.space, o.epoch) : newKey();
    try {
      var b = { v: 1, suite: SEAL_SUITE, space: o.space, epoch: o.epoch, prev: o.prev, reason: o.reason, history: o.history, seals: [] };
      for (var j = 0; j < list.length; j++) {
        var entry = list[j].encryption, out;
        try { out = pq().xwing.encapsulate(kd.unb64u(entry.key)); } catch (e) { throw fail('bad-key', 'This person\'s key is not a usable key.', { did: list[j].did }); }
        try {
          var s = { to: list[j].did, ver: entry.version, kem: kd.b64u(out.cipherText) };
          var ks = await schedule(out.sharedSecret, 'keo/epoch/seal/v1', sealParts(b, s));
          s.key = kd.b64u(await gcmSeal(ks, sealHeader(b, s), key));
          b.seals.push({ to: s.to, ver: s.ver, kem: s.kem, key: s.key });
        } finally { wipe(out.sharedSecret); }
      }
      if (o.history && o.epoch > 1) b.chain = kd.b64u(await gcmSeal(await schedule(key, 'keo/epoch/chain/v1', chainParts(b)), chainHeader(b), o.previousKey));
      var bad = epochError(b);
      if (bad) throw fail('shape', 'The epoch made ' + bad + '.');
      return { body: b, key: key };
    } catch (e) { wipe(key); throw e; }
  }

  // Works out this device's key for the epoch. ctx: { accountSecretKey (the account secret as keo-identity.js holds it), did (this identity's
  // DID), state (from kd.verifyLog of this identity's own log) }. opts.previousKey: K(epoch - 1), which a member who was already in holds; it
  // is how an 'add' is followed by someone who has no copy of their own. Resolves to { key, how: 'sealed' | 'ratcheted' } (`key` is for the
  // caller to overwrite) or throws an EpochError whose `code` is 'shape' (not an epoch), 'not-for-me' (this identity is not among those sealed
  // to and the epoch is not an add), 'need-previous' (an add, no copy for this identity and no previous key given), 'unknown-version' (the log
  // publishes no such key version), 'key-mismatch' (the log publishes a key this device did not make), 'damaged' (the copy for this identity does
  // not open: altered, or sealed to another key). 'damaged' is a plain fault of whoever made the epoch; nothing is for a person to repair.
  async function openEpoch(b, ctx, opts) {
    var bad = epochError(b);
    if (bad) throw fail('shape', 'This epoch ' + bad + '.');
    if (!ctx || typeof ctx.did !== 'string') throw fail('not-for-me', 'There is no identity to open this for.');
    var mine = null;
    for (var i = 0; i < b.seals.length; i++) if (b.seals[i].to === ctx.did) mine = b.seals[i];
    if (!mine) {
      if (b.reason !== 'add') throw fail('not-for-me', 'This group\'s key was not sealed to this identity.');
      if (!opts || !isKey(opts.previousKey)) throw fail('need-previous', 'The key before this one is needed to follow this change.');
      return { key: await ratchetKey(opts.previousKey, b.space, b.epoch), how: 'ratcheted' };
    }
    var hist = (ctx.state && ctx.state.encryptionHistory) || [], entry = null;
    for (var h = 0; h < hist.length; h++) if (hist[h].version === mine.ver) entry = hist[h];
    if (!entry) throw fail('unknown-version', 'This group\'s key was sealed to a key version this identity never published.');
    var seed = await kd.mailSeed(ctx.accountSecretKey, mine.ver), kp = pq().xwing.keygen(seed), ss = null;
    try {
      if (!same(kp.publicKey, kd.unb64u(entry.key))) throw fail('key-mismatch', 'The key this identity publishes is not the one this device makes from the account secret.');
      try { ss = pq().xwing.decapsulate(kd.unb64u(mine.kem), kp.secretKey); } catch (e) { throw fail('damaged', 'This group\'s key could not be opened on this device.'); }
      var ks = await schedule(ss, 'keo/epoch/seal/v1', sealParts(b, mine));
      try { return { key: await gcmOpen(ks, sealHeader(b, mine), kd.unb64u(mine.key)), how: 'sealed' }; } catch (e) { throw fail('damaged', 'This group\'s key could not be opened on this device.'); }
    } finally { wipe(seed, kp.secretKey, ss); }
  }

  // K(epoch - 1) from K(epoch), for an epoch made with `history` on. Throws 'shape', 'no-chain' (the epoch carries none) or 'damaged'.
  async function openChain(b, key) {
    var bad = epochError(b);
    if (bad) throw fail('shape', 'This epoch ' + bad + '.');
    if (!isKey(key)) throw fail('input', 'A group key is 32 bytes.');
    if (b.chain === undefined) throw fail('no-chain', 'This epoch does not give access to what came before it.');
    try { return await gcmOpen(await schedule(key, 'keo/epoch/chain/v1', chainParts(b)), chainHeader(b), kd.unb64u(b.chain)); } catch (e) { throw fail('damaged', 'The key before this one could not be opened.'); }
  }

  // ---- a sealed body ------------------------------------------------------------------------------------------------------------------
  function bodyError(b, maxPlaintext) {
    if (!isObj(b)) return 'is not a sealed body';
    if (!onlyKeys(b, ['v', 'suite', 'epoch', 'salt', 'ct']) || Object.keys(b).length !== 5) return 'has members a sealed body does not';
    if (b.v !== 1) return 'is of a version that is not known';
    if (b.suite !== BODY_SUITE) return 'uses a scheme that is not known';
    if (!isEpoch(b.epoch)) return 'has no valid epoch';
    if (!sizedB64(b.salt, SALT_BYTES)) return 'has a salt of the wrong size';
    var ct = unb(b.ct);
    if (!ct || ct.length < TAG_BYTES || ct.length > (maxPlaintext || MAX_BODY_PLAINTEXT) + TAG_BYTES) return 'has contents of the wrong size';
    return null;
  }
  function bodyHeader(b, ctx) { return { v: b.v, suite: b.suite, space: ctx.space, epoch: b.epoch, author: ctx.author, salt: b.salt }; }
  function bodyCtxError(ctx) {
    if (!isObj(ctx) || typeof ctx.space !== 'string' || !SPACE_RE.test(ctx.space)) return 'There is no valid group to seal for.';
    if (typeof ctx.author !== 'string' || !kd.parseDid(ctx.author)) return 'There is no valid author to seal for.';
    return null;
  }

  // Seals `plaintext` (bytes) under K(epoch). ctx: { space, epoch, author (a DID) }. Resolves to the sealed body.
  async function sealBody(key, ctx, plaintext) {
    var why = bodyCtxError(ctx);
    if (why) throw fail('input', why);
    if (!isKey(key)) throw fail('input', 'A group key is 32 bytes.');
    if (!isEpoch(ctx.epoch)) throw fail('input', 'That is not a valid epoch number.');
    if (!(plaintext instanceof Uint8Array)) throw fail('input', 'A body to seal must be bytes.');
    if (plaintext.length > MAX_BODY_PLAINTEXT) throw fail('too-big', 'That is too big to send to a group.');
    var b = { v: 1, suite: BODY_SUITE, epoch: ctx.epoch, salt: kd.b64u(crypto.getRandomValues(new Uint8Array(SALT_BYTES))) };
    var ks = await schedule(key, 'keo/epoch/body/v1', [b.suite, ctx.space, b.epoch, b.salt]);
    b.ct = kd.b64u(await gcmSeal(ks, bodyHeader(b, ctx), plaintext));
    return b;
  }
  // Opens a sealed body with K(b.epoch). ctx: { space, author }, and optionally epoch (the epoch of the key given: a mismatch is reported as
  // 'wrong-epoch' so the caller fetches the right key). Resolves to the bytes, or throws 'shape', 'wrong-epoch' or 'damaged'.
  async function openBody(b, key, ctx) {
    var bad = bodyError(b);
    if (bad) throw fail('shape', 'This body ' + bad + '.');
    var why = bodyCtxError(ctx);
    if (why) throw fail('input', why);
    if (!isKey(key)) throw fail('input', 'A group key is 32 bytes.');
    if (ctx.epoch !== undefined && ctx.epoch !== b.epoch) throw fail('wrong-epoch', 'This was sealed under another key of the group.');
    var ks = await schedule(key, 'keo/epoch/body/v1', [b.suite, ctx.space, b.epoch, b.salt]);
    try { return await gcmOpen(ks, bodyHeader(b, ctx), kd.unb64u(b.ct)); } catch (e) { throw fail('damaged', 'This could not be opened.'); }
  }

  return {
    SEAL_SUITE: SEAL_SUITE, BODY_SUITE: BODY_SUITE, MAX_SEALS: MAX_SEALS, MAX_BODY_PLAINTEXT: MAX_BODY_PLAINTEXT, REASONS: REASONS.slice(),
    newKey: newKey, ratchetKey: ratchetKey, makeEpoch: makeEpoch, epochError: epochError, sealedTo: sealedTo, openEpoch: openEpoch, openChain: openChain,
    bodyError: bodyError, sealBody: sealBody, openBody: openBody,
  };
});
