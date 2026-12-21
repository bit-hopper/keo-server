// The post-quantum signature layer of an identity: the keys, what is signed, and the rules for every object that carries such a signature.
// Pure functions over WebCrypto and the ML-DSA-44 scheme (keo-pqsig.js): no storage, no DOM, no network, no passkey, no log of its own.
// Loaded as a plain script in the shell page (window.keoPq) and require()d from Node tests.
//
// STATUS (2026-12-20): the VERIFYING half is wired: keo-did.js (verifyInception, verifyLog, verifyCurrent), keo-hello.js, keo-cxlog.js, the wiki
// and the log book call it. Nothing PRODUCES post-quantum material yet: no identity is made with keys, no `set-pq` is published, no certificate,
// statement or wiki edit is signed with them. The producing functions below (the key pairs, setPqEvent, makeHead, makeCertPq ...) are for tests and
// for the later slice, behind a switch that ships off (the way MAIL_KEY_PUBLISH_ENABLED does).
//
// What it is for. Every signature an identity makes today is classical (P-256 from the passkey and the device key, Ed25519 for the discovery
// key). A machine able to break those could append events to an identity's log, sign as any device the log lists, and forge a wiki edit. The
// design that closes this is in pq-format.md (private note). The short form:
//   - HYBRID: the post-quantum signature is added beside the classical one, never instead. A verifier that requires it refuses a message with
//     none or a bad one.
//   - The requirement lives INSIDE the signed chain: a verifier asks for post-quantum signatures from an identity only because that identity's
//     own log says so (state.pq). It is never a setting and never negotiated by a message.
//   - ONE algorithm per state, named in the data. The verifier uses the `alg` and `version` its identity's state names and refuses a message that
//     names another: there is no downgrade, and an unknown `alg` is a refusal, never a skip.
//   - DERIVE, NEVER STORE: the private keys are made from the account secret by a labelled HMAC (the way the discovery and mail keys are), so every
//     device that holds the secret can recompute them and nothing new has to be kept safe or backed up.
//
// WHAT A DERIVED DEVICE KEY GIVES UP (said before anyone relies on it). The classical device key is non-extractable. A post-quantum key is bytes in
// script memory (WebCrypto has no such key type), so a script bug in the shell page could copy it where it cannot copy the P-256 key. And because
// it is derived from the account secret, its signature proves "somebody who holds the account secret", not "this device". Do not describe it as
// device-bound. The classical half of a hybrid signature still proves the device.
//
// THE KEYS
//   authority key, version v:  seed = HMAC-SHA-256(account secret, utf8("keo/pq-authority/v" + v) 0x01)                          (32 bytes)
//   device key,    version v:  seed = HMAC-SHA-256(account secret, utf8("keo/pq-device/v" + v) 0x01 utf8(device id))              (32 bytes)
//   the key pair is ML-DSA-44 key generation from that seed (FIPS 204 ML-DSA.KeyGen_internal), public key 1312 bytes, signature 2420 bytes.
//   `v` is written in decimal. A device id is printable ASCII with no space, 1 to 128 characters (the log's own ids are 43-character base64url
//   strings); the byte 0x01 cannot occur in one, so the id cannot slide into the label.
// WHAT IS SIGNED
//   message = utf8("keo/pq/v1") 0x00 utf8(purpose) 0x00 body, signed as a plain ML-DSA message with an EMPTY context. The purpose is in the
//   message, not in ML-DSA's context argument, so that an implementation with no context support can still reproduce it. `purpose` is one of
//   PURPOSES, so a signature made for one job can never be replayed for another.
// THE SHAPES (all members are required, and there are no others)
//   authority signature (a certificate, an event's possession proof, ...):  { alg: 'ml-dsa-44', version, sig: b64u(2420 bytes) }
//   device signature (a statement, a proof, a wiki edit):                    { alg, version, sig, key: b64u(1312 bytes) }  and SHA-256(key) in b64u
//                                                                            must equal the commitment the identity's log lists for that device
//   state.pq (what an identity's log says once it has post-quantum keys):    { v: 1, alg, version, key: b64u(1312 bytes) }
//   a device's commitment in the log:                                        b64u(SHA-256(that device's post-quantum public key))  (43 characters)
//   the `set-pq` event:  { v: 1, type: 'set-pq', seq, prev, time, set: { v: 1, alg, version, key, devices: [ { id, pq } ... ] } }
//        `devices` lists a commitment for EVERY device the log lists at that point, sorted by id (code-unit order), each once.
//        sigs: { authority: [...passkey signatures, checked by verifyLog, not here],
//                pq:     authority signature by the NEW key over purpose 'set-pq', body H(e) (a proof that whoever published the key holds it),
//                prevPq: the same over the same body by the PREVIOUS key, present exactly when version > 1 }
//   the head attestation, a member of the log object beside `inception` and `events`:
//        pqHead = { v: 1, alg, version, seq, head: b64u(H(last event)), sig }, sig over purpose 'log-head', body
//        utf8(did) 0x00 utf8(seq in decimal) 0x00 the 32 head-hash bytes. seq is the last event's seq (0 for the inception alone).
//
//   the session certificate's post-quantum signature, a member `pq` of the certificate beside `assertion`:
//        cert.pq = { alg, version, sig }, sig over purpose 'session', body H(cert without `assertion` and without `pq`) (keo-did.js eventHash, which
//        leaves out only a member called `sigs`, of the certificate with those two members taken out). The passkey's own assertion is over
//        H(cert without `assertion`) as it always was, so it COVERS `pq`: the post-quantum signature is made first, then the passkey signs the
//        certificate with it inside, and a build from before this layer still verifies the passkey half.
//   a statement, proof, dial or card:  { hello, sig, pq }, pq a device signature over purpose 'statement', body = the bytes `sig` covers.
//   a wiki edit:                       { event, sig, pq }, pq a device signature over purpose 'wiki', body = the bytes `sig` covers.
// WHAT THIS FILE DOES NOT DO. It does not verify the passkey signatures of a `set-pq` event (verifyLog's job), does not read a log, does not know
// what a certificate or a statement looks like (the caller hands it the bytes to sign), and does not decide WHEN a signature is required (that is
// state.pq in a verified log). The upstream library is not independently audited and is plain JavaScript with no promise of constant-time
// execution; seeds and secret keys are overwritten by their callers with wipe(), which removes the copy held here and cannot remove copies the
// engine made.
(function (root, factory) {
  var node = typeof module === 'object' && module.exports;
  var api = factory(node ? require('./keo-did.js') : root.keoDid, node ? require('./keo-pqsig.js') : root.keoPqsig);
  if (node) module.exports = api; else root.keoPq = api;
})(typeof globalThis !== 'undefined' ? globalThis : this, function (kd, lib) {
  'use strict';

  var subtle = globalThis.crypto.subtle, enc = new TextEncoder(), dsa = lib.mldsa44;
  var ALG = 'ml-dsa-44';
  var PK_BYTES = 1312, SIG_BYTES = 2420, SEED_BYTES = 32, HASH_BYTES = 32;
  // Every published version stays in the log for ever (an event each, about 1.8 KB), so the number is bounded, as the mail key's is.
  var VERSIONS_MAX = 4;
  var PURPOSES = ['inception', 'set-pq', 'log-head', 'session', 'statement', 'wiki', 'release'];
  var DOMAIN = 'keo/pq/v1';

  function fail(code, msg) { var e = new Error(msg); e.name = 'PqError'; e.code = code; return e; }
  function wipe() { for (var i = 0; i < arguments.length; i++) if (arguments[i] && arguments[i].fill) arguments[i].fill(0); }
  function isObj(o) { return !!o && typeof o === 'object' && !Array.isArray(o); }
  function onlyMembers(o, names) { return Object.keys(o).length === names.length && names.every(function (n) { return Object.prototype.hasOwnProperty.call(o, n); }); }
  function isVersion(v) { return typeof v === 'number' && v % 1 === 0 && v >= 1 && v <= VERSIONS_MAX; }
  // Strict base64url: the plain alphabet, no padding, and the text must be what b64u would write for the bytes it decodes to (no stray trailing bits).
  function unb(s, length) {
    if (typeof s !== 'string' || !/^[A-Za-z0-9_-]*$/.test(s)) return null;
    var b; try { b = kd.unb64u(s); } catch (e) { return null; }
    if (kd.b64u(b) !== s || (length !== undefined && b.length !== length)) return null;
    return b;
  }
  function cat() {
    var n = 0, i; for (i = 0; i < arguments.length; i++) n += arguments[i].length;
    var out = new Uint8Array(n), o = 0; for (i = 0; i < arguments.length; i++) { out.set(arguments[i], o); o += arguments[i].length; }
    return out;
  }
  var ZERO = new Uint8Array([0]), ONE = new Uint8Array([1]);

  // ---- the keys --------------------------------------------------------------------------------------------------
  function hmac(accountSecretKey, bytes) { return subtle.sign('HMAC', accountSecretKey, bytes).then(function (s) { return new Uint8Array(s); }); }
  async function authoritySeed(accountSecretKey, version) {
    if (!isVersion(version)) throw fail('version', 'That is not a post-quantum key version.');
    return hmac(accountSecretKey, cat(enc.encode('keo/pq-authority/v' + version), ONE));
  }
  async function deviceSeed(accountSecretKey, version, deviceId) {
    if (!isVersion(version)) throw fail('version', 'That is not a post-quantum key version.');
    if (typeof deviceId !== 'string' || !/^[\x21-\x7e]{1,128}$/.test(deviceId)) throw fail('device', 'That is not a device id.');
    return hmac(accountSecretKey, cat(enc.encode('keo/pq-device/v' + version), ONE, enc.encode(deviceId)));
  }
  // { publicKey, secretKey, seed }: all plain Uint8Arrays that the CALLER overwrites with wipe() when done.
  async function pairFromSeed(seed) {
    var kp = dsa.keygen(seed);
    return { publicKey: kp.publicKey, secretKey: kp.secretKey, seed: seed };
  }
  async function authorityKeyPair(accountSecretKey, version) { return pairFromSeed(await authoritySeed(accountSecretKey, version)); }
  async function deviceKeyPair(accountSecretKey, version, deviceId) { return pairFromSeed(await deviceSeed(accountSecretKey, version, deviceId)); }

  // The commitment a log lists for a device: b64u(SHA-256(public key)).
  async function commitment(publicKey) { return kd.b64u(await kd.sha256(publicKey)); }

  // ---- signing and checking raw bytes ----------------------------------------------------------------------------
  function message(purpose, body) {
    if (PURPOSES.indexOf(purpose) < 0) throw fail('purpose', 'That is not a purpose a post-quantum signature is made for.');
    if (!(body instanceof Uint8Array)) throw fail('body', 'What is signed must be bytes.');
    return cat(enc.encode(DOMAIN), ZERO, enc.encode(purpose), ZERO, body);
  }
  function signBytes(purpose, body, secretKey) { return dsa.sign(message(purpose, body), secretKey, { context: new Uint8Array(0) }); }
  // Never throws: a wrong length, a bad key or an unknown purpose is a plain false.
  function verifyBytes(purpose, body, sig, publicKey) {
    try {
      if (!(sig instanceof Uint8Array) || sig.length !== SIG_BYTES || !(publicKey instanceof Uint8Array) || publicKey.length !== PK_BYTES) return false;
      return dsa.verify(sig, message(purpose, body), publicKey, { context: new Uint8Array(0) }) === true;
    } catch (e) { return false; }
  }

  // ---- the signature objects -------------------------------------------------------------------------------------
  // `pair` is a key pair from authorityKeyPair or deviceKeyPair and `version` the version it was made for (a pair does not know it).
  function authoritySig(purpose, body, pair, version) {
    if (!isVersion(version)) throw fail('version', 'That is not a post-quantum key version.');
    return { alg: ALG, version: version, sig: kd.b64u(signBytes(purpose, body, pair.secretKey)) };
  }
  function deviceSig(purpose, body, pair, version) {
    var o = authoritySig(purpose, body, pair, version);
    o.key = kd.b64u(pair.publicKey);
    return o;
  }
  // `expect` is { alg, version }, taken from the identity's STATE, never from the message: a message that names another algorithm or version is
  // refused. Returns null when the signature is good, otherwise a few words ("... <words>") for the caller to put in a sentence.
  function sigObjError(o, expect, withKey) {
    if (!isObj(o) || !onlyMembers(o, withKey ? ['alg', 'version', 'sig', 'key'] : ['alg', 'version', 'sig'])) return 'is not a post-quantum signature';
    if (o.alg !== ALG || !expect || expect.alg !== ALG) return 'uses a signature scheme that is not known';
    if (!isVersion(o.version) || o.version !== expect.version) return 'is made with a key version the identity does not name';
    if (!unb(o.sig, SIG_BYTES)) return 'has a signature of the wrong size';
    if (withKey && !unb(o.key, PK_BYTES)) return 'has a key of the wrong size';
    return null;
  }
  // An authority signature checked against the public key the state names. `publicKey` is bytes.
  function authoritySigError(o, purpose, body, expect, publicKey) {
    var why = sigObjError(o, expect, false);
    if (why) return why;
    return verifyBytes(purpose, body, unb(o.sig), publicKey) ? null : 'does not verify';
  }
  // A device signature: the key it carries must be the one the log's commitment names, and the signature must verify under it.
  async function deviceSigError(o, purpose, body, expect, committed) {
    var why = sigObjError(o, expect, true);
    if (why) return why;
    if (!unb(committed, HASH_BYTES)) return 'has no commitment to check its key against';
    var key = unb(o.key);
    if ((await commitment(key)) !== committed) return 'has a key the identity does not list for this device';
    return verifyBytes(purpose, body, unb(o.sig), key) ? null : 'does not verify';
  }

  // ---- what the log says: state.pq and the device commitments ----------------------------------------------------
  function stateError(pq) {
    if (!isObj(pq) || !onlyMembers(pq, ['v', 'alg', 'version', 'key'])) return 'is not a post-quantum state';
    if (pq.v !== 1) return 'is of a version that is not known';
    if (pq.alg !== ALG) return 'names a signature scheme that is not known';
    if (!isVersion(pq.version)) return 'names a bad key version';
    if (!unb(pq.key, PK_BYTES)) return 'has a key of the wrong size';
    return null;
  }
  function commitmentError(c) { return unb(c, HASH_BYTES) ? null : 'is not a commitment'; }
  // A device that joins an identity that has post-quantum keys must carry its commitment (`device.pq`). With no state.pq an extra member is ignored,
  // so an identity that never published keys stays readable exactly as before.
  function deviceEntryError(device, statePq) {
    if (!statePq) return null;
    if (!isObj(device) || device.pq === undefined) return 'has no post-quantum commitment';
    return commitmentError(device.pq) ? 'has a post-quantum commitment that is not valid' : null;
  }

  // ---- the set-pq event ------------------------------------------------------------------------------------------
  // `devices`: [ { id, publicKey } ] for every device the log lists now (the signing device derives each public key from the account secret).
  async function setPqEntry(authorityPublicKey, version, devices) {
    if (!isVersion(version)) throw fail('version', 'That is not a post-quantum key version.');
    var list = [];
    for (var i = 0; i < devices.length; i++) list.push({ id: devices[i].id, pq: await commitment(devices[i].publicKey) });
    list.sort(function (a, b) { return a.id < b.id ? -1 : a.id > b.id ? 1 : 0; });
    return { v: 1, alg: ALG, version: version, key: kd.b64u(authorityPublicKey), devices: list };
  }
  async function setPqEvent(prevEvent, entry, time) {
    var h = await kd.eventHash(prevEvent);
    return { v: 1, type: 'set-pq', seq: prevEvent.seq + 1, prev: kd.b64u(h), time: time || new Date().toISOString(), set: entry };
  }
  // The rules for the `set` of an event. ctx = { pq: state.pq before the event (or null), deviceIds: the ids of the devices the log lists now }.
  function setPqError(set, ctx) {
    if (!isObj(set) || !onlyMembers(set, ['v', 'alg', 'version', 'key', 'devices'])) return 'does not say what it sets';
    if (set.v !== 1) return 'is of a version that is not known';
    if (set.alg !== ALG) return 'names a signature scheme that is not known';
    if (!isVersion(set.version)) return 'names a bad key version';
    if (set.version !== (ctx && ctx.pq ? ctx.pq.version : 0) + 1) return 'publishes a key version that does not follow the last';
    if (!unb(set.key, PK_BYTES)) return 'has a key of the wrong size';
    if (!Array.isArray(set.devices)) return 'has no list of devices';
    var ids = [];
    for (var i = 0; i < set.devices.length; i++) {
      var d = set.devices[i];
      if (!isObj(d) || !onlyMembers(d, ['id', 'pq']) || typeof d.id !== 'string') return 'lists a device badly';
      if (commitmentError(d.pq)) return 'lists a device with a commitment that is not valid';
      if (i > 0 && !(set.devices[i - 1].id < d.id)) return 'lists its devices out of order or twice';
      ids.push(d.id);
    }
    var have = ((ctx && ctx.deviceIds) || []).slice().sort();
    if (have.length !== ids.length || have.some(function (id, j) { return id !== ids[j]; })) return 'does not list exactly the devices the identity has';
    return null;
  }
  // Fold a checked set into the state: the new state.pq and the commitments by device id.
  function applySetPq(set) {
    var commitments = {};
    set.devices.forEach(function (d) { commitments[d.id] = d.pq; });
    return { pq: { v: 1, alg: set.alg, version: set.version, key: set.key }, commitments: commitments };
  }
  // The proofs of possession. `hash` is H(e) of the event (keo-did.js eventHash). newPair is the new key's pair; prevPair the previous key's
  // pair, needed when version > 1.
  function setPqSigs(hash, newPair, version, prevPair, prevVersion) {
    var out = { pq: authoritySig('set-pq', hash, newPair, version) };
    if (version > 1) {
      if (!prevPair) throw fail('prev', 'A new version of the key needs a signature by the key before it.');
      out.prevPq = authoritySig('set-pq', hash, prevPair, prevVersion);
    }
    return out;
  }
  // `prevState` is state.pq before the event (or null). Returns null when both proofs stand.
  function setPqSigsError(event, hash, sigs, prevState) {
    var set = event && event.set;
    if (!isObj(set)) return 'does not say what it sets';
    if (!isObj(sigs)) return 'has no post-quantum proofs';
    var version = set && set.version;
    var allowed = version > 1 ? ['pq', 'prevPq', 'authority'] : ['pq', 'authority'];
    if (Object.keys(sigs).some(function (m) { return allowed.indexOf(m) < 0; })) return 'carries a post-quantum proof that does not belong';
    var why = authoritySigError(sigs.pq, 'set-pq', hash, { alg: set.alg, version: set.version }, unb(set.key));
    if (why) return 'has a proof of possession that ' + why;
    if (version > 1) {
      if (!prevState) return 'replaces a key the identity does not have';
      why = authoritySigError(sigs.prevPq, 'set-pq', hash, { alg: prevState.alg, version: prevState.version }, unb(prevState.key));
      if (why) return 'has no valid signature by the key it replaces: it ' + why;
    }
    return null;
  }

  // ---- the head attestation --------------------------------------------------------------------------------------
  function headBody(did, seq, headHash) { return cat(enc.encode(did), ZERO, enc.encode(String(seq)), ZERO, headHash); }
  function makeHead(did, seq, headHash, pair, version) {
    return { v: 1, alg: ALG, version: version, seq: seq, head: kd.b64u(headHash), sig: kd.b64u(signBytes('log-head', headBody(did, seq, headHash), pair.secretKey)) };
  }
  // ctx = { did, pq: state.pq, seq: the last event's seq, headHash: H(last event) as bytes }. Returns null when the attestation covers exactly that head.
  function headError(h, ctx) {
    if (!isObj(h) || !onlyMembers(h, ['v', 'alg', 'version', 'seq', 'head', 'sig'])) return 'is not a head attestation';
    if (h.v !== 1) return 'is of a version that is not known';
    if (h.alg !== ALG || !ctx.pq || ctx.pq.alg !== ALG) return 'uses a signature scheme that is not known';
    if (h.version !== ctx.pq.version) return 'is made with a key version the identity does not name';
    if (h.seq !== ctx.seq) return 'covers another point of the log';
    if (h.head !== kd.b64u(ctx.headHash)) return 'covers another head';
    if (!unb(h.sig, SIG_BYTES)) return 'has a signature of the wrong size';
    return verifyBytes('log-head', headBody(ctx.did, ctx.seq, ctx.headHash), unb(h.sig), unb(ctx.pq.key)) ? null : 'does not verify';
  }
  // A whole log against its identity's state. NOT part of keo-did.js verifyLog on purpose: verifyLog also runs on PREFIXES of a log, which have no
  // attestation of their own. Call this on a log that verifyLog accepted, with the `pq` state it found (null when the identity has none yet, which
  // requires nothing). Resolves to null when the log is accepted as the identity's present state, otherwise a sentence.
  async function verifyHead(log, did, pq) {
    if (!pq) return null;
    var stateWhy = stateError(pq);
    if (stateWhy) return 'The identity\'s post-quantum state ' + stateWhy + '.';
    if (!isObj(log)) return 'This log is not a log.';
    var events = Array.isArray(log.events) ? log.events : [], last = events.length ? (events[events.length - 1] || {}).event : log.inception;
    if (!isObj(last)) return 'This log has nothing to attest.';
    if (!isObj(log.pqHead)) return 'This identity requires its log to be attested with a post-quantum signature, and this one is not.';
    var why = headError(log.pqHead, { did: did, pq: pq, seq: events.length ? last.seq : 0, headHash: await kd.eventHash(last) });
    return why ? 'The post-quantum attestation of this identity\'s log ' + why + '.' : null;
  }

  // ---- the day-to-day half: certificates and device signatures ---------------------------------------------------
  function plainJwk(j) { return { kty: j.kty, crv: j.crv, x: j.x, y: j.y }; }
  // H(cert without `assertion` and `pq`), as bytes: what the certificate's post-quantum signature is over (see the header).
  function certBodyHash(cert) {
    var bare = {};
    Object.keys(cert).forEach(function (k) { if (k !== 'assertion' && k !== 'pq') bare[k] = cert[k]; });
    return kd.eventHash(bare);
  }
  // For tests and the later producing slice: the `pq` member of a certificate. Call it BEFORE the passkey signs, because the passkey signs the certificate
  // with this inside.
  async function makeCertPq(cert, pair, version) { return authoritySig('session', await certBodyHash(cert), pair, version); }
  // What an identity WITH post-quantum keys needs of a delegation, beyond the classical checks (the caller runs those first). `pqState` is the
  // state.pq of the log the delegation is judged against, null for an identity with none (which needs nothing). Resolves null when the delegation
  // stands, otherwise a clause that begins "the delegation" for the caller to put in its own sentence.
  async function certPqError(cert, pqState) {
    if (!pqState) return null;
    if (!isObj(cert)) return 'the delegation is not a delegation';
    // A delegation with `via` has no signature to add one to: the log's listing of the device is its only voucher, and the listing is exactly what a
    // forger of passkey signatures could add (the log's own head attestation keeps them out, but a voucher that nobody signs is not one to lean on)
    if (cert.via !== undefined) return 'the delegation is one that no passkey signed, which an identity with post-quantum keys does not accept';
    if (cert.pq === undefined) return 'the delegation has no post-quantum signature, and this identity requires one';
    var why = authoritySigError(cert.pq, 'session', await certBodyHash(cert), { alg: pqState.alg, version: pqState.version }, unb(pqState.key));
    return why ? 'the delegation\'s post-quantum signature ' + why : null;
  }
  // The device's own post-quantum signature over `bytes` (what the classical signature covers), for the device key `deviceJwk` the delegation names.
  // `state` is the folded state of the log it is judged against ({ pq, devices }). Null state.pq: nothing is required. Resolves null when it stands,
  // otherwise a clause that begins "the device" for the caller to put in its own sentence.
  async function devicePqError(o, purpose, bytes, state, deviceJwk) {
    if (!state || !state.pq) return null;
    if (o === undefined) return 'the device\'s post-quantum signature is missing, and this identity requires one';
    if (!isObj(deviceJwk)) return 'the device key is not a key';
    var want = kd.canonicalJson(plainJwk(deviceJwk));
    var listed = (state.devices || []).filter(function (d) { return d && isObj(d.jwk) && kd.canonicalJson(plainJwk(d.jwk)) === want; })[0];
    if (!listed) return 'the device is not listed by an identity that requires post-quantum signatures';
    var why = await deviceSigError(o, purpose, bytes, { alg: state.pq.alg, version: state.pq.version }, listed.pq);
    return why ? 'the device\'s post-quantum signature ' + why : null;
  }

  return {
    ALG: ALG, PK_BYTES: PK_BYTES, SIG_BYTES: SIG_BYTES, SEED_BYTES: SEED_BYTES, VERSIONS_MAX: VERSIONS_MAX, PURPOSES: PURPOSES,
    authoritySeed: authoritySeed, deviceSeed: deviceSeed, authorityKeyPair: authorityKeyPair, deviceKeyPair: deviceKeyPair, pairFromSeed: pairFromSeed,
    commitment: commitment, message: message, signBytes: signBytes, verifyBytes: verifyBytes,
    authoritySig: authoritySig, deviceSig: deviceSig, authoritySigError: authoritySigError, deviceSigError: deviceSigError,
    stateError: stateError, commitmentError: commitmentError, deviceEntryError: deviceEntryError,
    setPqEntry: setPqEntry, setPqEvent: setPqEvent, setPqError: setPqError, applySetPq: applySetPq, setPqSigs: setPqSigs, setPqSigsError: setPqSigsError,
    headBody: headBody, makeHead: makeHead, headError: headError, verifyHead: verifyHead,
    certBodyHash: certBodyHash, makeCertPq: makeCertPq, certPqError: certPqError, devicePqError: devicePqError,
    wipe: wipe
  };
});
