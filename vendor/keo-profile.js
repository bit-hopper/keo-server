// The signed-in identity's OWN profile, kept on THIS device, encrypted under that identity: the name, pronouns, bio, picture, banner, links,
// signs, accounts and orbit the profile window (kernel ProfileCard) shows. Runs in the extension's own page; the sandboxed world reaches it only
// through the bridge ops profile.get and profile.set in shell.js, which take plain data and never see the key.
//
//   IndexedDB `keo-profile`, one object store `records`: key <DID> -> { iv, ct } (AES-GCM, the identity and a label as additional data, so a
//   record cannot be moved to another identity). The plaintext is { v: 1, payload: { ... }, created, updated }. What is readable without the
//   session key: the identity's DID, the size of the record and the time of the last write. WHAT the profile says is inside the encryption.
//
// The payload has the SAME fields a host keeps in a profile (displayName, pronouns, bio, avatarUrl, bannerUrl, links, sunSign, moonSign,
// risingSign, ethAddress, socialAccounts, orbit), so that a later sync to a host can send this record as it is. Nothing here talks to a host: a
// profile that was never sent anywhere is complete on its own.
//
// CHECKED FIELD BY FIELD (the world is assumed hostile: it may ask to keep anything, and a record that is read back later must be one this
// file would have written). A key that is not a profile field is REFUSED by name, never dropped: the caller finds out. Pictures are kept as
// the small image the cropper made (a data: address of a jpeg, png or webp, with a size limit), never as an address to fetch, so showing a
// profile can never reach out to a server. A link must start with http:// or https://.
//
// The name defaults to the identity's own webName until the person writes another: it is not stored then, so a rename shows through.
//
// Pure logic in `create` (tested in Node with the in-memory backend, tests/keo-profile-test.js); the page's own wiring (the disk and the
// session) is at the end and runs only in the browser.
(function (root) {
  'use strict';
  var node = typeof module === 'object' && module.exports;
  var enc = new TextEncoder(), dec = new TextDecoder();

  var SIGNS = ['Aries', 'Taurus', 'Gemini', 'Cancer', 'Leo', 'Virgo', 'Libra', 'Scorpio', 'Sagittarius', 'Capricorn', 'Aquarius', 'Pisces'];
  var MAX_NAME = 64, MAX_PRONOUNS = 40, MAX_BIO = 300, MAX_LINKS = 3, MAX_ACCOUNTS = 5, MAX_SPOTS = 3, MAX_URL = 300;
  var MAX_AVATAR = 300000, MAX_BANNER = 400000;           // characters of the data: address; the cropper's output is far smaller
  var IMAGE = /^data:image\/(?:jpeg|png|webp);base64,[A-Za-z0-9+\/]+={0,2}$/;
  var WEB = /^https?:\/\/[^\s\u0000-\u001f]+$/i, PLATFORM = /^[a-z0-9]{1,24}$/, ETH = /^0x[a-fA-F0-9]{40}$/;
  var DIDRE = /^did:keo:[^\s]{1,190}$/;

  function fail(msg) { var e = new Error(msg); e.name = 'ProfileError'; return e; }
  // Text with no control characters (a bio may have line breaks), at most `max` characters, trimmed.
  function text(v, max, what, multiline) {
    if (typeof v !== 'string') throw fail(what + ' must be text.');
    var s = v.replace(/\r\n?/g, '\n').trim();
    if (s.length > max) throw fail(what + ' is too long (at most ' + max + ' characters).');
    if (/[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f]/.test(s) || (!multiline && /\n/.test(s))) throw fail(what + ' has a character that cannot be kept.');
    return s;
  }
  function image(v, max, what) {
    if (v === null || v === '') return null;
    if (typeof v !== 'string' || v.length > max || !IMAGE.test(v)) throw fail(what + ' must be a small jpeg, png or webp picture made on this device.');
    return v;
  }
  function web(v, what) {
    var s = text(v, MAX_URL, what);
    if (!WEB.test(s)) throw fail(what + ' must start with http:// or https://.');
    return s;
  }
  function list(v, max, what) {
    if (!Array.isArray(v)) throw fail(what + ' must be a list.');
    if (v.length > max) throw fail(what + ' has too many entries (at most ' + max + ').');
    return v;
  }
  function plainObject(v, what) {
    if (!v || typeof v !== 'object' || Array.isArray(v)) throw fail(what + ' must be an object.');
    return v;
  }

  // One checker per field: it returns the value to keep, or throws.
  var FIELDS = {
    // The window sends the identity's own DID when the name box is empty (it has no other name to fall back on): that means "no name written",
    // and must be told before the length is checked, because a DID is longer than a name may be.
    displayName: function (v, did) { if (typeof v === 'string' && v.trim() === did) return ''; return text(v, MAX_NAME, 'The name'); },
    pronouns: function (v) { return text(v, MAX_PRONOUNS, 'The pronouns'); },
    bio: function (v) { return text(v, MAX_BIO, 'The bio', true); },
    avatarUrl: function (v) { return image(v, MAX_AVATAR, 'The picture'); },
    bannerUrl: function (v) { return image(v, MAX_BANNER, 'The banner'); },
    links: function (v) {
      return list(v, MAX_LINKS, 'The links').map(function (l) {
        plainObject(l, 'A link');
        var url = web(l.url, 'A link');
        return { label: l.label == null || l.label === '' ? url.replace(/^https?:\/\/(www\.)?/i, '').replace(/\/$/, '').slice(0, 80) : text(l.label, 80, 'A link\'s label'), url: url };
      });
    },
    sunSign: function (v) { return sign(v, 'The sun sign'); },
    moonSign: function (v) { return sign(v, 'The moon sign'); },
    risingSign: function (v) { return sign(v, 'The rising sign'); },
    ethAddress: function (v) {
      var s = text(v, 42, 'The wallet address');
      if (s && !ETH.test(s)) throw fail('The wallet address must be 0x followed by 40 hex digits, or empty.');
      return s;
    },
    socialAccounts: function (v) {
      return list(v, MAX_ACCOUNTS, 'The accounts').map(function (a) {
        plainObject(a, 'An account');
        if (typeof a.platform !== 'string' || !PLATFORM.test(a.platform)) throw fail('An account names a platform that is not valid.');
        return { platform: a.platform, url: web(a.url, 'An account\'s address') };
      });
    },
    orbit: function (v) {
      plainObject(v, 'The orbit');
      var st = v.status == null ? null : plainObject(v.status, 'The orbit status');
      if (st) st = { label: text(st.label, 24, 'The status'), emoji: st.emoji == null ? '' : text(st.emoji, 8, 'The status\' mark') };
      var spots = list(v.spotlights == null ? [] : v.spotlights, MAX_SPOTS, 'The spotlights').map(function (s) {
        plainObject(s, 'A spotlight');
        var h = text(s.handle, 64, 'A spotlight\'s name').replace(/^@+/, '');
        return { label: text(s.label, 10, 'A spotlight\'s label'), handle: h };
      }).filter(function (s) { return s.label && s.handle; });
      return { status: st && st.label ? st : null, spotlights: spots };
    }
  };
  function sign(v, what) {
    if (v === '' || v === null) return '';
    if (typeof v !== 'string' || SIGNS.indexOf(v) < 0) throw fail(what + ' is not one of the twelve signs.');
    return v;
  }
  function empty() {
    return { displayName: '', pronouns: '', bio: '', avatarUrl: null, bannerUrl: null, links: [], sunSign: '', moonSign: '', risingSign: '', ethAddress: '', socialAccounts: [], orbit: { status: null, spotlights: [] } };
  }
  // WHO MAY SEE a field: one choice per profile field, the same four the badges use. Kept beside the payload, never inside it, so the payload
  // stays exactly what a host keeps. A field with no choice is PRIVATE: an upgrade, a new field and a record from before this existed all publish
  // nothing. Only the choices that are not private are stored (the stored form is then one form), and `view` gives every field its choice.
  // Nothing on this device reads a choice but the manifest (shell/keo-manifest.js, which takes it as `{ payload key: choice }`); `friends` and
  // `orbit` are kept and given back like the badges' and are not yet shown to anyone.
  var VISIBILITY = ['anyone', 'friends', 'orbit', 'private'];
  function cleanVisibility(v) {
    plainObject(v, 'The who-sees settings');
    var out = {};
    Object.keys(v).forEach(function (k) {
      if (!Object.prototype.hasOwnProperty.call(FIELDS, k)) throw fail('There is no profile field called "' + String(k).slice(0, 40) + '" to choose who sees.');
      if (typeof v[k] !== 'string' || VISIBILITY.indexOf(v[k]) < 0) throw fail('Who may see a field must be one of ' + VISIBILITY.join(', ') + '.');
      out[k] = v[k];
    });
    return out;
  }
  // The choices as they are kept: no 'private' entries (that is what no entry means).
  function sparse(v) {
    var out = {};
    Object.keys(v).forEach(function (k) { if (v[k] !== 'private') out[k] = v[k]; });
    return out;
  }
  function allVisibility(kept) {
    var out = {};
    Object.keys(FIELDS).forEach(function (k) { out[k] = Object.prototype.hasOwnProperty.call(kept || {}, k) ? kept[k] : 'private'; });
    return out;
  }
  // The fields a partial payload names, checked. `updatedAt` and other bookkeeping are the store's own and are ignored when a caller sends back
  // a payload it was given; any other unknown key is refused.
  var BOOKKEEPING = { updatedAt: 1 };
  function clean(partial, did) {
    plainObject(partial, 'A profile');
    var out = {};
    Object.keys(partial).forEach(function (k) {
      if (Object.prototype.hasOwnProperty.call(BOOKKEEPING, k)) return;       // not BOOKKEEPING[k]: "constructor" and "__proto__" are found on every object
      if (!Object.prototype.hasOwnProperty.call(FIELDS, k)) throw fail('"' + k + '" is not something a profile keeps on this device.');
      out[k] = FIELDS[k](partial[k], did);
    });
    var pics = (out.avatarUrl ? out.avatarUrl.length : 0) + (out.bannerUrl ? out.bannerUrl.length : 0);
    if (pics > MAX_AVATAR + MAX_BANNER) throw fail('The pictures are too big together.');
    return out;
  }

  function memoryBackend() {
    var m = {};
    return {
      get: function (k) { return Promise.resolve(m[k]); },
      put: function (k, rec) { m[k] = { iv: rec.iv, ct: rec.ct }; return Promise.resolve(); },
      del: function (k) { delete m[k]; return Promise.resolve(); },
      all: function () { return m; }
    };
  }

  // o: { backend, key (a CryptoKey for AES-GCM), did, now? }. Changes run one after another, so two cannot start from the same record and
  // lose one. The record is read for each call (it is small), so nothing of it stays in memory.
  function create(o) {
    var backend = o.backend, key = o.key, did = o.did, now = o.now || function () { return new Date().toISOString(); };
    if (!backend || !key || !DIDRE.test(String(did))) throw fail('A profile store needs a backend, a key and an identity.');
    var aad = enc.encode('keo-profile\n' + did);
    var chain = Promise.resolve();
    function serial(fn) { var p = chain.then(fn); chain = p.catch(function () {}); return p; }

    async function seal(obj) {
      var iv = crypto.getRandomValues(new Uint8Array(12));
      var ct = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv: iv, additionalData: aad }, key, enc.encode(JSON.stringify(obj))));
      return { iv: iv, ct: ct };
    }
    async function read() {
      var rec = await backend.get(did);
      if (!rec) return null;
      var obj;
      try { obj = JSON.parse(dec.decode(await crypto.subtle.decrypt({ name: 'AES-GCM', iv: rec.iv, additionalData: aad }, key, rec.ct))); }
      catch (e) { throw fail('The profile could not be decrypted (wrong identity, or the record was changed).'); }
      // Read back through the same checks: a record that this file would not have written is refused, not shown.
      if (!obj || obj.v !== 1 || typeof obj.created !== 'string' || typeof obj.updated !== 'string') throw fail('The profile could not be read.');
      // A record from before who-sees existed has none: every field is private. One that has a choice this file would not have written is refused.
      var vis = obj.visibility === undefined ? {} : sparse(cleanVisibility(obj.visibility));
      return { payload: Object.assign(empty(), clean(obj.payload || {}, did)), visibility: vis, created: obj.created, updated: obj.updated };
    }
    // What the world is given: the payload with the name filled in from the webName when none was written.
    function view(r, label) {
      var p = Object.assign(empty(), r ? r.payload : {});
      var defaulted = !p.displayName;
      if (defaulted) p.displayName = String(label == null ? '' : label).slice(0, MAX_NAME);
      return { payload: p, visibility: allVisibility(r ? r.visibility : null), created: r ? r.created : null, updated: r ? r.updated : null, stored: !!r, nameFromWebName: defaulted };
    }
    return {
      get: function (label) { return serial(async function () { return view(await read(), label); }); },
      // partial: the fields to change (any subset of the profile fields). Resolves what get() would now answer.
      // who: the choices to change, { field: 'anyone' | 'friends' | 'orbit' | 'private' } (any subset; the others stay). Checked before anything is
      // written, so a refused choice leaves the fields unsaved too.
      set: function (partial, label, who) {
        return serial(async function () {
          var changes = clean(partial, did);
          var whoChanges = who === undefined || who === null ? {} : cleanVisibility(who);
          // The window sends the name it was showing, which is the webName until one is written: saving that unchanged must not turn the
          // webName into a written name (a later rename would then not show). A name equal to the webName is kept as "none written".
          if (typeof changes.displayName === 'string' && label != null && changes.displayName === String(label).trim().slice(0, MAX_NAME)) changes.displayName = '';
          var cur = await read();
          var t = now();
          var next = { v: 1, payload: Object.assign(empty(), cur ? cur.payload : {}, changes), visibility: sparse(Object.assign({}, cur ? cur.visibility : {}, whoChanges)), created: cur ? cur.created : t, updated: t };
          await backend.put(did, await seal(next));
          return view(next, label);
        });
      },
      remove: function () { return serial(function () { return backend.del(did); }); }
    };
  }

  var api = { create: create, memoryBackend: memoryBackend, FIELDS: Object.keys(FIELDS), VISIBILITY: VISIBILITY, LIMITS: { name: MAX_NAME, pronouns: MAX_PRONOUNS, bio: MAX_BIO, links: MAX_LINKS, accounts: MAX_ACCOUNTS, spotlights: MAX_SPOTS, url: MAX_URL, avatar: MAX_AVATAR, banner: MAX_BANNER } };
  if (node) { module.exports = api; return; }
  root.keoProfileStore = api;

  // ---- the page's own wiring: the disk, and whose profile it is --------------------------------------------------------------
  var DB_NAME = 'keo-profile', STORE = 'records', dbPromise = null;
  function openDb() {
    if (dbPromise) return dbPromise;
    var p = new Promise(function (resolve, reject) {
      var q = indexedDB.open(DB_NAME, 1);
      q.onupgradeneeded = function () { q.result.createObjectStore(STORE); };
      q.onsuccess = function () {
        var db = q.result;
        db.onversionchange = function () { db.close(); if (dbPromise === p) dbPromise = null; };
        db.onclose = function () { if (dbPromise === p) dbPromise = null; };
        resolve(db);
      };
      q.onerror = function () { reject(q.error); };
    });
    dbPromise = p;
    p.catch(function () { if (dbPromise === p) dbPromise = null; });
    return p;
  }
  function run(mode, fn) {
    return openDb().then(function (db) {
      return new Promise(function (resolve, reject) {
        var t = db.transaction(STORE, mode), out;
        try { out = fn(t.objectStore(STORE)); } catch (e) { try { t.abort(); } catch (e2) { /* already over */ } return reject(e); }
        t.oncomplete = function () { resolve(typeof out === 'function' ? out() : out); };
        t.onabort = t.onerror = function () { reject(t.error || new Error('The profile could not be written.')); };
      });
    });
  }
  var diskBackend = {
    get: function (k) { return run('readonly', function (st) { var r = st.get(k); return function () { return r.result; }; }); },
    put: function (k, rec) { return run('readwrite', function (st) { st.put({ iv: rec.iv, ct: rec.ct }, k); }); },
    del: function (k) { return run('readwrite', function (st) { st['delete'](k); }); }
  };
  // The store of the signed-in identity, made for each call: it holds nothing between calls, so a session that ended leaves nothing behind.
  function session() {
    var s = root.keoIdentity && root.keoIdentity.sessionWorldKey();
    if (!s) throw new Error('Sign in to keep a profile.');
    return s;
  }
  function withStore(fn) {
    return Promise.resolve().then(function () {
      var s = session();
      return root.keoIdentity.current().then(function (cur) {
        if (!cur || cur.did !== s.did) throw new Error('The session changed.');
        return fn(create({ backend: diskBackend, key: s.key, did: s.did }), cur.label, s.did);
      });
    });
  }
  // When this identity was made on this device (what the window's "Joined" line says). Read from the identity list, never from the profile:
  // a profile that was never saved still has one. Null if it cannot be read.
  function joined(did) {
    return root.keoIdentity.list().then(function (all) {
      var rec = (all || []).filter(function (x) { return x.did === did; })[0];
      return rec && typeof rec.createdAt === 'string' ? rec.createdAt : null;
    }, function () { return null; });
  }
  function withJoined(r, did) { return joined(did).then(function (j) { r.joined = j; return r; }); }
  // Serial across calls too: two calls in flight each build their own store object, so the order of writes is kept here.
  var wire = Promise.resolve();
  function inOrder(fn) { var p = wire.then(function () { return withStore(fn); }); wire = p.catch(function () {}); return p; }
  root.keoProfile = {
    get: function () { return inOrder(function (st, label, did) { return st.get(label).then(function (r) { return withJoined(r, did); }); }); },
    set: function (partial, who) { return inOrder(function (st, label, did) { return st.set(partial, label, who).then(function (r) { return withJoined(r, did); }); }); },
    // Removes the profile of an identity from this device. Needs no key.
    purge: function (did) {
      if (typeof did !== 'string' || !did) return Promise.reject(new Error('The profile store needs an identity.'));
      return wire.catch(function () {}).then(function () { return run('readwrite', function (st) { st['delete'](did); }); });
    },
    reset: function () { /* nothing is held between calls */ }
  };
})(typeof window !== 'undefined' ? window : globalThis);
