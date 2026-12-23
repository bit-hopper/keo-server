// The signed-in identity's OWN badge row (the small tags the home page shows under the name: a place, the transit lines they ride, a school, a
// library, a team), kept on THIS device, encrypted under that identity. Runs in the extension's own page; the sandboxed world reaches it only
// through the bridge ops badges.get and badges.set in shell.js, which take plain data and never see the key.
//
//   IndexedDB `keo-badges`, one object store `records`: key <DID> -> { iv, ct } (AES-GCM, the identity and a label as additional data, so a
//   record cannot be moved to another identity). The plaintext is { v: 1, badges: [ ... ], created, updated }. What is readable without the
//   session key: the identity's DID, the size of the record and the time of the last write. WHAT the badges say is inside the encryption.
//
// The rules are the ones a host applies to the same list (kinds, a cap of twenty, one place that always comes first, text cleaned and cut, a
// colour pair that reaches 4.5:1, an abbreviation of letters and digits, the four who-sees choices), so that a later sync to a host can send this
// list as it is and have it accepted. Nothing here talks to a host. The who-sees choice is KEPT and given back; nothing on this device reads it
// yet (only the owner looks at the row), it is there for the day a friend can.
//
// The whole list is written at once (`set`), checked as a whole: a list this file would not have written is REFUSED with a sentence naming the
// badge, never trimmed to fit. A record that is read back is checked again, so a damaged one is refused instead of shown.
//
// Pure logic in `create` (tested in Node with the in-memory backend, tests/keo-badges-test.js); the page's own wiring (the disk and the
// session) is at the end and runs only in the browser.
(function (root) {
  'use strict';
  var node = typeof module === 'object' && module.exports;
  var enc = new TextEncoder(), dec = new TextDecoder();

  var MAX = 20;
  var KINDS = ['place', 'transit', 'team', 'school', 'library'];
  var VISIBILITY = ['anyone', 'friends', 'orbit', 'private'];
  var ID_RE = /^[a-z0-9]{6,12}$/, HEX_RE = /^#[0-9A-Fa-f]{6}$/, DIDRE = /^did:keo:[^\s]{1,190}$/;
  var MIN_CONTRAST = 4.5;
  var LIMITS = { label: 40, agency: 24, transitLabel: 24 };

  function fail(msg) { var e = new Error(msg); e.name = 'BadgeError'; return e; }
  // The same cleaning a host applies: control characters become spaces, runs of white space collapse, the ends are trimmed, then it is cut.
  function cleanText(s, max) {
    if (typeof s !== 'string') return '';
    return s.replace(/[\u0000-\u001f\u007f]+/g, ' ').replace(/\s+/g, ' ').trim().slice(0, max);
  }
  function luminance(hex) {
    var n = parseInt(hex.slice(1), 16);
    var ch = [(n >> 16) & 255, (n >> 8) & 255, n & 255].map(function (v) {
      var c = v / 255;
      return c <= 0.03928 ? c / 12.92 : Math.pow((c + 0.055) / 1.055, 2.4);
    });
    return 0.2126 * ch[0] + 0.7152 * ch[1] + 0.0722 * ch[2];
  }
  function contrast(a, b) {
    var x = luminance(a), y = luminance(b);
    return (Math.max(x, y) + 0.05) / (Math.min(x, y) + 0.05);
  }
  function colors(raw, where) {
    var c = raw.color, t = raw.textColor;
    if (typeof c !== 'string' || !HEX_RE.test(c)) throw fail(where + ': the colour must be written as #RRGGBB.');
    if (typeof t !== 'string' || !HEX_RE.test(t)) throw fail(where + ': the text colour must be written as #RRGGBB.');
    c = c.toUpperCase(); t = t.toUpperCase();
    var ratio = contrast(c, t);
    if (ratio < MIN_CONTRAST) throw fail(where + ': the text is hard to read on that colour (' + ratio.toFixed(1) + ' to 1; at least ' + MIN_CONTRAST + ' to 1 is needed).');
    return { color: c, textColor: t };
  }
  function abbr(raw, maxLen, where) {
    var a = typeof raw === 'string' ? raw.trim().toUpperCase() : '';
    if (!new RegExp('^[A-Z0-9]{1,' + maxLen + '}$').test(a)) throw fail(where + ': the short name must be 1 to ' + maxLen + ' letters or digits.');
    return a;
  }

  // One badge, built fresh from the fields its kind keeps: any other key the caller sent is dropped, as a host does. `index` names it in a message.
  function one(raw, index) {
    var where = 'Badge ' + (index + 1);
    if (!raw || typeof raw !== 'object' || Array.isArray(raw)) throw fail(where + ' must be an object.');
    if (typeof raw.id !== 'string' || !ID_RE.test(raw.id)) throw fail(where + ' has no valid id (6 to 12 lowercase letters or digits).');
    if (KINDS.indexOf(raw.kind) < 0) throw fail(where + ' is not one of: ' + KINDS.join(', ') + '.');
    var vis = raw.visibility === undefined || raw.visibility === null ? 'anyone' : raw.visibility;
    if (VISIBILITY.indexOf(vis) < 0) throw fail(where + ': who may see it must be one of ' + VISIBILITY.join(', ') + '.');
    var out = { id: raw.id, kind: raw.kind, visibility: vis }, c;
    if (raw.kind === 'transit') {
      out.agency = cleanText(raw.agency, LIMITS.agency);
      out.label = cleanText(raw.label, LIMITS.transitLabel);
      if (!out.agency && !out.label) throw fail(where + ' (transit) needs an agency or a line.');
      c = colors(raw, where);
      out.color = c.color; out.textColor = c.textColor;
      return out;
    }
    out.label = cleanText(raw.label, LIMITS.label);
    if (!out.label) throw fail(where + ' needs a name.');
    if (raw.kind === 'team' || raw.kind === 'school') {
      if (raw.kind === 'team') out.abbr = abbr(raw.abbr, 3, where);
      c = colors(raw, where);
      out.color = c.color; out.textColor = c.textColor;
    } else if (raw.kind === 'library') {
      out.abbr = abbr(raw.abbr, 4, where);
    }
    return out;                                   // a place keeps nothing more
  }
  // The whole list: at most MAX, ids all different, at most one place, which goes first whatever order it came in; the rest keep their order.
  function clean(raw) {
    if (raw === undefined || raw === null) return [];
    if (!Array.isArray(raw)) throw fail('The badges must be a list.');
    if (raw.length > MAX) throw fail('There is room for at most ' + MAX + ' badges.');
    var seen = Object.create(null), out = [], place = null;
    raw.forEach(function (r, i) {
      var b = one(r, i);
      if (seen[b.id]) throw fail('Badge ' + (i + 1) + ' has the same id as another.');
      seen[b.id] = true;
      if (b.kind === 'place') { if (place) throw fail('There can be only one place.'); place = b; } else out.push(b);
    });
    if (place) out.unshift(place);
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

  // o: { backend, key (a CryptoKey for AES-GCM), did, now? }. Changes run one after another. The record is read for each call (it is small), so
  // nothing of it stays in memory.
  function create(o) {
    var backend = o.backend, key = o.key, did = o.did, now = o.now || function () { return new Date().toISOString(); };
    if (!backend || !key || !DIDRE.test(String(did))) throw fail('A badge store needs a backend, a key and an identity.');
    var aad = enc.encode('keo-badges\n' + did);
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
      catch (e) { throw fail('The badges could not be decrypted (wrong identity, or the record was changed).'); }
      if (!obj || obj.v !== 1 || typeof obj.created !== 'string' || typeof obj.updated !== 'string') throw fail('The badges could not be read.');
      return { badges: clean(obj.badges), created: obj.created, updated: obj.updated };
    }
    function view(r) { return { badges: r ? r.badges : [], created: r ? r.created : null, updated: r ? r.updated : null, stored: !!r }; }
    return {
      get: function () { return serial(async function () { return view(await read()); }); },
      // list: the whole list as it should now be. Resolves what get() would now answer.
      set: function (list) {
        return serial(async function () {
          var badges = clean(list);
          var cur = await read(), t = now();
          var next = { v: 1, badges: badges, created: cur ? cur.created : t, updated: t };
          await backend.put(did, await seal(next));
          return view(next);
        });
      },
      remove: function () { return serial(function () { return backend.del(did); }); }
    };
  }

  var api = { create: create, memoryBackend: memoryBackend, clean: clean, LIMITS: { max: MAX, label: LIMITS.label, agency: LIMITS.agency, transitLabel: LIMITS.transitLabel }, KINDS: KINDS, VISIBILITY: VISIBILITY };
  if (node) { module.exports = api; return; }
  root.keoBadgesStore = api;

  // ---- the page's own wiring: the disk, and whose badges they are ----------------------------------------------------------
  var DB_NAME = 'keo-badges', STORE = 'records', dbPromise = null;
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
        t.onabort = t.onerror = function () { reject(t.error || new Error('The badges could not be written.')); };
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
    if (!s) throw new Error('Sign in to keep badges.');
    return s;
  }
  function withStore(fn) {
    return Promise.resolve().then(function () {
      var s = session();
      return root.keoIdentity.current().then(function (cur) {
        if (!cur || cur.did !== s.did) throw new Error('The session changed.');
        return fn(create({ backend: diskBackend, key: s.key, did: s.did }));
      });
    });
  }
  // Serial across calls too: two calls in flight each build their own store object, so the order of writes is kept here.
  var wire = Promise.resolve();
  function inOrder(fn) { var p = wire.then(function () { return withStore(fn); }); wire = p.catch(function () {}); return p; }
  root.keoBadges = {
    get: function () { return inOrder(function (st) { return st.get(); }); },
    set: function (list) { return inOrder(function (st) { return st.set(list); }); },
    // Removes the badges of an identity from this device. Needs no key.
    purge: function (did) {
      if (typeof did !== 'string' || !did) return Promise.reject(new Error('The badge store needs an identity.'));
      return wire.catch(function () {}).then(function () { return run('readwrite', function (st) { st['delete'](did); }); });
    },
    reset: function () { /* nothing is held between calls */ }
  };
})(typeof window !== 'undefined' ? window : globalThis);
