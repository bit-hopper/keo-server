// The MANIFEST of what a person chose to publish to a host: the one object a signed statement will carry when a person puts a PUBLIC copy of parts
// of their homestar on a host that holds their name. This file is only the FORMAT and its rules: it builds a manifest from what the shell keeps
// on this device, checks one a host or a mirror received, and names the large pieces by their hash. It signs nothing, sends nothing, reads no
// disk and no session; nothing in the build or the start page loads it yet. Pure logic, tested in Node (tests/keo-manifest-test.js).
//
// WHAT IS IN A MANIFEST (the first slice): the profile's text fields, the orbit, the picture, the banner, the badges and the home theme. Each is an
// ITEM, and an item is in the manifest only if its who-sees is exactly "anyone". A friends-only or orbit-only item is NOT published (it needs sealing
// per person, a later piece), and anything that is missing, empty or unknown is left out too: the rule fails closed. Existing profile fields have no
// who-sees setting yet, which reads as "private", so an upgrade publishes nothing. Friends, chats, library files, settings, keys, the account
// secret, constellation data and backups have no item kind at all, so they cannot be named here.
//
//   { v: 1, did, seq, time, items: [ item, ... ] }
//   an inline item   { kind: 'field' | 'orbit' | 'badge' | 'theme', id, value }
//   a piece item     { kind: 'picture' | 'banner', id, mime, size, hash }     (the bytes travel apart, named by their SHA-256, in hex)
//
//   field    id is the profile field's own name (displayName, pronouns, bio, links, sunSign, moonSign, risingSign, ethAddress, socialAccounts)
//   orbit    id 'orbit', value { status, spotlights }
//   badge    id is the badge's own id, value the badge without its id and who-sees (a badge's `kind` is its own: place, transit, team, school, library)
//   theme    id 'home', value the theme's name
//   picture, banner   id the same word; the bytes are the decoded jpeg, png or webp the cropper made, not the data: address
//
// ONE FORM. A manifest has exactly one byte form: keys sorted, no spaces, items in a fixed order (kinds in the order above, fields in the profile's
// order, badges as the badge row keeps them with the place first), every text already trimmed. `check` refuses anything else, so two readers
// holding the same bytes agree, and a sequence number that repeats with other bytes can be told from a copy (`compare`).
//
// SEQUENCE. `seq` is a whole number, 1 for the first manifest, one more each time. It is inside what is signed. A host may still serve an old copy
// (nobody can prevent that), but a reader holding a newer one can see it is old. There is NO sequence number per item: a piece's hash already says
// whether it changed, and an inline item is cheap to resend.
//
// WHO CHECKS WHAT. The caps are the ones the profile store (keo-profile.js) and the badge store (keo-badges.js) keep, taken from those files, not
// copied. The field rules are a copy of the profile store's, made because a manifest received from elsewhere has to be judged with no store at
// hand; tests/keo-manifest-test.js runs the same values through both and fails if they ever disagree. It is stricter than the profile store in three
// places, each on purpose: a lone surrogate half is refused (it cannot be written as UTF-8 text), a picture's base64 must be a whole number of
// groups of four, and a picture's bytes must begin like the kind of picture they say they are.
//
// What this file must NOT be used for: it does not say who may sign a manifest, which host it is for, or that its pieces were uploaded; those are the
// statement's (purpose and audience, keo-hostclient.js) and the host's. A manifest that `check` accepts is well formed, not true and not signed.
(function (root) {
  'use strict';
  var node = typeof module === 'object' && module.exports;
  var enc = new TextEncoder(), dec = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true });

  var VERSION = 1;
  // The statement's purpose when a manifest is sent (a signed statement is bound to one purpose, so it cannot be replayed as another act).
  var PURPOSE = 'keo-publish-manifest';
  var VISIBILITY = ['anyone', 'friends', 'orbit', 'private'];
  var FIELD_ORDER = ['displayName', 'pronouns', 'bio', 'links', 'sunSign', 'moonSign', 'risingSign', 'ethAddress', 'socialAccounts'];
  var KIND_ORDER = ['field', 'orbit', 'picture', 'banner', 'badge', 'theme'];
  var SINGLE = { orbit: 'orbit', picture: 'picture', banner: 'banner', theme: 'home' };
  // The profile's own names for what a who-sees setting is kept against.
  var PAYLOAD_KEYS = FIELD_ORDER.concat(['avatarUrl', 'bannerUrl', 'orbit']);
  var MAX_SEQ = 2147483647;
  var MAX_MANIFEST_BYTES = 64 * 1024;
  var IMAGES = ['image/jpeg', 'image/png', 'image/webp'];
  var IMAGE = /^data:(image\/(?:jpeg|png|webp));base64,([A-Za-z0-9+\/]+={0,2})$/;
  var SIGNS = ['Aries', 'Taurus', 'Gemini', 'Cancer', 'Leo', 'Virgo', 'Libra', 'Scorpio', 'Sagittarius', 'Capricorn', 'Aquarius', 'Pisces'];
  var WEB = /^https?:\/\/[^\s\u0000-\u001f]+$/i, PLATFORM = /^[a-z0-9]{1,24}$/, ETH = /^0x[a-fA-F0-9]{40}$/;
  // The home theme's name, as keo-worlds.js keeps it (PREF_KEYS.homeTheme; the test reads that file to see the two have not drifted).
  var THEME = /^[A-Za-z0-9 _-]{1,64}$/;
  var DIDRE = /^did:keo:[^\s]{1,190}$/, HEX64 = /^[0-9a-f]{64}$/, TIME = /^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}Z$/;

  function fail(msg) { var e = new Error(msg); e.name = 'ManifestError'; return e; }
  function hasOwn(o, k) { return Object.prototype.hasOwnProperty.call(o, k); }
  function shown(k) { return String(k).slice(0, 40); }

  // The other files this one stands on. Looked up when first used, not when this file loads (in the page they are separate scripts), and kept once
  // found: a lookup by `require` is not free, and every cap and every check asks for them.
  var found = {};
  function profileLimits() {
    if (!found.profile) {
      var l = node ? require('./keo-profile.js') : root.keoProfileStore;
      if (!l || !l.LIMITS) throw fail('The profile rules are not loaded.');
      found.profile = l.LIMITS;
    }
    return found.profile;
  }
  function badgesLib() {
    if (!found.badges) {
      var l = node ? require('./keo-badges.js') : root.keoBadgesStore;
      if (!l || typeof l.clean !== 'function' || !l.LIMITS) throw fail('The badge rules are not loaded.');
      found.badges = l;
    }
    return found.badges;
  }
  function sha() {
    if (!found.sha) {
      var l = node ? require('./keo-sha256.js') : root.keoSha256;
      if (!l || typeof l.hash !== 'function') throw fail('SHA-256 is not loaded.');
      found.sha = l;
    }
    return found.sha;
  }
  function hex(u8) { return Array.prototype.map.call(u8, function (b) { return (b < 16 ? '0' : '') + b.toString(16); }).join(''); }
  function hashOf(bytes) { return hex(sha().hash(bytes)); }
  function isBytes(v) { return Object.prototype.toString.call(v) === '[object Uint8Array]'; }

  function limits() {
    var P = profileLimits(), B = badgesLib().LIMITS;
    return {
      manifestBytes: MAX_MANIFEST_BYTES,
      items: FIELD_ORDER.length + 1 + 2 + B.max + 1,            // the fields, the orbit, the picture and the banner, the badges, the theme
      pictureBytes: Math.floor(P.avatar * 3 / 4),               // the profile caps the data: address in characters; base64 is 4 characters to 3 bytes
      bannerBytes: Math.floor(P.banner * 3 / 4),
      seq: MAX_SEQ
    };
  }

  // ---- the one byte form ------------------------------------------------------------------------------------------------------
  // The same text keo-did.js canonicalJson writes for these values (keys sorted, no spaces; a test compares them), so a statement that embeds a
  // manifest and one that names it by hash both sign the same bytes whichever way this is read. Stricter: only text, whole numbers, true, false,
  // null, lists and plain objects are written, and a value that is not one of them is refused instead of being written as something else.
  function canon(v) {
    if (v === null) return 'null';
    var t = typeof v;
    if (t === 'string') return JSON.stringify(v);
    if (t === 'boolean') return v ? 'true' : 'false';
    if (t === 'number') { if (!Number.isSafeInteger(v)) throw fail('A manifest holds whole numbers only.'); return String(v); }
    if (Array.isArray(v)) return '[' + v.map(canon).join(',') + ']';
    if (t === 'object') {
      var proto = Object.getPrototypeOf(v);
      if (proto !== Object.prototype && proto !== null) throw fail('A manifest holds plain objects only.');
      return '{' + Object.keys(v).sort().map(function (k) {
        if (v[k] === undefined) throw fail('A manifest cannot hold an undefined value.');
        return JSON.stringify(k) + ':' + canon(v[k]);
      }).join(',') + '}';
    }
    throw fail('A manifest cannot hold a ' + t + '.');
  }

  // ---- one value at a time ----------------------------------------------------------------------------------------------------
  function wellFormed(s) {
    for (var i = 0; i < s.length; i++) {
      var c = s.charCodeAt(i);
      if (c >= 0xd800 && c <= 0xdbff) { var n = s.charCodeAt(i + 1); if (n >= 0xdc00 && n <= 0xdfff) { i++; continue; } return false; }
      if (c >= 0xdc00 && c <= 0xdfff) return false;
    }
    return true;
  }
  // The profile store's text rule: no control characters (a bio may have line breaks), at most `max` characters, trimmed; and well formed.
  function text(v, max, what, multiline) {
    if (typeof v !== 'string') throw fail(what + ' must be text.');
    var s = v.replace(/\r\n?/g, '\n').trim();
    if (s.length > max) throw fail(what + ' is too long (at most ' + max + ' characters).');
    if (/[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f]/.test(s) || (!multiline && /\n/.test(s)) || !wellFormed(s)) throw fail(what + ' has a character that cannot be kept.');
    return s;
  }
  function web(v, what) {
    var s = text(v, profileLimits().url, what);
    if (!WEB.test(s)) throw fail(what + ' must start with http:// or https://.');
    return s;
  }
  function list(v, max, what) {
    if (!Array.isArray(v)) throw fail(what + ' must be a list.');
    if (v.length > max) throw fail(what + ' has too many entries (at most ' + max + ').');
    return v;
  }
  function plain(v, what) {
    if (!v || typeof v !== 'object' || Array.isArray(v)) throw fail(what + ' must be an object.');
    return v;
  }
  function sign(v, what) {
    if (v === '') return '';
    if (typeof v !== 'string' || SIGNS.indexOf(v) < 0) throw fail(what + ' is not one of the twelve signs.');
    return v;
  }

  // One checker per profile field: it returns the value as a manifest writes it ('' or [] when there is nothing), or throws.
  var FIELD = {
    displayName: function (v) { return text(v, profileLimits().name, 'The name'); },
    pronouns: function (v) { return text(v, profileLimits().pronouns, 'The pronouns'); },
    bio: function (v) { return text(v, profileLimits().bio, 'The bio', true); },
    links: function (v) {
      return list(v, profileLimits().links, 'The links').map(function (l) {
        plain(l, 'A link');
        return { label: text(l.label, 80, 'A link\'s label'), url: web(l.url, 'A link') };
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
      return list(v, profileLimits().accounts, 'The accounts').map(function (a) {
        plain(a, 'An account');
        if (typeof a.platform !== 'string' || !PLATFORM.test(a.platform)) throw fail('An account names a platform that is not valid.');
        return { platform: a.platform, url: web(a.url, 'An account\'s address') };
      });
    }
  };
  function orbit(v) {
    plain(v, 'The orbit');
    var st = v.status == null ? null : plain(v.status, 'The orbit status');
    if (st) st = { label: text(st.label, 24, 'The status'), emoji: st.emoji == null ? '' : text(st.emoji, 8, 'The status\' mark') };
    var spots = list(v.spotlights == null ? [] : v.spotlights, profileLimits().spotlights, 'The spotlights').map(function (s) {
      plain(s, 'A spotlight');
      return { label: text(s.label, 10, 'A spotlight\'s label'), handle: text(s.handle, 64, 'A spotlight\'s name').replace(/^@+/, '') };
    }).filter(function (s) { return s.label && s.handle; });
    return { status: st && st.label ? st : null, spotlights: spots };
  }
  function theme(v) {
    if (typeof v !== 'string' || !THEME.test(v)) throw fail('The theme\'s name must be 1 to 64 letters, digits, spaces, dashes or underscores.');
    return v;
  }
  // The badge store's own judgement of a list, its refusals told as this file's.
  function cleanRow(list) {
    try { return badgesLib().clean(list); } catch (e) { if (e && e.name === 'BadgeError') throw fail(e.message); throw e; }
  }
  // A badge's value (without its id and who-sees) as the badge store would keep it, by the badge store's own checker.
  function badgeValue(id, v) {
    plain(v, 'A badge');
    if (hasOwn(v, 'id') || hasOwn(v, 'visibility')) throw fail('A badge\'s id and who-sees are not part of its value.');
    var b = cleanRow([Object.assign({}, v, { id: id, visibility: 'anyone' })])[0], out = {};
    Object.keys(b).forEach(function (k) { if (k !== 'id' && k !== 'visibility') out[k] = b[k]; });
    return out;
  }
  function isEmpty(v) {
    if (typeof v === 'string') return v === '';
    if (Array.isArray(v)) return v.length === 0;
    return !!v && typeof v === 'object' && v.status === null && Array.isArray(v.spotlights) && v.spotlights.length === 0;   // an orbit with nothing in it
  }
  // The value of an inline item as a manifest writes it.
  function inlineValue(kind, id, v) {
    if (kind === 'field') return FIELD[id](v);
    if (kind === 'orbit') return orbit(v);
    if (kind === 'theme') return theme(v);
    return badgeValue(id, v);
  }

  // ---- pictures: a data: address on this device, bytes in a manifest -------------------------------------------------------------
  var B64 = (function () { var m = {}, a = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/'; for (var i = 0; i < 64; i++) m[a.charAt(i)] = i; return m; })();
  function base64(s) {
    if (s.length % 4 !== 0) return null;
    var pad = s.charAt(s.length - 1) === '=' ? (s.charAt(s.length - 2) === '=' ? 2 : 1) : 0;
    var out = new Uint8Array(s.length / 4 * 3 - pad), o = 0;
    for (var i = 0; i < s.length; i += 4) {
      var n = 0;
      for (var j = 0; j < 4; j++) n = (n << 6) | (B64[s.charAt(i + j)] || 0);
      if (o < out.length) out[o++] = (n >> 16) & 255;
      if (o < out.length) out[o++] = (n >> 8) & 255;
      if (o < out.length) out[o++] = n & 255;
    }
    return out;
  }
  // Whether the bytes begin like the picture they are said to be. This is not a decoder: a picture that begins right may still be damaged inside.
  function looksLike(mime, b) {
    if (mime === 'image/jpeg') return b.length >= 3 && b[0] === 0xff && b[1] === 0xd8 && b[2] === 0xff;
    if (mime === 'image/png') return b.length >= 8 && [0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a].every(function (x, i) { return b[i] === x; });
    if (mime === 'image/webp') return b.length >= 12 && b[0] === 0x52 && b[1] === 0x49 && b[2] === 0x46 && b[3] === 0x46 && b[8] === 0x57 && b[9] === 0x45 && b[10] === 0x42 && b[11] === 0x50;
    return false;
  }
  var PIECE_NAME = { picture: 'The picture', banner: 'The banner' };
  function pieceMax(kind) { var l = limits(); return kind === 'picture' ? l.pictureBytes : l.bannerBytes; }
  function pieceOf(kind, dataUrl) {
    var what = PIECE_NAME[kind], P = profileLimits(), maxChars = kind === 'picture' ? P.avatar : P.banner;
    if (typeof dataUrl !== 'string' || dataUrl.length > maxChars) throw fail(what + ' must be a small jpeg, png or webp picture made on this device.');
    var m = IMAGE.exec(dataUrl);
    if (!m) throw fail(what + ' must be a small jpeg, png or webp picture made on this device.');
    var bytes = base64(m[2]);
    if (!bytes) throw fail(what + ' is not written as whole groups of base64 and cannot be published.');
    if (!looksLike(m[1], bytes)) throw fail(what + ' does not begin like a ' + m[1].slice(6) + ' picture, so it cannot be published as one.');
    return { mime: m[1], bytes: bytes };
  }
  // Is `bytes` the piece `item` names: its size, its hash, and how it begins.
  function verifyPiece(item, bytes) {
    var it = cleanItem(item, 0, 'The piece');
    if (it.kind !== 'picture' && it.kind !== 'banner') throw fail('That item has no separate bytes.');
    if (!isBytes(bytes)) throw fail('A piece must be bytes.');
    if (bytes.length !== it.size) throw fail(PIECE_NAME[it.kind] + ' is ' + bytes.length + ' bytes, not the ' + it.size + ' the manifest names.');
    if (hashOf(bytes) !== it.hash) throw fail(PIECE_NAME[it.kind] + ' is not the one the manifest names (its hash differs).');
    if (!looksLike(it.mime, bytes)) throw fail(PIECE_NAME[it.kind] + ' does not begin like a ' + it.mime.slice(6) + ' picture.');
    return true;
  }

  // ---- items ---------------------------------------------------------------------------------------------------------------------
  function exactKeys(o, keys, where) {
    Object.keys(o).forEach(function (k) { if (keys.indexOf(k) < 0) throw fail(where + ' has "' + shown(k) + '", which a manifest does not keep there.'); });
    keys.forEach(function (k) { if (!hasOwn(o, k)) throw fail(where + ' is missing "' + k + '".'); });
  }
  // One item as a manifest writes it, built fresh from the keys its kind has; throws a sentence naming it.
  function cleanItem(raw, i, label) {
    var where = (label || 'Item') + (label ? '' : ' ' + (i + 1));
    plain(raw, where);
    if (typeof raw.kind !== 'string' || KIND_ORDER.indexOf(raw.kind) < 0) throw fail(where + ' is not one of: ' + KIND_ORDER.join(', ') + '.');
    var kind = raw.kind;
    try {
      if (kind === 'picture' || kind === 'banner') {
        exactKeys(raw, ['kind', 'id', 'mime', 'size', 'hash'], where);
        if (raw.id !== SINGLE[kind]) throw fail('its id must be "' + SINGLE[kind] + '".');
        if (IMAGES.indexOf(raw.mime) < 0) throw fail('its kind of picture must be one of ' + IMAGES.join(', ') + '.');
        if (!Number.isSafeInteger(raw.size) || raw.size < 1 || raw.size > pieceMax(kind)) throw fail('its size must be a whole number of bytes from 1 to ' + pieceMax(kind) + '.');
        if (typeof raw.hash !== 'string' || !HEX64.test(raw.hash)) throw fail('its hash must be 64 lowercase hex digits.');
        return { kind: kind, id: raw.id, mime: raw.mime, size: raw.size, hash: raw.hash };
      }
      exactKeys(raw, ['kind', 'id', 'value'], where);
      if (typeof raw.id !== 'string') throw fail('its id must be text.');
      if (kind === 'field') { if (FIELD_ORDER.indexOf(raw.id) < 0) throw fail('"' + shown(raw.id) + '" is not a profile field a manifest keeps.'); }
      else if (kind !== 'badge' && raw.id !== SINGLE[kind]) throw fail('its id must be "' + SINGLE[kind] + '".');
      var value = inlineValue(kind, raw.id, raw.value);
      if (kind !== 'badge' && kind !== 'theme' && isEmpty(value)) throw fail('it has nothing in it (an empty item is left out, not written).');
      return { kind: kind, id: raw.id, value: value };
    } catch (e) {
      if (e && e.name === 'ManifestError' && e.message.indexOf(where) !== 0) e.message = where + ': ' + e.message;
      throw e;
    }
  }
  function rank(it) { return KIND_ORDER.indexOf(it.kind) * 100 + (it.kind === 'field' ? FIELD_ORDER.indexOf(it.id) : 0); }
  // The fixed order of items; badges, which share a rank, keep the order they came in.
  function ordered(items) {
    return items.map(function (it, i) { return { it: it, i: i, r: rank(it) }; })
      .sort(function (a, b) { return a.r - b.r || a.i - b.i; })
      .map(function (x) { return x.it; });
  }

  // ---- the whole manifest -------------------------------------------------------------------------------------------------------
  function seqOf(n) {
    if (!Number.isSafeInteger(n) || n < 1 || n > MAX_SEQ) throw fail('The sequence number must be a whole number from 1 to ' + MAX_SEQ + '.');
    return n;
  }
  // Judges a manifest (an object, as JSON.parse gives it): returns the manifest as it is written, a fresh object, or throws a sentence. Nothing in
  // the answer is the caller's object, so changing the answer later changes nothing the caller holds.
  function check(m) {
    plain(m, 'A manifest');
    exactKeys(m, ['v', 'did', 'seq', 'time', 'items'], 'The manifest');
    if (m.v !== VERSION) throw fail('This is not a manifest of a version this device reads (it reads version ' + VERSION + ').');
    if (typeof m.did !== 'string' || !DIDRE.test(m.did)) throw fail('The manifest does not name an identity.');
    seqOf(m.seq);
    if (typeof m.time !== 'string' || !TIME.test(m.time) || isNaN(Date.parse(m.time)) || new Date(m.time).toISOString() !== m.time) throw fail('The manifest\'s time must be written like 2026-12-22T10:30:00.000Z.');
    if (!Array.isArray(m.items)) throw fail('The manifest\'s items must be a list.');
    if (m.items.length > limits().items) throw fail('The manifest has too many items (at most ' + limits().items + ').');
    var items = m.items.map(function (r, i) { return cleanItem(r, i); }), seen = Object.create(null);
    items.forEach(function (it, i) {
      var k = it.kind + '\u0000' + it.id;
      if (seen[k]) throw fail('Item ' + (i + 1) + ' (' + shown(it.id) + ') appears twice.');
      seen[k] = true;
    });
    // each item as it came must be the item as it is written (trimmed text, no key left over): one form only
    items.forEach(function (it, i) {
      if (canon(it) !== canon(m.items[i])) throw fail('Item ' + (i + 1) + ' is not written in the one form a manifest has (for example text with spaces at its ends).');
    });
    var inOrder = ordered(items);
    if (canon(inOrder) !== canon(items)) throw fail('The items are not in the order a manifest is written in.');
    // the badges, as a row: at most the badge store's limit, one place which comes first (the badge store's own rule)
    var badges = items.filter(function (it) { return it.kind === 'badge'; }).map(function (it) { return Object.assign({}, it.value, { id: it.id, visibility: 'anyone' }); });
    var row = cleanRow(badges);
    row.forEach(function (b, i) { if (b.id !== badges[i].id) throw fail('The badges are not in the order a badge row is kept in (the place first).'); });
    var out = { v: VERSION, did: m.did, seq: m.seq, time: m.time, items: items };
    if (enc.encode(canon(out)).length > MAX_MANIFEST_BYTES) throw fail('The manifest is too large (at most ' + (MAX_MANIFEST_BYTES / 1024) + ' KB).');
    return out;
  }
  function bytes(m) { return enc.encode(canon(check(m))); }
  // The manifest's name: the SHA-256 of its bytes, in hex. A statement that carries the manifest by name carries this.
  function digest(m) { return hashOf(bytes(m)); }
  // Bytes received from anywhere to a checked manifest. The bytes must BE the one form, not merely mean the same: no BOM, no spaces, no other key
  // order, no repeated key (JSON.parse keeps the last of two, which would otherwise be a second spelling of the same manifest).
  function parse(u8) {
    if (!isBytes(u8)) throw fail('A manifest must arrive as bytes.');
    if (u8.length > MAX_MANIFEST_BYTES) throw fail('The manifest is too large (at most ' + (MAX_MANIFEST_BYTES / 1024) + ' KB).');
    var s, obj;
    try { s = dec.decode(u8); } catch (e) { throw fail('The manifest is not valid UTF-8 text.'); }
    try { obj = JSON.parse(s); } catch (e) { throw fail('The manifest is not readable (it is not JSON).'); }
    var m = check(obj);
    if (canon(m) !== s) throw fail('The manifest is not written in the one form a manifest has (key order, spaces or a repeated key).');
    return m;
  }

  // ---- pieces --------------------------------------------------------------------------------------------------------------------
  // The pieces a manifest names, one entry per item, in the manifest's order.
  function pieces(m) {
    return check(m).items.filter(function (it) { return it.kind === 'picture' || it.kind === 'banner'; })
      .map(function (it) { return { kind: it.kind, mime: it.mime, size: it.size, hash: it.hash }; });
  }
  // The pieces the holder does not have yet, once each: `held` is a list of hashes, or an object keyed by hash. A host sends this back so a change
  // to a bio does not make the banner travel again.
  function missing(m, held) {
    var have = Object.create(null);
    if (Array.isArray(held)) held.forEach(function (h) { have[h] = true; });
    else if (held && typeof held === 'object') Object.keys(held).forEach(function (h) { have[h] = true; });
    else if (held != null) throw fail('What is held must be a list or an object of hashes.');
    var seen = Object.create(null), out = [];
    pieces(m).forEach(function (p) {
      if (have[p.hash] || seen[p.hash]) return;
      seen[p.hash] = true;
      out.push({ hash: p.hash, size: p.size });
    });
    return out;
  }
  // Every piece the manifest names is there, is what it names, and nothing else came with it. `held` is an object keyed by hash of Uint8Array.
  function verifyPieces(m, held) {
    var cm = check(m);
    if (!held || typeof held !== 'object') throw fail('The pieces must be given as an object keyed by hash.');
    var named = Object.create(null);
    cm.items.forEach(function (it) {
      if (it.kind !== 'picture' && it.kind !== 'banner') return;
      if (!hasOwn(held, it.hash)) throw fail(PIECE_NAME[it.kind] + ' is named by the manifest but its bytes are missing.');
      verifyPiece(it, held[it.hash]);
      named[it.hash] = true;
    });
    Object.keys(held).forEach(function (h) { if (!named[h]) throw fail('A piece came that the manifest does not name.'); });
    return true;
  }

  // ---- one manifest against another --------------------------------------------------------------------------------------------
  function nextSeq(previous) {
    if (previous === undefined || previous === null || previous === 0) return 1;
    return seqOf(seqOf(previous) + 1);
  }
  // `offered` against `held`, both of one identity: 'newer' (offered has the higher number), 'older', 'same', or 'conflict' (the same number with other
  // content: two manifests were made from one point, which a host must not quietly pick between).
  function compare(held, offered) {
    var a = check(held), b = check(offered);
    if (a.did !== b.did) throw fail('These manifests are not of the same identity.');
    if (b.seq > a.seq) return 'newer';
    if (b.seq < a.seq) return 'older';
    return canon(a) === canon(b) ? 'same' : 'conflict';
  }

  // ---- building one ------------------------------------------------------------------------------------------------------------
  // input: {
  //   did, seq, time?,                       time is when this manifest is made (an ISO text); the present moment if not given
  //   profile: { payload, visibility, nameFromWebName? }
  //        payload     the profile as the store keeps it (keo-profile.js: displayName, pronouns, bio, avatarUrl, bannerUrl, links, sunSign,
  //                    moonSign, risingSign, ethAddress, socialAccounts, orbit; `updatedAt` is ignored, any other key is refused)
  //        visibility  { <a payload key>: 'anyone' | 'friends' | 'orbit' | 'private' }; what is not named is 'private'
  //        nameFromWebName  true when the payload's name is only the webName filled in for show: it is then not a written name and is left out
  //   badges: the badge row as the store keeps it, each with its own `visibility` (one without is 'private' here)
  //   theme:  { name, visibility }           the home theme (a name, or null for none)
  // }
  // Answers { manifest, bytes, hash, pieces, left }: the manifest, its one byte form, its name, the pieces' bytes by hash, and what was NOT published
  // and why ({ kind, id, why }, why being 'private', 'audience' (friends or orbit: not in this version) or 'empty'), which says nothing of the values.
  // A value that is not public is not read at all, so a private value that is too long cannot stop a public manifest.
  function build(input) {
    plain(input, 'The input');
    Object.keys(input).forEach(function (k) { if (['did', 'seq', 'time', 'profile', 'badges', 'theme'].indexOf(k) < 0) throw fail('"' + shown(k) + '" is not something a manifest is built from.'); });
    var pr = input.profile == null ? {} : plain(input.profile, 'The profile');
    Object.keys(pr).forEach(function (k) { if (['payload', 'visibility', 'nameFromWebName'].indexOf(k) < 0) throw fail('"' + shown(k) + '" is not part of what is given for the profile.'); });
    var payload = pr.payload == null ? {} : plain(pr.payload, 'The profile');
    Object.keys(payload).forEach(function (k) {
      if (k !== 'updatedAt' && PAYLOAD_KEYS.indexOf(k) < 0) throw fail('"' + shown(k) + '" is not something a profile keeps.');
    });
    var vis = pr.visibility == null ? {} : plain(pr.visibility, 'The who-sees settings');
    Object.keys(vis).forEach(function (k) {
      if (PAYLOAD_KEYS.indexOf(k) < 0) throw fail('There is no profile field called "' + shown(k) + '" to choose who sees.');
      if (vis[k] != null && VISIBILITY.indexOf(vis[k]) < 0) throw fail('Who may see the ' + k + ' must be one of ' + VISIBILITY.join(', ') + '.');
    });
    var items = [], left = [], held = Object.create(null);
    function why(v) { return v === 'private' ? 'private' : 'audience'; }
    // is the profile field `name` public? if not, say why it is left
    function isPublic(name, kind, id) {
      var v = hasOwn(vis, name) && vis[name] != null ? vis[name] : 'private';
      if (v === 'anyone') return true;
      left.push({ kind: kind, id: id, why: why(v) });
      return false;
    }
    function inline(kind, id, raw) {
      var value = inlineValue(kind, id, raw);
      if (kind !== 'badge' && kind !== 'theme' && isEmpty(value)) { left.push({ kind: kind, id: id, why: 'empty' }); return; }
      items.push({ kind: kind, id: id, value: value });
    }
    FIELD_ORDER.forEach(function (f) {
      if (!isPublic(f, 'field', f)) return;
      var raw = payload[f];
      if (raw === undefined || (f === 'displayName' && pr.nameFromWebName === true)) { left.push({ kind: 'field', id: f, why: 'empty' }); return; }
      inline('field', f, raw);
    });
    if (isPublic('orbit', 'orbit', 'orbit')) {
      if (payload.orbit === undefined) left.push({ kind: 'orbit', id: 'orbit', why: 'empty' }); else inline('orbit', 'orbit', payload.orbit);
    }
    [['avatarUrl', 'picture'], ['bannerUrl', 'banner']].forEach(function (p) {
      if (!isPublic(p[0], p[1], p[1])) return;
      var raw = payload[p[0]];
      if (raw === undefined || raw === null || raw === '') { left.push({ kind: p[1], id: p[1], why: 'empty' }); return; }
      var pc = pieceOf(p[1], raw), h = hashOf(pc.bytes);
      items.push({ kind: p[1], id: p[1], mime: pc.mime, size: pc.bytes.length, hash: h });
      held[h] = pc.bytes;
    });
    // The badges: the whole row is judged as the badge store judges it (so a position in a sentence is the person's own), and a badge with no
    // who-sees is made 'private' BEFORE that, because the badge store would otherwise read a missing choice as 'anyone'.
    if (input.badges != null && !Array.isArray(input.badges)) throw fail('The badges must be a list.');
    var row = cleanRow((input.badges || []).map(function (b) {
      if (!b || typeof b !== 'object' || Array.isArray(b) || (b.visibility !== undefined && b.visibility !== null)) return b;
      return Object.assign({}, b, { visibility: 'private' });
    }));
    row.forEach(function (b) {
      if (b.visibility !== 'anyone') { left.push({ kind: 'badge', id: b.id, why: why(b.visibility) }); return; }
      inline('badge', b.id, (function () { var v = {}; Object.keys(b).forEach(function (k) { if (k !== 'id' && k !== 'visibility') v[k] = b[k]; }); return v; })());
    });
    if (input.theme != null) {
      var th = plain(input.theme, 'The theme');
      Object.keys(th).forEach(function (k) { if (k !== 'name' && k !== 'visibility') throw fail('"' + shown(k) + '" is not part of what is given for the theme.'); });
      if (th.visibility != null && VISIBILITY.indexOf(th.visibility) < 0) throw fail('Who may see the theme must be one of ' + VISIBILITY.join(', ') + '.');
      var tv = th.visibility == null ? 'private' : th.visibility;
      if (tv !== 'anyone') left.push({ kind: 'theme', id: 'home', why: why(tv) });
      else if (th.name == null) left.push({ kind: 'theme', id: 'home', why: 'empty' });
      else inline('theme', 'home', th.name);
    }
    var manifest = check({ v: VERSION, did: input.did, seq: input.seq, time: input.time === undefined ? new Date().toISOString() : input.time, items: ordered(items) });
    var b = enc.encode(canon(manifest));
    return { manifest: manifest, bytes: b, hash: hashOf(b), pieces: held, left: left };
  }

  var api = {
    build: build, check: check, parse: parse, bytes: bytes, digest: digest,
    pieces: pieces, missing: missing, verifyPiece: verifyPiece, verifyPieces: verifyPieces,
    compare: compare, nextSeq: nextSeq, canonicalJson: canon, limits: limits,
    PURPOSE: PURPOSE, VERSION: VERSION, KINDS: KIND_ORDER.slice(), FIELDS: FIELD_ORDER.slice(), VISIBILITY: VISIBILITY.slice()
  };
  if (node) { module.exports = api; return; }
  root.keoManifest = api;
})(typeof window !== 'undefined' ? window : globalThis);
