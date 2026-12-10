// What a ROOM of a constellation is, apart from its people: the settings the host enforces (voice, video, whether its chat is kept) and the look it is drawn
// with on a card (a title, a short line about what is going on, whether it is pinned). Loaded as a plain script in the shell page (window.keoCxRoom) and
// require()d by the tests and by keo-server (vendor/keo-cxroom.js, a byte copy). Pure rules over plain data: no storage, no keys, no network.
//
// A room is a constellation whose genesis names a `parent` (keo-server lib/clog.js). Its settings live in the log, in two parts that are kept apart on purpose:
//   MECHANICS  { voice, video, ephemeral } booleans (and, in a `room-set` event, `join`), always in the clear: the host has to enforce them (a video room is a
//              voice room too; an ephemeral room keeps no posts) and the people who run a call need to know what is allowed. Naming them says little.
//   LOOK       { title, activity, pinned }: how the room is dressed. In a room that is NOT private it is in the event in the clear. In a PRIVATE room it is
//              sealed under the room's key (the same sealed body a post uses, keo-epoch.js) so that the host and anybody who reads the public log never see it;
//              the host then checks only that the sealed body has the right shape, and who sent it. The look, opened, is { v: 1, kind: 'room-look', ...fields }.
// There is NO cover picture here: a room is drawn with the generated contour-map banner until pictures have a store that syncs between a person's own
// devices (to-do.md). The kernel keeps a cover as a pasted web link, which keo does not do: whoever hosted the picture would learn who looks.
//
// The limits are the kernel's (IdentityServer.js: a name is cut at 80 characters, the activity line at 40); the kernel cuts quietly, this refuses, so what a
// person typed is never changed behind their back.
(function (root, factory) {
  var node = typeof module === 'object' && module.exports;
  var api = factory();
  if (node) module.exports = api; else root.keoCxRoom = api;
})(typeof globalThis !== 'undefined' ? globalThis : this, function () {
  'use strict';

  var MAX_TITLE = 80, MAX_ACTIVITY = 40;
  // the most a sealed look may hold (the plaintext, before sealing): a title and an activity line of four-byte characters, and the field names
  var MAX_LOOK_BYTES = 2048;
  var LOOK_KIND = 'room-look';
  var MECHANICS = ['voice', 'video', 'ephemeral'];
  var LOOK_FIELDS = ['title', 'activity', 'pinned'];

  var isObj = function (x) { return !!x && typeof x === 'object' && !Array.isArray(x); };
  var has = function (o, k) { return Object.prototype.hasOwnProperty.call(o, k); };
  // a line of text a person typed: not empty, not padded, no line break or other control character
  function lineError(v, max, what) {
    if (typeof v !== 'string') return what + ' is text.';
    if (v.length < 1) return what + ' cannot be empty.';
    if (v.length > max) return what + ' is at most ' + max + ' characters.';
    if (v !== v.trim()) return what + ' has spaces at its start or end.';
    if (/[\u0000-\u001f\u007f-\u009f\u2028\u2029]/.test(v)) return what + ' is one line.';
    return null;
  }

  // The settings the host enforces. `m` is the body of a genesis's `room` or of a `room-set`: only the three booleans are looked at here (a `room-set`'s
  // other fields are checked by the caller). null when it is fine, else a sentence. A missing flag means off.
  function mechanicsError(m) {
    if (!isObj(m)) return 'That is not a kind of room.';
    for (var i = 0; i < MECHANICS.length; i++) {
      var k = MECHANICS[i];
      if (has(m, k) && typeof m[k] !== 'boolean') return 'That is not a kind of room.';
    }
    if (m.video === true && m.voice !== true) return 'A video room carries voice too.';
    return null;
  }
  // the flags that are ON, as a small object: what the host keeps in a room's state (a room with nothing on keeps nothing). Call only after mechanicsError.
  function mechanicsOf(m) {
    var out = {};
    MECHANICS.forEach(function (k) { if (m[k] === true) out[k] = true; });
    return out;
  }

  // The look: any of title, activity, pinned; nothing else. A look with none of them is a look with nothing on it, which is allowed (it clears the old one).
  function lookError(look) {
    if (!isObj(look)) return 'That is not a look for a room.';
    var keys = Object.keys(look);
    for (var i = 0; i < keys.length; i++) if (LOOK_FIELDS.indexOf(keys[i]) < 0) return 'That is not a look for a room.';
    if (has(look, 'title')) { var t = lineError(look.title, MAX_TITLE, 'A room\'s title'); if (t) return t; }
    if (has(look, 'activity')) { var a = lineError(look.activity, MAX_ACTIVITY, 'What is going on'); if (a) return a; }
    if (has(look, 'pinned') && typeof look.pinned !== 'boolean') return 'Pinned is yes or no.';
    return null;
  }
  // The plaintext of a sealed look, as it is sealed: the look's own fields and the two that say what it is. A look opened from a sealed body must pass this.
  function openedLookError(o) {
    if (!isObj(o) || o.v !== 1 || o.kind !== LOOK_KIND) return 'That is not a look for a room.';
    var look = {};
    Object.keys(o).forEach(function (k) { if (k !== 'v' && k !== 'kind') look[k] = o[k]; });
    return lookError(look);
  }
  // the look rebuilt field by field from what was checked, never the object that was parsed
  function lookOf(o) {
    var out = {};
    LOOK_FIELDS.forEach(function (k) { if (has(o, k)) out[k] = o[k]; });
    return out;
  }

  return {
    MAX_TITLE: MAX_TITLE, MAX_ACTIVITY: MAX_ACTIVITY, MAX_LOOK_BYTES: MAX_LOOK_BYTES, LOOK_KIND: LOOK_KIND, MECHANICS: MECHANICS, LOOK_FIELDS: LOOK_FIELDS,
    mechanicsError: mechanicsError, mechanicsOf: mechanicsOf, lookError: lookError, openedLookError: openedLookError, lookOf: lookOf
  };
});
