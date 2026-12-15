// A postcard in a private constellation: what one is, what may be sent as one, how it is sealed under the group key and how one that somebody else sent is
// opened and checked. Loaded as a plain script in the shell page (window.keoCxPost) and require()d by the tests that run without a browser. Called by
// keo-cxwrite.js `post` (the bridge op cx.post), `signal` (the call announcements keo-cxcall.js makes) and `react` (the bridge op cx.react); opened by keo-cxfeed.js.
//
// WHAT IS SEALED. The host's `post` event of a private constellation is { kind: 'sealed', sealed } (keo-cxstate.js, keo-server lib/clog.js). `sealed` is
// keo-epoch.js sealBody: AES-256-GCM under a key made from the group key of the post's epoch, with the constellation, the epoch and the AUTHOR in the
// authenticated header, so a post cannot be moved to another group or put under another person's name. The group key reaches each member in a copy sealed to
// their mail key (X-Wing, a hybrid with ML-KEM-768), which is where the post-quantum part is; this file adds no cryptography of its own.
// The plaintext is ONE JSON object, the card:
//   { v: 1, kind: 'postcard', title, doc, replyTo? }
//     title    the author's own title, or '' (at most 200 characters; never taken out of the text)
//     doc      a ProseMirror document, the shape the kernel's postcard renderer (PostCardUtils snapshotToHtml) draws, cut down to what is listed below
//     replyTo  { id }: the 43-character id of the post this one answers; the host never sees it, a reader builds the thread from the opened cards
// The host sees the author, the epoch, the size and the time it received the event, and nothing else.
//
// WHAT IS REFUSED, and why it is stricter than the kernel's own envelope. A card is read by people who did not write it, from a body that anybody in the group
// may put there, so what comes out of `openPost` is rebuilt from scratch by `cardError`'s own rules and never a copy of what was parsed (an unknown member, a
// prototype key or a node type that is not listed cannot ride along). The renderer escapes text but writes some values into a style or a link; those are held
// to a narrow shape here so that a card cannot point a style at a picture on somebody's server (a request that tells them who looked) or open a link that is
// not a web or mail address. Nothing that fetches from outside the card is allowed in this first slice: no image, video, audio, embedded part, link preview,
// code cell or maths node, and no attachment. A card with one is refused in plain words.
//   nodes: paragraph, heading (1-6), bullet_list, ordered_list, check_list, list_item, blockquote, code_block, hard_break, text
//   marks: bold, italic, code, underline, strike, superscript, subscript, link (http, https or mailto), textColor, backgroundColor (a hex colour or rgb()),
//          fontFamily (one to four names, each letters, digits, spaces and hyphens, bare or in a pair of quotes; see familyOk), fontSize (a number with px, pt,
//          em, rem or %)
// The list is taken from what the RENDERER handles (the kernel's PostCardUtils.js), not from the editor's own schema. What the real editor writes was measured
// with tests/keo-cxpost-editor-probe.js (2026-12-05, 36 scenarios, one headless run: all pass but an empty editor, which has no words). Three things it writes
// mean nothing to a card and are let through and NOT kept: a numbered list's starting number (1), a link's title and a link's object id (null for a typed link).
// The size is the host's: at most MAX_POST_BYTES of JSON, because the host refuses a sealed post larger than that.
//
// A CALL ANNOUNCEMENT is the other thing a sealed post may hold: { v: 1, kind: 'call-started' } or { v: 1, kind: 'call-ended' }, nothing else (no title, no words, no
// address of a relay or a ticket). It is sealed exactly as a card is, so the host sees only that a post was made; the author is in the sealed header and the log's own
// signed statement. keo-cxfeed.js reads them apart from the cards (a call announcement is never drawn as a card and never counted as a broken post); keo-cxcall.js makes them
// when a person joins and leaves a call. `openPost` still gives cards only: an announcement or a reaction is refused there in words, `openAny` tells the three apart.
//
// A REACTION is the third thing a sealed post may hold: { v: 1, kind: 'react', post, what, on }, nothing else. `post` is the 43-character id of the post reacted to, `what` is
// 'star' or 'goose', `on` says whether the person now holds that reaction (true) or has taken it back (false). It is sealed as a card is, so the host sees only that a post was
// made. Nothing in it says who: the author is in the sealed header and the log's own signed statement. A person's LATEST reaction to a post of one kind decides (keo-cxfeed.js
// reactionsOf), which is how a reaction is taken back without anything being deleted from a log that only grows. A reaction is never drawn as a card and never counted as a
// broken post; `openPost` refuses it in words as it refuses an announcement.
//
// `viewEnvelope` makes the object the kernel's PostCardView draws from. It is NOT an envelope anybody signed and says it is public only because that is the
// kind the view draws without asking for a passkey; it is for drawing, must never be stored, sent on or given to a check of signatures.
//
// Keys and the bytes of a card are plain Uint8Arrays that this file overwrites when it is finished with them; the JSON text cannot be overwritten (a limit
// of the engine). The CALLER must still overwrite its own copy of the key.
(function (root, factory) {
  var node = typeof module === 'object' && module.exports;
  var api = factory(node ? require('./keo-epoch.js') : root.keoEpoch);
  if (node) module.exports = api; else root.keoCxPost = api;
})(typeof globalThis !== 'undefined' ? globalThis : this, function (ke) {
  'use strict';

  var MAX_POST_BYTES = 32000;                                 // the host's MAX_SEALED_BYTES (keo-server lib/clog.js: MAX_TEXT * 4)
  var MAX_TITLE = 200, MAX_TEXT_RUN = 20000, MAX_NODES = 3000, MAX_DEPTH = 16, MAX_MARKS = 8, MAX_HREF = 2000;
  var EVENT_ID_RE = /^[A-Za-z0-9_-]{43}$/;
  var enc = new TextEncoder(), dec = new TextDecoder('utf-8', { fatal: true });
  var hasOwn = Object.prototype.hasOwnProperty;

  function fail(code, msg) { var e = new Error(msg); e.name = 'PostError'; e.code = code; return e; }
  function isObj(o) { return o !== null && typeof o === 'object' && !Array.isArray(o); }
  function only(o, keys) { var k = Object.keys(o); for (var i = 0; i < k.length; i++) if (keys.indexOf(k[i]) < 0) return false; return true; }
  function wipe(b) { if (b && b.fill) b.fill(0); }
  function article(w) { return (/^[aeiou]/i.test(w) ? 'An ' : 'A ') + w; }
  // text with no control characters other than a line break or a tab, and no lone surrogate (which would not survive being written as UTF-8)
  function cleanText(s) { return typeof s === 'string' && !/[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F]/.test(s) && !/[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?:[^\uD800-\uDBFF]|^)[\uDC00-\uDFFF]/.test(s); }

  // ---- the document -------------------------------------------------------------------------------------------------------------------
  var BLOCK_ATTRS = { align: ['left', 'center', 'right', 'justify'] };
  // Returns the cleaned attrs, or a sentence. `allowed` says which of align, indent, lineHeight, level, checked, language this node may carry.
  function attrsOf(a, allowed, what) {
    if (a === undefined || a === null) return {};
    if (!isObj(a) || !only(a, allowed)) return article(what) + ' carries something a card does not allow.';
    var out = {};
    // a numbered list: the editor writes the number it starts at (1). The card is drawn as a plain numbered list that always starts at one and never reads the
    // number, so a start of one is let through and NOT kept, and any other start is refused (it would be shown wrongly) instead of silently changed
    if (a.order !== undefined && a.order !== null) { if (a.order !== 1) return 'A numbered list must start at one.'; }
    // a null is "not set" (a schema writes its defaults as null); only a value that is set is held to the rules
    if (a.align !== undefined && a.align !== null) { if (BLOCK_ATTRS.align.indexOf(a.align) < 0) return 'That is not a way to align text.'; out.align = a.align; }
    if (a.indent !== undefined && a.indent !== null) { if (typeof a.indent !== 'number' || a.indent % 1 !== 0 || a.indent < 0 || a.indent > 8) return 'That is not an indent.'; out.indent = a.indent; }
    if (a.lineHeight !== undefined && a.lineHeight !== null) { var lh = typeof a.lineHeight === 'string' ? (/^\d(\.\d{1,2})?$/.test(a.lineHeight) ? parseFloat(a.lineHeight) : NaN) : a.lineHeight; if (typeof lh !== 'number' || !(lh >= 0.8 && lh <= 4)) return 'That is not a line height.'; out.lineHeight = lh; }
    if (a.level !== undefined && a.level !== null) { if (typeof a.level !== 'number' || a.level % 1 !== 0 || a.level < 1 || a.level > 6) return 'That is not a heading level.'; out.level = a.level; }
    if (a.checked !== undefined && a.checked !== null) { if (typeof a.checked !== 'boolean') return 'That is not a checked box.'; out.checked = a.checked; }
    if (a.language !== undefined && a.language !== null) { if (typeof a.language !== 'string' || !/^[a-z0-9+#.-]{1,24}$/i.test(a.language)) return 'That is not a language for code.'; out.language = a.language; }
    return out;
  }
  var COLOR_RE = /^(#[0-9a-fA-F]{3,4}|#[0-9a-fA-F]{6}|#[0-9a-fA-F]{8}|rgba?\(\s*\d{1,3}\s*,\s*\d{1,3}\s*,\s*\d{1,3}\s*(,\s*(0|1|0?\.\d{1,3})\s*)?\))$/;
  // A font family is one to four names joined by commas. A name is letters, digits, spaces and hyphens, written bare (sans-serif) or in a matching pair of
  // quotes ('Some Name'), which is how the editor writes the fonts it offers. The renderer puts the family into a style attribute and only turns the two
  // quote characters into entities, so what is allowed inside a pair of quotes must never be able to end the value or start another: no `;`, `:`, `(`, `)`,
  // `\`, `/`, `&` and no second kind of quote. Spaces are allowed only beside a name.
  var FAMILY_NAME_RE = /^[A-Za-z0-9 -]{1,40}$/, MAX_FAMILY = 120, MAX_FAMILY_NAMES = 4;
  function familyOk(f) {
    if (typeof f !== 'string' || f.length < 1 || f.length > MAX_FAMILY) return false;
    var names = f.split(','), i, n, q;
    if (names.length > MAX_FAMILY_NAMES) return false;
    for (i = 0; i < names.length; i++) {
      n = names[i].replace(/^ +| +$/g, '');
      q = n.charAt(0);
      if (q === "'" || q === '"') { if (n.charAt(n.length - 1) !== q) return false; n = n.slice(1, -1); }
      if (!FAMILY_NAME_RE.test(n) || !/\S/.test(n)) return false;
    }
    return true;
  }
  var SIZE_RE = /^\d{1,3}(\.\d{1,2})?(px|pt|em|rem|%)$/;
  var PLAIN_MARKS = ['bold', 'italic', 'code', 'underline', 'strike', 'superscript', 'subscript'];
  function markOf(m) {
    if (!isObj(m) || typeof m.type !== 'string' || !only(m, ['type', 'attrs'])) return 'A piece of text carries a mark that is not understood.';
    if (PLAIN_MARKS.indexOf(m.type) >= 0) return m.attrs === undefined || m.attrs === null || (isObj(m.attrs) && Object.keys(m.attrs).length === 0) ? { type: m.type } : article(m.type) + ' mark carries something it should not.';
    var a = m.attrs;
    if (!isObj(a)) return article(m.type) + ' mark has nothing to say.';
    if (m.type === 'link') {
      // the editor also writes a `title` and an `objId` (what a link to a thing kept on a host points at), both null for a link typed in; a link is drawn from
      // its address alone, so a null of either is let through and NOT kept. A title that is text is dropped too; an object id that is set means a link to an
      // attachment, which a card cannot carry.
      if (a.objId !== undefined && a.objId !== null) return 'A card cannot carry attachments yet.';
      if (a.title !== undefined && a.title !== null && (typeof a.title !== 'string' || a.title.length > MAX_TITLE || !cleanText(a.title) || /[\n\t]/.test(a.title))) return 'A link carries something a card does not allow.';
      if (!only(a, ['href', 'title', 'objId']) || typeof a.href !== 'string' || a.href.length > MAX_HREF || /[\s\u0000-\u001F\u007F]/.test(a.href) || !/^(https?:\/\/[^\s]+|mailto:[^\s]+)$/i.test(a.href)) return 'A link must be a web or mail address.';
      return { type: 'link', attrs: { href: a.href } };
    }
    if (m.type === 'textColor' || m.type === 'backgroundColor') { if (!only(a, ['color']) || typeof a.color !== 'string' || !COLOR_RE.test(a.color)) return 'That is not a colour a card may use.'; return { type: m.type, attrs: { color: a.color } }; }
    if (m.type === 'fontFamily') { if (!only(a, ['family']) || !familyOk(a.family)) return 'That is not a font a card may use.'; return { type: m.type, attrs: { family: a.family } }; }
    if (m.type === 'fontSize') { if (!only(a, ['size']) || typeof a.size !== 'string' || !SIZE_RE.test(a.size)) return 'That is not a text size a card may use.'; return { type: m.type, attrs: { size: a.size } }; }
    return 'A piece of text carries a mark that is not understood.';
  }

  var BLOCK_NODES = ['paragraph', 'heading', 'bullet_list', 'ordered_list', 'check_list', 'blockquote', 'code_block'];
  var REFUSED_WORDS = { image: 'a picture', video: 'a video', audio: 'a sound', embeddedPart: 'an embedded part', link_preview_card: 'a link preview', code_cell: 'a code cell', math_inline: 'a formula', math_display: 'a formula' };
  // Returns the cleaned node or a sentence. `budget.n` counts nodes over the whole document.
  function nodeOf(n, depth, budget, parent) {
    if (!isObj(n) || typeof n.type !== 'string') return 'The card holds something that is not a part of a document.';
    if (hasOwn.call(REFUSED_WORDS, n.type)) return 'A card cannot hold ' + REFUSED_WORDS[n.type] + ' yet.';
    if (depth > MAX_DEPTH) return 'The card is nested too deeply.';
    if (++budget.n > MAX_NODES) return 'The card has too many parts.';
    var out = { type: n.type }, i, c, kids;
    if (n.type === 'text') {
      if (!only(n, ['type', 'text', 'marks']) || typeof n.text !== 'string' || n.text.length < 1 || n.text.length > MAX_TEXT_RUN || !cleanText(n.text)) return 'The card holds text that is not valid.';
      if (parent !== 'inline' && parent !== 'code') return 'Text is in a place a card does not allow.';
      out.text = n.text;
      if (n.marks !== undefined) {
        if (!Array.isArray(n.marks) || n.marks.length > MAX_MARKS) return 'A piece of text carries too many marks.';
        if (parent === 'code' && n.marks.length) return 'Code carries no marks.';
        var marks = [];
        for (i = 0; i < n.marks.length; i++) { c = markOf(n.marks[i]); if (typeof c === 'string') return c; marks.push(c); }
        if (marks.length) out.marks = marks;
      }
      return out;
    }
    var allowedAttrs = { paragraph: ['align', 'indent', 'lineHeight'], heading: ['level', 'align', 'indent', 'lineHeight'], list_item: ['checked', 'align', 'indent', 'lineHeight'], code_block: ['language'], bullet_list: [], ordered_list: ['order'], check_list: [], blockquote: [], hard_break: [] };
    if (!hasOwn.call(allowedAttrs, n.type)) return 'The card holds a kind of part that is not understood.';
    if (!only(n, ['type', 'attrs', 'content'])) return 'A part of the card carries something a card does not allow.';
    if (n.attrs !== undefined && n.attrs !== null) {
      c = attrsOf(n.attrs, allowedAttrs[n.type], n.type.replace(/_/g, ' '));
      if (typeof c === 'string') return c;
      if (Object.keys(c).length) out.attrs = c;
    }
    if (n.type === 'hard_break') { if (parent !== 'inline') return 'A line break is in a place a card does not allow.'; if (n.content !== undefined && !(Array.isArray(n.content) && n.content.length === 0)) return 'A line break holds nothing.'; return out; }
    if (n.content === undefined) { if (n.type === 'paragraph' || n.type === 'heading' || n.type === 'code_block') return out; return 'A part of the card is empty that may not be.'; }
    if (!Array.isArray(n.content)) return 'A part of the card has contents that are not a list.';
    var childParent = n.type === 'paragraph' || n.type === 'heading' ? 'inline' : n.type === 'code_block' ? 'code' : n.type === 'list_item' ? 'block' : n.type === 'blockquote' ? 'block' : 'list';
    // where each kind may stand
    if (n.type === 'list_item' && parent !== 'list') return 'A list item is outside a list.';
    if (BLOCK_NODES.indexOf(n.type) >= 0 && parent !== 'doc' && parent !== 'block') return article(n.type.replace(/_/g, ' ')) + ' is in a place a card does not allow.';
    kids = [];
    for (i = 0; i < n.content.length; i++) {
      c = nodeOf(n.content[i], depth + 1, budget, childParent);
      if (typeof c === 'string') return c;
      kids.push(c);
    }
    if (childParent === 'list' && kids.length === 0) return 'A list has nothing in it.';
    if (childParent === 'block' && kids.length === 0) return 'A part of the card is empty that may not be.';
    if (kids.length) out.content = kids;
    return out;
  }
  // The text of a document, to see whether it says anything.
  function hasText(n) { if (n.type === 'text') return /\S/.test(n.text); return !!n.content && n.content.some(hasText); }

  // ---- the card -----------------------------------------------------------------------------------------------------------------------
  // -> { card } (rebuilt from scratch, in the order it is written) or { error } (a sentence for the person).
  function check(card) {
    if (!isObj(card)) return { error: 'That is not a card.' };
    // an empty list of attachments is what an editor writes for none: it is dropped, never copied. Anything in it is refused by name.
    if (card.attachments !== undefined && !(Array.isArray(card.attachments) && card.attachments.length === 0)) return { error: 'A card cannot carry attachments yet.' };
    if (!only(card, ['v', 'kind', 'title', 'doc', 'replyTo', 'attachments'])) return { error: 'A card carries something a card does not allow.' };
    if (card.v !== 1) return { error: 'This card is of a version this device does not know.' };
    if (card.kind !== 'postcard') return { error: 'That is not a postcard.' };
    var title = card.title === undefined ? '' : card.title;
    if (typeof title !== 'string' || title.length > MAX_TITLE || !cleanText(title) || /[\n\t]/.test(title)) return { error: 'A title is a line of at most ' + MAX_TITLE + ' characters.' };
    var doc = card.doc;
    if (!isObj(doc) || doc.type !== 'doc' || !only(doc, ['type', 'content']) || !Array.isArray(doc.content) || doc.content.length === 0) return { error: 'A card needs a document with something in it.' };
    var budget = { n: 0 }, blocks = [], i, c;
    for (i = 0; i < doc.content.length; i++) {
      c = nodeOf(doc.content[i], 1, budget, 'doc');
      if (typeof c === 'string') return { error: c };
      blocks.push(c);
    }
    if (!blocks.some(hasText)) return { error: 'A card needs some words.' };
    var out = { v: 1, kind: 'postcard', title: title, doc: { type: 'doc', content: blocks } };
    if (card.replyTo !== undefined && card.replyTo !== null) {
      if (!isObj(card.replyTo) || !only(card.replyTo, ['id']) || typeof card.replyTo.id !== 'string' || !EVENT_ID_RE.test(card.replyTo.id)) return { error: 'That does not say which post this answers.' };
      out.replyTo = { id: card.replyTo.id };
    }
    return { card: out };
  }
  function cardError(card) { return check(card).error || null; }

  // The first words of a card as one line of plain text, cut to `max` characters with an ellipsis, for a question that names what is about to be sent.
  // Takes the card through the same check as sealing, so what is shown is what would be sent. Throws 'card' like toBytes.
  function excerpt(card, max) {
    var r = check(card);
    if (r.error) throw fail('card', r.error);
    var parts = [];
    (function walk(n) { if (n.type === 'text') parts.push(n.text); else if (n.type === 'hard_break') parts.push(' '); else if (n.content) { n.content.forEach(walk); parts.push(' '); } })(r.card.doc);
    var line = parts.join('').replace(/\s+/g, ' ').trim(), cap = Math.max(2, max | 0);
    return line.length <= cap ? line : line.slice(0, cap - 1).replace(/[\uD800-\uDBFF]$/, '') + String.fromCharCode(0x2026);
  }

  // The card as bytes, ready to seal. Throws 'card' (the sentence is the message) or 'too-big'.
  function toBytes(card) {
    var r = check(card);
    if (r.error) throw fail('card', r.error);
    var bytes = enc.encode(JSON.stringify(r.card));
    if (bytes.length > MAX_POST_BYTES) { wipe(bytes); throw fail('too-big', 'That card is too long to send. A card may be about ' + Math.floor(MAX_POST_BYTES / 1000) + ' thousand characters of writing and layout.'); }
    return bytes;
  }

  // ---- a call announcement ------------------------------------------------------------------------------------------------------------
  var SIGNAL_KINDS = { started: 'call-started', ended: 'call-ended' };
  // -> the body object for 'started' or 'ended', or null for anything else
  function signalOf(what) { return Object.prototype.hasOwnProperty.call(SIGNAL_KINDS, what) ? { v: 1, kind: SIGNAL_KINDS[what] } : null; }
  // -> 'started' | 'ended' for a parsed object that is exactly a call announcement, else null
  function signalWhat(o) {
    if (!isObj(o) || !only(o, ['v', 'kind']) || o.v !== 1 || typeof o.kind !== 'string') return null;
    return o.kind === SIGNAL_KINDS.started ? 'started' : o.kind === SIGNAL_KINDS.ended ? 'ended' : null;
  }

  // ---- a reaction ---------------------------------------------------------------------------------------------------------------------
  var REACTIONS = ['star', 'goose'];
  // -> the body object for a reaction { post, what, on }, or null for anything that is not exactly one. Used both to make one and to read one, so the two can never differ.
  function reactionOf(r) {
    if (!isObj(r) || typeof r.post !== 'string' || !EVENT_ID_RE.test(r.post) || REACTIONS.indexOf(r.what) < 0 || typeof r.on !== 'boolean') return null;
    return { v: 1, kind: 'react', post: r.post, what: r.what, on: r.on };
  }
  // -> { post, what, on } for a parsed object that is exactly a reaction, else null
  function reactionRead(o) {
    if (!isObj(o) || !only(o, ['v', 'kind', 'post', 'what', 'on']) || o.v !== 1 || o.kind !== 'react') return null;
    var b = reactionOf(o);
    return b ? { post: b.post, what: b.what, on: b.on } : null;
  }

  // ---- sealing and opening -------------------------------------------------------------------------------------------------------------
  // ctx: { space (the constellation's id), epoch, author (the DID of whoever posts) }; key: the group key of that epoch. -> the body of the `post` event.
  async function sealPost(key, ctx, card) {
    var bytes = toBytes(card), sealed;
    try { sealed = await ke.sealBody(key, ctx, bytes); } finally { wipe(bytes); }
    var why = ke.bodyError(sealed, MAX_POST_BYTES);
    if (why) throw fail('too-big', 'That card is too long to send.');
    return { kind: 'sealed', sealed: sealed };
  }

  // A call announcement as the body of a `post` event. what: 'started' | 'ended'. ctx and key as for sealPost. Throws 'input' for any other `what`.
  async function sealSignal(key, ctx, what) {
    var o = signalOf(what);
    if (!o) throw fail('input', 'That is not a call announcement.');
    var bytes = enc.encode(JSON.stringify(o)), sealed;
    try { sealed = await ke.sealBody(key, ctx, bytes); } finally { wipe(bytes); }
    var why = ke.bodyError(sealed, MAX_POST_BYTES);
    if (why) throw fail('too-big', 'That announcement is too long to send.');
    return { kind: 'sealed', sealed: sealed };
  }

  // A reaction as the body of a `post` event. r: { post, what: 'star' | 'goose', on: true | false }. ctx and key as for sealPost. Throws 'input' for anything else.
  async function sealReaction(key, ctx, r) {
    var o = reactionOf(r);
    if (!o) throw fail('input', 'That is not a reaction.');
    var bytes = enc.encode(JSON.stringify(o)), sealed;
    try { sealed = await ke.sealBody(key, ctx, bytes); } finally { wipe(bytes); }
    var why = ke.bodyError(sealed, MAX_POST_BYTES);
    if (why) throw fail('too-big', 'That reaction is too long to send.');
    return { kind: 'sealed', sealed: sealed };
  }

  // Opens a sealed post and says which of the three it is. -> { card } (rebuilt, never what was parsed), { signal: 'started' | 'ended' } or { reaction: { post, what, on } }
  // (rebuilt field by field). Throws as openPost does.
  async function openAny(body, key, ctx) {
    if (!isObj(body) || !only(body, ['kind', 'sealed']) || body.kind !== 'sealed' || !isObj(body.sealed)) throw fail('shape', 'That is not a sealed post.');
    var bytes, text, parsed;
    try { bytes = await ke.openBody(body.sealed, key, ctx); }
    catch (e) { if (e && e.name === 'EpochError') throw fail(e.code, e.message); throw e; }
    try {
      if (bytes.length > MAX_POST_BYTES) throw fail('card', 'That card is too long.');
      try { text = dec.decode(bytes); parsed = JSON.parse(text); } catch (e) { throw fail('card', 'This post opened, but it is not a card.'); }
    } finally { wipe(bytes); }
    var what = signalWhat(parsed);
    if (what) return { signal: what };
    var react = reactionRead(parsed);
    if (react) return { reaction: react };
    var r = check(parsed);
    if (r.error) throw fail('card', r.error);
    return { card: r.card };
  }

  // body: the body of a `post` event as the host holds it; ctx: { space, author }, and epoch when the key given is known to be of that epoch.
  // -> the card, rebuilt (never what was parsed), or throws: 'shape' (not a sealed post), 'wrong-epoch', 'damaged' (does not open: another key, another
  // group or another author), 'card' (opens, but is not a card this device will draw: the message says why; a call announcement and a reaction are such posts), 'input'.
  async function openPost(body, key, ctx) {
    var r = await openAny(body, key, ctx);
    if (r.signal) throw fail('card', 'This post is a call announcement, not a card.');
    if (r.reaction) throw fail('card', 'This post is a reaction, not a card.');
    return r.card;
  }

  // ---- for drawing --------------------------------------------------------------------------------------------------------------------
  // meta: { id (the post's event id), author (DID), at (when the host received it, ms), constellation (its name) } -> what PostCardView.open draws from.
  // See the header: not signed, not for keeping or sending.
  function viewEnvelope(card, meta) {
    var r = check(card);
    if (r.error) throw fail('card', r.error);
    if (!isObj(meta) || typeof meta.id !== 'string' || !EVENT_ID_RE.test(meta.id) || typeof meta.author !== 'string' || typeof meta.at !== 'number' || !isFinite(meta.at)) throw fail('input', 'There is not enough to draw this card.');
    var env = {
      objId: meta.id, did: meta.author, type: 'postcard', visibility: 'public', created: new Date(meta.at).toISOString(),
      record: { cid: null, prevCid: null, payload: { format: 'prosemirror-doc-v1', doc: r.card.doc, partState: {}, attachments: [] } },
      state: r.card.title ? { title: r.card.title, titleExplicit: true } : { title: '' },
      local: true
    };
    if (typeof meta.constellation === 'string') env.constellation = meta.constellation;
    if (r.card.replyTo) env.replyTo = { objId: r.card.replyTo.id, anchor: null };
    return env;
  }

  return { MAX_POST_BYTES: MAX_POST_BYTES, MAX_TITLE: MAX_TITLE, cardError: cardError, excerpt: excerpt, toBytes: toBytes, sealPost: sealPost, openPost: openPost, sealSignal: sealSignal, sealReaction: sealReaction, REACTIONS: REACTIONS.slice(), openAny: openAny, viewEnvelope: viewEnvelope };
});
