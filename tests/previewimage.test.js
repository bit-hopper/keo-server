'use strict';
// The picture a link preview shows (lib/previewimage.js), drawn with no host and no browser: the 1200 x 630 PNG it makes of a page's header, read back with the picture
// reader of lib/imagecodec.js (itself checked against a browser's in tests/imagecodec-browser.test.js, and its writer against a spec-written reader in
// tests/imagecodec.test.js). What is looked at: the file is a plain PNG with nothing else in it, the places things are drawn at, the rules for what cannot be drawn
// (a letter the font lacks, a picture that cannot be read), the badges in the page's colours, the size budget for photographs, how long a picture takes to draw, and the
// small drawing pieces (outlines to coverage, fitting and wrapping text). That the letters, shapes and lines are what a browser draws from the same outlines is
// tests/previewimage-browser.test.js; that the host serves, keeps and limits the picture is tests/preview.test.js.
const fs = require('fs'), path = require('path'), zlib = require('zlib');
const { ok, done } = require('./helpers/check.js');
const M = require('../vendor/keo-manifest.js');
const pv = require('../lib/previewimage.js');
const page = require('../lib/page.js');
const codec = require('../lib/imagecodec.js');
const { dataUrl, richInput } = require('./helpers/pagekit.js');

const WHITE = [255, 255, 255];
const font = require('../assets/preview-font.json');
const all = (ids) => { const o = {}; ids.forEach((k) => { o[k] = 'anyone'; }); return o; };
// a manifest made by the extension's own builder and read by its own checker, with the bytes of the pictures it names
function make(payload, badges, o) {
  o = o || {};
  const built = M.build({ did: o.did || 'did:keo:previewtest', seq: o.seq || 1, time: '2026-12-23T10:00:00.000Z', profile: { payload, visibility: all(Object.keys(payload)) }, badges: badges || [] });
  const man = M.check(built.manifest), pic = man.items.find((i) => i.kind === 'picture'), ban = man.items.find((i) => i.kind === 'banner');
  return { man, avatar: pic ? Buffer.from(built.pieces[pic.hash]) : null, banner: ban ? Buffer.from(built.pieces[ban.hash]) : null };
}
function draw(m, extra) {
  const t0 = process.hrtime.bigint();
  const r = pv.compose(Object.assign({ name: 'bell', host: 'keo.example', did: 'did:keo:previewtest', manifest: m ? m.man : null, avatar: m ? m.avatar : null, banner: m ? m.banner : null }, extra));
  r.ms = Number(process.hrtime.bigint() - t0) / 1e6;
  r.px = codec.pngDecode(r.png);
  return r;
}
const at = (r, x, y) => { const o = (y * r.px.w + x) * 4; return [r.px.rgba[o], r.px.rgba[o + 1], r.px.rgba[o + 2]]; };
const near = (a, b, d) => a.every((v, i) => Math.abs(v - b[i]) <= d);
// how many pixels of a rectangle differ from the colour `bg` by more than `d` in some channel
function ink(r, x0, y0, x1, y1, bg, d) { let n = 0; for (let y = y0; y < y1; y++) for (let x = x0; x < x1; x++) if (!near(at(r, x, y), bg || WHITE, d === undefined ? 8 : d)) n++; return n; }
const count = (r, x0, y0, x1, y1, colour, d) => { let n = 0; for (let y = y0; y < y1; y++) for (let x = x0; x < x1; x++) if (near(at(r, x, y), colour, d || 0)) n++; return n; };
function chunks(b) { const out = []; let o = 8; while (o < b.length) { const len = b.readUInt32BE(o), type = b.toString('latin1', o + 4, o + 8); out.push({ type, ok: zlib.crc32(b.subarray(o + 4, o + 8 + len)) === b.readUInt32BE(o + 8 + len) }); o += 12 + len; } return out; }
const noise = (w, h, sigma, seed) => {   // a photograph-like picture: smooth colour with a little noise, the kind that does not compress (written with the host's own filtering writer, as small as a phone's would be)
  let s = seed || 12345; const rnd = () => { s = (s * 1664525 + 1013904223) >>> 0; return s / 4294967296; }, g = () => { let a = 0; for (let i = 0; i < 6; i++) a += rnd(); return (a - 3) * 1.4; };
  const b = Buffer.alloc(w * h * 3);
  for (let y = 0; y < h; y++) for (let x = 0; x < w; x++) { const base = [120 + 80 * Math.sin(x / 90 + y / 70), 130 + 70 * Math.sin(x / 60 - y / 40), 110 + 90 * Math.cos(x / 130 + y / 30)]; for (let c = 0; c < 3; c++) b[(y * w + x) * 3 + c] = Math.max(0, Math.min(255, Math.round(base[c] + g() * sigma))); }
  return codec.pngEncode(w, h, b);
};

(async () => {
  // ================================================================================================================
  // 1. The file, and where things are
  // ================================================================================================================
  const ri = richInput();
  const rich = make(ri.payload, ri.badges);
  const R = draw(rich);
  const ch = chunks(R.png);
  ok('the picture is a PNG: the signature, then IHDR, IDAT and IEND each with the right checksum, and nothing else in it (no text chunk a name could be hidden in)', R.png.subarray(0, 8).equals(Buffer.from([137, 80, 78, 71, 13, 10, 26, 10])) && ch.length >= 3 && ch[0].type === 'IHDR' && ch[ch.length - 1].type === 'IEND' && ch.slice(1, -1).every((c) => c.type === 'IDAT') && ch.every((c) => c.ok), ch.map((c) => c.type + (c.ok ? '' : '!')).join(' '));
  ok('...1200 by 630, 8 bits of red, green and blue, no interlace', R.png.readUInt32BE(16) === 1200 && R.png.readUInt32BE(20) === 630 && R.png[24] === 8 && R.png[25] === 2 && R.png[28] === 0 && R.px.w === 1200 && R.px.h === 630 && pv.W === 1200 && pv.H === 630 && page.PREVIEW_W === 1200 && page.PREVIEW_H === 630);
  ok('...the same input draws the same bytes, and another version or another name draws others', Buffer.compare(R.png, draw(rich).png) === 0 && Buffer.compare(R.png, draw(make(Object.assign({}, ri.payload, { displayName: 'Belle' }), ri.badges)).png) !== 0 && Buffer.compare(R.png, draw(rich, { name: 'belle' }).png) !== 0);
  ok('...the parts report what was drawn', R.parts.banner === 'picture' && R.parts.avatar === 'picture' && R.parts.title === 'Bell' && R.parts.bio.join('|') === 'artist makes small loud things' && R.parts.badges === 4 && R.parts.levels === 8, JSON.stringify(R.parts));
  // where: the strip across the top is 300 high (the banner), the round picture's middle is at 164, 298 and is 200 across with a white ring of 8 round it, the words start at x 308
  ok('the round picture\'s middle is her picture (the test picture\'s middle colour), a white ring of 8 pixels runs round it, and under the strip beside it is white', near(at(R, 164, 298), [90, 165, 215], 10) && near(at(R, 164 - 104, 298), WHITE, 3) && near(at(R, 164, 298 - 104), WHITE, 3) && near(at(R, 164 + 104, 298 + 30), WHITE, 3) && near(at(R, 20, 500), WHITE, 0) && near(at(R, 700, 610), WHITE, 0));
  ok('the strip is her banner cut to the middle and filled to the width (spot colours of the test banner, within 10)', [[300, 40], [700, 60], [1100, 120], [450, 250]].every(([x, y]) => { const k = 300 / 168, sx = Math.floor((1200 - 1200 / k) / 2 + x / k), sy = Math.floor(y / k); return near(at(R, x, y), [250 - (sy >> 1), 200 + ((sx >> 6) & 7) * 6, 215 + (((sx + sy) >> 5) & 3) * 8], 10); }));
  ok('the name, the address line, the bio and the badges are drawn in the column that starts at 308: ink in each row band', ink(R, 308, 316, 1144, 378) > 2000 && ink(R, 308, 382, 1144, 418) > 1000 && ink(R, 308, 436, 1144, 475) > 800 && ink(R, 308, 490, 1144, 540) > 5000, [ink(R, 308, 316, 1144, 378), ink(R, 308, 382, 1144, 418), ink(R, 308, 436, 1144, 475), ink(R, 308, 490, 1144, 540)].join(' '));
  ok('...and nothing is drawn right of the column (56 pixels of margin), in the last 50 rows, or in the blank left of the words under the round picture', ink(R, 1146, 316, 1200, 630) === 0 && ink(R, 0, 580, 1200, 630) === 0 && ink(R, 0, 410, 300, 630) === 0);

  // ================================================================================================================
  // 2. The words
  // ================================================================================================================
  let r = draw(make({ displayName: '田中太郎', bio: 'x' }, []));
  ok('a display name with a letter the font lacks gives way to the web name (always plain letters)', r.parts.title === 'bell', r.parts.title);
  r = draw(make({ displayName: 'Ada Lovelace', pronouns: 'she/her' }, []));
  ok('a plain display name is the title; the address line has the pronouns after a dot', r.parts.title === 'Ada Lovelace' && ink(r, 308, 382, 1144, 418) > 1000);
  ok('the address line is name@host, then a dot and the pronouns', r.parts.address === 'bell@keo.example \u00b7 she/her', r.parts.address);
  r = draw(make({ displayName: 'Ada' }, []));
  ok('...with no pronouns it is name@host alone', r.parts.address === 'bell@keo.example', r.parts.address);
  r = draw(make({ displayName: 'Ada', pronouns: 'they/\u5f7c' }, []));
  ok('pronouns with a letter the font lacks are left out whole (not drawn with the letter missing)', r.parts.address === 'bell@keo.example', r.parts.address);
  r = draw(make({ displayName: 'Ada' }, []), { host: 'a'.repeat(24) + '.' + 'b'.repeat(60) + '.example.org' });
  ok('an address too long for the column is cut with an ellipsis and stays inside it', r.parts.address.endsWith('\u2026') && pv.measure(r.parts.address, 28, false) <= 836 && ink(r, 1146, 380, 1200, 420) === 0, r.parts.address);
  const long = 'Bartholomew Maximilian Featherstonehaugh-Cholmondeley';
  r = draw(make({ displayName: long }, []));
  ok('a long name is cut with an ellipsis and does not reach the right margin', r.parts.title.endsWith('\u2026') && r.parts.title.length < long.length && pv.measure(r.parts.title, 54, true) <= 836 && ink(r, 1146, 316, 1200, 378) === 0, r.parts.title);
  r = draw(make({ displayName: 'Ada', bio: 'first line\nsecond  line\n\n\tthird line' }, []));
  ok('a bio\'s line breaks, tabs and runs of spaces become single spaces', r.parts.bio.join('|') === 'first line second line third line', JSON.stringify(r.parts.bio));
  r = draw(make({ displayName: 'Ada', bio: 'word '.repeat(60) }, []));
  ok('a long bio is cut to two lines, the last ending in an ellipsis, each inside the column', r.parts.bio.length === 2 && r.parts.bio[1].endsWith('\u2026') && r.parts.bio.every((l) => pv.measure(l, 28, false) <= 836), JSON.stringify(r.parts.bio).slice(0, 200));
  r = draw(make({ displayName: 'Ada', bio: 'I like 嫌い spiders' }, []));
  ok('a bio stops at its first letter the font lacks, with an ellipsis (nothing is cut out of the middle of a sentence)', r.parts.bio.join('|') === 'I like\u2026', JSON.stringify(r.parts.bio));
  r = draw(make({ displayName: 'Ada', bio: '嫌い' }, []));
  ok('...a bio of nothing the font has is not drawn at all', r.parts.bio.length === 0 && ink(r, 308, 436, 1144, 475) === 0);
  r = draw(make({ displayName: 'Ada', pronouns: 'ça/ñ', bio: 'Café – “quoted” ’s…' }, []));
  ok('Latin accents and the usual punctuation are drawn: the bio comes through whole', r.parts.bio.join('|') === 'Café – “quoted” ’s…', JSON.stringify(r.parts.bio));
  // hostile words are only ever shapes: the picture holds no text chunk, and markup, quotes, an override of text direction or a lone surrogate half do not stop the drawing
  const hostile = ['<script>alert(1)</script>', '"><svg onload=alert(1)>', '\u202eevil\u202c', 'a\u0000b\u0007c', '\ud800 alone', '\u200b\u200d', 'x'.repeat(400)];
  let bad = '';
  const raw = (fields, badges) => ({ man: { v: 1, did: 'did:keo:previewtest', seq: 1, time: '2026-12-23T10:00:00.000Z', items: Object.keys(fields).map((k) => ({ kind: 'field', id: k, value: fields[k] })).concat((badges || []).map((b, i) => ({ kind: 'badge', id: 'b' + i, value: b }))) }, avatar: null, banner: null });
  for (const s of hostile) { try { const h = draw(raw({ displayName: s, pronouns: s, bio: s }, [{ kind: 'place', label: s }, { kind: 'transit', label: s, agency: s, color: s, textColor: s }, { kind: 'team', label: s, abbr: s, color: '#zzzzzz' }])); if (!h.px || chunks(h.png).some((c) => !['IHDR', 'IDAT', 'IEND'].includes(c.type))) bad += JSON.stringify(s.slice(0, 20)) + ' '; } catch (e) { bad += JSON.stringify(s.slice(0, 20)) + ': ' + e.message + ' '; } }
  ok('hostile words in every place a word is drawn (name, pronouns, bio, badge labels, agencies, short names, colours; markup, quotes, text-direction overrides, control characters, a lone surrogate, a very long run) draw a picture and never a chunk of text', bad === '', bad);
  { // a short name for a library over the manifest's own limit (which the page's checker would have refused) is cut to four letters, so that it stays inside the 48-wide stamp
    const lib = (abbr) => draw(raw({ displayName: 'Ada' }, [{ kind: 'library', label: 'Library', abbr }]));
    ok('a library\'s short name over its limit is cut to four letters (the card is the same as with those four)', Buffer.compare(lib('ABCDEFGHIJKLMNOPQRSTUVWXYZ').png, lib('ABCD').png) === 0 && Buffer.compare(lib('ABCD').png, lib('ABCE').png) !== 0);
  }
  ok('...also a field that is not text at all (a number, a list, an object, nothing) and a badge with no label', (() => { try { return !!draw(raw({ displayName: 42, pronouns: ['a'], bio: { x: 1 } }, [{ kind: 'place' }, { kind: 'transit' }, { kind: 'library' }, {}])).px; } catch (e) { return e.message; } })() === true);

  // ================================================================================================================
  // 3. The badges
  // ================================================================================================================
  const one = (b) => draw(make({ displayName: 'Ada' }, [b]));
  const colour = (h) => [parseInt(h.slice(1, 3), 16), parseInt(h.slice(3, 5), 16), parseInt(h.slice(5, 7), 16)];
  const row = (r) => [308, 430, 1150, 570];
  r = one({ id: 'place01', kind: 'place', label: 'Oslo', visibility: 'anyone' });
  ok('a place is the pale pink pill with the pin', r.parts.badges === 1 && count(r, ...row(r), colour('#fbe4ee'), 1) > 3000 && count(r, ...row(r), colour('#C2447F'), 30) > 20, String(r.parts.badges));
  r = one({ id: 'school1', kind: 'school', label: 'Mission High', color: '#2F6B3B', textColor: '#FFFFFF', visibility: 'anyone' });
  ok('a school is the person\'s colour with the shield and white words', r.parts.badges === 1 && count(r, ...row(r), colour('#2F6B3B'), 1) > 3000 && count(r, ...row(r), WHITE, 0) > 100);
  r = one({ id: 'transit1', kind: 'transit', agency: 'BART', label: 'Orange Line', color: '#F7941D', textColor: '#1A1A1A', visibility: 'anyone' });
  ok('a transit line is its colour, with the agency\'s part darkened', r.parts.badges === 1 && count(r, ...row(r), colour('#F7941D'), 1) > 2000 && count(r, ...row(r), [Math.round(0xF7 * 0.76), Math.round(0x94 * 0.76), Math.round(0x1D * 0.76)], 2) > 500);
  r = one({ id: 'team0001', kind: 'team', label: 'Valkyries', abbr: 'GSV', color: '#B19CD9', textColor: '#1A1A1A', visibility: 'anyone' });
  ok('a team is its colour with a round crest in its text colour... the crest is the white of the text colour', r.parts.badges === 1 && count(r, ...row(r), colour('#B19CD9'), 1) > 2000 && count(r, ...row(r), colour('#1A1A1A'), 6) > 300);
  r = one({ id: 'library1', kind: 'library', label: 'Mission Library', abbr: 'SFPL', visibility: 'anyone' });
  ok('a library is the cream round stamp with the dashed ring (it is 48 across)', r.parts.badges === 1 && count(r, ...row(r), colour('#fbf4e6'), 1) > 1000 && count(r, ...row(r), colour('#7d5c33'), 20) > 100);
  r = draw(make({ displayName: 'Ada' }, [{ id: 'place01', kind: 'place', label: '東京, Japan', visibility: 'anyone' }, { id: 'school1', kind: 'school', label: 'Oslo High', color: '#2F6B3B', textColor: '#FFFFFF', visibility: 'anyone' }]));
  ok('a badge with a letter the font lacks is left out whole (not drawn as ", Japan"), the other is drawn', r.parts.badges === 1 && count(r, ...row(r), colour('#fbe4ee'), 1) === 0 && count(r, ...row(r), colour('#2F6B3B'), 1) > 3000, String(r.parts.badges));
  const manyB = []; for (let i = 0; i < 20; i++) manyB.push({ id: 'badge' + String(i).padStart(3, '0'), kind: 'transit', label: String(10 + i), color: '#1D4E89', textColor: '#FFFFFF', visibility: 'anyone' });
  r = draw(make({ displayName: 'Ada' }, manyB));
  const more = colour('#efecf4');
  ok('twenty badges: as many as fit in one line are drawn and a grey "+n" pill ends the row, inside the margin', r.parts.badges > 5 && r.parts.badges < 20 && count(r, ...row(r), more, 1) > 800 && ink(r, 1146, 480, 1200, 560) === 0, String(r.parts.badges));
  ok('...and the pill says how many were left out', r.parts.more === 20 - r.parts.badges && r.parts.more > 0, r.parts.badges + ' drawn, +' + r.parts.more);
  r = draw(make({ displayName: 'Ada' }, manyB.slice(0, 3)));
  ok('three small badges all fit and there is no "+n" pill', r.parts.badges === 3 && r.parts.more === 0 && count(r, ...row(r), more, 1) === 0);
  { // however wide the badges are, every one is either drawn or counted in the pill, and nothing is drawn right of the column
    let bad = '', pills = 0;
    for (let n = 1; n <= 38; n += 3) {
      const bs = []; for (let i = 0; i < 20; i++) bs.push({ id: 'badge' + String(i).padStart(3, '0'), kind: 'school', label: 'W'.repeat(n + (i % 5)), color: '#2F6B3B', textColor: '#FFFFFF', visibility: 'anyone' });
      const w = draw(make({ displayName: 'Ada' }, bs));
      if (w.parts.more) pills++;
      if (w.parts.badges + w.parts.more !== 20 || ink(w, 1146, 430, 1200, 570) !== 0) bad += 'labels of ' + n + ': ' + w.parts.badges + ' drawn, +' + w.parts.more + ', ink in the margin ' + ink(w, 1146, 430, 1200, 570) + '; ';
    }
    ok('twenty badges of every width from 1 to 38 letters: each is drawn or counted by the pill (drawn + the number in the pill is 20), and the margin right of the column stays empty (' + pills + ' of the 13 widths needed the pill)', bad === '' && pills > 5, bad);
  }
  r = one({ id: 'school1', kind: 'school', label: 'Mission High', color: '#2F6B3B', textColor: '#FFFFFF', visibility: 'anyone' });
  { // the words sit in the middle of the pill, as a browser puts them: the pill's rows are read down a column beside the shield, the words' rows across their length
    const x0 = 308, fillC = colour('#2F6B3B'); let pt = -1, pb = -1, tt = -1, tb = -1;
    for (let y = 430; y < 570; y++) if (near(at(r, x0 + 12, y), fillC, 2)) { if (pt < 0) pt = y; pb = y; }
    const textEnd = Math.floor(x0 + 46.5 + pv.measure('Mission High', 18.75, true));
    for (let y = pt; y <= pb; y++) for (let x = x0 + 48; x < textEnd; x++) if (at(r, x, y)[0] > 180) { if (tt < 0) tt = y; tb = y; }
    ok('the words of a badge sit in the middle of its pill (the pill ' + pt + ' to ' + pb + ', the words ' + tt + ' to ' + tb + ')', pt > 0 && pb - pt >= 40 && tt > pt && tb < pb && Math.abs((tt + tb) / 2 - (pt + pb) / 2) <= 4);
  }
  r = draw(make({ displayName: 'Ada' }, []));
  ok('no badges: no row at all', r.parts.badges === 0 && r.parts.more === 0 && ink(r, 308, 440, 1144, 600) === 0);
  { // the ground of the strip (what shows where the page's lines are not) is the page's own banner ground
    const tally = new Map(); for (let y = 0; y < 300; y += 3) for (let x = 600; x < 1200; x += 3) { const k = at(r, x, y).join(); tally.set(k, (tally.get(k) || 0) + 1); }
    const top = [...tally.entries()].sort((a, b) => b[1] - a[1])[0][0];
    ok('the strip\'s ground colour is the page\'s own (' + page.GROUND + ')', top === colour(page.GROUND).join(), top);
  }

  // ================================================================================================================
  // 4. What cannot be read is left out and not guessed at
  // ================================================================================================================
  const jpg = fs.readFileSync(path.join(__dirname, 'helpers', 'avatar-fixture.jpg'));
  const prog = Buffer.from(jpg); for (let i = 0; i + 1 < prog.length; i++) if (prog[i] === 0xff && prog[i + 1] === 0xc0) { prog[i + 1] = 0xc2; break; }
  const webp = Buffer.concat([Buffer.from('RIFF'), Buffer.from([0x20, 0, 0, 0]), Buffer.from('WEBPVP8 '), Buffer.alloc(40)]);
  const withPics = (a, b) => { const mm = make({ displayName: 'Ada', avatarUrl: dataUrl('image/' + a[0], a[1]), bannerUrl: dataUrl('image/' + b[0], b[1]) }, []); return draw(mm); };
  r = withPics(['jpeg', jpg], ['jpeg', jpg]);
  ok('a JPEG picture and a JPEG banner are both read', r.parts.avatar === 'picture' && r.parts.banner === 'picture');
  r = withPics(['webp', webp], ['webp', webp]);
  ok('a WebP picture is a plain light disc and a WebP banner is the page\'s own lines (neither is read)', r.parts.avatar === 'unread' && r.parts.banner === 'lines' && near(at(r, 164, 298), [0xe8, 0xe6, 0xec], 1), JSON.stringify(r.parts));
  r = withPics(['jpeg', jpg], ['jpeg', prog]);
  ok('a progressive JPEG banner is the page\'s own lines, the picture still read', r.parts.avatar === 'picture' && r.parts.banner === 'lines');
  r = draw(make({ displayName: 'Ada' }, []));
  ok('with none the round picture is the blockie of the DID and the banner the page\'s own lines', r.parts.avatar === 'blockie' && r.parts.banner === 'lines');
  { // a picture that says it is huge is refused before anything is made for it, and damaged bytes are refused: the lines are drawn, nothing throws, and it takes no longer than usual
    const hugePng = Buffer.from(codec.pngEncode(2, 2, Buffer.alloc(12))); hugePng.writeUInt32BE(100000, 16); hugePng.writeUInt32BE(100000, 20); hugePng.writeUInt32BE(codec.crc32(hugePng.subarray(12, 29)), 29);
    const rr = draw(null, { banner: hugePng, avatar: Buffer.from('not a picture at all') });
    ok('a banner that says it is 100000 pixels square and a "picture" that is not one are left out at once: the lines and the blockie are drawn', rr.parts.banner === 'lines' && rr.parts.avatar === 'blockie' && rr.ms < 3000, JSON.stringify(rr.parts) + ' ' + rr.ms);
    const bytes = draw(null, { avatar: Buffer.from('not a picture at all'), manifest: make({ displayName: 'Ada', avatarUrl: dataUrl('image/jpeg', jpg) }).man });
    ok('...bytes that are not the picture the manifest names give a plain disc, not a failure', bytes.parts.avatar === 'unread');
    // the pixel cap (4 megapixels, a memory cap) at the card: a flat picture is a few KB of bytes that the manifest takes, so a card can be asked to decode a very large one
    const flat = (w, h) => Buffer.from(codec.pngEncode(w, h, Buffer.alloc(w * h * 3, 150)));
    const over = draw(make({ displayName: 'Ada', avatarUrl: dataUrl('image/png', flat(2001, 2000)), bannerUrl: dataUrl('image/png', flat(2001, 2000)) }, []));
    ok('a picture and a banner of 2001 x 2000 (over 4 megapixels) are left out: a plain disc and the page\'s own lines, the card still drawn', over.parts.avatar === 'unread' && over.parts.banner === 'lines' && over.px.w === 1200 && over.px.h === 630, JSON.stringify(over.parts));
    const edge = draw(make({ displayName: 'Ada', avatarUrl: dataUrl('image/png', flat(2000, 2000)), bannerUrl: dataUrl('image/png', flat(2000, 2000)) }, []));
    ok('...and the same two at exactly 2000 x 2000 are read and drawn', edge.parts.avatar === 'picture' && edge.parts.banner === 'picture', JSON.stringify(edge.parts));
  }

  // ================================================================================================================
  // 5. How big the file is and how long it takes
  // ================================================================================================================
  const smooth = draw(make({ displayName: 'Photo', bio: 'smooth', avatarUrl: dataUrl('image/png', noise(160, 160, 0)), bannerUrl: dataUrl('image/png', noise(1240, 168, 0)) }, []));
  const grainy = draw(make({ displayName: 'Photo', bio: 'a photograph', avatarUrl: dataUrl('image/png', noise(160, 160, 1)), bannerUrl: dataUrl('image/png', noise(1240, 168, 1)) }, []));
  ok('a smooth picture keeps every level and is within the budget (' + smooth.png.length + ' bytes against ' + pv.BUDGET + ')', smooth.parts.levels === 8 && smooth.png.length <= pv.BUDGET, JSON.stringify(smooth.parts) + ' ' + smooth.png.length);
  ok('a grainy photograph (a banner of 1240 x 168 that is itself over 240,000 bytes) would be over the budget at full colour, so the strip is drawn with fewer levels and the file is within it (' + grainy.png.length + ' bytes, ' + grainy.parts.levels + ' bits)', grainy.parts.levels < 8 && grainy.png.length <= pv.BUDGET && grainy.parts.banner === 'picture', JSON.stringify(grainy.parts) + ' ' + grainy.png.length);
  ok('...the words are the same under the fewer levels (ink as before at the name, the bio and the margin still empty)', ink(grainy, 308, 316, 1144, 378) > 1500 && ink(grainy, 1146, 316, 1200, 630) === 0 && near(at(grainy, 700, 610), WHITE, 0) && near(at(grainy, 164 - 104, 298), WHITE, 0));
  { // toRgb: only the strip and the round picture lose levels, and white stays white
    const cv = pv.newCanvas(1200, 630, WHITE); for (let i = 0; i < 1200 * 630; i++) { cv.d[i * 3] = (i * 7) % 256; cv.d[i * 3 + 1] = (i * 13) % 256; cv.d[i * 3 + 2] = 255; }
    const full = pv.toRgb(cv, 0), five = pv.toRgb(cv, 5);
    const pix = (b, x, y) => Array.from(b.subarray((y * 1200 + x) * 3, (y * 1200 + x) * 3 + 3));
    const allowed = new Set(Array.from({ length: 32 }, (_, k) => Math.round(k * 255 / 31)));
    let onlyLevels = true, untouched = true;
    for (let x = 0; x < 1200; x += 37) for (const y of [0, 150, 299]) pix(five, x, y).forEach((v) => { if (!allowed.has(v)) onlyLevels = false; });
    for (const [x, y] of [[700, 400], [20, 500], [1000, 629], [300, 305], [55, 350], [273, 350], [164, 407]]) if (pix(five, x, y).join() !== pix(full, x, y).join()) untouched = false;
    ok('five bits: every value in the strip is one of 32 levels, white stays 255, and below the strip the picture is untouched except over the round picture', onlyLevels && pix(five, 5, 5)[2] === 255 && untouched === true && pix(five, 164, 350).join() !== pix(full, 164, 350).join() && pix(five, 164, 350).every((v) => allowed.has(v)));
  }
  // the time: one machine, this run; the host draws one at a time and does nothing else meanwhile, so what is asserted is only a loose ceiling, and the numbers are printed
  const worst = [['a line banner with twenty badges and a long bio', () => draw(make({ displayName: long, bio: 'word '.repeat(60) }, manyB))], ['a grainy photograph', () => draw(make({ displayName: 'P', avatarUrl: dataUrl('image/png', noise(160, 160, 1)), bannerUrl: dataUrl('image/png', noise(1240, 168, 1)) }, []))], ['the rich test page', () => draw(rich)]];
  let slow = '';
  for (const [name, f] of worst) { const x = f(); console.log('     ' + name + ': ' + x.ms.toFixed(0) + ' ms, ' + x.png.length + ' bytes, ' + x.parts.levels + ' bits'); if (x.ms > 4000 || x.png.length > pv.BUDGET) slow += name + ' ' + x.ms.toFixed(0) + ' ms ' + x.png.length + ' bytes; '; }
  ok('the heaviest cases draw in under 4 seconds on this machine (printed above) and stay within the size budget', slow === '', slow);

  // ================================================================================================================
  // 6. The small pieces
  // ================================================================================================================
  const sq = (x0, y0, x1, y1) => [[[x0, y0], [x1, y0], [x1, y1], [x0, y1]]];
  let cov = pv.coverage(4, 4, sq(1, 1, 3, 3));
  ok('coverage: a square on pixel edges covers the four pixels it holds completely and nothing else', [5, 6, 9, 10].every((i) => cov[i] === 1) && [0, 1, 2, 3, 4, 7, 8, 11, 12, 13, 14, 15].every((i) => cov[i] === 0), Array.from(cov).join());
  cov = pv.coverage(4, 4, sq(0.5, 0.5, 2.5, 2.5));
  ok('...a square half a pixel off covers the corner pixel by a quarter, the edge pixels by a half and the middle by all', Math.abs(cov[0] - 0.25) < 1e-6 && Math.abs(cov[1] - 0.5) < 1e-6 && Math.abs(cov[4] - 0.5) < 1e-6 && Math.abs(cov[5] - 1) < 1e-6 && Math.abs(cov[10] - 0.25) < 1e-6, Array.from(cov).slice(0, 12).join());
  cov = pv.coverage(4, 4, [sq(1, 1, 3, 3)[0].slice().reverse()]);
  ok('...the other way round (the winding of the outline) gives the same', [5, 6, 9, 10].every((i) => cov[i] === 1) && cov[0] === 0);
  const disc = pv.flatten(pv.parsePath('M50 0A50 50 0 1 1 50 100A50 50 0 1 1 50 0Z'), 1, 1, 0, 0), dc = pv.coverage(100, 100, disc);
  let area = 0; dc.forEach((v) => { area += v; });
  ok('a circle written as two arcs has the area of a circle of that size within 0.3%: ' + area.toFixed(0) + ' of ' + (Math.PI * 2500).toFixed(0), Math.abs(area - Math.PI * 2500) / (Math.PI * 2500) < 0.003);
  let thrown = '';
  try { pv.parsePath('M 0 0 L 5'); } catch (e) { thrown = e.message; }
  ok('a path command with the wrong number of numbers is an error, not a guess', /wrong number/.test(thrown), thrown);
  const seg = pv.parsePath('m1 1 2 0 0 2z');
  ok('a relative move followed by more pairs draws lines to them (the implicit line-to)', JSON.stringify(seg) === JSON.stringify([['M', 1, 1], ['L', 3, 1], ['L', 3, 3], ['Z']]), JSON.stringify(seg));
  ok('measure, fit and wrap: a width in pixels, text cut with an ellipsis to fit, words wrapped to the width', Math.abs(pv.measure('Bell', 54, true) - 'Bell'.split('').reduce((a, c) => a + font.w700[c.codePointAt(0)][0], 0) * 54 / font.upm) < 1e-9 && pv.fit('Bell', 54, true, 10000) === 'Bell' && pv.fit('Bell Bell Bell', 54, true, 150).endsWith('\u2026') && pv.measure(pv.fit('Bell Bell Bell', 54, true, 150), 54, true) <= 150 && pv.wrap('a b c d e f g h', 28, false, 40, 2).length === 2);
  { const one1 = pv.wrap('one two three four five six seven', 28, false, 200, 1);
    ok('wrap: one line asked for gives one line, ending in an ellipsis when words are left; a text that fits is not cut', one1.length === 1 && one1[0].endsWith('\u2026') && pv.wrap('one two', 28, false, 800, 2).join('|') === 'one two' && pv.wrap('', 28, false, 800, 2).length === 0, JSON.stringify(one1)); }
  ok('drawable: runs of white space become one space and letters the font lacks are taken out', pv.drawable(' a \n\n b\t日本c ', false) === 'a b c' && pv.drawable('', true) === '' && pv.drawable(null, true) === '');
  ok('hslToRgb turns the blockie\'s colour text into the numbers a browser makes (red, a pale blue, grey)', pv.hslToRgb('hsl(0,100%,50%)').join() === '255,0,0' && pv.hslToRgb('hsl(210,50%,50%)').join() === '64,128,191' && pv.hslToRgb('hsl(120,0%,50%)').join() === '128,128,128' && (() => { try { pv.hslToRgb('red'); return false; } catch (e) { return true; } })());
  ok('the card has no check on the host, no file read but the font, and no module that is not Node\'s own or this host\'s: nothing here can reach out', (() => { const src = fs.readFileSync(path.join(__dirname, '..', 'lib', 'previewimage.js'), 'utf8'), req = [...src.matchAll(/require\('([^']+)'\)/g)].map((m) => m[1]); return req.every((x) => ['fs', 'path', './imagecodec.js', './page.js'].includes(x)) && !/https?:|child_process|net'|dgram/.test(src.replace(/\/\/.*$/gm, '')); })());
  done('previewimage');
})().catch((e) => { console.error('FAIL the previewimage test stopped: ' + (e && e.stack || e)); process.exit(1); });
