'use strict';
// Whom to take audio and video from in a big call (client/keo-lastn.mjs): the choice alone, with no network and no browser.
const path = require('node:path');
const { pathToFileURL } = require('node:url');
const { ok, done } = require('./helpers/check.js');

(async () => {
  const { chooseForwarded } = await import(pathToFileURL(path.join(__dirname, '..', 'client', 'keo-lastn.mjs')).href);
  const P = (ids, o) => ids.split('').map((id) => Object.assign({ peer: id, audio: true, video: true }, (o && o[id]) || {}));
  const choose = (o) => chooseForwarded(Object.assign({ others: P('abcdef'), speakers: [], pinned: null, prev: null, limits: { audio: 3, video: 4 } }, o));
  const j = (x) => x.join('');

  // ---- nobody has spoken: the first few in join order, so a quiet call still shows people
  { const r = choose();
    ok('with nobody speaking, the first people in join order fill the limits', j(r.audio) === 'abc' && j(r.video) === 'abcd');
    ok('...a call smaller than the limits takes everybody', j(choose({ others: P('ab') }).video) === 'ab' && j(choose({ others: P('ab') }).audio) === 'ab');
    ok('...an empty call takes nobody', choose({ others: [] }).video.length === 0); }

  // ---- speakers come first, then the people chosen last time
  { const r = choose({ speakers: ['e', 'f'] });
    ok('people speaking are chosen before anybody else, in the relay\'s order, and the rest fill up in join order', j(r.audio) === 'efa' && j(r.video) === 'efab');
    const r2 = choose({ speakers: ['d'], prev: { audio: ['e', 'a', 'b'], video: ['e', 'a', 'b', 'c'] } });
    ok('a newcomer who speaks displaces the one claimed least (the last of the previous choice), not the ones chosen before', j(r2.video) === 'deab' && j(r2.audio) === 'dea');
    const r3 = choose({ speakers: [], prev: r2 });
    ok('when nobody is speaking any more the last choice is kept (the last N speakers stay)', j(r3.audio) === j(r2.audio) && j(r3.video) === j(r2.video));
    const r4 = choose({ speakers: ['d', 'c', 'b'], prev: r3 });
    ok('...until three newer speakers push the old ones out of the audio limit of three', j(r4.audio) === 'dcb'); }

  // ---- pinned
  { const r = choose({ pinned: 'f', speakers: ['b'] });
    ok('the pinned person is always among the video, before the speakers', j(r.video).startsWith('fb') && r.video.length === 4);
    ok('...but not among the audio just for being pinned', j(r.audio) === 'bac');
    ok('...and is the only one taken at the best layer when more than two video streams flow', j(r.full) === 'f');
    const r2 = choose({ pinned: 'zzz' });
    ok('a pinned person who is not in the call is ignored', j(r2.video) === 'abcd');
    const r3 = choose({ pinned: 'e', prev: r });
    ok('pinning somebody else brings them in at once, and the one claimed least goes', j(r3.video) === 'efba'); }

  // ---- layers
  { ok('with more than two video streams and nobody pinned, the person speaking most recently is the one at the best layer', j(choose({ speakers: ['c', 'a'] }).full) === 'c');
    ok('...with nobody speaking and nobody pinned, nobody is at the best layer', choose().full.length === 0);
    ok('with two or fewer video streams everybody is at the best layer', j(choose({ others: P('ab') }).full) === 'ab' && j(choose({ others: P('abcdef'), limits: { audio: 3, video: 2 } }).full) === 'ab');
    ok('...the number is a setting', j(choose({ others: P('abc'), fullUpTo: 3 }).full) === 'abc' && choose({ others: P('abc'), fullUpTo: 0 }).full.length === 0);
    ok('the person speaking who has no video is not given the best layer', j(choose({ others: P('abcdef', { c: { video: false } }), speakers: ['c', 'e'] }).full) === 'e'); }

  // ---- who sends what
  { const o = P('abcd', { a: { audio: false }, b: { video: false } });
    const r = choose({ others: o, limits: { audio: 2, video: 2 } });
    ok('a person who sends no audio is not chosen for audio and one who sends no video is not chosen for video, and the next in line takes the place', j(r.audio) === 'bc' && j(r.video) === 'ac');
    ok('somebody who has nothing at all is never chosen', j(choose({ others: P('abc', { b: { audio: false, video: false } }) }).audio) === 'ac'); }

  // ---- the odd inputs
  { ok('speakers who are not in the call (the person choosing, or somebody who left) are ignored', j(choose({ speakers: ['me', 'e', 'gone'] }).video) === 'eabc');
    ok('a limit of zero chooses nobody', choose({ limits: { audio: 0, video: 0 } }).video.length === 0);
    ok('a person named twice in the claims is chosen once', j(choose({ speakers: ['a', 'a', 'b'], prev: { audio: ['a'], video: ['a', 'b'] } }).video) === 'abcd');
    const others = P('abc'), sp = ['c'], prev = { audio: ['a'], video: ['a'] };
    const before = JSON.stringify([others, sp, prev]);
    choose({ others, speakers: sp, prev });
    ok('the inputs are not changed', JSON.stringify([others, sp, prev]) === before); }

  done('lastn');
})().catch((e) => { console.error(e); process.exit(1); });
