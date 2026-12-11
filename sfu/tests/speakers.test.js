'use strict';
// Who is speaking (lib/speakers.js): the list the relay keeps from the media server's reports of loud audio. No media, no timers: the clock is a number the test moves.
const { ok, done } = require('./helpers/check.js');
const { Speakers } = require('../lib/speakers.js');

const L = (s) => s.list().join(',');

// ---- entering, order, and what is reported
{ const s = new Speakers({ max: 3, holdMs: 1000 });
  ok('nobody is speaking at first and nothing changed', L(s) === '' && s.change() === false && s.nextExpiry() === null);
  ok('somebody reported loud is active, and that is a change', s.report(['a'], 0) === true && L(s) === 'a');
  ok('the same report again is no change', s.report(['a'], 100) === false && L(s) === 'a');
  ok('a newcomer goes to the front, the one already active keeps their place behind', s.report(['b'], 200) === true && L(s) === 'b,a');
  ok('a person already active who is loud again does not move to the front', s.report(['a'], 300) === false && L(s) === 'b,a');
  ok('two reported at once: the loudest (first in the report) ends up in front', (() => { const t = new Speakers({ max: 3, holdMs: 1000 }); t.report(['x', 'y'], 0); return L(t) === 'x,y'; })());
  ok('a report of nobody changes nothing while the hold lasts', s.report([], 500) === false && L(s) === 'b,a');
}

// ---- the hold
{ const s = new Speakers({ max: 3, holdMs: 1000 });
  s.report(['a'], 0); s.report(['b'], 600);
  ok('a person is still active up to the hold after they were last loud', s.expire(1000) === false && L(s) === 'b,a');
  ok('...and not a moment after (the hold is "more than holdMs")', s.expire(1001) === true && L(s) === 'b');
  ok('...the other goes at its own time', s.expire(1600) === false && s.expire(1601) === true && L(s) === '');
  ok('a person who was loud again later was kept (the hold counts from the last report)', (() => { const t = new Speakers({ holdMs: 1000 }); t.report(['a'], 0); t.report(['a'], 900); return t.expire(1500) === false && L(t) === 'a'; })());
  ok('nextExpiry is the moment the first of them stops counting', (() => { const t = new Speakers({ holdMs: 1000 }); t.report(['a'], 0); t.report(['b'], 600); return t.nextExpiry() === 1001; })());
  ok('...and is null once nobody is active', (() => { const t = new Speakers({ holdMs: 1000 }); t.report(['a'], 0); t.expire(5000); return t.nextExpiry() === null; })());
  ok('a report also drops the ones whose hold ran out, so a report is enough to keep the list right', (() => { const t = new Speakers({ holdMs: 1000 }); t.report(['a'], 0); return t.report(['b'], 2000) === true && L(t) === 'b'; })());
}

// ---- the cap
{ const s = new Speakers({ max: 2, holdMs: 10000 });
  s.report(['a'], 0); s.report(['b'], 100);
  ok('over the cap, the one who was loud longest ago goes', s.report(['c'], 200) === true && L(s) === 'c,b');
  ok('...the one who keeps talking stays while a quiet one goes', (() => { const t = new Speakers({ max: 2, holdMs: 10000 }); t.report(['a'], 0); t.report(['b'], 100); t.report(['a'], 200); t.report(['c'], 300); return L(t) === 'c,a'; })());
  ok('three at once over a cap of two: the quietest of the report does not make it', (() => { const t = new Speakers({ max: 2, holdMs: 10000 }); t.report(['x', 'y', 'z'], 0); return L(t) === 'x,y'; })());
  ok('the cap defaults to three and the hold to two seconds', (() => { const t = new Speakers(); t.report(['a', 'b', 'c', 'd'], 0); return t.max === 3 && t.holdMs === 2000 && t.list().length === 3; })());
}

// ---- removing, and what a caller may do with the answer
{ const s = new Speakers({ max: 3, holdMs: 1000 });
  s.report(['a', 'b'], 0);
  ok('removing somebody who left changes the list; removing somebody who is not there does not', s.remove('a') === true && L(s) === 'b' && s.remove('a') === false && s.remove('nobody') === false);
  ok('...and a removed person who is heard again comes back as a newcomer', s.report(['a'], 10) === true && L(s) === 'a,b');
  const out = s.list(); out.push('zzz');
  ok('the list handed out is a copy', L(s) === 'a,b');
  ok('change() tells a caller only once', (() => { const t = new Speakers(); t.report(['a'], 0); return t.change() === false; })());
}

done('speakers');
