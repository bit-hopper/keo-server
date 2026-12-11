// Whose audio and video a person takes in a call too big to take everybody's: the choice itself, with nothing of the network or the browser in it, so it can be tested alone.
// The relay enforces the LIMITS (how many streams of each kind may flow to one person at once, lib/room.js); this chooses WHICH, and the controller in keo-sfu-client.mjs applies it.
//
//   chooseForwarded({ others, speakers, pinned, prev, limits, fullUpTo }) -> { audio: [peer ids], video: [peer ids], full: [peer ids] }
//     others    [{ peer, audio: bool, video: bool }]    the other people in join order (not the person choosing), and whether each sends audio and video now
//     speakers  [peer id]                               the relay's list of who is speaking, newest first (may name the person choosing: it is ignored)
//     pinned    peer id | null                          somebody this person asked to watch
//     prev      { audio: [peer id], video: [peer id] }  the last choice, in its order (nothing for the first time)
//     limits    { audio, video }                        the most the relay will let flow at once
//     fullUpTo  number (2)                              up to this many video streams are all taken at their best layer
// Rules:
//   - the order of claim is: the pinned person (video only), the people speaking now, the people chosen last time, everybody else in join order; the first `limit` of those who
//     send that kind are chosen. So somebody who spoke is kept until somebody else displaces them (the last N speakers), the first words of a person who spoke a moment ago are
//     not lost to the time the relay needs to notice, and a quiet call still shows people instead of nobody.
//   - `full` (the best layer): the pinned person; else the person speaking most recently among those chosen; and everybody, when no more than `fullUpTo` video streams are chosen.
//     Everybody else is taken small.
export function chooseForwarded({ others, speakers, pinned, prev, limits, fullUpTo }) {
  prev = prev || { audio: [], video: [] };
  const known = new Map(others.map((o) => [o.peer, o]));
  const order = (first) => {
    const seen = new Set(), out = [];
    for (const id of [].concat(first, others.map((o) => o.peer))) if (known.has(id) && !seen.has(id)) { seen.add(id); out.push(id); }
    return out;
  };
  const spk = speakers || [];
  const pick = (kind, first, n) => order(first).filter((id) => known.get(id)[kind]).slice(0, Math.max(0, n));
  const audio = pick('audio', [].concat(spk, prev.audio || []), limits.audio);
  const video = pick('video', [].concat(pinned && known.has(pinned) ? [pinned] : [], spk, prev.video || []), limits.video);
  const upTo = fullUpTo === undefined ? 2 : fullUpTo;
  let full = [];
  if (video.length <= upTo) full = video.slice();
  else if (pinned && video.indexOf(pinned) >= 0) full = [pinned];
  else { const s = spk.find((id) => video.indexOf(id) >= 0); if (s) full = [s]; }
  return { audio, video, full };
}
