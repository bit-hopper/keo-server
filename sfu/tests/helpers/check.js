'use strict';
// A tiny checker in the style of the extension's tests: named checks, a count at the end, a non-zero exit if any failed.
let passed = 0, failed = 0;
function ok(name, cond, extra) {
  if (!cond) { failed++; console.error('FAIL ' + name + (extra ? ' ' + extra : '')); process.exitCode = 1; }
  else { passed++; if (!process.env.QUIET) console.log('ok   ' + name); }
}
// A check that an async call REFUSES: it must resolve { ok: false } (not throw, not succeed) and, if `needle` is given, say it.
async function refuses(name, promise, needle) {
  let r;
  try { r = await promise; } catch (e) { return ok(name, false, 'threw: ' + e.message); }
  const bad = !r || r.ok !== false || (needle && String(r.error).indexOf(needle) < 0);
  ok(name, !bad, bad ? 'got ' + JSON.stringify(r && (r.ok === false ? r.error : r.ok)).slice(0, 200) : '');
}
function done(label) { console.log(label + ': ' + passed + ' checks passed' + (failed ? ', ' + failed + ' FAILED' : '')); if (failed) process.exitCode = 1; }
module.exports = { ok, refuses, done, counts: () => ({ passed, failed }) };
