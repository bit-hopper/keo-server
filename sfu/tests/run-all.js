'use strict';
// Runs every *.test.js in this folder, one process each, and prints their summary lines and a total. Exit code 1 if any failed.
// KEO_REPO=<path to the extension repository> also turns on the comparisons with it (vendor, shell-agreement).
const fs = require('fs'), path = require('path'), { spawnSync } = require('child_process');
// KEO_SKIP=scale,process leaves out files whose names contain those words (the breakage check skips the slow ones)
const skip = (process.env.KEO_SKIP || '').split(',').filter(Boolean);
const files = fs.readdirSync(__dirname).filter((f) => f.endsWith('.test.js') && !skip.some((w) => f.indexOf(w) >= 0)).sort();
let bad = 0, total = 0;
for (const f of files) {
  const t0 = Date.now();
  const r = spawnSync(process.execPath, [path.join(__dirname, f)], { env: Object.assign({}, process.env, { QUIET: '1', NODE_NO_WARNINGS: '1' }), encoding: 'utf8' });
  const out = (r.stdout || '') + (r.stderr || '');
  const m = /(\d+) checks passed/.exec(out);
  if (m) total += +m[1];
  const last = out.trim().split('\n').slice(-1)[0];
  if (r.status !== 0 || !m) { bad++; console.log('FAILED ' + f + '\n' + out.trim().split('\n').slice(0, 15).join('\n')); }
  else console.log(f.padEnd(28) + last.padEnd(34) + ((Date.now() - t0) / 1000).toFixed(1) + ' s');
}
console.log((bad ? bad + ' file(s) FAILED; ' : 'all files passed; ') + total + ' checks in ' + files.length + ' files');
process.exitCode = bad ? 1 : 0;
