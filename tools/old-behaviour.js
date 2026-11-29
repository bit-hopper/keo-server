// usage (from the keo-server folder): node tools/old-behaviour.js "<case name>"  -- puts ONE old behaviour back in a copy and runs tests/process.test.js there; shows which named check notices
const fs = require('fs'), path = require('path'), { spawnSync } = require('child_process');
const cases = {
  'name overwrite (no seq check, replace on insert)': ['lib/store.js', [["if (r.changes !== 1) throw", "if (false) throw"], ["WHERE name = ? AND seq = ?", "WHERE name = ? AND ? IS NOT NULL"], ["INSERT INTO handles (name, did, seq, status, record) VALUES (?, ?, ?, ?, ?)'", "INSERT OR REPLACE INTO handles (name, did, seq, status, record) VALUES (?, ?, ?, ?, ?)'"]]],
  'constellation row always upserted': ['lib/store.js', [["(isNew ? this.q.insCx : this.q.putCx).run", "this.q.putCx.run"]]],
  'no unique index on active names': ['lib/store.js', [["CREATE UNIQUE INDEX IF NOT EXISTS handles_active_did ON handles (did) WHERE status = 'active';", ""]]],
  'no retry on a lost race': ['lib/server.js', [["if (/UNIQUE constraint failed/.test(String(e && e.message))) continue; throw e;", "throw e;"]]],
  'no busy timeout': ['lib/store.js', [["PRAGMA busy_timeout = 5000;", ""]]],
};
const name = process.argv[2];
const [file, edits] = cases[name] || (() => { throw new Error('unknown case'); })();
const work = path.join('scratch', 'm4');
fs.rmSync(work, { recursive: true, force: true }); fs.mkdirSync(work, { recursive: true });
for (const d of ['lib', 'tests', 'vendor', 'bin']) fs.cpSync(d, path.join(work, d), { recursive: true });
let s = fs.readFileSync(path.join(work, file), 'utf8');
for (const [a, b] of edits) { if (!s.includes(a)) throw new Error('no match for: ' + a); s = s.replace(a, () => b); }
fs.writeFileSync(path.join(work, file), s);
const r = spawnSync(process.execPath, ['--no-warnings', path.join(work, 'tests', 'process.test.js')], { env: Object.assign({}, process.env, { QUIET: '1' }), encoding: 'utf8', timeout: 200000 });
const out = (r.stdout || '') + (r.stderr || '');
const fails = out.match(/^FAIL .*$/gm) || [];
console.log(name + ': ' + (fails.length ? 'DETECTED by ' + fails.length + ' named check(s): ' + fails[0].slice(0, 150) : (r.status !== 0 ? 'suite failed with NO named check (crash)' : 'NOT detected (suite passed)')));
fs.rmSync(work, { recursive: true, force: true });
