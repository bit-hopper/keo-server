'use strict';
// The vendored copy of the extension's DID code is byte for byte what VENDOR.json says, and (when KEO_REPO names the extension
// repository) what the extension has now.
const fs = require('fs'), path = require('path'), crypto = require('crypto');
const { ok, done } = require('./helpers/check.js');
const sha = (p) => crypto.createHash('sha256').update(fs.readFileSync(p)).digest('hex');
const recs = JSON.parse(fs.readFileSync(path.join(__dirname, '..', 'vendor', 'VENDOR.json'), 'utf8'));
for (const f of Object.keys(recs)) {
  ok('the vendored ' + f + ' is the one VENDOR.json names', sha(path.join(__dirname, '..', 'vendor', f)) === recs[f].sha256);
  if (process.env.KEO_REPO) {
    const there = path.join(process.env.KEO_REPO, 'shell', f);
    ok('...and the extension repository has the same bytes of ' + f + ' now (else copy it again and run the tests)', sha(there) === recs[f].sha256, 'extension has ' + sha(there));
  } else console.log('skip the comparison of ' + f + ' with the extension repository (KEO_REPO not set)');
}
ok('the host loads the epoch library without the X-Wing file (it only checks shapes)', (() => { try { const e = require('../vendor/keo-epoch.js'); return typeof e.epochError === 'function' && typeof e.bodyError === 'function'; } catch (err) { return false; } })());
done('vendor');
