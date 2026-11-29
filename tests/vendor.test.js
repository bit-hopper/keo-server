'use strict';
// The vendored copy of the extension's DID code is byte for byte what VENDOR.json says, and (when KEO_REPO names the extension
// repository) what the extension has now.
const fs = require('fs'), path = require('path'), crypto = require('crypto');
const { ok, done } = require('./helpers/check.js');
const sha = (p) => crypto.createHash('sha256').update(fs.readFileSync(p)).digest('hex');
const rec = JSON.parse(fs.readFileSync(path.join(__dirname, '..', 'vendor', 'VENDOR.json'), 'utf8'))['keo-did.js'];
ok('the vendored keo-did.js is the one VENDOR.json names', sha(path.join(__dirname, '..', 'vendor', 'keo-did.js')) === rec.sha256);
if (process.env.KEO_REPO) {
  const there = path.join(process.env.KEO_REPO, 'shell', 'keo-did.js');
  ok('...and the extension repository has the same bytes now (else copy it again and run the tests)', sha(there) === rec.sha256, 'extension has ' + sha(there));
} else console.log('skip the comparison with the extension repository (KEO_REPO not set)');
done('vendor');
