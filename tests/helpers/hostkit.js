'use strict';
// What every test that talks to a real host needs: a person with a certificate, a statement from them, a signed session request, and a
// call that returns { status, json, text }. `get` returns the host in use now (it changes when a test restarts one); `now` is the clock.
const kd = require('../../vendor/keo-did.js');
const st = require('../../lib/statement.js');
const I = require('./identity.js');

const MIN = 60 * 1000, HOUR = 60 * MIN;
const subtle = globalThis.crypto.subtle, enc = new TextEncoder();

function mkKit(get, now) {
  const call = async (method, p, o) => {
    o = o || {};
    const h = o.host || get();
    const headers = Object.assign({}, o.headers || {}); if (o.auth) headers.authorization = o.auth;
    const body = o.raw !== undefined ? o.raw : o.body === undefined ? undefined : (typeof o.body === 'string' ? o.body : JSON.stringify(o.body));
    const r = await fetch(h.url + p, { method, headers, body });
    const text = await r.text(); let json = null;
    try { json = JSON.parse(text); } catch (e) { /* not JSON */ }
    return { status: r.status, json, text, headers: r.headers };
  };
  // a person whose identity is `age` old, with ONE certificate for these hosts (origins), issued a minute ago
  const person = async (auds, age) => {
    const id = await I.makeIdentity({ time: now() - (age || 2 * HOUR) });
    return { id, cert: await I.signInCert(id, { aud: auds, now: now() - MIN }) };
  };
  const say = (who, aud, fields, o) => I.statement(who.id, who.cert, Object.assign({ aud }, fields), Object.assign({ time: now() }, o));
  const authHeader = async (aud, sid, who, method, p, body, o) => {
    const bytes = body === undefined ? new Uint8Array(0) : enc.encode(body);
    const hello = { v: 1, purpose: 'keo-host-req', aud, sid, method, path: p, bodyHash: kd.b64u(await kd.sha256(bytes)), time: new Date(now()).toISOString(), nonce: kd.b64u(crypto.getRandomValues(new Uint8Array(12))) };
    const key = ((o && o.device) || who.id.dev).pair.privateKey;
    const sig = kd.b64u(new Uint8Array(await subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, key, st.signedBytes(hello))));
    return 'keo-req ' + kd.b64u(enc.encode(JSON.stringify({ hello, sig })));
  };
  return { call, person, say, authHeader };
}
module.exports = { mkKit, MIN, HOUR };
