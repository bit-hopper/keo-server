'use strict';
// The CHECKER's own script, run in a VISITOR's browser (served at /check/check.js, only to the page lib/check.js makes). It is the one new piece of logic in "Check it yourself";
// everything that judges a signature is the code the host itself uses (vendor/keo-did.js, keo-pq.js, keo-manifest.js and lib/statement.js, served byte for byte beside it).
//
// WHAT IT DOES, when the visitor presses the button and not before: loads those files, fetches /manifest of this name (the signed statement that carries the manifest), judges
// the statement as of the moment it was signed, reads the manifest with the manifest's own rules, hashes each picture, asks the host whose identity it shows for the name, and writes the
// outcome into the page. Nothing leaves the browser except plain GETs to the host this page came from. Nothing is stored.
//
// WHAT IT MUST NOT DO: put anything that came from the network into the page as markup (every value goes in with textContent), load anything from another address, send anything
// anywhere, or say more than was checked. It does not know whether a number is the newest, whether the identity is the person, or whether the host is honest about THIS file.
(function () {
  'use strict';
  var root = document.getElementById('keo-check');
  if (!root) return;
  var name = root.getAttribute('data-name'), base = root.getAttribute('data-base');
  var LOAD = root.getAttribute('data-load').split(' ');
  var HELLO_KEYS = root.getAttribute('data-hello').split(' ');
  var btn = document.getElementById('keo-run'), known = document.getElementById('keo-known'), result = document.getElementById('keo-result');
  var verdictHead = document.getElementById('keo-verdict'), verdictText = document.getElementById('keo-verdict-text');
  var details = document.getElementById('keo-details'), did = document.getElementById('keo-did'), meta = document.getElementById('keo-meta'), signed = document.getElementById('keo-signed');
  var steps = {};
  [].forEach.call(root.querySelectorAll('[data-step]'), function (li) { steps[li.getAttribute('data-step')] = li; });
  var last = null;                                   // what the last run found, so that typing in the "known identity" box can judge again without another run

  function mark(id, ok, why) {
    var li = steps[id];
    li.setAttribute('data-ok', ok);
    li.querySelector('.why').textContent = why || '';
  }
  function Fail(step, why) { var e = new Error(why); e.step = step; return e; }
  function Could(why) { var e = new Error(why); e.could = true; return e; }
  function Nothing() { var e = new Error('Nothing is published at this name, so there is nothing to check.'); e.nothing = true; return e; }

  var when = function (t) { return new Date(t).toISOString().slice(0, 16).replace('T', ' ') + ' UTC'; };
  var shortDid = function (d) { return d.length > 36 ? d.slice(0, 20) + '…' + d.slice(-12) : d; };

  // ---- fetching: same address only, no cookies, no stored copy
  function get(path) {
    return fetch(path, { credentials: 'omit', cache: 'no-store', redirect: 'error' }).then(function (r) { return r; }, function () { throw Could('Could not reach the host just now.'); });
  }
  function getJson(path) {
    return get(path).then(function (r) { return r.text().then(function (t) { var j = null; try { j = JSON.parse(t); } catch (e) { /* not JSON */ } return { status: r.status, json: j }; }); });
  }

  function loadAll() {
    return LOAD.reduce(function (p, f) {
      return p.then(function () {
        return new Promise(function (res, rej) {
          var s = document.createElement('script');
          s.src = '/check/' + f;
          s.onload = res;
          s.onerror = function () { rej(Could('A file this check needs (' + f + ') did not load.')); };
          document.head.appendChild(s);
        });
      });
    }, Promise.resolve());
  }

  // The host's own address as a statement names it (hello.aud): on host/@name it is this page's origin; on name.host it is the origin one label up.
  function audience() {
    if (base) return location.origin;
    return location.protocol + '//' + location.host.replace(/^[^.]+\./, '');
  }

  function check() {
    var KS = window.keoStatement, M = window.keoManifest, v = null, m = null, j = null;
    return getJson(base + '/manifest').then(function (r) {
      if (r.status === 404) throw Nothing();
      if (r.status !== 200) throw Could('The host answered with an error (' + r.status + ').');
      j = r.json;
      var st = j && j.statement;
      if (!j || typeof j !== 'object' || !st || !st.msg || !st.bundle || !Number.isSafeInteger(j.seq)) throw Fail('data', 'The host\'s answer is not the signed data a host sends.');
      mark('data', 'ok', '');
      var h = st.msg.hello, t = Date.parse(h && h.time);
      if (!(t > 0)) throw Fail('signature', 'The statement has no valid time.');
      // "as of the moment it was signed": the certificate must have stood then. This visitor has no log book, so a removal the host learned of later is not known here.
      return KS.verifyStatement(st.msg, st.bundle, { audience: audience(), purposes: [M.PURPOSE], now: t, received: t });
    }).then(function (res) {
      v = res;
      if (!v.ok) throw Fail('signature', v.error);
      mark('signature', 'ok', '');
      var h = j.statement.msg.hello;
      Object.keys(h).forEach(function (k) { if (HELLO_KEYS.indexOf(k) < 0) throw Fail('meaning', 'The statement says more than a publication does.'); });
      if (h.name !== name) throw Fail('meaning', 'The statement is for a different name.');
      try { m = M.check(h.manifest); } catch (e) { throw Fail('meaning', 'The manifest is not acceptable: ' + (e && e.message || e)); }
      if (m.did !== v.did) throw Fail('meaning', 'The manifest is of another identity than the one that signed.');
      if (m.seq !== j.seq) throw Fail('meaning', 'The host says this is version ' + j.seq + ', but the signed manifest is version ' + m.seq + '.');
      mark('meaning', 'ok', '');
      var pcs = m.items.filter(function (it) { return it.hash; });
      return pcs.reduce(function (p, it) {
        return p.then(function () {
          return get(base + '/pieces/' + it.hash).then(function (r) {
            if (r.status !== 200) throw Fail('pieces', 'The host does not give the ' + it.kind + ' the manifest names (answer ' + r.status + ').');
            return r.arrayBuffer().then(function (buf) {
              try { M.verifyPiece(it, new Uint8Array(buf)); } catch (e) { throw Fail('pieces', e && e.message || 'A picture is not the one the manifest names.'); }
            });
          });
        });
      }, Promise.resolve()).then(function () { mark('pieces', 'ok', pcs.length ? '' : 'There are no pictures to check.'); });
    }).then(function () {
      return getJson(base ? '/.well-known/keo/id/' + name : '/.well-known/keo/id').then(function (r) {
        var a = r.json && r.json.record && r.json.record.attestation;
        if (r.status !== 200 || !a || typeof a.did !== 'string') throw Fail('host', 'The host does not show an identity for this name.');
        if (a.did !== v.did) throw Fail('host', 'The host shows ' + shortDid(a.did) + ' for this name, but the page was signed by ' + shortDid(v.did) + '.');
        mark('host', 'ok', '');
        last = { did: v.did, seq: m.seq, time: Date.parse(j.statement.msg.hello.time), items: m.items };
      });
    });
  }

  // ---- what the signed data is, as plain text lines
  var LABEL = { displayName: 'Name', pronouns: 'Pronouns', bio: 'Bio', links: 'Links', sunSign: 'Sun sign', moonSign: 'Moon sign', risingSign: 'Rising sign', ethAddress: 'Wallet address', socialAccounts: 'Accounts' };
  function describe(it) {
    var v = it.value, lines = [];
    function add(k, t) { lines.push([k, t]); }
    if (it.kind === 'field') {
      if (typeof v === 'string') add(LABEL[it.id] || it.id, v);
      else if (Array.isArray(v)) add(LABEL[it.id] || it.id, v.map(function (x) { return x && x.platform ? x.platform + ': ' + x.url : (x && x.label ? x.label + ' (' + x.url + ')' : x && x.url); }).join('\n'));
      else add(LABEL[it.id] || it.id, JSON.stringify(v));
    } else if (it.kind === 'orbit') {
      if (v && v.status && v.status.label) add('Status', (v.status.emoji ? v.status.emoji + ' ' : '') + v.status.label);
      if (v && v.spotlights && v.spotlights.length) add('Spotlights', v.spotlights.map(function (s) { return s.label + ': @' + s.handle; }).join('\n'));
    } else if (it.kind === 'badge') add('Badge', [v.agency, v.label].filter(Boolean).join(' ') + ' (' + v.kind + ')');
    else if (it.kind === 'picture' || it.kind === 'banner') add(it.kind === 'picture' ? 'Picture' : 'Banner', it.mime.slice(6) + ', ' + Math.ceil(it.size / 1024) + ' KB, matches its hash');
    else if (it.kind === 'theme') add('Home theme', String(v));
    return lines;
  }

  function fill() {
    details.hidden = false;
    // the identity, number and date
    did.textContent = last.did;
    meta.textContent = 'Version ' + last.seq + ' · signed ' + when(last.time);
    while (signed.firstChild) signed.removeChild(signed.firstChild);
    last.items.forEach(function (it) {
      describe(it).forEach(function (p) {
        var li = document.createElement('li'), k = document.createElement('span'), t = document.createElement('span');
        k.className = 'k'; t.className = 'v'; k.textContent = p[0]; t.textContent = p[1];
        li.appendChild(k); li.appendChild(t); signed.appendChild(li);
      });
    });
  }

  // The verdict is judged here from what the last run found and the box, so that typing an identity in the box after a run changes it at once.
  function judge() {
    if (!last) return;
    var typed = known.value.trim();
    if (typed) mark('known', typed === last.did ? 'ok' : 'fail', typed === last.did ? '' : 'That is a different identity from the one that signed.');
    else { steps.known.setAttribute('data-ok', 'pending'); steps.known.querySelector('.why').textContent = ''; }
    steps.known.hidden = !typed;
    var bad = typed && typed !== last.did;
    result.setAttribute('data-state', bad ? 'failed' : 'verified');
    verdictHead.textContent = bad ? 'This is not the identity you gave' : 'The signature checks out';
    verdictText.textContent = bad
      ? 'The page was signed correctly, but by a different identity from the one you typed. Do not take it for that person\'s page.'
      : 'Your browser checked that the data this host serves for this name was signed by the identity below, and that its pictures are the signed ones. It did not compare the host\'s drawn page with it: read the data that was signed, below, against the page.';
  }

  function failed(e) {
    result.hidden = false;
    var state = e.nothing ? 'nothing' : e.could ? 'could-not' : 'failed';
    result.setAttribute('data-state', state);
    verdictHead.textContent = e.nothing ? 'Nothing to check' : e.could ? 'Could not check' : 'This did not check out';
    verdictText.textContent = e.message || 'Something went wrong.';
    if (e.step) {
      mark(e.step, 'fail', e.message);
      var seen = false;
      Object.keys(steps).forEach(function (k) { if (k === e.step) seen = true; else if (seen && steps[k].getAttribute('data-ok') === 'pending') steps[k].setAttribute('data-ok', 'skipped'); });
    }
    last = null;
  }

  function run() {
    btn.disabled = true;
    last = null;
    result.hidden = false;
    result.setAttribute('data-state', 'running');
    verdictHead.textContent = 'Checking…';
    verdictText.textContent = '';
    details.hidden = true;
    did.textContent = ''; meta.textContent = ''; while (signed.firstChild) signed.removeChild(signed.firstChild);
    Object.keys(steps).forEach(function (k) { steps[k].setAttribute('data-ok', 'pending'); steps[k].querySelector('.why').textContent = ''; });
    steps.known.hidden = true;
    return Promise.resolve().then(function () {
      if (!(window.crypto && window.crypto.subtle)) throw Could('Your browser does not let this page do cryptography. That usually means the page was not opened over a secure connection.');
      return loadAll();
    }).then(check).then(function () { fill(); judge(); }).catch(failed).then(function () { btn.disabled = false; btn.textContent = 'Run the check again'; });
  }

  btn.addEventListener('click', run);
  known.addEventListener('input', judge);
})();
