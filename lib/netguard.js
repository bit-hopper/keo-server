'use strict';
// Keeping the host from being used to reach what only it can reach (SSRF). A signed-in person can ask this host to fetch from a host name they
// chose (mirror.js). Without a guard they could choose a name whose address is this machine, the network behind it, or a cloud provider's
// metadata address, and read what comes back (it is parsed as JSON and part of an error message is returned to them).
//
// The check is made where the connection is made: `lookup` is what node:http hands to the socket, so the address that was checked is the address
// that is connected to (a name that answers one address to a check and another to the connection cannot get through, which is the weakness of
// "resolve, check, then fetch by name"). A name with ANY address that is not public is refused whole, not skipped over.
//
// What counts as public: an IPv4 address outside the special-use ranges below, or an IPv6 address in 2000::/3 that is not documentation, Teredo or
// 6to4 (which can carry an IPv4 address inside; refusing the lot is simpler than reading it). IPv4 inside an IPv6 address (::ffff:a.b.c.d) is judged
// as the IPv4 address. This is a list written from the registries from memory and tested against known members of each range, not against a
// complete registry: a range missing from it is a hole. NOT covered: a public name whose OWN service forwards the request somewhere private.
const dns = require('dns');
const net = require('net');

const V4 = [   // [address, prefix length]
  ['0.0.0.0', 8], ['10.0.0.0', 8], ['100.64.0.0', 10], ['127.0.0.0', 8], ['169.254.0.0', 16], ['172.16.0.0', 12], ['192.0.0.0', 24], ['192.0.2.0', 24],
  ['192.88.99.0', 24], ['192.168.0.0', 16], ['198.18.0.0', 15], ['198.51.100.0', 24], ['203.0.113.0', 24], ['224.0.0.0', 4], ['240.0.0.0', 4]
];
const v4n = (s) => s.split('.').reduce((a, o) => a * 256 + (+o), 0);
function isPublicV4(s) {
  const n = v4n(s);
  for (const [a, p] of V4) { const base = v4n(a), size = 2 ** (32 - p); if (n >= base && n < base + size) return false; }
  return true;
}
// 16 bytes of an IPv6 address, or null if it is not one. Handles "::" and a dotted IPv4 tail; a zone ("%eth0") makes it not an address here.
function parseV6(s) {
  if (net.isIP(s) !== 6) return null;
  let tail = [];
  const dot = s.lastIndexOf('.');
  if (dot >= 0) { const c = s.lastIndexOf(':'); const q = s.slice(c + 1).split('.').map(Number); tail = [q[0] * 256 + q[1], q[2] * 256 + q[3]]; s = s.slice(0, c + 1) + '0:0'; }
  const parts = s.split('::'); if (parts.length > 2) return null;
  const head = parts[0] ? parts[0].split(':') : [], rest = parts.length === 2 && parts[1] ? parts[1].split(':') : [];
  const fill = parts.length === 2 ? 8 - head.length - rest.length : 0;
  if (fill < 0 || (parts.length === 1 && head.length !== 8)) return null;
  const w = head.concat(new Array(fill).fill('0'), rest).map((x) => parseInt(x, 16));
  if (w.length !== 8 || w.some((x) => !(x >= 0 && x <= 0xffff))) return null;
  if (tail.length) { w[6] = tail[0]; w[7] = tail[1]; }
  return w;
}
function isPublicV6(s) {
  const w = parseV6(s); if (!w) return false;
  if (w[0] === 0 && w[1] === 0 && w[2] === 0 && w[3] === 0 && w[4] === 0 && w[5] === 0xffff) return isPublicV4([w[6] >> 8, w[6] & 255, w[7] >> 8, w[7] & 255].join('.'));   // ::ffff:a.b.c.d
  if ((w[0] & 0xe000) !== 0x2000) return false;                                   // only 2000::/3 is global unicast: ::, ::1, fc00::/7, fe80::/10, ff00::/8, 64:ff9b::, 100:: ... are all outside it
  if (w[0] === 0x2001 && w[1] === 0) return false;                                // Teredo 2001::/32
  if (w[0] === 0x2001 && w[1] === 0x0db8) return false;                           // documentation 2001:db8::/32
  if (w[0] === 0x2002) return false;                                              // 6to4 2002::/16
  if (w[0] === 0x3fff && (w[1] & 0xf000) === 0) return false;                     // documentation 3fff::/20
  return true;
}
function isPublicAddress(a) { const k = net.isIP(a); return k === 4 ? isPublicV4(a) : k === 6 ? isPublicV6(a) : false; }

// A `lookup` for http(s).request. `resolve(hostname) -> Promise<[{address, family}]>` is dns by default; a test passes its own. With allowPrivate the
// answer is used as it is (a --dev host on this machine talks to other hosts on this machine).
function guardedLookup(o) {
  o = o || {};
  const resolve = o.resolve || ((h) => dns.promises.lookup(h, { all: true, verbatim: true }));
  return (hostname, options, cb) => {
    if (typeof options === 'function') { cb = options; options = {}; }
    resolve(hostname).then((list) => {
      if (!list || !list.length) return cb(Object.assign(new Error('That name has no address.'), { code: 'ENOTFOUND' }));
      if (!o.allowPrivate) for (const a of list) if (!isPublicAddress(a.address)) return cb(Object.assign(new Error('That name points at an address this host does not connect to (' + a.address + ').'), { code: 'EKEOPRIVATE' }));
      if (options && options.all) return cb(null, list);
      cb(null, list[0].address, list[0].family);
    }, (e) => cb(e));
  };
}
// An address written as a number in a URL never reaches `lookup`, so it is judged here: -> an error text, or null.
function targetError(url, o) {
  if (o && o.allowPrivate) return null;
  let u; try { u = new URL(url); } catch (e) { return 'That is not an address.'; }
  const h = u.hostname.replace(/^\[|\]$/g, '');
  if (net.isIP(h) && !isPublicAddress(h)) return 'That address is not one this host connects to.';
  return null;
}

module.exports = { isPublicAddress, guardedLookup, targetError };
