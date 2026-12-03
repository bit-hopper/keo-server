'use strict';
// Names and addresses a host hands out, and how a person's text is read back into one of them. Pure functions, no network.
//
// Three kinds of address, three different jobs:
//   name@host          a handle: who somebody is on that host. It names the DID the host bound to it. It is NOT email.
//   name.host          the same name as a web address: the person's own home page, on an origin of its own.
//   host/c/name        a constellation (a shared space) that lives on that host.
// A name is chosen by the person, granted by the host and never given to a different DID once granted; the DID is what stays. So a name never goes
// into a signed statement as the identity, only as a claim next to the DID.
//
// Names are deliberately narrow: ASCII only, lower case, no double hyphen. That keeps look-alike names (and the "xn--" prefix of
// an encoded international name) out until there is a decision about them.

const RESERVED = new Set([
  'www', 'c', 'api', 'mail', 'admin', 'root', 'keo', 'relay', 'turn', 'stun', 'static', 'assets', 'host', 'hosts', 'help', 'support',
  'about', 'login', 'logout', 'register', 'signin', 'signup', 'inbox', 'outbox', 'me', 'new', 'settings', 'status', 'federation',
  'wellknown', 'well-known', 'ns', 'ns1', 'ns2', 'smtp', 'imap', 'ftp', 'cdn', 'files', 'blog', 'dev', 'test', 'null', 'undefined'
]);
const NAME_RE = /^[a-z0-9][a-z0-9-]{1,30}[a-z0-9]$/;
const LABEL_RE = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;

// null when `name` may be granted, else a sentence for the person.
function nameError(name) {
  if (typeof name !== 'string') return 'A name is text.';
  if (!NAME_RE.test(name)) return 'A name is 3 to 32 letters (a-z), digits and hyphens, and starts and ends with a letter or a digit.';
  if (name.indexOf('--') >= 0) return 'A name has no double hyphen.';
  if (RESERVED.has(name)) return 'That name is kept for the host.';
  return null;
}
// What a person typed, made into the one form a name has (lower case). The result still has to pass nameError.
function canonicalName(text) { return typeof text === 'string' ? text.trim().toLowerCase() : text; }

// A host is a DNS name, optionally with a port. Without `dev` only ordinary public names on the standard port are hosts; with it,
// "localhost", "*.localhost" and IPv4 literals (with a port) are too, which is what a test instance on this machine uses.
function isLocalName(name) { return name === 'localhost' || name.endsWith('.localhost') || /^\d{1,3}(\.\d{1,3}){3}$/.test(name); }
function hostError(host, opts) {
  const dev = !!(opts && opts.dev);
  if (typeof host !== 'string' || host.length === 0 || host.length > 260) return 'A host is a name such as example.org.';
  const m = /^([a-z0-9.-]+)(?::(\d{1,5}))?$/.exec(host);
  if (!m) return 'That is not a host name (lower case letters, digits, dots and hyphens).';
  const name = m[1], port = m[2];
  if (name.length > 253) return 'That host name is too long.';
  const labels = name.split('.');
  if (labels.some((l) => !LABEL_RE.test(l))) return 'That is not a host name.';
  if (port !== undefined && !(+port >= 1 && +port <= 65535 && String(+port) === port)) return 'That port is not valid.';
  if (isLocalName(name)) {
    if (/^\d+(\.\d+){3}$/.test(name) && name.split('.').some((o) => +o > 255)) return 'That is not a host name.';
    return dev ? null : 'A host on this machine is for testing only.';
  }
  if (labels.length < 2) return 'A host needs a domain, such as example.org.';
  if (/^\d+$/.test(labels[labels.length - 1])) return 'A host is a name, not an address.';
  if (port !== undefined && !dev) return 'A host uses the standard port.';
  return null;
}

// The origin a certificate's `aud` and a statement's `aud` must carry for this host: https for a real host, http for a test one.
// Keeping it one function means the signer and the verifier cannot disagree about the spelling.
function originOf(host) {
  if (hostError(host, { dev: false }) === null) return 'https://' + host;
  if (hostError(host, { dev: true }) === null) return 'http://' + host;
  throw new Error('originOf: not a host');
}

// A handle's text form, name@host.
function handleText(name, host) { return name + '@' + host; }

// Reads what a person typed or pasted. Returns { kind, ... } or { error }.
//   'handle'        { name, host }                         name@host
//   'constellation' { name, host }                         host/c/name   (a scheme in front and a slash after are fine)
//   'webhandle'     { name, host, candidate: true }        name.rest  -- only a CANDIDATE: whether `rest` is a host that gives its
//                                                          people a name each is for that host to say (its host record does)
// opts.dev as for hostError.
function parseAddress(text, opts) {
  if (typeof text !== 'string') return { error: 'That is not an address.' };
  let s = text.trim();
  if (s.length === 0 || s.length > 400) return { error: 'That is not an address.' };
  const scheme = /^https?:\/\//i.exec(s);
  if (scheme) s = s.slice(scheme[0].length);
  s = s.replace(/\/+$/, '');
  let m = /^([^@\/\s]+)@([^@\/\s]+)$/.exec(s);
  if (m && !scheme) {
    const name = canonicalName(m[1]), host = m[2].toLowerCase();
    const e = nameError(name) || hostError(host, opts);
    return e ? { error: e } : { kind: 'handle', name, host };
  }
  m = /^([^\/\s@]+)\/c\/([^\/\s@]+)$/.exec(s);
  if (m) {
    const host = m[1].toLowerCase(), name = canonicalName(m[2]);
    const e = hostError(host, opts) || nameError(name);
    return e ? { error: e } : { kind: 'constellation', name, host };
  }
  m = /^([^\/\s@.]+)\.([^\/\s@]+)$/.exec(s);
  if (m) {
    const name = canonicalName(m[1]), host = m[2].toLowerCase();
    const e = nameError(name) || hostError(host, opts);
    return e ? { error: e } : { kind: 'webhandle', name, host, candidate: true };
  }
  return { error: 'That is not an address (try name@host, name.host or host/c/name).' };
}

// The web address of a handle on a host that gives each person a name of their own: name.host, one label below the host. The
// port, if any, stays at the end. Used to check that a web handle is exactly one label below the host, not deeper.
function webHandleOf(name, host) { return name + '.' + host; }
function splitWebHost(hostname, host) {
  const tail = '.' + host;
  if (typeof hostname !== 'string' || !hostname.endsWith(tail)) return null;
  const name = hostname.slice(0, hostname.length - tail.length);
  return nameError(name) === null ? name : null;
}

module.exports = { RESERVED, nameError, canonicalName, hostError, originOf, handleText, parseAddress, webHandleOf, splitWebHost };
