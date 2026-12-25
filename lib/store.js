'use strict';
// Everything a host keeps, in one SQLite file (node:sqlite, built into Node 22.5+; it prints an experimental-feature warning).
//
//   handles    one row per name: the host's latest signed record for it (active or released) and the claim it rests on
//   logbook    the longest verified identity log seen for each DID (lib/logbook.js). It must survive a restart: a book that
//              forgets forgets the device removals it exists to remember.
//   cx         one row per constellation this host is HOME for: the light state (member count, head, policy; not the members, event ids or posts),
//              and `listed`: whether its owner put it in this host's listing (0 until they do)
//   members    who is in each of those, one row per member
//   events     the ids of the events taken into those constellations (the duplicate check)
//   entries    the constellation's receipts and statements, in order
//   bundles    authors' proofs (identity log + certificate), stored once and referenced by hash
//   mirrors    copies of constellations whose home is ANOTHER host (federation)
//   mentries   the entries of those copies
//   admins     who runs this host: the owners (at most MAX_OWNERS, lib/admin.js) and the admins an owner added
//   requests   who asked for a name while the host decides by hand, and what the admins answered
//   pub, pub_pieces, pub_pending, pub_chunks   what a person published at host/@name (lib/publish.js): the live manifest statement, its pieces (pictures),
//              a manifest waiting for its pieces, and the pieces' bytes that have come so far
//
// Not for: secrets. The host's signing seed is a file beside the database (server.js), not a row, so a copied database does not
// carry the key.
const { DatabaseSync } = require('node:sqlite');

class Store {
  constructor(file) {
    this.db = new DatabaseSync(file);
    this.db.exec(`
      PRAGMA journal_mode = WAL;
      PRAGMA busy_timeout = 5000;   -- a second process on this file waits for the first one's write instead of failing at once
      CREATE TABLE IF NOT EXISTS meta (k TEXT PRIMARY KEY, v TEXT NOT NULL);
      CREATE TABLE IF NOT EXISTS handles (name TEXT PRIMARY KEY, did TEXT NOT NULL, seq INTEGER NOT NULL, status TEXT NOT NULL, record TEXT NOT NULL);
      CREATE INDEX IF NOT EXISTS handles_did ON handles (did);
      -- one ACTIVE name per identity, enforced by the database so that two host processes on one file cannot both grant a second one
      CREATE UNIQUE INDEX IF NOT EXISTS handles_active_did ON handles (did) WHERE status = 'active';
      CREATE TABLE IF NOT EXISTS logbook (did TEXT PRIMARY KEY, log TEXT NOT NULL);
      CREATE TABLE IF NOT EXISTS cx (name TEXT PRIMARY KEY, cx TEXT NOT NULL, state TEXT NOT NULL);
      CREATE TABLE IF NOT EXISTS entries (cx TEXT NOT NULL, seq INTEGER NOT NULL, entry TEXT NOT NULL, PRIMARY KEY (cx, seq));
      -- every event id taken into a constellation this host is home for: the duplicate check (a replayed event is refused) is a lookup here, so the
      -- cx row does not have to carry every id. The key also makes the database refuse a second copy written by another process.
      CREATE TABLE IF NOT EXISTS events (cx TEXT NOT NULL, id TEXT NOT NULL, seq INTEGER NOT NULL, PRIMARY KEY (cx, id));
      -- who is in each constellation this host is home for, one row per member, so that a post does not rewrite the list. A row is only ever
      -- added (a new member) or deleted (a removal); the key makes the database refuse a second add of one member by another process.
      CREATE TABLE IF NOT EXISTS members (cx TEXT NOT NULL, did TEXT NOT NULL, role TEXT NOT NULL, seq INTEGER NOT NULL, PRIMARY KEY (cx, did));
      -- the hosts that asked to be told when a constellation this host is HOME for takes in an entry (push federation: a poke, then they pull).
      -- "fails" counts pokes that did not get through since the last one that did; a host that stays away is dropped (lib/push.js).
      CREATE TABLE IF NOT EXISTS subs (name TEXT NOT NULL, host TEXT NOT NULL, key TEXT NOT NULL, added INTEGER NOT NULL, fails INTEGER NOT NULL DEFAULT 0, PRIMARY KEY (name, host));
      -- the key change events of a private constellation this host is HOME for, with the sealed copies each commits to: a log entry holds only the commitment,
      -- and a member fetches their own copy and its path from here (lib/server.js). One row per key change.
      CREATE TABLE IF NOT EXISTS epochs (cx TEXT NOT NULL, epoch INTEGER NOT NULL, body TEXT NOT NULL, copies TEXT NOT NULL, PRIMARY KEY (cx, epoch));
      CREATE TABLE IF NOT EXISTS bundles (ref TEXT PRIMARY KEY, bundle TEXT NOT NULL);
      CREATE TABLE IF NOT EXISTS mirrors (host TEXT NOT NULL, name TEXT NOT NULL, cx TEXT NOT NULL, state TEXT NOT NULL, hostkey TEXT NOT NULL, PRIMARY KEY (host, name));
      CREATE TABLE IF NOT EXISTS mentries (host TEXT NOT NULL, cx TEXT NOT NULL, seq INTEGER NOT NULL, entry TEXT NOT NULL, PRIMARY KEY (host, cx, seq));
      -- who runs this host (lib/admin.js): the owners and the admins the owners added. How many owners there may be, and that the last one is never
      -- taken off, are rules of single statements and transactions below (claimOwner, addOwner, removeOwner), so that two processes on one file cannot
      -- break them. Until 2026-12-20 a unique index allowed one owner only; a host made then loses that index when it is opened (below).
      CREATE TABLE IF NOT EXISTS admins (did TEXT PRIMARY KEY, role TEXT NOT NULL, added INTEGER NOT NULL, by TEXT);
      -- who asked for a name while the host decides by hand (registration "approval"), one row per identity: its request, and what the admins said.
      -- status: pending, approved or declined. Nothing of the person's statement is kept: the host only needs to know that this identity asked
      -- for this name, because an approved person claims again with a fresh statement (lib/admin.js says why).
      CREATE TABLE IF NOT EXISTS requests (did TEXT PRIMARY KEY, name TEXT NOT NULL, status TEXT NOT NULL, time INTEGER NOT NULL, decided INTEGER NOT NULL DEFAULT 0, by TEXT);
      CREATE INDEX IF NOT EXISTS requests_name ON requests (name);
      -- what a person published to this host (lib/publish.js). One live manifest per name: the statement that carried it (msg, the proof by reference in
      -- bundles), the sequence number inside it, the statement's own time and its size. Its pieces (the pictures it names) are kept by hash, per name.
      CREATE TABLE IF NOT EXISTS pub (name TEXT PRIMARY KEY, seq INTEGER NOT NULL, time INTEGER NOT NULL, msg TEXT NOT NULL, bundle TEXT NOT NULL, bytes INTEGER NOT NULL);
      CREATE TABLE IF NOT EXISTS pub_pieces (name TEXT NOT NULL, hash TEXT NOT NULL, mime TEXT NOT NULL, size INTEGER NOT NULL, data BLOB NOT NULL, PRIMARY KEY (name, hash));
      -- a manifest that has been taken but whose pieces are not all here yet (at most one per name), the hash of the upload token handed back for it, and when
      -- that token ends. Its pieces' bytes are pub_chunks, appended in order (off is where a chunk starts). A complete piece is ONE row (off 0).
      CREATE TABLE IF NOT EXISTS pub_pending (name TEXT PRIMARY KEY, seq INTEGER NOT NULL, time INTEGER NOT NULL, msg TEXT NOT NULL, bundle TEXT NOT NULL, bytes INTEGER NOT NULL, token TEXT NOT NULL, expires INTEGER NOT NULL);
      CREATE TABLE IF NOT EXISTS pub_chunks (name TEXT NOT NULL, hash TEXT NOT NULL, off INTEGER NOT NULL, data BLOB NOT NULL, PRIMARY KEY (name, hash, off));
    `);
    // A host made before listings has no `listed` column. It is added here, once; every constellation already there stays unlisted (0): a
    // listing is something an owner switches on, never something a host's upgrade does for them.
    // A host made when it had one owner only carries a unique index on the owner role, which would refuse a second owner. It is dropped, once, here.
    // (An OLDER program opened on this file would make the index again, and cannot when two owners exist: it would stop at start. Do not go back
    // to an older program while a host has more than one owner.)
    this.db.exec('DROP INDEX IF EXISTS admins_one_owner');
    if (!this.db.prepare('PRAGMA table_info(cx)').all().some((c) => c.name === 'listed')) this.db.exec('ALTER TABLE cx ADD COLUMN listed INTEGER NOT NULL DEFAULT 0');
    this.db.exec('CREATE INDEX IF NOT EXISTS cx_listed ON cx (name) WHERE listed = 1');
    // the rooms of a constellation, in name order: a room's state names its parent (lib/clog.js). Only rows that have a parent are in the index, so a host with
    // many constellations and few rooms keeps it small, and the state is rewritten for every post without the index changing unless the parent does.
    this.db.exec("CREATE INDEX IF NOT EXISTS cx_parent ON cx (json_extract(state, '$.parent'), name) WHERE json_extract(state, '$.parent') IS NOT NULL");
    const q = (sql) => this.db.prepare(sql);
    this.q = {
      setListed: q('UPDATE cx SET listed = ? WHERE name = ?'), getListed: q('SELECT listed FROM cx WHERE name = ?'),
      // `instr` and not LIKE: a search is plain text, so no character of it is a wildcard. The cursor is the last name of the page before.
      listedAfter: q('SELECT name, state FROM cx WHERE listed = 1 AND name > ? AND instr(name, ?) > 0 ORDER BY name LIMIT ?'),
      roomsAfter: q("SELECT name, cx, state FROM cx WHERE json_extract(state, '$.parent') = ? AND json_extract(state, '$.parent') IS NOT NULL AND name > ? ORDER BY name LIMIT ?"),
      getMeta: q('SELECT v FROM meta WHERE k = ?'), setMeta: q('INSERT INTO meta (k, v) VALUES (?, ?) ON CONFLICT(k) DO UPDATE SET v = excluded.v'),
      getHandle: q('SELECT name, did, seq, status, record FROM handles WHERE name = ?'),
      getHandleOf: q("SELECT name, did, seq, status, record FROM handles WHERE did = ? AND status = 'active'"),
      insHandle: q('INSERT INTO handles (name, did, seq, status, record) VALUES (?, ?, ?, ?, ?)'),
      updHandle: q('UPDATE handles SET did = ?, seq = ?, status = ?, record = ? WHERE name = ? AND seq = ?'),
      delHandleAt: q('DELETE FROM handles WHERE name = ? AND seq = ?'), delRequestFor: q('DELETE FROM requests WHERE did = ? AND name = ?'),
      getBook: q('SELECT log FROM logbook WHERE did = ?'), countBook: q('SELECT COUNT(*) AS c FROM logbook'), setBook: q('INSERT INTO logbook (did, log) VALUES (?, ?) ON CONFLICT(did) DO UPDATE SET log = excluded.log'),
      getCx: q('SELECT name, cx, state FROM cx WHERE name = ?'), insCx: q('INSERT INTO cx (name, cx, state) VALUES (?, ?, ?)'), putCx: q('INSERT INTO cx (name, cx, state) VALUES (?, ?, ?) ON CONFLICT(name) DO UPDATE SET cx = excluded.cx, state = excluded.state'),
      putEntry: q('INSERT INTO entries (cx, seq, entry) VALUES (?, ?, ?)'), putEvent: q('INSERT INTO events (cx, id, seq) VALUES (?, ?, ?)'), hasEvent: q('SELECT 1 AS x FROM events WHERE cx = ? AND id = ?'),
      getMember: q('SELECT role, seq FROM members WHERE cx = ? AND did = ?'), putMember: q('INSERT INTO members (cx, did, role, seq) VALUES (?, ?, ?, ?) ON CONFLICT(cx, did) DO UPDATE SET role = excluded.role, seq = excluded.seq'), delMember: q('DELETE FROM members WHERE cx = ? AND did = ?'), putBundle: q('INSERT OR IGNORE INTO bundles (ref, bundle) VALUES (?, ?)'),
      getBundle: q('SELECT bundle FROM bundles WHERE ref = ?'),
      putEpoch: q('INSERT INTO epochs (cx, epoch, body, copies) VALUES (?, ?, ?, ?)'), getEpoch: q('SELECT body, copies FROM epochs WHERE cx = ? AND epoch = ?'), listMembers: q('SELECT did FROM members WHERE cx = ? ORDER BY did'), listOwners: q("SELECT did FROM members WHERE cx = ? AND role = 'owner' ORDER BY did"),
      ownedRooms: q("SELECT c.name AS name, c.cx AS cx FROM cx c JOIN members m ON m.cx = c.cx WHERE json_extract(c.state, '$.parent') = ? AND m.did = ? AND m.role = 'owner' ORDER BY c.name"),
      entriesAfter: q('SELECT seq, entry FROM entries WHERE cx = ? AND seq > ? ORDER BY seq LIMIT ?'),
      getMirror: q('SELECT host, name, cx, state, hostkey FROM mirrors WHERE host = ? AND name = ?'), listMirrors: q('SELECT host, name FROM mirrors ORDER BY host, name'), hasMirror: q('SELECT 1 AS x FROM mirrors WHERE host = ? AND name = ?'), hasCx: q('SELECT 1 AS x FROM cx WHERE name = ?'),
      getSub: q('SELECT host, key, added, fails FROM subs WHERE name = ? AND host = ?'), subsOf: q('SELECT host, key, added, fails FROM subs WHERE name = ? ORDER BY added'), countSubs: q('SELECT COUNT(*) AS c FROM subs WHERE name = ?'),
      putSub: q('INSERT INTO subs (name, host, key, added, fails) VALUES (?, ?, ?, ?, 0) ON CONFLICT(name, host) DO UPDATE SET key = excluded.key, added = excluded.added, fails = 0'),
      failSub: q('UPDATE subs SET fails = fails + 1 WHERE name = ? AND host = ?'), okSub: q('UPDATE subs SET fails = 0 WHERE name = ? AND host = ? AND fails > 0'), delSub: q('DELETE FROM subs WHERE name = ? AND host = ?'),
      putMirror: q('INSERT INTO mirrors (host, name, cx, state, hostkey) VALUES (?, ?, ?, ?, ?) ON CONFLICT(host, name) DO UPDATE SET cx = excluded.cx, state = excluded.state, hostkey = excluded.hostkey'),
      delMEntries: q('DELETE FROM mentries WHERE host = ? AND cx = ?'), delMirror: q('DELETE FROM mirrors WHERE host = ? AND name = ?'), delMeta: q('DELETE FROM meta WHERE k = ?'),
      putMEntry: q('INSERT INTO mentries (host, cx, seq, entry) VALUES (?, ?, ?, ?)'),
      mentriesAfter: q('SELECT seq, entry FROM mentries WHERE host = ? AND cx = ? AND seq > ? ORDER BY seq LIMIT ?'),
      handlesAfter: q('SELECT name, did, seq, status, record FROM handles WHERE name > ? ORDER BY name LIMIT ?'),
      getAdmin: q('SELECT did, role, added, by FROM admins WHERE did = ?'), listAdmins: q("SELECT did, role, added, by FROM admins ORDER BY CASE role WHEN 'owner' THEN 0 ELSE 1 END, added, did"),
      hasOwner: q("SELECT 1 AS x FROM admins WHERE role = 'owner'"), countAdmins: q('SELECT COUNT(*) AS c FROM admins'),
      putAdmin: q('INSERT INTO admins (did, role, added, by) VALUES (?, ?, ?, ?)'), delAdmin: q("DELETE FROM admins WHERE did = ? AND role = 'admin'"),
      countOwners: q("SELECT COUNT(*) AS c FROM admins WHERE role = 'owner'"), listOwnerRows: q("SELECT did, role, added, by FROM admins WHERE role = 'owner' ORDER BY added, did"),
      promoteAdmin: q("UPDATE admins SET role = 'owner' WHERE did = ? AND role = 'admin'"),
      delOwner: q("DELETE FROM admins WHERE did = ? AND role = 'owner' AND (SELECT COUNT(*) FROM admins WHERE role = 'owner') > 1"),
      delAllOwners: q("DELETE FROM admins WHERE role = 'owner'"),
      getRequest: q('SELECT did, name, status, time, decided, by FROM requests WHERE did = ?'), countRequests: q('SELECT COUNT(*) AS c FROM requests'),
      keptFor: q("SELECT 1 AS x FROM requests WHERE name = ? AND status = 'approved' AND did != ?"),
      putRequest: q("INSERT INTO requests (did, name, status, time, decided, by) VALUES (?, ?, 'pending', ?, 0, NULL) ON CONFLICT(did) DO UPDATE SET name = excluded.name, status = 'pending', time = excluded.time, decided = 0, by = NULL"),
      decideRequest: q('UPDATE requests SET status = ?, decided = ?, by = ? WHERE did = ? AND name = ?'), delRequest: q('DELETE FROM requests WHERE did = ?'),
      pruneRequests: q("DELETE FROM requests WHERE (status = 'pending' AND time < ?) OR (status != 'pending' AND decided < ?)"),
      listRequests: q("SELECT did, name, status, time, decided FROM requests ORDER BY CASE status WHEN 'pending' THEN 0 ELSE 1 END, time, did LIMIT ?"),
      // for the admins' views of the host (lib/admin.js): every constellation this host is home for, the copies it keeps, and counts
      cxAfter: q('SELECT name, state, listed FROM cx WHERE name > ? ORDER BY name LIMIT ?'), countCx: q('SELECT COUNT(*) AS c FROM cx'), countListed: q('SELECT COUNT(*) AS c FROM cx WHERE listed = 1'),
      countHandles: q('SELECT status, COUNT(*) AS c FROM handles GROUP BY status'), countMirrors: q('SELECT COUNT(*) AS c FROM mirrors'),
      countPending: q("SELECT COUNT(*) AS c FROM requests WHERE status = 'pending'"),
      // a stopped copy is a `meta` row named fork:<home host>/<name> (lib/mirror.js forkKey); ';' is the character after ':', so this is every key that starts with "fork:"
      forkKeys: q("SELECT k FROM meta WHERE k >= 'fork:' AND k < 'fork;' ORDER BY k"),
      mirrorsAfter: q('SELECT host, name, state FROM mirrors WHERE host > ? OR (host = ? AND name > ?) ORDER BY host, name LIMIT ?'),
      // what people published (lib/publish.js)
      getPub: q('SELECT name, seq, time, msg, bundle, bytes FROM pub WHERE name = ?'), putPub: q('INSERT INTO pub (name, seq, time, msg, bundle, bytes) VALUES (?, ?, ?, ?, ?, ?) ON CONFLICT(name) DO UPDATE SET seq = excluded.seq, time = excluded.time, msg = excluded.msg, bundle = excluded.bundle, bytes = excluded.bytes'), delPub: q('DELETE FROM pub WHERE name = ?'),
      listPieces: q('SELECT hash, mime, size FROM pub_pieces WHERE name = ? ORDER BY hash'), getPiece: q('SELECT hash, mime, size, data FROM pub_pieces WHERE name = ? AND hash = ?'),
      putPiece: q('INSERT OR REPLACE INTO pub_pieces (name, hash, mime, size, data) VALUES (?, ?, ?, ?, ?)'), delPiece: q('DELETE FROM pub_pieces WHERE name = ? AND hash = ?'), delPieces: q('DELETE FROM pub_pieces WHERE name = ?'),
      pieceBytes: q('SELECT COALESCE(SUM(size), 0) AS n FROM pub_pieces WHERE name = ?'),
      getPending: q('SELECT name, seq, time, msg, bundle, bytes, token, expires FROM pub_pending WHERE name = ?'),
      putPending: q('INSERT INTO pub_pending (name, seq, time, msg, bundle, bytes, token, expires) VALUES (?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT(name) DO UPDATE SET seq = excluded.seq, time = excluded.time, msg = excluded.msg, bundle = excluded.bundle, bytes = excluded.bytes, token = excluded.token, expires = excluded.expires'),
      setPendingToken: q('UPDATE pub_pending SET time = ?, token = ?, expires = ? WHERE name = ?'), delPending: q('DELETE FROM pub_pending WHERE name = ?'),
      chunkBytes: q('SELECT COALESCE(SUM(LENGTH(data)), 0) AS n FROM pub_chunks WHERE name = ? AND hash = ?'), chunkBytesAll: q('SELECT COALESCE(SUM(LENGTH(data)), 0) AS n FROM pub_chunks WHERE name = ?'),
      putChunk: q('INSERT INTO pub_chunks (name, hash, off, data) VALUES (?, ?, ?, ?)'), chunksOf: q('SELECT off, data FROM pub_chunks WHERE name = ? AND hash = ? ORDER BY off'),
      delChunksOf: q('DELETE FROM pub_chunks WHERE name = ? AND hash = ?'), delChunks: q('DELETE FROM pub_chunks WHERE name = ?'),
      stalePending: q('SELECT name FROM pub_pending WHERE time < ?')
    };
  }
  // runs fn inside one transaction: all its writes happen or none do
  tx(fn) {
    this.db.exec('BEGIN IMMEDIATE');
    try { const r = fn(); this.db.exec('COMMIT'); return r; } catch (e) { try { this.db.exec('ROLLBACK'); } catch (e2) { /* nothing to undo */ } throw e; }
  }
  close() { this.db.close(); }

  meta(k) { const r = this.q.getMeta.get(k); return r ? r.v : null; }
  setMeta(k, v) { this.q.setMeta.run(k, v); }

  handle(name) { const r = this.q.getHandle.get(name); return r ? Object.assign({}, r, { record: JSON.parse(r.record) }) : null; }
  activeHandleOf(did) { const r = this.q.getHandleOf.get(did); return r ? Object.assign({}, r, { record: JSON.parse(r.record) }) : null; }
  // `expectSeq` is the seq of the record this one replaces (0 for a new name). If somebody else wrote in between (another process on this
  // file), nothing is written and it throws with .conflict = true: two hosts must not both grant one name, or take it from each other.
  putHandle(name, did, seq, status, record, expectSeq) {
    const rec = JSON.stringify(record);
    if (!expectSeq) { try { this.q.insHandle.run(name, did, seq, status, rec); } catch (e) { throw Object.assign(e, { conflict: true }); } return; }
    const r = this.q.updHandle.run(did, seq, status, rec, name, expectSeq);
    if (r.changes !== 1) throw Object.assign(new Error('That name changed while it was being granted.'), { conflict: true });
  }

  // The console's last resort for a NAME (lib/admin.js releaseName): the name's row and everything kept under it (what was published, a manifest waiting for its pieces, its quota
  // override and last-publish time in `meta`, an approved request of the holder for it). Called inside the caller's transaction. `expectSeq` is the record the caller looked at: if
  // somebody wrote the name in between, nothing is removed. -> true when the row was there and is gone. Not for: a person leaving their own name (that is a signed record, kept).
  forgetName(name, expectSeq, metaKeys, holder) {
    if (this.q.delHandleAt.run(name, expectSeq).changes !== 1) return false;
    this.q.delChunks.run(name); this.q.delPending.run(name); this.q.delPieces.run(name); this.q.delPub.run(name);
    for (const k of metaKeys) this.q.delMeta.run(k);
    this.q.delRequestFor.run(holder, name);
    return true;
  }

  // the shape lib/logbook.js wants: get(did) / set(did, log)
  bookStore() {
    const q = this.q;
    return { get: (did) => { const r = q.getBook.get(did); return r ? JSON.parse(r.log) : undefined; }, set: (did, log) => { q.setBook.run(did, JSON.stringify(log)); }, count: () => q.countBook.get().c };
  }

  // the shape hostkey.HostPins wants: get(host) / set(host, key)
  hostPinStore() { return { get: (h) => this.meta('hostpin:' + h) || undefined, set: (h, k) => this.setMeta('hostpin:' + h, k) }; }

  cx(name) { const r = this.q.getCx.get(name); return r ? { name: r.name, cx: r.cx, state: JSON.parse(r.state) } : null; }
  // one accepted entry: the new state, the entry, and the author's proof, together or not at all
  // `isNew`: the constellation did not exist when the caller looked. Then the row is INSERTED, so that two processes starting the same name
  // cannot each write a different constellation id over the other (entries are keyed by id, so their unique key alone would not notice).
  // `changes`: the members this entry set or removed (clog's `changes`), written in the same transaction; none for a state that holds its members.
  // `epochRow`: for a key change, { epoch, body, copies }, kept in the same transaction.
  saveEntry(name, state, entry, bundleRef, bundle, isNew, changes, epochRow) {
    this.tx(() => {
      (isNew ? this.q.insCx : this.q.putCx).run(name, state.cx, JSON.stringify(state));
      for (const c of changes || []) { if (c.remove) this.q.delMember.run(state.cx, c.did); else this.q.putMember.run(state.cx, c.did, c.role, c.seq); }
      this.q.putEntry.run(state.cx, entry.receipt.seq, JSON.stringify(entry));
      this.q.putEvent.run(state.cx, entry.receipt.event, entry.receipt.seq);
      this.q.putBundle.run(bundleRef, JSON.stringify(bundle));
      if (epochRow) this.q.putEpoch.run(state.cx, epochRow.epoch, JSON.stringify(epochRow.body), JSON.stringify(epochRow.copies));
    });
  }
  // Whether the owner has put this constellation in the host's listing. Not part of the log or of the state a mirror could copy: it is this host's own
  // directory, and `setListed` is only called after the host has checked a statement from the constellation's owner (server.js).
  listed(name) { const r = this.q.getListed.get(name); return !!(r && r.listed); }
  setListed(name, on) { return this.q.setListed.run(on ? 1 : 0, name).changes === 1; }
  // The listed constellations whose name holds `text`, in name order, after the name `after` (or from the start), at most `limit` of them:
  // [{ name, state }]. Reads the state only of the rows it returns.
  // The rooms of the constellation named `parent` (state.parent), in name order after `after`, at most `limit`. Everything about who may SEE a room is the caller's.
  roomsAfter(parent, after, limit) { return this.q.roomsAfter.all(parent, after, limit).map((r) => ({ name: r.name, cx: r.cx, state: JSON.parse(r.state) })); }
  listedAfter(text, after, limit) { return this.q.listedAfter.all(after, text, limit).map((r) => ({ name: r.name, state: JSON.parse(r.state) })); }
  // has this event id already been taken into that constellation? (the host passes this to clog as ctx.knows)
  hasEvent(cx, id) { return !!this.q.hasEvent.get(cx, id); }
  // who is in that constellation, as clog wants it (ctx.member): { role, seq } or undefined
  member(cx, did) { const r = this.q.getMember.get(cx, did); return r ? { role: r.role, seq: r.seq } : undefined; }
  // everybody who is in that constellation, in order (clog's ctx.memberList: a key change is checked against it)
  memberList(cx) { return this.q.listMembers.all(cx).map((r) => r.did); }
  // the owners of a constellation (clog's ctx.owners), and the rooms of `parent` that `did` owns, each with the owners it has (clog's ctx.ownsRooms is worked out from these in server.js)
  ownerList(cx) { return this.q.listOwners.all(cx).map((r) => r.did); }
  roomsOwnedBy(parent, did) { return this.q.ownedRooms.all(parent, did).map((r) => ({ name: r.name, cx: r.cx })); }
  // the body and the copies of one key change of a constellation this host is home for, or null
  epoch(cx, n) { const r = this.q.getEpoch.get(cx, n); return r ? { body: JSON.parse(r.body), copies: JSON.parse(r.copies) } : null; }
  entriesAfter(cx, after, limit) { return this.q.entriesAfter.all(cx, after, limit).map((r) => JSON.parse(r.entry)); }
  bundle(ref) { const r = this.q.getBundle.get(ref); return r ? JSON.parse(r.bundle) : null; }

  mirror(host, name) { const r = this.q.getMirror.get(host, name); return r ? { host: r.host, name: r.name, cx: r.cx, state: JSON.parse(r.state), hostKeyZ32: r.hostkey } : null; }
  saveMirror(host, name, hostKeyZ32, state, newEntries, bundles) {
    this.tx(() => {
      this.q.putMirror.run(host, name, state.cx, JSON.stringify(state), hostKeyZ32);
      for (const e of newEntries) this.q.putMEntry.run(host, state.cx, e.receipt.seq, JSON.stringify(e));
      for (const ref of Object.keys(bundles)) this.q.putBundle.run(ref, JSON.stringify(bundles[ref]));
    });
  }
  // drops a copy of another host's constellation, its entries and its stopped flag, together or not at all. -> the flag's text (the proof) or null.
  // Authors' proofs (bundles) stay: they are stored once by hash and other copies may use them.
  dropMirror(host, name, flagKey) {
    return this.tx(() => {
      const m = this.q.getMirror.get(host, name), flag = this.meta(flagKey);
      if (m) { this.q.delMEntries.run(host, m.cx); this.q.delMirror.run(host, name); }
      this.q.delMeta.run(flagKey);
      return flag;
    });
  }
  // the copies this host keeps (host and name only; the state is read one at a time with mirror())
  hasCx(name) { return !!this.q.hasCx.get(name); }   // cheap: does not read the state
  hasMirror(host, name) { return !!this.q.hasMirror.get(host, name); }   // cheap: does not read the copy's state
  listMirrors() { return this.q.listMirrors.all().map((r) => ({ host: r.host, name: r.name })); }

  // who is to be told about a constellation this host is home for. An existing subscriber is renewed even when the list is full; a new one is
  // refused at `max` (and the count is checked inside the transaction, so two requests cannot both take the last place). -> true, or false when full.
  addSub(name, host, key, now, max) {
    return this.tx(() => {
      if (!this.q.getSub.get(name, host) && max && this.q.countSubs.get(name).c >= max) return false;
      this.q.putSub.run(name, host, key, now); return true;
    });
  }
  subsOf(name) { return this.q.subsOf.all(name); }
  // a poke reached the subscriber (clears its failures) or did not (counts one; at `limit` in a row the subscriber is dropped). -> true when dropped.
  subResult(name, host, okay, limit) {
    if (okay) { this.q.okSub.run(name, host); return false; }
    this.q.failSub.run(name, host);
    const s = this.q.getSub.get(name, host);
    if (s && limit && s.fails >= limit) { this.q.delSub.run(name, host); return true; }
    return false;
  }
  mentriesAfter(host, cx, after, limit) { return this.q.mentriesAfter.all(host, cx, after, limit).map((r) => JSON.parse(r.entry)); }

  // names in order after `after`: [{ name, did, seq, status, time }] (the time is the host's own, from the signed record). For the admins' list only.
  handlesAfter(after, limit) { return this.q.handlesAfter.all(after, limit).map((r) => ({ name: r.name, did: r.did, seq: r.seq, status: r.status, time: JSON.parse(r.record).attestation.time })); }

  // ---- who runs the host (lib/admin.js)
  admin(did) { return this.q.getAdmin.get(did) || null; }
  admins() { return this.q.listAdmins.all(); }
  hasOwner() { return !!this.q.hasOwner.get(); }
  countAdmins() { return this.q.countAdmins.get().c; }
  // throws .conflict = true when the identity is already one (the primary key). Owners are NOT made here, so that no owner is made without the
  // rules of claimOwner and addOwner (the code, the cap): asking for the role 'owner' throws.
  addAdmin(did, role, now, by) {
    if (role !== 'admin') throw new Error('Only an admin is added here; owners are made by claimOwner and addOwner.');
    try { this.q.putAdmin.run(did, role, now, by || null); } catch (e) { throw Object.assign(e, { conflict: true }); }
  }
  removeAdmin(did) { return this.q.delAdmin.run(did).changes === 1; }   // an owner is never removed by this
  // the first owner, named by the one-time code. The check and the write are one transaction (BEGIN IMMEDIATE takes the file's write lock, also against
  // another process), so two claims at one moment cannot both be taken. Throws .conflict = true when the host has an owner or the identity is one already.
  claimOwner(did, now) {
    this.tx(() => {
      if (this.hasOwner()) throw Object.assign(new Error('This host already has an owner.'), { conflict: true });
      try { this.q.putAdmin.run(did, 'owner', now, null); } catch (e) { throw Object.assign(e, { conflict: true }); }
    });
  }
  owners() { return this.q.listOwnerRows.all(); }
  ownerCount() { return this.q.countOwners.get().c; }
  // An owner makes somebody else an owner: a new row, or an admin made an owner. At most `max` owners (counted inside the transaction). -> 'added', 'promoted', 'already' or 'full'.
  addOwner(did, now, by, max) {
    return this.tx(() => {
      const have = this.q.getAdmin.get(did);
      if (have && have.role === 'owner') return 'already';
      if (this.q.countOwners.get().c >= max) return 'full';
      if (have) { this.q.promoteAdmin.run(did); return 'promoted'; }
      this.q.putAdmin.run(did, 'owner', now, by || null); return 'added';
    });
  }
  // Takes an owner off the host's people altogether, but only while another owner stays: the count is part of the one statement, so two owners
  // removing each other at the same moment (also in two processes) cannot leave none. -> true when removed.
  removeOwner(did) { return this.q.delOwner.run(did).changes === 1; }
  // The recovery from the console: every owner is taken off (the admins stay). -> the identities removed, oldest first. Called inside the caller's transaction.
  dropAllOwners() { const rows = this.q.listOwnerRows.all(); this.q.delAllOwners.run(); return rows.map((r) => r.did); }

  // ---- requests for a name while the host decides by hand
  request(did) { return this.q.getRequest.get(did) || null; }
  countRequests() { return this.q.countRequests.get().c; }
  // is that name approved for somebody other than `did`? (then nobody else is given it)
  nameKeptFor(name, did) { return !!this.q.keptFor.get(name, did); }
  askForName(did, name, now) { this.q.putRequest.run(did, name, now); }
  // -> true when there was a request of that identity for that name
  decideRequest(did, name, status, now, by) { return this.q.decideRequest.run(status, now, by, did, name).changes === 1; }
  dropRequest(did) { this.q.delRequest.run(did); }
  pruneRequests(pendingBefore, decidedBefore) { this.q.pruneRequests.run(pendingBefore, decidedBefore); }
  requests(limit) { return this.q.listRequests.all(limit); }

  // ---- what the admins see of the constellations and copies (lib/admin.js). Nothing here reads a member or a post.
  // the constellations this host is home for, in name order after `after`: [{ name, state, listed }]
  cxAfter(after, limit) { return this.q.cxAfter.all(after, limit).map((r) => ({ name: r.name, state: JSON.parse(r.state), listed: !!r.listed })); }
  dropMeta(k) { this.q.delMeta.run(k); }
  // the copies of other hosts' constellations that were STOPPED (the home host showed two histories): [{ host, name }]
  stoppedCopies() {
    const out = [];
    for (const r of this.q.forkKeys.all()) { const rest = r.k.slice('fork:'.length), i = rest.indexOf('/'); if (i > 0) out.push({ host: rest.slice(0, i), name: rest.slice(i + 1) }); }
    return out;
  }
  // the copies in (host, name) order after the one given: [{ host, name, state }]
  mirrorsAfter(host, name, limit) { return this.q.mirrorsAfter.all(host, host, name, limit).map((r) => ({ host: r.host, name: r.name, state: JSON.parse(r.state) })); }
  // ---- what people published (lib/publish.js). Every method that changes two tables does it in one transaction. Nothing here judges anything: the caller has.
  pub(name) { const r = this.q.getPub.get(name); return r ? { name: r.name, seq: r.seq, time: r.time, msg: JSON.parse(r.msg), bundle: r.bundle, bytes: r.bytes } : null; }
  pieces(name) { return this.q.listPieces.all(name).map((r) => ({ hash: r.hash, mime: r.mime, size: r.size })); }
  piece(name, hash) { const r = this.q.getPiece.get(name, hash); return r ? { hash: r.hash, mime: r.mime, size: r.size, data: new Uint8Array(r.data) } : null; }
  // what the live publication takes: its statement and its pieces
  liveBytes(name) { const p = this.q.getPub.get(name); return (p ? p.bytes : 0) + this.q.pieceBytes.get(name).n; }
  pending(name) { const r = this.q.getPending.get(name); return r ? { name: r.name, seq: r.seq, time: r.time, msg: JSON.parse(r.msg), bundle: r.bundle, bytes: r.bytes, token: r.token, expires: r.expires } : null; }
  // what a waiting manifest takes now: its statement and the bytes of its pieces that have come
  pendingBytes(name) { const p = this.q.getPending.get(name); return p ? p.bytes + this.q.chunkBytesAll.get(name).n : 0; }
  received(name, hash) { return this.q.chunkBytes.get(name, hash).n; }
  // A manifest waits for its pieces. A different one than before drops the bytes that came for the old one; the same one (a resume) keeps them and only gets a new token.
  setPending(name, row, bundleRef, bundle, keepChunks) {
    this.tx(() => {
      if (!keepChunks) this.q.delChunks.run(name);
      this.q.putPending.run(name, row.seq, row.time, JSON.stringify(row.msg), bundleRef, row.bytes, row.token, row.expires);
      this.q.putBundle.run(bundleRef, JSON.stringify(bundle));
    });
  }
  renewPending(name, time, token, expires) { this.q.setPendingToken.run(time, token, expires, name); }
  dropPending(name) { this.tx(() => { this.q.delChunks.run(name); this.q.delPending.run(name); }); }
  addChunk(name, hash, off, data) { this.q.putChunk.run(name, hash, off, data); }
  // the bytes of one piece as they came, in order (the caller says whether they are the piece)
  chunkData(name, hash) { return Buffer.concat(this.q.chunksOf.all(name, hash).map((r) => Buffer.from(r.data))); }
  dropChunks(name, hash) { this.q.delChunksOf.run(name, hash); }
  // a piece that came whole and was judged: ONE row from then on
  keepWhole(name, hash, data) { this.tx(() => { this.q.delChunksOf.run(name, hash); this.q.putChunk.run(name, hash, 0, data); }); }
  // The waiting manifest becomes the live one, in one transaction: the new statement, the pieces that were still missing (given whole), and no piece the new one does not name.
  commitPub(name, row, bundleRef, bundle, add, keep) {
    this.tx(() => {
      this.q.putBundle.run(bundleRef, JSON.stringify(bundle));
      for (const p of add) this.q.putPiece.run(name, p.hash, p.mime, p.size, p.data);
      for (const have of this.q.listPieces.all(name)) if (keep.indexOf(have.hash) < 0) this.q.delPiece.run(name, have.hash);
      this.q.putPub.run(name, row.seq, row.time, JSON.stringify(row.msg), bundleRef, row.bytes);
      this.q.delChunks.run(name); this.q.delPending.run(name);
    });
  }
  // everything published under a name: when the name is left or moved
  dropPublished(name) { this.tx(() => { this.q.delChunks.run(name); this.q.delPending.run(name); this.q.delPieces.run(name); this.q.delPub.run(name); }); }
  // waiting manifests nothing has touched since `before` (ms): forgotten with their bytes. -> how many
  dropStalePending(before) { const rows = this.q.stalePending.all(before); for (const r of rows) this.dropPending(r.name); return rows.length; }

  // plain counts for the status view
  counts() {
    const by = { active: 0, released: 0, moved: 0 };
    for (const r of this.q.countHandles.all()) if (Object.prototype.hasOwnProperty.call(by, r.status)) by[r.status] = r.c;
    return { names: by, admins: this.countAdmins(), waiting: this.q.countPending.get().c, constellations: this.q.countCx.get().c, listed: this.q.countListed.get().c,
      copies: this.q.countMirrors.get().c, stopped: this.q.forkKeys.all().length };
  }
}

module.exports = { Store };
