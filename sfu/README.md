# keo-sfu

An optional call relay for a keo host: a selective forwarding unit (mediasoup) in **its own process**. It lives in this folder of the keo-server repository but is a separate package (its own package.json, .npmrc and node_modules), so the host key never shares a process with media code and keo-server itself stays dependency-free. Nothing in keo-server's own code or tests loads anything from here.

Status (2026-12-10): slice 2 of 4. One relay runs rooms of up to 8 people over signalling it defines itself; tickets come from a keo-server host. **Not for anyone but developers**: the media is not yet end-to-end encrypted (slice 3), and the relay refuses to start unless told `--allow-unencrypted-media`.

## Pieces

- `lib/protocol.js` the ops a person may ask and the events they are told, with limits and validation. `lib/room.js` the rules (media-agnostic; one person's calls are taken one at a time). `lib/engine-mediasoup.js` the media server behind the interface written at the end of room.js. `lib/relay.js` the HTTP face: `GET /v1/events` (server-sent events, bearer ticket) and `POST /v1/rpc` (bearer session id). `lib/worker-bin.js` and `scripts/fetch-worker.mjs` the hash-checked media worker program.
- `vendor/relay-ticket.js` is a byte copy of keo-server's `lib/relay-ticket.js` (do not edit here).
- `client/keo-sfu-client.mjs` the browser side (uses mediasoup-client). `bin/keo-sfu.js` the command line. `--exit-when-stdin-closes` makes the program end when the input it was started with is closed: the keo desktop app (the keo-desktop repository, `lib/relay.js`) starts it that way, so a relay does not outlive the app. The app makes its own tickets with the same `vendor/relay-ticket.js`, under the host label `keo.test`; see its README and keo-server DESIGN.md section 20.

## Run

```
npm install                      # .npmrc turns install scripts off: mediasoup's own install would download and RUN a program with no check
npm run fetch-worker             # downloads the worker for this platform, checks both hashes against worker-hashes.json, runs nothing
node bin/keo-sfu.js init --secret relay.secret
node bin/keo-sfu.js run --host <the keo host's name> --secret relay.secret --allow-unencrypted-media [--announce-ip <public ip>] [--rtc-ports 40000-40199]
keo-server ... --relay-secret relay.secret --relay-url https://<where members reach the relay>
```

Recorded workers: mediasoup 3.34.1 on win32-x64 and linux-x64 (kernel 6). A platform with no record gets no worker (`node scripts/fetch-worker.mjs --record` prints the hashes of a download for a person to read and add; this is trust on first use).

## Tests

```
npm test          # no browser, no network: room rules (55), HTTP face (51), worker check (23), vendored file and pins (8) = 137 checks on 2026-12-10 (before the move into keo-server/sfu)
npm test                                                      # run from this folder; the vendored file is also compared with keo-server's lib/relay-ticket.js one level up
node tests/real-call.mjs --n 4 --w 1280 --h 720               # a real host, relay, worker and N headless browsers on loopback (needs a folder holding node_modules/playwright-core, KEO_PLAYWRIGHT_DIR, default ../../keowebputer; see the file's header)
```

### What was run (2026-12-10, one machine, headless browser, loopback)

- `npm test`: 137 of 137. A single-breakage run of relay.js and room.js (13 breakages) was caught by a named check for 12; the 13th (the relay refusing a stream when the sessions exceed rooms times people) is redundant with the room limits by reading, not proved. The first pass missed two real gaps (no test of audio-only admission; a broken mutation made no failure appear) and both were closed.
- `tests/real-call.mjs`: 4 people at 1280x720 (25 of 25), 3 at 960x540 (25 of 25), 8 at 960x540 (25 of 25), each one run. It checks that every page takes everybody's audio and video, that video really arrives as three simulcast layers, that asking for a layer gives that picture size (and the relay says which layer it settled on), what the relay refuses, that a person leaving drops their streams, and that the media server holds nothing afterwards. A single-breakage run of the engine (4 breakages): 3 caught by a named check; the fourth (closePeer leaving transports open) printed nothing in the batch run and was caught by a named check when run alone, the batch blank is unexplained.
- Measured on the way, with their weaknesses: at 1280x720 four pages each received three streams at median 29.8 fps and 2.4 Mb/s (min 24.2 fps) with the machine 50% busy; at 960x540 eight pages each received seven streams at median 19.2 fps (min 15.1) with the machine 83% busy. **These are not relay capacity**: all browsers and the relay share one machine, the camera is a drawn canvas, and the 8-person run was limited by the browsers' own decoding and encoding. For capacity see research/sfu-spike (slice 1) in the keowebputer repository.
- A finding: the browser sends at most two simulcast layers for a picture of 640x360 or smaller (its own limits per resolution), so a three-layer test needs 960x540 or more. A `ssrc 1234` stream in the receiving page's statistics is mediasoup's bandwidth probe, not somebody's video.

### Not shown

A real camera or microphone, a second machine or a real network (no packet loss, NAT or TLS), a browser other than the one used, a removed member being cut off mid-call (the host does not tell the relay), frame encryption (slice 3), last-N and speaker rules (slice 4), the linux worker running under this package (only its hash is recorded here), any capacity figure.
