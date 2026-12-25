'use strict';
// The page a visitor sees at host/@name and name.host (lib/page.js, drawn by lib/server.js): what is written into it and what is never written, the two default
// pictures (the contour banner and the blockie), and the routes, on a real host on a loopback port with a person who published through the real routes
// (tests/helpers/pagekit.js). One machine, no browser (tests/page-browser.test.js looks at it in one); the person is imitated, no passkey.
// KEO_REPO=<the extension repository> also compares the blockie with the kernel's own code, which that repository holds.
const fs = require('fs'), path = require('path'), http = require('http'), zlib = require('zlib');
const { ok, done } = require('./helpers/check.js');
const page = require('../lib/page.js');
const M = require('../vendor/keo-manifest.js');
const { makePublish } = require('../lib/publish.js');
const { kit, richInput, png, dataUrl } = require('./helpers/pagekit.js');

const SEC = 1000;
// every tag and attribute a page may hold; anything else in the text of a page is something the data got in
const TAGS = new Set(['html', 'head', 'meta', 'title', 'style', 'body', 'main', 'div', 'img', 'span', 'h1', 'h2', 'p', 'a', 'svg', 'path', 'rect', 'g', 'section', 'ul', 'li', 'code']);
const ATTRS = new Set(['lang', 'charset', 'name', 'property', 'content', 'class', 'src', 'alt', 'href', 'rel', 'target', 'style', 'title', 'role', 'aria-label', 'aria-hidden', 'xmlns', 'viewBox', 'width', 'height', 'fill', 'd', 'x', 'y', 'stroke', 'stroke-opacity', 'stroke-width', 'stroke-linecap', 'stroke-linejoin', 'shape-rendering', 'preserveAspectRatio', 'fill-opacity']);
function strays(html) {
  const bad = [];
  const body = html.replace(/^<!doctype html>/i, '').replace(/<style>[\s\S]*?<\/style>/, '<style></style>');
  const re = /<\/?([a-zA-Z][a-zA-Z0-9-]*)((?:\s+[^\s=>\/"]+(?:="[^"]*")?)*)\s*\/?>/g;
  let m, last = 0;
  while ((m = re.exec(body))) {
    if (body.slice(last, m.index).indexOf('<') >= 0) bad.push('a < outside a tag: ' + body.slice(last, m.index).slice(0, 60));
    last = re.lastIndex;
    if (!TAGS.has(m[1].toLowerCase())) bad.push('tag ' + m[1]);
    const ar = /\s+([^\s=>\/"]+)(?:="[^"]*")?/g; let am;
    while ((am = ar.exec(m[2]))) if (!ATTRS.has(am[1])) bad.push('attribute ' + am[1]);
  }
  if (body.slice(last).indexOf('<') >= 0) bad.push('a < in the tail');
  return bad;
}
const decode = (s) => s.replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&quot;/g, '"').replace(/&#39;/g, "'").replace(/&amp;/g, '&');
const mk = (items, seq) => M.check({ v: 1, did: 'did:keo:test', seq: seq || 1, time: '2026-12-23T10:00:00.000Z', items });
const f = (id, value) => ({ kind: 'field', id, value });

(async () => {
  setTimeout(() => { console.error('FAIL the page test did not finish within 120 s (a request or a wait hung)'); process.exit(1); }, 120 * SEC).unref();
  // ================================================================================================================
  // 1. What is written into a page
  // ================================================================================================================
  const base = { name: 'bell', host: 'keo.example', did: 'did:keo:abc', base: '/@bell', origin: 'https://keo.example' };
  let h = page.render(Object.assign({ manifest: null }, base));
  ok('nothing published: the page says so and holds the name, the address and the identity', /Nothing is published here yet/.test(h) && /<h1>bell<\/h1>/.test(h) && /bell@keo\.example/.test(h) && /did:keo:abc/.test(h) && !/version \d/.test(h));
  ok('...with the default banner and a drawn round picture, no manifest link', /src="\/@bell\/banner\.svg"/.test(h) && /<div class="avatar"><svg/.test(h) && !/\/manifest/.test(h));
  ok('...and the same text on name.<host> but for where its own pictures are', page.render(Object.assign({ manifest: null }, base, { base: '' })).indexOf('src="/banner.svg"') > 0);
  ok('a page holds no script and nothing from outside: no script tag, no link tag, no frame, no form, no address that is not the host\'s own', !/<script|<link|<iframe|<form|<object|<embed/i.test(h) && !/(src|href)="https?:/i.test(h) && strays(h).length === 0, strays(h).join('; '));
  ok('the policy allows no script, no frame, no form, no base and only the host\'s own pictures', page.CSP === "default-src 'none'; style-src 'unsafe-inline'; img-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'");

  const rich = M.check(M.build({ did: 'did:keo:abc', seq: 4, time: '2026-12-23T10:00:00.000Z', profile: { payload: richInput().payload, visibility: richInput().visibility }, badges: richInput().badges }).manifest);
  h = page.render(Object.assign({ manifest: rich }, base));
  ok('a full manifest: the name, the address with the pronouns, the bio with its line break', /<h1>Bell<\/h1>/.test(h) && /bell@keo\.example · she\/her/.test(h) && /<p class="bio">artist\nmakes small loud things<\/p>/.test(h));
  ok('...the picture and the banner as the person\'s own pieces, named by their hash', h.indexOf('src="/@bell/pieces/' + rich.items.find((i) => i.kind === 'banner').hash + '"') > 0 && h.indexOf('src="/@bell/pieces/' + rich.items.find((i) => i.kind === 'picture').hash + '"') > 0 && !/banner\.svg/.test(h));
  const names = (h.match(/aria-label="[^"]*"/g) || []).map((s) => decode(s.slice(12, -1)));
  ok('...seven badges, in the order of the manifest, each named in full', JSON.stringify(names) === JSON.stringify(['San Francisco, CA', 'Caltrain Express', 'BART Orange Line', '72', 'Valkyries', 'Mission High', 'Mission Library']), JSON.stringify(names));
  ok('...badge colours from the manifest, the agency segment, the team crest with its letters, the stamp\'s tilt', /background:#A6192E;color:#FFFFFF/.test(h) && /class="ag">Caltrain/.test(h) && /class="crest" style="background:#1A1A1A;color:#B19CD9">GSV/.test(h) && /class="b stamp"[^>]*rotate\((-6|5)deg\)/.test(h));
  const signChip = (html, mark) => (html.match(new RegExp('<span class="chip sign"><span class="sy ' + mark + '">([^<]*)</span><span class="e(\\d)">([^<]*)</span></span>')) || []);
  ok('...the status, the three signs, the links (two), the account and the wallet as chips', /Booked/.test(h) && signChip(h, 'sun')[3] === '♍︎ Virgo' && signChip(h, 'moon')[3] === '♏︎ Scorpio' && signChip(h, 'rising')[3] === '♌︎ Leo' && /↗ My site/.test(h) && /↗ example\.net\/shop\//.test(h) && /↗ github/.test(h) && /Wallet 0xab12…ab12/.test(h));
  ok('...each sign has its mark (sun, moon, arrow) and its name coloured by element as the profile card colours it: Virgo earth, Scorpio water, Leo fire', signChip(h, 'sun')[1] === '☉' && signChip(h, 'sun')[2] === '1' && signChip(h, 'moon')[1] === '☽' && signChip(h, 'moon')[2] === '3' && signChip(h, 'rising')[1] === '↑' && signChip(h, 'rising')[2] === '0', JSON.stringify([signChip(h, 'sun'), signChip(h, 'moon'), signChip(h, 'rising')]));
  { // all twelve signs: the element runs fire, earth, air, water round the zodiac, and the four colours are the card's (kernel ProfileCard ELEMENT_RGB)
    const zodiac = ['Aries', 'Taurus', 'Gemini', 'Cancer', 'Leo', 'Virgo', 'Libra', 'Scorpio', 'Sagittarius', 'Capricorn', 'Aquarius', 'Pisces'];
    const el = zodiac.map((z) => { const m = { seq: 1, time: '2026-12-23T10:00:00.000Z', items: [{ kind: 'field', id: 'sunSign', value: z }] }; return signChip(page.render(Object.assign({ manifest: m }, base)), 'sun')[2]; });
    ok('...every one of the twelve signs gets the element of its place in the zodiac (fire, earth, air, water, round and round)', el.join('') === '012301230123', el.join(''));
    const css = (k) => (page.STYLE.match(new RegExp('\\.e' + k + '\\{color:(#[0-9a-f]{6})\\}')) || [])[1];
    ok('...the four element colours are the profile card\'s (196,56,24) (38,120,66) (0,118,148) (95,74,196), the marks are its pink (204,0,87)', [0, 1, 2, 3].map(css).join(' ') === '#c43818 #267842 #007694 #5f4ac4' && /\.chip>\.sy\{[^}]*color:#cc0057/.test(page.STYLE), [0, 1, 2, 3].map(css).join(' '));
    const big = +((page.STYLE.match(/\.chip>\.sy\.sun\{font-size:(\d+)px\}/) || [])[1]), chipPx = +((page.STYLE.match(/\.chip\{[^}]*font-size:(\d+)px/) || [])[1]);
    const stroke = +((page.STYLE.match(/\.chip>\.sy\.moon,\.chip>\.sy\.rising\{-webkit-text-stroke:([\d.]+)px currentColor\}/) || [])[1]);
    ok('...the sun\'s mark is drawn larger than the chip\'s text (its glyph is a small dot); the moon\'s and the arrow\'s are given a stroke to make them thicker (thin glyphs); the sun is not stroked', big > chipPx && stroke > 0 && stroke < 1.5 && !/\.sy\.sun\{[^}]*stroke/.test(page.STYLE), big + ' vs ' + chipPx + ', stroke ' + stroke);
    ok('...a sign that is not one of the twelve draws no chip (a made-up word, a lower-case name)', !/chip sign/.test(page.render(Object.assign({ manifest: { seq: 1, time: '2026-12-23T10:00:00.000Z', items: [{ kind: 'field', id: 'sunSign', value: 'Ophiuchus' }, { kind: 'field', id: 'moonSign', value: 'leo' }] } }, base))));
  }
  ok('...every link opens in a new tab with no opener, no referrer, nofollow', (h.match(/<a class="chip"[^>]*>/g) || []).length === 3 && (h.match(/<a class="chip"[^>]*>/g) || []).every((a) => /rel="noopener noreferrer nofollow ugc" target="_blank"/.test(a)));
  ok('...the spotlights the person named (a label and a name each), no member list', /Spotlights/.test(h) && /<span class="lab">Bestie<\/span><span>@ada@keo\.example<\/span>/.test(h) && !/orbit/i.test(h));
  ok('...version, time, identity and the signed data link at the foot', /version 4/.test(h) && /signed 2026-12-23 10:00 UTC/.test(h) && /<code>did:keo:abc<\/code>/.test(h) && /<a href="\/@bell\/manifest">The signed data<\/a>/.test(h));
  ok('...and again only the allowed tags and attributes', strays(h).length === 0, strays(h).join('; '));
  ok('...the sky, the map, postcards and worlds, which no manifest holds, are not drawn', !/postcard|world|sky|map/i.test(h.replace(/<style>[\s\S]*<\/style>/, '')));

  // ---- the pieces of the page that a broken line of code would leave looking nearly right
  { const hh = page.render(Object.assign({ manifest: null }, base));
    ok('the head asks that no address be sent on to another site, and says the page is light', /<meta name="referrer" content="no-referrer">/.test(hh) && /<meta name="color-scheme" content="light">/.test(hh) && /<meta name="viewport"/.test(hh));
    const av = (did, name) => (page.render({ name: name || 'same', host: 'h', did, base: '', manifest: null }).match(/<div class="avatar">(<svg[\s\S]*?<\/svg>)<\/div>/) || [])[1];
    ok('the blockie on the page is the one made from the person\'s DID (what the app seeds it by), not from the name, and two DIDs have two', av('did:keo:bell') === page.identiconSvg('did:keo:bell') && av('did:keo:zed', 'a') === av('did:keo:zed', 'b') && av('did:keo:bell') !== av('did:keo:zed'));
    const tb = page.badgeHtml({ kind: 'transit', label: '72', color: '#1D4E89', textColor: '#FFFFFF' }), tl = page.badgeHtml({ kind: 'transit', label: 'Express', color: '#1D4E89', textColor: '#FFFFFF' });
    ok('a transit line that is a number is drawn heavier than one that is a word', / num/.test(tb) && !/ num/.test(tl), tb.slice(0, 160) + ' | ' + tl.slice(0, 160));
    // a manifest the page is given directly (not through check), to see the page's own second lock on what an account is
    const raw = { v: 1, did: 'd', seq: 1, time: '2026-12-23T10:00:00.000Z', items: [{ kind: 'field', id: 'socialAccounts', value: [{ platform: 'a b"c', url: 'https://e.org/x' }, { platform: 'github', url: 'https://github.com/x' }] }, { kind: 'field', id: 'ethAddress', value: '0x12' }, { kind: 'field', id: 'links', value: [{ label: 'a', url: 'ftp://e.org/' }] }] };
    const rh = page.render(Object.assign({ manifest: raw }, base));
    ok('an account whose platform is not one plain word is not drawn, a plain one is; a wallet that is not 0x and 40 hex digits and a link that is not http(s) are not drawn', !/a b/.test(rh) && />↗ github</.test(rh) && !/Wallet/.test(rh) && !/ftp:/.test(rh), rh.match(/class="chips">[\s\S]*?<\/div>/) && rh.match(/class="chips">[\s\S]*?<\/div>/)[0].slice(0, 300));
    // the banner: 34 levels (22 on a short one), two weights, two strengths
    let paths = [], widths = new Set(), opac = new Set();
    for (const n of ['p1', 'p2', 'p3', 'p4', 'p5']) { const svg = page.bannerSvg(n); paths.push((svg.match(/<path /g) || []).length); (svg.match(/stroke-width="[^"]+"/g) || []).forEach((x) => widths.add(x)); (svg.match(/stroke-opacity="[^"]+"/g) || []).forEach((x) => opac.add(x)); }
    ok('a banner has 34 levels of lines (at least 28 of them with something to draw, never more than 34)', paths.every((c) => c >= 28 && c <= 34), paths.join(','));
    ok('...in exactly two weights and two strengths (every fifth level heavier and stronger)', widths.size === 2 && opac.size === 2, [...widths].concat([...opac]).join(' '));
    // the memory of made banners
    let made = 0; const get = page.keep(3, (k) => { made++; return { k }; });
    const x1 = get('a'), x2 = get('a'); get('b'); get('c');
    ok('keep: the same key gives the same thing and makes it once', x1 === x2 && made === 3);
    get('d');
    ok('...only the newest 3 are kept: the oldest (a) is let go and made again, the others are not', (() => { const before = made; get('b'); get('c'); get('d'); const none = made === before; get('a'); return none && made === before + 1; })());
  }

  // ---- the tags a link preview reads (a chat app or a feed fetches the page and reads these): a title, a short text, the address and a picture, only what the page shows
  { const pv = (html) => { const o = {}; (html.match(/<meta (?:name|property)="[^"]*" content="[^"]*">/g) || []).forEach((t) => { const m = /<meta (name|property)="([^"]*)" content="([^"]*)">/.exec(t); if (/^(og:|twitter:|description$)/.test(m[2])) o[m[2]] = { kind: m[1], value: decode(m[3]) }; }); return o; };
    const val = (o, k) => o[k] && o[k].value;
    const pic = rich.items.find((i) => i.kind === 'picture').hash;
    let t = pv(page.render(Object.assign({ manifest: rich }, base)));
    ok('a link preview: the title is the name with the address, the text is the bio on one line, it is a profile, and the card is the small square one', val(t, 'og:title') === 'Bell (bell@keo.example)' && val(t, 'og:description') === 'artist makes small loud things' && val(t, 'description') === val(t, 'og:description') && val(t, 'og:type') === 'profile' && val(t, 'twitter:card') === 'summary' && val(t, 'og:site_name') === 'keo.example', JSON.stringify(t).slice(0, 500));
    ok('...the address is the full address of the page and the picture is hers, by its full address, with no size said (the host does not know it)', val(t, 'og:url') === 'https://keo.example/@bell' && val(t, 'og:image') === 'https://keo.example/@bell/pieces/' + pic && !t['og:image:width'] && !t['og:image:height'] && val(t, 'og:image:alt') === 'Picture of Bell', JSON.stringify(t).slice(0, 500));
    ok('...the og: tags are written with property and the others with name', Object.keys(t).length >= 9 && Object.keys(t).every((k) => t[k].kind === (k.indexOf('og:') === 0 ? 'property' : 'name')), Object.keys(t).join(','));
    t = pv(page.render(Object.assign({ manifest: mk([f('displayName', 'Ada')]) }, base)));
    ok('with no picture of her own the picture is the PNG of the default one, with its size said; a name and no bio gives the address as the text', val(t, 'og:image') === 'https://keo.example/@bell/preview.png' && val(t, 'og:image:width') === '512' && val(t, 'og:image:height') === '512' && val(t, 'og:title') === 'Ada (bell@keo.example)' && val(t, 'og:description') === 'bell@keo.example', JSON.stringify(t).slice(0, 500));
    t = pv(page.render(Object.assign({ manifest: null }, base)));
    ok('a name with nothing published says it is a held name, and has the default picture', val(t, 'og:title') === 'bell@keo.example' && val(t, 'og:description') === 'A name held on keo.example.' && val(t, 'og:image') === 'https://keo.example/@bell/preview.png', JSON.stringify(t).slice(0, 400));
    t = pv(page.render(Object.assign({ manifest: rich }, base, { base: '', origin: 'https://bell.keo.example' })));
    ok('on name.<host> the addresses are that name\'s own: the page at its root, the picture under it', val(t, 'og:url') === 'https://bell.keo.example/' && val(t, 'og:image') === 'https://bell.keo.example/pieces/' + pic, JSON.stringify(t).slice(0, 400));
    t = pv(page.render({ name: 'bell', host: 'keo.example', did: 'did:keo:abc', base: '/@bell', manifest: rich }));
    ok('given no origin the tags carry no address (a path would lead nowhere from another site) but the words are there', !t['og:url'] && !t['og:image'] && !t['og:image:alt'] && val(t, 'og:title') === 'Bell (bell@keo.example)' && val(t, 'twitter:card') === 'summary', JSON.stringify(t).slice(0, 400));
    t = pv(page.render(Object.assign({ manifest: mk([f('bio', Array(20).fill('lorem  ipsum').join('\n'))]) }, base)));
    const dsc = val(t, 'og:description');
    ok('a long bio is cut to a line of at most 200 characters with an ellipsis, its line breaks and runs of spaces made single spaces', Array.from(dsc).length <= 200 && Array.from(dsc).length >= 190 && dsc.endsWith('…') && dsc.startsWith('lorem ipsum lorem ipsum') && !/\s\s|\n/.test(dsc), dsc.length + ' ' + JSON.stringify(dsc.slice(0, 60)));
    const bad = '<b>"\'&</b>';
    const hb = page.render(Object.assign({ manifest: mk([f('displayName', bad), f('bio', bad + bad)]) }, base)); t = pv(hb);
    ok('hostile words in the name and the bio are text in the tags: read back they are what was written, and no tag or quote got out of an attribute', val(t, 'og:title') === bad + ' (bell@keo.example)' && val(t, 'og:description') === bad + bad && val(t, 'og:image:alt') === 'Picture of ' + bad && [...hb.matchAll(/content="([^"]*)"/g)].every((m) => !/[<>]/.test(m[1])) && strays(hb).length === 0, JSON.stringify(t).slice(0, 300) + ' ' + strays(hb).join('; '));
  }

  // ---- a name with nothing written: the name from the host stands in; a manifest of badges only
  h = page.render(Object.assign({ manifest: mk([{ kind: 'badge', id: 'place01', value: { kind: 'place', label: 'Oslo' } }]) }, base));
  ok('badges only: the host\'s name stands in for a name, no bio and no chips, and no "nothing published"', /<h1>bell<\/h1>/.test(h) && /Oslo/.test(h) && !/class="bio"|class="chips"|Nothing is published|very little/.test(h));
  h = page.render(Object.assign({ manifest: mk([f('pronouns', 'they')]) }, base));
  ok('a manifest that holds one small thing is a page of that thing', /bell@keo\.example · they/.test(h) && !/very little/.test(h));
  h = page.render(Object.assign({ manifest: mk([{ kind: 'theme', id: 'home', value: 'Night' }]) }, base));
  ok('a manifest that holds only a theme says very little is published (the theme is never drawn)', /very little/.test(h) && !/Night/.test(h));
  h = page.render(Object.assign({ manifest: mk([f('displayName', 'x'.repeat(60)), f('links', [1, 2, 3].map((n) => ({ label: 'l' + n, url: 'https://e.org/' + n })))]) }, base));
  ok('a name over forty characters is cut with an ellipsis, in the page and in the title', /<h1>x{39}…<\/h1>/.test(h) && /<title>x{39}… · bell@keo\.example<\/title>/.test(h));
  ok('the links are drawn in full when there are no more than five', (h.match(/<a class="chip"/g) || []).length === 3);

  // ---- hostile text: everything is text, however it looks
  const evil = '<script>alert(1)</script><img src=x onerror=alert(1)>"\'&';
  h = page.render(Object.assign({ manifest: mk([f('displayName', evil.slice(0, 40)), f('pronouns', '"><svg onload=alert(1)>'), f('bio', evil), { kind: 'orbit', id: 'orbit', value: { status: { label: '<b>x</b>', emoji: '' }, spotlights: [{ label: '<i>', handle: '"><a href=x>' }] } }]) }, base));
  ok('hostile words in the name, pronouns, bio, status and spotlights are written as text', strays(h).length === 0 && !/<script|<img src=x|<svg onload|<b>x|<i>/.test(h) && h.indexOf('&lt;script&gt;alert(1)&lt;/script&gt;') > 0, strays(h).join('; '));
  ok('...and read back they are what was written', decode(h).indexOf(evil) > 0);
  // what the manifest file would refuse never reaches a page by this route either: a page given an object `check` did not judge
  const crafted = { v: 1, did: 'did:keo:abc', seq: 1, time: '2026-12-23T10:00:00.000Z', items: [
    f('links', [{ label: 'x', url: 'javascript:alert(1)' }, { label: 'y', url: 'https://ok.example/a b' }, { label: 'z', url: 'data:text/html,hi' }, { label: 'w', url: 'https://ok.example/"onmouseover="x' }]),
    f('socialAccounts', [{ platform: 'git hub', url: 'https://github.com/x' }, { platform: 'ok', url: 'ftp://x' }]), f('ethAddress', '0xnot'),
    { kind: 'badge', id: 'a1', value: { kind: 'transit', agency: 'A', label: 'B', color: 'red;background:url(//x)', textColor: '#GGGGGG' } },
    { kind: 'badge', id: 'a2', value: { kind: 'team', label: 'T', abbr: '<x>', color: '#123456"', textColor: '#FFFFFF' } }] };
  h = page.render(Object.assign({ manifest: crafted }, base));
  ok('a page given a manifest nobody judged still refuses what is not an http(s) address, a platform, a wallet or a colour', !/javascript:|data:text|ftp:|href="https:\/\/ok\.example\/a|\sonmouseover=|url\(\/\/x|#GGGGGG|#123456"|Wallet/.test(h) && strays(h).length === 0, strays(h).join('; '));
  ok('...the colours fall back to plain ones and the link with a quote in it is written with it escaped', /background:#6B5E8A;color:#FFFFFF/.test(h) && /href="https:\/\/ok\.example\/&quot;onmouseover=&quot;x"/.test(h));
  ok('safeHref: http and https only, no spaces, no control characters', page.safeHref('https://a.example/x') === 'https://a.example/x' && page.safeHref('http://a.example') === 'http://a.example' && ['javascript:alert(1)', 'data:text/html,x', 'file:///etc', '//a.example', 'https://a b', 'https://a\u0001b', '', null, undefined, 'ftp://a'].every((u) => page.safeHref(u) === ''));

  // ================================================================================================================
  // 2. The two default pictures
  // ================================================================================================================
  const svgA = page.bannerSvg('bell');
  ok('the banner of a name is the same every time and for any capitals, and another name has another', svgA === page.bannerSvg('bell') && svgA === page.bannerSvg('BELL') && svgA !== page.bannerSvg('belle'));
  ok('...an SVG of its own size on the ground colour, nothing in it that runs or loads', /^<svg xmlns="http:\/\/www\.w3\.org\/2000\/svg" viewBox="0 0 1240 168"/.test(svgA) && svgA.indexOf('fill="#fffafc"') > 0 && !/<script|href=|<image|<style|onload/i.test(svgA) && svgA.length < 200 * 1024, svgA.length + ' bytes');
  // levels in order from green (low) to blue (high): the colour of each path never goes back
  const order = ['#27a327', '#e3a000', '#ff661c', '#ef2946', '#d822d2', '#00a1de'];
  let sound = true, sixth = 0;
  for (let i = 0; i < 20; i++) { const cs = (page.bannerSvg('level' + i).match(/stroke="(#[0-9a-f]{6})"/g) || []).map((s) => order.indexOf(s.slice(8, 15))); if (cs.some((c) => c < 0) || cs.some((c, k) => k && c < cs[k - 1])) sound = false; if (new Set(cs).size === 6) sixth++; }
  ok('contour levels run green, yellow, orange, red, purple, blue and never back', sound);
  ok('...and a banner shows all six colours (19 of 20 names or more)', sixth >= 19, sixth + ' of 20');
  // the roundest line of 300 names, found by a second reader of the SVG text (its own shoelace and perimeter), not by the code that made it
  const subpaths = (svg) => { const out = []; (svg.match(/ d="[^"]*"/g) || []).forEach((d) => d.slice(4, -1).split('M').filter(Boolean).forEach((sp) => { const closed = sp.endsWith('Z'); const pts = sp.replace(/Z$/, '').split('L').map((q) => q.split(' ').map(Number)); out.push({ closed, pts }); })); return out; };
  let worst = 0, closedN = 0, tiny = 0, longest = 0, names300 = 300;
  for (let i = 0; i < names300; i++) {
    for (const sp of subpaths(page.bannerSvg('person' + i))) {
      longest = Math.max(longest, sp.pts.length);
      if (!sp.closed) continue;
      closedN++;
      let A = 0, P = 0; const pts = sp.pts.concat([sp.pts[0]]);
      for (let k = 0; k + 1 < pts.length; k++) { A += pts[k][0] * pts[k + 1][1] - pts[k + 1][0] * pts[k][1]; P += Math.hypot(pts[k + 1][0] - pts[k][0], pts[k + 1][1] - pts[k][1]); }
      A = Math.abs(A) / 2; if (P < 40) tiny++;
      worst = Math.max(worst, 4 * Math.PI * A / (P * P));
    }
  }
  ok('300 names: no closed line in any banner has a circularity over 0.7 (1 is a circle, an ellipse three times as long as wide is 0.7), measured on the SVG text', worst <= 0.7 + 1e-9 && closedN > 0 ? true : worst <= 0.7 + 1e-9, 'worst ' + worst.toFixed(3) + ' of ' + closedN + ' closed lines');
  ok('...and the closed lines there are (a few in 300 maps) are written closed, with a Z, in the picture', closedN > 0, 'closed lines in 300 maps: ' + closedN);
  ok('...no closed line shorter than 40 pixels is drawn, and lines are long (at least one of 100 points)', tiny === 0 && longest >= 100, 'tiny ' + tiny + ', longest ' + longest + ' points');
  { let un = 0, maxAttempt = 0, closedPer = 0;
    for (let i = 0; i < 100; i++) { const m = page.bannerMap('person' + i); if (m.worst > page.MAX_ROUND) un++; maxAttempt = Math.max(maxAttempt, m.attempt); closedPer += m.strokes.reduce((a, s) => a + s.lines.filter((l) => l.closed).length, 0); }
    ok('100 names: every banner passed the roundness test, mostly at the first candidate, and closed lines are rare', un === 0 && maxAttempt <= 6 && closedPer / 100 < 0.5, 'unsatisfied ' + un + ', latest candidate ' + maxAttempt + ', closed per map ' + closedPer / 100); }
  // the measure itself: a circle, an ellipse and a wavy loop, so that "round" means something
  { const circ = Array.from({ length: 41 }, (_, k) => [100 + 50 * Math.cos(k / 40 * 2 * Math.PI), 80 + 50 * Math.sin(k / 40 * 2 * Math.PI)]);
    const ell = circ.map((p) => [100 + (p[0] - 100) * 3, p[1]]), wav = circ.map((p, k) => [p[0] + 12 * Math.sin(k * 1.3), p[1] + 12 * Math.cos(k * 0.9)]);
    wav[40] = wav[0];
    const c = page.shapeOf(circ), e = page.shapeOf(ell), w = page.shapeOf(wav);
    ok('the roundness measure: a circle is about 1, an ellipse three times as long as wide about 0.7, a wavy loop under both', c.round > 0.99 && Math.abs(e.round - 0.65) < 0.08 && w.round < e.round && c.aspect < 1.05 && e.aspect > 2.8, c.round.toFixed(2) + ' ' + e.round.toFixed(2) + ' ' + w.round.toFixed(2)); }
  { // the chaining joins marching squares segments into lines: a field with one hill gives ONE closed line, a slope gives open ones
    const F = { cols: 40, rows: 40, lo: 0, hi: 1, f: new Float32Array(1600) };
    for (let j = 0; j < 40; j++) for (let i = 0; i < 40; i++) F.f[j * 40 + i] = 1 - Math.hypot(i - 20, j - 20) / 28;
    const hill = page.contourLines(F, 0.5);
    const S = { cols: 40, rows: 40, f: new Float32Array(1600) }; for (let j = 0; j < 40; j++) for (let i = 0; i < 40; i++) S.f[j * 40 + i] = j / 40;
    const slope = page.contourLines(S, 0.5);
    ok('contour lines are chained: one hill is one closed line, a slope is one open line across', hill.length === 1 && hill[0].closed && page.shapeOf(hill[0].pts).round > 0.95 && slope.length === 1 && !slope[0].closed && slope[0].pts.length >= 39, hill.length + ' ' + slope.length); }

  const idn = page.identicon('bell');
  ok('the blockie is 8 by 8, mirrored, of three kinds of cell, the same every time and for any capitals', idn.cells.length === 8 && idn.cells.every((r) => r.length === 8 && r.every((v, c) => v === r[7 - c] && v >= 0 && v <= 2)) && JSON.stringify(page.identicon('BELL')) === JSON.stringify(idn) && page.identiconSvg('bell') === page.identiconSvg('bell') && page.identiconSvg('bell') !== page.identiconSvg('belle'));
  ok('...as an SVG with no script', /^<svg xmlns="http:\/\/www\.w3\.org\/2000\/svg" viewBox="0 0 8 8"/.test(page.identiconSvg('bell')) && !/<script|href=|onload/.test(page.identiconSvg('bell')));
  { // the same blockie as a PNG: read back here by a second reader (zlib's own checksum, an inflate, and another way to turn hsl() into red, green and blue)
    const px0 = page.PREVIEW_PX;
    const readPng = (png) => {
      const chunks = []; let o = 8;
      while (o < png.length) { const len = png.readUInt32BE(o), type = png.toString('latin1', o + 4, o + 8), data = png.subarray(o + 8, o + 8 + len), crc = png.readUInt32BE(o + 8 + len); chunks.push({ type, data, goodCrc: zlib.crc32(Buffer.concat([Buffer.from(type, 'latin1'), data])) === crc }); o += 12 + len; }
      const ih = chunks[0].data, w = ih.readUInt32BE(0), h = ih.readUInt32BE(4);
      const raw = zlib.inflateSync(Buffer.concat(chunks.filter((c) => c.type === 'IDAT').map((c) => c.data)));
      return { sig: png.subarray(0, 8), chunks, w, h, depth: ih[8], colour: ih[9], comp: ih[10], filt: ih[11], lace: ih[12], raw, at: (x, y) => { const q = y * (w * 3 + 1) + 1 + x * 3; return [raw[q], raw[q + 1], raw[q + 2]]; }, filterBytes: Array.from({ length: h }, (_, y) => raw[y * (w * 3 + 1)]) };
    };
    const hsl2rgb = (css) => { const [h, s, l] = /hsl\(([\d.]+),([\d.]+)%,([\d.]+)%\)/.exec(css).slice(1).map(Number), S = s / 100, L = l / 100, a = S * Math.min(L, 1 - L); const fn = (n) => { const k = (n + h / 30) % 12; return L - a * Math.max(-1, Math.min(k - 3, 9 - k, 1)); }; return [fn(0), fn(8), fn(4)].map((x) => Math.round(x * 255)); };
    const png = page.identiconPng('bell'), P = readPng(png);
    ok('the blockie as a PNG: the PNG signature, the chunks IHDR, IDAT, IEND in that order, each with the right checksum', Buffer.compare(P.sig, Buffer.from([137, 80, 78, 71, 13, 10, 26, 10])) === 0 && P.chunks.map((c) => c.type).join(' ') === 'IHDR IDAT IEND' && P.chunks.every((c) => c.goodCrc), P.chunks.map((c) => c.type + (c.goodCrc ? '' : '!')).join(' '));
    ok('...512 by 512, 8 bits of red, green and blue, no interlace, every row unfiltered, as many bytes as that needs', P.w === 512 && px0 === 512 && P.h === 512 && P.depth === 8 && P.colour === 2 && P.comp === 0 && P.filt === 0 && P.lace === 0 && P.raw.length === (512 * 3 + 1) * 512 && P.filterBytes.every((b) => b === 0));
    ok('...small (a flat picture of 64 squares): under 20,000 bytes', png.length < 20000, png.length + ' bytes');
    let wrong = '';
    for (const seed of ['bell', 'did:keo:aaaa:bbbb', 'ADA', 'x', '']) {
      const g = page.identicon(seed), Q = readPng(page.identiconPng(seed)), col = [g.bg, g.fg, g.spot].map(hsl2rgb);
      for (let cy = 0; cy < 8 && !wrong; cy++) for (let cx = 0; cx < 8 && !wrong; cx++) {
        const want = col[g.cells[cy][cx]];
        for (const [dx, dy] of [[0, 0], [63, 0], [0, 63], [63, 63], [31, 31]]) { const got = Q.at(cx * 64 + dx, cy * 64 + dy); if (got.join() !== want.join()) { wrong = seed + ' cell ' + cx + ',' + cy + ' at ' + dx + ',' + dy + ': ' + got + ' not ' + want; break; } }
      }
    }
    ok('...every square is the colour the SVG gives it (hsl turned to red, green and blue by a second formula), at its corners and middle, for five seeds', wrong === '', wrong);
    ok('...the same seed gives the same bytes (and any capitals), another seed another picture', Buffer.compare(png, page.identiconPng('BELL')) === 0 && Buffer.compare(png, page.identiconPng('belle')) !== 0);
    const small = readPng(page.identiconPng('bell', 64));
    ok('...and a smaller one can be asked for: 64 by 64, each square 8 by 8 pixels, the same colours', small.w === 64 && small.h === 64 && small.at(0, 0).join() === P.at(0, 0).join() && small.at(63, 63).join() === P.at(511, 511).join() && small.chunks.every((c) => c.goodCrc));
  }
  if (process.env.KEO_REPO) {
    // the kernel's own function, cut out of its file and run with a canvas that writes down every cell it paints
    const src = fs.readFileSync(path.join(process.env.KEO_REPO, 'kernel/core/lively/identity/PostCardUtils.js'), 'utf8');
    const a = src.indexOf('function identiconDataUrl(seedStr, sizePx) {'), b = src.indexOf('// Shortened display form of a DID');
    ok('the kernel\'s blockie code is found in the extension repository', a > 0 && b > a);
    const kernelCells = (seed) => {
      const painted = [];
      const ctx = { fillStyle: '', fillRect(x, y, w, h) { painted.push({ x, y, w, h, c: this.fillStyle }); } };
      const document = { createElement: () => ({ width: 0, height: 0, getContext: () => ctx, toDataURL: () => '' }) };
      new Function('document', src.slice(a, b) + '; return identiconDataUrl;')(document)(seed, 80);
      return painted;
    };
    let same = true, firstDiff = '';
    for (let i = 0; i < 40 && same; i++) {
      const seed = ['bell', 'ADA', 'x', '', 'ünï', 'a-b-c'][i] !== undefined && i < 6 ? ['bell', 'ADA', 'x', '', 'ünï', 'a-b-c'][i] : 'seed' + i;
      const kc = kernelCells(seed), g = page.identicon(seed);
      if (kc.length !== 64) { same = false; firstDiff = seed + ': ' + kc.length + ' cells'; break; }
      kc.forEach((p) => { const col = p.x / 10, row = p.y / 10, v = g.cells[row][col]; if (p.c !== (v === 1 ? g.fg : v === 2 ? g.spot : g.bg)) { same = false; firstDiff = seed + ' at ' + col + ',' + row; } });
    }
    ok('the blockie is the kernel\'s, cell by cell and colour by colour, for 40 seeds', same, firstDiff);

    // the kernel's banner (BannerLines.js, or the file KEO_BANNER_FILE names): its module is run with a canvas that writes down every stroke, and what it draws is
    // compared with the page's own map line by line, float for float
    { const bsrc = fs.readFileSync(process.env.KEO_BANNER_FILE || path.join(process.env.KEO_REPO, 'kernel/core/lively/identity/BannerLines.js'), 'utf8');
      const mod = { requires() { return this; }, toRun(fn) { fn(); } };
      const lively = { identity: {}, morphic: { CSS: { Fill: function () {} } } };
      const draws = [];
      const document = { createElement: () => { const cv = { width: 0, height: 0, toDataURL: () => 'data:' };
        cv.getContext = () => { const rec = { ops: [], strokes: [], tx: 0 }; draws.push(rec); const cur = () => rec.ops;
          return { set fillStyle(v) {}, set strokeStyle(v) { rec.color = v; }, set globalAlpha(v) { rec.alpha = v; }, set lineWidth(v) { rec.width = v; }, set lineCap(v) {}, set lineJoin(v) {},
            setTransform() {}, fillRect() {}, save() {}, restore() {}, translate(x) { rec.tx = x; }, beginPath() { rec.ops = []; },
            moveTo(x, y) { rec.ops.push(['M', x, y]); }, lineTo(x, y) { rec.ops.push(['L', x, y]); }, closePath() { rec.ops.push(['Z']); },
            stroke() { rec.strokes.push({ color: rec.color, alpha: rec.alpha, width: rec.width, ops: rec.ops.slice() }); } }; };
        return cv; } };
      new Function('module', 'lively', 'document', 'window', bsrc)(() => mod, lively, document, { devicePixelRatio: 1 });
      const kb = lively.identity.bannerLines;
      ok('the kernel banner module loads and offers its three calls', kb && typeof kb.bannerDataUrl === 'function' && typeof kb.bannerFillForSeed === 'function' && typeof kb.applyBannerBackground === 'function');
      const kernelStrokes = (seed, w, h) => { draws.length = 0; kb.bannerDataUrl(seed, w, h); return draws[draws.length - 1]; };
      const asOps = (lines) => { const o = []; lines.forEach((ln) => { ln.pts.forEach((p, i) => o.push([i ? 'L' : 'M', p[0], p[1]])); if (ln.closed) o.push(['Z']); }); return o; };
      let same = true, why = '', nClosed = 0;
      const seeds = ['did:keo:abc', 'bell', 'x'].concat(Array.from({ length: 21 }, (_, i) => 'did:keo:z6Mk' + i + 'Qq'));
      for (const sd of seeds) {
        const mine = page.bannerMap(sd, 1240, 168).strokes.filter((st) => st.lines.length), kr = kernelStrokes(sd, 1240, 168);
        if (kr.strokes.length !== mine.length) { same = false; why = sd + ': ' + kr.strokes.length + ' strokes, the page has ' + mine.length; break; }
        for (let i = 0; i < mine.length && same; i++) {
          const a = kr.strokes[i], b = mine[i];
          if (a.color !== b.color || a.alpha !== b.alpha || Math.abs(a.width - b.width) > 1e-9 || JSON.stringify(a.ops) !== JSON.stringify(asOps(b.lines))) { same = false; why = sd + ' level ' + i; }
          nClosed += b.lines.filter((l) => l.closed).length;
        }
        if (kr.tx !== -0 && kr.tx !== 0) { same = false; why = sd + ' shifted by ' + kr.tx; }
      }
      ok('the kernel draws the SAME banner as the page, line for line, colour for colour, for ' + seeds.length + ' seeds at 1240 by 168', same, why);
      const nar = kernelStrokes('did:keo:abc', 1000, 168), wide = kernelStrokes('did:keo:abc', 1500, 168), full = kernelStrokes('did:keo:abc', 1240, 168);
      ok('a narrower banner shows the middle of the same picture (shifted left by half the difference), the same lines', nar.tx === -120 && JSON.stringify(nar.strokes) === JSON.stringify(full.strokes), 'tx ' + nar.tx);
      ok('a wider banner than the design shape is made that wide, not stretched', wide.tx === 0 && wide.strokes.length === full.strokes.length && JSON.stringify(wide.strokes) !== JSON.stringify(full.strokes));
      const small = kernelStrokes('did:keo:abc', 300, 70);
      ok('a card banner (70 high) has 22 levels at most and the shape designed for its height: 70 high is 517 wide, so the middle 300 is shown', small.strokes.length <= 22 && small.strokes.length >= 16 && Math.abs(small.tx + (517 - 300) / 2) < 1, small.strokes.length + ' strokes, tx ' + small.tx);
      // no round closed line in any banner the kernel draws: measured from what it drew, by this file's own shoelace and perimeter
      let worstK = 0, closedK = 0;
      for (let i = 0; i < 60; i++) { const kr = kernelStrokes('seed-' + i, 1240, 168); let cur = [];
        const flush = (closed) => { if (cur.length > 2 && closed) { let A = 0, P = 0; const pts = cur.concat([cur[0]]); for (let k = 0; k + 1 < pts.length; k++) { A += pts[k][0] * pts[k + 1][1] - pts[k + 1][0] * pts[k][1]; P += Math.hypot(pts[k + 1][0] - pts[k][0], pts[k + 1][1] - pts[k][1]); } if (P >= 40) { closedK++; worstK = Math.max(worstK, 4 * Math.PI * (Math.abs(A) / 2) / (P * P)); } } cur = []; };
        for (const st of kr.strokes) for (const op of st.ops) { if (op[0] === 'M') { cur = [[op[1], op[2]]]; } else if (op[0] === 'L') cur.push([op[1], op[2]]); else flush(true); } }
      ok('60 seeds drawn by the kernel: no closed line in any banner has a circularity over 0.7', worstK <= 0.7 + 1e-9, 'worst ' + worstK.toFixed(3) + ' of ' + closedK + ' closed lines');
      { let found = 0, tried = 0, ok2 = true, w2 = '';
        for (let i = 0; i < 400 && found < 3; i++) { const sd = 'closed-' + i, mp = page.bannerMap(sd, 1240, 168); tried++; if (!mp.strokes.some((st) => st.lines.some((l) => l.closed))) continue; found++; const kr = kernelStrokes(sd, 1240, 168), mine = mp.strokes.filter((st) => st.lines.length); if (JSON.stringify(kr.strokes.map((x) => x.ops)) !== JSON.stringify(mine.map((st) => asOps(st.lines)))) { ok2 = false; w2 = sd; } }
        ok('banners that hold a closed line (found ' + found + ' in ' + tried + ' seeds) are drawn closed by the kernel as well', found >= 1 && ok2, w2 + ' found ' + found); } }
  } else console.log('note KEO_REPO is not set: the blockie was not compared with the kernel\'s code');

  // ================================================================================================================
  // 3. A real host
  // ================================================================================================================
  fs.mkdirSync(path.join(__dirname, '..', 'scratch'), { recursive: true });
  const root = fs.mkdtempSync(path.join(__dirname, '..', 'scratch', 'page-'));
  const K = await kit(path.join(root, 'a')), { H, call } = K;
  const viaHost = (name, p, headers) => new Promise((res, rej) => { http.get({ host: '127.0.0.1', port: H.port, path: p, headers: Object.assign({ host: name + '.' + H.host }, headers) }, (rs) => { const c = []; rs.on('data', (d) => c.push(d)); rs.on('end', () => res({ status: rs.statusCode, headers: rs.headers, body: Buffer.concat(c) })); }).on('error', rej); });
  const bell = await K.person(), quiet = await K.person(), plain = await K.person(), gone = await K.person();
  for (const [w, n] of [[bell, 'bell'], [quiet, 'quiet'], [plain, 'plain'], [gone, 'gone']]) await K.claim(w, n);
  const ri = richInput();
  let r = await K.publishPage(bell, 'bell', ri);
  ok('bell publishes a full page through the real routes', r.status === 200 && r.json.live === true, r.text);
  const man = (await call('GET', '/@bell/manifest')).json.statement.msg.hello.manifest;
  const hPic = man.items.find((i) => i.kind === 'picture').hash, hBan = man.items.find((i) => i.kind === 'banner').hash;

  r = await call('GET', '/@bell');
  const pageHtml = r.text;
  ok('her page is HTML, with the policy of a page and nothing else that could run', r.status === 200 && /^text\/html; charset=utf-8$/.test(r.headers.get('content-type')) && r.headers.get('content-security-policy') === page.CSP && r.headers.get('x-content-type-options') === 'nosniff' && r.headers.get('referrer-policy') === 'no-referrer' && r.headers.get('cache-control') === 'no-store' && !/script-src|unsafe-eval|unsafe-inline.*script/.test(r.headers.get('content-security-policy')), JSON.stringify([...r.headers]));
  ok('...it shows what she published', /<h1>Bell<\/h1>/.test(pageHtml) && /she\/her/.test(pageHtml) && /makes small loud things/.test(pageHtml) && /Mission High/.test(pageHtml) && /version 1/.test(pageHtml) && /<code>/.test(pageHtml) && pageHtml.indexOf(bell.did) > 0 && strays(pageHtml).length === 0, strays(pageHtml).join('; '));
  ok('...with her own picture and banner (the pieces she sent), not the defaults', pageHtml.indexOf('/@bell/pieces/' + hPic) > 0 && pageHtml.indexOf('/@bell/pieces/' + hBan) > 0 && !/banner\.svg/.test(pageHtml) && !/<div class="avatar"><svg/.test(pageHtml));
  for (const [what, hash, bytes] of [['picture', hPic, ri.pictures.pic], ['banner', hBan, ri.pictures.ban]]) {
    const pr = await call('GET', '/@bell/pieces/' + hash, { binary: true });
    const body = Buffer.from(await pr.res.arrayBuffer());
    ok('the ' + what + ' the page points at is served, as the bytes she sent, as a picture that cannot run', pr.status === 200 && pr.headers.get('content-type') === 'image/png' && Buffer.compare(body, Buffer.from(bytes)) === 0 && /sandbox/.test(pr.headers.get('content-security-policy')) && pr.headers.get('x-content-type-options') === 'nosniff');
  }
  r = await call('GET', '/@bell/banner.svg');
  ok('the default banner route answers for a name that holds a name here, whether or not it is used', r.status === 200 && r.headers.get('content-type') === 'image/svg+xml' && r.text === page.bannerSvg(bell.did));

  // ---- a person with a picture and no banner: the banner is the drawn one, served as a picture with no script allowed
  r = await K.publishPage(plain, 'plain', { seq: 1, payload: { displayName: 'Plain' }, visibility: { displayName: 'anyone' } });
  ok('plain publishes a name only', r.status === 200 && r.json.live === true, r.text);
  r = await call('GET', '/@plain');
  ok('her page uses the drawn banner and the drawn round picture', /src="\/@plain\/banner\.svg"/.test(r.text) && /<div class="avatar"><svg/.test(r.text) && /<h1>Plain<\/h1>/.test(r.text));
  r = await call('GET', '/@plain/banner.svg', { headers: { 'accept-encoding': 'identity' } });
  const plainSvg = r.text;
  ok('the drawn banner is the SVG of her DID, not to be sniffed or run, kept for an hour', r.status === 200 && plainSvg === page.bannerSvg(plain.did) && r.headers.get('content-type') === 'image/svg+xml' && /sandbox/.test(r.headers.get('content-security-policy')) && r.headers.get('x-content-type-options') === 'nosniff' && /max-age=3600/.test(r.headers.get('cache-control')) && !r.headers.get('content-encoding'));
  const gz = await new Promise((res, rej) => http.get({ host: '127.0.0.1', port: H.port, path: '/@plain/banner.svg', headers: { 'accept-encoding': 'gzip, deflate' } }, (rs) => { const c = []; rs.on('data', (d) => c.push(d)); rs.on('end', () => res({ headers: rs.headers, body: Buffer.concat(c) })); }).on('error', rej));
  ok('...gzipped when the visitor accepts it, and the same bytes once unpacked, and smaller', gz.headers['content-encoding'] === 'gzip' && gz.headers.vary === 'Accept-Encoding' && zlib.gunzipSync(gz.body).toString() === plainSvg && gz.body.length < plainSvg.length / 2, gz.body.length + ' of ' + plainSvg.length);
  ok('...the second request is the made one again (same bytes)', (await call('GET', '/@plain/banner.svg')).text === plainSvg);
  ok('another name has another banner', (await call('GET', '/@quiet/banner.svg')).text !== plainSvg);

  // ---- the default picture as a PNG, which a link preview needs when the person published no picture of their own
  r = await call('GET', '/@plain/preview.png', { binary: true });
  const prevBody = Buffer.from(await r.res.arrayBuffer());
  ok('the preview picture of a name is the PNG of its default round picture, as a picture that cannot run, kept for an hour', r.status === 200 && r.headers.get('content-type') === 'image/png' && Buffer.compare(prevBody, page.identiconPng(plain.did)) === 0 && Number(r.headers.get('content-length')) === prevBody.length && /sandbox/.test(r.headers.get('content-security-policy')) && r.headers.get('x-content-type-options') === 'nosniff' && /max-age=3600/.test(r.headers.get('cache-control')), r.status + ' ' + r.headers.get('content-type'));
  const pw = await viaHost('plain', '/preview.png');
  ok('...the same on name.<host>', pw.status === 200 && Buffer.compare(pw.body, prevBody) === 0 && pw.headers['content-type'] === 'image/png');
  const prevQuiet = Buffer.from(await (await call('GET', '/@quiet/preview.png', { binary: true })).res.arrayBuffer());
  ok('...another name has another one, and a name nobody holds has none', Buffer.compare(prevQuiet, prevBody) !== 0 && (await call('GET', '/@nobody/preview.png')).status === 404 && (await viaHost('nobody', '/preview.png')).status === 404);
  { const ogOf = (html, k) => { const m = new RegExp('<meta property="' + k + '" content="([^"]*)">').exec(html); return m && decode(m[1]); };
    const local = (u) => u.replace(H.origin, H.url);   // the address the page names is the host's own name for itself; the test reaches it on the loopback port
    const pl = (await call('GET', '/@plain')).text, bl = (await call('GET', '/@bell')).text, wl = (await viaHost('plain', '/')).body.toString(), sub = H.origin.replace('://', '://plain.');
    ok('the page of a name with no picture names, in full, its own address and the PNG, and the address named serves that PNG', ogOf(pl, 'og:url') === H.origin + '/@plain' && ogOf(pl, 'og:image') === H.origin + '/@plain/preview.png' && ogOf(pl, 'og:image:width') === '512' && Buffer.compare(Buffer.from(await (await fetch(local(ogOf(pl, 'og:image')))).arrayBuffer()), prevBody) === 0, ogOf(pl, 'og:url') + ' ' + ogOf(pl, 'og:image'));
    const gp = await fetch(local(ogOf(bl, 'og:image')));
    ok('...for a name with a picture the tag names that picture in full and the host serves it as the bytes she sent', ogOf(bl, 'og:url') === H.origin + '/@bell' && ogOf(bl, 'og:image') === H.origin + '/@bell/pieces/' + hPic && gp.status === 200 && gp.headers.get('content-type') === 'image/png' && Buffer.compare(Buffer.from(await gp.arrayBuffer()), Buffer.from(ri.pictures.pic)) === 0 && ogOf(bl, 'og:image:width') === null, ogOf(bl, 'og:image'));
    ok('...on name.<host> the addresses are on that name: the page at its root, the PNG under it', ogOf(wl, 'og:url') === sub + '/' && ogOf(wl, 'og:image') === sub + '/preview.png', ogOf(wl, 'og:url') + ' ' + ogOf(wl, 'og:image'));
  }

  // ---- nothing published: the page of a name that publishes nothing
  r = await call('GET', '/@quiet');
  ok('a name that published nothing has a page that says so, with the drawn pictures', r.status === 200 && /Nothing is published here yet/.test(r.text) && /quiet@/.test(r.text) && /banner\.svg/.test(r.text));

  // ---- name.<host>: the same page, its pictures at the root
  let w = await viaHost('bell', '/');
  const noPreview = (t) => t.replace(/<meta (?:name|property)="(?:description|og:[a-z:]+|twitter:card)" content="[^"]*">/g, '');   // the preview tags name addresses, which differ by where the page is
  ok('name.<host> serves the same page, its own pictures at its own root', w.status === 200 && noPreview(w.body.toString()) === noPreview(pageHtml.split('/@bell/').join('/')) && w.headers['content-security-policy'] === page.CSP);
  w = await viaHost('bell', '/pieces/' + hPic);
  ok('...and the picture there is the same picture', w.status === 200 && w.headers['content-type'] === 'image/png' && Buffer.compare(w.body, Buffer.from(ri.pictures.pic)) === 0 && /sandbox/.test(w.headers['content-security-policy']));
  w = await viaHost('bell', '/manifest');
  ok('...and the signed data', w.status === 200 && JSON.parse(w.body).statement.msg.hello.name === 'bell' && JSON.parse(w.body).seq === 1);
  w = await viaHost('plain', '/banner.svg');
  ok('...and the drawn banner', w.status === 200 && w.body.toString() === plainSvg && w.headers['content-type'] === 'image/svg+xml');
  ok('...a picture her manifest does not name is a 404 there, and so is a path that is none of these', (await viaHost('bell', '/pieces/' + 'a'.repeat(64))).status === 404 && (await viaHost('bell', '/pieces/' + hPic.slice(1))).status === 404 && (await viaHost('bell', '/other')).status === 404 && (await viaHost('plain', '/pieces/' + hPic)).status === 404);

  // ---- HEAD: link previews and some checkers ask with HEAD first. The page and what it holds answer as they do for GET: the same status and headers, no body.
  const headVia = (name, p) => new Promise((res, rej) => { http.request({ host: '127.0.0.1', port: H.port, path: p, method: 'HEAD', headers: { host: name + '.' + H.host } }, (rs) => { const c = []; rs.on('data', (d) => c.push(d)); rs.on('end', () => res({ status: rs.statusCode, headers: rs.headers, body: Buffer.concat(c) })); }).on('error', rej).end(); });
  { const paths = { page: '/@bell', picture: '/@bell/pieces/' + hPic, banner: '/@bell/banner.svg', preview: '/@bell/preview.png', manifest: '/@bell/manifest' };
    let same = true, why = '';
    for (const [k, p] of Object.entries(paths)) {
      const g = await call('GET', p, { binary: true }), hd = await call('HEAD', p);
      const type = (x) => x.headers.get('content-type'), csp = (x) => x.headers.get('content-security-policy');
      if (hd.status !== 200 || g.status !== 200 || type(hd) !== type(g) || csp(hd) !== csp(g) || hd.text !== '' || (k !== 'page' && hd.headers.get('content-length') !== g.headers.get('content-length'))) { same = false; why += k + ': HEAD ' + hd.status + ' ' + type(hd) + ' [' + hd.text.length + '] against GET ' + g.status + ' ' + type(g) + '; '; }
    }
    ok('HEAD on the page, her picture, the drawn banner, the preview picture and the signed data answers 200 with the type, the policy and (for the pictures) the length GET gives, and no body', same, why);
  }
  { const hp = await headVia('bell', '/'), hi = await headVia('bell', '/pieces/' + hPic), hv = await headVia('plain', '/preview.png');
    ok('...the same on name.<host>', hp.status === 200 && /^text\/html/.test(hp.headers['content-type']) && hp.headers['content-security-policy'] === page.CSP && hp.body.length === 0 && hi.status === 200 && hi.headers['content-type'] === 'image/png' && hi.body.length === 0 && hv.status === 200 && hv.headers['content-type'] === 'image/png' && Number(hv.headers['content-length']) === prevBody.length && hv.body.length === 0, [hp.status, hi.status, hv.status].join(','));
  }
  ok('...a name nobody holds answers HEAD 404 and a path that is none of these does too', (await call('HEAD', '/@nobody')).status === 404 && (await call('HEAD', '/@nobody/preview.png')).status === 404 && (await headVia('nobody', '/')).status === 404 && (await call('HEAD', '/@bell/pieces/' + 'a'.repeat(64))).status === 404 && (await call('HEAD', '/@bell/nothing')).status === 404);

  // ---- the other names and the gone
  ok('a name nobody holds has no page, no banner and no picture', (await call('GET', '/@nobody')).status === 404 && (await call('GET', '/@nobody/banner.svg')).status === 404 && (await viaHost('nobody', '/banner.svg')).status === 404 && (await call('GET', '/@Bad_Name')).status === 404);
  ok('a name that could never exist has no page, in any spelling', (await call('GET', '/@a')).status === 404 && (await call('GET', '/@' + 'x'.repeat(80))).status === 404 && (await call('GET', '/@%E0%A4%A')).status === 404);
  ok('a page of one name does not hold another\'s picture', (await call('GET', '/@quiet/pieces/' + hPic)).status === 404 && (await call('GET', '/@plain/pieces/' + hBan)).status === 404);

  // ---- who sees what: a private value never reaches the page
  r = await K.publishPage(bell, 'bell', { seq: 2, payload: Object.assign({}, ri.payload, { bio: 'a very private sentence' }), visibility: Object.assign({}, ri.visibility, { bio: 'private', pronouns: 'friends' }), badges: ri.badges.slice(0, 1) });
  ok('she publishes again with her bio private and her pronouns for friends', r.status === 200 && r.json.live === true && r.json.seq === 2, r.text);
  r = await call('GET', '/@bell');
  ok('the new page says version 2 and shows neither the private bio nor the friends-only pronouns', /version 2/.test(r.text) && !/a very private sentence|she\/her|makes small loud things/.test(r.text) && /Bell/.test(r.text) && /San Francisco/.test(r.text) && !/Mission High/.test(r.text) && strays(r.text).length === 0);
  ok('...nor does the data route hold them', !/a very private sentence/.test((await call('GET', '/@bell/manifest')).text));
  { const ogOf = (html, k) => { const m = new RegExp('<meta (?:property|name)="' + k + '" content="([^"]*)">').exec(html); return m && decode(m[1]); };
    ok('...nor do the preview tags: the text of the card is then her address, the title still has her name, and the private words are nowhere in the head', ogOf(r.text, 'og:description') === 'bell@' + H.host && ogOf(r.text, 'description') === 'bell@' + H.host && ogOf(r.text, 'og:title') === 'Bell (bell@' + H.host + ')' && !/private sentence/.test(r.text), ogOf(r.text, 'og:description'));
  }

  // ---- hostile words published through the real routes
  r = await K.publishPage(plain, 'plain', { seq: 2, payload: { displayName: '"><svg onload=alert(1)>', bio: '<script>alert(1)</script><img src=x onerror=alert(1)>', links: [{ label: '<b>', url: 'https://e.example/?a=1&b="2"' }] }, visibility: { displayName: 'anyone', bio: 'anyone', links: 'anyone' } });
  ok('plain publishes hostile words', r.status === 200 && r.json.live === true, r.text);
  r = await call('GET', '/@plain');
  ok('they are text on the page: no tag but the allowed ones, no attribute but the allowed ones, the words readable', strays(r.text).length === 0 && !/<script|<img src=x|<svg onload/.test(r.text) && decode(r.text).indexOf('<script>alert(1)</script>') > 0 && /href="https:\/\/e\.example\/\?a=1&amp;b=&quot;2&quot;"/.test(r.text), strays(r.text).join('; '));

  // ---- a stored manifest that no longer reads is a page of nothing, not a crash
  { const fake = makePublish({ store: { pub: () => ({ seq: 3, msg: { hello: { manifest: { v: 1, junk: true } } } }), meta: () => null }, host: 'h', origin: 'o', clock: () => 0, pin: () => {}, lock: (k, fn) => fn(), firstUse: () => true });
    ok('a stored manifest that does not read is no page content (servedPage says null), and an absent one is null', fake.servedPage('x') === null && makePublish({ store: { pub: () => null, meta: () => null }, host: 'h', origin: 'o', clock: () => 0, pin: () => {}, lock: (k, fn) => fn(), firstUse: () => true }).servedPage('x') === null); }

  // ---- leaving a name takes the page, the pictures and the drawn banner with it
  r = await K.publishPage(gone, 'gone', { seq: 1, payload: { displayName: 'Gone' }, visibility: { displayName: 'anyone' } });
  ok('gone publishes', r.status === 200, r.text);
  const I = require('./helpers/identity.js'), hd = require('../lib/handles.js');
  K.advance(SEC);
  r = await call('POST', '/handles/release', { body: await K.say(gone, { purpose: hd.RELEASE_PURPOSE, name: 'gone' }) });
  ok('gone gives the name back', r.status === 200, r.text);
  ok('the page, the drawn banner and the data answer 410 for her, on both addresses', (await call('GET', '/@gone')).status === 410 && (await call('GET', '/@gone/banner.svg')).status === 410 && (await call('GET', '/@gone/manifest')).status === 410 && (await viaHost('gone', '/')).status === 410 && (await viaHost('gone', '/banner.svg')).status === 410);
  ok('the preview picture and a HEAD answer 410 for her too, on both addresses', (await call('GET', '/@gone/preview.png')).status === 410 && (await call('HEAD', '/@gone')).status === 410 && (await call('HEAD', '/@gone/preview.png')).status === 410 && (await viaHost('gone', '/preview.png')).status === 410 && (await headVia('gone', '/')).status === 410);
  ok('bell\'s page is still there', (await call('GET', '/@bell')).status === 200);

  await H.close();
  done('page');
})().catch((e) => { console.error('FAIL the page test stopped: ' + (e && e.stack || e)); process.exit(1); });
