// Checks the built site in dist/: no request to another origin, no internal
// link to a missing file, a language on every page, every expected page, a
// redirect page per old URL, a Pagefind index per language without them.
import { existsSync, readdirSync, readFileSync, statSync } from 'node:fs';
import { dirname, join, relative, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { base, collect, site, url } from './sync.mjs';

const here = dirname(fileURLToPath(import.meta.url));
const dist = resolve(here, '../dist');
const failures = [];
const fail = (file, why) => failures.push(`${file ? relative(dist, file) : 'dist'}: ${why}`);

function walk(dir) {
  const out = [];
  for (const name of readdirSync(dir)) {
    const path = join(dir, name);
    if (statSync(path).isDirectory()) out.push(...walk(path));
    else out.push(path);
  }
  return out;
}

const external = (ref) => /^([a-z][a-z0-9+.-]*:)?\/\//i.test(ref);

// The file a URL of the site is served from, or null when none exists.
function target(ref) {
  const path = decodeURIComponent(ref.split(/[?#]/)[0]);
  if (!path.startsWith(`${base}/`) && path !== base) return null;
  const inside = join(dist, path.slice(base.length));
  if (existsSync(inside) && statSync(inside).isFile()) return inside;
  const index = join(inside, 'index.html');
  return existsSync(index) ? index : null;
}

function checkCss(file, css) {
  for (const m of css.matchAll(/url\(\s*(['"]?)([^'")]+)\1\s*\)/g)) {
    if (external(m[2])) fail(file, `url() to another origin: ${m[2]}`);
  }
  for (const m of css.matchAll(/@import\s+(?:url\()?\s*['"]([^'"]+)['"]/g)) {
    if (external(m[1])) fail(file, `@import from another origin: ${m[1]}`);
  }
}

if (!existsSync(dist)) {
  console.log('dist: missing, run astro build first');
  process.exit(1);
}

const files = walk(dist);
for (const file of files) {
  if (file.endsWith('.css')) checkCss(file, readFileSync(file, 'utf8'));
  if (!file.endsWith('.html')) continue;
  const html = readFileSync(file, 'utf8');
  if (!/<html\b[^>]*\slang="[a-z]{2}"/i.test(html)) fail(file, 'no <html lang>');
  // Whatever the browser fetches by itself: src and srcset on any element
  // (img, source, iframe, script, video, audio, embed, input), href of <link>,
  // data of <object>, poster of <video>.
  for (const m of html.matchAll(/<([a-z][a-z0-9-]*)\b[^>]*>/gi)) {
    const tag = m[1].toLowerCase();
    for (const a of m[0].matchAll(/\s(src|srcset|href|data|poster)\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))/gi)) {
      const attr = a[1].toLowerCase();
      if (attr === 'href' && tag !== 'link') continue;
      if (attr === 'data' && tag !== 'object') continue;
      const value = a[2] ?? a[3] ?? a[4];
      // Alternates and canonical are not fetched: absolute URLs of this site,
      // to a page that exists.
      const rel = tag === 'link' && m[0].match(/\srel="([^"]*)"/i)?.[1];
      if (attr === 'href' && (rel === 'alternate' || rel === 'canonical')) {
        if (!value.startsWith(`${site}${base}/`) || !target(value.slice(site.length))) fail(file, `<link rel="${rel}"> not to a page of ${site}${base}/: ${value}`);
        continue;
      }
      const refs = attr === 'srcset' ? value.split(',').map((c) => c.trim().split(/\s+/)[0]) : [value];
      for (const ref of refs) if (ref && external(ref)) fail(file, `<${tag} ${attr}> to another origin: ${ref}`);
    }
  }
  for (const m of html.matchAll(/<style\b[^>]*>([\s\S]*?)<\/style>/gi)) checkCss(file, m[1]);
  for (const m of html.matchAll(/\shref="([^"]+)"/gi)) {
    const ref = m[1].replace(/&amp;/g, '&');
    if (external(ref) || /^[a-z]+:/i.test(ref) || ref.startsWith('#')) continue;
    if (!ref.startsWith('/')) {
      fail(file, `relative href: ${ref}`);
      continue;
    }
    if (!target(ref)) fail(file, `href to a missing file: ${ref}`);
  }
}

const expected = [url('en', 'home', 'index'), url('fr', 'home', 'index')];
const collected = collect(resolve(here, '../..')).pages;
for (const p of collected) expected.push(url(p.locale, p.section, p.slug));
for (const page of expected) {
  if (!target(page)) fail(null, `missing page ${page}`);
}

// Every page: the two header buttons that need JavaScript (search, theme)
// ship hidden, so neither shows when it cannot work; and the inline script
// that applies a chosen theme comes before the first stylesheet, so the page
// never paints in the other theme first.
for (const page of expected) {
  const file = target(page);
  if (!file) continue;
  const html = readFileSync(file, 'utf8');
  for (const [name, mark] of [['search', 'data-search-open'], ['theme', 'data-theme-toggle']]) {
    const buttons = html.match(new RegExp(`<button\\b[^>]*\\s${mark}[^>]*>`, 'g')) || [];
    if (buttons.length !== 1) fail(file, `header: ${buttons.length} ${name} buttons, expected 1`);
    for (const button of buttons) if (!/\shidden(\s|=|>)/.test(button)) fail(file, `header: the ${name} button ships without hidden`);
  }
  const early = html.indexOf("localStorage.getItem('tabularium:theme')");
  const sheet = html.search(/<link\b[^>]*rel="stylesheet"|<style\b/);
  if (early < 0) fail(file, 'theme: no inline script applies the chosen theme');
  else if (sheet >= 0 && early > sheet) fail(file, 'theme: the inline script comes after a stylesheet');
}

// The home pages: the terminal shows the real headers of `tabularium urgent`
// (tests/urgent.nix) and says it is an example; the tagline and the question
// table come from home.json.
const headers = ['host', 'urgent', 'severe, not exposed', 'severe, no image fix', 'exploited, no fix', 'excepted', 'scanned'];
const exampleWord = { en: 'example', fr: 'exemple' };
const decode = (s) =>
  s
    .replace(/<[^>]*>/g, '')
    .replace(/&#(\d+);/g, (_, n) => String.fromCodePoint(Number(n)))
    .replace(/&#x([0-9a-f]+);/gi, (_, n) => String.fromCodePoint(parseInt(n, 16)))
    .replace(/&quot;/g, '"')
    .replace(/&lt;/g, '<')
    .replace(/&gt;/g, '>')
    .replace(/&amp;/g, '&')
    .replace(/\s+/g, ' ')
    .trim();
const homeData = JSON.parse(readFileSync(resolve(here, '../src/generated/home.json'), 'utf8'));
for (const locale of ['en', 'fr']) {
  const file = target(url(locale, 'home', 'index'));
  if (!file) continue;
  const html = readFileSync(file, 'utf8');
  const start = html.indexOf('data-check="terminal"');
  const terminal = start < 0 ? '' : html.slice(start, html.indexOf('</figure>', start));
  if (!terminal) fail(file, 'home: no terminal');
  const found = [...terminal.matchAll(/<th\b[^>]*>([\s\S]*?)<\/th>/gi)].map((m) => decode(m[1]));
  if (found.join('|') !== headers.join('|')) fail(file, `home: terminal headers ${JSON.stringify(found)}, expected ${JSON.stringify(headers)}`);
  if (!terminal.includes(`>${exampleWord[locale]}<`)) fail(file, `home: the terminal is not labelled "${exampleWord[locale]}"`);
  const tagline = html.match(/<p\b[^>]*data-check="tagline"[^>]*>([\s\S]*?)<\/p>/i);
  if (!tagline || decode(tagline[1]) !== homeData[locale].tagline) fail(file, `home: tagline ${tagline ? JSON.stringify(decode(tagline[1])) : 'missing'}, expected home.json's`);
  const rows = (html.match(/<tr\b[^>]*data-check="question"/gi) || []).length;
  if (rows !== homeData[locale].questions.length) fail(file, `home: ${rows} question rows, expected ${homeData[locale].questions.length}`);
}

// The step pages: "Step N of M" (M the number of step files of the language),
// a rail of M entries with the current one marked, a link to the next step
// (the first guide after the last step), and one checkbox, shipped hidden,
// when the source has a "done when" alert.
const stepWords = { en: (n, m) => `Step ${n} of ${m}`, fr: (n, m) => `Étape ${n} sur ${m}` };
for (const locale of ['en', 'fr']) {
  const steps = collected.filter((p) => p.locale === locale && p.section === 'start').sort((a, b) => a.order - b.order);
  const firstGuide = collected.filter((p) => p.locale === locale && p.section === 'guides').sort((a, b) => a.order - b.order)[0];
  const total = steps.length;
  if (total === 0) fail(null, `${locale}: no step page`);
  steps.forEach((step, i) => {
    const file = target(url(locale, 'start', step.slug));
    if (!file) return;
    const html = readFileSync(file, 'utf8');
    const text = decode(html).replace(/ /g, ' ');
    if (!text.includes(stepWords[locale](i + 1, total))) fail(file, `step: no "${stepWords[locale](i + 1, total)}"`);
    const rail = html.match(/<ol\b[^>]*data-check="rail"[^>]*>([\s\S]*?)<\/ol>/i);
    const entries = rail ? (rail[1].match(/<li\b/gi) || []).length : 0;
    if (entries !== total) fail(file, `step: ${entries} rail entries, expected ${total}`);
    const current = rail ? (rail[1].match(/aria-current="step"/g) || []).length : 0;
    if (current !== 1) fail(file, `step: ${current} rail entries marked current, expected 1`);
    const next = i < steps.length - 1 ? url(locale, 'start', steps[i + 1].slug) : firstGuide && url(locale, 'guides', firstGuide.slug);
    if (!next || !html.match(new RegExp(`<a\\b[^>]*data-check="next"[^>]*href="${next}"|<a\\b[^>]*href="${next}"[^>]*data-check="next"`))) fail(file, `step: no link to the next page ${next}`);
    const boxes = html.match(/<input\b[^>]*type="checkbox"[^>]*>/gi) || [];
    const tips = /^> \[!TIP\]/m.test(step.body) ? 1 : 0;
    if (boxes.length !== tips) fail(file, `step: ${boxes.length} checkboxes, expected ${tips}`);
    // Without JavaScript the box would tick and save nothing: it ships hidden,
    // progress.js shows it.
    for (const box of boxes) if (!/\shidden(\s|=|>)/.test(box)) fail(file, `step: the "done when" checkbox ships without hidden`);
  });
}

// Guide, reference and project pages: one table-of-contents entry per `##`
// heading of the source; the reference pages list both reference pages in
// their left column; on `commands`, a fact strip right after each command
// heading named in the "At a glance" table.
const factsData = JSON.parse(readFileSync(resolve(here, '../src/generated/facts.json'), 'utf8'));
const h2s = (body) => {
  let fenced = false;
  let n = 0;
  for (const line of body.split('\n')) {
    if (/^(```|~~~)/.test(line)) fenced = !fenced;
    else if (!fenced && /^## /.test(line)) n++;
  }
  return n;
};
for (const p of collected.filter((x) => x.section !== 'start')) {
  const file = target(url(p.locale, p.section, p.slug));
  if (!file) continue;
  const html = readFileSync(file, 'utf8');
  const toc = (html.match(/<a\b[^>]*data-check="toc"/gi) || []).length;
  const expectedToc = h2s(p.body);
  if (toc !== expectedToc) fail(file, `${p.section}: ${toc} table-of-contents entries, expected ${expectedToc}`);
  if (p.section === 'reference') {
    const nav = html.match(/<nav\b[^>]*data-check="pages"[^>]*>([\s\S]*?)<\/nav>/i);
    for (const slug of ['commands', 'store']) {
      if (!nav || !nav[1].includes(`href="${url(p.locale, 'reference', slug)}`)) fail(file, `reference: the left column does not list ${slug}`);
    }
  }
  if (p.section === 'reference' && p.slug === 'commands') {
    const commands = Object.keys(factsData[p.locale]);
    const strips = (html.match(/data-check="facts"/g) || []).length;
    if (strips !== commands.length) fail(file, `commands: ${strips} fact strips, expected ${commands.length}`);
    // Matched on the id alone, as Reference.astro does: the heading may hold
    // inline markup (a heading written with backticks gives <code>).
    for (const command of commands) {
      const after = new RegExp(`<h2\\b[^>]*\\sid="${command}"[^>]*>(?:(?!</h2>)[\\s\\S])*</h2>\\s*<[a-z]+\\b[^>]*data-check="facts"[^>]*data-command="${command}"`);
      if (!after.test(html)) fail(file, `commands: no fact strip right after the heading of ${command}`);
    }
  }
}

// Redirect pages: one per old URL, a meta refresh and a canonical link to the
// new page, a visible link to it, and nothing Pagefind would index.
const redirects = JSON.parse(readFileSync(resolve(here, '../src/generated/redirects.json'), 'utf8'));
const redirectFiles = new Set();
for (const [from, to] of redirects) {
  const file = target(from);
  if (!file) {
    fail(null, `redirect: no page at ${from}`);
    continue;
  }
  redirectFiles.add(file);
  const html = readFileSync(file, 'utf8');
  const refresh = html.match(/<meta\b[^>]*http-equiv="refresh"[^>]*content="([^"]*)"/i);
  if (!refresh || refresh[1] !== `0; url=${to}`) fail(file, `redirect: meta refresh ${refresh ? JSON.stringify(refresh[1]) : 'missing'}, expected "0; url=${to}"`);
  const canonical = html.match(/<link\b[^>]*rel="canonical"[^>]*href="([^"]*)"/i);
  if (!canonical || canonical[1] !== `${site}${to}`) fail(file, `redirect: canonical ${canonical ? canonical[1] : 'missing'}, expected ${site}${to}`);
  if (!new RegExp(`<a\\b[^>]*href="${to}"`).test(html)) fail(file, `redirect: no visible link to ${to}`);
  if (/data-pagefind-body/.test(html)) fail(file, 'redirect: marked for the search index');
  // The page shows for an instant: in the chosen theme, as the others.
  if (!html.includes("localStorage.getItem('tabularium:theme')")) fail(file, 'redirect: no inline script applies the chosen theme');
  if (!target(to)) fail(file, `redirect: ${to} is not a page`);
}

// Search: Pagefind's files in dist/pagefind/, one index per language, holding
// exactly the pages marked data-pagefind-body (redirect pages are not).
const pagefind = join(dist, 'pagefind');
for (const name of ['pagefind.js', 'pagefind-ui.js', 'pagefind-ui.css', 'pagefind-entry.json']) {
  if (!existsSync(join(pagefind, name))) fail(null, `search: dist/pagefind/${name} missing`);
}
const marked = { en: 0, fr: 0 };
for (const file of files.filter((f) => f.endsWith('.html'))) {
  const html = readFileSync(file, 'utf8');
  if (redirectFiles.has(file) || !/data-pagefind-body/.test(html)) continue;
  const lang = html.match(/<html\b[^>]*\slang="([a-z]{2})"/i)?.[1];
  if (lang in marked) marked[lang]++;
}
if (existsSync(join(pagefind, 'pagefind-entry.json'))) {
  const entry = JSON.parse(readFileSync(join(pagefind, 'pagefind-entry.json'), 'utf8'));
  for (const lang of Object.keys(marked)) {
    const count = entry.languages?.[lang]?.page_count;
    if (count !== marked[lang] || !count) fail(null, `search: ${lang} index holds ${count ?? 'no'} pages, ${marked[lang]} pages are marked`);
  }
  const others = Object.keys(entry.languages ?? {}).filter((l) => !(l in marked));
  if (others.length) fail(null, `search: unexpected index languages ${others.join(', ')}`);
}

for (const line of failures) console.log(line);
if (failures.length) {
  console.log(`check-dist: ${failures.length} failure${failures.length > 1 ? 's' : ''}`);
  process.exit(1);
}
console.log(`check-dist: ${files.filter((f) => f.endsWith('.html')).length} pages, ${expected.length} expected, all present, nothing external`);
