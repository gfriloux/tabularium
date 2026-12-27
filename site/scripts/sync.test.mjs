import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, mkdirSync, writeFileSync, existsSync, readFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { base as configBase, collect, site as configSite, url, write } from './sync.mjs';

const gh = 'https://github.com/gfriloux/tabularium';

const base = {
  'README.md': [
    '# tabularium', '',
    'First line of the tagline,', 'second line.', '',
    'Another paragraph.', '',
    '| Question | Command |', '|---|---|',
    '| Is an update urgent? | `tabularium urgent [<host>]` |',
    '| Where does the fleet stand? | `tabularium status [<host>]`, `tabularium web` |', '',
  ].join('\n'),
  'docs/start/2-record.md': '# Record\n\nBody of record.\n',
  'docs/start/1-install.md':
    '---\ntime: "1 min"\nneeds: \'a flake\'\n---\n\n# Install\n\nSee [commands](../commands.md#urgent) and [guide](../exposure.md), [start](../getting-started.md) and [spec](../superpowers/x.md).\n',
  'docs/getting-started.md': '# Getting started\n',
  'docs/superpowers/x.md': '# x\n',
  'docs/commands.md': [
    '# Commands', '',
    '| Other | x |', '|---|---|', '| a | b |', '',
    '## At a glance', '',
    '| Command | Reads | Writes | `nix` | Network |', '|---|---|---|---|---|',
    '| `record` | the tree | a record | yes | none |',
    '| `urgent` | cve exports | an urgency export | no | CISA KEV |', '',
    '## urgent', '', 'Text.', '',
  ].join('\n'),
  'docs/store.md': '# Store\n',
  'docs/exposure.md': '# Exposure\n',
  'docs/images.md': '# Images\n',
  'docs/exceptions.md': '# Exceptions\n',
  'docs/notify.md': '# Notify\n',
  'docs/design.md': '# Design\n',
  'docs/fr/commands.md':
    '# Commandes\n\n| Commande | Lit | Écrit | `nix` | Réseau |\n|---|---|---|---|---|\n| `record` | l\'arbre | un enregistrement | oui | aucun |\n| `urgent` | les exports | un export | non | CISA KEV |\n',
  'docs/fr/start/1-install.md': '# Installer\n\nVoir [commandes](../commands.md#urgent).\n',
};

// `extra` overrides or adds files; a null value leaves the file out.
function fixture(extra = {}) {
  const repo = mkdtempSync(join(tmpdir(), 'sync-'));
  for (const [f, t] of Object.entries({ ...base, ...extra })) {
    if (t === null) continue;
    mkdirSync(dirname(join(repo, f)), { recursive: true });
    writeFileSync(join(repo, f), t);
  }
  return repo;
}

const find = (r, locale, section, slug) =>
  r.pages.find((p) => p.locale === locale && p.section === section && p.slug === slug);

test('url has four shapes', () => {
  assert.equal(url('en', 'home', 'index'), '/tabularium/');
  assert.equal(url('fr', 'home', 'index'), '/tabularium/fr/');
  assert.equal(url('en', 'guides', 'images'), '/tabularium/guides/images/');
  assert.equal(url('fr', 'guides', 'images'), '/tabularium/fr/guides/images/');
});

test('pages: sections, order, once per language, home apart', () => {
  const r = collect(fixture());
  assert.equal(r.pages.length, (2 + 4 + 2 + 1) * 2);
  assert.equal(r.pages.some((p) => p.section === 'home'), false);
  assert.deepEqual(
    r.pages.filter((p) => p.locale === 'en' && p.section === 'start').map((p) => [p.slug, p.order]),
    [['install', 1], ['record', 2]],
  );
  assert.deepEqual(
    r.pages.filter((p) => p.locale === 'en' && p.section === 'guides').map((p) => p.slug),
    ['exposure', 'images', 'exceptions', 'notify'],
  );
  assert.equal(find(r, 'en', 'guides', 'notify').order, 4);
});

test('a repository without docs/start is accepted', () => {
  const repo = fixture({ 'docs/start/1-install.md': null, 'docs/start/2-record.md': null, 'docs/fr/start/1-install.md': null });
  assert.equal(collect(repo).pages.filter((p) => p.section === 'start').length, 0);
});

test('French file is used when present', () => {
  const p = find(collect(fixture()), 'fr', 'start', 'install');
  assert.equal(p.title, 'Installer');
  assert.equal(p.fallback, false);
  assert.equal(p.editUrl, `${gh}/edit/main/docs/fr/start/1-install.md`);
});

test('no French file: English body under fr, fallback, editUrl on the English file', () => {
  const p = find(collect(fixture()), 'fr', 'start', 'record');
  assert.equal(p.fallback, true);
  assert.equal(p.title, 'Record');
  assert.match(p.body, /Body of record/);
  assert.equal(p.editUrl, `${gh}/edit/main/docs/start/2-record.md`);
  assert.equal(find(collect(fixture()), 'en', 'start', 'record').fallback, false);
});

test('fallback page links under /fr/', () => {
  const repo = fixture({ 'docs/start/2-record.md': '# Record\n\nSee [c](../commands.md#urgent).\n' });
  assert.match(find(collect(repo), 'fr', 'start', 'record').body, /\]\(\/tabularium\/fr\/reference\/commands\/#urgent\)/);
});

test('front matter time and needs, H1 after it; absent keys are null', () => {
  const r = collect(fixture());
  const p = find(r, 'en', 'start', 'install');
  assert.equal(p.title, 'Install');
  assert.equal(p.time, '1 min');
  assert.equal(p.needs, 'a flake');
  assert.doesNotMatch(p.body, /^---/);
  const q = find(r, 'en', 'start', 'record');
  assert.equal(q.time, null);
  assert.equal(q.needs, null);
  assert.equal(find(r, 'en', 'guides', 'images').time, null);
});

test('links to pages keep the language and the anchor; others go to GitHub', () => {
  const r = collect(fixture());
  const en = find(r, 'en', 'start', 'install').body;
  assert.match(en, /\]\(\/tabularium\/reference\/commands\/#urgent\)/);
  assert.match(en, /\]\(\/tabularium\/guides\/exposure\/\)/);
  assert.ok(en.includes(`](${gh}/blob/main/docs/getting-started.md)`));
  assert.ok(en.includes(`](${gh}/blob/main/docs/superpowers/x.md)`));
  assert.match(find(r, 'fr', 'start', 'install').body, /\]\(\/tabularium\/fr\/reference\/commands\/#urgent\)/);
});

test('link to a missing file throws, naming file and target', () => {
  const repo = fixture({ 'docs/store.md': '# Store\n\n[x](nothing.md)\n' });
  assert.throws(() => collect(repo), (e) => /docs\/store\.md/.test(e.message) && /nothing\.md/.test(e.message));
});

test('a French file linking to a target only on the English side throws', () => {
  const repo = fixture({ 'docs/fr/start/1-install.md': '# Installer\n\n[x](../store.md)\n' });
  assert.throws(() => collect(repo), (e) => /docs\/fr\/start\/1-install\.md/.test(e.message) && /store\.md/.test(e.message));
});

test('start files are ordered by number, not by name', () => {
  const repo = fixture({ 'docs/start/1-install.md': null, 'docs/start/2-record.md': '# B\n', 'docs/start/10-a.md': '# A\n', 'docs/fr/start/1-install.md': null });
  const start = collect(repo).pages.filter((p) => p.locale === 'en' && p.section === 'start');
  assert.deepEqual(start.map((p) => [p.slug, p.order]), [['record', 2], ['a', 10]]);
});

test('file without a title throws', () => {
  const repo = fixture({ 'docs/store.md': 'no title\n' });
  assert.throws(() => collect(repo), /docs\/store\.md/);
});

test('home: tagline and questions', () => {
  const h = collect(fixture()).home;
  assert.equal(h.en.tagline, 'First line of the tagline, second line.');
  assert.deepEqual(h.en.questions, [
    { question: 'Is an update urgent?', command: 'urgent', href: '/tabularium/reference/commands/#urgent' },
    { question: 'Where does the fleet stand?', command: 'status', href: '/tabularium/reference/commands/#status' },
  ]);
  assert.equal(h.fr.questions[0].href, '/tabularium/fr/reference/commands/#urgent');
});

test('home: French README, first table', () => {
  const repo = fixture({
    'docs/fr/README.md': '# tabularium\n\nLe slogan.\n\n| Question | Commande |\n|---|---|\n| Urgent ? | `tabularium urgent [<host>]` |\n',
  });
  const h = collect(repo).home;
  assert.equal(h.fr.tagline, 'Le slogan.');
  assert.deepEqual(h.fr.questions, [
    { question: 'Urgent ?', command: 'urgent', href: '/tabularium/fr/reference/commands/#urgent' },
  ]);
});

test('facts: the At a glance table, columns 2, 3 and 5', () => {
  const f = collect(fixture()).facts;
  assert.deepEqual(f.en, {
    record: { reads: 'the tree', writes: 'a record', network: 'none' },
    urgent: { reads: 'cve exports', writes: 'an urgency export', network: 'CISA KEV' },
  });
  assert.deepEqual(Object.keys(f.fr), ['record', 'urgent']);
});

test('facts: French table headed Commande', () => {
  const repo = fixture({
    'docs/fr/commands.md':
      '# Commandes\n\n| Commande | Lit | Écrit | `nix` | Réseau |\n|---|---|---|---|---|\n| `last` | le dernier | rien | non | aucun |\n',
  });
  assert.deepEqual(collect(repo).facts.fr, { last: { reads: 'le dernier', writes: 'rien', network: 'aucun' } });
});

test('redirects', () => {
  const { redirects } = collect(fixture());
  const has = (a, b) => assert.ok(redirects.some(([x, y]) => x === a && y === b), `${a} -> ${b}`);
  has('/tabularium/getting-started/', '/tabularium/start/install/');
  has('/tabularium/fr/commands/', '/tabularium/fr/reference/commands/');
  has('/tabularium/store/', '/tabularium/reference/store/');
  has('/tabularium/exposure/', '/tabularium/guides/exposure/');
  has('/tabularium/fr/images/', '/tabularium/fr/guides/images/');
  has('/tabularium/exceptions/', '/tabularium/guides/exceptions/');
  has('/tabularium/design/', '/tabularium/project/design/');
  assert.equal(redirects.length, 14);
});

test('write: pages with front matter on one JSON line, generated files', () => {
  const site = mkdtempSync(join(tmpdir(), 'site-'));
  write(collect(fixture()), site);
  const page = readFileSync(join(site, 'src/content/docs/en/start/install.md'), 'utf8');
  const lines = page.split('\n');
  assert.equal(lines[0], '---');
  assert.equal(lines[2], '---');
  const meta = JSON.parse(lines[1]);
  assert.equal(meta.title, 'Install');
  assert.equal(meta.time, '1 min');
  assert.equal(meta.order, 1);
  assert.ok(existsSync(join(site, 'src/content/docs/fr/start/record.md')));
  for (const n of ['home', 'facts', 'redirects']) JSON.parse(readFileSync(join(site, `src/generated/${n}.json`), 'utf8'));
});

test('base and site come from astro.config.mjs', () => {
  const text = readFileSync(new URL('../astro.config.mjs', import.meta.url), 'utf8');
  assert.match(text, new RegExp(`^export const base = '${configBase}';$`, 'm'));
  assert.match(text, new RegExp(`^export const site = '${configSite}';$`, 'm'));
  assert.equal(configBase, '/tabularium');
  assert.equal(configSite, 'https://gfriloux.github.io');
  assert.equal(url('en', 'guides', 'images'), `${configBase}/guides/images/`);
});

// The front matter is read from the file used for the language, never merged
// with the English one: a French step without `time` or `needs` shows none,
// even when the English step has them.
test('a French step without time or needs has none, whatever the English one says', () => {
  const r = collect(fixture({ 'docs/fr/start/1-install.md': '---\nneeds: "une flake"\n---\n\n# Installer\n\nCorps.\n' }));
  assert.equal(find(r, 'en', 'start', 'install').time, '1 min');
  const fr = find(r, 'fr', 'start', 'install');
  assert.equal(fr.time, null);
  assert.equal(fr.needs, 'une flake');
  const bare = find(collect(fixture()), 'fr', 'start', 'install');
  assert.equal(bare.time, null);
  assert.equal(bare.needs, null);
});

test('a French guide is used once it exists: notify is no longer a fallback', () => {
  assert.equal(find(collect(fixture()), 'fr', 'guides', 'notify').fallback, true);
  const r = collect(fixture({ 'docs/fr/notify.md': '# Notifications\n\nCorps.\n' }));
  const p = find(r, 'fr', 'guides', 'notify');
  assert.equal(p.fallback, false);
  assert.equal(p.title, 'Notifications');
  assert.equal(p.editUrl, `${gh}/edit/main/docs/fr/notify.md`);
  const left = r.pages.filter((x) => x.fallback).map((x) => `${x.section}/${x.slug}`).sort();
  assert.equal(left.includes('guides/notify'), false);
  assert.ok(left.includes('project/design'));
});
