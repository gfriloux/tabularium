// The pages of the site are the Markdown files of the repository (README.md,
// docs/**/*.md, and their French versions under docs/fr/). GitHub renders
// them as they are; the site needs a title, links between pages where the
// files link to each other, and a few pieces read from the README and from
// commands.md. This script writes the site's copy and is the only writer of
// src/content/docs and src/generated.
import { existsSync, mkdirSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { dirname, join, normalize, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const here = dirname(fileURLToPath(import.meta.url));
const github = 'https://github.com/gfriloux/tabularium';

// `base` and `site` are declared once, in astro.config.mjs; read from its text
// so that this script does not load Astro.
function config(name) {
  const text = readFileSync(resolve(here, '../astro.config.mjs'), 'utf8');
  const m = text.match(new RegExp(`^export const ${name} = '([^']+)';$`, 'm'));
  if (!m) throw new Error(`astro.config.mjs: no "export const ${name} = '...';" line`);
  return m[1];
}
export const base = config('base');
export const site = config('site');
const locales = ['en', 'fr'];

const guides = ['exposure', 'images', 'exceptions', 'notify'];
const reference = ['commands', 'store'];
const project = ['design'];

// Ordered {section, slug, file}. The pages of `start` are the files
// docs/start/<n>-<slug>.md, in the order of <n>.
export function sources(repo) {
  const start = [];
  const dir = join(repo, 'docs/start');
  if (existsSync(dir)) {
    for (const name of readdirSync(dir)) {
      const m = name.match(/^(\d+)-(.+)\.md$/);
      if (m) start.push({ n: Number(m[1]), section: 'start', slug: m[2], file: `docs/start/${name}` });
    }
  }
  start.sort((a, b) => a.n - b.n);
  const list = (section, slugs) => slugs.map((slug) => ({ section, slug, file: `docs/${slug}.md` }));
  return [
    { section: 'home', slug: 'index', file: 'README.md' },
    ...start.map(({ section, slug, file }) => ({ section, slug, file })),
    ...list('guides', guides),
    ...list('reference', reference),
    ...list('project', project),
  ];
}

export function url(locale, section, slug) {
  const root = locale === 'fr' ? `${base}/fr/` : `${base}/`;
  return section === 'home' ? root : `${root}${section}/${slug}/`;
}

// docs/<path> → docs/fr/<path>; README.md → docs/fr/README.md
function frFile(file) {
  return file === 'README.md' ? 'docs/fr/README.md' : file.replace(/^docs\//, 'docs/fr/');
}

// A link keeps the reader in the language of the page it is on. `from` is the
// file the text was read from, `pages` maps every page file to its place.
function link(repo, pages, from, locale, target) {
  if (/^([a-z]+:|#)/i.test(target)) return target;
  const [path, anchor = ''] = target.split('#');
  const file = normalize(join(dirname(from), path));
  if (!existsSync(join(repo, file))) throw new Error(`${from}: link to ${target}, which does not exist`);
  const hash = anchor ? `#${anchor}` : '';
  const page = pages.get(file);
  // Not a page of the site (specs, plans, sources): the file on GitHub.
  if (!page) return `${github}/blob/main/${file}${hash}`;
  return url(locale, page.section, page.slug) + hash;
}

// Front matter of a step: two optional string keys, no YAML library.
function frontMatter(text) {
  const m = text.match(/^---\n([\s\S]*?)\n---\n/);
  if (!m) return { time: null, needs: null, rest: text };
  const meta = { time: null, needs: null };
  for (const line of m[1].split('\n')) {
    const kv = line.match(/^(time|needs):\s*(.*?)\s*$/);
    if (kv) meta[kv[1]] = kv[2].replace(/^(["'])(.*)\1$/, '$2');
  }
  return { ...meta, rest: text.slice(m[0].length) };
}

function tables(body) {
  const found = [];
  let current = null;
  for (const line of body.split('\n')) {
    if (line.startsWith('|')) {
      (current ??= []).push(line.replace(/^\||\|\s*$/g, '').split('|').map((c) => c.trim()));
    } else if (current) {
      found.push(current);
      current = null;
    }
  }
  if (current) found.push(current);
  // header row, then the separator, then the data
  return found.map((rows) => ({ header: rows[0], rows: rows.slice(2) }));
}

function readPage(repo, file) {
  const text = readFileSync(join(repo, file), 'utf8');
  const { time, needs, rest } = frontMatter(text);
  const heading = rest.match(/^\n*# (.+)\n/);
  if (!heading) throw new Error(`${file}: no "# title" on the first line`);
  return { title: heading[1], time, needs, body: rest.slice(heading[0].length) };
}

function resolveBody(repo, pages, file, locale, body) {
  return body.replace(/\]\(([^)\s]+)\)/g, (_, target) => `](${link(repo, pages, file, locale, target)})`);
}

// File to read for a language: the French one when it exists.
function pick(repo, file, locale) {
  if (locale === 'fr' && existsSync(join(repo, frFile(file)))) return { used: frFile(file), fallback: false };
  return { used: file, fallback: locale === 'fr' };
}

function readHome(repo, pages, locale) {
  const { used } = pick(repo, 'README.md', locale);
  const { body } = readPage(repo, used);
  const first = body.match(/^\n*((?:.+\n)+)/);
  if (!first) throw new Error(`${used}: no first paragraph for the home page`);
  const tagline = first[1].replace(/\n/g, ' ').trim();
  const all = tables(body);
  const table = all.find((t) => t.header[0] === 'Question') ?? all[0];
  if (!table) throw new Error(`${used}: no question table`);
  const questions = table.rows.map(([question, cell]) => {
    const command = cell.match(/`tabularium (\S+?)[\s`]/)?.[1];
    if (!command) throw new Error(`${used}: no command in "${cell}"`);
    return { question, command, href: `${url(locale, 'reference', 'commands')}#${command}` };
  });
  return { tagline, questions };
}

function readFacts(repo, locale) {
  const { used } = pick(repo, 'docs/commands.md', locale);
  const { body } = readPage(repo, used);
  const table = tables(body).find((t) => ['Command', 'Commande'].includes(t.header[0]));
  if (!table) throw new Error(`${used}: no table whose first header is Command`);
  const facts = {};
  for (const row of table.rows) {
    facts[row[0].replace(/`/g, '')] = { reads: row[1], writes: row[2], network: row[4] };
  }
  return facts;
}

export function collect(repo) {
  const list = sources(repo);
  const pages = new Map();
  for (const s of list) {
    pages.set(s.file, s);
    pages.set(frFile(s.file), s);
  }
  const result = { pages: [], home: {}, facts: {}, redirects: [] };
  const order = {};
  for (const s of list) {
    if (s.section === 'home') continue;
    order[s.section] = (order[s.section] ?? 0) + 1;
    const n = s.section === 'start' ? Number(s.file.match(/\/(\d+)-/)[1]) : order[s.section];
    for (const locale of locales) {
      const { used, fallback } = pick(repo, s.file, locale);
      const page = readPage(repo, used);
      result.pages.push({
        locale,
        section: s.section,
        slug: s.slug,
        order: n,
        title: page.title,
        time: page.time,
        needs: page.needs,
        fallback,
        editUrl: `${github}/edit/main/${fallback ? s.file : used}`,
        body: resolveBody(repo, pages, used, locale, page.body),
      });
    }
  }
  for (const locale of locales) {
    result.home[locale] = readHome(repo, pages, locale);
    result.facts[locale] = readFacts(repo, locale);
  }
  const moved = [
    ['getting-started', 'start', 'install'],
    ['commands', 'reference', 'commands'],
    ['store', 'reference', 'store'],
    ['exposure', 'guides', 'exposure'],
    ['images', 'guides', 'images'],
    ['exceptions', 'guides', 'exceptions'],
    ['design', 'project', 'design'],
  ];
  for (const locale of locales) {
    for (const [old, section, slug] of moved) {
      result.redirects.push([`${url(locale, 'home', 'index')}${old}/`, url(locale, section, slug)]);
    }
  }
  return result;
}

export function write(result, siteDir) {
  const content = join(siteDir, 'src/content/docs');
  const generated = join(siteDir, 'src/generated');
  rmSync(content, { recursive: true, force: true });
  rmSync(generated, { recursive: true, force: true });
  for (const p of result.pages) {
    const dir = join(content, p.locale, p.section);
    mkdirSync(dir, { recursive: true });
    // JSON is YAML: the front matter is one flow mapping.
    const { body, locale, slug, ...front } = p;
    writeFileSync(join(dir, `${slug}.md`), `---\n${JSON.stringify(front)}\n---\n${body}`);
  }
  mkdirSync(generated, { recursive: true });
  for (const name of ['home', 'facts', 'redirects']) {
    writeFileSync(join(generated, `${name}.json`), JSON.stringify(result[name], null, 2) + '\n');
  }
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  const result = collect(resolve(here, '../..'));
  write(result, resolve(here, '..'));
  const fallbacks = result.pages.filter((p) => p.fallback).map((p) => `${p.section}/${p.slug}`);
  console.log(`sync: ${result.pages.length} pages, French fallbacks: ${fallbacks.join(', ') || 'none'}`);
}
