// The pages of the site are the Markdown files of the repository (README.md,
// docs/*.md, and their French versions in docs/fr/). GitHub renders them as
// they are; the site needs a `title` and links between pages where the files
// link to each other. This script writes the site's copy and is the only
// writer of src/content/docs.
import { existsSync, mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { dirname, join, normalize, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const here = dirname(fileURLToPath(import.meta.url));
const repo = resolve(here, '../..');
const out = resolve(here, '../src/content/docs');
const github = 'https://github.com/gfriloux/tabularium';
const base = readFileSync(resolve(here, '../astro.config.mjs'), 'utf8').match(/base = '([^']*)'/)[1];

// Page of the site → its English file. A page without a French file
// (docs/fr/<name>) is served in English under /fr/ by Starlight.
const sources = {
  index: 'README.md',
  'getting-started': 'docs/getting-started.md',
  commands: 'docs/commands.md',
  store: 'docs/store.md',
  exposure: 'docs/exposure.md',
  images: 'docs/images.md',
  exceptions: 'docs/exceptions.md',
  design: 'docs/design.md',
};

// Repository file → {slug, locale} ('' is English, the root of the site).
const pages = {};
for (const [slug, file] of Object.entries(sources)) {
  pages[file] = { slug, locale: '' };
  const fr = `docs/fr/${file.split('/').pop()}`;
  if (existsSync(join(repo, fr))) pages[fr] = { slug, locale: 'fr' };
}

// The home page opens on the building: the arcade, the first paragraph of the
// README as tagline, two ways in.
const arcade = readFileSync(resolve(here, '../src/assets/arcade.svg'), 'utf8').trim();
const actions = {
  '': [
    ['Get started', 'getting-started', 'primary'],
    ['All commands', 'commands', 'secondary'],
  ],
  fr: [
    ['Démarrer', 'getting-started', 'primary'],
    ['Les commandes', 'commands', 'secondary'],
  ],
};
function hero(locale, tagline) {
  return {
    tagline,
    image: { html: arcade },
    actions: actions[locale].map(([text, slug, variant]) => ({
      text,
      link: [base, locale, slug].filter((p) => p !== '').join('/') + '/',
      variant,
    })),
  };
}

// A link keeps the reader in the language of the page it is on.
function link(from, target) {
  if (/^([a-z]+:|#)/i.test(target)) return target;
  const [path, anchor = ''] = target.split('#');
  const file = normalize(join(dirname(from), path));
  if (!existsSync(join(repo, file))) throw new Error(`${from}: link to ${target}, which does not exist`);
  const hash = anchor ? `#${anchor}` : '';
  const page = pages[file];
  // Not a page of the site (specs, plans, sources): the file on GitHub.
  if (!page) return `${github}/blob/main/${file}${hash}`;
  const locale = pages[from].locale;
  return [base, locale, page.slug === 'index' ? '' : page.slug].filter((p) => p !== '').join('/') + '/' + hash;
}

rmSync(out, { recursive: true, force: true });
for (const [file, { slug, locale }] of Object.entries(pages)) {
  const text = readFileSync(join(repo, file), 'utf8');
  const heading = text.match(/^# (.+)\n/);
  if (!heading) throw new Error(`${file}: no "# title" on the first line`);
  let body = text
    .slice(heading[0].length)
    .replace(/\]\(([^)\s]+)\)/g, (_, target) => `](${link(file, target)})`);
  // JSON is YAML: the front matter is one flow mapping.
  const front = { title: heading[1], editUrl: `${github}/edit/main/${file}` };
  if (slug === 'index') {
    // The first paragraph moves into the hero instead of being said twice.
    const first = body.match(/^\n*((?:.+\n)+)/);
    if (!first) throw new Error(`${file}: no first paragraph for the home page`);
    front.hero = hero(locale, first[1].replace(/\n/g, ' ').trim());
    body = body.slice(first[0].length);
  }
  mkdirSync(join(out, locale), { recursive: true });
  writeFileSync(join(out, locale, `${slug}.md`), `---\n${JSON.stringify(front)}\n---\n${body}`);
}
console.log(`sync: ${Object.keys(pages).length} pages`);
