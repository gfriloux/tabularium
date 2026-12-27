import { getCollection, type CollectionEntry } from 'astro:content';
import type { Locale } from '../i18n/ui';

export type Page = CollectionEntry<'docs'> & { locale: Locale; slug: string; path: string };

// Every generated page, with its language, slug and path (without base and
// language), in their order within their section.
export async function pages(): Promise<Page[]> {
  const all = await getCollection('docs');
  return all
    .map((entry) => {
      // sync.mjs writes <locale>/<section>/<slug>.md and nothing else.
      const parts = entry.id.split('/');
      if (parts.length !== 3 || parts.some((p) => p === '')) {
        throw new Error(`src/content/docs/${entry.id}: expected <locale>/<section>/<slug>, rerun scripts/sync.mjs`);
      }
      const [locale, section, slug] = parts;
      if (locale !== 'en' && locale !== 'fr') throw new Error(`src/content/docs/${entry.id}: unknown language ${locale}`);
      return { ...entry, locale: locale as Locale, slug, path: `${section}/${slug}/` };
    })
    .sort((a, b) => a.data.order - b.data.order);
}

// Path of the first page of a section in a language.
export async function first(locale: Locale, section: string): Promise<string> {
  const page = (await pages()).find((p) => p.locale === locale && p.data.section === section);
  if (!page) throw new Error(`no page in section ${section} (${locale})`);
  return page.path;
}
