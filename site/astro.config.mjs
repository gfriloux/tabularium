import { defineConfig } from 'astro/config';
import { unified } from '@astrojs/markdown-remark';
import alerts from './src/lib/alerts.mjs';
import tables from './src/lib/tables.mjs';

// scripts/sync.mjs reads these two lines (links between pages, redirects);
// scripts/check-dist.mjs takes them from there.
export const base = '/tabularium';
export const site = 'https://gfriloux.github.io';

// Code on the `--well` background of tokens.css, in colours of the palette.
// The background below is the light theme's; base.css puts the token over it.
// scripts/tokens.test.mjs checks every colour below on the well of both themes.
const tablet = {
  name: 'tabularium',
  type: 'dark',
  colors: { 'editor.background': '#0a2620', 'editor.foreground': '#f4f6f0' },
  tokenColors: [
    { settings: { foreground: '#f4f6f0' } },
    { scope: ['comment', 'punctuation.definition.comment'], settings: { foreground: '#8fb3a8', fontStyle: 'italic' } },
    { scope: ['string', 'string.quoted', 'markup.inline.raw'], settings: { foreground: '#c9ebe1' } },
    {
      scope: ['variable', 'variable.other', 'variable.parameter', 'support.variable', 'meta.attribute', 'entity.name.tag'],
      settings: { foreground: '#f1e2bd' },
    },
    { scope: ['constant', 'constant.numeric', 'constant.language', 'support.type.property-name'], settings: { foreground: '#f1e2bd' } },
    { scope: ['keyword', 'storage', 'keyword.operator', 'punctuation', 'meta.brace'], settings: { foreground: '#9cc9bc' } },
    { scope: ['entity.name.function', 'support.function', 'entity.name'], settings: { foreground: '#f4f6f0', fontStyle: 'bold' } },
  ],
};

export default defineConfig({
  site,
  base,
  markdown: {
    // The text as written in the sources, as GitHub shows it: no smart quotes.
    processor: unified({ remarkPlugins: [alerts], rehypePlugins: [tables], smartypants: false }),
    shikiConfig: { theme: tablet, wrap: false },
  },
});
