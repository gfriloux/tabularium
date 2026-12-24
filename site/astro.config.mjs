import { defineConfig } from 'astro/config';
import starlight from '@astrojs/starlight';

// scripts/sync.mjs reads this line to write the links between pages.
export const base = '/tabularium';

export default defineConfig({
  site: 'https://gfriloux.github.io',
  base,
  integrations: [
    starlight({
      title: 'tabularium',
      description:
        'Health records of a NixOS fleet, derived from its repository and a local, uncommitted store.',
      logo: {
        light: './src/assets/logo-light.svg',
        dark: './src/assets/logo-dark.svg',
        alt: '',
      },
      favicon: '/favicon.svg',
      customCss: [
        '@fontsource/marcellus/400.css',
        '@fontsource-variable/atkinson-hyperlegible-next/wght.css',
        '@fontsource-variable/atkinson-hyperlegible-next/wght-italic.css',
        '@fontsource-variable/atkinson-hyperlegible-mono/wght.css',
        './src/styles/tabularium.css',
      ],
      // Code blocks are commands to copy, not a terminal to look at: no window frame.
      expressiveCode: {
        themes: ['vitesse-dark', 'vitesse-light'],
        defaultProps: { frame: 'code' },
        useStarlightUiThemeColors: true,
        styleOverrides: {
          borderRadius: '3px',
          borderColor: 'var(--sl-color-gray-5)',
          codeBackground: 'var(--sl-color-gray-6)',
          frames: {
            frameBoxShadowCssValue: 'none',
            editorBackground: 'var(--sl-color-gray-6)',
            terminalBackground: 'var(--sl-color-gray-6)',
          },
        },
      },
      social: [
        {
          icon: 'github',
          label: 'GitHub',
          href: 'https://github.com/gfriloux/tabularium',
        },
      ],
      // English at the root of the site, French under /fr/.
      defaultLocale: 'root',
      locales: {
        root: { label: 'English', lang: 'en' },
        fr: { label: 'Français', lang: 'fr' },
      },
      sidebar: [
        {
          label: 'Guide',
          items: [
            { slug: 'index', label: 'Overview', translations: { fr: "Vue d'ensemble" } },
            { slug: 'getting-started' },
            { slug: 'commands' },
            { slug: 'store' },
          ],
        },
        {
          label: 'Topics',
          translations: { fr: 'Sujets' },
          items: [{ slug: 'exposure' }, { slug: 'images' }, { slug: 'exceptions' }],
        },
        {
          label: 'Project',
          translations: { fr: 'Projet' },
          items: [{ slug: 'design', label: 'Design' }],
        },
      ],
    }),
  ],
});
