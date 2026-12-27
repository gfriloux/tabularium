export type Locale = 'en' | 'fr';

export const locales: Locale[] = ['en', 'fr'];

export const ui = {
  en: {
    skip: 'Skip to content',
    navLabel: 'Site',
    home: 'tabularium, home',
    start: 'Start',
    guides: 'Guides',
    reference: 'Reference',
    github: 'GitHub',
    otherCode: 'FR',
    otherName: 'Français (FR)',
    footerLabel: 'About this site',
    store: 'The store stays on your machine: tabularium never publishes it.',
    source: 'Source on GitHub',
    design: 'Design notes',
    fallback: 'This page has no translation yet: here is the English version.',
    search: 'Search',
    searchName: 'Search the documentation',
    searchClose: 'Close',
    themeDark: 'Switch to the dark theme',
    themeLight: 'Switch to the light theme',
    searchLoading: 'Loading the search index.',
    searchFailed: 'The search index could not be loaded. Reload the page to try again, or use the menu.',
    moved: 'This page has moved',
    movedTo: 'It is now here:',
  },
  fr: {
    skip: 'Aller au contenu',
    navLabel: 'Site',
    home: 'tabularium, accueil',
    start: 'Démarrer',
    guides: 'Guides',
    reference: 'Référence',
    github: 'GitHub',
    otherCode: 'EN',
    otherName: 'English (EN)',
    footerLabel: 'À propos de ce site',
    store: 'Le store reste sur votre machine : tabularium ne le publie jamais.',
    source: 'Le code sur GitHub',
    design: 'Notes de conception',
    search: 'Rechercher',
    searchName: 'Rechercher dans la documentation',
    searchClose: 'Fermer',
    themeDark: 'Passer au thème sombre',
    themeLight: 'Passer au thème clair',
    searchLoading: "Chargement de l'index de recherche.",
    searchFailed: "L'index de recherche n'a pas pu être chargé. Rechargez la page pour réessayer, ou passez par le menu.",
    moved: "Cette page a changé d'adresse",
    movedTo: 'Elle est désormais ici :',
    fallback: "Cette page n'est pas encore traduite : voici la version anglaise.",
  },
} as const;

export type Key = keyof (typeof ui)['en'];

// Copy of the home page other than the tagline and the question table (those
// come from README.md through home.json). Text between backticks is shown as
// code. Every fact here is in README.md or docs/start/.
export const homeCopy = {
  en: {
    title: 'Know what your NixOS fleet runs, and when an update is urgent.',
    tryNote: 'Run it from the checkout of your fleet\'s flake. `x86_64-linux` only.',
    copy: 'Copy',
    copyName: 'Copy the command',
    copied: 'Copied',
    copiedSay: 'Command copied to the clipboard.',
    copyFailed: 'Copy failed: select the command and copy it by hand.',
    example: 'example',
    gesturesTitle: 'Three commands to get there',
    gestures: [
      {
        title: 'Record a deployment',
        text: 'Put `tabularium record` in front of the command you already deploy with.',
        command: 'tabularium record skitarii -- deploy .#skitarii',
        cost: 'Your deploy, plus about 2 min',
      },
      {
        title: 'Scan the host',
        text: 'What is deployed is compared with `main`, and `main` with an update.',
        command: 'tabularium cve skitarii',
        cost: 'Minutes, 35 on the first run',
      },
      {
        title: 'Ask if it is urgent',
        text: 'The exit code answers your scripts: 0, 10 or 11.',
        command: 'tabularium urgent',
        cost: 'Seconds, rerun at will',
      },
    ],
    cellsTitle: 'A table that never guesses',
    cellsText: 'What tabularium does not know, it writes as such. Three cells to know before you read your first result.',
    cells: [
      { cell: '?', text: 'Unknown. Never a guessed `0`.' },
      { cell: 'stale', text: 'The export is older than the last deploy.' },
      { cell: 'never', text: 'No deployment recorded, or no scan.' },
    ],
    cellsMore: 'Every cell, in step 4',
    questionsTitle: 'A command for each question',
    question: 'Question',
    command: 'Command',
    waysTitle: 'Where to go next',
    ways: {
      start: 'Five steps, from install to a first answer, then setting a CVE aside.',
      guides: 'Exposure, container images, exceptions, notifications.',
      reference: 'Every command and its exit codes, the store.',
    },
  },
  fr: {
    title: 'Sachez ce qui tourne sur votre parc NixOS, et quand une mise à jour est urgente.',
    tryNote: 'À lancer depuis le checkout de la flake de votre parc. `x86_64-linux` uniquement.',
    copy: 'Copier',
    copyName: 'Copier la commande',
    copied: 'Copié',
    copiedSay: 'Commande copiée dans le presse-papiers.',
    copyFailed: 'La copie a échoué : sélectionnez la commande et copiez-la à la main.',
    example: 'exemple',
    gesturesTitle: 'Trois gestes pour y arriver',
    gestures: [
      {
        title: 'Enregistrez un déploiement',
        text: 'Mettez `tabularium record` devant votre commande de déploiement habituelle.',
        command: 'tabularium record skitarii -- deploy .#skitarii',
        cost: 'Votre déploiement, plus environ 2 min',
      },
      {
        title: 'Scannez l\'hôte',
        text: 'Ce qui est déployé est comparé à `main`, et `main` à une mise à jour.',
        command: 'tabularium cve skitarii',
        cost: 'Des minutes, 35 au premier lancement',
      },
      {
        title: 'Demandez si c\'est urgent',
        text: 'Le code de sortie répond à vos scripts : 0, 10 ou 11.',
        command: 'tabularium urgent',
        cost: 'Quelques secondes, à relancer à volonté',
      },
    ],
    cellsTitle: 'Un tableau qui ne devine jamais',
    cellsText: 'Ce que tabularium ne sait pas, il l\'écrit. Trois cellules à connaître avant de lire votre premier résultat.',
    cells: [
      { cell: '?', text: 'Inconnu. Jamais un `0` deviné.' },
      { cell: 'stale', text: 'L\'export est plus vieux que le dernier déploiement.' },
      { cell: 'never', text: 'Aucun déploiement enregistré, ou aucun scan.' },
    ],
    cellsMore: 'Toutes les cellules, à l\'étape 4',
    questionsTitle: 'À chaque question sa commande',
    question: 'Question',
    command: 'Commande',
    waysTitle: 'Pour continuer',
    ways: {
      start: 'Cinq étapes, de l\'installation à une première réponse, puis une CVE écartée.',
      guides: 'Exposition, images de conteneurs, exceptions, notifications.',
      reference: 'Chaque commande et ses codes de sortie, le store.',
    },
  },
} as const;

// Copy of the step pages. `{n}`, `{total}`, `{needs}`, `{title}` are filled in
// by the layout; `{total}` is the number of step pages.
export const stepCopy = {
  en: {
    railLabel: 'The steps',
    compactLabel: 'Previous and next page',
    step: 'Step {n}',
    stepOf: 'Step {n} of {total}',
    needs: 'You need {needs}.',
    done: 'done',
    doneWhen: 'Done when',
    next: 'Step {n}: {title}',
    firstGuide: 'First guide: {title}',
    previousShort: 'Previous step',
    nextShort: 'Next step',
    guideShort: 'First guide',
  },
  fr: {
    railLabel: 'Les étapes',
    compactLabel: 'Page précédente et suivante',
    step: 'Étape {n}',
    stepOf: 'Étape {n} sur {total}',
    needs: 'Il vous faut {needs}.',
    done: 'terminée',
    doneWhen: "C'est bon quand",
    next: 'Étape {n} : {title}',
    firstGuide: 'Premier guide : {title}',
    previousShort: 'Étape précédente',
    nextShort: 'Étape suivante',
    guideShort: 'Premier guide',
  },
} as const;

// Copy of the guide, reference and project pages.
export const docCopy = {
  en: {
    contents: 'Contents',
    pagesLabel: { guides: 'Guides', reference: 'Reference', project: 'Project' },
    sectionsOf: 'Sections of {title}',
    facts: { reads: 'Reads', writes: 'Writes', network: 'Network' },
  },
  fr: {
    contents: 'Sommaire',
    pagesLabel: { guides: 'Guides', reference: 'Référence', project: 'Projet' },
    sectionsOf: 'Sections de {title}',
    facts: { reads: 'Lit', writes: 'Écrit', network: 'Réseau' },
  },
} as const;

// French puts a no-break space before ? ! : ; so the sign never starts a line.
export function typo(locale: Locale, text: string): string {
  return locale === 'fr' ? text.replace(/ ([?!:;])/g, '\u00a0$1') : text;
}

// Splits text on backticks: odd parts are code.
export function inline(text: string, locale: Locale = 'en'): { code: boolean; text: string }[] {
  return text.split('`').map((part, i) => ({ code: i % 2 === 1, text: i % 2 === 1 ? part : typo(locale, part) }));
}

export function t(locale: Locale, key: Key): string {
  return ui[locale][key];
}

const base = import.meta.env.BASE_URL.replace(/\/$/, '');

// URL of a page of the site; `path` is without base and language
// ('start/record/', '' for the home).
export function href(locale: Locale, path: string): string {
  return `${base}/${locale === 'fr' ? 'fr/' : ''}${path}`;
}

export const github = 'https://github.com/gfriloux/tabularium';
