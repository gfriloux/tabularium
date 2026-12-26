# A Website With an Identity Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Replace the Starlight documentation site by a site of our own
(home, five-step start path, guides, reference) carrying one identity, in
English and French.

**Architecture:** Markdown in `README.md` and `docs/` stays the single
source. `site/scripts/sync.mjs` turns it into a generated content
collection plus two small JSON data files; plain Astro layouts render four
kinds of pages; Pagefind indexes the result; a post-build script checks the
output.

**Tech Stack:** Astro 7 (no Starlight), Shiki, Pagefind, `@fontsource`
packages, `node:test`, GitHub Pages.

**Spec:** [../specs/2026-12-25-site-identity-design.md](../specs/2026-12-25-site-identity-design.md)
and its mockup
[../specs/2026-12-25-site-identity-mockup.html](../specs/2026-12-25-site-identity-mockup.html).
Read both before any task. Where they disagree the spec wins (table at its
top).

## Global Constraints

- Touch only `README.md`, `docs/` (never `docs/design.md`; in
  `docs/superpowers/` only this plan), `site/`,
  `.github/workflows/docs.yml`. Another agent works on the rest.
- Never `git commit`, never `git push`. Each task ends by staging its files
  (`git add`) and stopping: the owner commits (signed commits).
- One task at a time; wait for the owner's validation before the next.
- Site base `/tabularium`, site `https://gfriloux.github.io`. English at the
  root, French under `/fr/`.
- No request to a third party from a built page: fonts, scripts and styles
  are local.
- Colours, type and voice: the spec's "Identity" section, values verbatim.
  Light theme only.
- Copy rules: no em dash, no emoji, no decorative arrow, fish syntax in
  every command, second person in steps.
- Every figure, duration, column header and exit code shown exists in
  `docs/` or `tests/`. Invented sample output is labelled "example"
  ("exemple" in French).
- Seals stay green: `nix build .#checks.x86_64-linux.markdown`, `.gitleaks`,
  `.nix`. New files must be staged for the flake to see them.
- Local builds after a config change: `rm -rf dist .astro node_modules/.astro`
  first (stale cache otherwise).

## Review Focus

1. A page without a French file (today `design.md`): `/fr/project/design/`
   exists, shows the English text with a notice, and its links stay under
   `/fr/`. Test in Task 1 (`fallback`), check in Task 7.
2. A step file without `time` or `needs` in its front matter: the build
   passes, the rail and the line under the title omit the missing part.
   Test in Task 1, rendering in Task 5.
3. `localStorage` unavailable or JavaScript off: no error, the step page
   reads the same, no step is marked done. Task 5.
4. A link with an anchor from one language to a section of another page
   (`../commands.md#urgent` from `docs/fr/start/4-read.md`) lands on
   `/tabularium/fr/reference/commands/#urgent`. Test in Task 1.
5. A wide table (the `commands` "At a glance" table, the home terminal) at
   390px: it scrolls inside its box, the page does not. Tasks 4 and 6.

## File Structure

| File | Responsibility |
|---|---|
| `site/scripts/sync.mjs` | Source map, link rewriting, front matter, home and facts data, redirect list. Only writer of generated files |
| `site/scripts/sync.test.mjs` | `node:test` tests of the above on a fixture tree built in a temp directory |
| `site/scripts/check-dist.mjs` | Post-build checks on `dist/` |
| `site/src/content.config.ts` | One collection `docs` over the generated Markdown |
| `site/src/content/docs/` (generated, ignored) | `<locale or en>/<section>/<slug>.md` |
| `site/src/generated/` (generated, ignored) | `home.json`, `facts.json`, `redirects.json` |
| `site/src/styles/tokens.css`, `base.css` | Tokens of the spec; element styles, prose, tables, code |
| `site/src/components/` | `Mark.astro`, `Header.astro`, `Footer.astro`, `Terminal.astro`, `CopyCommand.astro`, `Rail.astro`, `Toc.astro`, `Facts.astro` |
| `site/src/layouts/` | `Base.astro`, `Step.astro`, `Guide.astro`, `Reference.astro` |
| `site/src/pages/index.astro`, `fr/index.astro` | Home |
| `site/src/pages/[...path].astro` | Every content page; picks the layout from `section` |
| `site/src/i18n/ui.ts` | Interface strings and home copy, `en` and `fr` |
| `site/src/lib/alerts.mjs` | remark plugin: GitHub alerts to `<aside>` |
| `docs/start/*.md`, `docs/fr/start/*.md` | The five steps |

Removed: `@astrojs/starlight`, `@fontsource/marcellus`,
`site/src/styles/tabularium.css`, `site/src/assets/*`,
`docs/getting-started.md`, `docs/fr/getting-started.md`.

---

### Task 1: The sync script learns the new site

**Files:**

- Modify: `site/scripts/sync.mjs` (rewrite), `site/package.json` (script
  `"test": "node --test scripts/"`), `site/.gitignore` (add
  `src/generated/`)
- Test: `site/scripts/sync.test.mjs`

**Interfaces:**

- Produces, exported from `sync.mjs`:
  - `sources`: ordered list `{section, slug, file}`. `home` ← `README.md`;
    `start` ← every `docs/start/<n>-<slug>.md` found, ordered by `<n>`;
    `guides` ← `exposure`, `images`, `exceptions`, `notify`; `reference` ←
    `commands`, `store`; `project` ← `design`.
  - `url(locale, section, slug)`: `'/tabularium/'`, `'/tabularium/fr/'` for
    home, else `'/tabularium[/fr]/<section>/<slug>/'`.
  - `collect(repo)`: returns `{pages, home, facts, redirects}` without
    writing. `pages[]`: `{locale: 'en'|'fr', section, slug, order, title,
    time, needs, fallback, editUrl, body}`. `home[locale]`: `{tagline,
    questions: [{question, command, href}]}`. `facts[locale]`: `{<command>:
    {reads, writes, network}}`. `redirects`: `[[from, to]]` for the old
    URLs listed in the spec, both languages.
  - `write(result, siteDir)`: writes
    `src/content/docs/<locale>/<section>/<slug>.md` (front matter as one
    JSON line, as today) and `src/generated/{home,facts,redirects}.json`.
  - Running the file (`node scripts/sync.mjs`) does `write(collect(repo))`
    and prints `sync: N pages`.
- Consumes: nothing.

Rules the tests pin:

| Case | Expected |
|---|---|
| French file `docs/fr/<same path under docs>`; `docs/fr/README.md` for the home | used when present |
| No French file | a `fr` page with the English body, `fallback: true`, links resolved under `/fr/` |
| Front matter `time`, `needs` of a step (YAML, two optional string keys) | copied to the page; absent keys give `null`; the H1 is read after the front matter |
| Link to a page file, with or without `#anchor` | `url()` of the linking page's language, anchor kept |
| Link to a repository file that is not a page | `https://github.com/gfriloux/tabularium/blob/main/<path>` |
| Link to a missing file | throws, message names the file and the target |
| Home | first paragraph of the README → `tagline`; the table whose header is `Question \| Command` (French: its first table) → `questions`, `href` to `reference/commands/#<command>` |
| Facts | the "At a glance" table of `commands.md` (first table whose first header is `Command` / `Commande`), columns 2, 3 and 5 → `reads`, `writes`, `network`, keyed by the command name without backticks |
| A file without `# title` | throws |

- [ ] **Step 1: Write `sync.test.mjs`.** One helper builds a fixture
  repository in `fs.mkdtempSync`: a README with a tagline and a question
  table, `docs/start/1-install.md` (front matter `time: "1 min"`),
  `docs/start/2-record.md` (no front matter), `docs/commands.md` with an
  "At a glance" table and a `## urgent` section, the other source files as
  one-line stubs, `docs/fr/start/1-install.md` linking to
  `../commands.md#urgent`. One `test()` per row of the table above, plus
  `url()` for the four shapes and `redirects` containing
  `['/tabularium/getting-started/', '/tabularium/start/install/']` and
  `['/tabularium/fr/commands/', '/tabularium/fr/reference/commands/']`.
- [ ] **Step 2: Run `npm test` in `site/`.** Expected: failures, `collect`
  is not exported.
- [ ] **Step 3: Rewrite `sync.mjs` to the interface.** Keep the existing
  link regex and the "JSON is YAML" front matter. Parse the step front
  matter by hand (two keys), no YAML dependency.
- [ ] **Step 4: Run `npm test`.** Expected: all pass.
- [ ] **Step 5: Stage** `site/scripts/`, `site/package.json`,
  `site/.gitignore`. The site build is broken until Task 3; that is
  expected.

### Task 2: The five steps, in English and French

**Files:**

- Create: `docs/start/1-install.md`, `2-record.md`, `3-scan.md`,
  `4-read.md`, `5-except.md`; the same five under `docs/fr/start/`
- Delete: `docs/getting-started.md`, `docs/fr/getting-started.md`
- Modify: every file linking to them (`README.md`, `docs/fr/README.md`,
  others found by `grep -rn "getting-started" README.md docs --include=*.md`,
  leaving `docs/superpowers/` and `docs/design.md` alone)

**Interfaces:**

- Consumes: the conventions of the spec's "Markdown conventions for steps"
  (front matter `time`, `needs`; `> [!TIP]` = done when; `> [!NOTE]` = why).
- Produces: step slugs `install`, `record`, `scan`, `read`, `except`.

Content: the spec's "Content work" table gives the mapping and the
durations. Each step has, in this order: front matter, `# Title`, one or
two sentences saying what happens, the command, what to expect, a
`## If it refuses` section when the old page documents a refusal, one
`> [!TIP]` naming the command and output that prove the step is done, zero
to two `> [!NOTE]`. Tables of the old page that are reference material
(the cells table, the cost table) stay in the step that needs them.

- [ ] **Step 1: List every statement of `docs/getting-started.md`** (each
  table row, each sentence that states a fact) in a scratch checklist.
- [ ] **Step 2: Write the five English files.** Tick each statement of the
  checklist as it lands in a step, in `docs/commands.md` or in a guide;
  nothing stays unticked.
- [ ] **Step 3: Write the five French files** from the English ones.
  Tool output and identifiers stay in English, as in the existing French
  pages.
- [ ] **Step 4: Delete the two old files and update the links.**
- [ ] **Step 5: Verify.** `npm test` and `node scripts/sync.mjs` in `site/`
  print `sync: 24 pages` (12 per language) with no link error;
  `nix build .#checks.x86_64-linux.markdown` passes after staging;
  `grep -rn "getting-started" README.md docs --include=*.md` only matches
  `docs/superpowers/`.
- [ ] **Step 6: Stage and stop.** The owner reads the wording of the ten
  files before the next task.

### Task 3: Astro without Starlight, the frame of every page

**Files:**

- Modify: `site/package.json` (remove `@astrojs/starlight`,
  `@fontsource/marcellus`; add `@fontsource-variable/bricolage-grotesque`),
  `site/astro.config.mjs`, `site/src/content.config.ts`,
  `site/public/favicon.svg`
- Create: `site/src/styles/tokens.css`, `site/src/styles/base.css`,
  `site/src/i18n/ui.ts`, `site/src/lib/alerts.mjs`,
  `site/src/components/{Mark,Header,Footer}.astro`,
  `site/src/layouts/Base.astro`, `site/src/pages/[...path].astro`,
  `site/scripts/check-dist.mjs`
- Delete: `site/src/styles/tabularium.css`, `site/src/assets/`

**Interfaces:**

- Consumes: Task 1's generated files and page front matter.
- Produces:
  - `tokens.css`: custom properties named `--deep`, `--deeper`, `--line`,
    `--pale`, `--paper`, `--ink`, `--mute`, `--verdigris`, `--bronze`,
    `--bronze-deep`, `--sand`, `--rule`, `--font-title`, `--font-text`,
    `--font-mono`.
  - `ui.ts`: `export const ui = {en: {...}, fr: {...}}` and
    `t(locale, key)`.
  - `Base.astro` props `{locale, title, description?, path}` where `path`
    is the page's URL without base and language (`'start/record/'`, `''`
    for home); slot `default`. Renders `<html lang>`, header, footer.
  - `Header.astro`: mark, wordmark, Start (step 1), Guides (first guide),
    Reference (`commands`), GitHub, language switch to the same `path`.
  - `alerts.mjs`: default export, a remark plugin turning a blockquote
    starting with `[!TIP]` into `<aside class="done">` and `[!NOTE]` into
    `<aside class="why">`, the marker removed.
  - `[...path].astro`: one route per generated page, rendered for now in
    `Base` with the prose styles. A fallback page shows the notice
    `t('fr', 'fallback')`.
  - `check-dist.mjs` (run by `npm run build` after `astro build`): exits 1
    listing every failure of: an `href`/`src` to another origin on a
    `<link>`, `<script>`, `<img>` or in a `url()` of a stylesheet; an
    internal `href` whose target file is missing in `dist/`; a page without
    `<html lang>`; a missing page among the 24 plus the two homes.
- [ ] **Step 1: Write `check-dist.mjs`** with the four checks.
- [ ] **Step 2: Run the build.** Expected: it fails (Starlight config with
  the new content tree).
- [ ] **Step 3: Replace the config and write the frame.** `astro.config.mjs`
  keeps `export const base = '/tabularium'`, sets
  `markdown.remarkPlugins: [alerts]` and a Shiki theme readable on
  `--deeper`. The mark is the `m-tab` symbol of the mockup, also drawn in
  `favicon.svg`.
- [ ] **Step 4: Clean the caches, build.** Expected: `check-dist` passes
  except the two home pages (Task 4): leave that check failing visibly
  rather than weakening it, or write a one-line placeholder
  `index.astro`/`fr/index.astro` that Task 4 replaces.
- [ ] **Step 5: Screenshot** `/tabularium/reference/commands/` and
  `/tabularium/fr/project/design/` at 1300px and 390px; header, footer,
  fonts and the fallback notice are right; no horizontal page scroll.
- [ ] **Step 6: Stage.**

### Task 4: The home page

**Files:**

- Create: `site/src/pages/index.astro`, `site/src/pages/fr/index.astro`,
  `site/src/components/Terminal.astro`,
  `site/src/components/CopyCommand.astro`
- Modify: `site/src/i18n/ui.ts` (home copy), `site/src/styles/base.css`

**Interfaces:**

- Consumes: `home.json` (Task 1), `Base.astro`, tokens.
- Produces: `Terminal.astro` props `{command, label?}` with a default slot
  (a table or lines); `CopyCommand.astro` props `{command}`, a button with
  an accessible name that copies and says so in a live region.

The six bands of the spec's "Home" section, in that order. The terminal
table uses the seven headers of `tests/urgent.nix` line 41 and three
invented rows (one with a bronze `urgent` cell, one with `?` cells),
labelled as an example. The three gestures and the three cells reuse the
mockup's wording, corrected where the spec's table says so.

- [ ] **Step 1: Add to `check-dist.mjs`** for both home pages: the seven
  header strings appear in that order; the tagline equals `home.json`'s;
  the number of question rows equals `questions.length`; the word
  `example`/`exemple` appears in the terminal.
- [ ] **Step 2: Build.** Expected: these checks fail.
- [ ] **Step 3: Write the two pages and the two components.**
- [ ] **Step 4: Build.** Expected: pass.
- [ ] **Step 5: Screenshot both languages at 1300px and 390px**, compare
  with the mockup's section 2; at 390px the terminal table scrolls inside
  the terminal. Check the contrast of every text/background pair used on
  the page with the contrast tool (AA).
- [ ] **Step 6: Stage and stop** for the owner's look at the home page.

### Task 5: The step layout

**Files:**

- Create: `site/src/layouts/Step.astro`,
  `site/src/components/Rail.astro`, `site/src/scripts/progress.js`
- Modify: `site/src/pages/[...path].astro`, `site/src/styles/base.css`

**Interfaces:**

- Consumes: pages of section `start` (`order`, `time`, `needs`), the
  `aside.done` and `aside.why` of `alerts.mjs`.
- Produces: `Rail.astro` props `{locale, steps: [{slug, title, time,
  href}], current}`; `progress.js` stores done slugs in `localStorage`
  under the key `tabularium:start` as a JSON array.

Behaviour: the mockup's section 3 and the spec's "Step" section. The
`aside.done` gets a checkbox whose label is the aside's text. `aside.why`
elements sit in the right margin from 860px up, in the flow below. The
last step's button goes to the first guide.

- [ ] **Step 1: Add to `check-dist.mjs`** for each of the ten step pages:
  "Step N of 5"/"Étape N sur 5" with the right N; five rail entries, one
  marked current (`aria-current="step"`); a link to the next step (to
  `guides/exposure/` on step 5); exactly one checkbox when the source has a
  `[!TIP]`.
- [ ] **Step 2: Build.** Expected: fail.
- [ ] **Step 3: Write the layout, the rail, the script.** The script
  wraps every `localStorage` access in `try/catch` and does nothing on
  failure.
- [ ] **Step 4: Build.** Expected: pass.
- [ ] **Step 5: Check by hand in a browser:** tick step 2, reload, the rail
  shows it done on step 3 too; with JavaScript disabled the page reads the
  same and the checkbox is inert; keyboard reaches the checkbox and the
  button with a visible focus. Screenshot at 1300px and 390px.
- [ ] **Step 6: Stage.**

### Task 6: The guide and reference layouts

**Files:**

- Create: `site/src/layouts/Guide.astro`,
  `site/src/layouts/Reference.astro`,
  `site/src/components/Toc.astro`, `site/src/components/Facts.astro`
- Modify: `site/src/pages/[...path].astro`, `site/src/styles/base.css`

**Interfaces:**

- Consumes: Astro's `headings` of a rendered page; `facts.json`.
- Produces: `Toc.astro` props `{headings, depth: 2}`; `Facts.astro` props
  `{locale, command}` rendering Reads / Writes / Network.

Behaviour: the spec's "Guide" and "Reference" sections; the mockup's
section 4 for the reference. On `commands`, a `Facts` strip follows each
`##` heading whose text is a key of `facts.json` (inserted by a rehype step
or by splitting the rendered HTML, builder's choice). Tables: header rule
2px `--bronze-deep`, no zebra, each table in a box that scrolls
horizontally on its own. The guide layout has no mockup: derive it from the
step layout (same column, `Toc` in place of the rail).

- [ ] **Step 1: Add to `check-dist.mjs`:** on both `commands` pages, nine
  fact strips, each right after its command heading; on every guide and
  reference page, as many table-of-contents entries as `##` headings; the
  reference pages list `commands` and `store` in their left column.
- [ ] **Step 2: Build.** Expected: fail.
- [ ] **Step 3: Write the layouts and components.**
- [ ] **Step 4: Build.** Expected: pass.
- [ ] **Step 5: Screenshot** `commands`, `store`, `exposure`, `notify` in
  one language at 1300px and 390px: at 390px no page-level horizontal
  scroll, the "At a glance" table scrolls in its box.
- [ ] **Step 6: Stage and stop:** the owner sees the guide layout (it had
  no mockup) before the last task.

### Task 7: Search, redirects, the workflow, the remaining content

**Files:**

- Create: `docs/fr/notify.md`, `site/src/pages/` redirect route (or static
  files written by `sync.mjs`, builder's choice), a search component
- Modify: `site/package.json` (add `pagefind`; `build` runs
  `sync`, `astro build`, `pagefind --site dist`, `check-dist`),
  `site/src/components/Header.astro`, `.github/workflows/docs.yml`,
  `README.md` ("Development" section), `docs/fr/README.md`

**Interfaces:**

- Consumes: `redirects.json`, everything above.
- Produces: the finished site.
- [ ] **Step 1: Add to `check-dist.mjs`:** every `from` of
  `redirects.json` is a page whose `<meta http-equiv="refresh">` and
  canonical link point to its `to`; `dist/pagefind/` exists; redirect pages
  carry `data-pagefind-ignore` or are otherwise absent from the index.
- [ ] **Step 2: Build.** Expected: fail.
- [ ] **Step 3: Redirect pages, Pagefind, the search box** (Pagefind's
  default UI restyled with the tokens, loaded from `dist/pagefind/`, opened
  from the header; the page works without it).
- [ ] **Step 4: `docs.yml`:** both path filters `docs/*.md` become
  `docs/**/*.md`.
- [ ] **Step 5: Write `docs/fr/notify.md`** from `docs/notify.md`; the
  sync then reports no fallback other than `design`.
- [ ] **Step 6: Rewrite the README's "Development" section** (and the
  French one): Astro, the four layouts, where a new page is declared
  (`sources` in `site/scripts/sync.mjs`), `npm test`, `npm run build`.
- [ ] **Step 7: Full verification,** every row of the spec's
  "Verification" table: `npm test`; clean build with `check-dist` green;
  the three seals; screenshots of home, one step, one guide, `commands` in
  both languages at 1300px and 390px; search returns `urgent` in English
  and in French; contrast of every pair of `tokens.css` actually used.
  Report each result with its output.
- [ ] **Step 8: Stage and hand over** with the list of what was checked
  and what was not.
