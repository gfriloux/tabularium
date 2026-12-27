# tabularium

Health records of a NixOS fleet, derived from its repository and a local,
uncommitted store. No agent on the hosts, no server, no database.

tabularium wraps the deploy command and records which commit each host runs.
From that commit and from `main` it derives the rest: nixpkgs lag, SBOM, CVEs,
and whether an update is urgent.

| Question | Command |
|---|---|
| What is deployed on a host? | `tabularium last <host>` |
| How far behind is the fleet? | `tabularium freshness` |
| What is a host made of? | `tabularium sbom <host>` |
| Which CVEs does a deploy or an update fix? | `tabularium cve <host>` |
| Is an update urgent? | `tabularium urgent [<host>]` |
| Where does the fleet stand? | `tabularium status [<host>]`, `tabularium web` |
| This CVE does not concern us, or can wait | `tabularium except <host> <CVE> …` |
| Who hears when it gets worse? | `tabularium urgent --notify`, `tabularium notify --test` |

## Try it

From the checkout of a flake that defines `nixosConfigurations.<host>`:

```fish
nix run github:gfriloux/tabularium -- record skitarii -- deploy .#skitarii
nix run github:gfriloux/tabularium -- last skitarii
nix run github:gfriloux/tabularium -- status
```

`x86_64-linux` only.

## Documentation

Online: <https://gfriloux.github.io/tabularium/>, in French:
<https://gfriloux.github.io/tabularium/fr/> ([docs/fr/](docs/fr/README.md)).

| Page | Content |
|---|---|
| [docs/start/1-install.md](docs/start/1-install.md) | Start here: five steps from install to a first answer, then setting a CVE aside |
| [docs/commands.md](docs/commands.md) | Every command: arguments, output, exit codes, network use |
| [docs/store.md](docs/store.md) | The store: layout, formats, what to back up, what to delete |
| [docs/exposure.md](docs/exposure.md) | Which packages count as exposed, how to correct it (NixOS module) |
| [docs/images.md](docs/images.md) | Container images: what is scanned, caches, cost |
| [docs/exceptions.md](docs/exceptions.md) | Exceptions on one CVE (OpenVEX) |
| [docs/notify.md](docs/notify.md) | Changes since the run before, notifications (mail, webhook, command) |
| [docs/design.md](docs/design.md) | Intent, principles, decisions, delivery order |

## Formats

| Fact | Format |
|---|---|
| Deployment, freshness, CVE and urgency exports | in-toto Statement v1 |
| SBOM | CycloneDX (bombon for hosts, syft for images) |
| Exceptions | OpenVEX |

The store holds vulnerability data: it is never committed and never published.

## Development

```fish
nix flake check
```

Runs the purity seals (`nix`, `gitleaks`, `markdown`) and one derivation per
test of `tests/`.

### Documentation site

Astro, our own layouts, in `site/`. Generated from this file, `docs/**/*.md`
and their French versions in `docs/fr/`: edit the Markdown, never
`site/src/content/docs` nor `site/src/generated` (written by
`site/scripts/sync.mjs`).

| Layout | Pages | Source |
|---|---|---|
| Home | `/`, `/fr/` | the first paragraph and the question table of this file; the rest in `site/src/i18n/ui.ts` |
| Step | `/start/<slug>/` | `docs/start/<n>-<slug>.md` (front matter `time`, `needs`; `> [!TIP]` done when, `> [!NOTE]` margin note) |
| Guide | `/guides/<slug>/`, `/project/design/` | `docs/<slug>.md` |
| Reference | `/reference/commands/`, `/reference/store/` | `docs/commands.md`, `docs/store.md` |

| Task | Where |
|---|---|
| Declare a new page | `sources` in `site/scripts/sync.mjs` (a step: a new file in `docs/start/` is enough) |
| Translate a page | the file of the same name under `docs/fr/`; without it, the English page is served under `/fr/` with a notice |
| Redirect an old URL | `moved` in `site/scripts/sync.mjs` |
| Change a colour | `site/src/styles/tokens.css`, light and dark values; `npm test` checks the contrast of both themes |

```fish
cd site
npm ci
npm test           # tests of the sync script
npm run build      # sync, astro build, pagefind, check-dist
npm run preview    # http://localhost:4321/tabularium/
```

GitHub Actions publishes it on every push to `main` that touches the pages
(`.github/workflows/docs.yml`).

## License

Apache License 2.0: [LICENSE](LICENSE).
