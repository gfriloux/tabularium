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
| [docs/getting-started.md](docs/getting-started.md) | Install, first record, the routine after a deploy |
| [docs/commands.md](docs/commands.md) | Every command: arguments, output, exit codes, network use |
| [docs/store.md](docs/store.md) | The store: layout, formats, what to back up, what to delete |
| [docs/exposure.md](docs/exposure.md) | Which packages count as exposed, how to correct it (NixOS module) |
| [docs/images.md](docs/images.md) | Container images: what is scanned, caches, cost |
| [docs/exceptions.md](docs/exceptions.md) | Exceptions on one CVE (OpenVEX) |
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

The documentation site (Astro Starlight, `site/`) is generated from this file
and `docs/*.md`: edit the Markdown, never `site/src/content/docs`. A new page
is declared in `site/scripts/sync.mjs` and in the sidebar of
`site/astro.config.mjs`.

English is the reference. The French version of a page is the file of the same
name in `docs/fr/` (`docs/fr/README.md` for this one); a page without one is
served in English, with a notice.

```fish
cd site
npm ci
npm run dev
```

GitHub Actions publishes it on every push to `main` that touches the pages
(`.github/workflows/docs.yml`).
