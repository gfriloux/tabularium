---
time: "seconds"
needs: "a scan of the host"
---

# Read the result

`tabularium urgent` answers the question: is an update urgent? It reads the
scans of step 3 and gives its answer in a table and in its exit code.

```fish
tabularium urgent
echo $status
```

It prints one row per host, a summary, the KEV catalogue it used, then
`export: <path>`. Example, the headers and lines are the real ones, the
figures are not:

```text
host      urgent  severe, not exposed  severe, no image fix  exploited, no fix  excepted  scanned
skitarii  1       2                    0                     0                  0         2026-11-08 10:27

urgent: 1 host (tabularium urgent <host>)
KEV catalogue: 2026.12.04
export: <path>
```

From the second run on, `urgent` also prints what changed since the run
before, right above `export:`: a `since <date>:` line followed by one line per
change, or `since <date>: no change`.

A CVE is `urgent` when a deploy or an update fixes it and it is either listed
in CISA KEV (exploited), or of severity 9 or more on an exposed package or
container.

| Column | Content |
|---|---|
| `urgent` | CVEs matching the rule |
| `severe, not exposed` | severity 9 or more, fixed, package not exposed, not in KEV |
| `severe, no image fix` | severity 9 or more on an exposed container, that the image on `main` does not fix |
| `exploited, no fix` | KEV entries of the deployed state that nothing fixes |
| `excepted` | entries set aside by an exception ([step 5](5-except.md)) |
| `scanned` | date of the scan |

| Exit | Meaning |
|---|---|
| 0 | Nothing urgent |
| 10 | Something urgent |
| 11 | Something unknown |

Name a host to see each list in full, with `via` (the exposed entries that
reach the package, see [exposure.md](../exposure.md)) and the exposure table:

```fish
tabularium urgent skitarii
```

## The overview

```fish
tabularium status
tabularium web
```

`status` shows, per host, the deploy date, the nixpkgs lag behind `main`, the
`urgent` figure and the CVEs a deploy or an update would fix. `web` writes a
static site of the same store and prints `site: <out>/index.html`: open it in
a browser. The site shows vulnerability data: do not publish it.

| Command | Cost | Network |
|---|---|---|
| `urgent` | seconds | one public download (CISA KEV), cached 24 h |
| `status` | about 0.5 s | none |
| `web` | seconds | none |

None of the three needs `nix`: they only read what `freshness` and `cve`
exported. Rerun them at will.

## The cells to know

| Cell | Meaning |
|---|---|
| `?` | unknown, never a guessed `0` |
| `-` | does not apply (no record) |
| `never` | no deployment recorded, or no scan |
| `stale` | the export is older than the last deploy |
| `outdated (tabularium urgent)` | the host was scanned, or a review date passed, since `urgent` ran: rerun it |
| `[degraded]` | a source was missing on one side of the comparison |
| `[main moved since scan]` | `main` has new commits since `cve` ran |
| `[N images not scanned]` | container images the scan could not read |

## If it refuses

| What you see | What to do |
|---|---|
| Exit 1, `tabularium: nothing recorded yet` | Record a deployment first ([step 2](2-record.md)) |
| Exit 11 | Something is unknown: no KEV catalogue (`tabularium: KEV catalogue unavailable` on stderr), a host without a scan of its deployed state, a comparison unknown, an unreadable exceptions file. Look for the `?` cells, run the missing command, then `tabularium urgent` again |

Every column and exit code: [commands.md](../commands.md#urgent).

> [!TIP]
> Done when `tabularium urgent` ends with `export: <path>` and `echo $status`
> prints 0, 10 or 11.

> [!NOTE]
> Why `?` and exit 11 rather than `0`? A figure tabularium cannot vouch for is
> never shown as good news. A script that tests the exit code cannot take an
> unknown for "nothing urgent".

> [!NOTE]
> Only `urgent` gives exit 10. The other lists are there to be read, and never
> change the exit code.
