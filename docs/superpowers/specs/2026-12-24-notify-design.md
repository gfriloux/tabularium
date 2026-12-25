# Changes and notifications — design

Status: approved by the owner (2026-12-24), built; amended where the build taught something (last section).

## Intent

tabularium is meant to become a NixOS alternative to Dependency-Track
(owner, 2026-12-24). Against it, the gap seen most is that nothing tells
what is new: `tabularium urgent` prints the whole picture at each run, and
nobody else hears about it.

The owner set the stage of the project (2026-12-24):

| Stage | Content |
|---|---|
| Now | A command line run by hand. It determines the CVEs, prints them, and may alert by mail, webhook or another channel |
| Later, not this design | A service that receives scan results, refreshes the CVEs from the inventories and alerts |

This piece adds two things to `tabularium urgent`: what changed since the
run before, and the delivery of those changes to channels the owner
declares. Nothing is scheduled: the owner refused a timer at this stage.

## What the trade does (basis of the choices)

| Principle | Source |
|---|---|
| Alert on a change that calls for an act, not on a state repeated at each run | alert fatigue; Dependency-Track notifies `NEW_VULNERABILITY`, not the portfolio |
| A few built-in publishers, a webhook for the rest | Dependency-Track (email, webhook, chat tools through webhooks), Alertmanager, Grafana contact points |
| One message per run, not one per finding | digest, same sources |
| A channel can be tested without waiting for an event | "test" of a publisher in the same tools |
| A delivery that fails is retried, an event is not lost | at-least-once delivery, Alertmanager |
| A monitor that breaks says so | "monitor the monitor" |

## Goals

1. `tabularium urgent` prints what changed since the run before.
2. `tabularium urgent --notify` sends the changes for the worse to the
   declared channels: `mail`, `webhook`, `command`.
3. Without `--notify` nothing is sent, whatever is configured.
4. A channel says no more than "something is new" unless the owner set it
   to full detail.
5. A change is delivered to each channel once; a delivery that failed is
   made again at the next `--notify`.
6. A channel can be tested: `tabularium notify --test`.

## Non-goals

- Scheduling: no timer, no daemon, no `watch` command (owner, 2026-12-24).
- A service, an API, receiving scans from elsewhere (the later stage).
- Desktop notifications: the command is run by hand, the terminal says it.
- Chat-specific payloads (Slack blocks, Matrix, ntfy headers), HTTP
  authentication headers, retries inside one run, templates. `command`
  covers them.
- Changes of `severe, not exposed` and `severe, no image fix`: they do not
  move the exit code, and the second holds close to 200 lines on one host.
- Showing the changes in `status` or on the site.
- Storing the events: only what each reader has seen is kept.

## Anti-goals

- Vulnerability data sent to a third party because of a default.
- A change that no channel ever receives because a delivery failed once.
- A message at each run that says nothing new.
- A notification that fails without the caller knowing.

## Constraints

- Vulnerability data is never public (owner). ntfy.sh, a chat tool or a
  mail relay are third parties.
- The rule stays in `src/jq/urgency.jq`; the changes are computed from the
  `urgency` export and a seen state, nothing else.
- No new runtime dependency: `jq` and `curl` are already there; `sendmail`
  is the machine's, found on the caller's `PATH`.
- Large JSON never goes through a command-line argument.
- The predicate type of the `urgency` export stays `v0.1`; this piece adds
  no field to it.

## Approaches

| # | Approach | Trade-off |
|---|---|---|
| A | Channels written in tabularium: `mail`, `webhook`, `command` | Almost no dependency, the model of the trade; each channel is ours to test |
| B | Hand the event to Apprise | About a hundred services at once; a large Python dependency in a security tool, credentials inside URLs |
| C | One hook: a command of the owner receives the event | Nothing to maintain; not a notification system, everything is left to the owner |

**Owner picked A** (2026-12-24). The owner first asked for a desktop
notification with full detail, then set the stage to "run by hand, no
cron": the desktop channel is dropped (my call, accepted with the scope on
2026-12-24), `command` can bring it back.

## Changes

### What is compared

`urgent` writes its export as today, then compares it with what a reader
has already been told, its *seen state*. Comparing two exports is not
enough: after a deploy a host is `stale` until `tabularium cve <host>`, and
an `urgent` run in between would make the next comparison start from
nothing (everything repeated) or skip the host (alarms never announced).

| Reader | Seen state |
|---|---|
| The terminal | `$TABULARIUM_STORE/<repo>/notify/.terminal.json`, rewritten at every `urgent` run |
| A channel | `$TABULARIUM_STORE/<repo>/notify/<name>.json`, rewritten when a delivery to it succeeds (see "Delivery") |

Seen state, written by `seen($state; $new; $export)`:

```json
{"export": "20261224T172815Z.json", "generatedAt": "2026-12-24T17:28:15Z",
 "kev": true,
 "hosts": {"skitarii": {"urgent": [], "exploited": [["CVE-2026-24", "web", null]],
                           "expired": [], "unknown": null}}}
```

| Point | Behaviour |
|---|---|
| Lists reliable | A host's lists are reliable in an export when its `coverage` is `covered` and `rule.kev` is not null (without catalogue, every KEV entry leaves its list) |
| Lists not reliable in the new export | The host's `urgent`, `exploited` and `expired` keys are carried over from the state, unchanged; no `urgent`, `exploited`, `expired` nor `resolved` event for it |
| Lists reliable | Compared with the keys of the state; the state takes the new keys |
| Host in the state, absent from the export | Dropped from the state, no event |
| No state file, or a file that is not this JSON | The terminal prints nothing about changes and writes its state; a channel takes an empty state, so everything urgent now is new to it |

### Events

An event is about one host. Two jq functions in a new module
`src/jq/events.jq`: `events($state; $new)` and `seen($state; $new; $export)`, from a
seen state (`null` for none) and the predicate of the new `urgency` export.

| Kind | When (lists reliable, see above) |
|---|---|
| `unknown` | The host is unknown in the export and the state's `unknown` is `null`. Whatever the reliability of the lists |
| `urgent` | A key of `urgent` in the export, absent from the state's `urgent` |
| `exploited` | The same for `exploitedNoFix` |
| `expired` | An entry of `severeNotExposed` or `severeNoImageFix` carries `exceptionExpired`, and its key is absent from the state's `expired` |
| `resolved` | A key of the state's `urgent` or `exploited`, absent from the same list of the export |

| Point | Behaviour |
|---|---|
| Key of an entry | `[id, image, null]`; for an entry without `image`, `[id, null, package]`. The `expired` keys add the list's name. The version is not part of it: a bump that fixes nothing is not news |
| Packages | An event carries the packages of the entries sharing its key (`libk`, `libk-common`), as `urgent <host>` counts a CVE once per container |
| An exception expired on an `urgent` or `exploitedNoFix` entry | One event, of kind `urgent` or `exploited` (the entry is back in its list, so its key is new), with `expired: <date>`. Never a second `expired` event |
| Host unknown | What `exit_class` already calls unknown for one host: `coverage` other than `covered`, a non-empty `unknown`, `exceptions.unreadable`. The test is defined once and used by both |
| `why` of `unknown` | The coverage value, `comparison unknown`, or `exceptions unreadable`. The state keeps it; a `why` that changes while the host stays unknown is not an event |
| No KEV catalogue | `rule.kev` null in the export and `kev: true` (or no state): one event `unknown` without host, `why: "no KEV catalogue"`; the state takes `kev: false` |
| A list absent or `null` in a covered host (older exports) | Read as empty |
| An entry leaving for `excepted` | `resolved`, as any entry that left its list |
| Order | Hosts in `keys` order, the event without host first, then kind in the order of the first table, then severity high first, then id |

Event, in JSON:

```json
{"host": "skitarii", "kind": "exploited", "id": "CVE-2026-24",
 "image": "web", "packages": ["libk", "libk-common"],
 "severity": "8.8"}
```

`urgent` adds `action` and `tier` of the entry; `urgent` and `exploited` add
`expired` (a date) when the entry carries `exceptionExpired`; `expired` adds
`list` and `date`; `unknown` has `host` (or `null`) and `why` only;
`resolved` has `host`, `list`, `id`, `image`, `packages` (those of the key,
as the state keeps keys only: the package of a key without image, else none).

Worse: `unknown`, `urgent`, `exploited`, `expired`. `resolved` is shown in
the terminal and never sent.

### In the terminal

After the table (fleet) or after the host's detail, before `export:`:

```text
since 2026-12-20 16:33:
  alpha     - urgent     CVE-2026-1  openssl
  alpha     - exploited  CVE-2026-24  web
  beta      ? unknown    stale
  skitarii  + urgent     9.8  CVE-2026-1  openssl  deploy
  skitarii  + exploited  8.8  CVE-2026-24  web: libk, libk-common
  skitarii  + expired    CVE-2026-22  web: curl  (2027-01-15, severe, no image fix)
```

| Point | Behaviour |
|---|---|
| Date | `generatedAt` of the seen state, UTC, to the minute |
| Nothing changed | `since 2026-12-20 16:33: no change` |
| No seen state | No line |
| `urgent <host>` and the state | The state is the fleet's and is rewritten whole, whatever the host asked |
| `urgent <host>` | Only that host's events, and the event without host |
| Texts | Through `clean`, as every text of an export |
| Exit code | Unchanged by the changes: it reads the state, as today |

## Channels

### The file

`${TABULARIUM_NOTIFY:-$TABULARIUM_STORE/<repo>/notify.json}`, written by
hand, never committed, read with `jq`.

```json
{"channels": [
  {"name": "me", "type": "mail", "to": ["owner@example.org"], "detail": "full"},
  {"name": "team", "type": "webhook", "urlFile": "/run/secrets/tabularium-webhook"},
  {"name": "desktop", "type": "command", "command": ["/home/owner/bin/notify"], "detail": "full"}
]}
```

| Field | Rule |
|---|---|
| `name` | Mandatory, unique, `[A-Za-z0-9][A-Za-z0-9._-]*`: it names a file of the store |
| `type` | `mail`, `webhook` or `command` |
| `detail` | `none` (default) or `full` |
| `mail`: `to` | A non-empty array of addresses; `from` optional. No control character, no comma, no space |
| `webhook`: `url` or `urlFile` | Exactly one. `urlFile`: first line of the file, read at delivery (a file absent or empty is a failed delivery, `why`: `url unreadable`, not an invalid configuration). `http://` or `https://` only |
| `command`: `command` | A non-empty array of strings, run as is, no shell |
| Anything else | An unknown field or type makes the file invalid |

`--notify` with a file absent, unreadable or invalid: `tabularium: notify:
<path>: <why>` on stderr, exit 1, before anything is computed or written.
A file with `"channels": []` is valid and sends nothing.

### The message

One message per channel and per run, built from the events for the worse
between the channel's seen state and the new export. No such event: nothing
is sent.

Payload, the same JSON for `webhook` (body) and `command` (stdin):

| `detail` | Payload |
|---|---|
| `none` | `{"source": "tabularium", "detail": "none", "text": "tabularium: news on 2 hosts. Run: tabularium urgent", "hosts": 2}` |
| `full` | The same plus `"repository"`, `"generatedAt"`, `"since"` (`generatedAt` of the seen state, or `null`) and `"events"`; `text` holds the lines of the terminal, without `resolved` |

`hosts` counts the hosts with an event for the worse; the event without
host counts for one. `detail: none` names no host, no repository, no CVE,
no package, no figure other than that count.

| Channel | Delivery |
|---|---|
| `mail` | `sendmail -t` from the caller's `PATH`; plain text, UTF-8, `Subject: tabularium: news on N hosts`, body = `text`. The subject never carries more than that, whatever the detail |
| `webhook` | `curl` `POST`, `Content-Type: application/json`, 20 s at most, no redirect followed, the URL never printed. A 2xx answer is a success |
| `command` | The command with the payload on stdin, the caller's environment, 60 s at most. Exit 0 is a success |

### Delivery

| Case | Behaviour |
|---|---|
| Delivery succeeded, or nothing to send | `notify/<name>.json` takes `seen($state; $new; $export)` (written aside, then renamed) |
| Delivery failed | `notify/<name>.json` untouched; stderr `tabularium: notify <name> failed (<why>)`; the next `--notify` sends everything since that state |
| `sendmail` absent from `PATH` | A failed delivery, `why`: `sendmail not found` |
| Channels | Delivered one after the other, in file order; one failing does not stop the others |
| `urgent <host> --notify` | Notifies for the whole fleet: the export is the fleet's |
| Channel removed from the file | Its state file stays, unused |
| Exports deleted from the store | Without effect: a state does not read older exports |

`<why>` never holds the URL nor the body of an answer: the HTTP status, the
exit code, or `timeout`.

### Exit code of `urgent --notify`

| Code | Meaning |
|---|---|
| 10 | Something urgent (as today) |
| 11 | Something unknown (as today) |
| 12 | Neither, and a delivery failed |
| 0 | Neither, every delivery made |
| 1 | `notify.json` absent, unreadable or invalid (nothing computed) |

10 and 11 win over 12: the state matters more, and the failure is on
stderr in every case.

### `tabularium notify --test [<name>]`

Sends `{"source": "tabularium", "detail": "none", "text": "tabularium:
test message", "test": true}` to every channel, or to the one named. Reads
`notify.json` only: no store export, no seen state read or written.
Prints one line per channel, `<name>  <type>  delivered` or `<name>
<type>  failed (<why>)`. Exit 0 all delivered, 12 one failed, 1 file
absent or invalid or channel unknown, 64 usage.

## Usage

```fish
tabularium urgent --notify
tabularium urgent skitarii --notify
tabularium notify --test
tabularium notify --test team
```

`--notify` may come before or after `<host>`.

## Tests

| Test | Covers |
|---|---|
| `tests/events-jq.nix` | `src/jq/events.jq` alone: each kind, the key, `null` state, older exports, order; a host `stale` then `covered` again (nothing lost, nothing repeated); a run without KEV catalogue then with one (the same); an exception expiring on an `urgent` entry (one event) |
| `tests/urgent.nix` | The `since` lines (fleet, host, no change, no state); exit codes unchanged without `--notify` |
| `tests/notify.nix` | `notify.json` refusals; each channel; `detail` `none` and `full`; the state after success and failure; a failed delivery made again; exit 12 and its precedence; `--test` |

Fakes in `tests/lib.nix`: `curl` records the body it receives for a URL
other than GitHub's and CISA's and answers the status a fixture gives;
`sendmail` is a script on the test's `PATH` that records its stdin.
`TABULARIUM_NOW` drives the export names; `TABULARIUM_NOTIFY_TIMEOUT` (tests
only) overrides the 60 s of a `command` channel.

## Docs

`docs/notify.md` (terse: the file, the channels, the commands), the command
table of `CLAUDE.md`, `docs/design.md` (roadmap line, and the stage set by
the owner: the anti-goal "a server … mandatory point of passage" is to be
reopened with the owner when the service is designed, not here).

## Calls made by the designer (to check while reading)

| Call | Reason |
|---|---|
| `--notify` on `urgent`, not a separate command to send | One gesture for the owner; the sending code only reads the store, so a later service can call it alone |
| A seen state per reader, not a comparison of two exports | Without it, `urgent` then `urgent --notify` would send nothing, a failed delivery would be lost, and the alarms found by the scan that follows a deploy would never be announced (builder check, 2026-12-24) |
| The seen state is stored although it could be derived by replaying every export | Replaying grows with the store and breaks when an export is deleted |
| An exception expiring on an urgent entry is one event | One fact, one line |
| A first delivery announces everything urgent now | A channel just added must learn the alarms that already ring |
| Events limited to `urgent`, `exploited, no fix`, expired exceptions and unknowns | The lists that call for an act; the others are long and do not move the exit code |
| `url` accepted next to `urlFile` | The file sits in the uncommitted store; `urlFile` is there for sops |
| Exit 12 below 10 and 11 | The state first |
| The repository's name is detail | `detail: none` must be safe on any third party |
| No desktop channel | Run by hand: the terminal already says it |

## Left to the builder

- Layout of the shell functions, how the fakes record what they receive.
- Exact wording of the `<why>` of an invalid `notify.json`.
- Column widths of the `since` lines.

## Amended while building

| Point | What was built | Why |
|---|---|---|
| Webhook URL | Reaches curl through a config read on stdin (`-K -`), never its command line. A `url`, or the first line of a `urlFile`, with a double quote, a backslash, whitespace or a control character is refused (invalid file for `url`, `failed (url unreadable)` for `urlFile`) | The URL would show in the process list; it sits in a quoted config string |
| `notify.json` | Must hold exactly one JSON document: an empty file or several documents are invalid | `jq -s` reads the file whole; anything else is ambiguous |
| `command` | An element holding a control character is refused | Same care as mail addresses and URLs |
| Mail | `sendmail -t -i`; subject `tabularium: news on 1 host` in the singular for one host | `-i` keeps a lone dot from ending the message |
| `list` of an event | The predicate's names: `urgent`, `exploitedNoFix`, `severeNotExposed`, `severeNoImageFix` | One vocabulary with the export |
| State not written | A channel's state that cannot be written after a delivery is a failed delivery (`seen state not written`): the one path where a message already sent is sent again | Never lose a change; a duplicate is the lesser harm |
| Message not computed | An error while computing a channel's message is a failed delivery for that channel (`payload not computed`, `channel unreadable`): nothing is sent, its state is untouched | One broken channel must not stop the others, nor look like "nothing to send" |
| `urgent` arguments | An argument starting with `-` other than `--notify` is a usage error (64) | A mistyped flag would have been taken for a host |
| Hand-edited state | A bad host entry is read as no state for that host | A state is a file of the store, readable and editable |
| `host_unknown` | Gives `unknown` for a host without `coverage` | The test is shared by `exit_class` and the events; `coverage` absent must not read as covered |
| Comparison unknown | A covered host with `unknown` not empty (KEV catalogue present): no `resolved`, no key leaves its state lists; new keys are announced and added (the state holds the union) | An entry missing because a comparison is unknown is not resolved: it was printed `- urgent`, forgotten, then announced again to every channel |
| `urgent <host>` and the terminal | Only that host's entry and `kev` of the terminal's state are rewritten (`seen_host`); other hosts, `generatedAt` and `export` stay. No usable state: written whole. Channels always take the fleet | Rewriting the whole state while printing one host's events hid the other hosts' changes for good |
| `command` stdout | Goes to tabularium's stderr | The stdout of `urgent` and `notify --test` keeps its shape |
| curl of a webhook | `-q` first (no `~/.curlrc`) and `--globoff` | A URL holding `{a,b}` or `[1-2]` posted to two URLs (`HTTP 204204`); a `~/.curlrc` could add options |
