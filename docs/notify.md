# Changes and notifications

`tabularium urgent` prints what changed since the run before. With `--notify`
it sends the changes for the worse to channels declared by hand. Nothing is
scheduled and nothing is sent without `--notify`. Spec:
[2026-12-24-notify-design.md](superpowers/specs/2026-12-24-notify-design.md).

## Events

One event is about one host, computed from the `urgency` export and a seen
state (what a reader has already been told). Rule: `src/jq/events.jq`.

| Kind | When | Sent |
|---|---|---|
| `unknown` | Host unknown (coverage other than `covered`, `comparison unknown`, `exceptions unreadable`), or no KEV catalogue (no host) | yes |
| `urgent` | A key of `urgent`, absent from the state | yes |
| `exploited` | The same for `exploitedNoFix` | yes |
| `expired` | An entry of `severeNotExposed` or `severeNoImageFix` whose exception expired, new to the state | yes |
| `resolved` | A key of the state's `urgent` or `exploited`, gone from the export | never (terminal only) |

- Key of an entry: `[id, image, null]`, or `[id, null, package]` without image; the version is not part of it.
- `list` of an event holds the predicate's names: `urgent`, `exploitedNoFix`, `severeNotExposed`, `severeNoImageFix`.
- A host whose lists are not reliable (not `covered`, or no KEV catalogue) keeps its state's keys: nothing lost, nothing repeated when it is covered again.
- A covered host with a comparison unknown (`unknown` not empty, e.g. `update` skipped by `cve --no-build`): new keys are announced and added, no `resolved`, no key leaves the state; the keys gone are resolved once the comparison is back.
- An exception that expires on an `urgent` or `exploitedNoFix` entry is one event of that kind, with the date.

## Seen states

| Reader | File (under `$TABULARIUM_STORE/<repo>/notify/`) | Rewritten |
|---|---|---|
| The terminal | `.terminal.json` | At every `urgent` run |
| A channel | `<name>.json` | When a delivery to it succeeded, or nothing was to be sent |

- No state, or a file that is not a state: the terminal prints no `since` line; a channel takes an empty state, so everything urgent now is new to it.
- A hand-edited state with a bad host entry is read as no state for that host.
- A channel hears everything again: delete its file.

```fish
rm $TABULARIUM_STORE/<repo>/notify/team.json
```

## The terminal

After the table (or the host's detail), before `export:`:

```text
since 2026-12-20 16:33:
  alpha     - urgent     CVE-2026-1  openssl
  alpha     - exploited  CVE-2026-24  web
  beta      ? unknown    stale
  skitarii  + urgent     9.8  CVE-2026-1  openssl  deploy
  skitarii  + expired    CVE-2026-22  web: curl  (2027-01-15, severe, no image fix)
```

- Header: `generatedAt` of the terminal's state, UTC, to the minute; `no change` when nothing moved.
- `urgent <host>` shows that host's events and the one without host; only that host's entry and `kev` of the state move (`generatedAt`, `export`, other hosts stay), so the next `urgent` still shows the other hosts' changes. No usable state: written whole.
- State not written: `tabularium: seen state not written` on stderr, exit code unchanged.

## `notify.json`

`${TABULARIUM_NOTIFY:-$TABULARIUM_STORE/<repo>/notify.json}`, written by hand,
never committed. It must hold exactly one JSON document (an empty file or
several documents are invalid).

```json
{"channels": [
  {"name": "me", "type": "mail", "to": ["owner@example.org"], "detail": "full"},
  {"name": "team", "type": "webhook", "urlFile": "/run/secrets/tabularium-webhook"},
  {"name": "desktop", "type": "command", "command": ["/home/owner/bin/notify"], "detail": "full"}
]}
```

| Field | Rule |
|---|---|
| `name` | Mandatory, unique, `[A-Za-z0-9][A-Za-z0-9._-]*` (it names a state file) |
| `type` | `mail`, `webhook` or `command` |
| `detail` | `none` (default) or `full` |
| `mail`: `to`, `from` | `to`: non-empty array of addresses; `from` optional. No control character, comma or space |
| `webhook`: `url` or `urlFile` | Exactly one. `http://` or `https://`; a `url`, or the first line of a `urlFile`, with a double quote, backslash, whitespace or control character is refused (invalid file for `url`, `failed (url unreadable)` for `urlFile`). A `urlFile` absent or empty is a failed delivery, not an invalid file |
| `command`: `command` | Non-empty array of strings, run as is, no shell; an element with a control character is refused |
| Anything else | Unknown field or type: the file is invalid |

`"channels": []` is valid and sends nothing.

## Channels

One message per channel and per run, built from the events for the worse since
the channel's seen state; none: nothing is sent.

| Channel | Delivery | Success |
|---|---|---|
| `mail` | `sendmail -t -i` from the caller's `PATH`; UTF-8 plain text, 8 bit; subject `tabularium: news on N hosts` (`1 host` for one), `tabularium: test message` for `--test` | exit 0; else `exit <n>`, `sendmail not found`, `message not built` |
| `webhook` | `curl -q --globoff` POST (no `~/.curlrc`, no URL pattern), `application/json`, 20 s, no redirect; the URL reaches curl on stdin (`-K -`), never its command line, never printed | 2xx; else `HTTP <code>`, `no answer`, `timeout` |
| `command` | The payload on stdin, its stdout to tabularium's stderr, the caller's environment, 60 s | exit 0; else `exit <n>`, `timeout` |

`detail`, payload of `webhook` (body) and `command` (stdin):

| `detail` | Payload |
|---|---|
| `none` | `{"source": "tabularium", "detail": "none", "text": "tabularium: news on 2 hosts. Run: tabularium urgent", "hosts": 2}`: no host, repository, CVE or package name |
| `full` | The same plus `repository`, `generatedAt`, `since` (or `null`), `events`; `text` holds the terminal's lines without `resolved` |

A desktop notification, as the `desktop` channel of the example above (the payload is on stdin):

```fish
#!/usr/bin/env fish
# /home/owner/bin/notify
notify-send tabularium (jq -r .text)
```

## Commands

| Command | Effect |
|---|---|
| `tabularium urgent [<host>] [--notify]` | `--notify` before or after `<host>`; notifies for the whole fleet. An argument starting with `-` other than `--notify` is a usage error (64) |
| `tabularium notify --test [<name>]` | Sends `{"source": "tabularium", "detail": "none", "text": "tabularium: test message", "test": true}` to every channel or the one named; one line per channel (`<name>  <type>  delivered` or `failed (<why>)`); reads `notify.json` only, no state touched |

Channels are delivered in file order; one failing does not stop the others. A
failure prints `tabularium: notify <name> failed (<why>)` on stderr, never the
URL nor the body of an answer, and leaves the channel's state as it was: the
next `--notify` sends everything since.

| Exit | `urgent --notify` | `notify --test` |
|---|---|---|
| 0 | Nothing urgent or unknown, every delivery made | All delivered |
| 10, 11 | Something urgent, unknown (win over 12) | |
| 12 | Neither, and a delivery failed | One failed |
| 1 | `notify.json` absent, unreadable or invalid (nothing computed or written) | The same, or a channel not named in the file |
| 64 | Usage | Usage |

## Known limits

- One path repeats a message: the delivery was made and the channel's state could not be written afterwards. It is a failed delivery (`seen state not written`, exit 12), so the next `--notify` sends the same news again.
- An error while computing a channel's message (`payload not computed`, `channel unreadable`) is a failed delivery for that channel: nothing is sent, its state is untouched.
- A `command` channel cannot use the terminal: its stdout goes to stderr, Ctrl-C reaches it after at most the timeout.
- Two concurrent `urgent --notify` runs can both deliver the same news.
- Without a KEV catalogue, list news (`urgent`, `exploited`, `expired`, `resolved`) is held back until it returns.
- `notify --test` delivered for real on a `command` and a `webhook` channel (2027-01-02). A `mail` channel and a real `urgent --notify` delivery have only run against fakes (`sendmail`, `curl`): `tabularium notify --test <name>` is the way to check a channel.
- No scheduling, no retry inside a run, no chat-specific payload, no authentication header: `command` covers them.
