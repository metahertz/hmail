# h-mail

A self-hosted, Gmail-style mail service with no required cloud accounts,
assembled from existing open-source parts:

| Layer | Component |
|---|---|
| Mail server (SMTP, IMAP, JMAP, CalDAV/CardDAV, Sieve, spam filter, DKIM) | [Stalwart](https://github.com/stalwartlabs/stalwart) |
| Webmail | [Bulwark Webmail](https://github.com/bulwarkmail/webmail) |
| HTTPS edge | [Caddy](https://caddyserver.com) |
| Snooze | a webmail plugin (`webmail/plugins/hmail-snooze`) and the `worker/` service |
| Setup and operations | the `hmail` CLI in this repository |

Status: early. The setup flow, DNS tooling, base stack and snooze exist; inbox
categories, local AI, Gmail import, backup and upgrade tooling are not built yet. See
[docs/spikes.md](docs/spikes.md) for what has been verified so far.

## Requirements

- A server with a static public IP, outbound port 25 open, and the ability to
  set reverse DNS (PTR). Many providers block port 25 until asked.
- Docker with the Compose plugin, and Python 3.10+.
- A domain whose DNS you control.

## Install

```sh
./hmail init
```

It asks for the mail domain, two hostnames and a Let's Encrypt contact, then
bootstraps Stalwart, creates the first mailbox and starts everything. Two
hostnames are needed because the mail server and the webmail cannot share one:

- `mx.<domain>`: the mail server (MX target, IMAP/SMTP, JMAP, admin UI)
- `mail.<domain>`: the webmail

Then:

```sh
./hmail dns      # the DNS records to create
./hmail doctor   # checks DNS, reverse DNS, port 25, blocklists, certificates
```

Other commands: `hmail up`, `hmail down`, `hmail user add <name>`,
`hmail user list`, `hmail spam`.

`.env` holds every generated secret, including the administrator password and
the worker account's password, which can open any mailbox. Keep it private and
back it up.

## Spam and sender checks

Stalwart's filter is on from the start. Mail arriving on port 25 is checked for
SPF, DKIM, DMARC and reverse DNS, looked up in DNS blocklists and scored;
anything scoring 5 or more is filed in the Spam folder. Outgoing mail is DKIM
signed, and `hmail dns` lists the SPF, DMARC and MTA-STS records to publish.

By default nothing is refused outright. To have the server reject the worst
mail during the SMTP conversation instead of storing it:

```sh
./hmail spam                    # show the current thresholds
./hmail spam set --reject 15    # refuse mail scoring 15 or more
./hmail spam set --reject off   # back to accepting everything
./hmail spam set --junk 6       # change the Spam-folder score
```

`hmail init --spam-reject 15` sets it at install time. A rejected message is
never stored, so a wrongly rejected one cannot be rescued from Spam; its sender
gets a bounce instead. The reject score must be higher than the Spam score.

Blocklists such as Spamhaus refuse queries that reach them through large public
DNS resolvers. If the server's resolver is one of those, these lists silently
contribute nothing; run a local resolver on the host for full effect.

## Snooze

Open a message and pick a snooze time from its toolbar or More menu (also on a
message's right-click menu and for a selection). The message moves to the
`Snoozed` folder and returns to the Inbox, unread, when the time comes;
"Unsnooze" brings it back early. The time is stored on the message itself as
the keyword `hmail-snooze-<unix time>`, so nothing is lost if the worker
restarts, and any IMAP client sees the same `Snoozed` folder. The worker checks
every 30 seconds and creates the folder in each mailbox the first time it sees
it, so a new mailbox can snooze about half a minute after it is created.

## Development without Docker

```sh
./hmail init --runtime native --domain example.org --acme-email "" --user alice
python3 -m unittest discover -s tests -t .   # unit tests
node --test tests/test_snooze_plugin.mjs     # plugin unit tests
python3 tests/integration_native.py          # bootstraps a throwaway server
```

The native runtime downloads the Stalwart release binary into `.dev/` and runs
it on ports 18080 (HTTP), 2525, 2587 and 2143 without TLS. It is for
development only and does not start the webmail or Caddy.

The Docker Compose stack is tested in GitHub Actions
(`.github/workflows/ci.yml`), which runs `tests/integration_docker.py`: a real
`./hmail init`, mail flow, the TLS mail ports, Caddy routing and a restart. To
run it on a machine with Docker:

```sh
python3 tests/integration_docker.py   # refuses to run if .env exists
```

It deletes the deployment it creates (containers, volumes and `.env`).

## Licence

Stalwart and Bulwark are AGPL-3.0, so a combined distribution is too.
