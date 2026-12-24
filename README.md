# h-mail

A self-hosted, Gmail-style mail service with no required cloud accounts,
assembled from existing open-source parts:

| Layer | Component |
|---|---|
| Mail server (SMTP, IMAP, JMAP, CalDAV/CardDAV, Sieve, spam filter, DKIM) | [Stalwart](https://github.com/stalwartlabs/stalwart) |
| Webmail | [Bulwark Webmail](https://github.com/bulwarkmail/webmail) |
| HTTPS edge | [Caddy](https://caddyserver.com) |
| Snooze | a webmail plugin (`webmail/plugins/hmail-snooze`) and the `worker/` service |
| Monitoring (optional) | an exporter in `worker/`, with [Prometheus](https://prometheus.io) and [Grafana](https://grafana.com/oss/grafana/), bundled or your own |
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

[docs/getting-started.md](docs/getting-started.md) walks through a complete
install in order: choosing a layout, `init`, a front door if you need one, DNS,
checks, first login, upgrades and common problems. The short version:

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

Other commands: `hmail up`, `hmail down`, `hmail user`, `hmail domain`,
`hmail directory`, `hmail spam`, `hmail relay`, `hmail front`, `hmail monitoring`.

`.env` holds every generated secret, including the administrator password and
the worker account's password, which can open any mailbox. Keep it private and
back it up.

## Mailboxes, aliases and domains

```sh
./hmail user add bob                       # bob@<domain>; prints a generated password
./hmail user passwd bob                    # set a new password
./hmail user alias add bob sales           # sales@<domain> also lands in bob's mailbox
./hmail user alias remove bob sales
./hmail user list                          # mailboxes and their aliases
./hmail user remove bob                    # deletes the mailbox and all of its mail
```

A mailbox has one primary address, which is its login for the webmail, IMAP and
SMTP. Aliases deliver to the same mailbox, and the owner can send from them:
the webmail offers each one as a sender identity. `name+anything@<domain>`
reaches `name@<domain>` without any setup.

A logged-in user can only send mail whose From header is the address they are
sending as, which must be their own address or one of their aliases; anything
else is refused with a 550. Mail clients must therefore use the same address
for the envelope sender and the From header, which is what they do when an
alias is set up as its own identity.

To host more than one domain on the same server:

```sh
./hmail domain add example.net             # creates DKIM keys, prints the DNS records
./hmail user alias add bob bob@example.net # an existing mailbox gains an address on it
./hmail user add carol@example.net         # or a mailbox lives on it
./hmail domain list
./hmail domain remove example.net          # only once no address uses it
```

Every domain's mail is signed with that domain's own DKIM key. The new domain's
MX record points at the existing mail hostname, so no extra IP address or
reverse DNS is needed. `hmail dns` and `hmail doctor` cover all hosted domains.
Under Docker, adding or removing a domain restarts Caddy (a few seconds) so it
can serve the domain's autoconfig and MTA-STS hostnames.

Users cannot see which other mailboxes exist on the server. If everyone on it
knows each other and you want address lookup for sharing and autocomplete:

```sh
./hmail directory on      # `off` to hide them again; no argument shows the setting
```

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

## The mail server's DNS resolver

The mail server asks Cloudflare's public resolver (1.1.1.1, over TLS) rather
than the one the host gives its containers. Outgoing mail uses DANE, so every
lookup for it is validated with DNSSEC, and that needs a resolver that returns
the signatures with every answer. Docker's resolver and most routers' do not:
with one of those, every delivery fails with "DNSSEC validation failed" and no
mail leaves.

`HMAIL_DNS_RESOLVER` in `.env` chooses another: `quad9`, `google`, or `system`
for the host's own, which is the right choice with a validating resolver such
as Unbound on the host (and gives the blocklists above their full effect). It
takes effect at the next `hmail up`, which restarts the mail server once more
to switch.

## Sending through a relay

Delivering mail directly needs a static IP address whose reverse DNS is the
mail hostname. On a home or office connection, or wherever outbound port 25 is
blocked, hand outgoing mail to a relay (a provider's authenticated SMTP server)
instead:

```sh
./hmail relay set smtp.provider.example --user apikey    # asks for the password
./hmail relay                                            # show the setting
./hmail relay off                                        # deliver directly again
```

The port defaults to 587 with STARTTLS; `--port 465` uses implicit TLS. The
connection to the relay is always encrypted and its certificate verified, and
mail waits in the queue rather than going out unencrypted. For scripts, the
password can come from `--password` or the `HMAIL_RELAY_PASSWORD` variable. It
is stored in Stalwart's settings, not in `.env`.

Only mail for other domains takes the relay; incoming mail and mail between
mailboxes on this server are unaffected. Messages are still DKIM-signed here.
Add the relay's SPF entry to every hosted domain's SPF record (for example
`v=spf1 mx include:<the relay's SPF name> -all`); `hmail doctor` then checks
that, and that the relay is reachable, instead of reverse DNS, port 25 and
blocklists. The relay's operator can read the mail that passes through it.

## A front door on a remote server

If the mail server's own connection has no usable public address (dynamic, no
reverse DNS, port 25 blocked), a small VPS can lend it one. The VPS runs no
mail software and stores no mail: a point-to-point WireGuard tunnel joins the
two machines, HAProxy on the VPS passes ports 25, 465, 587, 993, 80 and 443
down it, and the mail server sends its outgoing port-25 traffic back up it, so
mail leaves from the VPS's address. TLS still ends on the mail server.

The VPS needs a static IPv4 address, reverse DNS you can set, outbound port 25
open, and Debian or Ubuntu. On the mail server:

```sh
./hmail front setup --public-ip 203.0.113.5
```

This restarts the stack, creates new keys and writes two files into `front/`:

1. `hmail-front-setup.sh`: copy it to the VPS and run it there as root. It
   installs WireGuard and HAProxy and starts both. It holds the VPS's private
   key, so delete it there afterwards. `--remove` undoes it.
2. `hmailfront.conf`: this server's end of the tunnel. As root, with the
   `wireguard-tools` package installed:
   `install -m 600 front/hmailfront.conf /etc/wireguard/ && systemctl enable --now wg-quick@hmailfront`

   On a server that uses systemd-networkd, also install the drop-in that
   `hmail front` prints. Without it, the next restart of systemd-networkd (a
   package upgrade does one) removes the rule that sends port 25 into the
   tunnel, and mail leaves from the server's own address until the tunnel is
   restarted. `hmail doctor` and the monitoring alert on that.

Then point the mail and webmail hostnames at the VPS address and set its
reverse DNS to the mail hostname (`hmail dns` says exactly what), and run
`hmail doctor`. `hmail front` shows the setup and these steps again;
`hmail front off` reverses it.

How it behaves:

- Incoming connections carry the sender's real address (PROXY protocol), which
  the mail ports accept only from the VPS's end of the tunnel. SPF, reverse DNS
  and blocklist checks keep working.
- Only connections to port 25 on public addresses take the tunnel; everything
  else on the mail server's machine, from any container, keeps its normal
  route. The VPS forwards nothing else for it.
- If the tunnel is up but the VPS is unreachable, outgoing mail waits in the
  queue. If the tunnel's interface is stopped on the mail server, port 25
  falls back to the machine's own address, so stop it only on purpose.
- If the mail server is offline, the VPS refuses connections and sending
  servers retry, normally for several days.
- The tunnel and outgoing mail are IPv4 only. With `--public-ip6 <address>` the
  VPS also accepts incoming connections on that IPv6 address and passes them
  down the same tunnel, so the mail hostname can have an AAAA record.
- If ports 80 and 443 on the VPS already belong to a Caddy of its own, add
  `--web caddy` (and `--port` if 51820 is taken too). HAProxy then passes the
  mail ports only, and the setup script gives that Caddy h-mail's hostnames to
  serve and forward down the tunnel. HTTPS is then decrypted on the VPS, which
  also obtains those certificates; mail connections are still encrypted end to
  end. This mode needs an install behind an existing proxy (next section),
  which should trust `X-Forwarded-For` from the VPS's tunnel address only.
- With h-mail's own Caddy, web visitors' real addresses are passed on too.
  Behind another proxy (next section) they are not, unless that proxy is set
  to accept the PROXY protocol from the tunnel and you pass
  `--web-proxy-protocol on`; until then it sees every visitor arriving
  through the front door as the VPS's tunnel address, which matters if it
  rate-limits or bans by address.

With a front door there is no need for a relay.

## Behind an existing reverse proxy

If ports 80 and 443 already belong to a
[caddy-docker-proxy](https://github.com/lucaslorentz/caddy-docker-proxy) on the
server, h-mail can use it instead of starting its own Caddy:

```sh
./hmail init --edge-network <its Docker network> --edge-container <its container name> \
    [--edge-import <snippet>] [--mgmt-port 8480]
```

This writes `compose.edge.yaml`, which attaches Stalwart and the webmail to
that network with the labels the proxy routes by; `--edge-import` names a
Caddyfile snippet of the proxy to apply to h-mail's sites. The proxy obtains
the HTTPS certificates. Other containers on that network can reach Stalwart's
HTTP port directly, so share it only with containers you trust.

## Monitoring

```sh
./hmail monitoring setup          # start Prometheus and Grafana alongside h-mail
./hmail monitoring                # where the dashboard is, and what is watched
./hmail monitoring off
```

Setup switches on the mail server's metrics and adds one small service, the
exporter. A single scrape of it returns:

| Metrics | What they cover |
|---|---|
| `stalwart_*` | The mail server: messages accepted, delivered and refused, logins, sender-check failures, bans, connections, memory. |
| `hmail_check_status{check,kind}` | Every `hmail doctor` check, re-run every five minutes: 0 ok, 1 warning, 2 failure. DNS records, reverse DNS, the blocklist, outbound port 25, the public mail and web ports. |
| `hmail_certificate_expiry_timestamp_seconds` | When each public certificate (ports 465, 993, 443) expires. |
| `hmail_queue_messages`, `hmail_queue_oldest_message_age_seconds` | The delivery queue. |
| `hmail_tasks_stalled{type}` | Background tasks the mail server has stopped retrying, such as a certificate renewal. |
| `hmail_up{component}` | Whether each part answered: `stalwart`, `worker`, `caddy` (h-mail's own), `front` (a front door's HAProxy). |
| `hmail_snooze_*`, `caddy_*`, `haproxy_*` | The worker, h-mail's Caddy and a front door's HAProxy, passed through. |

By default h-mail starts its own Prometheus, node exporter (host disk, memory,
CPU) and Grafana, with the alert rules and the "h-mail" dashboard loaded.
Grafana listens on loopback only: from another machine use
`ssh -L 3000:127.0.0.1:3000 <server>` and open `http://127.0.0.1:3000/`
(user `admin`, password `HMAIL_GRAFANA_PASSWORD` in `.env`). Grafana's usage
reporting and update checks are switched off.

**Alerts.** The rules cover the mail server or the front door being down, a
public port or certificate failing, a `doctor` check failing for half an hour,
certificates within 14 and 3 days of expiry, a stalled task, a queue that does
not drain, a burst of bounces or failed logins, storage errors, and a full
disk. They show in Grafana and Prometheus. To be told about them, pass
`--alert-webhook <url>`: Alertmanager is started too and posts each alert to
that URL in its
[webhook format](https://prometheus.io/docs/alerting/latest/configuration/#webhook_config).
Mail is deliberately not offered as a channel: it is the thing being watched.

**With a Prometheus you already run**, name a Docker network it is on:

```sh
./hmail monitoring setup --network <network>
```

Nothing but the exporter is started. It joins that network as
`hmail-exporter-1:9105`, and `monitoring/` receives three files to add to your
own setup: `scrape-job.yml` (an entry for `scrape_configs`), `alerts.yml` (a
rule file, without the disk and memory rules: those need the bundled node
exporter) and `dashboard.json` (import into Grafana; it asks which data
source to use). The exporter has no password of its own, so every container on
that network can read the metrics; they hold counts and check names, no mail
or addresses.

The checks look names up at this machine's own DNS resolvers and connect to
the addresses those give, not through Docker's resolver, to which the mail
hostname is a container. Setup records the resolvers as `HMAIL_RESOLVERS` in
`.env`; if the machine's only resolver listens on loopback, where a container
cannot reach it, name one with `--resolver <ip>`.

With a [front door](#a-front-door-on-a-remote-server), HAProxy on the VPS
serves its metrics on the tunnel address, and the exporter collects them
through the tunnel; `hmail_up{component="front"}` is therefore also the check
that the tunnel works. A VPS set up by an earlier version needs one section
added to its HAProxy configuration, which `hmail monitoring setup` prints.

Not covered: logs (use `docker compose logs`), and a message actually sent to
and received from an outside provider.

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
`./hmail init`, mail flow, the TLS mail ports, Caddy routing, a restart, and
`hmail monitoring setup` with its Prometheus and Grafana. To
run it on a machine with Docker:

```sh
python3 tests/integration_docker.py   # refuses to run if .env exists
```

It deletes the deployment it creates (containers, volumes and `.env`).

## Licence

Stalwart and Bulwark are AGPL-3.0, so a combined distribution is too.
