# Getting started

This guide takes one server from nothing to a working mailbox, in the order the
steps have to happen. It follows a real install: a home server behind a dynamic
address, sharing its HTTPS ports with other applications, with a small VPS
lending it a static address. Simpler setups skip the sections that do not apply.

Examples use `example.org`, the mail hostname `mx.example.org`, the webmail
hostname `mail.example.org` and the VPS address `203.0.113.5`.

## 1. Pick your layout

Two questions decide which commands you run.

**Who owns ports 80 and 443 on the mail server?**

| Situation | What to do |
|---|---|
| Nothing else uses them | Plain `./hmail init`. h-mail starts its own Caddy. |
| A [caddy-docker-proxy](https://github.com/lucaslorentz/caddy-docker-proxy) already serves other sites | `./hmail init --edge-network ...` ([step 3](#3-install)). h-mail attaches to that proxy. |

**Can the mail server send and receive on its own address?** It needs a static
public IP, reverse DNS (PTR) you can set, and port 25 open in both directions.

| Situation | What to do |
|---|---|
| Yes (a VPS or a business line) | Nothing extra. |
| It can receive, but sending is the problem (no PTR, outbound 25 blocked) | A relay: [`hmail relay`](../README.md#sending-through-a-relay). |
| Home or office line: dynamic address, no PTR | A front door on a small VPS ([step 5](#5-optional-a-front-door-on-a-vps)). |

Mail sent straight from a residential address is refused or filed as spam by
the large providers, however correct the DNS is. Decide this before publishing
DNS records, because the records point at whichever address mail uses.

## 2. What you need

On the mail server:

- Linux with Docker and the Compose plugin, Python 3.10 or later, and `git`.
- Ports 25, 465, 587 and 993 free, plus 80 and 443 unless an existing proxy
  has them.
- Port 8080 free on loopback for the management API, or pick another with
  `--mgmt-port`.

Elsewhere:

- A domain whose DNS you can edit.
- For a front door: a VPS with Debian or Ubuntu, a static IPv4 address, reverse
  DNS you can set and outbound port 25 open. Many providers block port 25 on
  new accounts until asked.

## 3. Install

```sh
git clone https://github.com/metahertz/hmail.git && cd hmail
./hmail init
```

`init` asks for the mail domain, the two hostnames, a contact address for
Let's Encrypt and the name of the first mailbox. Every answer can be given as
a flag instead:

```sh
./hmail init --domain example.org --mail-host mx.example.org --web-host mail.example.org \
    --acme-email you@example.net --user alice
```

Behind an existing caddy-docker-proxy, add its Docker network and container
name, and optionally a Caddyfile snippet of that proxy to apply to h-mail's
sites:

```sh
./hmail init --domain example.org --acme-email you@example.net --user alice \
    --edge-network edge --edge-container caddy --edge-import public_site --mgmt-port 8480
```

When it finishes it prints two logins. **Save both now.**

- The administrator, `admin@example.org`. Its password is also kept in `.env`,
  where the `hmail` CLI reads it.
- The first mailbox, `alice@example.org`. Its generated password is shown only
  here. If you lose it, set a new one with `./hmail user passwd alice`.

If you pass your own `--password` it must be a strong one; the server refuses
weak passwords.

`.env` holds every generated secret. Keep it private and back it up.

At this point the server is running but unreachable by name, and the mail
ports present a self-signed certificate. That is expected until DNS exists.

## 4. Open the ports

Mail has to reach ports 25, 465, 587 and 993 on the mail hostname, and web
traffic ports 80 and 443 on both hostnames.

- On a VPS: allow them in the provider's firewall.
- Behind a home router with a usable address: forward them to the server.
- With a front door: forward nothing. The server dials out to the VPS.

## 5. Optional: a front door on a VPS

Skip this unless you chose it in step 1. The VPS runs WireGuard and HAProxy
only; no mail is stored there. Details are in the
[README](../README.md#a-front-door-on-a-remote-server).

On the mail server:

```sh
./hmail front setup --public-ip 203.0.113.5
```

Options you may need:

| Option | When |
|---|---|
| `--port 51821` | UDP 51820 on the VPS is already used by another WireGuard tunnel. |
| `--web caddy` | Ports 80 and 443 on the VPS already belong to a Caddy there. It is given h-mail's hostnames and forwards them down the tunnel. HTTPS is then decrypted on the VPS; mail connections are not. Needs an install made with `--edge-network`. |
| `--public-ip6 2001:db8::5` | Also accept incoming connections on the VPS's IPv6 address. Outgoing mail stays IPv4. |

The command restarts the stack and writes two files into `front/`. Then:

1. Copy `front/hmail-front-setup.sh` to the VPS and run it there as root. It
   refuses to run if a port it needs is taken. Delete it afterwards: it holds
   the VPS's private key.
2. On the mail server, as root:

   ```sh
   apt-get install -y wireguard-tools
   install -m 600 front/hmailfront.conf /etc/wireguard/
   systemctl enable --now wg-quick@hmailfront
   ```

   If the server uses systemd-networkd (`systemctl is-active systemd-networkd`),
   also run the `printf` command that `./hmail front` prints. It stops
   systemd-networkd deleting the rule that sends port 25 into the tunnel when
   it restarts; without it, mail would then leave from the server's own address.

3. Check the tunnel: `ping 10.99.25.1` from the mail server, and
   `./hmail front` to see the setup again.

With `--web caddy`, the proxy on the mail server should believe
`X-Forwarded-For` from the VPS's tunnel address and nobody else, so that its
logs and rate limits see real visitors. For a Caddy, in the global `servers`
block:

```
trusted_proxies static 10.99.25.1/32
```

## 6. Create the DNS records

```sh
./hmail dns
```

prints every record, including the DKIM keys. In short:

| Record | Value |
|---|---|
| A (and optionally AAAA) for `mx` and `mail` | The address mail uses: the server's own, or the front door's. |
| MX for the domain | `mx.example.org`. Any priority works with one server. |
| TXT for the domain and for `mx` | SPF. |
| TXT `<selector>._domainkey` (two of them) | DKIM keys. Paste each value as one string. |
| TXT `_dmarc` | DMARC policy. |
| CNAME `mta-sts`, `autoconfig`, `autodiscover`, `ua-auto-config` | To `mx.example.org`. |
| TXT `_mta-sts`, `_smtp._tls`, `_ua-auto-config`; five SRV records | Client setup and TLS policy. Recommended, not required. |

Things that go wrong here:

- **Proxied records.** At Cloudflare every A, AAAA and CNAME for mail must be
  "DNS only". A proxied record resolves to Cloudflare's addresses and breaks
  both mail and certificates.
- **DMARC starts at `p=reject`.** If anything else already sends mail as your
  domain, publish `p=none` first.
- **A relay** needs its own entry in the domain's SPF record; `hmail dns` says so
  when one is configured.

Then set the reverse DNS (PTR) of the sending address to the mail hostname, at
whoever provides that address. With a front door that is the VPS's IPv4
address; an IPv6 address that only receives needs none.

## 7. Check it

```sh
./hmail doctor
```

It checks forward and reverse DNS, every record from step 6, outbound port 25,
a blocklist, and the certificates on ports 465, 993 and 443.

- **"found no record" straight after adding records** is usually a cache.
  Resolvers remember that a name did not exist, often for half an hour. Compare
  with `dig +short MX example.org @1.1.1.1` or ask the domain's own name
  servers, and run the doctor again later.
- **Self-signed certificate on 465 and 993.** The mail server asks Let's
  Encrypt for one certificate covering `mx`, `autoconfig`, `autodiscover` and
  `mta-sts`, so all four names must resolve first. After a failed attempt it
  waits longer each time before retrying; after many failures the wait was
  more than an hour. The next attempt then succeeds without help.
- **The blocklist "refused this resolver".** Spamhaus does not answer large
  public resolvers. Check from a machine with its own resolver.

## 8. Log in

- Webmail: `https://mail.example.org/`, as `alice@example.org`.
- Mail apps: IMAP on `mx.example.org` port 993, SMTP on port 465, both with
  TLS and the full address as the user name. Apps that support autoconfig find
  this from the address alone.
- Server administration: `https://mx.example.org/admin/`, as
  `admin@example.org`.

Send a message to an outside mailbox and one back. In the received message's
headers, SPF, DKIM and DMARC should all say `pass`.

Now change the generated passwords:

```sh
./hmail user passwd alice
```

If you change the administrator's password in the admin interface, put the new
one in `.env` as `HMAIL_ADMIN_PASSWORD` too, or the `hmail` CLI can no longer
log in.

Add people with `./hmail user add <name>`; see the
[README](../README.md#mailboxes-aliases-and-domains) for aliases and extra
domains.

## 9. Watch it

`hmail doctor` tells you how things are when you ask. To be told when they
change, switch on monitoring:

```sh
./hmail monitoring setup                       # h-mail's own Prometheus and Grafana
./hmail monitoring setup --network edge        # or: a Prometheus you already run, on this Docker network
```

Either way the `doctor` checks are re-run every five minutes and become
metrics next to the mail server's own, with alert rules and a Grafana
dashboard. With the second form, add the three files written to `monitoring/`
to your Prometheus and Grafana:

1. `scrape-job.yml`: paste under `scrape_configs` in your `prometheus.yml`.
2. `alerts.yml`: copy next to it and list it under `rule_files`.
3. `dashboard.json`: import in Grafana, or drop it into a provisioned
   dashboards folder.

Then reload Prometheus. With a front door set up by an earlier version of
h-mail, also add the HAProxy section the command prints to the VPS. Details
are in the [README](../README.md#monitoring).

## Upgrading Stalwart

h-mail pins the Stalwart version in `.env`. There is no upgrade command yet;
these are the steps, which the 1.2.1 to 1.2.4 upgrade followed.

Upgrade when the admin interface starts returning 404: Stalwart downloads that
interface at start-up, and a newer release of it refuses an older server.

1. Read the release notes of every version you are crossing. Most name a step.
2. Back up. A newer Stalwart migrates its data on first start, so going back
   means restoring this:

   ```sh
   docker compose stop stalwart
   mkdir -p ~/hmail-backups/before-upgrade && chmod 700 ~/hmail-backups
   docker run --rm -v hmail_stalwart-data:/data:ro -v hmail_stalwart-etc:/etc-stalwart:ro \
       -v ~/hmail-backups/before-upgrade:/backup alpine sh -c \
       'tar czf /backup/stalwart-data.tgz -C /data . && tar czf /backup/stalwart-etc.tgz -C /etc-stalwart .'
   cp -p .env ~/hmail-backups/before-upgrade/env
   ```

3. Set `STALWART_VERSION` in `.env` to the new version.
4. Start once with the switch that adds newly introduced permissions to the
   default roles, then again without it:

   ```sh
   HMAIL_UPDATE_ROLES=true docker compose up -d stalwart
   docker compose up -d stalwart
   ```

5. Do what the release notes asked for, then `./hmail doctor` and send a test
   message.

While Stalwart is stopped, sending servers get no answer and retry later; no
mail is lost.

## If something is wrong

| Symptom | Likely cause |
|---|---|
| HTTPS to the mail hostname returns 403 for everyone | Stalwart has banned a proxy's address for one visitor's behaviour. `hmail front setup` exempts the front door; for any other proxy in front, make sure it passes the visitor's address in `X-Forwarded-For`. |
| The webmail loads but login fails | The webmail reaches the mail server by its public name. Check that `https://mx.example.org/` resolves and has a valid certificate from the server itself. |
| Mail to large providers is refused or lands in spam | Missing or wrong PTR, a residential sending address, or a new address with no reputation yet. Run `./hmail doctor`. |
| Nothing arrives from outside | No MX record, port 25 not reachable from the internet, or the record is proxied. |
| `/admin/` returns 404 | The admin interface needs a newer Stalwart. See [Upgrading Stalwart](#upgrading-stalwart). |
| The dashboard shows `front` down but mail flows | The VPS's HAProxy has no metrics section yet. `./hmail monitoring setup` prints it. |
| The tunnel is up but no mail passes | On the VPS: `systemctl status hmail-front-proxy`. On the mail server: `ip rule` should list a rule for port 25 with table 2525. |
