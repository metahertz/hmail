# Phase 0 findings

Tested on 2026-11-27 against Stalwart v1.2.1 and Bulwark Webmail 1.22.0.
"Verified" means it was run; "designed" means it follows from source or docs
but has not been exercised end to end yet.

## 1. How the worker acts on a user's mailbox — verified

Stalwart has master-user impersonation. An account holding the `impersonate`
permission can authenticate as `<user>%<master>` with the master's own
password and gets the target user's session.

- `hmail init` creates `hmail-worker@<domain>`: a normal user plus
  `permissions: {"@type": "Merge", "enabledPermissions": {"impersonate": true}}`.
- `bob@example.org%hmail-worker@example.org` opens Bob's JMAP session.
- An ordinary user trying the same gets HTTP 403, and the worker account has no
  admin rights (it cannot list accounts).
- App passwords cannot be used for impersonation (Stalwart source,
  `crates/common/src/auth/authentication.rs`), so the worker uses a password
  credential.

The worker never stores user passwords. Its own password is the sensitive
secret: anyone holding it can read every mailbox.

## 2. Who owns TLS — designed, not yet run

Decision: Caddy owns ports 80/443 and gets certificates for both hostnames.
Stalwart gets its own certificate for the mail ports over ACME **HTTP-01**
(`AcmeChallengeType` offers `TlsAlpn01`, `Dns01`, `DnsPersist01`, `Http01`);
the Caddyfile forwards `/.well-known/acme-challenge/` on the mail hostnames to
Stalwart's HTTP listener.

- The Caddyfile passes `caddy validate` (Caddy 2.11.9).
- Not verified: a real issuance, and Caddy and Stalwart both answering HTTP-01
  for the same hostname. Needs a host with public DNS.
- Fallback if that conflicts: Stalwart `Dns01`, or mounting Caddy's
  certificate files into Stalwart as a manual certificate.

## 3. Scheduled send on 1.2.x — verified at the protocol level

The HOLDUNTIL and `undoStatus` bugs reported against 0.16 do not reproduce.

- `HOLDFOR=20` and `HOLDUNTIL=<RFC 3339 time>` both hold the message
  (`undoStatus: pending`), deliver it on time, then report `final`.
- Setting `undoStatus: canceled` before the release time prevents delivery.
- `maxDelayedSend` is 30 days.

Not yet driven through Bulwark's own scheduled-send and undo-send UI.

## 4. What a Bulwark plugin can reach — verified with the snooze plugin

Update, 2026-11-28: `webmail/plugins/hmail-snooze` runs in the unmodified
Bulwark 1.22.0 image. Driven in a browser against a native Stalwart: the
actions appear in the reader's More menu, a preset and a typed time both move
the message to Snoozed with the keyword set, Unsnooze appears only on snoozed
mail, and the worker returned the message to the Inbox unread. Not driven: the
row hover/right-click actions and the bulk-selection actions.

How it is installed without the admin dashboard or a fork:

- `PLUGIN_DEV_DIR` points at a directory of plugin folders (`manifest.json`
  plus the entrypoint). Upstream calls this dev mode; it serves the files as
  they are and needs no upload, signature or approval.
- `ADMIN_CONFIG_DIR` points at `webmail/admin`, mounted read-only with
  `ADMIN_CONFIG_READONLY=true`. Its `policy.json` sets
  `features.pluginsEnabled` and lists the plugin in `forceEnabledPlugins`, so
  it is on for every user. Plugins are off by default in Bulwark.
- Plugins run sandboxed. A plugin exports `activate(api)` and
  `hooks.onAction`; buttons are declared with `api.ui.setActions(surface, …)`
  on `reader-actions`, `message-row-actions` and `message-bulk-actions`, and
  can be shown only for mail with or without a keyword (`hasKeyword`,
  `notKeyword`, trailing `*` allowed).
- There is no plugin API to create a folder, so the worker creates `Snoozed`.
- The worker finds mailboxes by reading the account list (`x:Account/get`), for
  which its account holds the read-only `sysAccountGet` and `sysAccountQuery`
  permissions. Passwords come back masked, and it cannot change accounts or read
  other settings. It does not use the JMAP directory (`Principal/get`), which
  only lists other users while `hmail directory on` is set.

Original notes, from reading the source:

The permission list in `lib/plugin-types.ts` covers what snooze, inbox tabs and
AI need: `ui:toolbar`, `ui:context-menu`, `ui:keyboard`,
`ui:message-list-tabs`, `ui:sidebar-widget`, `ui:composer-toolbar`,
`ui:settings-section`, `email:read`, `email:write`, `http:fetch`, `http:post`.

Consequence: start with the **unmodified upstream image plus plugins**, and
only fork if a plugin hits a wall. Bulwark has no snooze feature of its own.

## 5. Labels — verified

A keyword set over JMAP (`hmail-it-label`) is found by an IMAP
`SEARCH KEYWORD` on the same message, so tags created in the webmail are
visible to any IMAP client. Bulwark's Tags are JMAP keywords.

## Other things learned

**Bulwark already has a de-cloud switch.** `NO_THIRD_PARTY_TRAFFIC=1` turns off
telemetry, the version check, the extension directory, DuckDuckGo favicon
lookups, the public translation API and the push relay. Set from the
environment it cannot be re-enabled in the admin panel. It also pins the
Content-Security-Policy to `'self'` plus the JMAP origin, so the browser itself
is blocked from contacting anything else. With it on, a browser session
(login, inbox) touched only the webmail and JMAP origins. Side effect to
confirm: remote images in HTML mail should no longer load directly.

**Stalwart makes outbound downloads by default.**

- IP-to-ASN and country tables from `github.com/sapics/ip-location-db`, daily.
  `hmail init` sets `Asn` to `Disabled`; after that no fetches are logged.
- The admin web UI bundle from
  `github.com/stalwartlabs/webui/releases/download/v2/webui.zip`, at first
  start and every 90 days. Still on. Vendoring it is a Phase 2 item.

**Setup has to go through recovery mode.** In bootstrap mode only the
`Bootstrap` object is writable. Listeners and accounts are applied after a
restart with `STALWART_RECOVERY_MODE=1`, which serves the management API but no
mail ports. Stalwart only creates its default listeners when none exist, so
h-mail defines its own and port 443 is never bound by Stalwart.

**Two hostnames are required.** Stalwart and Bulwark both serve `/admin`,
`/api`, `/login` and similar paths, so they cannot share one origin. Defaults:
`mx.<domain>` for the mail server, `mail.<domain>` for the webmail. The browser
talks JMAP cross-origin, so `Http.usePermissiveCors` is on; requests
authenticate with an `Authorization` header, not cookies.

**`Bootstrap` returns the administrator password exactly once**
(`admin@<domain>` plus a generated secret). `hmail init` writes it to `.env`
before doing anything else.

**Field names changed in 1.x.** `Bootstrap.serverHostname` is now
`defaultHostname`; Bulwark's own integration fixtures still use the 0.16 name.

**The DNS records come from the server.** `Domain.dnsZoneFile` holds the full
set (MX, SPF, DKIM, DMARC, MTA-STS, TLS-RPT, SRV, autoconfig). `hmail dns`
prints it and `hmail doctor` compares it with live DNS.

**Building Bulwark from source needs more than 2 GB of RAM** (`next build` is
given a 4 GB heap in its Dockerfile). The published image is used instead.
