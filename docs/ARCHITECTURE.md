# EmailZit — architecture proposal (draft, 2026-10-30)

Status: **proposal, waiting for Stefan's ok**. Nothing here is built yet.
Model: the mail part of cPanel/WHM — the same scope and ease of use, but
modern, more secure, with stronger isolation between customers and 14
languages. Shared decisions with HostZit live in `zit-hosting/INTEGRATION.md`
(local), the agreed parts are copied here once they are final.

## 1. Components

| Part | Runs as | What it does |
|---|---|---|
| `emailzit-server` | user `emailzit` (no root, hardened systemd unit like PassZit) | admin panel (WHM part), customer panel (cPanel part), mail-user self-service, REST API, autoconfig/autodiscover/MTA-STS policy pages, Rspamd settings maps over localhost HTTP |
| `emailzit-server --policyd` | user `emailzit-policy` | Postfix policy service (sender check, outgoing limits, abuse detection) and Dovecot auth policy (brute-force) on Unix sockets |
| `emailzit-server --helper` | root, started per request | the only privileged part: small allow-list of typed actions (below), every call in the audit log |
| PostgreSQL (Debian package) | postgres | database `emailzit`; Postfix and Dovecot read it through read-only views |
| Postfix | Debian package | SMTP in (25), submission (465 implicit TLS, 587 STARTTLS required), no open relay |
| Dovecot 2.4 | Debian package | IMAP (993), POP3 (995, can be switched off), LMTP, quotas, Sieve/ManageSieve |
| Rspamd + Valkey/Redis | Debian/Rspamd packages | spam, greylisting, DNSBLs, DKIM signing, ARC, DMARC checks, rate data; ClamAV optional. No loopback ports: Rspamd's milter and controller are unix sockets (0.17), and Valkey listens only on a unix socket of its own group, which Rspamd joins (0.18: EmailZit's `emailzit.conf` includes the distribution's file, a systemd drop-in starts the server with it; an enabled, running unit only, not one an own drop-in of the administrator overrides; the way back before a downgrade below 0.18: remove both files, `systemctl daemon-reload`, restart the unit) |
| Unbound | Debian package | local validating resolver: 127.0.0.1:5335 for Rspamd (block lists refuse public resolvers); also 127.0.0.1:53 for the whole server when no other DNS server uses port 53 (not with HostZit's PowerDNS), then Postfix checks DANE |
| ClamAV + Sanesecurity | Debian package + signatures downloaded by the mail helper | optional virus scan of whole messages; Sanesecurity's files are installed only when their GPG signature (gpgv, key embedded) checks out |
| Webmail | part of emailzit-server (Go) | our own webmail: IMAP/SMTP over the loopback with short-lived tokens — see 6 |
| nginx | Debian package | front for webmail, autoconfig, MTA-STS, ACME HTTP-01; shared with HostZit when both are installed |

Target OS: **Debian 13** (amd64/arm64) for packages and appliance images
(Dovecot 2.4 config syntax only; Debian 12 not supported, to keep one
configuration).

One Go binary like the other products (server, policyd, helper modes). Code
is written in this repo; the well-tested building blocks from WatchZit /
PassZit (auth, store, sessions, audit, render/i18n, netacl, tlsutil, logfile,
testdb, update, relsign, helper pattern, packaging, appliance builder,
tools) are taken over and adapted — Stefan's own code, same license, no
shared runtime.

## 2. Data flow without root

Adding a domain, mailbox, alias or forwarder **only writes PostgreSQL**:

- Postfix `pgsql:` maps and Dovecot `sql` passdb/userdb read **views**
  (`mta_domains`, `mta_mailboxes`, `mta_aliases`, `mta_sender_logins`,
  `mda_users`) with separate read-only roles `emailzit_mta` / `emailzit_mda`
  (peer authentication on the local socket). The views already hide
  suspended customers, domains and mailboxes, so suspension is one UPDATE.
- Rspamd settings (per customer/domain/mailbox spam scores, greylisting,
  white/blacklists) are **maps fetched by Rspamd from emailzit-server over
  localhost HTTP**; no config file is written for a customer change.
- Sieve scripts (auto-reply, filters) are stored in the database and
  read by Dovecot's Sieve dict driver (verify with Dovecot 2.4) — no files written by
  the panel.

Customer input therefore never reaches a config file. The few generated
files (main.cf, dovecot.conf, rspamd local.d) are written only by the helper
from fixed templates with server-wide settings, validated before reload.

### Root helper allow-list (first version)
`customer.create|delete` (mail directory owned by the customer's UID),
`dkim.write|delete` (key file 0640 root:_rspamd), `tls.install` (certificate
per mail host name), `mta.apply` (server-wide settings → templates →
`postfix check` / `doveconf` / `rspamadm configtest` → reload, rollback on
error), `queue.action` (hold/release/delete by queue ID), `ban.add|remove`
(nftables set), `update`, `timezone`, `network`. Requests go over a root-only
Unix socket with peer-credential check (`SO_PEERCRED` = emailzit) instead of
PassZit's request.json + path unit, because mail needs many small calls;
arguments are typed and validated again in the helper (domain names, UUIDs,
queue IDs — never free text into a shell or file).

## 3. Isolation between customers

1. **Own system UID per customer for mail** (UID 2 000 000 + the customer's number; never the
   same UID as the customer's web account in HostZit, so a hacked website
   cannot read the customer's mail). Mail in `/var/vmail/<customer-uuid>/`,
   mode 0700; Dovecot runs IMAP/POP3/LMTP processes with that UID, so even a
   bug in one IMAP process cannot open another customer's files.
2. **Sending as someone else is impossible:** `smtpd_sender_login_maps` +
   `reject_sender_login_mismatch` — a login may send only from its own
   address and aliases explicitly allowed for it; policyd checks it again
   (also for the header From via Rspamd).
3. **The panel enforces ownership in one place:** every customer-panel and
   API query goes through a store layer that takes the customer ID from the
   session/token, never from the request; tests try every endpoint with
   another customer's IDs (isolation test suite, also on real VMs).
4. Domains are verified before mail for them is accepted when the server is
   shared: the TXT token has to be in the PUBLIC DNS. With HostZit the
   record is written into the zone as well, so the domain verifies itself
   in seconds — but a zone inside HostZit is never the proof by itself (any
   hosting account can create one for a name that is not theirs) — no
   "claiming" a domain another customer will use.
5. Secrets (DKIM private keys, app/API tokens, IMAP import passwords) are
   encrypted at rest with the server key (like PassZit `secret.key`); mailbox
   passwords are argon2id (Dovecot `ARGON2ID` scheme, verify in the lab).
6. **"Sign in with HostZit" reaches customers only** (0.18, with HostZit
   0.15): its own start (`/login/hostzit`), callback
   (`/login/hostzit/callback`) and Lax state cookie (state, nonce, PKCE
   verifier, link), separate from the staff company sign-in (`oidc.go`,
   `StaffByUsername`), which this flow never touches. The partner is the
   HostZit of a paired link: the details (client id = the link's id over
   there, authorization address, the one redirect address, the public keys)
   come from `GET /api/v1/link/emailzit/signin` with the link's `hzt_`
   token, and the code is exchanged with the same token over the link's
   checked TLS channel. The answer is an ES256 assertion (`typ
   hostzit-signin+jwt`, ≤ 5 min, issuer, audience and `link` = the link,
   this sign-in's nonce). The customer is found by the shared customer UUID
   only — never by an e-mail address, which may be a staff username — and
   must be served by the link (`LinkServes`) and active; the panel login
   follows the one-click rules (`customerPanelLogin`: a login staff switched
   off stays off, a missing one is made and audited). The session is a
   one-click session (`via=sso`) and lands through the bounce page. Failed
   returns have their own small limit and never feed the address block.
   Links typed in by hand get no button (pair again). Code in
   `internal/web/hostzitsignin.go`.
7. **Dedicated mode:** install flag/setting for one customer — the same
   software, the customer panel becomes the main view, no cross-customer
   features shown.

## 4. Anti-abuse (a compromised mailbox must not ruin the server IP)

- **Outgoing limits** per mailbox, per customer and per server: messages
  and recipients per hour/day, recipients per message — per mailbox from
  the mailbox's own plan (a package is the plan of one mailbox, and a
  customer may hold several at once), per customer from the customer's
  base package, overridable per mailbox. Over the limit: `DEFER` (not
  lost), notification to the customer and admin.
- **Automatic detection:** sudden spike against the mailbox's normal volume,
  many unknown/bouncing recipients, sending from a new country/IP shortly
  after sign-in from elsewhere, many failed logins followed by success,
  outgoing spam score from Rspamd. Action (configurable): hold the mailbox's
  queue + block sending + force password change + notify; admin releases.
- **Brute-force:** Dovecot auth policy → policyd counts failures per IP and
  per account (IMAP, POP3, SMTP AUTH share it), slows down then bans in an
  nftables set via the helper; panel logins like the other products
  (rate limits, lockouts, `--unblock-ip`).
- **App passwords** for mail clients; customer can require them (then the
  main password works only in webmail/panel with 2FA). Leaked app password =
  revoke one device.
- Websites on the same server (HostZit) send through EmailZit with limits
  per hosting account (to agree, see INTEGRATION).
- Websites of a HostZit on ANOTHER server send over SMTP to EmailZit's own
  submission server (port 2587, STARTTLS, the relay login the pairing
  handed over): the login only from the addresses of its own link, mail
  domains of this server only when that HostZit hosts the domain as well
  (or an administrator assigned the customer to the link), other domains
  only once the PUBLIC DNS of the domain shows the `_emailzit` record that
  HostZit was asked to publish (*Settings → HostZit* lists those domains
  with their record, so a domain whose DNS is not on HostZit can be given
  it by hand), From must use the sender domain.
- Blacklist checks of the server IPs (and later WatchZit alerts).

## 5. Deliverability and DNS

DKIM per domain (2048-bit RSA by default, Ed25519 added as second
signature), rotation with two selectors (publish new → wait → switch →
remove old). SPF, DMARC (start `p=none` with reports to an EmailZit address,
then advise stricter), MTA-STS (policy served by EmailZit), TLS-RPT,
autoconfig/autodiscover + SRV records (RFC 6186/8314).
- **With HostZit:** records are written into HostZit's DNS automatically
  through its API (interface in INTEGRATION.md).
- **On its own:** "Email deliverability" page shows the records to set at
  the customer's DNS provider and checks them (DNS lookups with own
  resolver, status per record, like cPanel but with DKIM/MTA-STS/TLS-RPT).
- Certificates (*Settings → Certificate*, used by Postfix, Dovecot and the
  public port 443): pasted, or since 0.14 our own ACME client
  (`internal/acmecert`, golang.org/x/crypto/acme, Let's Encrypt by default,
  staging or another directory selectable). One certificate with the mail
  host and `autoconfig.`, `autodiscover.`, `mta-sts.` of every verified
  domain (names that do not resolve to this server are left out with the
  reason; cap 100). HTTP-01 answered from memory by the panel: on port 80
  directly, or through HostZit's nginx (EmailZit's drop-in proxies
  `/.well-known/acme-challenge/` for its names to the panel). The panel runs
  the protocol unprivileged; the root helper installs the result through the
  existing `cert` action. Renewal 30 days before the end, back-off 1 h … 24 h,
  the account key sealed in the settings (comes back with the panel backup).
  Still open: DNS-01 through HostZit (wildcards, names not pointing here yet),
  per-domain certificates with SNI.
- DMARC aggregate reports received and shown per domain (later).

## 6. Webmail (built: our own, since 0.6)

Stefan chose our own webmail over Roundcube or SnappyMail ("da ne koristimo
nista tudje"), so there is no PHP on the machine at all.

- Part of `emailzit-server` (`internal/webmail`), written in Go. It talks
  IMAP to Dovecot and SMTP to Postfix over the loopback (127.0.0.1:143 and
  127.0.0.1:465) with short-lived webmail tokens; `mda_logins` accepts
  `kind='webmail'` only from 127.0.0.1/::1.
- A mailbox user signs in at `/mail` with the web password and the second
  factor, never with an app password: mail programs use app passwords only.
- No extra service, no extra database, no PHP-FPM pool; it is updated with
  the server itself.

## 7. How it compares to cPanel/WHM mail

| cPanel / WHM | EmailZit |
|---|---|
| Email Accounts, quotas, Email Disk Usage | yes; quota per mailbox and per customer, usage graphs |
| Forwarders, Default Address (catch-all), Email Routing | yes; catch-all off by default (reject), local/remote/backup MX |
| Autoresponders, Email Filters, Global Email Filters | yes, Sieve (users and customer-wide), ManageSieve |
| Spam Filters (SpamAssassin), Greylisting | Rspamd (faster, better), per customer and per user, quarantine later |
| Email Deliverability, Manage DKIM | yes + DKIM rotation, MTA-STS, TLS-RPT, DMARC reports, auto DNS with HostZit |
| Track Delivery, Mail Delivery Reports, Mail Queue Manager | yes (delivery log per customer, queue for admin) |
| Max hourly emails per domain, View Relayers/Sent Summary | finer limits (mailbox/customer/server) + automatic abuse detection and hold |
| Configure Mail Client | autoconfig/autodiscover, Apple profile, QR for phones |
| Address Importer | CSV import of mailboxes/forwarders; IMAP migration from any server; cPanel account import |
| Webmail | our own webmail in the server, signed in from the panel or at /mail |
| Calendars and Contacts, Mailing Lists | later (to decide) |
| BoxTrapper, GPG Encryption | no (BoxTrapper causes backscatter) |
| Resellers | no (Stefan's decision) |
| — | 2FA everywhere, app passwords, per-customer UID, hash-chained audit, signed updates, 14 languages, REST API for billing, appliance images |

## 8. Version order (proposal)

- **0.1 Core mail:** server skeleton (auth, 2FA, roles, audit, sessions,
  i18n, theme); packages, customers, domains, mailboxes, aliases,
  forwarders, catch-all; PostgreSQL views; helper; installer that sets up
  Postfix + Dovecot on Debian 13; IMAP/SMTP with TLS; open-relay and
  spoofing tests; lab servers on ESXi + Mailpit.
- **0.2 Filtering and sending safely:** Rspamd (+ optional ClamAV), DKIM +
  deliverability page with DNS check, policyd (sender check, outgoing
  limits, brute-force bans).
- **0.3 Customer and user panels complete:** auto-reply, filters, spam
  settings, app passwords, webmail with panel sign-in,
  autoconfig/autodiscover.
- **0.4 Billing API:** tokens, create/suspend/unsuspend/terminate, change
  package, usage, SSO links; notifications.
- **0.5 Operations:** queue view, delivery log/tracking, abuse detection
  with hold, ACME certificates, MTA-STS/TLS-RPT, blacklist checks, DMARC
  reports.
- **0.6 Release tooling:** Debian packages, install.sh, signed self-update
  with channels, appliance ISO/OVA/qcow2/VHDX, console backup; IMAP
  migration and cPanel import.
- **0.7 Together:** HostZit one sign-in + automatic DNS + product switcher,
  BackupZit mailbox backup, WatchZit monitoring, LDAP/SSO for admins,
  four-eyes approval.
- **0.8 Protection:** local resolver (Unbound), DANE and MTA-STS for
  outgoing mail, postscreen, risky attachments, phishing marks,
  Sanesecurity signatures, outgoing spam block, notices for
  administrators, own outgoing address per customer.
- Next: server migration in one step (after the VPS test).
- Later: quarantine with release, shared mailboxes, mailing lists,
  CalDAV/CardDAV, own webmail.

## 9. Tests

Unit tests, go vet, staticcheck, govulncheck, gosec; CI (`ci.yml`,
`security.yml`) on `main` and `develop`. Real tests in the lab: two Debian 13
VMs on ESXi (`ez-mail1` 2 GB, `ez-mail2` 1–2 GB as a second mail server /
attacker), test zones `*.emailzit.test` with own DNS, Mailpit on bz-storage
as sink; never mail to the internet. Open-relay tests (own Go tool + swaks),
spoofing (MAIL FROM / header From / other customer's domain), isolation
suite (every panel/API endpoint with another customer's IDs, IMAP with
another UID), brute-force, limits; Thunderbird and Outlook on bz-win11;
Semgrep, Trivy, Gitleaks, OpenVAS and ZAP from CT 270.
