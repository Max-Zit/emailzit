<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="brand/emailzit-logo-on-dark.svg">
    <img src="brand/emailzit-logo-on-light.svg" alt="EmailZit" height="64">
  </picture>
</p>

# EmailZit

[![Latest release](https://img.shields.io/github/v/release/Max-Zit/emailzit?label=release)](https://github.com/Max-Zit/emailzit/releases/latest)
[![License: AGPL v3](https://img.shields.io/badge/license-AGPLv3-blue)](LICENSE)
[![CI](https://github.com/Max-Zit/emailzit/actions/workflows/ci.yml/badge.svg)](https://github.com/Max-Zit/emailzit/actions/workflows/ci.yml)
[![Security scan](https://github.com/Max-Zit/emailzit/actions/workflows/security.yml/badge.svg)](https://github.com/Max-Zit/emailzit/actions/workflows/security.yml)
[![OpenSSF Best Practices](https://www.bestpractices.dev/projects/18237/badge)](https://www.bestpractices.dev/projects/18237)

**Free, open-source, self-hosted mail hosting** — mailboxes for many domains and customers with a modern admin panel, a panel for every customer and webmail; on its own or together with [HostZit](https://github.com/Max-Zit/hostzit).

> **Status:** under active development; releases with VM images are on [Releases](https://github.com/Max-Zit/emailzit/releases). Tested in our lab with Outlook, Thunderbird, phones and HostZit; tell us how it works for you in [Discussions](https://github.com/Max-Zit/emailzit/discussions) or [Issues](https://github.com/Max-Zit/emailzit/issues).

## Features

- **Sold per mailbox:** a package is the plan of one mailbox (its size and what it may send), and a customer can hold several plans at the same time — three Mail 10, two Mail 100 and one Mail 25 if that is what was ordered.
- **Two panels and webmail:** the server administrator manages packages, customers, domains, limits and the server; every customer manages their own mailboxes, aliases, forwarders and spam settings; a new mailbox can be set up with a one-time link so the person chooses their own password and nobody has to pass one on; every mail user has webmail (with contacts and a signature), password and app passwords, auto-reply and filters. Staff can set a mailbox's auto-reply too, which is what a mailbox that has been switched off needs: the person has left and their address should say so. A folder of a mailbox can be opened for other mailboxes of the same customer — the shared info@ that several people answer, without a password they all know.
- **Proven mail software underneath:** Postfix, Dovecot (IMAP/POP3, quotas, Sieve filters) and Rspamd (spam filtering, greylisting, optional ClamAV virus scan), configured and kept up to date by EmailZit.
- **Spam, virus and phishing protection:** spam levels and allowed/blocked senders per customer and per mailbox; postscreen and DNS block lists on port 25 (through a local Unbound resolver); risky attachments (programs, scripts, macro documents, also inside archives) refused; forged senders refused (mail that fails the sender domain's own DMARC policy); phishing warnings in the subject; optional ClamAV with Sanesecurity's signatures (GPG-checked); outgoing spam refused, and a mailbox that keeps sending it is blocked automatically.
- **Deliverability done right:** DKIM, SPF, DMARC (with the receivers' reports shown per domain), MTA-STS and TLS reporting set up automatically; a host name and PTR check for IPv4 and IPv6; a blacklist check of the server's addresses; sending over IPv4 only when IPv6 is not set up for mail; DANE and MTA-STS for outgoing mail; own outbound IP addresses per customer; outgoing limits per mailbox, customer and website, so one compromised account cannot ruin the server's reputation; a weekly report and block-list notices for the administrators; queue and delivery log; an optional smart host. **Delivery routes** send the mail of a single recipient domain another way — over a relay the receiver accepts, or straight to the domain past the smart host — for the case a provider blocks the whole address range of your hoster, which nothing on the server can mend. The **Deliverability** page groups the outgoing mail by receiver with the last answer each gave, and a receiver that refuses everything is reported by itself. Notices also go to a **webhook and Telegram**, because a mail server that cannot send mail cannot report it by mail.
- **Easy setup for users:** Autodiscover and autoconfig for Outlook, Thunderbird, iOS and Android (also on ports 443/80 when no web server runs); mail programs use app passwords only, the web always asks for a second factor; quota warnings in the Inbox.
- **Moving in:** import from other IMAP servers, from cPanel account backups and from another EmailZit server; export per customer.
- **Server from the panel:** a notice when a new version is available (administrators only, hidden for five days with the ×), operating system updates, reboot and SSH port; the server's certificate from Let's Encrypt by itself (renewed automatically; with HostZit on the same server too) or uploaded; encrypted backups of the panel, also to SFTP, and the mail of every customer along with them if you want it there (sealed). A single folder, or a whole mailbox, is brought back out of one of those nightly copies from the mailbox page - by the people who look after the server, not by a customer login - into a NEW folder "Restored <date>" - nothing there is replaced, moved or deleted, the quota is checked first, and the owner of the mailbox is told as well as the administrators; the whole customer still goes back through the import. Old mail in Junk and Trash is deleted every night after as many days as you set, with Dovecot's own tool, because mail programs empty those folders only for the mailboxes that are opened.
- **Security:** isolation between customers, brute-force protection, two-factor sign-in with several authenticator apps and security keys or passkeys per account, company sign-in (OIDC) for staff, four-eyes approval for risky changes, hash-chained audit log, signed updates read at most every six hours (a restart does not add a read); the Spamhaus lists free, with a paid subscription key or switched off, as their terms ask; TLS for mail programs offers post-quantum key exchange first and signs with SHA-2 only.
- **Works with the other MaxZit products:** [HostZit](https://github.com/Max-Zit/hostzit) is linked with one pairing code — several HostZit servers at once if you have them, each serving all customers or only the ones you choose for it when the code is made, and its customers can sign in to their mail panel with their HostZit account ("Sign in with HostZit") — writes the DNS records and sends the websites' mail through EmailZit (also when HostZit runs on another server, where every link has its own login and may only send with domains the public DNS proves); a status API (`GET /api/v1/server/status`) that [WatchZit](https://github.com/Max-Zit/watchzit) can watch with a JSON/HTTP check; REST API for billing systems.
- **Self-hosted:** Debian 13 package or appliance image (ISO, OVA, qcow2, VHDX), 14 languages, user guide in all 14 languages.

## Install

On a fresh **Debian 13** server with a public address (ports 25, 465, 587, 993, 995 and 8444 open):

```sh
curl -fsSLO https://github.com/Max-Zit/emailzit/releases/latest/download/install.sh
sudo sh install.sh --hostname mail.example.com
```

Or download the **appliance image** from the [newest release](https://github.com/Max-Zit/emailzit/releases/latest) (Proxmox: qcow2, VMware: OVA, Hyper-V: VHDX, or the installer ISO). The console of the appliance shows the panel's address and a setup token.

Open `https://<server>:8444`, create the first administrator and set the server's host name; the panel then shows every DNS record a domain needs. The host name must point at the server and the server's address back at the host name (PTR record at your provider).

After the installation only private networks may reach port 8444. On a server with a public address, sign in the first time through an SSH tunnel (`ssh -L 8444:127.0.0.1:8444 root@<server>`, then `https://127.0.0.1:8444`) and add `0.0.0.0/0` and `::/0` under **Network and access**: customers and mail users (webmail) need the port too. Staff accounts stay protected by the second factor and the blocking after failed sign-ins.

Requirements: 2 vCPU, 2 GB RAM (4 GB with the virus scan), 20 GB disk plus the mail itself.

The appliance image is checked before every release with Trivy, Lynis, testssl.sh and Nuclei; see [SECURITY.md](SECURITY.md).

EmailZit is made by [MaxZit](https://maxzit.com), like [BackupZit](https://github.com/Max-Zit/backupzit), [RMMZit](https://github.com/Max-Zit/rmmzit), [WatchZit](https://github.com/Max-Zit/watchzit) and [PassZit](https://github.com/Max-Zit/passzit).

## License

GNU Affero General Public License v3.0 — see [LICENSE](LICENSE). Third-party components and their licenses: [THIRD_PARTY_LICENSES.md](THIRD_PARTY_LICENSES.md). Paid support is offered by MaxZit.
