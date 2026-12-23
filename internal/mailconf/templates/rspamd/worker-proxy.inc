# EmailZit: written by the root helper. Postfix talks to Rspamd as a milter.
#
# A UNIX SOCKET, not 127.0.0.1:11332. On a server that also runs HostZit
# the hosting accounts share the loopback address (their cages have no
# network namespace of their own - confirmed by the HostZit routine on
# 2026-12-23), so a hacked website could hand Rspamd a message of its own
# claiming an authenticated user and get a valid DKIM signature for any
# domain on the server. The socket belongs to the postfix group and
# nobody else may open it.
milter = yes;
timeout = 120s;
# mode=0666 on the socket, 0750 on the DIRECTORY (owner _rspamd, group
# postfix, written by the root helper): Rspamd runs unprivileged and
# cannot give the socket away to another group, so the directory is the
# gate - only Postfix and Rspamd may walk into it, and nobody else ever
# reaches the socket inside.
bind_socket = "{{.RspamdMilterSocket}} mode=0666 owner=_rspamd";
upstream "local" {
  default = yes;
  self_scan = yes;
}
