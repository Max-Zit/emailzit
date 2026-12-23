# EmailZit: written by the root helper.
#
# A UNIX SOCKET, and no secure_ip. It used to listen on 127.0.0.1:11334
# with secure_ip = 127.0.0.1, which gives EVERY local process the
# controller's full rights with no password: reading /history - the
# sender, the recipients, the subject and the address of every message
# the server has handled - teaching spam and ham, changing actions and
# saving maps. On a server that also runs HostZit that means every
# hosting customer (confirmed by the HostZit routine on 2026-12-23).
#
# Nothing in EmailZit uses the controller, so it is not reachable over
# the network at all; a person who needs it can reach the socket as root.
bind_socket = "{{.RspamdControllerSocket}} mode=0600 owner=_rspamd";
