#!/bin/sh
# EmailZit package: set up the database, users, certificate and services
# (setup.sh without apt: the package manager brought the dependencies).
set -e
sh /usr/share/emailzit/setup.sh --from-package
if command -v systemctl >/dev/null 2>&1; then
    systemctl enable --now emailzit-helper.path >/dev/null 2>&1 || true
    # the socket for mail from websites (0.7): systemd starts it only while
    # the server is stopped
    if ! systemctl is-active --quiet emailzit-submit.socket; then
        systemctl enable emailzit-submit.socket >/dev/null 2>&1 || true
        systemctl stop emailzit-server.service >/dev/null 2>&1 || true
        systemctl start emailzit-submit.socket >/dev/null 2>&1 || true
        systemctl start emailzit-server.service >/dev/null 2>&1 || true
    fi
    # an upgrade by hand (dpkg -i) runs the new version right away
    systemctl try-restart emailzit-mail-helper.service emailzit-server.service >/dev/null 2>&1 || true
fi
# The EmailZit appliance (not other servers): its own scripts and units are
# brought up to date with the package, so a machine that was installed from
# an older ISO gets the fixes too. Before this they came from the ISO alone.
if [ -f /etc/emailzit/appliance ] && [ -d /usr/share/emailzit/appliance ]; then
    a=/usr/share/emailzit/appliance
    install -m 0755 "$a/emailzit-appliance-boot" /usr/local/sbin/emailzit-appliance-boot
    install -m 0755 "$a/emailzit-setup" /usr/local/sbin/emailzit-setup
    install -m 0644 "$a/emailzit-appliance-boot.service" /etc/systemd/system/emailzit-appliance-boot.service
    install -m 0644 "$a/emailzit-admin-password.service" /etc/systemd/system/emailzit-admin-password.service
    install -m 0644 "$a/emailzit-admin-password.path" /etc/systemd/system/emailzit-admin-password.path
    install -m 0644 "$a/emailzit-menu.sh" /etc/profile.d/emailzit-menu.sh
    install -m 0440 "$a/sudoers-emailzit-setup" /etc/sudoers.d/emailzit-setup
    if [ -d /etc/ssh/sshd_config.d ]; then
        install -m 0644 "$a/sshd-emailzit.conf" /etc/ssh/sshd_config.d/50-emailzit.conf
        # Only reload a configuration that is sound: a broken sshd that
        # cannot start would lock the owner out of the machine.
        if command -v sshd >/dev/null 2>&1 && sshd -t 2>/dev/null; then
            systemctl --no-block reload ssh >/dev/null 2>&1 || true
        fi
    fi
    if command -v systemctl >/dev/null 2>&1; then
        systemctl daemon-reload >/dev/null 2>&1 || true
        systemctl enable emailzit-appliance-boot.service >/dev/null 2>&1 || true
        # The administrator's first password is random per appliance, and
        # SSH takes a password for it only after it was changed — also on
        # an appliance from before 0.16 whose administrator never signed
        # in: the password every guide named is replaced right away.
        systemctl enable emailzit-admin-password.service emailzit-admin-password.path >/dev/null 2>&1 || true
        if [ -d /run/systemd/system ]; then
            # --no-block: the unit is ordered before ssh and reloads it;
            # waiting for it here would deadlock the update.
            systemctl --no-block start emailzit-admin-password.service emailzit-admin-password.path >/dev/null 2>&1 || true
        fi
    fi
fi
