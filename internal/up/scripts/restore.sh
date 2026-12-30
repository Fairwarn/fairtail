#!/bin/sh
# Keep restoring SSH even if an independent firewall operation fails.
cd /run/fairtail-rollback || exit 1
exec 9<.
flock 9 || exit 1
test -f restore.sh || exit 0
touch restoring
status=0
restore_file() {
    if [ -e "${1##*/}" ] || [ -L "${1##*/}" ]; then
        cp -aT -- "${1##*/}" "$1.restore" && mv -fT -- "$1.restore" "$1"
    else
        rm -f -- "$1"
    fi
}
restore_enabled() {
    if grep -qx UnitFileState=enabled "$1"; then
        systemctl enable "$1"
    elif grep -qx UnitFileState=disabled "$1"; then
        systemctl disable "$1"
    fi
}
restore_file /etc/nftables.d/00-fairtail-readme.nft || status=1
restore_file /etc/nftables.conf || status=1
restore_file /etc/ssh/sshd_config.d/00-fairtail.conf || status=1
restore_file /etc/systemd/system/ssh.service.d/wait-for-tailscale.conf || status=1
# The transaction removes inet fairtail and recreates it only if it existed.
# Preserve the snapshots on error so the operator can retry.
/usr/sbin/nft -f rules.nft || status=1
systemctl daemon-reload || status=1
restore_enabled nftables.service || status=1
if ! grep -qx LoadState=not-found ssh.socket; then
    systemctl stop ssh.socket || status=1
fi
(
    set -e
# STOP_SSHD
)
if [ "$?" -ne 0 ]; then status=1; fi
restore_enabled ssh.service || status=1
restore_enabled ssh.socket || status=1
if grep -qx ActiveState=active ssh.socket; then
    systemctl start ssh.socket || status=1
fi
if grep -qx ActiveState=active ssh.service || ! systemctl is-active --quiet ssh.socket; then
    systemctl start ssh.service || status=1
fi
if [ "$status" = 0 ]; then
    rm -rf /run/fairtail-rollback
fi
exit "$status"
