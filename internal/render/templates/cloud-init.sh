#!/bin/sh
set -eu

keyfile=/run/fairtail.auth
waitfile=/etc/systemd/system/ssh.service.d/wait-for-tailscale.conf
sshdfile=/etc/ssh/sshd_config.d/00-fairtail.conf
ready=no
recover_ssh=no
cleanup() {
    if [ ! -L "$keyfile" ] && [ -f "$keyfile" ]; then shred -u "$keyfile" || rm -f "$keyfile"; fi
    if [ "$ready" = no ]; then
        rm -f "$waitfile"
        if [ -z "$stage" ] || [ ! -f "$stage/nft" ]; then rm -f /etc/nftables.conf; fi
        if [ -n "$stage" ]; then rm -rf "$stage"; fi
        if [ "$ssh_written" = yes ]; then rm -f "$sshdfile"; fi
        if [ "$recover_ssh" = yes ]; then
            systemctl daemon-reload
            systemctl restart ssh.service
        fi
    fi
    rm -f /usr/local/sbin/fairtail-cloud-init.sh
}
stage=
ssh_written=no
trap cleanup EXIT
trap 'exit 1' HUP INT TERM
if [ -L "$keyfile" ] || [ ! -s "$keyfile" ] ||
   [ "$(stat -c %u:%g:%a "$keyfile")" != 0:0:600 ] ||
   grep -q REPLACE_WITH_TAILSCALE_AUTH_KEY "$keyfile"; then
    echo 'Supply a single-use Tailscale key in /run/fairtail.auth (root:root 0600)' >&2
    exit 1
fi

# Keep package hooks from activating the new policy during installation.
stage=$(mktemp -d /run/fairtail.XXXXXXXX)
mv "$waitfile" "$stage/wait"
mv /etc/nftables.conf "$stage/nft"

codename=$(sed -n 's/^VERSION_CODENAME=//p' /etc/os-release)
case "$codename" in
    bookworm|trixie) set -- debian "$codename" ;;
    noble) set -- ubuntu noble ;;
    *) echo 'Unsupported distribution' >&2; exit 1 ;;
esac
{{.APT}}
(
{{.Packages}})
(
{{.Tailscale}})
systemctl enable --now tailscaled.service
status=0
timeout 120 tailscale up --auth-key="file:$keyfile"{{if .Tag}} --advertise-tags={{.Tag}}{{end}} >/dev/null 2>&1 || status=$?
shred -u "$keyfile"
if [ "$status" -ne 0 ]; then echo 'Tailscale join failed' >&2; exit 1; fi

for attempt in $(seq 1 60); do
    ip=$(timeout 5 tailscale ip -4 2>/dev/null) || ip=
    if printf '%s\n' "$ip" | awk -F '[.]' '
        NR != 1 || NF != 4 || $1 != "100" || $2 < 64 || $2 > 127 { exit 1 }
        { for (i=1; i<=4; i++) if ($i !~ /^(0|[1-9][0-9]?[0-9]?)$/ || $i > 255) exit 1 }
    '; then break; fi
    if [ "$attempt" -eq 60 ]; then echo 'No Tailscale IPv4 address' >&2; exit 1; fi
    sleep 1
done

mv "$stage/nft" /etc/nftables.conf
mv "$stage/wait" "$waitfile"
rmdir "$stage"
mkdir -p /etc/ssh/sshd_config.d /run/sshd
ssh_written=yes
cat >"$sshdfile" <<EOF_SSH
{{.SSH}}EOF_SSH
sshd -t
nft -c -f /etc/nftables.conf
sysctl --system
if systemctl is-active --quiet systemd-resolved; then systemctl restart systemd-resolved; fi
systemctl enable unattended-upgrades.service
systemctl daemon-reload
systemctl enable ssh.service
recover_ssh=yes
if systemctl is-active --quiet ssh.socket || systemctl is-enabled --quiet ssh.socket; then
    systemctl disable --now ssh.socket
fi
systemctl restart ssh.service
ready=yes
nft -f /etc/nftables.conf
systemctl enable nftables.service
