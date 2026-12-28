#!/bin/sh
set -eu

keyfile=/run/fairtail.auth
stage=/run/fairtail-cloud-init
installed=
sshdfile=/etc/ssh/sshd_config.d/00-fairtail.conf
ready=no
recover_ssh=no
cleanup() {
    set +e
    if [ ! -L "$keyfile" ] && [ -f "$keyfile" ]; then shred -u "$keyfile" || rm -f "$keyfile"; fi
    if [ "$ready" = no ]; then
        for path in $installed; do
            if [ -f "$stage/backup$path" ]; then
                cp -p "$stage/backup$path" "$path"
            else
                rm -f "$path"
            fi
        done
        if [ "$recover_ssh" = yes ]; then
            systemctl daemon-reload
            systemctl restart ssh.service
        fi
    fi
    rm -rf "$stage"
    rm -f /usr/local/sbin/fairtail-cloud-init.sh
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM
if [ ! -e "$keyfile" ] && [ -s "$sshdfile" ]; then exit 0; fi
if [ -L "$keyfile" ] || [ ! -s "$keyfile" ] ||
   [ "$(stat -c %u:%g:%a "$keyfile")" != 0:0:600 ] ||
   grep -q REPLACE_WITH_TAILSCALE_AUTH_KEY "$keyfile"; then
    echo 'Supply a single-use Tailscale key in /run/fairtail.auth (root:root 0600)' >&2
    exit 1
fi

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

# Check the actual login before restricting SSH to this account.
account=$(getent passwd '{{.User}}') || exit 1
IFS=: read -r name password uid gid gecos home shell <<EOF_ACCOUNT
$account
EOF_ACCOUNT
[ "$name" = '{{.User}}' ] && [ "$uid" -ge 1000 ] && [ "$uid" -le 65533 ] || exit 1
case "$shell" in
    */false|*/nologin) exit 1 ;;
    /*) [ -f "$shell" ] && [ -x "$shell" ] || exit 1 ;;
    *) exit 1 ;;
esac
awk -v key='{{.Key}}' '$1 " " $2 == key { found=1 } END { exit !found }' "$home/.ssh/authorized_keys"

mkdir -p /run/sshd "$stage/ssh"
cat >"$stage/ssh/config" <<EOF_SSH
{{.SSH}}EOF_SSH
activate() {
    if [ -f "$2" ]; then
        mkdir -p "$stage/backup${2%/*}"
        cp -p "$2" "$stage/backup$2"
    fi
    installed="$2 $installed"
    install -D -m 0644 "$1" "$2"
}
{{range .Paths}}activate "/run/fairtail-cloud-init{{.}}" "{{.}}"
{{end}}activate "$stage/ssh/config" "$sshdfile"
sshd -t
nft -c -f /etc/nftables.conf
sysctl -p /etc/sysctl.d/99-fairtail.conf
if systemctl is-active --quiet systemd-resolved; then systemctl restart systemd-resolved; fi
systemctl enable unattended-upgrades.service
systemctl daemon-reload
systemctl enable ssh.service
recover_ssh=yes
if systemctl is-active --quiet ssh.socket || systemctl is-enabled --quiet ssh.socket; then
    systemctl disable --now ssh.socket
fi
systemctl restart ssh.service
nft -f /etc/nftables.conf
systemctl enable nftables.service
ready=yes
