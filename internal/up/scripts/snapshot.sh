umask 077
# Never overwrite snapshots left by another run.
mkdir -m 0700 /run/fairtail-rollback
cd /run/fairtail-rollback
trap 'rm -rf /run/fairtail-rollback' EXIT
for file in /etc/nftables.conf /etc/nftables.d/00-fairtail-readme.nft /etc/ssh/sshd_config.d/00-fairtail.conf /etc/systemd/system/ssh.service.d/wait-for-tailscale.conf; do
    if [ -e "$file" ] || [ -L "$file" ]; then
        cp -a -- "$file" .
    fi
done
# Rebuild only our table in a single transaction. Adding the table first
# makes the delete safe even if lockdown never reached the firewall.
tables=$(/usr/sbin/nft list tables)
printf 'table inet fairtail\ndelete table inet fairtail\n' >rules.nft
if printf '%s\n' "$tables" | grep -Fxq 'table inet fairtail'; then
    /usr/sbin/nft list table inet fairtail >>rules.nft
fi
/usr/sbin/nft -c -f rules.nft
for unit in ssh.service ssh.socket nftables.service; do
    systemctl show --property=ActiveState,UnitFileState,LoadState "$unit" >"$unit"
    if [ "$unit" = ssh.socket ] && grep -qx 'LoadState=not-found' "$unit"; then continue; fi
    grep -Eq '^UnitFileState=(enabled|disabled|masked)$' "$unit"
    grep -Eq '^ActiveState=(active|inactive)$' "$unit"
done
if grep -Eq '^(UnitFileState=enabled|ActiveState=active)$' ssh.socket; then
    echo socket
else
    echo service
fi
mkdir -m 0700 "$1"
trap - EXIT
