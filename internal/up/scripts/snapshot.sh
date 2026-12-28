umask 077
mkdir -m 0700 /run/fairtail-rollback
cd /run/fairtail-rollback
trap 'rm -rf /run/fairtail-rollback' EXIT
for file in /etc/nftables.conf /etc/ssh/sshd_config.d/00-fairtail.conf /etc/systemd/system/ssh.service.d/wait-for-tailscale.conf; do
    if [ -e "$file" ] || [ -L "$file" ]; then
        cp -a -- "$file" .
    fi
done
# Check that the complete ruleset can be restored in one nft transaction.
/usr/sbin/nft list ruleset >previous.nft
if [ -s previous.nft ]; then
    echo 'flush ruleset' >rules.nft
    cat previous.nft >>rules.nft
else
    # If there was no ruleset, leave unrelated tables created since then alone.
    printf 'table inet fairtail\ndelete table inet fairtail\n' >rules.nft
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
