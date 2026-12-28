set --
for pkg in sudo unattended-upgrades nftables; do
    if [ "$(dpkg-query -W -f='${Status}' "$pkg" 2>/dev/null)" != "install ok installed" ]; then
        set -- "$@" "$pkg"
    fi
done
if [ "$#" -gt 0 ]; then
    apt-get -o DPkg::Lock::Timeout=60 update
    DEBIAN_FRONTEND=noninteractive apt-get -o DPkg::Lock::Timeout=60 install -y --no-install-recommends "$@"
fi
