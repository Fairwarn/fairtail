if [ "$(dpkg-query -W -f='${Status}' tailscale 2>/dev/null)" = "install ok installed" ]; then
    exit 0
fi
export DEBIAN_FRONTEND=noninteractive
if ! command -v curl >/dev/null || [ ! -s /etc/ssl/certs/ca-certificates.crt ]; then
    apt-get -o DPkg::Lock::Timeout=60 update
    apt-get -o DPkg::Lock::Timeout=60 install -y --no-install-recommends curl ca-certificates
fi

repo=https://pkgs.tailscale.com/stable/$1
key=/usr/share/keyrings/tailscale-archive-keyring.gpg
tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT
curl -fsS "$repo/$2.noarmor.gpg" -o "$tmp/key"
# Pin the binary keyring shared by bookworm, trixie and noble.
echo "3e03dacf222698c60b8e2f990b809ca1b3e104de127767864284e6c228f1fb39  $tmp/key" | sha256sum -c -
install -m 0644 "$tmp/key" "$key"
printf 'deb [signed-by=%s] %s %s main\n' "$key" "$repo" "$2" >"$tmp/repo"
install -m 0644 "$tmp/repo" /etc/apt/sources.list.d/tailscale.list
apt-get -o DPkg::Lock::Timeout=60 update
apt-get -o DPkg::Lock::Timeout=60 install -y --no-install-recommends tailscale
