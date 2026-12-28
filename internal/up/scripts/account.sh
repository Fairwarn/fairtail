user=$1
if ! id -u "$user" >/dev/null 2>&1; then
    useradd --create-home --shell /bin/bash "$user"
fi
uid=$(id -u "$user")
test "$uid" -ge 1000 && test "$uid" -lt 65534 || exit 1
usermod -aG sudo "$user"
