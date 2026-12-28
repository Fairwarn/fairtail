# DPkg::Lock::Timeout does not cover the package lists lock.
apt_update() {
    deadline=$(( $(date +%s) + 60 ))
    while :; do
        if output=$(LC_ALL=C apt-get -o DPkg::Lock::Timeout=60 update 2>&1); then
            printf '%s\n' "$output"
            return 0
        else
            status=$?
        fi
        printf '%s\n' "$output" >&2
        case "$output" in
            *"Could not get lock /var/lib/apt/lists/lock"*) ;;
            *) return "$status" ;;
        esac
        [ "$(date +%s)" -lt "$deadline" ] || return "$status"
        sleep 1
    done
}
