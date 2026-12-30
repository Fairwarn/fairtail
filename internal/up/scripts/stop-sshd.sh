systemctl stop ssh.service || ! systemctl is-active --quiet ssh.service

# KillMode=process can leave the old listener alongside live sessions.
# OpenSSH rewrites its title to "sshd: /usr/sbin/sshd -D [listener] ...".
procs=/sys/fs/cgroup/system.slice/ssh.service/cgroup.procs
is_listener() {
    [ -r "$procs" ] && grep -qx "$1" "$procs" &&
        tr '\000' ' ' <"/proc/$1/cmdline" |
        grep -Eq '^(sshd: )?/usr/sbin/sshd +([^ ]+ +)*-D( |$)'
}
listeners=
if [ -r "$procs" ]; then
    for pid in $(cat "$procs"); do
        if is_listener "$pid"; then
            kill -TERM "$pid" || continue
            listeners="$listeners $pid"
        fi
    done
fi
for attempt in 1 2 3; do
    pending=
    for pid in $listeners; do
        if is_listener "$pid"; then pending="$pending $pid"; fi
    done
    listeners=$pending
    [ -n "$listeners" ] || break
    sleep 1
done
for pid in $listeners; do
    if is_listener "$pid"; then kill -KILL "$pid" || :; fi
done
[ -d /run/sshd ] || install -d -m 0755 -o root -g root /run/sshd
