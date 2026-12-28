umask 077
cd "$HOME"
test ! -L .ssh
mkdir -p .ssh
chmod 0700 .ssh
cd .ssh
test ! -L authorized_keys
touch authorized_keys
chmod 0600 authorized_keys
# Ignore comments when comparing keys and preserve any existing options.
blob=${1#* }
if awk -v blob="$blob" '
    /^[[:space:]]*#/ { next }
    { for (i=2; i<=NF; i++) if ($i == blob) found=1 }
    END { exit !found }
' authorized_keys; then
    exit 0
fi
if test -s authorized_keys; then printf '\n' >>authorized_keys; fi
printf '%s\n' "$1" >>authorized_keys
