# Fairtail v0.1 specification and threat model

Fairtail runs on a laptop and configures a fresh VPS over SSH. By default,
only clients on the tailnet can connect to services remotely. An operator
can explicitly allow individual public TCP ports other than SSH.

This document describes the target behavior. The CLI currently supports
help, version, plan, up, check and ACL snippet output.

## Boundaries

- Limit v0.1 to Debian 12, Debian 13 and Ubuntu 24.04 with systemd.
- Use nftables only. UFW, firewalld and legacy iptables are out of scope.
- Leave cloud resources, DNS and live Tailscale policy alone. Print policy
  changes for review. Never send an administrative token to the server.
- Install only the packages needed for the baseline. Exclude application
  runtimes, containers, web servers and databases.
- Never offer public SSH as a final configuration. Exclude port knocking
  and fail2ban.
- Use plain flags and static templates embedded with `//go:embed`. No
  interactive UI, plugin language, telemetry or remote inference.
- Use the Go standard library and add `golang.org/x/crypto/ssh` for SSH
  support.

### Planned (post-v0.1)

Support additional Linux distributions with systemd and nftables.

## Threat model

Protect the operator's SSH access, private keys and Tailscale join key.
Treat public network traffic, remote host identities and command inputs
as untrusted. A bad firewall rule, broken SSH configuration or dropped
connection during setup can also lock the operator out.

Assume a trusted laptop, a fresh host, a verified SSH host key and an
operator who controls the tailnet policy. A compromised root account or
cloud console can change the system after setup. A local listener audit
cannot prove that an external network blocks traffic. Tailnet policy
determines which peers can reach the host over Tailscale.

### Input and transport rules

Validate inputs before making any remote change.

| Input | Rule |
| --- | --- |
| `--user` | Match `^[a-z_][a-z0-9_-]{0,31}$` and reject root |
| `--tag` | Optional for `up` and `plan`, required for `acl snippet`. When supplied, match `^tag:[a-z0-9][a-z0-9-]{0,62}$` |
| `--pubkey` | Parse the authorized key with `ssh.ParseAuthorizedKey` |
| `--allow-public-tcp` | Accept integers from 1 to 65535 and exclude SSH |
| `--port` | Accept integers from 1 to 65535 and exclude it from `--allow-public-tcp` |

Verify SSH host keys on each connection. Keep private keys on the laptop.
Use SFTP or stream file contents over standard input, optionally encoded
as base64. Never interpolate user input into remote shell commands.
Keep site-specific addresses and hostnames out of defaults and tests.

## Commands

### `fairtail plan`

Validate the inputs and print the exact rendered SSH, systemd, nftables,
sysctl, systemd-resolved and unattended-upgrades files along with the
HuJSON policy snippet.
Make no changes. Given the same inputs, the preview and installation must
use identical templates.

### `fairtail up <user@host>`

1. **Check prerequisites.** Connect as `root@<ip>` or a user with passwordless
   sudo, such as `ubuntu@<ip>`. Check `id -u` before making changes. UID 0
   needs no sudo. For other users, require `sudo -n true` and verify that
   `sudo -n id -u` returns 0. Run privileged commands and file writes with
   `sudo -n` in that case. Confirm the OS release, systemd and all input
   constraints before writing files. Stop if any systemd units have failed
   or a previous rollback needs attention.
2. **Prepare the host.** Create or reuse the non-root account named by
   `--user` (default `ops`), which may be the initial SSH user. Add it to
   the sudo group and install the SSH key. Set the SSH directory
   mode to `0700` and the authorized keys file to `0600`. Install the
   `99-fairtail.conf` sysctl settings. Enable unattended security updates
   without automatic reboots. Write `/etc/systemd/resolved.conf.d/99-fairtail.conf`
   to disable LLMNR (TCP/UDP 5355) and mDNS (UDP 5353). Restart
   `systemd-resolved.service` if active to close existing sockets.
3. **Join Tailscale.** Install the official package if absent. Read a
   single-use auth key from `--auth-key-file` or
   `FAIRTAIL_TS_AUTHKEY`. Scope it to the tag when using `--tag`. Stream it to a temporary file under `/run`
   with mode `0600`. Pass the file path to `tailscale up --auth-key=file:...`
   and delete the file immediately on success or failure. Never put the
   key in logs, command arguments or persistent server storage. Record the
   host's Tailscale IPv4 address.
4. **Prove access.** From the laptop, start a fresh SSH session as the
   configured user at the Tailscale address. Pin the host key verified on
   the initial connection for both Tailscale sessions unless the operator supplies
   `--tailscale-known-hosts`. Check identity and privileges with
   `id && sudo -n true`. If this fails, stop with public SSH and the
   firewall untouched.
5. **Arm rollback.** Save the SSH drop-ins and unit states, `/etc/nftables.conf`
   and the existing `inet fairtail` table in `/run/fairtail-rollback/`.
   Start `fairtail-rollback.timer` with `systemd-run --on-active=75s` and
   confirm it is active before proceeding. On expiry, run
   `/bin/sh /run/fairtail-rollback/restore.sh`. Restore the previous files
   and SSH state, remove newly added files, reload systemd and reload SSH.
   Restore only `inet fairtail`, deleting it if it was absent before setup.
   Leave Tailscale and all other nftables tables untouched.
6. **Restrict access.** Apply the configuration below. Run `sshd -t` and
   `nft -c -f` on the proposed configuration before changing live services.
   Apply the rules, enable `nftables.service` and reload SSH.
7. **Verify again.** Open another new SSH session from the laptop over
   Tailscale and run all the checks below. Only after every check passes,
   stop the timer and delete the rollback directory. On failure or
   disconnect, leave the timer and snapshots intact for automatic recovery.
   After disarming rollback, save the verified Tailscale IP host key in
   `~/.ssh/known_hosts` or the file specified by `--known-hosts`. Warn and
   leave the file unchanged if the address has a conflicting key.
8. **Print policy.** Show the HuJSON snippet for `--port` (22 by default) and its tests.

### Configuration applied in step 6

Write `/etc/ssh/sshd_config.d/00-fairtail.conf` with the validated user and
Tailscale address substituted into this template.

```text
PermitRootLogin no
PasswordAuthentication no
KbdInteractiveAuthentication no
AuthenticationMethods publickey
AllowUsers <user>
X11Forwarding no
MaxAuthTries 3
LoginGraceTime 30
ListenAddress 127.0.0.1
ListenAddress <tailscale-ip>
```

The loopback listener lets a local Cloudflare Tunnel connect without
additional SSH or firewall changes. Install
`/etc/systemd/system/ssh.service.d/wait-for-tailscale.conf` so SSH waits
for both `tailscaled.service` and an IPv4 address on `tailscale0` at boot.
On Ubuntu 24.04, `fairtail up` disables and stops `ssh.socket` and enables
and starts `ssh.service` with this drop-in while rollback is armed.
Rollback restores the previous SSH service and socket states.

In `nftables.conf`, create table `inet fairtail`. Drop input by default.
Allow loopback, established and related traffic, traffic on `tailscale0`,
link-local DHCPv6 replies to UDP port 546, ICMPv4, ICMPv6 and the requested
public TCP ports. Drop forwarded traffic and accept outbound traffic.

Include `/etc/nftables.d/*.nft` inside `table inet fairtail` after the base
chains. Put custom chains, sets or additional rules in separate files.
Fairtail manages only `00-fairtail-readme.nft` in that directory. Validate
the full configuration before atomically replacing the table. Rollback
restores the previous table and leaves custom files in place.

### `fairtail check <user@tailscale-host>`

Connect over SSH via Tailscale and perform a read-only audit.

- Inspect `ss -H -tulnp` for TCP and UDP listeners. Allow loopback, the
  host's `tailscale0` addresses and declared public TCP ports. Report two
  narrow UDP exceptions after verifying the socket owner and executable.
  Allow `tailscaled` on its WireGuard UDP port (41641 by default, configurable)
  and `dhclient`, `systemd-networkd` or `dhcpcd` on UDP 68 or 546. Reject
  unverified owners. `--allow-public-tcp` never applies to UDP.
- Inspect `sshd -T` globally, for root on loopback and for the login user
  at the Tailscale IPv4 address. Require a public key and disable root,
  password and keyboard-interactive login. Reject `Match` blocks in the
  main file, drop-ins and recursively included files. Reject non-empty
  `SSHD_OPTS` in `/etc/default/ssh`. Require a Tailscale IPv4 listener
  and allow only loopback and Tailscale addresses.
- Require an active, enabled `ssh.service`. The `ssh.socket` unit must be
  absent or inactive and persistently disabled or masked. Check the
  service drop-in for `After=tailscaled.service` and an `ExecStartPre`
  command that waits for `tailscale0`.
- Require an enabled `nftables.service` so the rules return after a reboot.
  Inspect `nft list ruleset` for active default-deny input and forward
  chains. Reject input accepts outside the baseline above, forwarded
  accepts, UFW tables or chains, enabled UFW configuration and active firewalld.
- Require the `unattended-upgrades` package, enabled and active timers
  (`apt-daily.timer` and `apt-daily-upgrade.timer`),
  positive APT periodic intervals for package list updates and unattended
  upgrades, and no failed units in `systemctl --failed`.

Print a human-readable summary or JSON with `--json`. Exit with `0` on
success, `1` for drift or failed checks and `2` for usage or connection errors.

### `fairtail acl snippet`

Render minimal HuJSON containing `tagOwners`, `grants` and `tests` for
`--tag` and `--admin`, allowing TCP port `--port` (22 by default). Tests
use the admin by default. For `--admin autogroup:admin`, supply a user
email or group with `--test-src`. Leave live policy unchanged.

## Delivery and verification

Use short-lived branches, signed commits and focused pull requests with
Conventional Commit titles. Squash into `main` and delete the branch.
Run `./scripts/check` for formatting, vet, race tests and the CLI build.

Implement the CLI skeleton first, then validation and rendering, SSH
transport, read-only checks and finally bootstrap with rollback. Before
tagging v0.1, review the security boundaries and test setup, reboot and
forced rollback on a fresh Debian 13 VM. Use a dedicated release pull
request. Copy its Added and Fixed sections into the annotated tag with
`git tag -a --cleanup=verbatim -F notes.md v0.1.0` to preserve Markdown headings.
Publish reproducible static binaries for Linux amd64 and
arm64, Windows amd64 and macOS arm64 with SHA-256 checksums.

## After v0.1

Once v0.1 is tagged and verified, v0.2 can add `fairtail cloud-init` to
emit the same baseline as `user-data.yaml`. A read-only
`fairtail acl check <policy.hujson>` using `github.com/tailscale/hujson`
will check tag ownership, operator access to TCP port 22 and overly broad
grants such as `*:*`.
