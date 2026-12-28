<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/brand/fairtail-banner-dark.svg">
    <source media="(prefers-color-scheme: light)" srcset="assets/brand/fairtail-banner-light.svg">
    <img src="assets/brand/fairtail-banner-light.svg" width="100%" alt="Fairtail. Zero-public-port, Tailscale-only VPS hardening from your laptop.">
  </picture>
</p>
<p align="center">
  <a href="LICENSE">MIT License</a> · Go 1.27.5+ · Zero Telemetry · <code>v0.1.0</code>
</p>

## Why Fairtail

One mistake while editing SSH or firewall rules by hand can lock you out of a fresh VPS.
Before closing public port 22, `fairtail up` opens a new SSH session over Tailscale from your laptop and arms a 75-second rollback.
If you lose the connection, the server restores its previous SSH and firewall settings on its own.

## Commands and quickstart

The current build includes five commands. The Debian 13 end-to-end checks for `v0.1.0` covered setup, reboot persistence, posture audit, and forced 75-second rollback.

| Command | Status | What it does |
| --- | --- | --- |
| `fairtail cloud-init` | Available now | Generate first-boot user-data for a fresh cloud image. |
| `fairtail plan` | Available now | Preview all six configuration files and the matching Tailscale policy. |
| `fairtail acl snippet` | Available now | Print just the policy snippet and its access test. |
| `fairtail up` | Available now | Set up the VPS and verify SSH access twice. |
| `fairtail check` | Available now | Audit the server over Tailscale without changing it. |

`plan` and `acl snippet` run offline. [Build Fairtail](#build-from-source), then try `./fairtail plan --user ops` for a personal device. Pass `--tag tag:web` to include an ACL snippet.
This preview allows SSH for `ops` and public traffic on TCP port 443.

```sh
./fairtail plan --user ops --pubkey ~/.ssh/id_ed25519.pub \
  --tag tag:web --admin group:ops --allow-public-tcp 443
```

The SSH section starts like this.

```text
--- /etc/ssh/sshd_config.d/00-fairtail.conf ---
PermitRootLogin no
PasswordAuthentication no
KbdInteractiveAuthentication no
AuthenticationMethods publickey
AllowUsers ops
```

Omit `--allow-public-tcp` to keep all public TCP ports closed. For more than one port, repeat the flag or pass `80,443`. Public port 22 is never allowed.

To preview a grant for tailnet admins, use `--test-src` to name a member who should have access.
Replace `ops@example.org` with an admin's email address.

```sh
./fairtail acl snippet --tag tag:web --admin autogroup:admin --test-src ops@example.org
```

```json
{
  "tagOwners": {
    "tag:web": ["autogroup:admin"]
  },
  "grants": [
    {"src": ["autogroup:admin"], "dst": ["tag:web"], "ip": ["tcp:22"]}
  ],
  "tests": [
    {"src": "ops@example.org", "accept": ["tag:web:22"]}
  ]
}
```

`plan` and `acl snippet` allow SSH port 22 by default. Pass the `--port` you intend to give `fairtail up` to preview the snippet for a host that listens elsewhere.

## Provision a new host with cloud-init

```sh
./fairtail cloud-init --user ops --tag tag:web --out user-data.yaml
```

Use the file as cloud-init user-data on a fresh Debian 12/13 or Ubuntu 24.04
image with deferred file writes. This works with Proxmox, Hetzner, DigitalOcean,
AWS or Terraform when the image has a way to fetch secrets before `runcmd`.
Check that your tailnet permits SSH to the chosen tag and port first.

Have a provider secret agent or an early boot hook write a single-use Tailscale
auth key to `/run/fairtail.auth` as root with mode `0600`. The placeholder
`REPLACE_WITH_TAILSCALE_AUTH_KEY` describes the expected file contents.
Keep the key out of user-data, which cloud-init caches on disk. If you use a
Terraform secret variable, deliver it through the secret agent.

The script removes the key after joining. If the key is missing or unchanged,
or the node fails to get a Tailscale IPv4 address, the script exits before
activating SSH or firewall changes. Keep console access available for recovery.
Unlike `fairtail up`, first boot has no second SSH connection to verify access.

## Reuse a host profile

Save these settings in `fairtail.toml`. Fairtail reads the file only when you pass `--config`.

```toml
user = "ops"
pubkey = "~/.ssh/id_ed25519.pub"
tag = "tag:web"
admin = "group:ops"
port = 22
allow_public_tcp = [80, 443] # public web traffic
identity = "~/.ssh/id_ed25519"
known_hosts = "~/.ssh/known_hosts"
auth_key_env = "FAIRTAIL_TS_AUTHKEY"
```

```sh
./fairtail plan --config fairtail.toml --out-dir ./review
./fairtail up root@example.org --config fairtail.toml
./fairtail check ops@100.64.0.12 --config fairtail.toml
```

Explicit flags override the profile. Passing `--allow-public-tcp` replaces the whole list.
`check` uses the SSH port, public ports, identity and known hosts to audit the host.
Setting `known_hosts` requires a verified host key. For file-based login, use
`auth_key_file = "~/private/join-key"` instead of `auth_key_env`. Keep the secret outside Git.
Profiles accept one assignment per line up to 64 KiB. Unknown keys, duplicate keys and inline `auth_key` fail.

`--out-dir` writes the six rendered files and, for tagged hosts, `acl-snippet.hujson`.
It prints each path and replaces matching regular files. Use a fresh directory to keep previous edits.
The preview uses `100.64.0.10` unless you supply `--tailscale-ip`. `up` renders its own files.

## Audit a host

Connect to a Tailscale address or name with a verified SSH host key in `~/.ssh/known_hosts`.
Use the same public TCP exceptions you passed to `plan`.

```sh
./fairtail check ops@100.64.0.12 --identity ~/.ssh/id_ed25519 --allow-public-tcp 443
```

The audit checks TCP and UDP listeners, SSH settings, the SSH startup drop-in, firewall policies, automatic updates and failed systemd units.
It checks that `ssh.service` is active and enabled with its startup drop-in. An active or enabled `ssh.socket` fails the audit, including on Ubuntu 24.04.
It also requires an enabled `nftables.service`, so the firewall rules return after a reboot.
The report lists verified UDP exceptions for Tailscale and DHCP. Public TCP exceptions never apply to UDP.
A local listener check cannot prove which ports are reachable from the internet.

For non-root logins, the audit uses `sudo -n` for socket and process ownership, `sshd -T`, `nft list ruleset` and protected configuration files. Pass `--no-sudo` to run all probes directly. A permission error fails the check.
Use `--known-hosts` for a different host key file, `--port` for a different SSH port and `--timeout` to change the 15-second limit for connecting and for each command.

Pass `--json` to print the report to stdout for scripts. The exit code is 0 when all five checks pass, 1 for drift or failed checks and 2 for usage, connection or output errors.

## How `fairtail up` stays lockout-safe

Start with a fresh supported host, root or passwordless sudo, and a working `nft list ruleset`. Disable conflicting firewall managers before running Fairtail. The new user gets passwordless sudo.
Review the policy with `plan` and make sure your tailnet permits SSH before joining. Without `--tag`, the VPS joins as a personal device with key expiry enabled by default.

On a terminal, run `./fairtail up root@203.0.113.10` with your VPS address. Review the summary, confirm the setup and open the printed Tailscale link to click **Connect**. The admin defaults to `ops`. Override it with `--user`. After both SSH proofs pass and rollback is disarmed, copy the printed SSH command or add the host block to `~/.ssh/config`.

For scripts, `--yes` or non-terminal input disables all prompts and requires a join key via `--auth-key-file` or `FAIRTAIL_TS_AUTHKEY`. Use `--auth-key-env NAME` to select another variable. Set up SSH key access and verify the host key in advance.

Without `--pubkey`, both commands check `<identity>.pub` if you passed `--identity`, then `~/.ssh/id_ed25519.pub` and `~/.ssh/id_rsa.pub`. On a terminal, `up` offers to create an unencrypted Ed25519 keypair if none is found. If `<identity>.pub` is missing, `up` keeps `--identity` for the initial login. For both SSH proofs it can use the matching key in your agent or the unencrypted private key beside the selected public key.

```sh
./fairtail up root@example.org --user ops --pubkey ~/.ssh/id_ed25519.pub \
  --identity ~/.ssh/id_ed25519 --tag tag:web --allow-public-tcp 443 \
  --auth-key-file ./join.key
```

Use a single-use auth key scoped to the tag for this example. `--auth-key-file` takes precedence over `FAIRTAIL_TS_AUTHKEY`. Never pass the key on the command line.

On a terminal, Fairtail asks before saving an unknown host key to `~/.ssh/known_hosts`. Verify the fingerprint independently. Pass `--known-hosts` (alias `--initial-host-key-file`) to require an existing entry in a specific file. If key authentication fails, only the initial connection can prompt once for a password. Both SSH proofs require the private key matching the installed public key.

Both Tailscale connections require that same verified host key, even when the new address is missing from the file. Pass `--tailscale-known-hosts` to verify the Tailscale address against a separate file instead. Keep console access available during VM testing.

Connections and commands default to two minutes each, with five minutes for each package installation step. Set `--timeout` to override these defaults. Browser login allows at least five minutes, even with a shorter command timeout. Set `--port` when SSH listens elsewhere; the printed connect command and policy snippet use it. The second SSH proof retries connection failures for up to five seconds. `--rollback` defaults to 75 seconds (minimum 15 seconds). The timer and snapshots live under `/run` and do not survive a reboot.
Exit codes are 0 for success, 1 for a failed bootstrap or proof and 2 for invalid inputs or an initial connection failure.

Fairtail uses OpenSSH over Tailscale. An existing SSH session can stay open even when new logins fail, so both tests start fresh from your laptop.

1. **Prepare the VPS.** Check the OS, systemd, privileges and inputs. Create a non-root sudo user, install your public key, set kernel options and enable security updates.
2. **Join Tailscale.** Sign in through the browser or use a single-use auth key. Scope it to the server's tag if you pass `--tag`. Delete the temporary key file after the join attempt. A separate three-minute timer handles cleanup if the laptop disconnects.
3. **Test SSH over Tailscale.** Sign in as the new user and run `id && sudo -n true`. If that fails, leave public SSH and the firewall untouched.
4. **Arm rollback.** Save the SSH configuration, `/etc/nftables.conf` and the `inet fairtail` table if present. Start a 75-second timer with `systemd-run` and confirm it's active.
5. **Restrict access.** Validate the proposed `sshd` and `nftables` settings, apply the firewall rules and reload SSH.
6. **Test SSH over Tailscale again.** Open a new session and run the full audit. Cancel the timer only if every check passes.

## What it configures

`fairtail plan` prints the same six files that `fairtail up` installs.

| File | Effect |
| --- | --- |
| `/etc/ssh/sshd_config.d/00-fairtail.conf` | Listens only on loopback and the Tailscale address. Allows only the chosen user with a public key. Disables root login and X11 forwarding. |
| `/etc/systemd/system/ssh.service.d/wait-for-tailscale.conf` | Waits for Tailscale to start and for `tailscale0` to get an IPv4 address before starting SSH. |
| `/etc/nftables.conf` | Drops forwarded traffic and blocks incoming traffic except loopback, Tailscale, established or related traffic, ICMP, link-local DHCPv6 replies and selected public TCP ports. Allows outbound traffic. |
| `/etc/systemd/resolved.conf.d/99-fairtail.conf` | Disables LLMNR (TCP/UDP 5355) and mDNS (UDP 5353). Restarts systemd-resolved if active. |
| `/etc/sysctl.d/99-fairtail.conf` | Enables SYN cookies and loose IPv4 reverse path filtering. Disables redirects and source routing. |
| `/etc/apt/apt.conf.d/50unattended-upgrades-fairtail` | Checks daily for security updates and installs them without automatic reboots. |

## Boundaries and roadmap

v0.1 targets Debian 12, Debian 13 and Ubuntu 24.04 with systemd and nftables.
Support for more Linux distributions is planned after v0.1.

### What Fairtail will not do

- Create or change cloud resources, or write to cloud APIs.
- Edit your live Tailscale ACL.
- Install Docker or applications.
- Offer a `--public-ssh` mode.
- Include a TUI or plugins.
- Collect or send telemetry.

## Build from source

From the repository root, use Go 1.27.5 or later.

```sh
go build -o fairtail ./cmd/fairtail
./fairtail --version
```

Run `./scripts/check` to check formatting, run `go vet`, test with the race detector and build the CLI. You'll need Bash and a C compiler.

## Security

Report vulnerabilities privately to [security@fairwarn.org](mailto:security@fairwarn.org).
See [SECURITY.md](SECURITY.md) for what to include and how to remove sensitive details.

## License

[MIT](LICENSE)
