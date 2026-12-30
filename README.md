<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/brand/fairtail-banner-dark.svg">
    <source media="(prefers-color-scheme: light)" srcset="assets/brand/fairtail-banner-light.svg">
    <img src="assets/brand/fairtail-banner-light.svg" width="100%" alt="Fairtail. Zero-public-port, Tailscale-only VPS hardening from your laptop.">
  </picture>
</p>
<p align="center">
  <a href="LICENSE">MIT License</a> · Go 1.27.5+ · Zero Telemetry · <code>v0.2.1</code>
</p>

Fairtail locks down a fresh Debian or Ubuntu VPS so only your Tailscale devices can reach it.
It verifies that SSH works over Tailscale before closing public access and automatically restores
your previous SSH and firewall settings after 75 seconds if the final connection check fails.

## What you need

- A fresh Debian 12, Debian 13, or Ubuntu 24.04 VPS with SSH access as
  `root` or a user who can run `sudo` without a password.
- A [Tailscale account](https://tailscale.com/) and a laptop signed in to it.
  The free personal plan works.

## Install

Download the binary for your laptop from [GitHub Releases](https://github.com/Fairwarn/fairtail/releases).
Put it somewhere on your PATH as `fairtail`.

Or install with Go 1.27.5 or later.

```sh
go install github.com/Fairwarn/fairtail/cmd/fairtail@v0.2.1
```

## Quickstart

### 1. Set up your VPS

Run this on your laptop. Replace `203.0.113.10` with your VPS's public IP address.

```sh
fairtail up root@203.0.113.10
```

If your VPS uses `ubuntu`, run `fairtail up ubuntu@203.0.113.10`.
Add `--user ubuntu` to keep that login instead of creating `ops`.

- Fairtail finds your SSH key or offers to create one. On first contact, it asks you
  to confirm the server fingerprint. Check it against your VPS provider's console.
- Fairtail prints a Tailscale link. Open it in your browser and click **Connect**
  to add the VPS to your network.
- Fairtail signs in over Tailscale as your admin user (`ops` by default).
  Only then does it close public SSH on port 22 and test the private connection again.

### 2. Connect over Tailscale

Copy the SSH command Fairtail prints when setup finishes.
In these examples, replace `100.x.y.z` with your VPS's Tailscale IP address.

```sh
ssh ops@100.x.y.z
```

### 3. Audit anytime

Run this from your laptop to check the server's settings without changing them.

```sh
fairtail check ops@100.x.y.z
```

If your SSH key isn't loaded in your SSH agent, add
`--identity ~/.ssh/id_ed25519` with the path to your private key.

## Commands

| Command | What it does |
| --- | --- |
| `fairtail up` | Sets up your VPS and verifies that you can sign in privately. |
| `fairtail check` | Reports which security checks pass or fail. |
| `fairtail plan` | Previews the files Fairtail would install on your VPS. |
| `fairtail cloud-init` | Generates setup instructions for your VPS to run on first boot. |
| `fairtail acl snippet` | Prints a Tailscale access rule and a test for it. |

## More control for advanced users

- Preview settings with `fairtail plan --user ops` or export the files with
  `fairtail plan --out-dir ./out --user ops`. Both look for your SSH public key
  automatically. Use `--pubkey` to specify its path.
- Save a reusable server profile in `fairtail.toml` and load it with
  `--config fairtail.toml`.
- Add custom firewall rules in `/etc/nftables.d/*.nft` or SSH rules in
  `/etc/ssh/sshd_config.d/`.
- Automate setup with `--yes` and `--auth-key-env FAIRTAIL_TS_AUTHKEY`.
  Use `--tag` to group servers or `fairtail cloud-init` for first boot.

See the [Fairwarn docs](https://fairwarn.org) and [SPEC.md](SPEC.md) for the full
flag reference and security design.

## Security & License

Report vulnerabilities privately to [security@fairwarn.org](mailto:security@fairwarn.org) following [SECURITY.md](SECURITY.md).

Fairtail is available under the [MIT License](LICENSE).

Fairtail is part of the [Fairwarn suite](https://fairwarn.org).
