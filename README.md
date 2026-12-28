<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/brand/fairtail-icon-dark.svg">
    <source media="(prefers-color-scheme: light)" srcset="assets/brand/fairtail-icon-light.svg">
    <img src="assets/brand/fairtail-icon-light.svg" width="64" height="64" alt="Fairtail">
  </picture>
</p>

# Fairtail

Fairtail is a Go CLI for setting up a fresh Linux VPS from a laptop.
The goal is a Tailscale-only server with no public
ports open by default. The same inputs produce the same configuration.

**Development status** · The read-only preview and ACL commands work offline. The
[specification and threat model](SPEC.md) describe the planned commands,
including how Fairtail will test a new SSH connection before closing public SSH.

## Build and test

Run the quality gate with Go 1.27+ (minimum 1.27.5), Bash and a C compiler for the race detector.
Then build a local binary.

```sh
./scripts/check
go build -o fairtail ./cmd/fairtail
./fairtail --version
```

## Preview a configuration

```sh
./fairtail plan --user ops --pubkey ~/.ssh/id_ed25519.pub --tag tag:web
./fairtail acl snippet --tag tag:web --admin group:ops
```

The preview uses `100.64.0.10` and `group:ops` unless you supply
`--tailscale-ip` and `--admin`. Pass a public key file or a quoted public key.
To open specific TCP ports, repeat `--allow-public-tcp` or pass a list such
as `--allow-public-tcp 80,443`. Port 22 stays closed to public traffic.

Use a group defined in your policy or pass a user email to `--admin`. For
an autogroup, supply a concrete test source, for example
`--admin autogroup:admin --test-src ops@example.org`.

## Scope

Fairtail v0.1 targets only Debian 12, Debian 13 and Ubuntu 24.04.
Support for additional Linux distributions is planned after v0.1.

Fairtail uses nftables exclusively.
It won't change cloud resources or live Tailscale policies, install applications,
or offer a public SSH mode. There are no plugins, interactive menus or telemetry.

## License

[MIT](LICENSE)
