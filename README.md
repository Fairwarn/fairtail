# Fairtail

Fairtail is a Go CLI for setting up a fresh Debian 12, Debian 13 or Ubuntu
24.04 VPS from a laptop. The goal is a Tailscale-only server with no public
ports open by default. The same inputs produce the same configuration.

**Development status** · Only help and version output work today. The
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

## Scope

Fairtail targets only the releases above and uses nftables exclusively.
It won't change cloud resources or live Tailscale policies, install applications,
or offer a public SSH mode. There are no plugins, interactive menus or telemetry.

## License

[MIT](LICENSE)
