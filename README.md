# Ferrite OS

[![CI](https://github.com/Himasnhu-AT/ferriteos/actions/workflows/ci.yml/badge.svg)](https://github.com/Himasnhu-AT/ferriteos/actions/workflows/ci.yml)

An operating system written from scratch in Rust: its own kernel, filesystem, network stack, TLS and desktop. Runs on aarch64 in QEMU.

It is early and not safe for real data yet.

## What works

- Graphical login and a desktop with Terminal, Files, Text Editor, Calculator, Settings and System Monitor
- Users, passwords and file permissions
- A copy-on-write filesystem that checksums data and metadata and survives reboots
- TCP/IP with DHCP and DNS, plus a TLS 1.3 client and server
- A shell with pipes, redirects and the usual small utilities
- Preemptive multitasking on multiple CPUs
- Capability-based IPC and the first parts of an app sandbox

Details and current limits are in [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md#what-exists-today).

## Try it

You need [Rust](https://rustup.rs) and `qemu-system-aarch64`.

```sh
git clone https://github.com/Himasnhu-AT/ferriteos.git
cd ferriteos
cargo krun
```

This builds the OS and opens it in a window (the runner is set up for macOS). Sign in with one of the development accounts:

| User | Password |
|---|---|
| `root` | `ferrite` |
| `alice` | `wonderland` |
| `bob` | `builder` |

These exist only in development builds. A release image asks you to set a password on first boot, see [running a release image](docs/ARCHITECTURE.md#running-a-release-image).

## Roadmap

- **[Private beta](https://github.com/Himasnhu-AT/ferriteos/issues/79)**: in QEMU. Apps as separate programs, Linux software without a VM, `apt install python3`.
- **[Public beta](https://github.com/Himasnhu-AT/ferriteos/issues/80)**: on a laptop. WiFi, Bluetooth, Firefox, and x86-64 support at the end.

The full plan is in [docs/ROADMAP.md](docs/ROADMAP.md).

## Contributing

Every item on the roadmap is a checkbox you can pick up. [CONTRIBUTING.md](CONTRIBUTING.md) has the setup, the tests and how to claim one.

[Discussions](https://github.com/Himasnhu-AT/ferriteos/discussions) · [Code of Conduct](CODE_OF_CONDUCT.md) · [Security](SECURITY.md) · [Accessibility](ACCESSIBILITY.md) · [Changelog](CHANGELOG.md)

## License

[BSD 3-Clause](LICENSE)
