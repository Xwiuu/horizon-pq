# HORIZON-PQ

> **Status: experimental, pre-alpha.**
> **The current version provides NO cryptographic protection.** It does not
> encrypt, sign, scan or protect anything. Do not use it to secure data,
> systems or communications.

HORIZON-PQ is an open-source post-quantum security engineering project
written in Rust. Its long-term mission is to help engineers understand and
plan the migration of systems to post-quantum cryptography: cryptographic
discovery, harvest-now-decrypt-later (HNDL) risk analysis, compatibility
testing, post-quantum key management, hybrid cryptography, cryptographic
agility, migration verification and isolated quantum research.

None of those capabilities exist yet. See [docs/ROADMAP.md](docs/ROADMAP.md)
for planned missions; a roadmap entry is not a commitment or an
implementation.

## Current implementation status

Version `0.1.0` contains only the engineering foundation:

- A single Cargo package (`horizon-pq`) producing one binary (`horizon-pq`).
- A command-line interface that supports `--help` and `--version` only.
- Integration tests that run the compiled binary.
- No third-party dependencies; Rust standard library only.
- No unsafe code (`unsafe_code = "forbid"`).
- No network access and no file writes.

## Supported platform

The initial supported platform is **Linux x86-64**. Other platforms are not
tested.

## Build

Requirements: a stable Rust toolchain with Cargo that supports the 2024
edition.

```bash
cargo build --locked --release
```

Run the tests:

```bash
cargo test --locked
```

## Usage

```bash
./target/release/horizon-pq --help
./target/release/horizon-pq --version
```

| Invocation | Output | Exit code |
|---|---|---|
| `horizon-pq` | help on stdout | 0 |
| `horizon-pq --help` | help on stdout | 0 |
| `horizon-pq --version` | `horizon-pq 0.1.0` on stdout | 0 |
| any other or additional argument | error and usage on stderr | 2 |
| stdout cannot be written | nothing | 1 |

Short flags such as `-h` and `-V` are not supported.

## Documentation

- [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md): current design and principles.
- [docs/ROADMAP.md](docs/ROADMAP.md): planned missions.
- [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md): initial threat model.
- [SECURITY.md](SECURITY.md): security status and vulnerability reporting.

## License

Licensed under the Apache License, Version 2.0. See [LICENSE](LICENSE).
