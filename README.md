# HORIZON-PQ

> **Status: experimental, pre-alpha.**
> **The current version provides NO cryptographic protection.** It does not
> encrypt, sign or protect anything. Do not use it to secure data, systems or
> communications.

HORIZON-PQ is an open-source post-quantum security engineering project
written in Rust. Its long-term mission is to help engineers understand and
plan the migration of systems to post-quantum cryptography: cryptographic
discovery, harvest-now-decrypt-later (HNDL) risk analysis, compatibility
testing, post-quantum key management, hybrid cryptography, cryptographic
agility, migration verification and isolated quantum research.

Only a first, limited textual discovery exists today (see below); the other
capabilities do not exist yet. See [docs/ROADMAP.md](docs/ROADMAP.md) for
planned missions; a roadmap entry is not a commitment or an implementation.

## Current implementation status

Version `0.1.0` contains the engineering foundation, a cryptographic registry
and a textual discovery scanner:

- A single Cargo package (`horizon-pq`) producing one binary (`horizon-pq`).
- A command-line interface that supports `--help`, `--version` and the
  `registry` and `scan` commands.
- A built-in, read-only, informational registry of 16 classical and
  post-quantum algorithms with their standardization and quantum-exposure
  metadata, verified against authoritative sources on 2026-12-08. See
  [docs/REGISTRY.md](docs/REGISTRY.md).
- `horizon-pq scan <DIRECTORY>`: an offline, read-only, static textual
  search for the 16 registry identifiers in allowlisted local source files.
  A finding is textual evidence only, not proof that an algorithm is used,
  and the scan is not comprehensive. See [docs/DISCOVERY.md](docs/DISCOVERY.md).
- Unit tests for the registry data and the discovery engine, and integration
  tests that run the compiled binary.
- No third-party dependencies; Rust standard library only.
- No unsafe code (`unsafe_code = "forbid"`).
- No network access and no file writes. Starting with HPQ-S02, `scan` reads
  local files and directories (read-only) below the directory it is given;
  all other commands read no files.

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
./target/release/horizon-pq registry list
./target/release/horizon-pq registry show ML-KEM-768
./target/release/horizon-pq registry --help
./target/release/horizon-pq scan path/to/source
./target/release/horizon-pq scan --help
```

| Invocation | Output | Exit code |
|---|---|---|
| `horizon-pq` | help on stdout | 0 |
| `horizon-pq --help` | help on stdout | 0 |
| `horizon-pq --version` | `horizon-pq 0.1.0` on stdout | 0 |
| `horizon-pq registry list` | table of all registry entries on stdout | 0 |
| `horizon-pq registry show <ALGORITHM>` | metadata of one entry on stdout | 0 |
| `horizon-pq registry --help` | registry help on stdout | 0 |
| `horizon-pq scan <DIRECTORY>` | discovery report on stdout | 0 (complete) or 1 (incomplete) |
| `horizon-pq scan --help` | scan help on stdout | 0 |
| unknown algorithm identifier | error on stderr | 2 |
| `scan` directory missing, not a directory, or a symbolic link | error on stderr | 2 |
| `scan` directory cannot be accessed or read | error on stderr | 1 |
| any other, missing or additional argument | error and usage on stderr | 2 |
| stdout cannot be written | nothing | 1 |

An incomplete scan (an unreadable entry or a resource limit) still prints
its report and also writes `error: scan incomplete` to stderr. Findings never
change the exit code.

Short flags such as `-h` and `-V` are not supported. Algorithm identifiers are
ASCII case-insensitive; command names are case-sensitive.

The registry is informational only. It does not assess compliance or
recommend algorithms, and standardization of an algorithm is
not validation or certification of any implementation. See
[docs/REGISTRY.md](docs/REGISTRY.md) for the entries, classification
semantics, sources and limitations.

`scan` reports where registry identifiers appear as text. It does not parse
code, follow imports or interpret library APIs, never prints file contents,
and skips hidden entries, symbolic links, common build and dependency
directories, special files, files over 1 MiB and files with other
extensions. A quantum class describes the algorithm, not the scanned
application. See [docs/DISCOVERY.md](docs/DISCOVERY.md) for the exact rules,
limits and false positives and negatives.

## Documentation

- [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md): current design and principles.
- [docs/DISCOVERY.md](docs/DISCOVERY.md): discovery engine, limits and
  limitations.
- [docs/REGISTRY.md](docs/REGISTRY.md): cryptographic registry specification
  and sources.
- [docs/ROADMAP.md](docs/ROADMAP.md): planned missions.
- [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md): threat model.
- [SECURITY.md](SECURITY.md): security status and vulnerability reporting.

## License

Licensed under the Apache License, Version 2.0. See [LICENSE](LICENSE).
