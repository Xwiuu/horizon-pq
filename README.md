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

Only a first, limited textual discovery, a first, algorithm-level HNDL
planning indicator and a single-endpoint TLS 1.3 negotiation observation
exist today (see below); the other capabilities do not exist yet. See [docs/ROADMAP.md](docs/ROADMAP.md) for
planned missions; a roadmap entry is not a commitment or an implementation.

## Current implementation status

Version `0.1.0` contains the engineering foundation, a cryptographic registry,
a textual discovery scanner, an informational HNDL assessment and a TLS 1.3
negotiation inspector:

- A single Cargo package (`horizon-pq`) producing one binary (`horizon-pq`).
- A command-line interface that supports `--help`, `--version` and the
  `registry`, `scan`, `risk` and `radar` commands.
- A built-in, read-only, informational registry of 16 classical and
  post-quantum algorithms with their standardization and quantum-exposure
  metadata, verified against authoritative sources on 2026-12-08. See
  [docs/REGISTRY.md](docs/REGISTRY.md).
- `horizon-pq scan <DIRECTORY>`: an offline, read-only, static textual
  search for the 16 registry identifiers in allowlisted local source files.
  A finding is textual evidence only, not proof that an algorithm is used,
  and the scan is not comprehensive. See [docs/DISCOVERY.md](docs/DISCOVERY.md).
- `horizon-pq risk assess|scan`: offline, deterministic, explainable
  harvest-now-decrypt-later (HNDL) migration-planning indicators for a
  scenario the operator declares. Not a prediction, risk score,
  exploitability finding or compliance judgment. See
  [docs/RISK.md](docs/RISK.md).
- `horizon-pq radar probe`: an **active** probe that performs one verified
  TLS 1.3 handshake with one endpoint through the local OpenSSL executable
  and reports whether the negotiated key agreement group is classical,
  hybrid post-quantum or unknown. It says nothing about post-quantum
  authentication and is not a security verdict. See
  [docs/RADAR.md](docs/RADAR.md).
- Unit tests for the registry data, the discovery engine, the risk rules and
  the radar parsers, and integration tests that run the compiled binary.
- No third-party dependencies; Rust standard library only.
- No unsafe code (`unsafe_code = "forbid"`).
- Only `radar probe` uses the network and runs a subprocess (`openssl`);
  `registry`, `scan` and `risk` are offline. HORIZON-PQ writes no files.
  `scan` and `risk scan` read local files and directories (read-only) below
  the directory they are given; `radar probe` has the provider read the
  `--ca-file` and its own configuration and trust store.

## Supported platform

The initial supported platform is **Linux x86-64**. Other platforms are not
tested.

## Build

Requirements: a stable Rust toolchain with Cargo that supports the 2024
edition.

```bash
cargo build --locked --release
```

Run the tests. The `radar` tests require OpenSSL 3.5.0 or later on `PATH`
and loopback networking:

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
./target/release/horizon-pq risk assess RSA --confidentiality-years 15 \
    --migration-years 3 --horizon-years 12 --exposure possible \
    --usage confidentiality
./target/release/horizon-pq risk scan path/to/source --confidentiality-years 15 \
    --migration-years 3 --horizon-years 12 --exposure possible \
    --usage confidentiality
./target/release/horizon-pq risk --help
./target/release/horizon-pq radar probe localhost --port 48443 --ca-file ca.pem
./target/release/horizon-pq radar --help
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
| `horizon-pq risk assess <ALGORITHM> <SCENARIO>` | assessment on stdout | 0, whatever the outcome |
| `horizon-pq risk scan <DIRECTORY> <SCENARIO>` | directory assessment on stdout | 0 (complete) or 1 (incomplete) |
| `horizon-pq risk --help` | risk help and scenario options on stdout | 0 |
| `horizon-pq radar probe <HOST> --port <PORT> [--ca-file <FILE>]` | observation report on stdout | 0, whatever the classification |
| `horizon-pq radar --help` | radar help on stdout | 0 |
| `radar probe` provider, connection, verification, limit or evidence failure | error on stderr | 1 |
| unknown algorithm identifier | error on stderr | 2 |
| `scan` or `risk scan` directory missing, not a directory, or a symbolic link | error on stderr | 2 |
| `scan` or `risk scan` directory cannot be accessed or read | error on stderr | 1 |
| missing, duplicate or invalid `risk` scenario option | error and usage on stderr | 2 |
| any other, missing or additional argument | error and usage on stderr | 2 |
| stdout cannot be written | nothing | 1 |

All five `<SCENARIO>` options (`--confidentiality-years`, `--migration-years`,
`--horizon-years`, `--exposure`, `--usage`) are required and have no
defaults.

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

`risk` applies fixed, ordered rules to registry metadata and the declared
scenario (confidentiality lifetime X, migration duration Y, hypothetical
quantum-threat horizon Z, capture exposure, usage). The horizon is an
assumption supplied by the operator, never a forecast by the tool, and no
outcome means that anything is secure. `risk scan` applies one shared
scenario to every textual finding. See [docs/RISK.md](docs/RISK.md) for the
rules, outcomes, sources and limitations.

`radar probe` connects to the host and port you name; probe only endpoints
you are authorized to connect to. It needs OpenSSL 3.5.0 or later at run
time (verified with 4.0.3 on Fedora 45) and trusts the `openssl` executable
found on your `PATH`. See [docs/RADAR.md](docs/RADAR.md).

## Documentation

- [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md): current design and principles.
- [docs/DISCOVERY.md](docs/DISCOVERY.md): discovery engine, limits and
  limitations.
- [docs/RADAR.md](docs/RADAR.md): TLS 1.3 negotiation inspector, provider
  contract, trust and limits.
- [docs/REGISTRY.md](docs/REGISTRY.md): cryptographic registry specification
  and sources.
- [docs/RISK.md](docs/RISK.md): HNDL assessment model, rules, sources and
  limitations.
- [docs/ROADMAP.md](docs/ROADMAP.md): planned missions.
- [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md): threat model.
- [SECURITY.md](SECURITY.md): security status and vulnerability reporting.

## License

Licensed under the Apache License, Version 2.0. See [LICENSE](LICENSE).
