# Architecture

## Current architecture (0.1.0)

HORIZON-PQ is a **single Cargo package** (`horizon-pq`) that builds a single
binary (`horizon-pq`):

```text
Cargo.toml      package metadata, lint policy (unsafe_code = "forbid")
Cargo.lock      committed: this is an application
src/main.rs     the entire program: argument handling and output
tests/cli.rs    integration tests that execute the compiled binary
```

The program reads its arguments with `std::env::args_os()`, so arguments that
are not valid UTF-8 are rejected instead of causing a panic. It recognizes
exactly one of `--help` or `--version`, writes successful output to stdout and
errors to stderr, and reports results through its exit code (0 success,
1 stdout write failure, 2 usage error). The name, version and description it
prints come from Cargo package metadata, not from duplicated literals.

There are no modules, libraries, subcommands, configuration files, network
clients or persistent state. The program does not write files.

## Future module boundaries (conceptual only)

The capabilities listed in [ROADMAP.md](ROADMAP.md) are expected to require
separate concerns, for example:

- **Discovery and analysis**: inventorying cryptographic usage and assessing
  risk, without performing cryptographic operations.
- **Cryptographic operations**: key management, signatures and hybrid
  schemes, delegated to reviewed providers.
- **Research**: experimental simulation and entropy studies.

These boundaries are conceptual. No code, module or crate exists for them,
and none will be created until a mission approves it. The package will be
split into modules or crates only when an approved requirement needs it.

## Experimental research vs. production security components

Experimental research code (for example quantum simulation or entropy
research) must remain isolated from components intended to provide security
guarantees. Research code must never become a dependency of a security
component, and its results must not be presented as security assurances.

## Dependency minimization

The current version has **no third-party dependencies**; it uses the Rust
standard library only. Every future dependency must be justified by an
approved requirement, reviewed for maintenance and supply-chain risk, and
pinned through the committed `Cargo.lock`.

## Cryptographic providers

HORIZON-PQ must not implement its own cryptographic primitives. When
cryptographic functionality is approved, the project will prefer
well-reviewed, actively maintained cryptographic providers and implementations
of the NIST standards (FIPS 203, FIPS 204, FIPS 205) over custom code. Using a
provider does not by itself make HORIZON-PQ validated or certified.
