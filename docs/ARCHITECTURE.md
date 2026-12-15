# Architecture

## Current architecture (0.3.0)

This section describes version 0.3.0 (the command set is that of 0.2.0).
The v0.1.0 binary does not include
`quantum`, `entropy` or `resilience`, which are new in 0.2.0.

HORIZON-PQ is a **single Cargo package** (`horizon-pq`) that builds a single
binary (`horizon-pq`):

```text
Cargo.toml          package metadata, lint policy (unsafe_code = "forbid")
Cargo.lock          committed: this is an application
src/main.rs         CLI: argument handling, rendering, escaping, exit codes
src/registry.rs     static registry data and lookup (with unit tests)
src/discovery.rs    scan traversal and matching (with unit tests)
src/risk.rs         HNDL scenario, arithmetic and rules (with unit tests)
src/kem.rs          ML-KEM orchestration through OpenSSL (parsing, input and
                    output safety, bounded provider calls, reports)
src/signature.rs    ML-DSA orchestration through OpenSSL (parsing, signing,
                    verification contract; reuses the kem helpers)
src/secure.rs       CMS file encryption orchestration through OpenSSL (parsing,
                    strict envelope profile inspection, private staging and
                    publication; reuses the kem helpers)
src/proof.rs        evidence bundles: manifest v1 writer and strict parser, bundle
                    checks, private snapshots (reuses the kem, signature and
                    secure helpers)
src/migration.rs    migration rules M1-M6 and fixed texts (pure, unit tests)
src/policy.rs       advisory policy rules G1-G3, C1-C3, T1-T4, Q1-Q5, outcomes,
                    static coverage and fixed texts (pure, unit tests)
src/ci.rs           CI gate: argument parsing, pure verdict and gate report
src/radar.rs        TLS probe: validation, provider runner, parser (unit tests)
src/lab.rs          TLS experiments: relay, processes, report (unit tests)
src/quantum.rs      classical state-vector simulator: parsing, gates, report
                    (unit tests; no process, file or network use)
src/entropy.rs      descriptive statistics of binary samples: parsing, bounded
                    reads, report (unit tests; no process or network use)
src/resilience.rs   fixed experiments over the kem, signature, secure and
                    proof engines: scenarios, classification, private
                    workspace, report
tests/cli.rs        integration tests for help, version and registry
tests/ci.rs         integration tests for ci (synthetic fixtures)
tests/discovery.rs  integration tests for scan (synthetic fixtures)
tests/kem.rs        integration tests for kem (real and fake provider)
tests/signature.rs  integration tests for sig (real and fake provider)
tests/secure.rs     integration tests for secure (real and fake provider)
tests/risk.rs       integration tests for risk (synthetic fixtures)
tests/migration.rs  integration tests for migrate (synthetic fixtures)
tests/policy.rs     integration tests for policy (synthetic fixtures)
tests/proof.rs      integration tests for proof (real provider, fake provider)
tests/radar.rs      integration tests for radar (loopback lab, fake provider)
tests/lab.rs        integration tests for lab (real and fake provider)
tests/quantum.rs    integration tests for quantum (analytic and dense reference)
tests/entropy.rs    integration tests for entropy (hand-derived values)
tests/resilience.rs integration tests for resilience (real and fake provider)
```

The program is sixteen source files: `main.rs` declares all the other modules
and dispatches the commands; `lab.rs` and `kem.rs` reuse the provider functions
of `radar.rs`; `signature.rs` and `secure.rs` reuse the helpers of `kem.rs`
(see below for `proof.rs`); `discovery.rs` and `risk.rs` each
depend on `registry.rs` and not on each other; `migration.rs` depends on
`registry.rs` and on the usage type of `risk.rs`; `policy.rs` depends on
`registry.rs` and on the `Usage` type and its compatibility function in
`migration.rs`. `ci.rs` uses `discovery.rs`, `policy.rs`, the `Usage` type of
`migration.rs` and `scan_root` and the shared report helpers of `main.rs`.
`proof.rs` uses the renderers and `scan_root` of `main.rs`, the
provider, workspace and input helpers of `kem.rs`, the key checks of
`signature.rs` and the bounded copy helpers of `secure.rs`. `radar.rs` uses only the
escaping function of `main.rs`; its component names are registry
identifiers, which a unit test checks. `quantum.rs` also uses only that
escaping function, and no other module uses `quantum.rs`. The same holds for
`entropy.rs`. `resilience.rs` calls the operations of `kem.rs`,
`signature.rs`, `secure.rs` and `proof.rs` in process, and the bounded provider
call of `kem.rs` for its certificates; `signature.rs`, `secure.rs` and
`proof.rs` tell it which check rejected an input. No other module uses it.

`src/main.rs` reads its arguments with `std::env::args_os()`, so arguments
that are not valid UTF-8 are rejected instead of causing a panic. It handles
`--help`, `--version`, the `registry` command (`list`, `show`, `--help`),
the `scan` command (`<DIRECTORY>`, `--help`), the `risk` command
(`assess`, `scan`, `--help`, and the scenario options), the `migrate` command
(`assess`, `analyze`, `--help`, `--usage` and the HNDL options), the `policy`
command, the `radar` command (`probe`, `--help`) and the `lab`, `kem`, `sig`,
`secure`, `proof`, `ci`, `quantum`, `entropy` and `resilience` commands, whose
arguments are parsed in `lab.rs`, `kem.rs`, `signature.rs`, `secure.rs`,
`proof.rs`, `ci.rs`, `quantum.rs`, `entropy.rs` and `resilience.rs`. It renders registry
entries, discovery reports and assessments as text, escapes every displayed
path and every echoed argument from its raw bytes (in the root, `registry`,
`scan`, `risk`, `radar` and `lab` diagnostics alike), writes results to stdout and errors to
stderr, and reports results through its exit code (0 success, 1 incomplete
scan, unreadable directory, failed probe, experiment or cryptographic, secure
data or proof operation, incomplete `resilience` run, or stdout write failure,
2 usage error or invalid directory argument, 3 `sig verify` INVALID, a blocking
`ci gate` or a `resilience` run with an unexpected observation). For
`scan` and `risk scan`, one shared function validates the directory argument
with `lstat` (never following its final component) before calling the
discovery engine. The name, version and description it prints come from
Cargo package metadata, not from duplicated literals.

`src/registry.rs` contains only data and lookup: a static, compiled-in array
of entries and functions to list them and find one by identifier. It performs
no I/O and parses no arguments. The registry works offline; it is not loaded
from files or the network, and it does not use or call any cryptographic
provider. Its contents and sources are documented in
[REGISTRY.md](REGISTRY.md).

`src/discovery.rs` implements the discovery engine described in
[DISCOVERY.md](DISCOVERY.md). It walks the given directory depth-first over
entries sorted by raw name bytes, classifies each entry (hidden, symbolic
link, excluded directory, eligible, unsupported extension, special file),
reads eligible files read-only within resource limits, and matches the
registry identifiers taken from `registry::all()` in their bytes. It returns
data (counts, errors, findings, the limit reached) and performs no printing
and no argument parsing.

`src/risk.rs` implements the assessment model described in
[RISK.md](RISK.md). It is pure: bounded scenario types, the planning
arithmetic, the ordered rules R1 to R7 and their fixed rationale texts. It
takes purposes and quantum classes only from the registry entry it is given
and performs no I/O, printing or argument parsing.

`src/migration.rs` implements the migration model described in
[MIGRATION.md](MIGRATION.md): the declared usage, the rules M1 to M6 with
their precedence, the migration path of quantum-vulnerable results and the
fixed rationale, candidate and next-step texts. It is pure: it takes purposes
and quantum classes only from the registry entry it is given, contains no
HNDL arithmetic or rule (those stay in `risk.rs`) and performs no I/O,
printing or argument parsing. `main.rs` parses the `migrate` options with the
code it shares with `risk`, calls `discovery` through the same directory
validation as `scan`, and renders the reports.

`src/radar.rs` implements the inspector described in [RADAR.md](RADAR.md):
pure host and port validation, version and evidence parsing, exact-match
group classification and report rendering, plus the only code that touches
the system: resolving `openssl` on `PATH` and running it with fixed
arguments, an empty environment, no shell, no input, a deadline and an
output limit (two reader threads drain its pipes). It is written for this
one provider; there is no provider abstraction.

`src/lab.rs` implements the laboratory described in [LAB.md](LAB.md): pure
scenario rules, outcome precedence, aggregation and report rendering, and the
orchestration: a private temporary directory with ephemeral certificates, one
`s_server` and one `s_client` process per attempt, and a TCP relay on
127.0.0.1 that forwards opaque bytes on two threads. It reuses the bounded
runner, version check, evidence parser and group classification of
`radar.rs`.

Data flow of `scan`:

```text
arguments -> main.rs (parse, lstat check) -> discovery::scan(root, limits)
          -> traversal -> read eligible file -> find_matches (registry ids)
          -> Report -> main.rs (render, escape) -> stdout / stderr / exit code
```

Data flow of `risk`:

```text
assess: arguments -> main.rs (parse scenario) -> registry::find(id)
        -> risk::assess(algorithm, scenario) -> main.rs (render) -> stdout
scan:   arguments -> main.rs (parse scenario, lstat check)
        -> discovery::scan(root, limits) -> Report
        -> risk::assess(finding.algorithm, scenario) for each finding
        -> main.rs (render, escape) -> stdout / stderr / exit code
```

Data flow of `migrate`:

```text
assess:  arguments -> main.rs (parse usage and optional HNDL scenario)
         -> registry::find(id) -> migration::assess(algorithm, usage)
         -> risk::assess(algorithm, scenario) if a scenario and not M1
         -> main.rs (render, escape) -> stdout
analyze: arguments -> main.rs (parse, lstat check) -> discovery::scan
         -> migration::assess (and risk::assess) per finding, one shared usage
         -> main.rs (render, escape) -> stdout / stderr / exit code
```

Data flow of `policy`:

```text
check:   arguments -> main.rs (parse profile, algorithm, usage)
         -> registry::find(id) -> policy::evaluate(profile, algorithm, usage)
         -> main.rs (render, escape) -> stdout
scan:    arguments -> main.rs (parse, lstat check) -> discovery::scan
         -> policy::evaluate per finding, one shared usage
         -> main.rs (render, escape) -> stdout / stderr / exit code
```

`policy.rs` has no I/O, no argument parsing and no rendering; its outcomes are
advisory. Besides `policy` itself, `ci gate` consults it, and so does
`proof create`, through the policy report renderer of `main.rs`.

Data flow of `radar probe`:

```text
arguments -> main.rs (parse) -> radar::probe -> CA file check -> resolve openssl
          -> openssl version -> openssl s_client (network) -> parse evidence
          -> classify -> render, escape -> main.rs -> stdout / stderr / exit code
```

Data flow of `lab compare`:

```text
arguments -> lab::parse -> lab::compare -> resolve openssl, version
          -> temporary directory -> openssl req / x509 (certificates)
          -> per attempt: s_server -> relay <- s_client -> outcome
          -> render -> remove directory -> main.rs -> stdout / stderr / exit code
```

Data flow of `ci gate`:

```text
arguments -> ci::parse -> scan_root once -> policy::evaluate per finding
          -> pure verdict -> render -> main.rs -> stdout / stderr / exit code
```

Data flow of `resilience`:

```text
arguments -> resilience::parse -> resolve openssl, version
          -> private 0700 directory under TMPDIR -> per suite: engine
             operations on synthetic data -> modify a private copy
          -> classify the exact engine result -> remove directory
          -> main.rs -> stdout / stderr / exit code
```

Data flow of `secure`:

```text
encrypt: arguments -> secure::parse -> input checks -> resolve openssl, version
         -> new 0700 directory -> x509 (key, usage, expiry) -> cms -encrypt
         -> asn1parse -> strict profile inspection -> remove temporary copy
         -> main.rs -> stdout / stderr / exit code
decrypt: arguments -> secure::parse -> input checks -> resolve openssl, version
         -> new 0700 directory -> x509 + pkey (key, usage, key match)
         -> copy envelope -> asn1parse -> strict profile inspection
         -> cms -decrypt into private staging -> size and mode check
         -> hard link to plaintext.bin -> remove staging -> stdout / exit code
```

Data flow of `proof`:

```text
create: arguments -> proof::parse (scenario rules of migrate) -> out-dir check
        -> scan_root once -> render_report / render_migrate_report /
        render_policy_report from the same Report -> new 0700 directory
        -> write reports -> openssl dgst -sha256 each -> manifest v1 -> stdout
sign:   bundle check -> key check -> new 0700 directory -> copy 4 files
        -> strict manifest parse -> sizes + digests on the copies
        -> pkeyutl -sign (copied manifest) -> pkeyutl -verify -> stdout
verify: bundle check -> public key check -> private snapshot of 5 files
        -> pkeyutl -verify -> strict manifest parse -> sizes -> digests
        -> remove snapshot -> stdout / stderr / exit code
```

There are no libraries, configuration files or persistent state. The only
files written are the artifacts of `kem`, `sig`, `secure` and `proof` (new private directories
the user names; `sig verify` writes none; `proof verify` writes only a private
temporary snapshot that it removes) and the temporary laboratory
certificates and key of `lab compare`, removed before it returns, and the
private temporary workspace of `resilience`, removed likewise. `registry`, `scan`, `risk`, `migrate`, `policy`, `ci`, `quantum` and `entropy` are offline
and start no subprocess; `entropy` reads only the file it is given or
`/dev/urandom`; `scan`, `risk scan`, `migrate analyze`, `policy scan` and `ci gate` only read files and
directories below the directory they are given. The operations of `kem`, `sig`,
`secure` and `proof`, `radar probe` and `lab compare` run the provider as a
subprocess through the bounded runner of `radar.rs`, which drains its output on
threads; `lab compare` also starts its server itself and uses threads for its
relay and server output. `radar probe` reaches the network through the
provider, and `lab compare` opens loopback sockets of its own.
HORIZON-PQ itself contains no TLS or cryptographic code.

## Future module boundaries (conceptual only)

The capabilities listed in [ROADMAP.md](ROADMAP.md) are expected to require
separate concerns, for example:

- **Analysis**: assessing risk from discovered usage, without performing
  cryptographic operations. (A first textual discovery exists in
  `src/discovery.rs` and a first algorithm-level HNDL planning indicator in
  `src/risk.rs`; neither analyzes how code or systems use cryptography.)
- **Cryptographic operations**: signatures, hybrid schemes and key
  management, delegated to reviewed providers. (Experimental ML-KEM
  operations exist in `src/kem.rs` since HPQ-S07 and experimental ML-DSA
  signatures in `src/signature.rs` since HPQ-S08, and CMS file encryption
  in `src/secure.rs` since HPQ-S10; nothing else.)
- **Research**: experimental simulation and entropy studies. (A first
  classical state-vector simulator exists in `src/quantum.rs` since HPQ-S16,
  see [QUANTUM.md](QUANTUM.md), and descriptive statistics of binary samples
  in `src/entropy.rs` since HPQ-S17, see [ENTROPY.md](ENTROPY.md); a fixed
  resilience laboratory in `src/resilience.rs` since HPQ-S18, see
  [RESILIENCE.md](RESILIENCE.md); nothing else.)

Apart from the textual discovery, HNDL indicator, cryptographic operations and
research modules above, these boundaries are conceptual. No code, module or crate exists for
them, and none will be created until a mission approves it. The package will be
split into further modules or crates only when an approved requirement needs
it.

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

HORIZON-PQ must not implement its own cryptographic primitives. Since
HPQ-S07, `kem` delegates ML-KEM key generation, encapsulation and
decapsulation (FIPS 203) to the installed OpenSSL executable (3.5.0 or later)
and writes the provider's output straight into private files it pre-created
(see [KEM.md](KEM.md)). Since HPQ-S08, `sig` delegates ML-DSA key
generation, signing and verification (FIPS 204) the same way and shares the
output-safety and provider-call helpers of `kem` (see
[SIGNATURE.md](SIGNATURE.md)). Since HPQ-S10, `secure` delegates CMS
AuthEnvelopedData creation and opening (ML-KEM-768, AES-256-GCM) to the same
provider, validates the envelope against a fixed profile and stages recovered
plaintext privately (see [SECURE_DATA.md](SECURE_DATA.md)). `radar`
and `lab` delegate the TLS handshake, certificate verification and (for `lab`)
certificate generation to the installed OpenSSL executable, and `proof` uses it
for digests and signatures (see [PROOF.md](PROOF.md)). It is a runtime
requirement of the `kem`, `sig`, `secure`, `proof`, `radar` and `lab`
operations only. When
cryptographic functionality is approved, the project will prefer
well-reviewed, actively maintained cryptographic providers and implementations
of the NIST standards (FIPS 203, FIPS 204, FIPS 205) over custom code. Using a
provider does not by itself make HORIZON-PQ validated or certified.
