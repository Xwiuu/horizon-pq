# HORIZON-PQ

**Post-Quantum Security Engineering Toolkit**

Discover. Assess. Migrate. Protect. Verify.

> **Status: experimental, pre-alpha.**
> **The current version performs experimental ML-KEM and ML-DSA operations
> and CMS file encryption through OpenSSL and provides no production-qualified
> cryptographic protection.** Do not use it to secure data, systems or
> communications.

HORIZON-PQ is an open-source post-quantum security engineering project
written in Rust. Its long-term mission is to help engineers understand and
plan the migration of systems to post-quantum cryptography: cryptographic
discovery, harvest-now-decrypt-later (HNDL) risk analysis, compatibility
testing, post-quantum key management, hybrid cryptography, cryptographic
agility, migration verification and isolated quantum research.

Only the limited capabilities listed below exist today. Several of them are
first, narrow versions, and hybrid cryptography is not implemented (see
[Deferred: hybrid cryptography](#deferred-hybrid-cryptography)). See
[docs/ROADMAP.md](docs/ROADMAP.md) for mission status; a planned roadmap entry
is not a commitment or an implementation.

## Current implementation status

Version `0.1.0` contains:

- A single Cargo package (`horizon-pq`) producing one binary (`horizon-pq`).
- A command-line interface that supports `--help`, `--version` and the
  `registry`, `scan`, `risk`, `migrate`, `policy`, `radar`, `lab`, `kem`, `sig`, `secure`, `proof` and `ci` commands.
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
- `horizon-pq migrate assess|analyze`: offline, deterministic, explainable
  post-quantum migration investigation guidance from an operator-declared
  usage (or a textual scan with one shared usage) and an optional HNDL
  scenario. Not a migration plan, automated migration, certification or
  security guarantee; candidates are not drop-in replacements. See
  [docs/MIGRATION.md](docs/MIGRATION.md).
- `horizon-pq policy list|show|check|scan`: offline, deterministic, explainable
  **advisory** evaluation of an algorithm and a declared usage against three
  HORIZON-PQ experimental internal policy profiles. Policy permission,
  purpose compatibility, quantum classification, implementation coverage and
  provider status are reported separately. Not enforcement, certification,
  a compliance judgment or a security guarantee; the profiles are not NIST,
  CNSA, government or regulatory profiles. See [docs/POLICY.md](docs/POLICY.md).
- `horizon-pq ci gate`: an offline, read-only CI gate that turns those
  advisory outcomes for one directory scan into an exit status (`report` or
  `enforce` with explicit `--fail-on` outcomes; 3 means blocked). It enforces
  only that status for the invoking pipeline; `policy` stays advisory.
  Findings are textual matches, not confirmed vulnerabilities, and a passing
  gate is not a security approval. See [docs/DEVSECOPS.md](docs/DEVSECOPS.md).
- `horizon-pq radar probe`: an **active** probe that performs one verified
  TLS 1.3 handshake with one endpoint through the local OpenSSL executable
  and reports whether the negotiated key agreement group is classical,
  hybrid post-quantum or unknown. It says nothing about post-quantum
  authentication and is not a security verdict. See
  [docs/RADAR.md](docs/RADAR.md).
- `horizon-pq lab compare`: an experimental, local-only comparison of TLS 1.3
  handshakes with `x25519` and `X25519MLKEM768` between an OpenSSL server and
  client on 127.0.0.1, through a relay that applies one fixed stream
  scenario. Its results say nothing about real networks or production
  compatibility. See [docs/LAB.md](docs/LAB.md).
- `horizon-pq kem keygen|encaps|decaps`: experimental ML-KEM-512/768/1024
  key generation, encapsulation and decapsulation through the local OpenSSL
  executable (3.5.0 or later). New 0700 output directories, 0600 files, no
  overwrite. Decapsulation uses implicit rejection and does not prove
  agreement; there is no authentication or key confirmation, and private
  keys are stored unencrypted. No FIPS validation is claimed. See
  [docs/KEM.md](docs/KEM.md).
- `horizon-pq sig keygen|sign|verify`: experimental ML-DSA-44/65/87 key
  generation, signing and verification through the local OpenSSL executable
  (3.5.0 or later): pure ML-DSA, empty context, hedged signing. Signature
  sizes are 2420, 3309 and 4627 bytes. New 0700 output directories, 0600
  files, no overwrite; verify writes nothing and exits 3 for INVALID, which
  means verification did not succeed (it may include an internal provider
  error) and alone does not prove tampering. A valid
  signature does not establish identity or trust, and private keys are stored
  unencrypted. No FIPS validation is claimed. See
  [docs/SIGNATURE.md](docs/SIGNATURE.md).
- `horizon-pq secure encrypt|decrypt`: experimental authenticated file
  encryption to one recipient certificate as one fixed CMS profile
  (AuthEnvelopedData, ML-KEM-768 KEMRecipientInfo, HKDF-SHA256, AES-256 key
  wrap, AES-256-GCM) through the local OpenSSL executable (3.6.0 or later,
  verified with 4.0.3). The envelope is
  checked against the profile before decryption, recovered plaintext is staged
  privately and published only after authentication succeeds, with no
  overwrite. It does not identify the sender, validate the recipient
  certificate chain, trust or revocation, or provide forward secrecy. No FIPS
  validation is claimed. See [docs/SECURE_DATA.md](docs/SECURE_DATA.md).
- `horizon-pq proof create|sign|verify`: experimental offline evidence bundles.
  `create` scans once and writes the discovery, migration and policy reports
  with a strict manifest that binds them by SHA-256; `sign` adds an ML-DSA
  signature over the exact manifest bytes; `verify` checks the digests and the
  signature against an operator-supplied public key, on private copies. SHA-256
  and ML-DSA come from the local OpenSSL executable. Verification does not
  establish the signer's identity, that the source tree is unchanged, or that a
  migration is complete; it is not a security certificate. An incomplete scan
  creates no bundle. See [docs/PROOF.md](docs/PROOF.md).
- Unit tests for the registry data, the discovery engine, the risk rules,
  the radar parsers and the laboratory, and integration tests that run the compiled binary.
- No third-party dependencies; Rust standard library only.
- No unsafe code (`unsafe_code = "forbid"`).
- `kem`, `sig`, `secure` and `proof` run `openssl` subprocesses, are offline, and write only new
  private output directories you name (`sig verify` writes nothing; `proof verify` writes only a private
  temporary snapshot that it removes).
- Only `radar probe` and `lab compare` use sockets; `lab compare` uses IPv4 loopback only, `radar probe` is the only
  command that reaches other hosts, and `registry`, `scan`, `risk`,
  `migrate`, `policy` and `ci` are offline. The only other files written are the ephemeral certificates and key of
  `lab compare`, in a private temporary directory that it removes.
  `scan`, `risk scan`, `migrate analyze`, `policy scan` and `ci gate` read local files and directories (read-only) below
  the directory they are given; `radar probe` has the provider read the
  `--ca-file` and its own configuration and trust store.

## Supported platform

The initial supported platform is **Linux x86-64**. Other platforms are not
tested.

## Provider requirements

HORIZON-PQ has no third-party Cargo dependencies, but it is not free of runtime
dependencies: cryptographic operations are delegated to the `openssl`
executable found on `PATH` (relative and empty `PATH` entries are ignored),
with its libraries, configuration and trust store. The minimum version is
enforced at run time per command family:

| Commands | Required provider |
|---|---|
| `registry`, `scan`, `risk`, `migrate`, `policy`, `ci` | none |
| `kem`, `sig`, `proof`, `radar probe`, `lab compare` | OpenSSL 3.5.0 or later |
| `secure` | OpenSSL 3.6.0 or later |

`--help` and `--version` need no provider. This release candidate was
qualified with OpenSSL 4.0.4 (Fedora `openssl-4.0.4-1.fc45`); other
versions that pass the minimum are not covered by that qualification. A version number is not proof of safety: check the current
advisories for the provider you run.

## Build

Requirements: a stable Rust toolchain with Cargo that supports the 2024
edition.

```bash
cargo build --locked --release
```

Run the tests. Several of them call the real provider and require OpenSSL
3.6.0 or later on `PATH`; the `radar` and `lab` tests also need loopback
networking:

```bash
cargo test --locked
```

## Install

Install from a local checkout that you have reviewed, under a directory you
own. HORIZON-PQ is not published to any package registry.

```bash
PREFIX="$HOME/.local/horizon-pq"
cargo install --locked --path . --root "$PREFIX"
HPQ="$PREFIX/bin/horizon-pq"
"$HPQ" --version
```

## Quickstart

Every input below is synthetic and created in a new temporary directory. The
keys and certificates are throwaway examples: do not reuse them, and do not
put real data through these commands. Run the blocks in the shell where `HPQ`
was set above.

Without a provider:

```bash
umask 077
work=$(mktemp -d)
cd "$work"
mkdir source
printf 'let a = "RSA";\nlet b = "ML-KEM-768";\n' > source/example.rs
"$HPQ" scan source
"$HPQ" migrate analyze source --usage key-establishment
"$HPQ" ci gate source --policy pq-transition --usage key-establishment --mode report
```

Keys, signatures and an evidence bundle (OpenSSL 3.5.0 or later):

```bash
"$HPQ" kem keygen ML-KEM-768 --out-dir kem-keys
"$HPQ" kem encaps --public-key kem-keys/public.pem --out-dir kem-sent
"$HPQ" kem decaps --private-key kem-keys/private.pem \
    --ciphertext kem-sent/ciphertext.bin --out-dir kem-received
cmp kem-sent/shared-secret.bin kem-received/shared-secret.bin

"$HPQ" sig keygen ML-DSA-65 --out-dir sig-keys
"$HPQ" sig sign --private-key sig-keys/private.pem \
    --input source/example.rs --out-dir signature
"$HPQ" sig verify --public-key sig-keys/public.pem \
    --input source/example.rs --signature signature/signature.bin

"$HPQ" proof create source --policy pq-transition \
    --usage key-establishment --out-dir bundle
"$HPQ" proof sign bundle --private-key sig-keys/private.pem --out-dir signed-bundle
"$HPQ" proof verify signed-bundle --public-key sig-keys/public.pem
```

File encryption (OpenSSL 3.6.0 or later). `secure` does not create
certificates, so `openssl` makes a one-day synthetic CA and recipient:

```bash
openssl genpkey -algorithm ML-DSA-65 -out ca.key
openssl req -x509 -new -key ca.key -subj "/CN=synthetic CA" -days 1 -out ca.crt
openssl genpkey -algorithm ML-KEM-768 -out recipient.key
openssl pkey -in recipient.key -pubout -out recipient.pub
printf 'keyUsage=critical,keyEncipherment\n' > recipient.ext
openssl x509 -new -subj "/CN=synthetic recipient" -force_pubkey recipient.pub \
    -CA ca.crt -CAkey ca.key -days 1 -extfile recipient.ext -out recipient.crt

"$HPQ" secure encrypt --recipient recipient.crt \
    --input source/example.rs --out-dir encrypted
"$HPQ" secure decrypt --recipient recipient.crt --private-key recipient.key \
    --input encrypted/envelope.der --out-dir decrypted
cmp source/example.rs decrypted/plaintext.bin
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
./target/release/horizon-pq migrate assess RSA --usage key-establishment
./target/release/horizon-pq migrate analyze path/to/source --usage signature
./target/release/horizon-pq migrate --help
./target/release/horizon-pq policy check pq-transition RSA --usage key-establishment
./target/release/horizon-pq policy scan pq-preferred path/to/source
./target/release/horizon-pq policy --help
./target/release/horizon-pq ci gate path/to/source --policy pq-transition \
    --usage key-establishment --mode enforce --fail-on DENIED
./target/release/horizon-pq ci --help
./target/release/horizon-pq radar probe localhost --port 48443 --ca-file ca.pem
./target/release/horizon-pq radar --help
./target/release/horizon-pq lab compare --scenario baseline --runs 3
./target/release/horizon-pq lab --help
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
| `horizon-pq migrate assess <ALGORITHM> --usage <USAGE> [HNDL]` | migration guidance on stdout | 0, whatever the outcome |
| `horizon-pq migrate analyze <DIRECTORY> [--usage <USAGE>] [HNDL]` | directory guidance on stdout | 0 (complete) or 1 (incomplete) |
| `horizon-pq migrate --help` | migrate help on stdout | 0 |
| `horizon-pq policy list\|show <PROFILE>` | profiles or one profile's rules on stdout | 0 |
| `horizon-pq policy check <PROFILE> <ALGORITHM> --usage <USAGE>` | advisory evaluation on stdout | 0, whatever the outcome |
| `horizon-pq policy scan <PROFILE> <DIRECTORY> [--usage <USAGE>]` | directory evaluation on stdout | 0 (complete) or 1 (incomplete) |
| `horizon-pq policy --help` | policy help on stdout | 0 |
| `horizon-pq ci gate <DIRECTORY> --policy <PROFILE> --usage <USAGE> --mode <MODE> [--fail-on <OUTCOME>]...` | gate report on stdout; diagnostics on stderr | 0 (nothing blocked, or `report` mode), 1 (incomplete or unreadable directory, or output write failure), 2 (usage error, unknown profile, invalid value or invalid `<DIRECTORY>`), 3 (`enforce` mode: blocked) |
| `horizon-pq ci --help` | ci help on stdout | 0 |
| `horizon-pq radar probe <HOST> --port <PORT> [--ca-file <FILE>]` | observation report on stdout | 0, whatever the classification |
| `horizon-pq radar --help` | radar help on stdout | 0 |
| `radar probe` provider, connection, verification, limit or evidence failure | error on stderr | 1 |
| `horizon-pq lab compare --scenario <SCENARIO> --runs <COUNT>` | experiment report on stdout | 0 if every attempt verified or ended by the injected condition |
| `horizon-pq lab --help` | lab help on stdout | 0 |
| `lab compare` unexpected attempt outcome | report on stdout, error on stderr | 1 |
| `lab compare` provider, laboratory or deadline failure | error on stderr | 1 |
| `horizon-pq sig keygen\|sign` | report on stdout, files in a new directory | 0 |
| `horizon-pq sig verify ...` VALID / INVALID | report on stdout | 0 / 3 |
| `sig` provider, filesystem, input or artifact failure | error on stderr | 1 |
| `horizon-pq secure encrypt\|decrypt ...` | report on stdout, file in a new directory | 0 |
| `secure` provider, filesystem, certificate, profile, decryption or publication failure | error on stderr | 1 |
| `horizon-pq proof create\|sign ...` | report on stdout, bundle in a new directory | 0 |
| `horizon-pq proof verify ...` | verification report on stdout | 0 (all checks passed) |
| `proof` provider, filesystem, incomplete scan, invalid bundle or failed verification | error on stderr | 1 |
| unknown algorithm identifier or `policy` profile | error on stderr | 2 |
| `scan`, `risk scan`, `migrate analyze` or `policy scan` directory missing, not a directory, or a symbolic link | error on stderr | 2 |
| `scan`, `risk scan`, `migrate analyze` or `policy scan` directory cannot be accessed or read | error on stderr | 1 |
| missing, duplicate or invalid `risk` scenario option | error and usage on stderr | 2 |
| missing, duplicate or invalid `migrate` or `policy` option, or incomplete HNDL scenario | error and usage on stderr | 2 |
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

`migrate` maps an algorithm and a **declared** usage (`signature`,
`key-establishment`, `encryption`, `hashing`, `unknown`) to one of six
outcomes by ordered rules; a usage is never inferred from files, and RSA with
unknown usage asks for confirmation. The optional HNDL scenario (all four of
`--confidentiality-years`, `--migration-years`, `--horizon-years`,
`--exposure`, or none) reuses the `risk` rules and never changes the
migration outcome. A directory with zero findings is not reported as
migration-complete or quantum-safe. See [docs/MIGRATION.md](docs/MIGRATION.md).

`policy` evaluates an algorithm and a **declared** usage against the profiles
`compatibility`, `pq-transition` and `pq-preferred` by ordered rules and
reports `PERMITTED`, `RESTRICTED`, `DENIED`, `CONTEXT_REQUIRED` or
`INCOMPATIBLE_USAGE`. `RESTRICTED` is not permission, `CONTEXT_REQUIRED` is
never a positive verdict, and a directory with zero findings is not reported
as compliant or secure. It never runs OpenSSL and changes no other command.
See [docs/POLICY.md](docs/POLICY.md).

`radar probe` connects to the host and port you name; probe only endpoints
you are authorized to connect to. It needs OpenSSL 3.5.0 or later at run
time (verified with 4.0.3 on Fedora 45) and trusts the `openssl` executable
found on your `PATH`. See [docs/RADAR.md](docs/RADAR.md).

`lab compare` takes one of the scenarios `baseline`, `latency`, `chunking`,
`byte-budget` or `disconnect` and 1 to 20 runs per group. It has the same
provider requirement and connects to nothing outside your host. See
[docs/LAB.md](docs/LAB.md).

## Documentation

- [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md): current design and principles.
- [docs/DEVSECOPS.md](docs/DEVSECOPS.md): CI policy gate, exit statuses,
  limitations and pipeline examples.
- [docs/DISCOVERY.md](docs/DISCOVERY.md): discovery engine, limits and
  limitations.
- [docs/KEM.md](docs/KEM.md): ML-KEM operations, artifacts, implicit
  rejection, trust assumptions and limitations.
- [docs/SIGNATURE.md](docs/SIGNATURE.md): ML-DSA operations, signing mode,
  verification outcomes, artifacts, trust assumptions and limitations.
- [docs/SECURE_DATA.md](docs/SECURE_DATA.md): CMS file encryption profile,
  profile validation, authenticated plaintext publication, trust and
  limitations.
- [docs/LAB.md](docs/LAB.md): TLS experiment laboratory, scenarios,
  measurements and limitations.
- [docs/RADAR.md](docs/RADAR.md): TLS 1.3 negotiation inspector, provider
  contract, trust and limits.
- [docs/MIGRATION.md](docs/MIGRATION.md): migration analysis model, rules,
  candidate limits, sources and limitations.
- [docs/POLICY.md](docs/POLICY.md): advisory policy profiles, rule matrix,
  outcomes, coverage and limitations.
- [docs/PROOF.md](docs/PROOF.md): migration evidence bundles, manifest v1,
  signing and verification semantics and limits.
- [docs/REGISTRY.md](docs/REGISTRY.md): cryptographic registry specification
  and sources.
- [docs/RISK.md](docs/RISK.md): HNDL assessment model, rules, sources and
  limitations.
- [docs/ROADMAP.md](docs/ROADMAP.md): missions and their status.
- [docs/SECURITY_QUALIFICATION.md](docs/SECURITY_QUALIFICATION.md): internal
  security qualification, residual risks and limits.
- [docs/releases/v0.1.0.md](docs/releases/v0.1.0.md): v0.1.0 release notes.
- [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md): threat model.
- [SECURITY.md](SECURITY.md): security status and vulnerability reporting.

## Security limitations

- Pre-alpha: no production-qualified cryptographic protection, no FIPS module
  validation, no compliance claim and no independent third-party certification.
- Private keys are stored unencrypted; keys, recovered plaintext and staging
  files are protected only by file permissions and are not securely erased.
- The host, the `openssl` provider on `PATH` with its configuration and trust
  store, and the directories you use are trusted.
- Discovery and CI gate findings are textual matches, not proof of use, and
  discovery is not complete.
- Verifying an evidence bundle does not prove that a migration is complete.

See [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md) for the assumptions and
residual risks of each command.

## Deferred: hybrid cryptography

A standalone hybrid KEM is **deferred and not implemented**. The hybrid TLS
group `X25519MLKEM768` appears only in the `radar` observation and the `lab`
experiment, where OpenSSL performs it.

## Contributing and reporting

Changes are accepted through reviewed pull requests; do not push directly to
`main`. Releases are made only with the maintainer's authorization. Report
vulnerabilities as described in [SECURITY.md](SECURITY.md), never in a public
issue.

## License

Licensed under the Apache License, Version 2.0. See [LICENSE](LICENSE).
