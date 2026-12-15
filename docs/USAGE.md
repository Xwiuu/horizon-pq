# Command reference

Full invocation reference for `horizon-pq` 0.1.0. HORIZON-PQ is experimental,
pre-alpha software with no production-qualified cryptographic protection; do
not use it to secure data, systems or communications. See the
[README](../README.md) for an overview and installation.

`quantum`, `entropy` and `resilience` were added after the v0.1.0 release:
build from `main` to use them.

## Command families

- A built-in, read-only, informational registry of 16 classical and
  post-quantum algorithms with their standardization and quantum-exposure
  metadata, verified against authoritative sources on 2026-12-08. See
  [REGISTRY.md](REGISTRY.md).
- `horizon-pq scan <DIRECTORY>`: an offline, read-only, static textual
  search for the 16 registry identifiers in allowlisted local source files.
  A finding is textual evidence only, not proof that an algorithm is used,
  and the scan is not comprehensive. See [DISCOVERY.md](DISCOVERY.md).
- `horizon-pq risk assess|scan`: offline, deterministic, explainable
  harvest-now-decrypt-later (HNDL) migration-planning indicators for a
  scenario the operator declares. Not a prediction, risk score,
  exploitability finding or compliance judgment. See
  [RISK.md](RISK.md).
- `horizon-pq migrate assess|analyze`: offline, deterministic, explainable
  post-quantum migration investigation guidance from an operator-declared
  usage (or a textual scan with one shared usage) and an optional HNDL
  scenario. Not a migration plan, automated migration, certification or
  security guarantee; candidates are not drop-in replacements. See
  [MIGRATION.md](MIGRATION.md).
- `horizon-pq policy list|show|check|scan`: offline, deterministic, explainable
  **advisory** evaluation of an algorithm and a declared usage against three
  HORIZON-PQ experimental internal policy profiles. Policy permission,
  purpose compatibility, quantum classification, implementation coverage and
  provider status are reported separately. Not enforcement, certification,
  a compliance judgment or a security guarantee; the profiles are not NIST,
  CNSA, government or regulatory profiles. See [POLICY.md](POLICY.md).
- `horizon-pq ci gate`: an offline, read-only CI gate that turns those
  advisory outcomes for one directory scan into an exit status (`report` or
  `enforce` with explicit `--fail-on` outcomes; 3 means blocked). It enforces
  only that status for the invoking pipeline; `policy` stays advisory.
  Findings are textual matches, not confirmed vulnerabilities, and a passing
  gate is not a security approval. See [DEVSECOPS.md](DEVSECOPS.md).
- `horizon-pq radar probe`: an **active** probe that performs one verified
  TLS 1.3 handshake with one endpoint through the local OpenSSL executable
  and reports whether the negotiated key agreement group is classical,
  hybrid post-quantum or unknown. It says nothing about post-quantum
  authentication and is not a security verdict. See
  [RADAR.md](RADAR.md).
- `horizon-pq lab compare`: an experimental, local-only comparison of TLS 1.3
  handshakes with `x25519` and `X25519MLKEM768` between an OpenSSL server and
  client on 127.0.0.1, through a relay that applies one fixed stream
  scenario. Its results say nothing about real networks or production
  compatibility. See [LAB.md](LAB.md).
- `horizon-pq kem keygen|encaps|decaps`: experimental ML-KEM-512/768/1024
  key generation, encapsulation and decapsulation through the local OpenSSL
  executable (3.5.0 or later). New 0700 output directories, 0600 files, no
  overwrite. Decapsulation uses implicit rejection and does not prove
  agreement; there is no authentication or key confirmation, and private
  keys are stored unencrypted. No FIPS validation is claimed. See
  [KEM.md](KEM.md).
- `horizon-pq sig keygen|sign|verify`: experimental ML-DSA-44/65/87 key
  generation, signing and verification through the local OpenSSL executable
  (3.5.0 or later): pure ML-DSA, empty context, hedged signing. Signature
  sizes are 2420, 3309 and 4627 bytes. New 0700 output directories, 0600
  files, no overwrite; verify writes nothing and exits 3 for INVALID, which
  means verification did not succeed (it may include an internal provider
  error) and alone does not prove tampering. A valid
  signature does not establish identity or trust, and private keys are stored
  unencrypted. No FIPS validation is claimed. See
  [SIGNATURE.md](SIGNATURE.md).
- `horizon-pq secure encrypt|decrypt`: experimental authenticated file
  encryption to one recipient certificate as one fixed CMS profile
  (AuthEnvelopedData, ML-KEM-768 KEMRecipientInfo, HKDF-SHA256, AES-256 key
  wrap, AES-256-GCM) through the local OpenSSL executable (3.6.0 or later,
  requalified with 4.0.4). The envelope is
  checked against the profile before decryption, recovered plaintext is staged
  privately and published only after authentication succeeds, with no
  overwrite. It does not identify the sender, validate the recipient
  certificate chain, trust or revocation, or provide forward secrecy. No FIPS
  validation is claimed. See [SECURE_DATA.md](SECURE_DATA.md).
- `horizon-pq proof create|sign|verify`: experimental offline evidence bundles.
  `create` scans once and writes the discovery, migration and policy reports
  with a strict manifest that binds them by SHA-256; `sign` adds an ML-DSA
  signature over the exact manifest bytes; `verify` checks the digests and the
  signature against an operator-supplied public key, on private copies. SHA-256
  and ML-DSA come from the local OpenSSL executable. Verification does not
  establish the signer's identity, that the source tree is unchanged, or that a
  migration is complete; it is not a security certificate. An incomplete scan
  creates no bundle. See [PROOF.md](PROOF.md).
- `horizon-pq quantum simulate|bell`: experimental classical state-vector
  simulation of circuits with 1 to 20 qubits and at most 100 gates; it prints
  computed amplitudes and probabilities. Not quantum hardware, not cryptography and not a
  source of randomness. See [QUANTUM.md](QUANTUM.md).
- `horizon-pq entropy sample|analyze|compare`: experimental descriptive
  statistics of 1 byte to 16 MiB from `/dev/urandom`, one local file or fixed
  synthetic patterns. No randomness certification, no entropy-source
  validation and no security verdict; raw bytes are never printed. See
  [ENTROPY.md](ENTROPY.md).
- `horizon-pq resilience run --suite kem|signature|secure|proof|all`:
  experimental local experiments that compare the expected with the observed
  behaviour of the `kem`, `sig`, `secure` and `proof` operations under fixed,
  controlled changes to throwaway synthetic data. Not cryptanalysis and not a
  security certification. See [RESILIENCE.md](RESILIENCE.md).

## Network and filesystem behaviour

- `kem`, `sig`, `secure` and `proof` run `openssl` subprocesses, are offline, and write only new
  private output directories you name (`sig verify` writes nothing; `proof verify` writes only a private
  temporary snapshot that it removes).
- `resilience` runs the same subprocesses, is offline and writes only one
  private temporary directory, which it removes.
- Only `radar probe` and `lab compare` use sockets; `lab compare` uses IPv4 loopback only, `radar probe` is the only
  command that reaches other hosts, and `registry`, `scan`, `risk`,
  `migrate`, `policy`, `ci`, `quantum` and `entropy` are offline. The only other files written are the ephemeral certificates and key of
  `lab compare`, in a private temporary directory that it removes.
  `scan`, `risk scan`, `migrate analyze`, `policy scan` and `ci gate` read local files and directories (read-only) below
  the directory they are given; `radar probe` has the provider read the
  `--ca-file` and its own configuration and trust store.

## Complete walkthrough

Every input below is synthetic and created in a new temporary directory. The
keys and certificates are throwaway examples: do not reuse them, and do not
put real data through these commands. Run the blocks in a shell where `HPQ`
holds the path of the binary, as set in
[Installation](../README.md#installation).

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

## Invocations and exit codes

Paths, hosts and files in these examples are placeholders.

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
./target/release/horizon-pq quantum simulate --qubits 3 --gate H:0 --gate CNOT:0:2
./target/release/horizon-pq quantum bell
./target/release/horizon-pq quantum --help
./target/release/horizon-pq entropy sample --bytes 4096
./target/release/horizon-pq entropy analyze sample.bin
./target/release/horizon-pq entropy compare --bytes 4096
./target/release/horizon-pq entropy --help
./target/release/horizon-pq resilience run --suite all
./target/release/horizon-pq resilience --help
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
| `horizon-pq quantum simulate --qubits N [--gate SPEC]...` | simulation report on stdout | 0 |
| `horizon-pq quantum bell` | two-qubit Bell-state report on stdout | 0 |
| `horizon-pq quantum --help` | quantum help on stdout | 0 |
| `quantum` allocation or numerical failure | error on stderr | 1 |
| `horizon-pq entropy sample --bytes N` | statistics report on stdout | 0, whatever the values |
| `horizon-pq entropy analyze FILE` | statistics report on stdout | 0, whatever the values |
| `horizon-pq entropy compare --bytes N` | five-source report on stdout | 0, whatever the values |
| `horizon-pq entropy --help` | entropy help on stdout | 0 |
| `entropy analyze` file missing, a symbolic link, not a regular file, empty or over 16 MiB | error on stderr | 2 |
| `entropy` open, read, changed-file, random-source, numerical or output failure | error on stderr | 1 |
| `horizon-pq resilience run --suite SUITE` | report on stdout | 0 (all as expected) or 3 (unexpected observation) |
| `horizon-pq resilience --help` | resilience help on stdout | 0 |
| `resilience` provider, timeout, output limit, filesystem, cleanup or failed control | partial report on stdout, error on stderr | 1 |
| unknown algorithm identifier or `policy` profile | error on stderr | 2 |
| `scan`, `risk scan`, `migrate analyze` or `policy scan` directory missing, not a directory, or a symbolic link | error on stderr | 2 |
| `scan`, `risk scan`, `migrate analyze` or `policy scan` directory cannot be accessed or read | error on stderr | 1 |
| missing, duplicate or invalid `risk` scenario option | error and usage on stderr | 2 |
| missing, duplicate or invalid `migrate` or `policy` option, or incomplete HNDL scenario | error and usage on stderr | 2 |
| any other, missing or additional argument | error and usage on stderr | 2 |
| stdout cannot be written | nothing (`entropy` and `resilience`: error on stderr) | 1 |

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
[REGISTRY.md](REGISTRY.md) for the entries, classification
semantics, sources and limitations.

`scan` reports where registry identifiers appear as text. It does not parse
code, follow imports or interpret library APIs, never prints file contents,
and skips hidden entries, symbolic links, common build and dependency
directories, special files, files over 1 MiB and files with other
extensions. A quantum class describes the algorithm, not the scanned
application. See [DISCOVERY.md](DISCOVERY.md) for the exact rules,
limits and false positives and negatives.

`risk` applies fixed, ordered rules to registry metadata and the declared
scenario (confidentiality lifetime X, migration duration Y, hypothetical
quantum-threat horizon Z, capture exposure, usage). The horizon is an
assumption supplied by the operator, never a forecast by the tool, and no
outcome means that anything is secure. `risk scan` applies one shared
scenario to every textual finding. See [RISK.md](RISK.md) for the
rules, outcomes, sources and limitations.

`migrate` maps an algorithm and a **declared** usage (`signature`,
`key-establishment`, `encryption`, `hashing`, `unknown`) to one of six
outcomes by ordered rules; a usage is never inferred from files, and RSA with
unknown usage asks for confirmation. The optional HNDL scenario (all four of
`--confidentiality-years`, `--migration-years`, `--horizon-years`,
`--exposure`, or none) reuses the `risk` rules and never changes the
migration outcome. A directory with zero findings is not reported as
migration-complete or quantum-safe. See [MIGRATION.md](MIGRATION.md).

`policy` evaluates an algorithm and a **declared** usage against the profiles
`compatibility`, `pq-transition` and `pq-preferred` by ordered rules and
reports `PERMITTED`, `RESTRICTED`, `DENIED`, `CONTEXT_REQUIRED` or
`INCOMPATIBLE_USAGE`. `RESTRICTED` is not permission, `CONTEXT_REQUIRED` is
never a positive verdict, and a directory with zero findings is not reported
as compliant or secure. It never runs OpenSSL and changes no other command.
See [POLICY.md](POLICY.md).

`radar probe` connects to the host and port you name; probe only endpoints
you are authorized to connect to. It needs OpenSSL 3.5.0 or later at run
time (verified with 4.0.3 on Fedora 45, partly re-observed with 4.0.4) and trusts the `openssl` executable
found on your `PATH`. See [RADAR.md](RADAR.md).

`lab compare` takes one of the scenarios `baseline`, `latency`, `chunking`,
`byte-budget` or `disconnect` and 1 to 20 runs per group. It has the same
provider requirement and connects to nothing outside your host. See
[LAB.md](LAB.md).
