# Threat Model

This is the threat model for HORIZON-PQ `0.3.0`. It covers the engineering
foundation, the cryptographic registry, the textual discovery scanner
(HPQ-S02), the HNDL assessment (HPQ-S03), the TLS 1.3 negotiation
inspector (HPQ-S04) and the local TLS experiment laboratory (HPQ-S05), and will be revised when an approved mission changes
what the software does.

## Scope

Version `0.3.0` is a command-line program that prints help or version text,
informational metadata from a built-in, read-only cryptographic algorithm
registry (see [REGISTRY.md](REGISTRY.md)), a discovery report produced by
`scan` (see [DISCOVERY.md](DISCOVERY.md)) and HNDL planning indicators
produced by `risk` for an operator-declared scenario (see
[RISK.md](RISK.md)). Since HPQ-S06, `migrate` (see
[MIGRATION.md](MIGRATION.md)) prints migration investigation guidance from an
operator-declared usage, optionally from the textual findings of a directory
scan. Since HPQ-S02 the scope includes **reading untrusted
local files and paths**: `scan`, and since HPQ-S03 `risk scan` and since
HPQ-S06 `migrate analyze`, lists
directories and reads allowlisted files, read-only, below a directory the
user names. `registry`, `scan`, `risk` and `migrate` are offline and start no
subprocess. Since HPQ-S04, `radar probe` (see [RADAR.md](RADAR.md)) is the
only command that reaches other hosts: it runs the local OpenSSL executable,
which performs one TLS 1.3 handshake with a host and port the user names.
Since HPQ-S05, `lab compare` (see [LAB.md](LAB.md)) runs OpenSSL servers and
clients on IPv4 loopback with its own relay between them, and writes
ephemeral certificates and a throwaway key to a private temporary directory.
Since HPQ-S07, `kem` (see [KEM.md](KEM.md)) runs the OpenSSL executable to
generate ML-KEM keys, encapsulate and decapsulate, and writes private keys,
ciphertexts and shared secrets into new directories the user names.
Since HPQ-S08, `sig` (see [SIGNATURE.md](SIGNATURE.md)) does the same for
ML-DSA: it generates keys and signatures into new directories the user
names, and `sig verify` writes nothing.
Since HPQ-S10, `secure` (see [SECURE_DATA.md](SECURE_DATA.md)) runs the
OpenSSL executable to create and open CMS AuthEnvelopedData envelopes and
writes an envelope or the recovered plaintext into a new directory the user
names.
Since HPQ-S12, `proof` (see [PROOF.md](PROOF.md)) creates, signs and verifies
offline evidence bundles through the same executable, writing new private
directories the user names (`proof verify` writes only a private temporary
snapshot that it removes).
Since HPQ-S13, `ci gate` (see [DEVSECOPS.md](DEVSECOPS.md)) reads a
directory like `scan` and sets an exit status for the invoking pipeline; it is
offline, starts no subprocess and writes no file.
Since HPQ-S16, new in v0.2.0, `quantum` (see
[QUANTUM.md](QUANTUM.md)) simulates small circuits in memory from its
arguments alone.
Since HPQ-S17, also new in v0.2.0, `entropy` (see [ENTROPY.md](ENTROPY.md))
reads one operator-named file or `/dev/urandom` and prints aggregate
statistics; it starts no subprocess and writes no file.
Since HPQ-S18, also new in v0.2.0, `resilience` (see
[RESILIENCE.md](RESILIENCE.md)) runs fixed experiments on throwaway keys and
synthetic data through the `kem`, `sig`, `secure` and `proof` operations, in a
private temporary directory that it removes; it takes no operator file.
HORIZON-PQ implements no cryptography itself and writes no other files.

## Security assumptions

- The program runs on a trusted Linux x86-64 host with an uncompromised
  operating system, Rust toolchain and standard library.
- The Rust toolchain used to build the binary is obtained from official
  sources.
- Users understand that the project is experimental, pre-alpha software that
  provides no production-qualified cryptographic protection.
- The scanned tree is not concurrently modified by an adversary while it is
  scanned.
- The scanner is run as an ordinary user, never with elevated privileges.
- For `radar`: the `openssl` executable found on the invoking user's `PATH`,
  its system configuration, libraries and default trust store are trusted,
  and the user is authorized to connect to the probed endpoint.
- For `lab`: the same trust in `openssl`; the system temporary directory is
  not controlled by an adversary with the user's privileges, and the host is
  not shared with untrusted users.

## Assets

- **Source code and history integrity**: the repository content and its Git
  history.
- **Build integrity**: the binary built from that source, and the committed
  `Cargo.lock`.
- **Accuracy of security claims**: documentation must not overstate what the
  project provides; misleading claims could cause users to rely on it.
- **Registry metadata accuracy**: the purposes, standardization status,
  quantum classification, security categories, references and notes shown by
  the registry.
- **Confidentiality of scanned source**: the content of files the scanner
  reads (which may include secrets).
- **Host resources**: memory, CPU time and file descriptors used by a scan.
- **Terminal integrity**: the user's terminal, which displays names taken
  from the scanned tree and text derived from a probed server.
- **Accuracy of migration guidance**: `migrate` must never present a textual
  match as confirmed use, a candidate as a drop-in replacement, a missing
  context as low risk, an empty scan as migration-complete or quantum-safe, or
  an algorithm standard as a validated implementation.
- **Accuracy of observations**: a `radar` report must never present a
  failed, unverified or classical handshake as verified or hybrid. The same
  holds for `lab`, which must also never present an injected termination as a
  cryptographic failure.

## Trust boundaries

- **Command-line arguments → program**: arguments are untrusted input.
- **Scanned filesystem → program**: file names, file types, directory
  structure and file contents under the scanned directory are untrusted
  input.
- **Program → stdout/stderr**: output streams may be closed, full or
  redirected.
- **Network peer → provider → program**: for `radar`, the server, its
  certificate, name resolution and the network path are untrusted; so is the
  provider's output text, which can contain data from the server.
- **Program → provider executable**: arguments and environment passed to
  `openssl`.
- **Local processes → laboratory sockets**: any local process can connect to
  the loopback ports of a running `lab compare`.
- **Contributors → repository**: by project convention, changes are
  proposed through pull requests and reviewed before merging. This is not
  yet technically enforced (no branch protection is configured).
- **Toolchain → binary**: the build trusts the Rust toolchain; there are no
  third-party crates.

## Potential threats

| Threat | Current mitigation |
|---|---|
| Malformed or non-UTF-8 arguments cause a panic or undefined behavior | Arguments read with `args_os()`; anything outside the documented commands is rejected with exit code 2; unsafe code is forbidden. |
| Output write failure causes a panic or a misleading success status | Write errors are handled and reported with exit code 1. |
| Supply-chain compromise through dependencies | No third-party dependencies; `Cargo.lock` committed; builds use `--locked`. |
| Secrets or machine-specific data committed to the repository | Review of tracked files before release; local tooling is excluded from version control. |
| Users rely on the project for protection it does not provide | Documentation states the experimental status and that the project performs experimental ML-KEM operations through OpenSSL but provides no production-qualified cryptographic protection; no FIPS validation or certification is claimed. |
| `kem`: secret exposure through permissive files, overwrite or leftovers | Output directory must be new and is created 0700; every file is pre-created empty with mode 0600 before the provider writes; no overwrite or force; on failure only files this operation created are removed, then the directory; the umask is never changed. Secure erasure is not claimed. |
| `kem`: secrets in output, arguments or environment | Keys and secrets are only file paths; Rust never reads private keys or shared secrets; provider stdout and stderr are never printed; the provider runs with an empty environment. |
| `kem`: a non-ML-KEM key accepted (`pkeyutl -encap` also works with X25519 and RSA) | The provider type check (`pkey -text_pub` first line) is mandatory before encapsulation and decapsulation; a private key PEM in the public slot is rejected. |
| `kem`: decapsulation completion mistaken for agreement | Implicit rejection is documented and tested; reports state `Agreement: NOT VERIFIED`; no authentication or key confirmation is claimed. |
| `kem`: hostile input files or a hostile `PATH` provider | Symbolic links, special files and inputs over 16384 bytes are rejected; paths are absolute so none starts with `-`; calls are bounded (10 s, 262144 bytes). The `openssl` on `PATH` is trusted, and so is the parent directory (no concurrent hostile mutation). |
| `sig`: a false VALID outcome | VALID needs provider exit code 0 and stdout exactly `Signature Verified Successfully` + newline after input and key-type checks; every other result is INVALID (exact failure contract) or exit 1; fake-provider tests cover wrong stdout, other exit codes, timeout and overflow. A hostile provider is out of scope. |
| `sig`: a non-ML-DSA key accepted (`pkeyutl -sign -rawin` also works with Ed25519 and RSA) | The provider type check (`pkey -text_pub` first line) is mandatory before signing and verifying; a private PEM in the public slot is rejected by the PEM header check. |
| `sig`: secrets or message contents in output | Reports show paths and sizes only; Rust never reads private keys, signatures or messages; provider stdout and stderr are never printed; all paths are escaped. |
| Incorrect or outdated classification misleads users | Metadata taken from authoritative sources (NIST FIPS and SP publications, IETF RFCs) with a recorded verification date; independent review of the metadata; unit tests pin every entry's quantum classification and integration tests pin the exact output of the list and of selected entries; output states that the registry is informational only and that standardization is not validation or certification. |
| Terminal or control-character injection through file names or arguments (escape sequences, bidirectional controls, invalid UTF-8) | Every displayed path and echoed argument is escaped from its raw bytes (`\\`, `\u{X}`, `\xHH`); output is printable ASCII only. Before HPQ-S03, root and `registry` diagnostics echoed arguments with only invalid UTF-8 replaced, so control characters in an argument reached stderr; they now use the same escaping as `scan` and `risk`, with regression tests. |
| Symbolic link escape out of the scanned tree, or link loops | Symbolic links are never followed: a symbolic link given as the directory is rejected (checked with `lstat`, trailing slashes ignored), and links inside the tree are skipped without being opened. |
| Misleading migration guidance (wrong candidate for a purpose, a KEM presented as public-key encryption, an assumed usage, a verdict from an empty scan) | Ordered rules M1-M6 pinned by an 80-cell unit test; the usage is only operator-declared, never inferred; RSA with unknown usage asks for confirmation; fixed texts cite NIST IR 8547, NIST SP 800-227 and RFC 10024 and state that candidates are not drop-in replacements; zero findings print an explicit no-verdict statement; the HNDL outcome cannot change the migration outcome; no dates or deadlines are printed. |
| Resource exhaustion through huge, deep or wide trees, large files or many matches | Limits on directory depth (64), directory entries (100000), eligible files (10000), file size (1 MiB, enforced on the actual read), total bytes read (64 MiB) and findings (10000); reaching a limit stops the scan and is reported as incomplete. |
| Blocking or side effects from special files (FIFOs, devices, sockets) | Entries that are not regular files or directories are skipped and never opened; an opened file that is not a regular file is not read. |
| Secret leakage through scanner output | The report never contains file content, snippets or matched lines; only identifier, quantum class, evidence kind, relative path and line number. No root path is printed and nothing is stored or sent. |
| Misinterpretation of findings as proof of use, vulnerability or safety | Every report ends with a limitations notice; findings are labelled `textual-match`; [DISCOVERY.md](DISCOVERY.md) documents false positives and negatives. |
| Misinterpretation of a `risk` outcome as a verdict of safety, a risk score, an exploitability finding or a compliance judgment | Fixed rationale per rule and a fixed limitations notice in every report; no outcome says "secure"; unknown usage, exposure or class yields `INSUFFICIENT_CONTEXT`, never a low-risk outcome; no scores or probabilities; `risk scan` warns that one shared scenario was applied to textual matches; [RISK.md](RISK.md) defines every outcome. |
| Misuse of the horizon Z as a forecast of when a cryptographically relevant quantum computer will exist | Z is required from the operator, has no default and is never predicted or suggested; reports label it "hypothetical, not a prediction"; [RISK.md](RISK.md) states that it is an assumption. |
| Argument or shell injection through the host or CA path | No shell; fixed provider arguments; the host is restricted to a DNS name or IPv4 unicast address and cannot start with `-`; host and CA path are single arguments; no user-supplied provider options. |
| `radar` used to scan networks | One host and one port per invocation; no lists, ranges, wildcards, retries or parallel probes. This does not stop a script from calling it repeatedly. |
| A handshake the server rejects afterwards for lack of a client certificate is reported as completed | Any client certificate request fails the probe, including optional ones (see [RADAR.md](RADAR.md)). |
| Impersonated endpoint reported as verified | The provider must verify the chain and the DNS name or IPv4 address and abort on error; no bypass option; a report needs exit status 0, `Verification: OK` and, for names, a matched peer name. |
| False hybrid or classical classification from malformed, duplicated, partial or hostile provider output | Evidence requires TLS 1.3, no repeated field and exactly one group line; exact-match mapping of six groups, anything else is `UNKNOWN_GROUP`; output beyond the limits is discarded, never parsed. |
| TLS secrets exposed through the environment or provider options | Empty environment (no `SSLKEYLOGFILE`, `OPENSSL_CONF` or `OPENSSL_MODULES`); no key log, session, message dump or client credential options; no application data sent. |
| Hanging or unbounded provider output exhausts time or memory | 10 s deadline and 256 KiB capture limit per run; the child is killed and reaped. |
| Terminal injection through certificate or provider text | Every displayed value from the provider, host or CA path is escaped; raw provider output is not printed. |
| A hybrid result is read as complete post-quantum security | Each report states that authentication algorithms are not assessed and lists what one observation does not show. |
| `lab` used against other systems | No host, port, file or provider option; both listeners and the client are fixed to 127.0.0.1 with kernel-chosen ports. |
| False successful or false hybrid laboratory result | Each attempt needs a successful client exit, TLS 1.3, verification of the laboratory chain and address, and exactly the requested group; both sides offer only that group; a client certificate request is never a success; an injected condition takes precedence over anything the client printed. |
| Laboratory key exposure or use of a global trust store | Directory created anew with mode 0700, never reused or followed; CA key deleted after signing; directory removed on every handled path; the client trusts only the laboratory CA; no trust store is changed. |
| TLS interception by the relay | The relay copies opaque bytes; it has no keys and no TLS code. |
| Another process's connection judged as the client's | The relay accepts once and keeps its listener open until the client has finished, so a queued client is never reset and ends as a laboratory failure; a client that reports a failed TCP connect is one too, before any outcome. |
| Laboratory files created in the working directory | A relative temporary directory is refused. |
| Hanging or unbounded experiment | Run count, overall, attempt, step and socket deadlines; output and forwarded-byte limits; sequential attempts; servers killed and reaped and relay threads joined (the server output reader is not joined). |
| Laboratory results read as network or production conclusions | Every report ends with measurement notes; [LAB.md](LAB.md) separates stream chunking, artificial delay and stream limits from real network behavior. |
| `ci`: a job passing although the evaluation was not completed or blocking was misconfigured | Incomplete scans exit 1 and never report `PASS`; `enforce` requires an explicit `--fail-on`; `report` rejects `--fail-on`; unknown, duplicate or missing arguments exit 2 before anything is scanned; an output write failure exits 1. |
| Unreviewed or malicious changes | By project convention, changes are proposed through pull requests and reviewed before merging; this is not yet technically enforced (no branch protection is configured). |

## Limitations

- No independent security audit has been performed.
- The project has not been validated or certified under FIPS 140-3, FIPS 203,
  FIPS 204, FIPS 205 or any other standard or program.
- Only Linux x86-64 is tested.
- The registry is a snapshot verified on 2026-12-08. It can become outdated
  when standards are revised, withdrawn or corrected, or when new
  cryptanalysis is published, until it is reviewed again.
- Private vulnerability reporting is available when the repository's
  **Security** tab shows **Report a vulnerability**; if that button does not
  exist, no private channel is operational yet (see
  [SECURITY.md](../SECURITY.md)).

### Residual risks of `scan`

- **TOCTOU**: an entry's type is checked before it is opened. If an
  adversary modifies the tree during a scan, a file swapped for a symbolic
  link could be followed, and a FIFO swapped in after classification could
  block `open`. Not mitigated; the tree is assumed not to be concurrently
  modified by an adversary.
- **Ancestor symbolic links**: only the final component of the directory
  argument is checked; symbolic links in its parent components are followed
  by the operating system.
- **Access times**: reading files and listing directories may update access
  times, depending on mount options. Contents, modification times and
  permissions are not changed.
- **Privileges**: running the scanner with elevated privileges would let it
  read files the user could not; it must be run as an ordinary user.
- **File names and line numbers** in a report can themselves reveal
  information about the scanned source.

### Residual risks of `radar`

- **Provider substitution**: a malicious or modified `openssl` earlier on
  `PATH` can run arbitrary code as the user and forge any report.
- **System configuration**: the provider's system-wide configuration and
  default trust store can change what is offered or accepted.
- **Output wording**: the evidence format is not a stable OpenSSL
  interface.
- **Disclosure**: a probe reveals the user's address to the endpoint and the
  name to DNS resolvers; the server name is sent in clear text (SNI).
- **Internal destinations**: any address the user can reach may be named,
  including loopback and private ones. Software that passes untrusted host
  input to `radar` must restrict it.
- **Multiple addresses**: the provider may try several resolved IPv4
  addresses in turn until one accepts TCP (never a repeated handshake), and
  the report does not show which one answered.
- **Descendant processes**: only the provider process is killed on a limit.
- **Mutual TLS**: endpoints that request a client certificate cannot be
  observed. Detection relies on the provider printing the request.
- **Rejection after the handshake**: a completed report does not show that
  the server would go on to accept the connection or any request.
- **One observation**: a result does not describe other connections.

### Residual risks of `lab`

- **Provider substitution** and **system configuration**: as for `radar`.
- **Local interference**: another local process can connect to a loopback
  port during an attempt. One that wins the relay's single accept sees only an
  opaque relay to the laboratory server; the real client stays queued and the
  command ends as a laboratory failure (exit 1) after up to the client
  deadline. It can deny an experiment, but cannot produce a verified result.
- **Abrupt termination**: a signal or power loss can leave the temporary
  directory with its one-day laboratory key.
- **Descendant processes**: only the provider process itself is killed.
- **Client view**: a verified attempt does not show that the server completed
  the handshake.

### Residual risks of `kem`

- **Descendant processes**: on a timeout or output overflow only the provider
  process HORIZON-PQ started is killed and reaped; processes the provider
  itself starts are not tracked and may outlive it.
- **Unencrypted private keys**: `private.pem` is protected by file permissions
  only; no password protection, no secure erasure, no memory zeroization.
- **Cleanup**: best effort; a crash or kill can leave a partial directory.
- **PATH and input trust**: every absolute `PATH` entry and the resolved
  `openssl` must be trusted (a hijack controls all provider output and sees
  the private-key path); input files and their directories are trusted, and
  the Rust checks have a check-then-use window against the provider.
- **Trusted provider and parent directory**: a malicious `openssl` on `PATH`
  or a concurrent attacker with the same user's rights in the parent
  directory is not defended against; race-free confinement is not claimed.
- **No agreement proof**: implicit rejection means decapsulation succeeds
  without an error and may yield a different shared secret on a modified
  ciphertext or wrong key.
- **Application checks only**: key mathematics are validated by the provider.

### Residual risks of `sig`

- The residual risks of `kem` (descendant processes, unencrypted private
  keys, best-effort cleanup, PATH and input trust, trusted provider and parent
  directory) apply unchanged. A hostile provider can report any signature as
  VALID.
- **INVALID is coarse**: it means verification did not succeed for
  well-formed, type-checked inputs and may include an internal provider
  verification error, so INVALID alone does not prove tampering; a mathematically invalid
  signature cannot be told from a failure inside that call.
- **No identity**: a VALID signature binds nothing to a real-world signer;
  there are no certificates, trust or revocation.
- **Key type**: `pkeyutl -sign` also works with Ed25519 and RSA keys; the
  provider type check is mandatory and tested.
- **Hedged signing**: signatures of one message differ by design.

### Residual risks of `secure`

- The residual risks of `kem` (descendant processes, unencrypted private
  keys, best-effort cleanup, PATH and input trust, trusted provider and parent
  directory) apply unchanged. A hostile provider can produce any envelope or
  plaintext, and a hostile same-user process can read the private staging
  files.
- **Provider does not enforce the profile**: OpenSSL decrypts CBC, other
  parameter sets and extra recipients. The fixed, offset-chained `asn1parse`
  inspection contract is the only enforcement; it is not a general ASN.1
  parser and trusts the provider's structure dump.
- **Unauthenticated plaintext**: recovered plaintext is staged privately and
  published by a no-overwrite hard link only after provider success, a regular
  0600 staging file and the exact expected size. Abrupt termination may leave
  private staging files.
- **No sender authentication**: anyone with the recipient certificate can
  create a valid envelope; decryption is not signature verification.
- **No recipient trust**: only key type, key usage and expiry are checked; the
  chain, trust anchor, revocation and not-before date are not.
- **No forward secrecy**; no secure erasure; key files are unencrypted.
- Decryption failure is reported conservatively and is not proof of tampering.

### Residual risks of `migrate`

- **One shared usage**: `migrate analyze` applies one declared usage to every
  textual finding, so a tree that mixes uses gets outcomes that hold only
  where the declaration is true; the report warns about this.
- **Operator-declared inputs**: the usage and the HNDL scenario are
  assertions by the operator and are not verified.
- **Guidance currency**: the fixed texts follow the cited sources as of
  2026-12-08 and can become outdated when those are revised.
- **Residual risks of `scan`** apply to `migrate analyze` (TOCTOU, ancestor
  symbolic links, access times, privileges, file names in reports).

### Residual risks of `policy`

- An outcome is a project-defined advisory label derived from the identifier
  and a declared usage. A wrong or hostile declared usage yields a wrong
  outcome; `PERMITTED` is not a security guarantee and `RESTRICTED` is not
  permission. `CONTEXT_REQUIRED` is deliberately never positive.
- The profiles are HORIZON-PQ experimental internal policies, not NIST,
  CNSA, government or regulatory profiles; they certify nothing.
- `policy scan` findings are textual matches: a reference may not be real
  use, real use may not be found, and a directory without findings is not
  evidence of compliance or security.
- Implementation coverage is static; provider status is `NOT_CHECKED` or
  `NOT_APPLICABLE`, never `AVAILABLE`. Policy commands start no subprocess,
  open no network connection and write no file, so a hostile provider on
  `PATH` is not reachable from them.
- Hybrid constructions are not modeled (HPQ-S09 deferred).
- `policy` enforces nothing and other commands ignore the policy; only
  `ci gate` turns outcomes into an exit status.

### Residual risks of `ci`

- **Textual evidence**: the gate can block on a comment and pass code that
  uses an algorithm without naming it. A passing gate is not evidence of
  security or compliance.
- **Evasion**: whoever writes the scanned tree can avoid a match, or place it
  in a skipped entry (hidden, symbolic link, excluded directory, unsupported
  extension, over 1 MiB). Skipped entries do not make the scan incomplete.
- **Operator-declared usage**: one usage applies to every finding; a wrong
  declaration yields wrong outcomes.
- **Pipeline control**: whoever can change the pipeline definition, the gate
  script or the binary can disable the gate, and so can a pipeline that
  discards the exit status.
- **Residual risks of `scan`** apply to `ci gate`.

### Residual risks of `proof`

- A bundle binds the generated reports, not the scanned source tree.
  Verification does not rerun discovery: it does not show that the source is
  unchanged, that findings are real or complete, or that a migration happened.
  Zero findings is not evidence of no cryptography.
- A valid signature authenticates the exact manifest bytes relative to the
  operator-supplied public key. It does not establish who holds the key. A
  public key supplied by an attacker verifies an attacker's bundle. The
  declared policy, usage, HNDL values and producer version are operator input
  and are not verified.
- SHA-256 and ML-DSA are provided by the `openssl` on `PATH`; a hostile
  provider can report any digest or verification result. The parsing of its
  replies is exact (32 digest bytes, two exact verification texts), which
  rejects ambiguity but not a lying provider.
- A signature failure may include an internal provider error and alone does
  not prove tampering.
- Snapshots narrow the window between checking and using a file but a hostile
  concurrent writer to the bundle, the output parent or the temporary
  directory is out of scope. Cleanup removes only files the operation created
  and is not secure erasure.
- Reports contain relative paths and line numbers of the scanned tree (never
  snippets); a bundle shared outside the organization discloses that
  structure. Key files are never read by Rust beyond metadata, never printed.

### Residual risks of `quantum`

- Its only input is the argument list. It reads no file or environment
  variable, starts no process, opens no socket, writes no file and draws no
  randomness.
- Work is bounded by 20 qubits (a 16 MiB state vector), 100 gates and 32 listed
  states. Repeated or concurrent invocations are not limited.
- **Mistaken for security**: printed probabilities are deterministic classical
  computation, not entropy. They must not be used as keys, seeds or evidence
  that anything is secure or insecure.
- Results are floating-point approximations, tested on small reference cases
  only; they are not a proof of correctness for every circuit.

### Residual risks of `entropy`

- **Mistaken for certification**: the statistics are descriptive. A uniform,
  fully predictable sequence reaches the maximum values, so no value shows
  that data or a source is unpredictable, and none may authorize keys.
- **Disclosure through aggregates**: the histogram, counts and run lengths
  reveal information about the input; for short or structured files, much of
  it. The report also shows the file path. Use synthetic or non-sensitive
  data.
- The final path component is checked and not followed, and the opened file
  must be the one checked; parent directories are trusted. This is not
  race-free. The open is non-blocking, so a FIFO swapped in between check and
  open is rejected instead of blocking the command; concurrent modification
  that keeps the size is not detected.
- The sample stays in process memory only as a 64 KiB read buffer and
  counters, but it is not securely erased (nor are operating-system caches).
- `/dev/urandom` is the kernel CSPRNG, trusted as part of the host; its output
  is not raw physical entropy.
- Work is bounded at 16 MiB per source; repeated or concurrent invocations are
  not limited.

### Residual risks of `resilience`

- **Mistaken for certification**: the scenarios are a few fixed changes. A
  run with only expected observations does not show that an algorithm, the
  provider or HORIZON-PQ is secure or resists attacks.
- **Refusals**: `REFUSED_BY_PROVIDER` rests on the provider's exit status and
  message and may include an internal provider error; it alone does not prove
  tampering. A profile rejection does not exercise authenticated decryption.
  At C3, `asn1parse` exit status 1 counts as a rejection only when its stderr
  holds nothing but ASN.1 parse errors; any other exit-1 result is an
  infrastructure failure, because the same status also means an I/O or resource
  error of the provider. This signal was measured on OpenSSL 4.0.4 only.
- **Temporary secrets**: throwaway private keys and shared secrets exist in a
  mode 0700 directory under `TMPDIR` while the command runs. A killed process
  leaves it behind, and deletion is not secure erasure.
- The `openssl` executable on `PATH`, its configuration, the host and `TMPDIR`
  are trusted. A provider that lies can produce any observation.
- The run is bounded (18 scenarios, a 10-second limit per provider call and a
  120-second limit on starting new work); an operation already started can run
  past 120 seconds, so the worst case is about 190 seconds (7 provider calls of
  at most 10 seconds each after the last check). Concurrent invocations are not
  limited.

## Security non-goals

For version `0.3.0`, HORIZON-PQ does not aim to:

- Provide production-qualified confidentiality, integrity or authenticity for
  any data. (`secure` delegates CMS encryption to OpenSSL; it does not
  authenticate senders, validate recipient certificates or provide forward
  secrecy.)
- Implement cryptographic algorithms or protocols. (`kem`, `sig` and `secure` delegate
  ML-KEM, ML-DSA and CMS to OpenSSL, `radar` and `lab` delegate TLS and certificates; none of it is
  production-qualified.)
- Assess cryptographic usage, risk or migration readiness in other systems.
  `scan` only reports textual occurrences of registry identifiers in local
  source files; it is not comprehensive and is not a semantic analysis.
  `risk` only evaluates algorithm-level metadata against a scenario the
  operator declares; `migrate` only maps registry metadata and a declared
  usage to investigation guidance and never confirms cryptographic use; it does not analyze protocols, implementations, key
  management or data flows. `radar` only reports the key agreement of one
  handshake, and `lab` only observes OpenSSL talking to itself on loopback.
- Defend against an attacker who controls the host, the operating system or
  the build toolchain.
- Resist side-channel or physical attacks.

## References

Post-quantum standards relevant to future missions:

- NIST FIPS 203, Module-Lattice-Based Key-Encapsulation Mechanism Standard:
  <https://csrc.nist.gov/pubs/fips/203/final>
- NIST FIPS 204, Module-Lattice-Based Digital Signature Standard:
  <https://csrc.nist.gov/pubs/fips/204/final>
- NIST FIPS 205, Stateless Hash-Based Digital Signature Standard:
  <https://csrc.nist.gov/pubs/fips/205/final>

These references are informational. Citing them does not imply that
HORIZON-PQ implements, conforms to, or is validated against these standards.
