# Security qualification (experimental release candidate, 0.1.0)

Qualification date: 2026-12-14.

This records an internal qualification of the experimental product. It is not
a third-party security audit, a certification, a compliance judgment or a
statement that the software is safe for production use.

## Scope

Every product module (`main`, `registry`, `discovery`, `risk`, `migration`,
`policy`, `radar`, `lab`, `kem`, `signature`, `secure`, `proof`, `ci`), the
relevant integration tests and the security statements in the documentation.
The work added no feature, command or option.

## Environment

| Item | Value |
|---|---|
| Platform | Linux x86-64 |
| Toolchain | rustc and cargo 1.97.1 |
| Provider for the audit and acceptance | OpenSSL 4.0.3 (distribution package `4.0.3-1.fc45`) |
| Provider requalification | OpenSSL 4.0.4 (distribution package `4.0.4-1.fc45`), see below |
| Third-party Rust dependencies | none; `unsafe_code = "forbid"` |

## Methodology

1. A security audit of the baseline source tree (git tree id
   `a54d9f3732f336f609fc0f7a5e9d3a760d3f3598`), by a reviewer who did not
   implement the fixes, using code review and ten scripts that attack the
   built binary. All ten scripts were then run again separately, with the same
   results. One case (a hostile certificate name seen by `radar`) differed
   because the test server flooded its own connection; with an idle server
   input it classified correctly in 10 of 10 runs.
2. One bounded remediation, with tests that failed before the functional
   fixes.
3. Before merge: independent QA acceptance, independent security acceptance
   and the mandatory build, lint and test gates from a clean clone.

## Executed checks

Against the baseline, with the real provider unless stated:

- `secure`: round trips and file modes; wrong key; other CMS profiles,
  truncated, trailing and symlinked input rejected; every single-byte
  mutation of one envelope (two masks) rejected with no output left;
  unsuitable certificates refused.
- `proof`: every manifest byte was mutated, signature and report bytes were
  only sampled, and no mutation verified; missing, extra and symlinked
  artifacts and a wrong key rejected.
- `kem` and `sig`, all parameter sets: a wrong key or modified KEM ciphertext
  gives a different secret under implicit rejection, so `decaps` exit 0 is
  not proof of agreement; a modified message, wrong key or damaged signature
  never verified as VALID.
- Provider handling, with fake providers: cleared environment, relative and
  empty `PATH` entries ignored, deadlines, output limit, strict version and
  output parsing, private files created before the provider writes.
- Filesystem: no overwrite, links not followed, special files and encrypted
  private keys refused, restrictive umask fails closed.
- Offline commands in an empty network namespace with a logging fake
  provider: the provider was not called and scanned scripts were not run.
  `kem`, `sig` and `proof` also worked without a network.
- `radar` against loopback servers: classification, refused trust cases and
  escaping of a hostile certificate name.
- Discovery limits, escaping and determinism; 240 cases comparing
  `policy check` with `ci gate` with no mismatch; output write failures.
- A separate review of the repository history for secrets and private data.

## Skipped or not covered

- System call tracing: no tracer was available. Offline claims rest on network
  namespace runs, a fake provider and code review.
- `radar` with a DNS name target or multiple addresses (IPv4 loopback only).
- Concurrent filesystem changes (time-of-check to time-of-use) and residue
  after abrupt termination. By review, `secure` reads the certificate by path
  a second time; only the envelope is snapshotted. This relies on the trusted
  directory assumption in [SECURE_DATA.md](SECURE_DATA.md).
- Static analyzers and scanners (semgrep, CodeQL, cargo-audit, cargo-deny,
  gitleaks, trufflehog, valgrind): not available.
- Factual accuracy of registry contents and report rationale texts.
- Platforms other than Linux x86-64, and other provider versions.

## Provider requalification (4.0.4)

On 2026-12-14 the host provider was updated to OpenSSL 4.0.4 (Fedora
`openssl-4.0.4-1.fc45`, packages signed by Fedora, installed files verified
with `rpm -V`), and the candidate was checked again. No parser or product code
had changed.

- The eight build, lint, test and documentation gates exited 0; 554 of 554
  tests passed.
- `kem` round trips for ML-KEM-512, 768 and 1024.
- `sig` for ML-DSA-44, 65 and 87: valid signatures verified, and a modified
  input gave exit status 3.
- `secure`: encryption and decryption with the profile verified; a tampered
  envelope and a CBC EnvelopedData message were rejected with no plaintext.
- `radar` on loopback: `x25519` classified as classical and `X25519MLKEM768`
  as hybrid.
- `lab`: all five scenarios behaved as before; under `byte-budget` the hybrid
  ClientHello was 1396 bytes against 316 for `x25519`.
- `proof` create, sign, verify and tamper detection; `ci` passing and blocked
  results.

This is a requalification of behavior, not a new audit: the ten attack scripts
and the independent security audit and acceptance described above ran on 4.0.3
and were not repeated.

## Threat assumptions

The assumptions of [THREAT_MODEL.md](THREAT_MODEL.md) apply. In particular:
a trusted, uncompromised host used by an ordinary user; a trusted `openssl`
on `PATH` with its libraries, configuration and trust store; directories and
the system temporary directory not controlled by an adversary with the user's
privileges; and no adversary changing files while they are processed. Findings
outside these assumptions were not sought.

## Findings and dispositions

No critical, high or medium finding. No secret disclosure, false
verification, unauthenticated plaintext, silent downgrade or false
enforcement success was reproduced.

| Id | Severity | Finding | Disposition |
|---|---|---|---|
| F1 | Low | A process left behind by the provider could keep `lab compare` running past its deadlines | Fixed, with a regression test; such processes are still not killed |
| F2 | Informational | `proof verify` can report a present file as missing when a bundle has many extra entries; it still fails | Deferred |
| F3 | Low | The tested provider version has a pending distribution update | Closed by the update to 4.0.4 |
| F4 | Low (privacy) | Commit author metadata in early history | Sanitized by a history rewrite before publication; the owner closed the item, accepting the residual risk |
| F5 | Informational | `radar` fails closed when a peer sends application data before the client exits (output limit) | Documented |

Acceptance found two outdated documentation statements, which were fixed, and
two informational items that were left unchanged:

- an absolute `HORIZON_PQ`, such as one under `/proc/self/cwd`, can still
  resolve inside the checkout; whoever sets the variable chooses the binary;
- a `lab` unit test uses a temporary directory whose mode depends on the umask.

Also corrected:

- the README exit statuses of `ci gate`;
- the shell example in [DEVSECOPS.md](DEVSECOPS.md), which now requires an
  absolute `HORIZON_PQ` instead of looking the binary up on `PATH`;
- two socket tests' fixtures (shared by three tests), which failed in a long
  checkout path;
- outdated statements in [ARCHITECTURE.md](ARCHITECTURE.md) and the wording of
  one citation in [RISK.md](RISK.md).

## Provider advisories

The advisory state below was read once, on the qualification date, when the
scope was fixed. The audit did not re-check it.

- The distribution had an update to OpenSSL 4.0.4 pending (rated moderate),
  and the upstream list for 4.0 named 16 vulnerabilities fixed in 4.0.4 that
  affect 4.0.3. The host was not upgraded.
- By their published conditions, none reaches the digest, ML-KEM, ML-DSA or
  CMS decryption operations that the product uses.
- CVE-2026-123780 applies to the `s_server` that `lab` starts. It listens on
  loopback only, so only local peers could reach it.
- CVE-2026-120665, CVE-2026-84786 and CVE-2026-121482 require ECH, DANE or CRL
  checking. The product passes no such option, and the tested host
  configuration enables none.

The host has since been updated to 4.0.4, which fixes the vulnerabilities
listed above. On 2026-12-14, after the update, the distribution repositories had
no pending OpenSSL security advisory, and the latest upstream OpenSSL advisory
found was dated 2026-12-01 and fixed in 4.0.4. The Rust toolchain comes from
rustup, so distribution advisories say nothing about it; on 2026-12-14 the
official Rust blog showed no security advisory for the standard library or Cargo
of 1.97.1.

A version number is not proof of safety or of exposure. Check the current
advisories for the provider you actually run.

## Residual risks

- The provider and its configuration are trusted; a substituted `openssl`
  controls the results of every command that uses it.
- Provider descendants are not killed.
- Private keys, recovered plaintext and staging files are protected only by
  file permissions; secrets are not securely erased.
- A signal or power loss can leave temporary files, including the one-day
  laboratory key.
- Discovery is textual. Skipped entries are not evaluated, so a gate can pass
  on a tree that uses cryptography it did not match.
- A proof bundle does not authenticate which gate ran or what it returned.
- Private vulnerability reporting is available when the repository's
  **Security** tab shows **Report a vulnerability**; if that button does not
  exist, no private channel is operational yet
  ([SECURITY.md](../SECURITY.md)).

The per-command residual risks in [THREAT_MODEL.md](THREAT_MODEL.md) remain.

## Experimental limitations

HORIZON-PQ is pre-alpha software. It provides no production-qualified
cryptographic protection, is not validated or certified under FIPS 140-3,
FIPS 203, 204 or 205 or any other program, and makes no compliance claim.

## Decision

The first two decisions take effect only if the commit that contains this
report passes independent QA, independent security acceptance and the
mandatory gates, and is merged.

- **PRODUCT_SECURITY_QUALIFICATION: PASS**, for the experimental scope above.
- **EXPERIMENTAL_RELEASE_READINESS: READY_FOR_S15**. The provider update, one
  of its prerequisites, is done. Remaining before any publication, as of
  2026-12-14: a private vulnerability reporting channel, to be enabled and
  verified at publication.
- **PRODUCTION_CRYPTOGRAPHIC_QUALIFICATION: NOT_ESTABLISHED.**

This report does not authorize making the repository public or releasing it.

---

# Security qualification for v0.2.0 (research edition)

This section is **separate from, and does not change, the 0.1.0 report above**,
which remains the record of that release. It is an internal qualification of the
0.2.0 candidate, not a third-party audit, a certification or a compliance
judgment.

## Scope and what was not covered

- The S14 audit above covered the thirteen modules named in its scope. It did
  **not** cover `quantum`, `entropy` and `resilience` (new in 0.2.0), the typed
  rejection signals added to `kem`, `signature`, `secure` and `proof`, the
  `entropy` non-blocking open, or the changes made for this release. Nothing in
  the 0.1.0 text may be read as covering them.
- Changes since 0.1.0 are listed in [releases/v0.2.0.md](releases/v0.2.0.md).
  This release adds no cryptographic primitive, algorithm, dependency,
  command beyond the three named, or manifest format.

## Environment

| Item | Value |
|---|---|
| Platform | Linux x86-64, Fedora 45 |
| Toolchain | rustc and cargo 1.97.1 |
| Provider | OpenSSL 4.0.4 (`openssl-4.0.4-1.fc45`), glibc 2.44 |
| Third-party Rust dependencies | none; `unsafe_code = "forbid"` |

## Provider advisories

The OpenSSL vulnerability list (openssl-library.org, read 2026-12-15) was
reviewed for the 4.0 series. Every 4.0.x entry names a fixed release at or
before 4.0.4, including the CMS, ASN.1 and PEM entries; no advisory was found
that applies to 4.0.4. No provider upgrade was made. This is a reading of a
public list, not a scan, and a version number is not proof of safety.

## Version compatibility

`producer-version` in a proof manifest is written from the package version, is
declared and is not authenticated. A manifest and bundle signed by the v0.1.0
binary still verify with the 0.2.0 binary (test
`a_bundle_signed_by_v0_1_0_still_verifies`, over a real signed v0.1.0 bundle in
`tests/fixtures/proof-v0.1.0`). No manifest format changed.

## Findings corrected during preparation

- The C3 experiment of `resilience` counted any `asn1parse` exit status 1 as an
  observed profile rejection, although that status also means an I/O or
  resource error. It now requires parse-error evidence on stderr (measured on
  OpenSSL 4.0.4) and otherwise reports an infrastructure failure.
- The documentation did not state how long a run can last past its 120-second
  deadline. It now states the measured bound of about 190 seconds.

## Verdicts

Independent reviews of the exact candidate (source commit 669ec60, before this
documentation update) were completed by separate reviewers on 2026-12-15.

- **V0_2_0_INDEPENDENT_SECURITY_ASSESSMENT: PASS.** No critical, high or medium
  finding; two low and four informational findings, all accepted: a resilience
  run killed by a signal leaves its private workspace with throwaway keys
  (documented); the C3 signal depends on the provider's error wording and was
  measured on OpenSSL 4.0.4 only; `O_NONBLOCK` is the Linux x86-64 value; `entropy
  sample` opens `/dev/urandom` without the non-blocking flag (outside the threat
  model). Not run: fuzzing, sanitizers and third-party scanners (not available
  or not authorized; the crate has no dependencies).
- **V0_2_0_INDEPENDENT_QA: PASS.** All 15 command families, the three research
  modules, the C3 correction, proof compatibility with a bundle signed by the
  v0.1.0 binary, installation and the documentation checks; 652 tests, 0 failed.
- **V0_2_0_PRODUCT_SECURITY_QUALIFICATION:** an internal qualification of this
  candidate for experimental use. It is not a certification.
- **PRODUCTION_CRYPTOGRAPHIC_QUALIFICATION: NOT_ESTABLISHED.**

This section does not authorize publishing or releasing anything.
