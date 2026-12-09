# Post-Quantum Migration Analysis

`horizon-pq migrate` (introduced in HPQ-S06) derives offline, deterministic
and explainable **post-quantum migration investigation guidance** from
registry metadata, an explicit operator-declared usage, optional textual
discovery findings and, optionally, the existing HNDL assessment.

> **An outcome is investigation guidance under the declared usage.** It is
> not a migration plan, an automated migration, a certification, a compliance
> judgment or a security guarantee. A declared usage and a textual finding are
> not verified system-level evidence. Candidate algorithms are not drop-in
> replacements. HORIZON-PQ provides no production-qualified cryptographic protection.

## Commands

```text
horizon-pq migrate --help
horizon-pq migrate assess <ALGORITHM> --usage <USAGE> [HNDL]
horizon-pq migrate analyze <DIRECTORY> [--usage <USAGE>] [HNDL]
```

- `USAGE` is one of `signature`, `key-establishment` (key agreement, key
  transport or key encapsulation), `encryption` (symmetric data encryption or
  direct public-key encryption of data), `hashing` or `unknown`.
- `assess` requires `--usage`. `analyze` defaults to `unknown`, applied to
  every finding. A usage is never inferred from file names, paths, comments or
  content.
- `HNDL` is optional and consists of `--confidentiality-years`,
  `--migration-years`, `--horizon-years` and `--exposure`, with the value
  syntax and ranges of `risk`. Either all four are given or none. There is no
  HNDL `--usage` option: the HNDL usage is derived from the declared usage
  (`signature` to `signature`; `key-establishment` and `encryption` to
  `confidentiality`; `hashing` and `unknown` to `unknown`).
- Options follow the target in any order, each at most once. Algorithm
  identifiers are ASCII case-insensitive, as in `registry` and `risk`.
- `analyze` uses the discovery engine unchanged: the same extensions,
  exclusions, symbolic-link handling, resource limits, deduplication, path
  escaping and deterministic order as `scan` (see [DISCOVERY.md](DISCOVERY.md)).
  No source snippet is ever printed.

### Exit status and errors

| Status | Meaning |
|---|---|
| 0 | Analysis complete, whatever the outcome (an incompatible usage is an outcome, not an error). |
| 1 | Directory scan incomplete (the full report is still printed, plus `error: scan incomplete`), directory unreadable, or output write failure. |
| 2 | Usage error, invalid, missing or duplicate option, incomplete HNDL scenario, unknown algorithm, invalid DIRECTORY (missing, not a directory, symbolic link). |

Usage errors print one `error:` line and the three-line usage block on
stderr; an unknown algorithm and a directory error print only their error
line. Every echoed argument and path is escaped to printable ASCII. Errors are
checked in this order: missing subcommand, `--help` followed by anything,
unrecognized subcommand, missing target, option-like target, the tokens after
the target from left to right (unknown, unexpected, duplicate, missing value,
invalid value), missing `--usage` (`assess`), incomplete HNDL scenario
(naming the first missing of confidentiality, migration, horizon, exposure),
unknown algorithm or directory errors.

## Model

The compatible registry purposes of each declared usage:

| Usage | Compatible purposes |
|---|---|
| `signature` | digital-signature |
| `key-establishment` | key-agreement, key-encapsulation, public-key-encryption |
| `encryption` | symmetric-block-encryption, public-key-encryption |
| `hashing` | hashing |
| `unknown` | every purpose of the algorithm |

`C` is the algorithm's registry purposes (registry order) that are compatible
with the usage. Rules are applied in order and the first match wins:

| Rule | Condition | Outcome |
|---|---|---|
| M1 | `C` is empty | `INCOMPATIBLE_USAGE` |
| M2 | quantum class `not-assessed` | `INSUFFICIENT_CONTEXT` |
| M3 | `C` has more than one purpose | `CONFIRM_USAGE` |
| M4 | `quantum-vulnerable` (`C` has one purpose) | `REVIEW_MIGRATION` |
| M5 | `quantum-margin` | `REVIEW_SECURITY_MARGIN` |
| M6 | `post-quantum-design` | `VALIDATE_PQ_INTEGRATION` |

The M4 path depends on the single purpose and the usage: digital-signature to
SIGNATURE; key-agreement or key-encapsulation to KEY-AGREEMENT;
public-key-encryption with `key-establishment` to KEY-TRANSPORT and with
`encryption` to PUBLIC-KEY-ENCRYPTION. The implementation never invents a path:
a quantum-vulnerable single purpose for which no path is defined (not
reachable with the current registry) is reported as `CONFIRM_USAGE` under M3.

M2 cannot occur for the current registry (no entry is unassessed); it is
covered by unit tests with a synthetic entry. The assessed purpose is the
single element of `C` for M2, M4, M5 and M6, and `none` for M1 and M3.

### Algorithm-purpose matrix (registry of HPQ-S06)

| Algorithm | signature | key-establishment | encryption | hashing | unknown |
|---|---|---|---|---|---|
| RSA | M4 SIGNATURE | M4 KEY-TRANSPORT | M4 PUBLIC-KEY-ENCRYPTION | M1 | M3 |
| ECDSA, Ed25519 | M4 SIGNATURE | M1 | M1 | M1 | M4 SIGNATURE |
| ECDH, X25519 | M1 | M4 KEY-AGREEMENT | M1 | M1 | M4 KEY-AGREEMENT |
| AES-128, AES-256 | M1 | M1 | M5 | M1 | M5 |
| SHA-256, SHA-512 | M1 | M1 | M1 | M5 | M5 |
| ML-KEM-512/768/1024 | M1 | M6 | M1 | M1 | M6 |
| ML-DSA-44/65/87, SLH-DSA | M6 | M1 | M1 | M1 | M6 |

RSA is multipurpose: with `unknown` usage it is never assumed to be used for
confidentiality or for signatures; the tool asks for the actual usage.
Every one of the 16 registry entries is covered, and all 80 cells are pinned
by unit tests.

## Candidate paths and their limits

Candidates are investigation paths, taken from registry entries:

- **SIGNATURE**: ML-DSA (ML-DSA-44, ML-DSA-65, ML-DSA-87; FIPS 204) as post-quantum digital signatures and SLH-DSA (FIPS 205) as stateless hash-based digital signatures. Never ML-KEM.
- **KEY-AGREEMENT**: ML-KEM (FIPS 203) in a KEM-based design. Only if TLS 1.3
  key exchange is confirmed, the hybrid groups of RFC 10024
  (`X25519MLKEM768`, `SecP256r1MLKEM768`, `SecP384r1MLKEM1024`) as a
  protocol-specific path. A KEM has no Diffie-Hellman interface, so protocol
  changes are needed (NIST SP 800-227).
- **KEY-TRANSPORT**: ML-KEM in a redesigned key-establishment step: key
  transport encrypts a chosen key; with a KEM, encapsulation produces the
  shared secret key (NIST SP 800-227 notes that a KEM may be viewed as key
  agreement or key transport). An architectural change, not a substitution.
- **PUBLIC-KEY-ENCRYPTION**: ML-KEM combined with symmetric authenticated
  encryption (KEM-DEM, NIST SP 800-227, Sec. 5.2.1). A KEM is not a
  public-key encryption scheme.
- **M5 and M6**: no candidates. A `quantum-margin` algorithm (AES, SHA) is
  not declared vulnerable, and no universal replacement requirement is
  invented; a `post-quantum-design` algorithm is to be validated.

Every candidate list states that candidates are not drop-in replacements,
that parameter set, security category, sizes, performance and
interoperability must be chosen and tested, and that no parameter set is
preferred because of its numeric suffix. The tool never initiates a TLS
connection and never modifies source code.

## HNDL integration

The HNDL assessment is the existing one: the scenario is built with
`risk::Scenario::new`, the outcome comes from `risk::assess`, and no HNDL
arithmetic or rule exists in the migration code.

- Without a scenario the report says HNDL context was **not assessed**; no
  lifetime, migration duration or horizon is assumed, and absence of context
  is never a low-risk result.
- With a scenario, every non-M1 assessment (or finding) also carries its
  `risk` outcome and rule. An M1 result is `not assessed (declared usage is
  incompatible)`.
- The HNDL outcome never changes the migration outcome. Signature migration
  stays relevant even where the confidentiality-specific HNDL model reports
  `OUTSIDE_HNDL_SCOPE`: urgency and migration relevance are assessed
  separately.
- The horizon is a hypothetical value supplied by the operator, not a
  prediction.

## Directory analysis

`analyze` applies the declared (or default `unknown`) usage to **every**
finding, so each outcome holds only if the textual match reflects real use in
that context. The report lists the discovery summary, the outcome counts
(and, with a scenario, the HNDL outcome counts), one row per finding in
discovery order (outcome, rule, optional HNDL outcome, algorithm,
`path:line`), the discovery errors, and one guidance block per distinct
algorithm in registry order. A directory with zero findings gets the
statement that this is not evidence that it is migration-complete,
quantum-safe or free of quantum-vulnerable cryptography. An incomplete scan
(unreadable entry or a resource limit) is reported as `INCOMPLETE` and exits 1.

Output has no timestamps or random identifiers; the same input yields
byte-identical output.

## Example workflow

```bash
# One algorithm in a declared role
horizon-pq migrate assess RSA --usage key-establishment

# The same with a planning scenario (existing risk rules)
horizon-pq migrate assess X25519 --usage key-establishment \
    --confidentiality-years 15 --migration-years 3 \
    --horizon-years 12 --exposure possible

# A source tree, usage still unknown (RSA findings ask for confirmation)
horizon-pq migrate analyze path/to/source

# After confirming that the matches are signature use
horizon-pq migrate analyze path/to/source --usage signature
```

Typical sequence: run `analyze` with the default usage, confirm the real use
at each listed location by reading the code, re-run with the confirmed usage,
then validate candidate protocols manually (below).

## Manual Radar and Chaos Lab validation

`migrate` never runs `radar` or `lab` and never parses their output. Where
TLS 1.3 key exchange is confirmed, the next steps suggest observing
authorized endpoints manually with `horizon-pq radar probe` and comparing
groups locally with `horizon-pq lab compare` (see [RADAR.md](RADAR.md) and
[LAB.md](LAB.md)). Neither tool proves that an application is migrated.

## Explicitly unsupported conclusions

The tool does not and cannot conclude that an application or directory is
quantum-safe, quantum-unsafe or migration-complete; that a match is real
cryptographic use; that a candidate is compatible with a system; that an
implementation is correct; or that any deadline applies. There is no score.
It does not edit sources, generate keys, encrypt, sign, probe networks or
write files.

## Sources (verified 2026-12-08)

| Source | Use |
|---|---|
| NIST FIPS 203 (ML-KEM), <https://csrc.nist.gov/pubs/fips/203/final> | Final, 2024-08-13; its errata page lists potential updates |
| NIST FIPS 204 (ML-DSA), <https://csrc.nist.gov/pubs/fips/204/final> | Final, 2024-08-13; minor issues in the errata spreadsheet; names ML-DSA-44, ML-DSA-65 and ML-DSA-87 (also checked in the NIST PDF, nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.204.pdf) |
| NIST FIPS 205 (SLH-DSA), <https://csrc.nist.gov/pubs/fips/205/final> | Final, 2024-08-13 (also checked in the NIST PDF, nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.205.pdf) |
| NIST IR 8547, <https://csrc.nist.gov/pubs/ir/8547/final> | Final, October 2026. Sec. 3: signatures are not vulnerable to HNDL, but transitioning to post-quantum signatures is also urgent. Sec. 2.1.3 and 4.1.3: symmetric primitives of at least 128-bit security |
| NIST SP 800-227, <https://csrc.nist.gov/pubs/sp/800/227/final> | Final, September 2025: KEMs versus key agreement; KEM-DEM (Sec. 5.2.1) |
| CISA/NSA/NIST Quantum-Readiness factsheet, <https://www.cisa.gov/resources-tools/resources/quantum-readiness-migration-post-quantum-cryptography> | Factsheet dated August 17, 2023 (announced 2023-08-21): planning guidance (inventory, roadmap); not a standard |
| RFC 10024, <https://www.rfc-editor.org/rfc/rfc10024> | Standards Track, August 2026: `X25519MLKEM768`, `SecP256r1MLKEM768`, `SecP384r1MLKEM1024` for TLS 1.3 |

NIST IR 8547 Sec. 4.1 tables mark quantum-vulnerable public-key algorithms
"Deprecated after 2030" and "Disallowed after 2035". These are NIST's
transition plan for NIST standards, not universal legal deadlines, and the
tool never prints dates or deadlines. Standardization of an algorithm is not
validation of any implementation or system.

## Limitations

- The registry is a snapshot (see [REGISTRY.md](REGISTRY.md)); the guidance
  follows it and the sources above as of their verification date.
- Findings are textual; the single shared usage cannot describe a tree that
  mixes uses. Aliases, library APIs and other file types are not inspected
  (see [DISCOVERY.md](DISCOVERY.md)).
- The candidate mapping is deliberately small: it covers the registry's
  algorithms only and does not cover hybrid or composite constructions other
  than the named TLS groups.
- Experimental, pre-alpha software.
