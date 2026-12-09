# Policy evaluation (`horizon-pq policy`)

`policy` evaluates a registry algorithm and an **operator-declared** usage
against one of three built-in **HORIZON-PQ experimental internal policies**.
It is advisory, offline, deterministic and read-only. It is not enforcement,
certification, a compliance judgment or a security guarantee, and the
profiles are not NIST, CNSA, government or regulatory profiles.

## Concepts (reported separately, never merged)

| Concept | Meaning |
|---|---|
| Policy outcome | What the selected profile says about the identifier and purpose. |
| Purpose compatibility | Whether the declared usage matches a registry purpose (the same logic as `migrate`, `Usage::is_compatible`). |
| Quantum classification | The registry classification (`registry show`). |
| Implementation coverage | What HORIZON-PQ itself implements for the algorithm (static). |
| Provider runtime status | `NOT_CHECKED` or `NOT_APPLICABLE`; policy commands never probe a provider. |
| Missing context | Usage, assessment or parameter set not supplied: `CONTEXT_REQUIRED`. |

A permitted algorithm is not necessarily secure, implemented or available; a
standardized algorithm is not necessarily permitted by a profile. There is no
numerical score, no mandatory transition date and no active or persisted
policy.

## References

Official facts are the registry classifications and categories already in
`docs/REGISTRY.md`. Every outcome assignment below is a HORIZON-PQ project
choice.

- NIST CSWP 39-upd1 (Dec 19, 2025; updated 2026-06-29), cryptographic agility.
  CSWP 39 is withdrawn (superseded).
- NIST IR 8547 (final, October 2026): Tables 2 and 4 state that
  quantum-vulnerable signature and key-establishment algorithms are deprecated
  after 2030 and disallowed after 2035 under NIST standards (a NIST statement,
  not a policy input); Sec. 4.1.3 states that approved symmetric primitives
  with at least 128-bit classical security are believed to meet at least
  security category 1; Table 1 defines security categories by reference
  attacks, not bit counts.
- FIPS 203, FIPS 204, FIPS 205 (Aug 13, 2024); NIST SP 800-57 Part 1 Rev. 5.
  SP 800-57 Part 1 Rev. 6 and SP 800-131A Rev. 3 are drafts and are not cited
  as requirements.

Sources were verified on 2026-12-09.

## Outcomes

| Outcome | Meaning |
|---|---|
| `PERMITTED` | The profile accepts this algorithm for the compatible purpose. Not a security guarantee; key size, mode, parameters, implementation and use are not evaluated. |
| `RESTRICTED` | Acceptable only under the rule's stated conditions, which HORIZON-PQ does not verify. Not permission. |
| `DENIED` | The profile does not accept this algorithm for this purpose. |
| `CONTEXT_REQUIRED` | Required context is missing (usage, assessment or parameter set). Never a positive verdict. |
| `INCOMPATIBLE_USAGE` | The declared usage contradicts the algorithm's registry purposes. Not a policy rejection. |

## Rule matrix and precedence

Rules are applied in order and the first match wins; the global rules
precede the profile rules.

| Rule | Profile | Condition | Outcome |
|---|---|---|---|
| G1 | all | declared usage matches no registry purpose of the algorithm | `INCOMPATIBLE_USAGE` |
| G2 | all | usage is unknown | `CONTEXT_REQUIRED` |
| G3 | all | registry quantum classification is not-assessed (no current entry) | `CONTEXT_REQUIRED` |
| C1 | compatibility | quantum-vulnerable | `RESTRICTED` |
| C2 | compatibility | quantum-margin (symmetric, hash) | `PERMITTED` |
| C3 | compatibility | post-quantum-design (any category) | `PERMITTED` |
| T1 | pq-transition | quantum-vulnerable and purpose is key-agreement, key-encapsulation or public-key-encryption | `DENIED` |
| T2 | pq-transition | quantum-vulnerable and purpose is digital-signature | `RESTRICTED` |
| T3 | pq-transition | quantum-margin (symmetric, hash) | `PERMITTED` |
| T4 | pq-transition | post-quantum-design (any category) | `PERMITTED` |
| Q1 | pq-preferred | quantum-vulnerable | `DENIED` |
| Q2 | pq-preferred | quantum-margin (symmetric, hash) | `PERMITTED` |
| Q3 | pq-preferred | post-quantum-design, category 3 or 5 | `PERMITTED` |
| Q4 | pq-preferred | post-quantum-design, category 1 or 2 | `RESTRICTED` |
| Q5 | pq-preferred | post-quantum-design, category parameter-dependent | `CONTEXT_REQUIRED` |

Rationale of the project choices:

- **C1, T2** (`RESTRICTED`): acceptable only if the operator confirms that the
  parameters give at least the strength the deployment requires (not
  evaluated; the registry has no key sizes) and that a migration plan exists.
- **T1** (`DENIED`): harvest-now-decrypt-later; standalone quantum-vulnerable
  key establishment is not accepted. Hybrid constructions are not modeled
  (HPQ-S09 is deferred) and must be assessed separately.
- **Q4**: category 1 and 2 parameter sets are NIST-approved; preferring
  category 3 or higher is a project choice.
- **Q5**: SLH-DSA is a family entry; FIPS 205 parameter sets are claimed at
  categories 1, 3 and 5, so the parameter set must be named.
- **C2, T3, Q2**: NIST IR 8547 Sec. 4.1.3; mode, key management and
  key or output length suitability are not evaluated.

Categories are read from the registry enumeration. Symmetric key lengths are
never compared with parameter-set names and categories are never converted to
bits. A post-quantum entry without a recognized category would be treated as
Q5, never as a positive verdict.

## Algorithm-purpose compatibility

The declared usage maps to registry purposes exactly as in `migrate`:
`signature` = digital-signature; `key-establishment` = key-agreement,
key-encapsulation or public-key-encryption; `encryption` =
symmetric-block-encryption or public-key-encryption; `hashing` = hashing;
`unknown` matches every purpose and yields G2. Each of the 16 registry
entries has exactly one purpose compatible with any declared compatible
usage, so the purpose line of a report is unambiguous.

## Implementation coverage and provider status

Static, per algorithm:

| Algorithm | Implementation coverage | Provider runtime status |
|---|---|---|
| ML-KEM-512, ML-KEM-1024 | standalone KEM operations (`kem`) | `NOT_CHECKED` |
| ML-KEM-768 | standalone KEM operations (`kem`); fixed CMS profile (`secure encrypt/decrypt`) | `NOT_CHECKED` |
| ML-DSA-44, ML-DSA-65, ML-DSA-87 | standalone signature operations (`sig`) | `NOT_CHECKED` |
| the other 10 (including SLH-DSA) | none (recognized by the registry; no HORIZON-PQ operation) | `NOT_APPLICABLE` |

`NOT_CHECKED` means no provider was run: it does not mean available.
Standalone hybrid KEM is not implemented (HPQ-S09 is deferred); TLS hybrid
observations (`radar`) do not imply it. Hybrid names such as
`X25519MLKEM768` are not registry identifiers and are rejected (exit 2).

## CLI contract

```text
horizon-pq policy --help
horizon-pq policy list
horizon-pq policy show <PROFILE>
horizon-pq policy check <PROFILE> <ALGORITHM> --usage <USAGE>
horizon-pq policy scan <PROFILE> <DIRECTORY> [--usage <USAGE>]
```

`USAGE` is `signature`, `key-establishment`, `encryption`, `hashing` or
`unknown`. `check` requires `--usage`; `scan` defaults to `unknown` and never
infers a usage from file names or comments. Profile identifiers are exact
(case-sensitive); algorithm identifiers follow the registry (ASCII
case-insensitive).

| Result | Exit code |
|---|---|
| evaluation completed (whatever the outcome) | 0 |
| directory scan incomplete (report on stdout, `error: scan incomplete`), directory unreadable, output write failure | 1 |
| usage error, missing, duplicate or unexpected option or argument, unknown profile, unknown algorithm, directory missing, not a directory or a symbolic link | 2 |

A policy rejection (`DENIED`, `RESTRICTED`, ...) is never a failure exit code.
Diagnostics escape hostile bytes. Reports contain no timestamps or random
identifiers.

## Directory analysis (`scan`)

`scan` reuses the discovery engine (limits, symbolic-link handling,
deduplication, deterministic order, relative escaped paths, partial-scan
semantics) and evaluates every textual finding with one shared usage. The
report lists the scan status, counts, the five outcome counts, each finding
(outcome, rule, algorithm, coverage `kem` / `sig` / `kem,secure` / `none`,
location) and the discovery errors. Findings are textual matches, not proof
of use. A directory without findings is not reported as compliant or secure,
and no system-wide claim is made. No source snippets are printed.

## Boundaries

Advisory only: `policy` does not change `kem`, `sig`, `secure`, `radar` or
`lab`, does not block or substitute algorithms, keeps no global or persisted
policy and migrates no key or ciphertext. It starts no subprocess (OpenSSL
included), opens no socket and writes no file. The profiles are experimental
and HORIZON-PQ provides no production-qualified cryptographic protection.
