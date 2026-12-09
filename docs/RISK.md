# HNDL Risk Assessment

`horizon-pq risk` (introduced in HPQ-S03) derives offline, deterministic and
explainable **harvest-now-decrypt-later (HNDL) migration-planning
indicators** from registry metadata, optional textual discovery findings and
a scenario that the operator declares explicitly.

> **An outcome is a planning indicator under the supplied assumptions.** It
> is not a prediction of when a cryptographically relevant quantum computer
> will exist, not a risk score, not an exploitability finding and not a
> compliance judgment. No outcome means "secure". HORIZON-PQ provides no
> production-qualified cryptographic protection.

This file is the single source of detail for the risk engine.

## HNDL threat model

NIST IR 8547 (Sec. 1) describes the threat as the "harvest now, decrypt
later" threat "in which adversaries collect encrypted data now with the goal
of decrypting it once quantum technology matures". The CISA, NSA and NIST
factsheet warns that threat actors "could be targeting data today that would
still require protection in the future (or in other words, has a long
secrecy lifetime), using a catch now, break later or harvest now, decrypt
later operation".

Consequences used by the engine:

- HNDL concerns **confidentiality**. NIST IR 8547 (Sec. 3): "While
  signatures are not vulnerable to HNDL attacks, transitioning to
  post-quantum signatures is also urgent". Signature migration is therefore
  out of scope for this indicator, not unimportant.
- Key establishment matters: "As symmetric keys that are established
  through the key-establishment process are used to provide confidentiality,
  the “harvest now, decrypt later” threat needs to be considered when
  determining a migration timeline for the key-establishment scheme"
  (NIST IR 8547, Sec. 3.1.3). NIST IR 8547 Table 4 (Sec. 4.1.2) lists the
  currently approved quantum-vulnerable key-establishment schemes. The
  factsheet states that many products, protocols and services relying on
  public-key algorithms such as RSA, ECDH and ECDSA will need to be updated,
  replaced or significantly altered.
- NIST's symmetric standards, including hash functions and block ciphers,
  "are significantly less vulnerable to known quantum attacks than the
  public-key cryptography standards in SP 800-56A, SP 800-56B, and FIPS 186"
  (NIST IR 8547, Sec. 4.1.3). "Significantly less vulnerable" is not
  "secure", and the engine never says so.

## The X + Y > Z relationship

NIST IR 8547 (Sec. 3) states Mosca's theorem as follows: "if “X” represents
the number of years that data must be kept secure, and “Y” is the estimated
time needed to complete the transition, then organizations must start
transitioning to post-quantum algorithms before X + Y exceeds the expected
time Z for a cryptanalytically relevant quantum computer to be built".

The engine uses only this relationship: under the supplied assumptions,
X + Y > Z means that migration planning deserves attention. **Z is an
operator assumption.** HORIZON-PQ never predicts, estimates or suggests a
value for Z, and the outcome is only as meaningful as the three numbers the
operator supplies.

## Sources

Verified by the project on 2026-12-08.

| Reference | Status | Used for |
|---|---|---|
| D. Moody, R. Perlner, A. Regenscheid, A. Robinson, D. Cooper, *Transition to Post-Quantum Cryptography Standards*, NIST IR 8547, October 2026. <https://doi.org/10.6028/NIST.IR.8547> (<https://csrc.nist.gov/pubs/ir/8547/final>) | Final (approved by the NIST Editorial Review Board on 2026-10-21; initial public draft 2024-11-12, final 2026-10-27) | HNDL definition (Sec. 1); X/Y/Z wording and "signatures are not vulnerable to HNDL attacks" (Sec. 3); key establishment (Sec. 3.1.3, Sec. 4.1.2 Table 4); symmetric cryptography (Sec. 4.1.3) |
| CISA, NSA, NIST, *Quantum-Readiness: Migration to Post-Quantum Cryptography*, factsheet, "As of August 17, 2023" (published 2023-08-21), TLP:CLEAR. <https://www.cisa.gov/resources-tools/resources/quantum-readiness-migration-post-quantum-cryptography> | Published factsheet | Long secrecy lifetime and harvest-now-decrypt-later; RSA, ECDH and ECDSA as quantum-vulnerable public-key algorithms; inventories should "include estimates on length of protection"; prioritize "systems with long-term confidentiality/secrecy needs" |
| M. Mosca, *Cybersecurity in an era with quantum computers: will we be ready?*, IACR Cryptology ePrint Archive 2015/1075 (received 2015-11-05); journal version IEEE Security & Privacy 16(5):38–41, 2018, doi:[10.1109/MSP.2018.3761723](https://doi.org/10.1109/MSP.2018.3761723) | Metadata verified; **full text not verified** (not accessible to the project on 2026-12-08) | Attribution of the X/Y/Z relationship only. The wording used here is quoted from NIST IR 8547, not from this paper. |

## Operator inputs

Every option is required, for both `assess` and `scan`, exactly once. There
are no defaults, configuration files, environment variables or prompts.

| Option | Meaning | Allowed values |
|---|---|---|
| `--confidentiality-years` | X: required remaining confidentiality lifetime of the protected data | integer 0 to 100 |
| `--migration-years` | Y: estimated migration duration | integer 0 to 100 |
| `--horizon-years` | Z: hypothetical time until a relevant quantum threat (an assumption, not a prediction) | integer 1 to 100 |
| `--exposure` | whether capture of ciphertext or traffic is possible | `possible`, `not-identified`, `unknown` |
| `--usage` | declared usage of the algorithm | `confidentiality`, `signature`, `unknown` |

Integers are 1 to 3 ASCII digits (`0`, `15` and `007` are accepted); signs,
spaces, decimal points, exponents, hexadecimal, four or more digits and
non-ASCII digits are rejected before the range is checked. Enumerated values
are exact, case-sensitive ASCII.

The evidence kind is not an option: `assess` reports `operator-declared`
(the operator names the algorithm); `scan` applies the scenario to textual
discovery findings (`textual-match`, see [DISCOVERY.md](DISCOVERY.md)).

## Arithmetic

- Planning window: `X + Y` (0 to 200).
- Planning gap: `X + Y - Z` (-100 to 199).

Both are computed with checked operations on fixed-width integers when the
scenario is constructed; a scenario cannot hold an out-of-range value. Gap
labels:

| Gap | Label |
|---|---|
| `> 0` | `positive planning gap` |
| `= 0` | `zero planning margin` |
| `< 0` | `positive remaining margin` |

## Confidentiality-related purposes

The engine reads purposes and quantum classes only from the
[registry](REGISTRY.md).

| Registry purpose | Confidentiality-related |
|---|---|
| `key-encapsulation` | yes |
| `key-agreement` | yes |
| `public-key-encryption` | yes |
| `symmetric-block-encryption` | yes |
| `digital-signature` | no |
| `hashing` | no |

The *relevant purposes* of an algorithm are its registry purposes that are
confidentiality-related, in registry order. RSA, a multi-purpose entry
(`public-key-encryption, digital-signature`), has the relevant purpose
`public-key-encryption`.

## Rules

Rules are applied in order; the **first match wins**. The rule identifier is
part of the output.

| Rule | Condition | Outcome | Timeline shown |
|---|---|---|---|
| R1 | usage = `signature` | `OUTSIDE_HNDL_SCOPE` | no |
| R2 | the algorithm has no relevant purpose | `OUTSIDE_HNDL_SCOPE` | no |
| R3 | quantum class `quantum-margin` or `post-quantum-design` | `ALGORITHM_NOT_DIRECTLY_QUANTUM_VULNERABLE` | no |
| R3 | quantum class `not-assessed` | `INSUFFICIENT_CONTEXT` | no |
| R4 | usage = `unknown` | `INSUFFICIENT_CONTEXT` | no |
| R5 | exposure = `unknown` | `INSUFFICIENT_CONTEXT` | yes |
| R6 | exposure = `not-identified` | `EXPOSURE_NOT_IDENTIFIED` | yes |
| R7 | exposure = `possible`, gap > 0 | `PRIORITY_REVIEW` | yes |
| R7 | exposure = `possible`, gap = 0 | `NO_MARGIN` | yes |
| R7 | exposure = `possible`, gap < 0 | `SCENARIO_MARGIN` | yes |

Precedence consequences: a declared signature usage beats everything; R2
beats R3; R3 beats R4 and R5; R4 beats R5; R5 beats R6. Only
quantum-vulnerable algorithms with a confidentiality-related purpose (in the
current registry: RSA, ECDH, X25519) reach R4 to R7.

Under the scenario X 15, Y 3, Z 12, exposure `possible`, usage
`confidentiality`:

| Registry entries | Rule | Outcome |
|---|---|---|
| RSA, ECDH, X25519 | R7 | `PRIORITY_REVIEW` |
| AES-128, AES-256, ML-KEM-512, ML-KEM-768, ML-KEM-1024 | R3 | `ALGORITHM_NOT_DIRECTLY_QUANTUM_VULNERABLE` |
| SHA-256, SHA-512, ECDSA, Ed25519, ML-DSA-44, ML-DSA-65, ML-DSA-87, SLH-DSA | R2 | `OUTSIDE_HNDL_SCOPE` |

No current registry entry is `not-assessed`; the R3 `INSUFFICIENT_CONTEXT`
branch exists so that an unassessed entry can never look low-risk.

## Outcomes

| Outcome | Meaning |
|---|---|
| `PRIORITY_REVIEW` | Under the supplied scenario X + Y > Z; migration planning deserves attention. |
| `NO_MARGIN` | X + Y = Z; no planning margin under the scenario. |
| `SCENARIO_MARGIN` | X + Y < Z; margin exists only under the supplied hypothetical horizon; not proof of security. |
| `EXPOSURE_NOT_IDENTIFIED` | The operator identified no capture exposure; not proof that capture is impossible. |
| `INSUFFICIENT_CONTEXT` | Required context (usage, exposure or registry class) is unknown; not low risk. |
| `OUTSIDE_HNDL_SCOPE` | The declared usage or the registry purposes are outside the HNDL confidentiality model; not a security verdict. |
| `ALGORITHM_NOT_DIRECTLY_QUANTUM_VULNERABLE` | A property of the algorithm only; not a verdict on protocol or system security. |

Each outcome is printed with a fixed rationale text for its rule (defined in
`src/risk.rs`); the examples below show two of them.

## Uncertainty handling

- **Unknown is not low risk.** Unknown usage (R4), unknown exposure (R5) and
  an unassessed quantum class (R3) produce `INSUFFICIENT_CONTEXT`, never a
  reassuring outcome.
- **Not identified is not impossible.** `not-identified` exposure produces
  `EXPOSURE_NOT_IDENTIFIED` and still shows the planning figures, which
  apply if capture is possible.
- **Z is an assumption.** It is labelled "hypothetical, not a prediction"
  wherever it is printed. Different operators may reasonably choose very
  different values; the program does not judge them.
- **A negative gap is not "secure".** `SCENARIO_MARGIN` only says that the
  margin holds for the supplied horizon.
- **Multi-purpose algorithms are not assumed to protect confidentiality.**
  RSA with usage `unknown` is `INSUFFICIENT_CONTEXT` (R4); declare the usage.

## CLI contract

```text
horizon-pq risk assess <ALGORITHM> <SCENARIO>
horizon-pq risk scan <DIRECTORY> <SCENARIO>
horizon-pq risk --help
```

`<ALGORITHM>` is a registry identifier (ASCII case-insensitive; the report
shows the canonical identifier). `<DIRECTORY>` is validated exactly as for
`horizon-pq scan` (see [DISCOVERY.md](DISCOVERY.md)); the traversal,
limits, matching, ordering and error handling are those of the discovery
engine.

| Exit | Meaning |
|---|---|
| 0 | Assessment complete, whatever the outcome; directory scan complete |
| 1 | Directory scan incomplete (report printed, `error: scan incomplete` on stderr), directory cannot be accessed or read, or stdout write failure |
| 2 | Usage error, invalid, missing or duplicate option, invalid value, unknown algorithm, or DIRECTORY missing, not a directory or a symbolic link |

Arguments are processed in this order; the first error wins. Usage errors
print one `error: …` line and the risk usage on stderr, with nothing on
stdout.

1. No risk command: `error: missing risk command`.
2. `--help` followed by anything: `error: unexpected argument '…'`.
3. A command other than `assess`, `scan` or `--help`:
   `error: unrecognized risk command '…'`.
4. No positional argument: `error: missing algorithm identifier` (assess) or
   `error: missing directory argument` (scan).
5. A positional argument starting with `-`: `error: unrecognized option '…'`.
6. The remaining arguments, left to right: a scenario option already seen is
   `error: duplicate option '…'`; an option without a value is
   `error: missing value for '…'`; an invalid value is reported immediately
   (`error: invalid value '…' for '--horizon-years': expected an integer
   from 1 to 100`, `… expected possible, not-identified or unknown`,
   `… expected confidentiality, signature or unknown`); any other argument
   starting with `-` (including `--usage=signature` and `--help`) is
   `error: unrecognized option '…'`; anything else is
   `error: unexpected argument '…'`.
7. The first missing option, in the order of the table above:
   `error: missing required option '…'`.
8. `assess`: an unknown identifier prints
   `error: unknown algorithm '…'` and
   `Run 'horizon-pq registry list' to see supported identifiers.` (exit 2,
   no usage). `scan`: the directory checks of `horizon-pq scan`.

Every echoed argument is escaped from its raw bytes as described in
[DISCOVERY.md](DISCOVERY.md#escaping), so stderr is printable ASCII.

## Examples

### `risk assess` (RSA, priority review)

```console
$ horizon-pq risk assess RSA --confidentiality-years 15 --migration-years 3 \
    --horizon-years 12 --exposure possible --usage confidentiality
HORIZON-PQ HNDL risk assessment
Mode: offline informational assessment of an operator-declared scenario

Algorithm: RSA
Quantum class: quantum-vulnerable
Registry purposes: public-key-encryption, digital-signature
Relevant purpose: public-key-encryption
Evidence: operator-declared

Scenario (operator-declared assumptions, whole years):
  Confidentiality lifetime (X): 15
  Migration duration (Y): 3
  Quantum-threat horizon (Z): 12 (hypothetical, not a prediction)
  Exposure: possible
  Usage: confidentiality

Planning window (X + Y): 18
Planning gap (X + Y - Z): 6 (positive planning gap)

Outcome: PRIORITY_REVIEW
Rule: R7
Rationale:
  Under the supplied scenario X + Y exceeds Z: data protected today could
  still need confidentiality after the assumed threat horizon, before
  migration completes. Migration planning deserves attention.

Limitations:
  A planning indicator under the supplied assumptions, not a prediction of
  when a cryptographically relevant quantum computer will exist, a risk
  score, an exploitability finding or a compliance judgment. Algorithm
  properties only: protocols, implementations, key management and data
  flows are not assessed. HORIZON-PQ provides no production-qualified
  cryptographic protection.
  Details: docs/RISK.md
```

When the timeline does not apply (R1 to R4) the two planning lines read
`not applicable`.

### `risk assess` (Ed25519, outside HNDL scope)

Ed25519 is quantum-vulnerable, but its only registry purpose is
`digital-signature`, so even a declared confidentiality usage is outside the
HNDL confidentiality model (R2). This does not mean that Ed25519 needs no
migration.

```console
$ horizon-pq risk assess Ed25519 --confidentiality-years 15 --migration-years 3 \
    --horizon-years 12 --exposure possible --usage confidentiality
HORIZON-PQ HNDL risk assessment
Mode: offline informational assessment of an operator-declared scenario

Algorithm: Ed25519
Quantum class: quantum-vulnerable
Registry purposes: digital-signature
Relevant purpose: none
Evidence: operator-declared

Scenario (operator-declared assumptions, whole years):
  Confidentiality lifetime (X): 15
  Migration duration (Y): 3
  Quantum-threat horizon (Z): 12 (hypothetical, not a prediction)
  Exposure: possible
  Usage: confidentiality

Planning window (X + Y): not applicable
Planning gap (X + Y - Z): not applicable

Outcome: OUTSIDE_HNDL_SCOPE
Rule: R2
Rationale:
  The registry lists no confidentiality-related purpose for this algorithm,
  so the HNDL confidentiality model does not apply to it. This is not a
  statement that the algorithm or any system using it is secure.

Limitations:
  A planning indicator under the supplied assumptions, not a prediction of
  when a cryptographically relevant quantum computer will exist, a risk
  score, an exploitability finding or a compliance judgment. Algorithm
  properties only: protocols, implementations, key management and data
  flows are not assessed. HORIZON-PQ provides no production-qualified
  cryptographic protection.
  Details: docs/RISK.md
```

### `risk scan`

For a tree where line 2 of `src/a.rs` mentions AES-256 and RSA, `src/b.py`
mentions Ed25519 and `README.md` has an unsupported extension:

```console
$ horizon-pq risk scan . --confidentiality-years 15 --migration-years 3 \
    --horizon-years 12 --exposure possible --usage confidentiality
HORIZON-PQ HNDL risk assessment (directory)
Mode: offline read-only static text scan with one operator-declared scenario
Scan status: COMPLETE
Files scanned: 2
Entries skipped: 1 (hidden 0, symbolic link 0, excluded directory 0, unsupported extension 1, special file 0, oversized 0)
Errors: 0
Findings: 3

Scenario (operator-declared assumptions, whole years, shared by all findings):
  Confidentiality lifetime (X): 15
  Migration duration (Y): 3
  Quantum-threat horizon (Z): 12 (hypothetical, not a prediction)
  Exposure: possible
  Usage: confidentiality
  Planning window (X + Y): 18
  Planning gap (X + Y - Z): 6 (positive planning gap)

Findings by outcome:
  PRIORITY_REVIEW                            1
  NO_MARGIN                                  0
  SCENARIO_MARGIN                            0
  EXPOSURE_NOT_IDENTIFIED                    0
  INSUFFICIENT_CONTEXT                       0
  OUTSIDE_HNDL_SCOPE                         1
  ALGORITHM_NOT_DIRECTLY_QUANTUM_VULNERABLE  1

Findings:
  OUTCOME                                    RULE  ALGORITHM    LOCATION
  ALGORITHM_NOT_DIRECTLY_QUANTUM_VULNERABLE  R3    AES-256      src/a.rs:2
  PRIORITY_REVIEW                            R7    RSA          src/a.rs:2
  OUTSIDE_HNDL_SCOPE                         R2    Ed25519      src/b.py:1

Warnings:
  One shared hypothetical scenario was applied to every finding; it is not
  verified per-file or per-data-flow context. Findings are textual matches
  only, not confirmed cryptographic use: each outcome holds only if the
  match reflects real use under the declared scenario.

Limitations:
  A planning indicator under the supplied assumptions, not a prediction of
  when a cryptographically relevant quantum computer will exist, a risk
  score, an exploitability finding or a compliance judgment. Algorithm
  properties only: protocols, implementations, key management and data
  flows are not assessed. HORIZON-PQ provides no production-qualified
  cryptographic protection.
  Details: docs/RISK.md
```

The directory report keeps the discovery order (path, line, identifier),
lists all seven outcomes in a fixed order, and shows the planning figures
once for the shared scenario. A `Limit reached: …` line and an `Errors:`
section (after the findings, before the warnings) appear exactly as in the
`scan` report. It never prints file content, snippets or the root path.

## Limitations

- **Algorithm level only.** Outcomes use registry metadata about algorithms.
  Protocols, implementations, parameters, key sizes, key management, forward
  secrecy and data flows are not assessed.
- **Textual evidence.** `risk scan` inherits every limitation of
  [discovery](DISCOVERY.md): a finding is a textual match, not proof that an
  algorithm is used, and the scan is not comprehensive.
- **One shared scenario.** `risk scan` applies the same X, Y, Z, exposure and
  usage to every finding; it does not know which data any file protects.
- **No prediction.** The program does not estimate when a cryptographically
  relevant quantum computer will exist; Z is supplied by the operator.
- **No score.** There are no scores, weights, probabilities or CVSS values,
  and outcomes are not ranked beyond the fixed report order.
- **No compliance.** Outcomes are not compliance, certification or audit
  judgments, and do not replace a migration plan or expert review.
- **Signatures.** R1 and R2 only state that the HNDL confidentiality model
  does not apply; signature migration may still be needed and is not
  assessed.
