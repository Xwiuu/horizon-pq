# HORIZON-PQ commands (Core 0.2.0 or later)

Every example below is executed by the repository's validation script against
synthetic fixtures. Paths such as `project`, `pq`, `clean`, `ambiguous`,
`incomplete` and `boundary/authorized` stand for the authorized directory you
were given; replace them with it. Options are case-sensitive and each takes its
value as a separate token (`--mode report`, never `--mode=report`).

Only the commands in this file belong to the default workflow. The other
families (`quantum`, `entropy`, `resilience`, `kem`, `sig`, `secure`, `proof`,
`lab`) are research or provider-backed operations, and `radar` contacts a
network endpoint. Do not run them unless the user explicitly asks for that
specific command.

## Check the tool

```console
$ horizon-pq --version  # expect: horizon-pq 0.<minor>.<patch>
```

`horizon-pq --help` and `horizon-pq <family> --help` print the authoritative
usage. If the command is not found, see "Missing binary" in `SKILL.md`.

## Registry (what HORIZON-PQ knows)

```console
$ horizon-pq registry list  # expect: ML-KEM-768
$ horizon-pq registry show rsa  # expect: quantum-vulnerable
$ horizon-pq registry show nonexistent  # exit 2  # expect: unknown algorithm
```

The registry has 16 algorithms. Identifiers are matched ASCII
case-insensitively. Hybrid names such as `X25519MLKEM768` are not registry
identifiers and exit 2.

## Discovery: `scan`

```console
$ horizon-pq scan project  # expect: Status: COMPLETE  # expect: textual-match
$ horizon-pq scan clean  # expect: Findings: 0  # expect:   (none)
$ horizon-pq scan no-such-dir  # exit 2  # expect: directory not found
```

`scan` is an offline, static, textual search for the 16 registry identifiers in
files with these extensions only: `rs py js ts jsx tsx java kt go c h cpp hpp cs
php rb pl pm sh`. It skips hidden entries, symbolic links, `target`,
`node_modules`, `vendor`, `build`, `dist`, `venv`, `__pycache__`, files over
1 MiB and every other file type (configuration, certificates, keys, lock files,
Markdown). It never prints file content. Matching is case-insensitive on the
identifier text, so comments, strings and variable names such as `rsa_key` match;
`RSA2048` and library calls that do not contain the name do not.

Exit codes: `0` complete (with or without findings; findings never change the
code), `1` incomplete or unreadable, `2` usage error or invalid directory.

### Reading a report

Read in this order:

1. `Status:` is `COMPLETE` or `INCOMPLETE`. When incomplete, the next line is
   `Limit reached: <name> (<n>)`, and errors are listed as `<path>: <reason>`.
2. `Files scanned` and `Entries skipped`: skipped entries are not evaluated.
3. `Findings:` rows: `ALGORITHM  QUANTUM  EVIDENCE  LOCATION`. Evidence is
   always `textual-match`. The quantum class describes the algorithm, not the
   application.

### Incomplete scans

```console
$ horizon-pq scan incomplete  # exit 1  # expect: Status: INCOMPLETE  # expect: Limit reached: maximum directory depth (64)
```

A scan is incomplete when a limit is reached (depth 64, 100000 directory
entries, 10000 eligible files, 64 MiB read, 10000 findings) or an entry cannot
be read (reported as `<path>: permission denied`, `I/O error` and similar). The
partial report is still printed and `error: scan incomplete` goes to stderr.
Treat an incomplete scan as a failure to evaluate: report that status first,
list what was found as partial evidence only, say what was not covered, and make
no positive statement about the tree. Narrow the scope (scan a subdirectory) or
ask the user how to proceed; do not raise limits or work around them. The same
rule applies to `risk scan`, `migrate analyze`, `policy scan` and `ci gate`,
which all exit 1.

## HNDL planning: `risk`

```console
$ horizon-pq risk assess RSA --confidentiality-years 15 --migration-years 3 --horizon-years 12 --exposure possible --usage confidentiality  # expect: Outcome: PRIORITY_REVIEW  # expect: hypothetical, not a prediction
$ horizon-pq risk scan project --confidentiality-years 15 --migration-years 3 --horizon-years 12 --exposure possible --usage confidentiality  # expect: Findings by outcome
$ horizon-pq risk assess RSA --usage confidentiality  # exit 2  # expect: missing required option
```

All five options are required, each once. They are the operator's assumptions:
`--confidentiality-years` (X, 0-100) is how long the data must stay
confidential, `--migration-years` (Y, 0-100) is the migration duration,
`--horizon-years` (Z, 1-100) is a hypothetical threat horizon, `--exposure` is
`possible`, `not-identified` or `unknown`, and `--usage` is `confidentiality`,
`signature` or `unknown`. Ask the user for these values; never choose them.
Outcomes (`PRIORITY_REVIEW`, `NO_MARGIN`, `SCENARIO_MARGIN`,
`EXPOSURE_NOT_IDENTIFIED`, `INSUFFICIENT_CONTEXT`, `OUTSIDE_HNDL_SCOPE`,
`ALGORITHM_NOT_DIRECTLY_QUANTUM_VULNERABLE`) are planning indicators under those
assumptions. `INSUFFICIENT_CONTEXT` is not low risk; `SCENARIO_MARGIN` and
`OUTSIDE_HNDL_SCOPE` are not security verdicts. `risk scan` applies one shared
scenario to every finding. Exit codes: 0 complete, 1 scan incomplete or
unreadable, 2 usage error.

## Migration investigation: `migrate`

```console
$ horizon-pq migrate assess RSA --usage key-establishment  # expect: Outcome: REVIEW_MIGRATION  # expect: not drop-in replacements
$ horizon-pq migrate assess RSA --usage unknown  # expect: CONFIRM_USAGE
$ horizon-pq migrate analyze project  # expect: Usage: unknown (default; not inferred from files)  # expect: CONFIRM_USAGE
$ horizon-pq migrate analyze pq  # expect: VALIDATE_PQ_INTEGRATION
$ horizon-pq migrate analyze project --usage signature  # expect: Usage: signature
$ horizon-pq migrate assess RSA --usage key-establishment --confidentiality-years 15  # exit 2  # expect: incomplete HNDL scenario
```

`--usage` is `signature`, `key-establishment`, `encryption`, `hashing` or
`unknown`. `assess` requires it; `analyze` defaults to `unknown`. A usage is
never inferred from the code, and `analyze` applies one usage to **every**
finding, so confirm real use first and re-run per usage when a tree mixes uses.
The optional HNDL options are all four of `--confidentiality-years`,
`--migration-years`, `--horizon-years` and `--exposure`, or none. Outcomes:
`REVIEW_MIGRATION`, `CONFIRM_USAGE` (multi-purpose algorithm such as RSA with an
unknown usage), `REVIEW_SECURITY_MARGIN` (AES, SHA), `VALIDATE_PQ_INTEGRATION`
(ML-KEM, ML-DSA, SLH-DSA), `INCOMPATIBLE_USAGE` (the usage contradicts the
algorithm; an outcome, not an error), `INSUFFICIENT_CONTEXT`. Exit codes follow
`scan`. See `migration.md` for how to use candidates.

## Policy: `policy` (experimental and advisory)

```console
$ horizon-pq policy list  # expect: pq-transition
$ horizon-pq policy show pq-preferred  # expect: Profile: pq-preferred
$ horizon-pq policy check pq-transition RSA --usage signature  # expect: Outcome: RESTRICTED
$ horizon-pq policy check pq-transition RSA --usage key-establishment  # expect: Outcome: DENIED
$ horizon-pq policy check pq-transition ML-KEM-768 --usage key-establishment  # expect: Outcome: PERMITTED
$ horizon-pq policy scan pq-transition project --usage key-establishment  # expect: Findings by policy outcome
$ horizon-pq policy check no-profile RSA --usage signature  # exit 2
```

Profiles: `compatibility`, `pq-transition`, `pq-preferred` (exact, case-sensitive).
They are HORIZON-PQ experimental internal policies, not NIST, CNSA, government
or regulatory profiles. `check` and `scan` require or default a declared
`--usage` (`scan` defaults to `unknown`, which yields `CONTEXT_REQUIRED`).
Outcomes: `PERMITTED` (not a security guarantee), `RESTRICTED` (acceptable only
under conditions HORIZON-PQ does not verify), `DENIED`, `CONTEXT_REQUIRED`
(never a positive verdict), `INCOMPATIBLE_USAGE` (the usage contradicts the
algorithm; not a policy rejection). A `DENIED` outcome is never a failing exit
code: exit codes are 0 complete, 1 incomplete or unreadable, 2 usage error.

## CI gate: `ci gate`

```console
$ horizon-pq ci gate project --policy pq-transition --usage key-establishment --mode report  # expect: Gate result: NOT_ENFORCED
$ horizon-pq ci gate project --policy pq-transition --usage key-establishment --mode enforce --fail-on DENIED  # exit 3  # expect: Gate result: BLOCKED
$ horizon-pq ci gate pq --policy pq-transition --usage key-establishment --mode enforce --fail-on DENIED  # expect: Gate result: PASS
$ horizon-pq ci gate incomplete --policy pq-transition --usage key-establishment --mode report  # exit 1  # expect: Gate result: INCOMPLETE
$ horizon-pq ci gate project --policy pq-transition --usage key-establishment --mode report --fail-on DENIED  # exit 2  # expect: not allowed with --mode report
```

Required: `--policy`, `--usage` and `--mode` (`report` or `enforce`). **Use
`--mode report` by default**: it evaluates and prints but never blocks.
`enforce` needs at least one `--fail-on` (`DENIED`, `RESTRICTED`,
`CONTEXT_REQUIRED`, `INCOMPATIBLE_USAGE`); use it only on the user's explicit
instruction, with the blocking outcomes they named. The usage is declared by the
operator and applied to every finding.

| Exit | Gate result | Meaning |
|---|---|---|
| 0 | `PASS` or `NOT_ENFORCED` | Complete evaluation; nothing blocked (or report mode). Not a security approval. |
| 1 | `INCOMPLETE` | Scan incomplete or unreadable. There is no policy result, even in report mode. Do not call it a pass. |
| 2 | none | Usage error or invalid directory; nothing was scanned. |
| 3 | `BLOCKED` | Enforce mode, complete scan, at least one finding with a blocking outcome. This is about evaluated text only. |

Consume the exit code, not the report text. Never pipe the gate into another
command in a pipeline definition without preserving its status, and never add
`|| true` or `continue-on-error`. A blocking finding can be a comment or a
string: confirm the real usage before reacting to it.

## Exit codes at a glance

| Code | `scan`, `risk`, `migrate`, `policy`, `registry` | `ci gate` |
|---|---|---|
| 0 | complete (any findings or outcomes) | complete, not blocked |
| 1 | incomplete, unreadable, or output write failure | incomplete, unreadable, or write failure |
| 2 | usage error or invalid directory | usage error or invalid directory |
| 3 | not used | blocked (enforce mode) |

Any other code, or a missing binary, is an environment failure: report it and do
not interpret output.
