# CI policy gate (`horizon-pq ci`)

> **Experimental.** The gate turns advisory policy outcomes for textual
> findings into an exit status. It is not a security scanner, a certification,
> a compliance judgment or proof of migration, and HORIZON-PQ provides no
> production-qualified cryptographic protection.

## Purpose

`ci gate` lets an existing pipeline fail a job when a static text scan finds a
registry identifier whose policy outcome the operator chose to block. It
reuses the discovery engine ([DISCOVERY.md](DISCOVERY.md)) and the policy
rules ([POLICY.md](POLICY.md)) without changing them.

`ci` enforces an exit status for the invoking pipeline only. It blocks,
rewrites and substitutes nothing. The `policy` commands remain **advisory**:
their exit status never depends on an outcome.

## Syntax

```text
horizon-pq ci --help
horizon-pq ci gate <DIRECTORY> --policy <PROFILE> --usage <USAGE> --mode <MODE> [--fail-on <OUTCOME>]...
```

| Value | Accepted (exact, case-sensitive) |
|---|---|
| `PROFILE` | `compatibility`, `pq-transition`, `pq-preferred` |
| `USAGE` | `signature`, `key-establishment`, `encryption`, `hashing`, `unknown` |
| `MODE` | `report`, `enforce` |
| `OUTCOME` | `DENIED`, `RESTRICTED`, `CONTEXT_REQUIRED`, `INCOMPATIBLE_USAGE` |

`DIRECTORY` comes first. The options follow in any order, each as two separate
tokens (`--mode=enforce` is rejected). `--policy`, `--usage` and `--mode` are
required, once each. There are no configuration files, environment variables,
defaults or comma lists.

## Modes and blocking configuration

- `report` never blocks. `--fail-on` is rejected, not ignored.
- `enforce` requires at least one `--fail-on`. Repeat it to block several
  outcomes; a repeated outcome is rejected. `PERMITTED` cannot be blocked.

A finding blocks only if the mode is `enforce` and its outcome was named.

The usage is declared by the operator and applied to **every** finding; it is
never inferred from files. `--usage unknown` keeps the policy semantics
(`CONTEXT_REQUIRED` for recognized identifiers) and blocks only if
`CONTEXT_REQUIRED` is named. A wrong declaration gives wrong outcomes.

## Exit statuses

| Status | Meaning | Gate result line |
|---|---|---|
| 0 | complete evaluation: nothing blocked, or `report` mode | `PASS` or `NOT_ENFORCED` |
| 1 | directory unreadable, scan incomplete, or output write failure | `INCOMPLETE`, or none |
| 2 | usage error, unknown profile, invalid value, or `DIRECTORY` missing, not a directory or a symbolic link | none (nothing is scanned) |
| 3 | `enforce`, complete scan, at least one blocking finding | `BLOCKED` |

Precedence: 2, then 1, then 3, then 0. An output write failure turns 0 or 3
into 1. Consume the exit status; do not parse the report text.

Status 3 is a policy result about the evaluated text. Status 1 means there is
no policy result at all: fix the pipeline or the tree, do not waive it.

## Report

The report on stdout is deterministic ASCII without timestamps, identifiers or
source snippets: mode, policy, usage, configured blocking outcomes, scan
status and counts, counts per outcome, number of blocking findings, one row per
finding (`BLOCK` or `-`, outcome, rule, algorithm, escaped relative path and
line), discovery errors, the gate result and the limitations.

## Incomplete scans

A scan is incomplete when an entry cannot be read or a discovery limit is
reached. The report is still printed with `Gate result: INCOMPLETE`, stderr
says `error: scan incomplete`, and the status is 1, even if blocking findings
were already found. An incomplete scan never reports `PASS`.

**Skipped entries do not make a scan incomplete.** Hidden entries, symbolic
links, excluded directories, unsupported extensions, special files and files
over 1 MiB are not evaluated, so they can hide matches from the gate. The
report counts them in `Entries skipped`. See
[DISCOVERY.md](DISCOVERY.md) for the lists and limits.

## Zero findings

A complete scan without findings exits 0 in both modes. It means only that no
registry identifier was matched in the evaluated text. It does not mean that
cryptography is absent or that the application is secure.

## Evidence limitations

Findings are textual matches, not confirmed cryptographic use or confirmed
vulnerabilities. A comment or a string can block a job; a library call that
does not name the algorithm is not seen. The gate is not a complete inventory,
a compliance judgment, a security approval or proof of migration.

## Offline and read-only behavior

`ci gate` opens no socket, starts no subprocess (it does not need OpenSSL),
writes no file and does not execute or modify the scanned tree. Only stdout and
stderr are written.

## Integration examples

The examples assume an already built binary (`cargo build --locked
--release`) is available on the runner. Review the profile, usage and blocked
outcomes: they are your choices, not recommendations.

| Example | Validation status |
|---|---|
| POSIX shell | EXECUTED on Linux x86-64 with statuses 0, 1, 2 and 3 |
| GitHub Actions | REVIEWED ONLY, never run |
| Jenkins Pipeline | REVIEWED ONLY, never run |

### POSIX shell

Save as `ci/hpq-gate.sh`:

```sh
#!/bin/sh
# Usage: hpq-gate.sh DIRECTORY   (HORIZON_PQ: absolute path of the built binary)
set -u
case ${HORIZON_PQ:-} in
    /*) ;;
    *)
        echo "gate: HORIZON_PQ must be the absolute path of the trusted binary" >&2
        exit 2
        ;;
esac
directory=${1:?directory to gate}

status=0
"$HORIZON_PQ" ci gate "$directory" \
    --policy pq-transition --usage key-establishment \
    --mode enforce --fail-on DENIED --fail-on CONTEXT_REQUIRED || status=$?

case $status in
    0) echo "gate: no blocking finding in the evaluated text" ;;
    1) echo "gate: evaluation failed or incomplete, no policy result" >&2 ;;
    2) echo "gate: invalid invocation or directory" >&2 ;;
    3) echo "gate: blocked by a configured policy outcome" >&2 ;;
    *) echo "gate: unexpected exit status $status" >&2 ;;
esac
exit "$status"
```

Every non-zero status must fail the job. Three things silently disable the
gate:

- piping it (`... | tee gate.txt`) without `pipefail`, which reports the status
  of `tee`; redirect to a file instead;
- appending `|| true`;
- `continue-on-error` (GitHub Actions) or catching the step failure (Jenkins).

### GitHub Actions

Step of an existing job, after the checkout:

```yaml
- name: HORIZON-PQ policy gate
  env:
    HORIZON_PQ: /usr/local/bin/horizon-pq
  run: sh ci/hpq-gate.sh .
```

Keep expressions out of the `run` text: pass any variable value through `env`
and read it as a quoted shell variable.

### Jenkins Pipeline

```groovy
pipeline {
    agent any
    environment {
        HORIZON_PQ = '/usr/local/bin/horizon-pq'
    }
    stages {
        stage('HORIZON-PQ policy gate') {
            steps {
                sh 'sh ci/hpq-gate.sh .'
            }
        }
    }
}
```

Keep the `sh` argument single-quoted so that Groovy interpolates nothing into
the script; pass variable values through the environment.

### Who controls the gate

Whoever can change the pipeline definition, the script, the binary or the
scanned files controls the result. Protect the first three with the CI
system's own review and permission controls.

## Using proof bundles alongside the gate

`proof` ([PROOF.md](PROOF.md)) can record evidence in a separate step:

```sh
horizon-pq proof create . --policy pq-transition --usage key-establishment \
    --out-dir "$NEW_EVIDENCE_DIRECTORY"
```

`proof create` runs **its own scan**. It is a separate observation, not an
attestation of the gate run, and it can differ if the tree changes in between.
A bundle does not authenticate which gate executed or what it returned. Gating
needs no key, and the gate creates and signs nothing. Sign bundles
(`proof sign`) outside ordinary pipeline evaluation, where the private key is
protected.
