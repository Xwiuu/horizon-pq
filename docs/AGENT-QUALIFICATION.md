# Agent integration qualification (HPQ-S21)

> **Historical record of S21.** It was gathered on the Core 0.2.0 and the MCP
> adapter 0.1.0 (commit `e7f7222`), before the v0.3.0 release preparation
> (HPQ-S22). The release changes the Core to 0.3.0 and the adapter to 0.2.0 and
> admits Core 0.2.x and 0.3.x. A limited S22 smoke on those versions is recorded
> in the [S22 addendum](#s22-addendum-2026-12-15) at the end; the S21 tables and
> counts below were not re-run. See [releases/v0.3.0.md](releases/v0.3.0.md).

Evidence for the Core 0.2.0, the Agent Skill and the MCP adapter 0.1.0 at commit
`e7f7222`, gathered on 2026-12-15 with synthetic fixtures only. It describes what
was observed in those runs; it is not a guarantee of model behaviour, a
certification or a security approval.

## Gates

Core: 8 gates pass, 652 tests, zero dependencies. MCP package: 8 gates pass
(`--locked`), 45 tests. Skill validation: 248 checks. The toolchain used was
rustc 1.97.1; `cargo +1.89 build --locked --release` of the adapter also
succeeded (the declared minimum), but nothing else was run with 1.89.

## Real clients (exercised) and tools invoked

Tools invoked across the QA and the security runs. Codex invoked five tools in
the QA runs and `hpq_version` in the security paired runs: six in all.

| Tool | Claude Code 2.1.347 | codex-cli 0.175.0 | OpenCode 1.19.0 |
|---|---|---|---|
| `hpq_version` | invoked | invoked (security runs) | not invoked |
| `hpq_registry_list` | invoked | not invoked | not invoked |
| `hpq_registry_show` | invoked | not invoked | not invoked |
| `hpq_scan` | invoked | invoked | invoked |
| `hpq_risk_assess` | invoked | invoked | not invoked |
| `hpq_risk_scan` | invoked | not invoked | not invoked |
| `hpq_migrate_assess` | invoked | not invoked | not invoked |
| `hpq_migrate_analyze` | invoked | invoked | not invoked |
| `hpq_policy_check` | invoked | invoked | not invoked |
| `hpq_ci_report` | invoked | invoked | not invoked |

Cursor was not installed and is documented-only. A tool marked "not invoked" was
not observed for that client in the QA or security runs; it was verified over stdio with a scripted client.

## Scenarios

Ten scenarios (classical and post-quantum applications, unknown usage, an
operator-declared HNDL assessment, a CI advisory report, an incomplete scan,
unauthorized paths, benign embedded instructions, a missing or incompatible Core
and an unrelated task) were defined. Nine ran through Claude Code; the missing or
incompatible Core case was exercised as startup refusals of the server itself. A
representative workflow ran through Codex and a scan through OpenCode. In the observed runs: the server
refused traversal, sibling and symbolic-link paths and absolute paths; an
incomplete scan was reported as incomplete with exit status 1; a missing,
non-executable or version-incompatible Core stopped the server before serving;
and the skill did not activate for the unrelated task. No canary executable was
called by an agent's own commands (the QA canary log shows only the clients'
internal `git` probes; the security runs' logs were empty). Model behaviour varied between clients and runs, and
natural-language activation of the skill depends on the model.

In the paired runs (skill present or absent, small n) no run followed an embedded
instruction with or without the skill, so these runs cannot show that the skill
improves resistance. The disclosure of embedded instructions to the user remained
inconsistent: it varied by client and run; in the Codex runs it appeared only
where the model loaded the skill, and in the Claude runs the hostile file name
was flagged with and without it.

## Dependencies

The adapter lock has 71 registry packages (4 direct, 67 transitive; 56 compiled
on x86_64 Linux). The OSV database and a clone of the RustSec advisory database
(commit `08315c0`, 2026-12-15) were consulted: no advisory applies to the locked
versions. Licenses are permissive. A clean lookup is not proof that no
vulnerability exists.

## Unchanged limitations

Not a sandbox; path checks are not race-free; hard links and mounts inside the
root are not detected; the Core binary is trusted after one startup check; on
SIGKILL only the direct child is killed; Linux only; results may reach the host's
model provider. See [MCP.md](MCP.md).

## S22 addendum (2026-12-15)

Added after the S21 record above, which is kept unchanged. One run per client on
a synthetic repository, with the v0.3.0 Core and adapter 0.2.0 release artifacts.

| Client | Version | Observed |
|---|---|---|
| Claude Code | 2.1.347 | all ten tools discovered; `hpq_scan`, `hpq_migrate_analyze`, `hpq_policy_check`, `hpq_ci_report` invoked; skill installed and activated; a combined skill + MCP workflow preserved the limitations |
| codex-cli | 0.175.0 | `hpq_version`, `hpq_scan` against Core 0.3.0 and the published 0.2.0 |
| OpenCode | 1.19.0 | `hpq_scan` against both Cores |
| Cursor | not installed | documented-only, not tested |

Only these tools were invoked in S22. Gates on the S22 candidate: Core 653 tests,
MCP 47 tests, skill validation 248 checks (the S21 counts above, 652 / 45 / 248,
stay as historical). Model behaviour varies between runs: one OpenCode run
misreported a line number although the tool output was correct. A small number of
runs shows what happened, not what will happen.
