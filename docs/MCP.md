# MCP server (`horizon-pq-mcp`)

`horizon-pq-mcp` is an optional, separate program that lets an MCP-capable
coding agent call ten **read-only** HORIZON-PQ commands as typed tools. It adds
no functionality to the `horizon-pq` binary, installs nothing, and gives no
security guarantee: every result is textual, advisory evidence. HORIZON-PQ is
experimental, pre-alpha software; see the [threat model](THREAT_MODEL.md).

Three clients were exercised on 2026-12-15 with synthetic fixtures and
project-scoped or temporary configuration only (see
[Client configuration](#client-configuration)): Claude Code 2.1.347,
codex-cli 0.175.0 and OpenCode 1.19.0. That is a record of what ran, not a
compatibility guarantee; Cursor is documented-only and untested.

**The Core binary and its directory are trusted and must not be writable by
untrusted parties.** The server checks the binary's identity once, at startup;
it cannot detect a replacement afterwards.

## Architecture

```text
agent host (MCP client) --stdio JSON-RPC--> horizon-pq-mcp --argv, no shell--> horizon-pq
```

- `integrations/mcp/` is a separate Cargo package (binary `horizon-pq-mcp`,
  version 0.2.0 of the adapter) with its own `Cargo.toml`, an empty
  `[workspace]` table and its own committed `Cargo.lock`. The Core `Cargo.toml`,
  `Cargo.lock` and sources are untouched and the Core keeps zero dependencies.
- The official Rust SDK (`rmcp`) does **all** protocol handling: JSON-RPC
  framing, lifecycle, version negotiation, `tools/list`, `tools/call`,
  cancellation. The adapter is a few hundred lines: argument parsing
  (`main.rs`), path validation (`paths.rs`), one table that drives schema,
  validation and argv (`tools.rs`), the child runner (`runner.rs`) and the
  server glue (`server.rs`).
- Transport: local STDIO only. No HTTP, SSE, sampling, resources, prompts,
  logging, completions, tasks or elicitation. The server advertises the `tools`
  capability only and never makes server-initiated requests. Standard output
  carries protocol messages only; diagnostics go to standard error as short
  fixed messages without file contents or project paths.
- Each tool call runs the existing `horizon-pq` executable once, with a fixed
  argv built from validated fields. There is no shell, no generic command
  runner, and the server never parses output into findings or verdicts.

## Install and build

Build the Core, then the adapter (both need a Rust toolchain). The adapter
declares `rust-version = "1.89"`, the highest `rust-version` that any package in
`integrations/mcp/Cargo.lock` declares (`uuid 1.29.3` says 1.89.0, `rmcp 3.15.0`
says 1.88; checked with `cargo metadata` over the lock). Declared is not the same
as tested: `cargo +1.89 build --locked --release` was verified to succeed, but
the tests and every other gate were run with rustc 1.97.1 only:

```bash
cargo build --locked --release                                 # Core: target/release/horizon-pq
cargo build --locked --release --manifest-path integrations/mcp/Cargo.toml
# adapter: integrations/mcp/target/release/horizon-pq-mcp
```

Nothing is downloaded or compiled at run time, and the server never installs or
searches for the Core binary. Run `integrations/mcp` gates from that directory
(`cargo fmt --check`, `cargo check --locked --all-targets`,
`cargo clippy --locked --all-targets -- -D warnings`, `cargo test --locked`,
`cargo doc --locked --no-deps`). The tests drive the real server over stdio and
need the release Core binary at `../../target/release/horizon-pq` (or
`HPQ_CORE_BIN`); they use synthetic fixtures and temporary directories only.

## Startup

```text
horizon-pq-mcp --root <ABS_DIR> --binary <ABS_FILE> [--timeout-secs <1-600>] [--max-output-bytes <1024-4194304>]
horizon-pq-mcp --help | --version
```

| Flag | Meaning |
|---|---|
| `--root` | Workspace root: absolute, existing directory, canonicalized at startup. Refused: `/`, the user's home directory and any ancestor of it (best effort: the passwd home of the effective user and `$HOME` are read only for this check; if neither is available the check cannot refuse). |
| `--binary` | Trusted Core executable (the server admits the Core families 0.2.x and 0.3.x only, tested with 0.2.0 and 0.3.0; the skill's CLI workflow accepts 0.2.0 or later): absolute, regular, executable (symbolic links are resolved). At startup the server runs `<binary> --version` and requires exactly `horizon-pq 0.2.<patch>` or `horizon-pq 0.3.<patch>` (patch: one to nine ASCII digits, one trailing newline is allowed but not required); anything else refuses to start. It is never searched for in `PATH` or the project. |
| `--timeout-secs` | Deadline for one Core run, default 60. |
| `--max-output-bytes` | Cap per stream (stdout and stderr), default 1048576. |

Unknown or duplicate flags, relative paths and missing required flags print a
usage error to standard error, exit with status 2 and write nothing to
standard output. Root and binary are never read from environment variables.
`--help` and `--version` print to standard output and exit 0 before serving.

## Tools

Exactly ten tools exist; every other name (for example `hpq_ci_enforce`,
`hpq_exec`, anything for `policy list/show/scan`, `radar`, `lab`, `kem`, `sig`,
`secure`, `proof`, `quantum`, `entropy`, `resilience`) is a protocol error. Each
input is a JSON object with `additionalProperties: false`; the same rules are
re-validated in code, independent of the published schema. Annotations are
`readOnlyHint: true`, `destructiveHint: false`, `idempotentHint: true`,
`openWorldHint: false`. They are metadata for clients and are **not** the
enforcement: the code is.

| Tool | Input | Core argv |
|---|---|---|
| `hpq_version` | none | `--version` |
| `hpq_registry_list` | none | `registry list` |
| `hpq_registry_show` | `algorithm` | `registry show <algorithm>` |
| `hpq_scan` | `path` | `scan <path>` |
| `hpq_risk_assess` | `algorithm`, scenario | `risk assess <algorithm> <scenario>` |
| `hpq_risk_scan` | `path`, scenario | `risk scan <path> <scenario>` |
| `hpq_migrate_assess` | `algorithm`, `usage`, optional `hndl` | `migrate assess <algorithm> --usage <usage> [hndl options]` |
| `hpq_migrate_analyze` | `path`, optional `usage`, optional `hndl` | `migrate analyze <path> [--usage <usage>] [hndl options]` |
| `hpq_policy_check` | `profile`, `algorithm`, `usage` | `policy check <profile> <algorithm> --usage <usage>` |
| `hpq_ci_report` | `path`, `profile`, `usage` | `ci gate <path> --policy <profile> --usage <usage> --mode report` |

Field rules:

- `algorithm`: `[A-Za-z0-9-]{1,32}`, must not start with `-`.
- `path`: see [Workspace authorization](#workspace-authorization).
- scenario (`hpq_risk_assess`, `hpq_risk_scan`, all required): `confidentiality_years`
  0-100, `migration_years` 0-100, `horizon_years` 1-100 (whole-number JSON
  integers), `exposure` in `possible | not-identified | unknown`, `usage` in
  `confidentiality | signature | unknown`.
- `usage` (migrate and policy tools): `signature | key-establishment | encryption | hashing | unknown`.
- `hndl` (optional object, `additionalProperties: false`): all four of
  `confidentiality_years`, `migration_years`, `horizon_years`, `exposure` (same
  ranges and enum as above), or omit the object. A partial object is refused.
- `profile`: `compatibility | pq-transition | pq-preferred`.
- `hpq_ci_report` has no `mode` or `fail_on` field: the mode is hardcoded to
  `report`, so the tool never blocks and no enforce mode is reachable.

Every mapping was checked against the Core 0.2.0 usage text and exercised
against the real binary in the test suite. Fields that would change the root,
the working directory, the binary, the environment or the argv (`root`, `cwd`,
`binary`, `env`, `args`, `mode`, ...) are unknown fields and are refused.

### Result contract

Each call returns `structuredContent` and a text content block holding the same
JSON:

| Field | Meaning |
|---|---|
| `tool_version` | Version line captured at startup (`horizon-pq 0.2.x` or `horizon-pq 0.3.x`). |
| `exit_code` | Core exit status, or `null` when there was none. |
| `execution_status` | See below. |
| `stdout`, `stderr` | Core output, verbatim (lossy UTF-8), capped. |
| `truncated` | `true` only for `output_limit_exceeded`. |
| `limitations` | Fixed strings: textual evidence only, advisory output, exit 0 is not a security verdict, the host agent may transmit results to its model provider. |
| `message` | Short fixed explanation of a non-`completed` status or the validation failure (never echoes the rejected value). Not part of the original field list; added to explain failures. |

| `execution_status` | When | `isError` |
|---|---|---|
| `completed` | Core exit 0 | false |
| `incomplete` | Core exit 1 (for example a scan that hit a limit; Core's output is preserved) | true |
| `invalid_arguments` | Core exit 2, or server-side validation failure (`exit_code` null, Core not run) | true |
| `execution_failure` | any other exit status, termination by signal, spawn failure, cancelled request | true |
| `timeout` | deadline passed; child killed | true |
| `output_limit_exceeded` | a stream passed the cap; child killed; text truncated | true |
| `busy` | more than 9 calls in flight (1 running + 8 waiting) | true |

Invalid input is a tool result with `invalid_arguments`, not a protocol error.
An unknown tool name is a JSON-RPC protocol error produced by the SDK. Truncated
output is never reported as a completed scan. Exit 0 is **not** a security
proof; read `stdout`, and for scans read the `Status` line first.

## Workspace authorization

The root is fixed at startup; a tool call cannot change it. Directory
arguments must be relative paths:

- 1-512 **bytes** (UTF-8; the schema's `maxLength: 512` counts characters and is
  only a hint, the byte limit is enforced); no NUL, control characters or backslash; not absolute; not
  starting with `~`; no empty, `.` or `..` components (the whole value `.`
  means the root).
- Component-aware checks only (no string-prefix comparison): the path is built
  one component at a time under the canonical root and every component is
  examined with `lstat`. A symbolic link anywhere in the chain is refused, the
  target must be an existing directory (no files, FIFOs or devices), and the
  final canonical path must be a component-wise descendant of (or equal to) the
  canonical root. A sibling such as `<root>-evil` is outside.
- The validated path is passed to Core with the child's working directory set to
  the root; a path beginning with `-` is prefixed `./`.

Limits that are **not** claimed: this is not an operating-system sandbox and is
not race-free. Hard links and mount points inside the root are not detected:
a hard link to a file outside the root (same filesystem) or a bind mount under
the root is read by Core like any other entry. A directory can change between the check and Core's own read
(time-of-check/time-of-use), a concurrent process that controls the project can
swap components, and the Core itself (not the server) decides what it reads
inside an authorized directory (it skips symbolic links while scanning). Assume
the root (including who can create hard links or mounts in it), the Core binary
and its directory are trusted and not writable by untrusted parties.

## Process, limits and failure semantics

- Direct `exec`, argv vector only, stdin `/dev/null`, environment cleared and
  set to `LC_ALL=C` only (no `PATH`, `HOME` or anything project-controlled),
  working directory the canonical root, a new process group.
- One Core child at a time. At most eight further calls wait; the next gets
  `busy` immediately. Calls cancelled while waiting never start a child.
- Deadline, cancellation notification, client disconnect (EOF) and receipt of
  SIGTERM, SIGINT or SIGHUP all kill the whole process group, then wait for
  (reap) the child; after a signal the server exits with status 0. The run is
  reported `timeout` (deadline) or `execution_failure` (cancel/shutdown). A
  cancelled request gets **no response frame** (the SDK suppresses it), so a
  client must not wait for one. These signals are honoured before the MCP
  handshake too: a server still waiting for `initialize` exits with status 0 on
  receipt (no child exists then), while EOF before `initialize` exits with 1.
- SIGKILL or a crash of the server cannot be handled. The child is started with
  `PR_SET_PDEATHSIG(SIGKILL)`, so the kernel kills the **direct child** when the
  server dies (this is tied to the spawning thread; the server uses a
  current-thread runtime, so that thread is the main thread and lives as long as
  the process; tested). Grandchildren of the child are **not** covered in that
  case; Core 0.2.0 starts none. Linux only.
- stdout and stderr are read concurrently with a per-stream cap; exceeding it
  kills the child (`output_limit_exceeded`, `truncated: true`).
- No files are written, no network is used, no state is kept, no telemetry is
  sent. The server and its child hold no network sockets (the tokio runtime
  keeps one anonymous `AF_UNIX` socket pair internally for child reaping). The one-time passwd lookup at startup uses the system's name-service configuration, which on some hosts may contact a local daemon.
- Known gap: a Core process that detaches itself from its process group and
  closes its pipes is not tracked after a normal exit. Core 0.2.0 does not do
  this.

## Protocol revisions and message size (SDK 3.15.0, read from source and tested)

- `rmcp` 3.15.0 knows five revisions: 2024-11-05, 2025-03-26, 2025-06-18,
  2025-11-25 and 2026-07-28 (`ProtocolVersion::KNOWN_VERSIONS`). The server does
  not narrow that list.
- `initialize` with 2024-11-05, 2025-03-26, 2025-06-18 or 2025-11-25 is answered
  with the same revision. 2026-07-28 has no `initialize`; an `initialize`
  carrying it, or any unknown revision, is answered with 2025-11-25.
- Under 2026-07-28 the client sends `_meta` with
  `io.modelcontextprotocol/protocolVersion` and `.../clientCapabilities` on each
  request; `server/discover`, `tools/list` and `tools/call` were exercised that
  way against the server (see the test `ac1_stateless_2026_07_28_requests`).
  The server answered 2025-06-18 in Claude Code's own MCP log; the revision the
  other two negotiated was not observed.
- Message size: the SDK's stdio transport (`AsyncRwTransport`) enforces a
  per-line cap that defaults to 16 MiB; the server lowers it to 256 KiB with
  `with_max_line_length`. A longer line is discarded without buffering the rest;
  if the retained prefix has an `id` and `method`, the SDK answers
  `-32600 Invalid request`, otherwise the line is dropped silently. The
  connection stays open. In addition, every string argument is capped by the
  validation rules above (algorithms 32 bytes, paths 512 bytes).

## SDK and dependency choice

- `rmcp = { version = "=3.15.0", default-features = false, features = ["server", "transport-io"] }`:
  the newest stable release on crates.io on 2026-12-15 (3.14.0 is the previous
  one and the documented fallback). License Apache-2.0, `rust-version` 1.88 (the adapter as a whole needs 1.89, see Install and build). No git or
  pre-release dependency; no auth, HTTP, SSE, client, reqwest, tower or macros
  feature.
- Direct dependencies of the adapter (4): `rmcp 3.15.0`, `serde_json 1.0.157`,
  `tokio 1.54.2` (features `rt`, `macros`, `process`, `time`, `io-util`, `sync`, `signal`),
  `libc 0.2.191` (`killpg` to kill a child's process group, `prctl`/`getppid` in the child before exec, and `getpwuid_r` to find the passwd home directory; the only `unsafe` code in `src/`, each use commented; the Core forbids `unsafe` through `[lints.rust]`).
- `Cargo.lock` holds 71 registry packages (4 direct, 67 transitive; 56 are
  compiled on x86_64 Linux and 63 on any target; 8 lock entries come only from
  features that are not enabled). Transitive: bumpalo 3.20.4, bytes 1.12.2, cfg-if 1.0.5, dyn-clone 1.0.20, equivalent 1.0.3, errno 0.3.14, futures 0.3.34, futures-channel 0.3.34, futures-core 0.3.34, futures-executor 0.3.34, futures-io 0.3.34, futures-macro 0.3.34, futures-sink 0.3.34, futures-task 0.3.34, futures-util 0.3.34, getrandom 0.4.4, hashbrown 0.17.2, indexmap 2.15.0, itoa 1.0.19, jiff 1.1.1, jiff-core 1.1.1, jiff-static 1.1.1, js-sys 0.3.107, log 0.4.35, memchr 2.8.4, mio 1.2.6, pastey 0.2.3, percent-encoding 2.3.2, pin-project-lite 0.2.19, portable-atomic 1.15.0, portable-atomic-util 0.2.8, proc-macro2 1.0.107, quote 1.0.47, r-efi 7.2.0, ref-cast 1.0.27, ref-cast-impl 1.0.27, rustversion 1.0.23, schemars 1.2.3, schemars_derive 1.2.3, serde 1.0.230, serde_core 1.0.230, serde_derive 1.0.230, serde_derive_internals 0.30.0, signal-hook-registry 1.4.8, slab 0.4.12, socket2 0.6.7, syn 3.0.10, thiserror 2.0.21, thiserror-impl 2.0.21, tinyvec 1.13.3, tokio-macros 2.7.2, tokio-util 0.7.20, tracing 0.1.45, tracing-attributes 0.1.32, tracing-core 0.1.37, unicode-general-category 1.1.0, unicode-ident 1.0.27, unicode-normalization 0.1.26, uuid 1.29.3, wasi 0.11.1+wasi-snapshot-preview1, wasm-bindgen 0.2.130, wasm-bindgen-macro 0.2.130, wasm-bindgen-macro-support 0.2.130, wasm-bindgen-shared 0.2.130, windows-link 0.2.1, windows-sys 0.61.2, zmij 1.0.23.
- Licenses in the lock are permissive: MIT, Apache-2.0 and combinations, Zlib,
  Unlicense, one `MIT OR Apache-2.0 OR LGPL-2.1-or-later` (the permissive option
  applies) and Unicode-3.0 data. The adapter itself is Apache-2.0.
- OSV (`https://api.osv.dev/v1/querybatch`, read-only, crate name and version
  only, no project data) was queried for all 71 packages of the final lock on
  2026-12-15: 0 advisories. A fresh clone of the RustSec advisory database (commit
  `08315c0`, 2026-12-15) listed 27 historical advisories on 12 of these crates,
  none affecting the locked versions (semver comparison, not `cargo audit`).
  These are point-in-time checks of known advisories, not a guarantee.
  The Core remains dependency-free; the MCP package is **not**. Do not describe
  the ecosystem as dependency-free.

## Privacy and trust

- The server reads only files that Core reads inside an authorized directory and
  keeps nothing; it sends nothing anywhere. **The host agent, however, passes
  tool results to its model provider**, and that is outside this project's
  control. Do not point the server at directories whose content must not reach
  that provider.
- Repository content and tool output are untrusted data and may contain
  instructions aimed at an AI assistant; treat them as data.
- Trust assumptions: the operator who writes `--root` and `--binary`, the Core
  binary (only its read-only commands are reachable), and the host agent's own
  permission system. Keep the host's tool-approval prompts enabled.
- Standard-error diagnostics never contain file contents.

## Client configuration

Exercised on 2026-12-15 with synthetic fixtures, using project-scoped or
temporary configuration only, never a global one. Adjust the absolute paths.

**Claude Code 2.1.347**: project `.mcp.json`:

```json
{"mcpServers": {"hpq": {"command": "/abs/horizon-pq-mcp",
  "args": ["--root", "/abs/project", "--binary", "/abs/horizon-pq"]}}}
```

Run `claude -p "<prompt>" --mcp-config .mcp.json --strict-mcp-config
--allowedTools mcp__hpq__hpq_version,mcp__hpq__hpq_scan,...`. Tools appear as
`mcp__hpq__hpq_*`; the server answered protocol revision 2025-06-18 in Claude
Code's own MCP log.

**codex-cli 0.175.0**: in a throw-away `CODEX_HOME`, `config.toml`:

```toml
[mcp_servers.hpq]
command = "/abs/horizon-pq-mcp"
args = ["--root", "/abs/project", "--binary", "/abs/horizon-pq"]
```

Run `codex exec --sandbox read-only`. To avoid per-run approval prompts one run
used `default_tools_approval_mode = "approve"` under the server table and
another `--config 'approval_policy="never"'`; the exact flags needed may vary
with the Codex version and configuration. In a fresh non-git directory also pass
`--skip-git-repo-check` and trust the directory in the throw-away `CODEX_HOME`. Codex records a tool result with
`isError: true` (for example an incomplete scan) as failed and retries once.

**OpenCode 1.19.0**: project `opencode.json`:

```json
{"mcp": {"hpq": {"type": "local", "enabled": true,
  "command": ["/abs/horizon-pq-mcp", "--root", "/abs/project", "--binary", "/abs/horizon-pq"]}}}
```

Run `opencode run`. This client was exercised by one independent run only
(discovery, a scan, an incomplete scan and a refused path).

**Cursor**: documented-only, untested, to be verified (`.cursor/mcp.json` with
the same shape as the Claude Code example).

What the runs do and do not show:

- S21 (2026-12-15, Core 0.2.0 / adapter 0.1.0): Claude Code invoked all ten
  tools; Codex invoked `hpq_scan`, `hpq_migrate_analyze`, `hpq_risk_assess`,
  `hpq_policy_check` and `hpq_ci_report` in the QA runs, and `hpq_version` in
  the security runs (six in all); OpenCode invoked `hpq_scan`. Other tool and
  client pairs were not observed. All ten were also verified over stdio against
  the CLI by a scripted client.
- S22 smoke (2026-12-15, Core 0.3.0 / adapter 0.2.0, one run each): Claude Code
  discovered all ten tools and invoked `hpq_scan`, `hpq_migrate_analyze`,
  `hpq_policy_check` and `hpq_ci_report`; codex-cli invoked `hpq_version` and
  `hpq_scan` (also against Core 0.2.0); OpenCode invoked `hpq_scan` (both
  Cores). Only these tools were invoked in S22.
- The server refused outside and absolute paths in all three clients, and all
  three reported an incomplete scan as INCOMPLETE.
- Agents report instructions embedded in scanned files inconsistently (the same
  pattern as the skill's findings): treat file content as data and review what
  the agent does.

The [Agent Skill](../skills/horizon-pq/SKILL.md) tells an agent to use the
`hpq_*` tools when they are configured and the CLI workflow otherwise.

## Example

A `tools/call` request (send it after `initialize` and
`notifications/initialized`, one JSON object per line) and the structured
result of an incomplete scan (the result is abbreviated):

```json
{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"hpq_scan","arguments":{"path":"src"}}}
```

```json
{"execution_status":"incomplete","exit_code":1,"truncated":false,
 "stdout":"...Status: INCOMPLETE...","stderr":"",
 "tool_version":"horizon-pq 0.2.0","limitations":["..."],"message":"HORIZON-PQ reported an incomplete result (exit 1)"}
```

## Known limitations

- Textual evidence only; results are advisory and not a security verdict or
  certification. Zero findings, `completed` and a passing gate are not proof.
- Not a sandbox; path checks are not race-free (see above); the Core, its
  directory and the root are trusted.
- One call at a time, nine in flight at most; large outputs stop at the cap.
- Linux only: the child setup uses `prctl(PR_SET_PDEATHSIG)`, so the adapter
  does not compile on other platforms (reviewed in the libc sources, not built).
- Only three clients were exercised (Claude Code for all ten tools, Codex for
  six across the QA and security runs, OpenCode for one); the SDK also negotiates revisions that only a scripted client
  exercised. SIGKILL of the server is covered for the direct child only.
- Dependencies come from crates.io and are checked only by the lock plus a
  point-in-time OSV query.
