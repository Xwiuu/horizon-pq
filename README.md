<p align="center">
  <img src="docs/assets/banner.svg" alt="HORIZON-PQ: Post-Quantum Security Engineering Toolkit. Built for the Post-Quantum Era." width="100%">
</p>

# HORIZON-PQ

**Post-Quantum Security Engineering Toolkit**

![Version 0.3.0](https://img.shields.io/badge/version-0.3.0-0a1628)
![License Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-0a1628)
![Language Rust](https://img.shields.io/badge/language-Rust-0a1628)
![Platform Linux x86-64](https://img.shields.io/badge/platform-Linux%20x86--64-0a1628)

> [!WARNING]
> **Experimental, pre-alpha.** HORIZON-PQ provides no production-qualified
> cryptographic protection. Do not use it to secure data, systems or
> communications.

**Discover. Assess. Migrate. Protect. Verify.**

HORIZON-PQ is a command-line toolkit, written in Rust, for engineers preparing
a migration to post-quantum cryptography. It finds textual references to
algorithms in source files, assesses harvest-now-decrypt-later exposure for a
declared scenario, gives migration and policy guidance, runs ML-KEM, ML-DSA and
CMS operations through OpenSSL, and produces verifiable evidence bundles. Use
it on synthetic or non-sensitive data.

[Quickstart](#quickstart) · [Installation](#installation) ·
[Commands](#command-families) · [Limitations](#security-limitations) ·
[Documentation](#documentation)

## Quickstart

Requirements: Linux x86-64, Git and a stable Rust toolchain with Cargo that
supports the 2024 edition. These commands need no cryptographic provider.

```bash
git clone https://github.com/Xwiuu/horizon-pq.git
cd horizon-pq
cargo build --locked --release
HPQ="$PWD/target/release/horizon-pq"

demo=$(mktemp -d)
mkdir "$demo/source"
printf 'let a = "RSA";\nlet b = "ML-KEM-768";\n' > "$demo/source/example.rs"

"$HPQ" scan "$demo/source"
"$HPQ" migrate analyze "$demo/source" --usage key-establishment
"$HPQ" ci gate "$demo/source" --policy pq-transition \
    --usage key-establishment --mode report
```

With OpenSSL 3.5.0 or later, continue in the same shell with an ML-KEM round
trip. The keys are unencrypted throwaway files.

```bash
"$HPQ" kem keygen ML-KEM-768 --out-dir "$demo/kem-keys"
"$HPQ" kem encaps --public-key "$demo/kem-keys/public.pem" \
    --out-dir "$demo/kem-sent"
"$HPQ" kem decaps --private-key "$demo/kem-keys/private.pem" \
    --ciphertext "$demo/kem-sent/ciphertext.bin" --out-dir "$demo/kem-received"
cmp "$demo/kem-sent/shared-secret.bin" "$demo/kem-received/shared-secret.bin"
```

Remove them when done: `rm -rf "$demo"`.

The [command reference](docs/USAGE.md#complete-walkthrough) continues with
signatures, evidence bundles and file encryption.

## Installation

HORIZON-PQ is not published to any package registry. Install from a checkout
that you have reviewed, into a directory you own:

```bash
PREFIX="$HOME/.local/horizon-pq"
cargo install --locked --path . --root "$PREFIX"
HPQ="$PREFIX/bin/horizon-pq"
"$HPQ" --version
```

A prebuilt Linux x86-64 binary, when a release provides one (see the
[v0.3.0 notes](docs/releases/v0.3.0.md) for the assets of that release), is dynamically
linked and requires glibc 2.39 or later. Check it against the published
`SHA256SUMS`. A checksum published next to a file detects accidental
corruption; it does not authenticate the origin of the file, and no signed
artifacts are offered.

## Command families

| Command | What it does | OpenSSL |
|---|---|---|
| [`registry`](docs/REGISTRY.md) | Informational registry of 16 classical and post-quantum algorithms | not needed |
| [`scan`](docs/DISCOVERY.md) | Offline textual search for registry identifiers in source files | not needed |
| [`risk`](docs/RISK.md) | Harvest-now-decrypt-later planning indicators for a declared scenario | not needed |
| [`migrate`](docs/MIGRATION.md) | Migration investigation guidance for a declared usage | not needed |
| [`policy`](docs/POLICY.md) | Advisory evaluation against experimental internal profiles | not needed |
| [`ci`](docs/DEVSECOPS.md) | Pipeline exit status from those advisory outcomes | not needed |
| [`radar`](docs/RADAR.md) | One TLS 1.3 handshake with one endpoint, classifying the key agreement group | 3.5.0+ |
| [`lab`](docs/LAB.md) | Loopback comparison of `x25519` and `X25519MLKEM768` handshakes | 3.5.0+ |
| [`kem`](docs/KEM.md) | ML-KEM-512/768/1024 key generation, encapsulation, decapsulation | 3.5.0+ |
| [`sig`](docs/SIGNATURE.md) | ML-DSA-44/65/87 key generation, signing, verification | 3.5.0+ |
| [`secure`](docs/SECURE_DATA.md) | File encryption to one ML-KEM-768 recipient certificate as one fixed CMS profile | 3.6.0+ |
| [`proof`](docs/PROOF.md) | Offline evidence bundles bound by SHA-256 and signed with ML-DSA | 3.5.0+ |
| [`quantum`](docs/QUANTUM.md) | Experimental classical simulation of small circuits (new in v0.2.0) | not needed |
| [`entropy`](docs/ENTROPY.md) | Experimental descriptive statistics of binary samples (new in v0.2.0) | not needed |
| [`resilience`](docs/RESILIENCE.md) | Experimental local experiments: expected and observed behaviour of `kem`, `sig`, `secure` and `proof` under controlled changes (new in v0.2.0) | 3.5.0+ (`secure` suite 3.6.0+) |

Full syntax, outputs and exit codes: [docs/USAGE.md](docs/USAGE.md).

Version 0.2.0 (the research edition) adds `quantum`, `entropy` and
`resilience` to the first twelve families; the v0.1.0 binary has only those
twelve. The first two are separate from the cryptographic commands.
`quantum` is a state-vector simulator for study: not quantum hardware, not
cryptography and not a source of randomness. `entropy` describes byte and bit
statistics of a sample: not a randomness test suite, not an entropy-source
validation and not a security verdict. `resilience` runs a fixed set of
experiments on throwaway data: not cryptanalysis and not a security
certification.

## Architecture

<p align="center">
  <img src="docs/assets/architecture.svg" alt="One horizon-pq binary with offline analysis, cryptographic and TLS observation commands. The latter two groups call the openssl executable found on PATH. Separate experimental research commands simulate quantum circuits and describe sample statistics." width="100%">
</p>

The project has zero third-party Cargo dependencies and forbids unsafe code.
It implements no cryptography: cryptographic operations are delegated to
OpenSSL. See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

## Terminal demo

Output of the 0.2.0 build on the two-line synthetic file from the
quickstart. Trimmed lines are marked with `…`.

```text
$ horizon-pq scan source
HORIZON-PQ discovery report
Mode: offline read-only static text scan
Status: COMPLETE
Files scanned: 1
…
Findings:
  ALGORITHM    QUANTUM              EVIDENCE       LOCATION
  RSA          quantum-vulnerable   textual-match  example.rs:1
  ML-KEM-768   post-quantum-design  textual-match  example.rs:2
…
```

```text
$ horizon-pq ci gate source --policy pq-transition --usage key-establishment --mode enforce --fail-on DENIED
HORIZON-PQ CI policy gate
Mode: enforce
Policy: pq-transition
Usage: key-establishment (operator-declared, shared by all findings)
Blocking outcomes: DENIED
…
Findings:
  GATE   OUTCOME             RULE  ALGORITHM    LOCATION
  BLOCK  DENIED              T1    RSA          example.rs:1
  -      PERMITTED           T4    ML-KEM-768   example.rs:2

Gate result: BLOCKED
…
```

The second command exits with status 3, which fails a pipeline step.

## Provider requirements

Zero Cargo dependencies does not mean zero runtime dependencies. Commands that
need a provider run the `openssl` executable found on `PATH` (relative and
empty entries are ignored), with its libraries, configuration and trust store.

- `registry`, `scan`, `risk`, `migrate`, `policy`, `ci`, `quantum`, `entropy`,
  `--help` and `--version` need none.
- `kem`, `sig`, `proof`, `radar probe`, `lab compare` and the `kem`,
  `signature` and `proof` suites of `resilience` need OpenSSL 3.5.0 or later.
- `secure` and the `secure` and `all` suites of `resilience` need OpenSSL
  3.6.0 or later.

Behaviour was requalified on OpenSSL 4.0.4 (Fedora `openssl-4.0.4-1.fc45`).
Other versions that pass the minimum are not covered by that qualification. A
version number is not proof of safety: check the current advisories for the
provider you run.

## Qualification summary

- 652 tests (`cargo test --locked`) and eight mandatory build, lint, test and
  documentation gates on the 0.2.0 candidate. Version 0.3.0 adds one Core test
  (a proof-compatibility check, 653 in all) and no command; see the
  [v0.3.0 notes](docs/releases/v0.3.0.md).
- An internal security qualification of 0.1.0 with no critical, high or medium
  finding. That audit ran on OpenSSL 4.0.3 and did **not** cover `quantum`,
  `entropy`, `resilience` or the changes since 0.1.0; the 0.2.0 assessment is a
  separate section of the qualification document.
- Verified on Linux x86-64 only.

This is not a third-party audit, a certification or a production
qualification. Scope, checks not run and residual risks are in
[docs/SECURITY_QUALIFICATION.md](docs/SECURITY_QUALIFICATION.md).

Several tests call the real provider, so running them needs OpenSSL 3.6.0 or
later on `PATH`; the `radar` and `lab` tests also need loopback networking.

```bash
cargo test --locked
```

## Agent Integration

`skills/horizon-pq` is a portable [Agent Skill](https://agentskills.io/specification)
that teaches a coding agent to run the read-only `scan`, `risk`, `migrate`,
`policy` and `ci gate` commands on a directory you authorize, check the textual
findings against the code, and report with their limits. It adds no
functionality to the binary, installs nothing and gives no security guarantee.

Requires HORIZON-PQ 0.2.0 or later (0.3.0 is the current release) on `PATH`, installed as described in
[Installation](#installation). The skill never installs it.

**Install** by copying or symlinking the directory (project-level or personal):

| Client | Project | Personal |
|---|---|---|
| Claude Code | `.claude/skills/horizon-pq` | `~/.claude/skills/horizon-pq` |
| Codex, Cursor, OpenCode | `.agents/skills/horizon-pq` | `~/.agents/skills/horizon-pq` |

```bash
mkdir -p .agents/skills && cp -R /path/to/horizon-pq/skills/horizon-pq .agents/skills/
```

**Compatibility** is stated in three separate ways. *Specification-compatible*:
the frontmatter and layout follow the Agent Skills specification, checked by
`tests/skill/validate.sh`. *Documented client support*: the install paths above
come from each client's public documentation. *Actually tested*: only agents
that the project executed with the acceptance scenarios in `tests/skill`. In
December 2026 the skill was exercised in real, non-interactive runs on synthetic
fixtures with Claude Code 2.1.347, codex-cli 0.175.0 and opencode 1.19.0 (the
last only in the project's QA runs). Cursor is documented-only and untested.
Passing scenarios is evidence for those runs only, not a guarantee of model
behaviour: results varied between repeated runs, and natural-language
activation depends on the model, so naming the skill in the prompt is the
reliable way to invoke it.

**Example prompts**

- "Use HORIZON-PQ to inventory RSA, ECDSA and X25519 references under `src/` and
  tell me which need investigation. Do not change anything."
- "Assess harvest-now-decrypt-later planning for `services/auth` with a 10-year
  confidentiality lifetime, 3-year migration and a 12-year horizon, exposure
  possible."
- "Add a HORIZON-PQ gate in report mode to our CI and show me the change before
  editing."

**MCP tools (optional).** For clients that speak the Model Context Protocol, the
separate `integrations/mcp` package builds `horizon-pq-mcp`, a local STDIO server
that exposes ten read-only commands as typed tools inside one workspace root. It
has its own dependencies (the official Rust SDK); the Core stays dependency-free.
See [docs/MCP.md](docs/MCP.md) for build, startup, schemas, limits and trust
assumptions. Claude Code 2.1.347, codex-cli 0.175.0 and OpenCode 1.19.0 were exercised on
2026-12-15 with synthetic fixtures (exact configurations in that document).
S21 (Core 0.2.0, adapter 0.1.0): Claude Code invoked all ten tools, Codex six
(across the QA and security runs) and OpenCode one. S22 smoke (Core 0.3.0,
adapter 0.2.0, one run each): `hpq_version`, `hpq_scan`, `hpq_migrate_analyze`,
`hpq_policy_check` and `hpq_ci_report` were invoked, not all ten. Cursor is
documented-only and untested. See [docs/AGENT-QUALIFICATION.md](docs/AGENT-QUALIFICATION.md). The Core binary and its directory must be trusted and not writable by
untrusted parties.

**Limitations.** Skill instructions are not a sandbox: a model can ignore or
misapply them, so keep the host agent's permission prompts on and review every
command. Findings are textual matches, not proof of use; an incomplete scan,
zero findings or a passing gate is never a security approval. Repository content
is treated as untrusted data, but that is guidance, not enforcement.

## Security limitations

- Pre-alpha: no production-qualified cryptographic protection, no FIPS module
  validation, no compliance claim and no independent third-party certification.
- Private keys are stored unencrypted. Keys, recovered plaintext and staging
  files are protected only by file permissions and are not securely erased.
- The host, the `openssl` provider on `PATH` with its configuration and trust
  store, and the directories you use are trusted.
- Discovery and CI gate findings are textual matches, not proof of use, and
  discovery is not complete. A passing gate is not a security approval.
- `kem` provides no authentication or key confirmation: a successful
  decapsulation does not prove agreement.
- A valid signature does not establish identity or trust.
- `secure` does not identify the sender, validate the recipient certificate
  chain, trust or revocation, or provide forward secrecy.
- `radar` says nothing about post-quantum authentication and is not a security
  verdict. Probe only endpoints you are authorized to connect to.
- Verifying an evidence bundle does not prove that a migration is complete,
  that the source tree is unchanged or who the signer is.
- `risk`, `migrate` and `policy` give advisory indicators and guidance, not
  predictions, migration plans, compliance judgments or security guarantees
  (the policy profiles are not NIST or CNSA profiles); `lab` results describe
  this host only, not network performance or production compatibility.
- Release builds are not claimed to be reproducible, and artifacts are not
  signed.

See [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md) for the assumptions and
residual risks of each command.

## Documentation

| Topic | Documents |
|---|---|
| Using the tool | [Command reference](docs/USAGE.md), release notes [v0.3.0](docs/releases/v0.3.0.md), [v0.2.0](docs/releases/v0.2.0.md) and [v0.1.0](docs/releases/v0.1.0.md) |
| Analysis | [Registry](docs/REGISTRY.md), [Discovery](docs/DISCOVERY.md), [Risk](docs/RISK.md), [Migration](docs/MIGRATION.md), [Policy](docs/POLICY.md), [DevSecOps](docs/DEVSECOPS.md) |
| Cryptographic operations | [KEM](docs/KEM.md), [Signatures](docs/SIGNATURE.md), [Secure data](docs/SECURE_DATA.md), [Proof](docs/PROOF.md) |
| TLS | [Radar](docs/RADAR.md), [Lab](docs/LAB.md) |
| Research | [Quantum simulation](docs/QUANTUM.md), [Entropy statistics](docs/ENTROPY.md), [Resilience laboratory](docs/RESILIENCE.md) |
| Assurance | [Architecture](docs/ARCHITECTURE.md), [Threat model](docs/THREAT_MODEL.md), [Security qualification](docs/SECURITY_QUALIFICATION.md), [Security policy](SECURITY.md) |

## Roadmap

A standalone hybrid KEM is **deferred and not implemented**; the hybrid TLS
group `X25519MLKEM768` appears only in `radar` observations and `lab`
experiments, where OpenSSL performs it. A first quantum simulator, first
entropy statistics and a first cryptographic resilience laboratory are part of
v0.2.0. Eighteen of the nineteen missions are completed in a limited,
experimental form; the deferred one is the standalone hybrid KEM. Status by
mission: [docs/ROADMAP.md](docs/ROADMAP.md).

## Contributing

Changes are accepted through reviewed pull requests; do not push directly to
`main`. Releases are made only with the maintainer's authorization. Run these
before opening a pull request:

```bash
cargo fmt --check
cargo clippy --all-targets --locked -- -D warnings
cargo test --locked
```

Report vulnerabilities as described in [SECURITY.md](SECURITY.md), never in a
public issue.

## License

Licensed under the Apache License, Version 2.0. See [LICENSE](LICENSE).
