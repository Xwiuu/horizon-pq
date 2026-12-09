# Cryptographic Discovery

`horizon-pq scan` (introduced in HPQ-S02) is an offline, read-only,
deterministic, static **textual** discovery of the identifiers of the
[cryptographic registry](REGISTRY.md) in allowlisted local source files.

> **A finding is textual evidence only.** It shows that the text of a
> registry identifier appears in a file. It does not prove that an algorithm
> is used, executed, reachable, correctly configured, exploitable or
> vulnerable.

This file is the single source of detail for the discovery engine.

## Purpose and non-goals

Purpose: give engineers a quick, reproducible inventory of places in local
source code where registry algorithm names appear, as a starting point for
manual review.

Non-goals. The scanner is not a semantic analyzer:

- It does not parse code, resolve imports, follow calls or interpret
  library APIs (for example it does not know that `EVP_PKEY_RSA` or
  `x25519_dalek` relate to RSA or X25519 beyond literal text).
- It does not recognize aliases, abbreviations, OIDs or parameter names.
- It does not inspect binaries, archives, dependencies, configuration,
  certificates, keys or running systems.
- It does not assess risk, compliance or migration readiness, and it does
  not recommend algorithms.
- It is not comprehensive. Absence of findings does not mean absence of
  cryptography.

## Usage and exit codes

```text
horizon-pq scan <DIRECTORY>
horizon-pq scan --help
```

| Exit | Meaning |
|---|---|
| 0 | Scan complete, with or without findings |
| 1 | Scan incomplete (an error or a limit), directory unreadable, or output write failure |
| 2 | Usage error, or `DIRECTORY` missing, not a directory, or a symbolic link |

Findings never change the exit code.

Arguments are checked in this order, before the filesystem is touched:

| Arguments after `scan` | Result (stderr, exit 2) |
|---|---|
| none | `error: missing directory argument` + usage |
| `--help` followed by anything | `error: unexpected argument '<ARG>'` + usage |
| `--help` alone | help on stdout, exit 0 |
| first argument starts with `-` (including `-`, `--`, `-h`, `--version`) | `error: unrecognized option '<ARG>'` + usage |
| more than one argument | `error: unexpected argument '<ARG>'` + usage |

The directory argument is then validated with `lstat` (the final component
is never followed). Trailing slashes are ignored for this check, so `link/`
is detected as a symbolic link.

| Directory argument | stderr (stdout empty) | Exit |
|---|---|---|
| does not exist, empty string, or a non-directory parent | `error: directory not found '<ARG>'` | 2 |
| any other `lstat` error | `error: cannot access '<ARG>': <REASON>` | 1 |
| symbolic link (to anything) | `error: symbolic link not followed '<ARG>'` | 2 |
| regular file, socket, FIFO or device | `error: not a directory '<ARG>'` | 2 |
| directory that cannot be read | `error: cannot read directory '<ARG>': <REASON>` | 1 |

`<REASON>` is a fixed string, never an operating-system message:
`permission denied`, `not found`, `I/O error`, or (for an eligible file that
is not a regular file when opened) `not a regular file`. Diagnostics show the
argument as given (escaped), never a normalized or absolute path.

## Traversal

The root directory is always scanned, whatever its own name. Below it, the
scanner descends depth-first. The entries of each directory are **sorted by
the raw bytes of their names**, and each entry is classified by the first
rule that applies. The file type comes from the directory entry and does not
follow symbolic links.

| # | Entry | Outcome |
|---|---|---|
| 1 | Name starts with `.` (file or directory) | skipped `hidden`; never read or listed |
| 2 | File type cannot be determined | error |
| 3 | Symbolic link (to anything, including loops and dangling links) | skipped `symbolic link`; never followed or opened |
| 4 | Directory named exactly one of the exclusions below | skipped `excluded directory` (counted once; never listed) |
| 5 | Other directory | descended into; a listing failure is an error and the scan continues |
| 6 | Regular file with an allowlisted extension | eligible (read and matched) |
| 7 | Other regular file (no or other extension) | skipped `unsupported extension` |
| 8 | Socket, FIFO, character or block device | skipped `special file`; never opened |

**Directory exclusions** (exact, case-sensitive names, at any depth):
`.git`, `target`, `node_modules`, `vendor`, `.venv`, `venv`, `__pycache__`,
`build`, `dist`. (`.git` and `.venv` are already hidden by rule 1.)

**Extension allowlist** (exact, case-sensitive; the text after the last `.`
that is not the first character of the name): `rs py js ts jsx tsx java kt go
c h cpp hpp cs php rb pl pm sh`. For example `main.RS`, `archive.tar.gz`,
`README.md` and `Makefile` are not eligible.

`.gitignore` is not interpreted. Archives are not opened. Key, certificate or
environment files get no special handling beyond the allowlist.

### Eligible files

1. Resource limits for files and bytes are checked (below).
2. The file is opened read-only. An error is recorded on failure.
3. The opened handle must still be a regular file; otherwise the error
   `not a regular file` is recorded.
4. At most `max_file_bytes + 1` bytes are read. A read error is recorded and
   that file's findings are discarded. The bytes actually read count towards
   the total, even for oversized files.
5. If more than `max_file_bytes` bytes were read, the file is skipped
   `oversized` and has no findings. Size is enforced on the actual read, not
   on metadata.
6. Otherwise the content is matched and the file counts as scanned.

## Resource limits

| Limit | Default | Semantics |
|---|---|---|
| maximum directory depth | 64 | The root has depth 0. Reaching a directory (that passed rules 1–4) deeper than 64 stops the scan |
| maximum directory entries | 100000 | Cumulative entries returned by directory listings (all types). Reading entry 100001 stops the scan. Also bounds the memory used for sorting |
| maximum eligible files | 10000 | Eligible files opened. Needing to open file 10001 stops the scan |
| maximum file size | 1048576 bytes (1 MiB) | Per file, on actual reads. Larger files are skipped `oversized`; this does not stop the scan |
| maximum bytes read | 67108864 bytes (64 MiB) | Checked before opening an eligible file: if 64 MiB or more have been read, the scan stops. Overshoot is bounded by one file (at most 64 MiB + 1 MiB + 1 byte) |
| maximum findings | 10000 | Findings retained. If a file would exceed it, its findings are kept up to the limit in report order, that file does not count as scanned, and the scan stops |

A limit value itself is still complete (for example, exactly 64 levels of
directories, or exactly 10000 findings). Stopping ends the traversal
immediately; everything collected before it is reported, the status is
`INCOMPLETE` and the report names the first limit reached. Nothing is
silently truncated.

## Matching

- The identifiers are the 16 identifiers of `registry::all()`; quantum
  classes come from the registry. The discovery code holds no copy of either.
- Content is treated as raw bytes. Invalid UTF-8 and binary content are
  matched byte-wise and never cause a panic.
- Lines are split on `\n` and numbered from 1. `\r` is an ordinary byte, so
  CRLF files give the same results as LF files; a lone `\r` does not end a
  line.
- An identifier matches at a position when the bytes there equal it
  ignoring ASCII case, and the byte before and the byte after (if any) are
  not ASCII letters or digits.
- Comments, strings and code identifiers all match. There are no aliases and
  no interpretation of imports or APIs.
- At most one finding per file, line and identifier. Different identifiers
  on one line are separate findings.

### Boundary rule and rationale

Only ASCII letters and digits continue an identifier. Underscore, hyphen,
`.`, `/`, `\r`, whitespace, punctuation and all bytes ≥ 0x80 are boundaries.

If `_` and `-` continued identifiers, common spellings such as `AES-256-GCM`,
`RSA-2048`, `HMAC-SHA-256`, `SLH-DSA-SHA2-128s`, `ECDH-ES`, `rsa_key` and
`EVP_PKEY_RSA` would all be missed. Letters and digits still continue
identifiers, so `ML-KEM-7680`, `SHA-2560`, `AES-1280` and `RSA` inside
`PARSER`, `RSAKey` or `XRSA` are rejected.

### False positives and false negatives

False positives (text that matches without the algorithm being used):
comments, documentation strings, log messages, test data, deprecation
notices, variable names such as `rsa_key`, and composite names such as
`SHA-512/256`, which is reported as SHA-512.

False negatives (use that is not reported), for example:

- spellings joined to letters or digits: `RSA2048`, `RSAKey`, `x25519dalek`,
  `Ed25519ph`;
- algorithms that are not registry identifiers: `SHA-1`, `DSA`, `3DES`,
  `MD5`, `SHA3-256` never match;
- aliases, OIDs, numeric constants and library APIs that do not contain the
  identifier text;
- files that are hidden, excluded, symbolic links, oversized, special, or
  have a non-allowlisted extension;
- binaries, archives, dependencies and generated code outside the scanned
  tree;
- anything after a limit stopped the scan.

## Errors and incomplete scans

Errors never stop the traversal. Each error is recorded with the relative path
of the entry (or of the directory being listed; the root is shown as `.`) and
a fixed reason. Any error, or any limit reached, makes the scan `INCOMPLETE`:
the report is still printed to stdout, `error: scan incomplete` is written to
stderr and the exit status is 1. Intentional exclusions (hidden entries,
symbolic links, excluded directories, unsupported extensions, special files
and oversized files) do not make a scan incomplete.

If stdout cannot be written (for example `/dev/full`), the exit status is 1
and the program does not panic.

## Report format

```text
HORIZON-PQ discovery report
Mode: offline read-only static text scan
Status: COMPLETE
Files scanned: 2
Entries skipped: 6 (hidden 1, symbolic link 1, excluded directory 1, unsupported extension 2, special file 0, oversized 1)
Errors: 0
Findings: 3

Findings by quantum class:
  quantum-vulnerable   2
  quantum-margin       0
  post-quantum-design  1

Findings:
  ALGORITHM    QUANTUM              EVIDENCE       LOCATION
  ML-KEM-768   post-quantum-design  textual-match  src/a b.rs:7
  RSA          quantum-vulnerable   textual-match  src/a b.rs:7
  X25519       quantum-vulnerable   textual-match  src/z.py:1

Limitations:
  Findings are textual matches of registry identifiers in allowlisted
  source files. They do not prove that an algorithm is used, executed,
  correctly configured, exploitable or vulnerable. Quantum classes
  describe the algorithm, not the scanned application. Aliases, library
  APIs, other file types and excluded entries are not inspected.
  Details: docs/DISCOVERY.md
```

- `Status` is `COMPLETE` or `INCOMPLETE`. When a limit stopped the scan, the
  next line is `Limit reached: <NAME> (<n>)` with NAME one of
  `maximum directory depth`, `maximum directory entries`,
  `maximum eligible files`, `maximum bytes read`, `maximum findings` and n
  the active limit value.
- `Files scanned` counts eligible files fully read and matched.
  `Entries skipped` is the sum of the six categories, always printed in this
  order, zeros included. `Errors` is the number of recorded errors.
- The class summary lists every distinct quantum class in order of first
  appearance in the registry (see [REGISTRY.md](REGISTRY.md)). A quantum class
  describes the algorithm, not the scanned application.
- With no findings, the `Findings:` section contains `  (none)` and no
  header line.
- When there are errors, an `Errors:` section follows the findings, one line
  per error in traversal order: `  <path>: <reason>`.
- The report never contains the root path, timestamps, durations, byte
  counts, snippets or line content.

## Ordering and determinism

Findings are ordered by relative path (compared component by component on
raw bytes), then by line, then by identifier bytes (`AES-128` < `AES-256` <
`ECDH` < `ECDSA` < `Ed25519` < … < `X25519`). This order follows from the
depth-first traversal over sorted entries plus a per-line sort. The scanner
uses no timestamps, timing, randomness, threads or environment variables, so
the same tree gives byte-identical output on every run.

## Escaping

Every displayed path and every echoed argument is escaped from its raw bytes,
so output is always printable ASCII and file names cannot inject terminal
control sequences:

- printable ASCII (0x20–0x7E) except `\` is shown as is (spaces preserved);
- `\` is shown as `\\`;
- every other valid character (control characters, DEL, all non-ASCII
  characters including bidirectional controls) is shown as `\u{X}` with
  lowercase hexadecimal and no leading zeros (ESC → `\u{1b}`, tab → `\u{9}`,
  `é` → `\u{e9}`);
- each byte that is not valid UTF-8 is shown as `\xHH` (0xFF → `\xff`).

Relative paths are shown as escaped components joined by `/`.

## Privacy

- The scanner never prints file content, snippets or matched lines. Output
  contains only the identifier, the quantum class, the evidence kind
  (`textual-match`), the relative path and the line number.
- It is offline: no network access, no subprocesses.
- It stores nothing: no cache, no configuration, no history, no files written.

Note that file names and line numbers can themselves be sensitive. Treat
reports as derived from the scanned source.

## Registry integration

Identifiers and quantum classes are read from the compiled-in registry
(`registry::all()` and each entry's quantum class). Adding or changing a
registry entry changes what the scanner matches and how it classifies it;
the discovery code contains no separate list. Registry commands and their
output are unchanged by the scanner.

## Filesystem trust assumptions

These are documented assumptions, **not** protections:

- **No concurrent adversarial modification.** The tree is assumed not to be
  modified while it is scanned. The time between classifying an entry and
  opening it is not protected (TOCTOU): an entry swapped for a symbolic link
  could be followed, and a FIFO swapped in after classification could block
  the `open` call.
- **Ancestor symbolic links of the root are followed** by the operating
  system; only the final component of the argument is checked.
- **Access times** of read files and listed directories may be updated by
  the operating system, depending on mount options. File contents,
  modification times and permissions are never changed.
- **Do not run the scanner with elevated privileges** (for example as root).
  It needs only read access to the tree.

## Textual match is not use or vulnerability

A finding of a `quantum-vulnerable` algorithm does not mean the scanned
application is vulnerable, and a finding of a `post-quantum-design` algorithm
does not mean it is protected. Use findings as pointers for manual review,
together with the registry's own limitations (see [REGISTRY.md](REGISTRY.md)).
HORIZON-PQ still provides no production-qualified cryptographic protection.
