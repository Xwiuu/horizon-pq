# Entropy statistics (`entropy`)

**Experimental research capability, added after the v0.1.0 release.** The
published v0.1.0 binary does not include it; build from `main` to use it.

`horizon-pq entropy` describes the byte and bit statistics of a binary sample.
It is for **scientific observation**: seeing what simple statistics do and do
not tell about data. It is **not** a randomness test suite, **not** a
certification, **not** an entropy-source validation, **not** a random-number
generator and it gives **no security verdict**. Nothing it prints may be used
to authorize a key or to decide whether a source is cryptographically secure.
It is separate from the cryptographic and quantum commands, invokes no
provider, uses no network and writes no file.

The formulas below are established mathematics. Items marked *project choice*
are conventions and limits of this implementation.

## Usage

```text
horizon-pq entropy --help
horizon-pq entropy sample --bytes N
horizon-pq entropy analyze FILE
horizon-pq entropy compare --bytes N
```

`N` is written with ASCII digits only, from 1 to 16777216 (16 MiB): no sign,
suffix, spaces or `=`, and `--bytes` exactly once. `analyze` takes exactly one
argument; one starting with `-` is read as an option, so write `./-name`.

Run with synthetic data:

```bash
cargo build --locked --release
HPQ="$PWD/target/release/horizon-pq"
cd "$(mktemp -d)"
printf '\000\000\000\377' > four.bin
head -c 4096 /dev/zero > zeros.bin
"$HPQ" entropy analyze four.bin
"$HPQ" entropy analyze zeros.bin
"$HPQ" entropy sample --bytes 4096
"$HPQ" entropy compare --bytes 4096
"$HPQ" entropy --help
```

## Sample sources

| Command | Source |
|---|---|
| `sample` | `N` bytes read from `/dev/urandom` (the path is fixed) |
| `analyze` | one local regular file |
| `compare` | four synthetic patterns of `N` bytes and one `/dev/urandom` sample of `N` bytes, each reported separately |

`/dev/urandom` output is the output of the operating system's CSPRNG. It is
**not** raw physical entropy, and its statistics say nothing about the entropy
sources that seed the kernel. There is no fallback: if the device cannot be
read in full, the command fails.

The synthetic patterns are **not random** (*project choice*):

| Pattern | Byte at position `k` |
|---|---|
| constant zero | `0x00` |
| constant one | `0xFF` |
| alternating bits | `0x55` (`0101...`, also across bytes) |
| ascending cycle | `k mod 256` |

Synthetic and file results depend only on the bytes. Operating-system samples
differ from run to run.

## Definitions

A sample has `n >= 1` bytes; `c_i` is the number of bytes with value `i`
(0 to 255) and `p_i = c_i / n` is the empirical probability.

| Quantity | Formula | Range |
|---|---|---|
| Shannon entropy | `H = sum over c_i > 0 of p_i * log2(1 / p_i)` | 0 to 8 bits per byte |
| Empirical marginal min-entropy | `H_min = -log2(max p_i)` | 0 to 8 bits per byte |
| Chi-square against uniform bytes | `X2 = sum (c_i - n/256)^2 / (n/256)` | 0 to `255 n` |

These are *plug-in descriptive quantities of the observed sample*. They treat
the bytes one at a time, ignoring order and dependence. `H_min` is **not** a
validated estimate of how unpredictable a source is, and in particular not a
NIST SP 800-90B min-entropy estimate: no estimator, confidence bound or health
test from that publication is implemented.

`X2` has 255 degrees of freedom and is reported as a number only: no p-value,
no threshold and no pass or fail. The usual asymptotic approximation assumes an
expected count of at least 5 per category; below `n = 1280` the report says it
does not apply.

**Bits and runs** (*project choice*): bytes are taken in stream order and, in
each byte, the most significant bit first. A run is a maximal block of equal
consecutive bits; it continues across byte boundaries and across internal read
chunks. The report gives the zero and one bit counts with their proportions of
`8n`, the number of runs and the longest run of each bit value (0 if that bit
does not occur). These are descriptive counts, not the SP 800-22 frequency or
runs tests.

The report also gives the number of distinct byte values, the smallest and
largest frequency (the smallest is 0 if any value is absent) and the count of
all 256 values as a 32-row histogram (`compare` omits the histograms).
Entropies, `X2` and proportions are printed with 6 decimals.

## Analytical examples

| Input | `H` | `H_min` | Note |
|---|---|---|---|
| one byte value repeated | 0 | 0 | one distinct value |
| two values, equally often | 1 | 1 | |
| `00 00 00 FF` | 0.811278 | 0.415037 | `p = 3/4, 1/4`; `X2 = 636` |
| `0x00 ... 0xFF`, each equally often | 8 | 8 | `X2 = 0`, equal bit counts |

`analyze` on `four.bin` from above begins:

```text
HORIZON-PQ entropy report
Experimental statistical observations only.
No randomness certification. No cryptographic entropy-source validation. No security verdict.
Source: file 'four.bin'
Sample size: 4 bytes (32 bits)
Distinct byte values: 2 of 256
Byte frequency: minimum 0, maximum 3
Shannon entropy: 0.811278 bits per byte (of 8)
Empirical marginal min-entropy: 0.415037 bits per byte (of 8)
Chi-square statistic (uniform bytes): 636.000000 (255 degrees of freedom, descriptive only)
Note: expected count per byte value is below 5; the asymptotic chi-square approximation does not apply.
Zero bits: 24 (0.750000)
One bits: 8 (0.250000)
Runs of equal bits: 2
Longest run of zero bits: 24
Longest run of one bits: 8
```

### Maximal entropy, no unpredictability

The ascending cycle `00 01 02 ... FF 00 01 ...` is completely predictable: every
byte is the previous one plus 1. Yet `compare --bytes 4096` reports for it:

```text
Source: synthetic ascending cycle 0-255 (not random, fully predictable)
Sample size: 4096 bytes (32768 bits)
Distinct byte values: 256 of 256
Byte frequency: minimum 16, maximum 16
Shannon entropy: 8.000000 bits per byte (of 8)
Empirical marginal min-entropy: 8.000000 bits per byte (of 8)
Chi-square statistic (uniform bytes): 0.000000 (255 degrees of freedom, descriptive only)
Zero bits: 16384 (0.500000)
One bits: 16384 (0.500000)
Runs of equal bits: 16384
Longest run of zero bits: 15
Longest run of one bits: 8
```

Both entropies are at their maximum because they only look at how often each
value occurs, not at the order. Good statistics therefore never demonstrate
cryptographic unpredictability.

## Limitations of interpretation

- A high empirical entropy does not prove unpredictability; a low value alone
  does not show that a generator is defective.
- A small sample cannot show all 256 values: `H` and `H_min` cannot exceed
  `log2(n)`.
- Dependencies between bytes or bits are invisible to the byte statistics and
  only crudely visible in the run counts.
- Real output of a good generator varies; no single value is expected.

## Resource bounds and input handling

- 1 byte to 16 MiB per source; input is streamed in 64 KiB chunks and only
  counters are kept. A file is never read beyond the limit plus one byte.
- `analyze` rejects a missing or inaccessible path, a symbolic link as the
  final component (also written with a trailing slash), anything that is not a
  regular file, an empty file and a file over 16 MiB. It then opens the file,
  requires the same device and inode as checked, and fails if the number of
  bytes read differs from the initial size.
- The file is opened with `O_NONBLOCK` (the x86-64 Linux value; no effect on
  regular files), so a FIFO that replaced it between the check and the open is
  rejected with exit status 1 instead of blocking the command.
- The parent directories are trusted. There is **no** race-free confinement
  and no snapshot: a concurrent change that keeps the size goes unnoticed. The
  file is only read.

## Privacy

Raw samples and file contents are never printed, and nothing is written to
disk. Aggregate statistics are **still information about the input**: for a
short or structured file, the histogram and run lengths can reveal much of it (for a one-byte input, all of it),
and the report shows the file path. Use synthetic or explicitly non-sensitive
data. Memory is not securely erased.

## Errors and exit status

| Exit status | Meaning |
|---|---|
| 0 | the analysis completed; **not** a statement that the sample passed anything |
| 1 | open, read, changed file, random source, numerical or output write failure |
| 2 | invalid arguments, or a file that is unsuitable (kind or size) |

Only the first problem is reported, in this order: argument syntax, file kind,
file size, then acquisition. On failure stdout is empty (except for bytes
already accepted by a failing output) and stderr starts with `error:`; usage
is appended to argument errors. Arguments and paths are shown escaped.

## Verification

`tests/entropy.rs` checks hand-derived values for constant, two-value, unequal,
full-cycle, alternating and cross-byte inputs, compares a small input with a
naive reference written in the test, and covers the rejected inputs. Unit tests
in `src/entropy.rs` check that results do not depend on how reads are split and
inject read failures, size changes and an unusable random source. This is
evidence for the implementation, not a statement about any data source.

## Not included

Entropy estimation in the sense of SP 800-90B, the SP 800-22 test suite,
p-values, pass or fail thresholds, random-number generation, extraction or
conditioning, hardware or quantum entropy collection and any use of the results
by the cryptographic commands are not implemented.

## References

Publication status checked on 2026-12-14.

- C. E. Shannon, "A Mathematical Theory of Communication", 1948,
  [doi:10.1002/j.1538-7305.1948.tb01338.x](https://doi.org/10.1002/j.1538-7305.1948.tb01338.x).
- K. Pearson, "On the criterion that a given system of deviations ... can be
  reasonably supposed to have arisen from random sampling", *Philosophical
  Magazine*, 1900,
  [doi:10.1080/14786440009463897](https://doi.org/10.1080/14786440009463897).
- NIST SP 800-90B, January 2018,
  [doi:10.6028/NIST.SP.800-90B](https://doi.org/10.6028/NIST.SP.800-90B). A CSRC
  planning note of 2025-05-29 records two errata to be corrected in a future
  revision. Cited for the limitation above; its estimators are not implemented.
- NIST SP 800-22 Rev. 1a, April 2010,
  [doi:10.6028/NIST.SP.800-22r1a](https://doi.org/10.6028/NIST.SP.800-22r1a). A
  CSRC planning note of 2022-04-19 records the decision to revise it. Its test
  suite is not implemented.
- `urandom(4)`, Linux manual page.
