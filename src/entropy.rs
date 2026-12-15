//! `entropy`: descriptive statistics of binary samples (spec HPQ-S17, see
//! docs/ENTROPY.md). It certifies nothing about randomness or an entropy
//! source, starts no process, uses no network, writes no file and is unrelated
//! to the cryptographic commands.
//!
//! Bits are taken in stream order, most significant bit first in each byte.

use std::ffi::{OsStr, OsString};
use std::fmt::Write as _;
use std::fs::{self, File, Metadata, OpenOptions};
use std::io::{self, Read};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{FileTypeExt, MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

use crate::escape;

const MAX_BYTES: u64 = 16 * 1024 * 1024;
const CHUNK: usize = 64 * 1024;
/// The operating-system CSPRNG; deliberately not configurable.
const SYSTEM_SOURCE: &str = "/dev/urandom";
/// Below 5 expected observations in each of the 256 categories.
const CHI_SQUARE_MINIMUM: u64 = 5 * 256;
const BOUND_TOLERANCE: f64 = 1e-9;
/// `O_NONBLOCK` of `asm-generic/fcntl.h` (x86-64 Linux). Without it, opening a
/// FIFO blocks until a writer appears; it has no effect on regular files.
const O_NONBLOCK: i32 = 0o4000;

const HEADER: &str = "\
HORIZON-PQ entropy report
Experimental statistical observations only.
No randomness certification. No cryptographic entropy-source validation. No security verdict.
";
const CLOSING: &str = "\
A high value does not prove unpredictability; a low value alone does not show a defective generator.
Sample size and dependencies between bytes affect interpretation. Raw bytes are not printed, but aggregate
statistics can still reveal information about the input.
";
const COMPARE_CLOSING: &str = "Similar statistics do not establish equal unpredictability: the ascending cycle is fully predictable.\n";
const SYSTEM_LABEL: &str =
    "operating-system random source /dev/urandom (CSPRNG output, not raw physical entropy)";

#[derive(Debug, PartialEq, Eq)]
pub enum Command {
    Help,
    Sample(u64),
    Analyze(OsString),
    Compare(u64),
}

/// Parses the arguments after `entropy`; `Err` holds the first line of the
/// usage error. The first problem in argument order is reported.
pub fn parse(args: &[OsString]) -> Result<Command, String> {
    let Some((command, rest)) = args.split_first() else {
        return Err("error: missing entropy command".to_owned());
    };
    match command.as_bytes() {
        b"--help" => match rest.first() {
            Some(extra) => Err(rejected("error: unexpected argument", extra)),
            None => Ok(Command::Help),
        },
        b"sample" => parse_bytes(rest).map(Command::Sample),
        b"compare" => parse_bytes(rest).map(Command::Compare),
        b"analyze" => parse_file(rest).map(Command::Analyze),
        _ => Err(rejected("error: unknown entropy command", command)),
    }
}

fn rejected(what: &str, arg: &OsStr) -> String {
    format!("{what} '{}'", escape(arg.as_bytes()))
}

fn unexpected(arg: &OsStr) -> String {
    let what = if arg.as_bytes().starts_with(b"-") {
        "error: unrecognized option"
    } else {
        "error: unexpected argument"
    };
    rejected(what, arg)
}

fn parse_file(args: &[OsString]) -> Result<OsString, String> {
    let mut file = None;
    for arg in args {
        if file.is_some() || arg.as_bytes().starts_with(b"-") {
            return Err(unexpected(arg));
        }
        file = Some(arg.clone());
    }
    file.ok_or_else(|| "error: missing FILE".to_owned())
}

fn parse_bytes(args: &[OsString]) -> Result<u64, String> {
    let mut bytes = None;
    let mut args = args.iter();
    while let Some(arg) = args.next() {
        if arg != "--bytes" {
            return Err(unexpected(arg));
        }
        if bytes.is_some() {
            return Err("error: duplicate option '--bytes'".to_owned());
        }
        let value = args
            .next()
            .ok_or_else(|| "error: missing value for --bytes".to_owned())?;
        bytes = Some(parse_count(value).ok_or_else(|| {
            format!(
                "{} (expected 1 to {MAX_BYTES})",
                rejected("error: invalid --bytes value", value)
            )
        })?);
    }
    bytes.ok_or_else(|| "error: missing --bytes".to_owned())
}

/// ASCII digits only, in `1..=MAX_BYTES`.
fn parse_count(value: &OsStr) -> Option<u64> {
    let digits = value.to_str()?;
    if !digits.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    let count: u64 = digits.parse().ok()?;
    (1..=MAX_BYTES).contains(&count).then_some(count)
}

/// Why an accepted command produced no report.
#[derive(Debug)]
pub struct Failure {
    /// 2 for an unsuitable file, 1 for every later failure.
    pub code: u8,
    pub message: String,
}

impl Failure {
    fn unsuitable(message: String) -> Self {
        Self { code: 2, message }
    }

    fn io(message: impl Into<String>) -> Self {
        Self {
            code: 1,
            message: message.into(),
        }
    }
}

/// The only state kept about a sample: aggregate counters and the current run.
/// Callers feed at most `MAX_BYTES + 1` bytes, so no counter can overflow.
#[derive(Debug, PartialEq)]
struct Stats {
    counts: [u64; 256],
    bytes: u64,
    one_bits: u64,
    runs: u64,
    /// Bit value and length of the run still open.
    run: (u8, u64),
    /// Longest run of zeros and of ones.
    longest: [u64; 2],
}

impl Default for Stats {
    fn default() -> Self {
        Self {
            counts: [0; 256],
            bytes: 0,
            one_bits: 0,
            runs: 0,
            run: (0, 0),
            longest: [0; 2],
        }
    }
}

struct Measures {
    shannon: f64,
    min_entropy: f64,
    chi_square: f64,
}

impl Stats {
    fn update(&mut self, chunk: &[u8]) {
        for &byte in chunk {
            self.counts[usize::from(byte)] += 1;
            self.bytes += 1;
            self.one_bits += u64::from(byte.count_ones());
            for shift in (0..8).rev() {
                let bit = byte >> shift & 1;
                if self.run.1 > 0 && self.run.0 == bit {
                    self.run.1 += 1;
                } else {
                    self.runs += 1;
                    self.run = (bit, 1);
                }
                let longest = &mut self.longest[usize::from(bit)];
                *longest = (*longest).max(self.run.1);
            }
        }
    }

    /// Plug-in values of the empirical byte distribution. `Err` when the
    /// counters do not describe a non-empty sample.
    fn measures(&self) -> Result<Measures, String> {
        let invalid = || "numerical invariant violated".to_owned();
        if self.bytes == 0 || self.counts.iter().sum::<u64>() != self.bytes {
            return Err(invalid());
        }
        let n = self.bytes as f64;
        let mut shannon = 0.0;
        let mut squares = 0u128;
        for &count in self.counts.iter().filter(|&&count| count > 0) {
            // p * log2(1 / p), so that no "-0" can appear.
            shannon += count as f64 / n * (n / count as f64).log2();
            squares += u128::from(count) * u128::from(count);
        }
        let largest = self.counts.iter().copied().max().unwrap_or(0);
        let min_entropy = (n / largest as f64).log2();
        // sum (c - n/256)^2 / (n/256) = (256 * sum c^2 - n^2) / n
        let numerator = (256 * squares)
            .checked_sub(u128::from(self.bytes) * u128::from(self.bytes))
            .ok_or_else(invalid)?;
        let chi_square = numerator as f64 / n;
        let bounded = |h: f64| (-BOUND_TOLERANCE..=8.0 + BOUND_TOLERANCE).contains(&h);
        if !(bounded(shannon) && bounded(min_entropy) && chi_square.is_finite()) {
            return Err(invalid());
        }
        Ok(Measures {
            shannon,
            min_entropy,
            chi_square,
        })
    }
}

/// Streams `source` until end of file or `limit` bytes.
fn consume(source: &mut dyn Read, limit: u64) -> io::Result<Stats> {
    let mut stats = Stats::default();
    let mut buffer = vec![0; CHUNK];
    while stats.bytes < limit {
        let wanted = (limit - stats.bytes).min(CHUNK as u64) as usize;
        match source.read(&mut buffer[..wanted]) {
            Ok(0) => break,
            Ok(count) => stats.update(&buffer[..count]),
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) => return Err(error),
        }
    }
    Ok(stats)
}

/// Exactly `bytes` bytes of the character device at `path`, without fallback.
fn system_stats(path: &Path, bytes: u64) -> Result<Stats, Failure> {
    let failed = || Failure::io("cannot read the operating-system random source");
    let mut device = File::open(path).map_err(|_| failed())?;
    let metadata = device.metadata().map_err(|_| failed())?;
    if !metadata.file_type().is_char_device() {
        return Err(failed());
    }
    let stats = consume(&mut device, bytes).map_err(|_| failed())?;
    if stats.bytes != bytes {
        return Err(failed());
    }
    Ok(stats)
}

/// Opens the file that `checked` described, rejecting a replacement.
fn open_checked(path: &Path, checked: &Metadata, shown: &str) -> Result<File, Failure> {
    let failed = || Failure::io(format!("cannot read file '{shown}'"));
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(O_NONBLOCK)
        .open(path)
        .map_err(|_| failed())?;
    let opened = file.metadata().map_err(|_| failed())?;
    if !opened.is_file() || (opened.dev(), opened.ino()) != (checked.dev(), checked.ino()) {
        return Err(Failure::io("input file changed before it was read"));
    }
    Ok(file)
}

/// Reads a file that had `size` bytes when checked, never past the limit + 1.
fn file_stats(source: &mut dyn Read, size: u64, shown: &str) -> Result<Stats, Failure> {
    let stats = consume(source, MAX_BYTES + 1)
        .map_err(|_| Failure::io(format!("cannot read file '{shown}'")))?;
    if stats.bytes != size {
        return Err(Failure::io("input file changed size while being read"));
    }
    Ok(stats)
}

/// Accepts a non-empty regular file of at most `MAX_BYTES` and streams it.
/// The final component is not followed; the parent directories are trusted.
fn analyze_file(arg: &OsStr) -> Result<Stats, Failure> {
    let shown = escape(arg.as_bytes());
    // Dropping trailing slashes makes `link/` refer to the link itself.
    let path: PathBuf = Path::new(arg).components().collect();
    let metadata = fs::symlink_metadata(&path)
        .map_err(|_| Failure::unsuitable(format!("cannot access file '{shown}'")))?;
    let problem = if metadata.file_type().is_symlink() {
        Some("is a symbolic link".to_owned())
    } else if !metadata.is_file() {
        Some("is not a regular file".to_owned())
    } else if metadata.len() == 0 {
        Some("is empty".to_owned())
    } else if metadata.len() > MAX_BYTES {
        Some(format!("exceeds {MAX_BYTES} bytes"))
    } else {
        None
    };
    if let Some(problem) = problem {
        return Err(Failure::unsuitable(format!("file '{shown}' {problem}")));
    }
    let mut file = open_checked(&path, &metadata, &shown)?;
    file_stats(&mut file, metadata.len(), &shown)
}

/// An endless synthetic byte pattern, a function of the stream position.
struct Pattern {
    byte: Generator,
    position: u64,
}

impl Read for Pattern {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        for slot in buffer.iter_mut() {
            *slot = (self.byte)(self.position);
            self.position += 1;
        }
        Ok(buffer.len())
    }
}

type Generator = fn(u64) -> u8;

const PATTERNS: [(&str, Generator); 4] = [
    ("synthetic constant 0x00 (not random)", |_| 0x00),
    ("synthetic constant 0xFF (not random)", |_| 0xff),
    ("synthetic alternating bits 0x55 (not random)", |_| 0x55),
    (
        "synthetic ascending cycle 0-255 (not random, fully predictable)",
        |position| (position % 256) as u8,
    ),
];

/// The statistics of one source, from `Source:` to the longest run of ones.
fn block(label: &str, stats: &Stats) -> Result<String, Failure> {
    let measures = stats.measures().map_err(Failure::io)?;
    let bytes = stats.bytes;
    let bits = 8 * bytes;
    let distinct = stats.counts.iter().filter(|&&count| count > 0).count();
    let minimum = stats.counts.iter().min().copied().unwrap_or(0);
    let maximum = stats.counts.iter().max().copied().unwrap_or(0);
    let note = if bytes < CHI_SQUARE_MINIMUM {
        "Note: expected count per byte value is below 5; the asymptotic chi-square approximation does not apply.\n"
    } else {
        ""
    };
    let proportion = |count: u64| count as f64 / bits as f64;
    let zero_bits = bits - stats.one_bits;
    Ok(format!(
        "Source: {label}\n\
         Sample size: {bytes} bytes ({bits} bits)\n\
         Distinct byte values: {distinct} of 256\n\
         Byte frequency: minimum {minimum}, maximum {maximum}\n\
         Shannon entropy: {:.6} bits per byte (of 8)\n\
         Empirical marginal min-entropy: {:.6} bits per byte (of 8)\n\
         Chi-square statistic (uniform bytes): {:.6} (255 degrees of freedom, descriptive only)\n\
         {note}\
         Zero bits: {zero_bits} ({:.6})\n\
         One bits: {} ({:.6})\n\
         Runs of equal bits: {}\n\
         Longest run of zero bits: {}\n\
         Longest run of one bits: {}\n",
        measures.shannon,
        measures.min_entropy,
        measures.chi_square,
        proportion(zero_bits),
        stats.one_bits,
        proportion(stats.one_bits),
        stats.runs,
        stats.longest[0],
        stats.longest[1],
    ))
}

/// The report of a single source, with its histogram.
fn report(label: &str, stats: &Stats) -> Result<String, Failure> {
    let mut out = format!("{HEADER}{}", block(label, stats)?);
    out.push_str("Byte histogram (count per value):\n");
    for (row, counts) in stats.counts.chunks(8).enumerate() {
        let _ = write!(out, "  {:02x}-{:02x} ", row * 8, row * 8 + 7);
        for count in counts {
            let _ = write!(out, " {count:>8}");
        }
        out.push('\n');
    }
    out.push_str(CLOSING);
    Ok(out)
}

fn compare(bytes: u64) -> Result<String, Failure> {
    let mut blocks = Vec::new();
    for (label, byte) in PATTERNS {
        let mut pattern = Pattern { byte, position: 0 };
        let stats = consume(&mut pattern, bytes)
            .map_err(|_| Failure::io("cannot generate a synthetic pattern"))?;
        blocks.push(block(label, &stats)?);
    }
    let system = system_stats(Path::new(SYSTEM_SOURCE), bytes)?;
    blocks.push(block(SYSTEM_LABEL, &system)?);
    Ok(format!(
        "{HEADER}{}{CLOSING}{COMPARE_CLOSING}",
        blocks.join("\n")
    ))
}

/// The complete stdout text of a report command; nothing on failure.
pub fn run(command: Command, help: &str) -> Result<String, Failure> {
    match command {
        Command::Help => Ok(help.to_owned()),
        Command::Sample(bytes) => {
            let stats = system_stats(Path::new(SYSTEM_SOURCE), bytes)?;
            report(SYSTEM_LABEL, &stats)
        }
        Command::Analyze(file) => {
            let stats = analyze_file(&file)?;
            report(&format!("file '{}'", escape(file.as_bytes())), &stats)
        }
        Command::Compare(bytes) => compare(bytes),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Returns at most `step` bytes per call, injecting one interruption
    /// first and, optionally, a failure once the data is exhausted.
    struct Chunked<'a> {
        data: &'a [u8],
        step: usize,
        interrupted: bool,
        fail_at_end: bool,
    }

    impl<'a> Chunked<'a> {
        fn new(data: &'a [u8], step: usize) -> Self {
            Self {
                data,
                step,
                interrupted: false,
                fail_at_end: false,
            }
        }
    }

    impl Read for Chunked<'_> {
        fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
            if !self.interrupted {
                self.interrupted = true;
                return Err(io::ErrorKind::Interrupted.into());
            }
            if self.data.is_empty() && self.fail_at_end {
                return Err(io::ErrorKind::Other.into());
            }
            let count = self.step.min(buffer.len()).min(self.data.len());
            buffer[..count].copy_from_slice(&self.data[..count]);
            self.data = &self.data[count..];
            Ok(count)
        }
    }

    fn stats_of(data: &[u8]) -> Stats {
        consume(&mut Chunked::new(data, usize::MAX), MAX_BYTES).expect("read")
    }

    fn assert_measures(data: &[u8], shannon: f64, min_entropy: f64, chi_square: f64) {
        let measures = stats_of(data).measures().expect("measures");
        for (got, want) in [
            (measures.shannon, shannon),
            (measures.min_entropy, min_entropy),
            (measures.chi_square, chi_square),
        ] {
            assert!((got - want).abs() <= 1e-12, "{got} != {want}");
            assert!(got.is_sign_positive(), "{got}");
        }
    }

    #[test]
    fn measures_match_analytical_values() {
        assert_measures(&[9; 100], 0.0, 0.0, 25_500.0);
        assert_measures(&[1, 2], 1.0, 1.0, 254.0);
        assert_measures(
            &[0, 0, 0, 255],
            0.75 * (4.0f64 / 3.0).log2() + 0.5,
            (4.0f64 / 3.0).log2(),
            636.0,
        );
        let cycle: Vec<u8> = (0..=255).collect();
        assert_measures(&cycle, 8.0, 8.0, 0.0);
    }

    #[test]
    fn statistics_do_not_depend_on_how_reads_are_split() {
        let data: Vec<u8> = (0..1000u32).map(|i| (i * i / 7 + i / 300) as u8).collect();
        let whole = stats_of(&data);
        let bits: String = data.iter().map(|byte| format!("{byte:08b}")).collect();
        let characters: Vec<char> = bits.chars().collect();
        let runs = 1 + characters.windows(2).filter(|w| w[0] != w[1]).count() as u64;
        assert_eq!(whole.runs, runs);
        for step in [1, 2, 3, 7, 64, 999, 1000] {
            let split = consume(&mut Chunked::new(&data, step), MAX_BYTES).expect("read");
            assert_eq!(split, whole, "step {step}");
        }
    }

    #[test]
    fn reading_stops_at_the_limit() {
        let data = [1u8; 100];
        let stats = consume(&mut Chunked::new(&data, 9), 40).expect("read");
        assert_eq!(stats.bytes, 40);
    }

    #[test]
    fn a_read_failure_is_reported() {
        let mut source = Chunked::new(b"abc", 2);
        source.fail_at_end = true;
        assert!(consume(&mut source, MAX_BYTES).is_err());

        let mut source = Chunked::new(b"abc", 2);
        source.fail_at_end = true;
        assert_eq!(
            file_stats(&mut source, 3, "x").expect_err("failure").code,
            1
        );
    }

    #[test]
    fn a_size_change_while_reading_is_reported() {
        for (content, size) in [(&b"abc"[..], 4), (b"abcde", 4)] {
            let failure =
                file_stats(&mut Chunked::new(content, 2), size, "x").expect_err("changed");
            assert_eq!(failure.code, 1);
            assert_eq!(failure.message, "input file changed size while being read");
        }
        assert_eq!(
            file_stats(&mut Chunked::new(b"abcd", 2), 4, "x")
                .expect("unchanged")
                .bytes,
            4
        );
    }

    #[test]
    fn the_system_source_must_be_a_readable_character_device() {
        let regular = Path::new(env!("CARGO_MANIFEST_DIR")).join("Cargo.toml");
        for path in [
            Path::new("/nonexistent/hpq-random"),
            &regular,
            // A character device that is at end of file at once: short read.
            Path::new("/dev/null"),
        ] {
            let failure = system_stats(path, 4).expect_err("failure");
            assert_eq!(failure.code, 1, "{}", path.display());
        }
        // /dev/zero stands in for a working device.
        assert_eq!(
            system_stats(Path::new("/dev/zero"), 70_000)
                .expect("read")
                .bytes,
            70_000
        );
    }

    #[test]
    fn a_file_replaced_between_check_and_open_is_rejected() {
        let manifest = Path::new(env!("CARGO_MANIFEST_DIR"));
        let checked = std::fs::symlink_metadata(manifest.join("Cargo.toml")).expect("stat");
        assert!(open_checked(&manifest.join("Cargo.toml"), &checked, "x").is_ok());
        let failure = open_checked(&manifest.join("LICENSE"), &checked, "x").expect_err("replaced");
        assert_eq!(failure.code, 1);
    }

    #[test]
    fn a_fifo_swapped_in_after_the_check_does_not_block_the_open() {
        let manifest = Path::new(env!("CARGO_MANIFEST_DIR"));
        let checked = std::fs::symlink_metadata(manifest.join("Cargo.toml")).expect("stat");
        let fifo = std::env::temp_dir().join(format!("hpq-entropy-fifo-{}", std::process::id()));
        let _ = std::fs::remove_file(&fifo);
        let made = std::process::Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .expect("mkfifo");
        assert!(made.success());
        let (sender, receiver) = std::sync::mpsc::channel();
        let path = fifo.clone();
        std::thread::spawn(move || {
            let result = open_checked(&path, &checked, "x").map(drop);
            let _ = sender.send(result.map_err(|failure| (failure.code, failure.message)));
        });
        // A blocking open would never answer: no writer ever opens the FIFO.
        let result = receiver.recv_timeout(std::time::Duration::from_secs(5));
        let _ = std::fs::remove_file(&fifo);
        assert_eq!(
            result.expect("the open returned"),
            Err((1, "input file changed before it was read".to_owned()))
        );
    }

    #[test]
    fn a_broken_numerical_invariant_is_a_failure() {
        assert!(Stats::default().measures().is_err());
        let mut inconsistent = stats_of(&[1, 2, 3]);
        inconsistent.bytes = 1;
        assert!(inconsistent.measures().is_err());
    }
}
