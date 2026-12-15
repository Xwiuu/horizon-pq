//! Black-box tests for `horizon-pq entropy`: hand-derived expected values, a
//! small reference built only here, the output contract, negative cases and
//! resource limits. Fixtures live in the system temporary directory.

use std::ffi::OsStr;
use std::fs::{self, File};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};

const MAX: u64 = 16 * 1024 * 1024;
/// Printed values are rounded to six decimals.
const TOLERANCE: f64 = 1e-6;

const USAGE: &str = "\
Usage: horizon-pq entropy --help
       horizon-pq entropy sample --bytes N
       horizon-pq entropy analyze FILE
       horizon-pq entropy compare --bytes N
";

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

const NOTE: &str = "Note: expected count per byte value is below 5; the asymptotic chi-square approximation does not apply.\n";

const OS_LABEL: &str =
    "operating-system random source /dev/urandom (CSPRNG output, not raw physical entropy)";

const SYNTHETIC: [&str; 4] = [
    "synthetic constant 0x00 (not random)",
    "synthetic constant 0xFF (not random)",
    "synthetic alternating bits 0x55 (not random)",
    "synthetic ascending cycle 0-255 (not random, fully predictable)",
];

struct Fixture(PathBuf);

impl Fixture {
    fn new() -> Self {
        static SERIAL: AtomicUsize = AtomicUsize::new(0);
        let serial = SERIAL.fetch_add(1, Ordering::Relaxed);
        let root = std::env::temp_dir().join(format!("hpq-s17-{}-{serial}", std::process::id()));
        fs::create_dir_all(&root).expect("fixture directory");
        Self(root)
    }

    fn file(&self, name: impl AsRef<OsStr>, content: &[u8]) -> PathBuf {
        let path = self.0.join(name.as_ref());
        fs::write(&path, content).expect("fixture file");
        path
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn run<S: AsRef<OsStr>>(args: &[S]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_horizon-pq"))
        .arg("entropy")
        .args(args)
        .output()
        .expect("failed to execute horizon-pq")
}

fn success(args: &[&OsStr]) -> String {
    let output = run(args);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(0), "{args:?}: {stderr}");
    assert!(output.stderr.is_empty(), "{args:?}: {stderr}");
    String::from_utf8(output.stdout).expect("stdout is UTF-8")
}

fn analyze_path(path: &Path) -> String {
    success(&[OsStr::new("analyze"), path.as_os_str()])
}

fn analyze(content: &[u8]) -> String {
    let fixture = Fixture::new();
    analyze_path(&fixture.file("sample.bin", content))
}

fn sized(command: &str, bytes: &str) -> String {
    success(&[command, "--bytes", bytes].map(OsStr::new))
}

/// Exit status, empty stdout and exact stderr.
fn assert_error<S: AsRef<OsStr> + std::fmt::Debug>(args: &[S], code: i32, expected: &str) {
    let output = run(args);
    assert_eq!(output.status.code(), Some(code), "{args:?}");
    assert!(output.stdout.is_empty(), "{args:?}");
    assert_eq!(
        String::from_utf8_lossy(&output.stderr),
        expected,
        "{args:?}"
    );
}

fn assert_usage_error(args: &[&str], first_line: &str) {
    assert_error(args, 2, &format!("{first_line}\n{USAGE}"));
}

fn assert_file_error(path: &Path, code: i32, expected: &str) {
    assert_error(&[OsStr::new("analyze"), path.as_os_str()], code, expected);
}

fn field<'a>(report: &'a str, name: &str) -> &'a str {
    report
        .lines()
        .find_map(|line| line.strip_prefix(name)?.strip_prefix(": "))
        .unwrap_or_else(|| panic!("no field {name:?} in {report}"))
}

fn number(text: &str) -> f64 {
    let token = text.split(' ').next().expect("value");
    let value: f64 = token.parse().expect("number");
    assert!(value.is_finite(), "{text}");
    value
}

struct Expected {
    bytes: u64,
    distinct: u64,
    frequency: (u64, u64),
    shannon: f64,
    min_entropy: f64,
    chi_square: f64,
    zeros: u64,
    ones: u64,
    runs: u64,
    longest_zeros: u64,
    longest_ones: u64,
}

fn assert_statistics(report: &str, expected: &Expected) {
    let n = expected.bytes;
    let bits = 8 * n;
    assert_eq!(
        field(report, "Sample size"),
        format!("{n} bytes ({bits} bits)")
    );
    assert_eq!(
        field(report, "Distinct byte values"),
        format!("{} of 256", expected.distinct)
    );
    let (min, max) = expected.frequency;
    assert_eq!(
        field(report, "Byte frequency"),
        format!("minimum {min}, maximum {max}")
    );
    let checks = [
        ("Shannon entropy", expected.shannon),
        ("Empirical marginal min-entropy", expected.min_entropy),
        ("Chi-square statistic (uniform bytes)", expected.chi_square),
    ];
    for (name, value) in checks {
        let printed = number(field(report, name));
        assert!((printed - value).abs() <= TOLERANCE, "{name}: {printed}");
    }
    for (name, count) in [("Zero bits", expected.zeros), ("One bits", expected.ones)] {
        let proportion = count as f64 / bits as f64;
        assert_eq!(field(report, name), format!("{count} ({proportion:.6})"));
    }
    assert_eq!(
        field(report, "Runs of equal bits"),
        expected.runs.to_string()
    );
    assert_eq!(
        field(report, "Longest run of zero bits"),
        expected.longest_zeros.to_string()
    );
    assert_eq!(
        field(report, "Longest run of one bits"),
        expected.longest_ones.to_string()
    );
    assert_eq!(report.contains(NOTE), n < 1280, "note for n = {n}");
    assert!(!report.contains("-0.0"), "{report}");
    assert!(
        !report.contains("NaN") && !report.contains("inf "),
        "{report}"
    );
}

fn histogram(report: &str) -> Vec<u64> {
    let mut lines = report
        .lines()
        .skip_while(|line| *line != "Byte histogram (count per value):")
        .skip(1);
    let mut counts = Vec::new();
    for row in 0..32 {
        let line = lines.next().expect("histogram row");
        let label = format!("  {:02x}-{:02x}  ", row * 8, row * 8 + 7);
        let rest = line.strip_prefix(&label).expect("row label");
        assert_eq!(rest.len(), 8 * 8 + 7, "{line:?}");
        counts.extend(
            rest.split_whitespace()
                .map(|count| count.parse::<u64>().expect("count")),
        );
    }
    assert_eq!(counts.len(), 256);
    counts
}

// Analytical fixtures (mission section 10).

#[test]
fn constant_byte_has_no_entropy() {
    // 'A' = 01000001: four runs per byte, and the run changes at every
    // boundary (ends in 1, starts with 0). X2 = 255 * n.
    let report = analyze(&[b'A'; 4096]);
    assert_statistics(
        &report,
        &Expected {
            bytes: 4096,
            distinct: 1,
            frequency: (0, 4096),
            shannon: 0.0,
            min_entropy: 0.0,
            chi_square: 1_044_480.0,
            zeros: 24_576,
            ones: 8_192,
            runs: 16_384,
            longest_zeros: 5,
            longest_ones: 1,
        },
    );
}

#[test]
fn two_equally_frequent_bytes_give_one_bit() {
    let content: Vec<u8> = [0x00, 0xff].repeat(640);
    assert_statistics(
        &analyze(&content),
        &Expected {
            bytes: 1280,
            distinct: 2,
            frequency: (0, 640),
            shannon: 1.0,
            min_entropy: 1.0,
            chi_square: 162_560.0,
            zeros: 5120,
            ones: 5120,
            runs: 1280,
            longest_zeros: 8,
            longest_ones: 8,
        },
    );
}

#[test]
fn repeated_full_cycle_is_uniform_yet_predictable() {
    // Transitions per cycle: 7 * 128 inside bytes and 127 between them, plus
    // one between cycles: 5 * 1023 + 4 + 1 runs. The longest zero run is
    // 0x00 followed by the seven leading zeros of 0x01.
    let content: Vec<u8> = (0..1280u32).map(|k| (k % 256) as u8).collect();
    let report = analyze(&content);
    assert_statistics(
        &report,
        &Expected {
            bytes: 1280,
            distinct: 256,
            frequency: (5, 5),
            shannon: 8.0,
            min_entropy: 8.0,
            chi_square: 0.0,
            zeros: 5120,
            ones: 5120,
            runs: 5120,
            longest_zeros: 15,
            longest_ones: 8,
        },
    );
    assert_eq!(histogram(&report), [5; 256]);
}

#[test]
fn unequal_two_symbol_report_is_exact() {
    // p = 3/4, 1/4: H = 3/4 log2(4/3) + 1/4 * 2; H_min = log2(4/3).
    let fixture = Fixture::new();
    let path = fixture.file("four.bin", &[0x00, 0x00, 0x00, 0xff]);
    let zero_row = "       0        0        0        0        0        0        0        0";
    let mut rows = format!("  00-07         3{}\n", &zero_row[8..]);
    for row in 1..31 {
        rows.push_str(&format!(
            "  {:02x}-{:02x}  {zero_row}\n",
            row * 8,
            row * 8 + 7
        ));
    }
    rows.push_str(&format!("  f8-ff  {}        1\n", &zero_row[..62]));
    let expected = format!(
        "{HEADER}\
         Source: file '{}'\n\
         Sample size: 4 bytes (32 bits)\n\
         Distinct byte values: 2 of 256\n\
         Byte frequency: minimum 0, maximum 3\n\
         Shannon entropy: 0.811278 bits per byte (of 8)\n\
         Empirical marginal min-entropy: 0.415037 bits per byte (of 8)\n\
         Chi-square statistic (uniform bytes): 636.000000 (255 degrees of freedom, descriptive only)\n\
         {NOTE}\
         Zero bits: 24 (0.750000)\n\
         One bits: 8 (0.250000)\n\
         Runs of equal bits: 2\n\
         Longest run of zero bits: 24\n\
         Longest run of one bits: 8\n\
         Byte histogram (count per value):\n\
         {rows}\
         {CLOSING}",
        path.display()
    );
    assert_eq!(analyze_path(&path), expected);
}

#[test]
fn alternating_bits_change_at_every_position() {
    assert_statistics(
        &analyze(&[0x55; 2000]),
        &Expected {
            bytes: 2000,
            distinct: 1,
            frequency: (0, 2000),
            shannon: 0.0,
            min_entropy: 0.0,
            chi_square: 510_000.0,
            zeros: 8000,
            ones: 8000,
            runs: 16_000,
            longest_zeros: 1,
            longest_ones: 1,
        },
    );
}

#[test]
fn all_zero_and_all_one_inputs_are_single_runs_across_read_chunks() {
    // Larger than two 64 KiB read chunks.
    const N: u64 = 131_073;
    for (byte, zeros, ones) in [(0x00, 8 * N, 0), (0xff, 0, 8 * N)] {
        assert_statistics(
            &analyze(&vec![byte; N as usize]),
            &Expected {
                bytes: N,
                distinct: 1,
                frequency: (0, N),
                shannon: 0.0,
                min_entropy: 0.0,
                chi_square: 255.0 * N as f64,
                zeros,
                ones,
                runs: 1,
                longest_zeros: zeros,
                longest_ones: ones,
            },
        );
    }
}

#[test]
fn runs_continue_across_byte_boundaries() {
    // 00001111 11110000 and 00000001 10000000.
    let cases: [(&[u8], u64, u64, u64); 2] = [(&[0x0f, 0xf0], 3, 4, 8), (&[0x01, 0x80], 3, 7, 2)];
    for (content, runs, zeros, ones) in cases {
        let report = analyze(content);
        assert_eq!(field(&report, "Runs of equal bits"), runs.to_string());
        assert_eq!(
            field(&report, "Longest run of zero bits"),
            zeros.to_string()
        );
        assert_eq!(field(&report, "Longest run of one bits"), ones.to_string());
    }
}

#[test]
fn a_single_byte_has_finite_statistics_and_the_warning() {
    assert_statistics(
        &analyze(&[0x00]),
        &Expected {
            bytes: 1,
            distinct: 1,
            frequency: (0, 1),
            shannon: 0.0,
            min_entropy: 0.0,
            chi_square: 255.0,
            zeros: 8,
            ones: 0,
            runs: 1,
            longest_zeros: 8,
            longest_ones: 0,
        },
    );
}

#[test]
fn the_chi_square_note_stops_at_1280_bytes() {
    assert!(analyze(&[7; 1279]).contains(NOTE));
    assert!(!analyze(&[7; 1280]).contains(NOTE));
}

/// Naive reference: a bit string, pairwise counting and the textbook formulas
/// over probabilities.
#[test]
fn report_agrees_with_a_naive_small_sample_reference() {
    let content = b"The quick brown fox jumps over the lazy dog. \x00\x00\xff\xfe\x80\x01";
    let n = content.len();
    let bits: String = content.iter().map(|byte| format!("{byte:08b}")).collect();
    let count = |value: u8| content.iter().filter(|&&byte| byte == value).count();
    let counts: Vec<usize> = (0..=255).map(count).collect();
    let probabilities: Vec<f64> = counts
        .iter()
        .filter(|&&c| c > 0)
        .map(|&c| c as f64 / n as f64)
        .collect();
    let expected_count = n as f64 / 256.0;
    let characters: Vec<char> = bits.chars().collect();
    let longest = |bit: char| {
        bits.split(|c| c != bit)
            .map(str::len)
            .max()
            .expect("at least one piece") as u64
    };
    let ones = bits.matches('1').count() as u64;
    let report = analyze(content);
    assert_statistics(
        &report,
        &Expected {
            bytes: n as u64,
            distinct: probabilities.len() as u64,
            frequency: (0, *counts.iter().max().expect("256 counts") as u64),
            shannon: -probabilities.iter().map(|p| p * p.log2()).sum::<f64>(),
            min_entropy: -probabilities.iter().fold(0.0f64, |a, &b| a.max(b)).log2(),
            chi_square: counts
                .iter()
                .map(|&c| (c as f64 - expected_count).powi(2) / expected_count)
                .sum(),
            zeros: 8 * n as u64 - ones,
            ones,
            runs: 1 + characters.windows(2).filter(|w| w[0] != w[1]).count() as u64,
            longest_zeros: longest('0'),
            longest_ones: longest('1'),
        },
    );
    let printed: Vec<usize> = histogram(&report).iter().map(|&c| c as usize).collect();
    assert_eq!(printed, counts);
}

#[test]
fn analyze_is_deterministic_read_only_and_prints_no_content() {
    let fixture = Fixture::new();
    let content = b"SECRET-MARKER-0123456789 SECRET-MARKER";
    let path = fixture.file("secret.bin", content);
    let report = analyze_path(&path);
    assert_eq!(report, analyze_path(&path));
    assert!(!report.contains("SECRET"), "{report}");
    assert!(!report.contains("MARKER"), "{report}");
    assert_eq!(fs::read(&path).expect("input"), content);
    assert_eq!(fs::read_dir(&fixture.0).expect("dir").count(), 1);
}

// Operating-system sample and comparison.

#[test]
fn sample_reports_the_requested_number_of_bytes() {
    for bytes in [1u64, 16, 70_000] {
        let report = sized("sample", &bytes.to_string());
        assert!(report.starts_with(&format!("{HEADER}Source: {OS_LABEL}\n")));
        assert!(report.ends_with(CLOSING));
        assert_eq!(
            field(&report, "Sample size"),
            format!("{bytes} bytes ({} bits)", 8 * bytes)
        );
        assert_eq!(histogram(&report).iter().sum::<u64>(), bytes);
        let ones = number(field(&report, "One bits"));
        let zeros = number(field(&report, "Zero bits"));
        assert_eq!((zeros + ones) as u64, 8 * bytes);
    }
}

#[test]
fn compare_reports_the_four_patterns_and_one_system_sample() {
    let report = sized("compare", "1280");
    assert!(report.starts_with(&format!("{HEADER}Source: {}\n", SYNTHETIC[0])));
    assert!(report.ends_with(&format!("{CLOSING}{COMPARE_CLOSING}")));
    assert!(!report.contains("histogram"), "{report}");
    let body = &report[HEADER.len()..report.len() - CLOSING.len() - COMPARE_CLOSING.len()];
    let blocks: Vec<&str> = body.split("\n\n").collect();
    assert_eq!(blocks.len(), 5, "{report}");
    for (block, label) in blocks.iter().zip(SYNTHETIC.iter().chain([&OS_LABEL])) {
        assert_eq!(field(block, "Source"), *label);
        assert_eq!(field(block, "Sample size"), "1280 bytes (10240 bits)");
        let last = block.trim_end().lines().last().expect("line");
        assert!(last.starts_with("Longest run of one bits: "), "{block}");
    }
    // (runs, longest zeros, longest ones, Shannon)
    let synthetic = [
        ("1", "10240", "0", 0.0),
        ("1", "0", "10240", 0.0),
        ("10240", "1", "1", 0.0),
        ("5120", "15", "8", 8.0),
    ];
    for (block, (runs, zeros, ones, shannon)) in blocks.iter().zip(synthetic) {
        assert_eq!(field(block, "Runs of equal bits"), runs);
        assert_eq!(field(block, "Longest run of zero bits"), zeros);
        assert_eq!(field(block, "Longest run of one bits"), ones);
        assert_eq!(number(field(block, "Shannon entropy")), shannon);
    }
    // Everything before the system sample is deterministic.
    let again = sized("compare", "1280");
    let prefix = report.find(OS_LABEL).expect("system block");
    assert_eq!(report[..prefix], again[..prefix]);
}

#[test]
fn compare_repeats_the_note_in_every_block() {
    assert_eq!(sized("compare", "1").matches(NOTE).count(), 5);
}

#[test]
fn the_maximum_size_is_accepted() {
    let report = sized("sample", "16777216");
    assert_eq!(histogram(&report).iter().sum::<u64>(), MAX);

    let fixture = Fixture::new();
    let path = fixture.0.join("max.bin");
    File::create(&path)
        .and_then(|file| file.set_len(MAX))
        .expect("16 MiB fixture");
    let report = analyze_path(&path);
    assert_eq!(
        field(&report, "Longest run of zero bits"),
        (8 * MAX).to_string()
    );
}

// Argument contract.

#[test]
fn help_lists_the_surfaces_and_the_limits() {
    let help = success(&[OsStr::new("--help")]);
    for needle in [
        USAGE,
        "16777216",
        "No randomness certification",
        "Exit status:",
        "docs/ENTROPY.md",
    ] {
        assert!(help.contains(needle), "missing {needle:?} in {help}");
    }
}

#[test]
fn invalid_arguments_are_usage_errors() {
    assert_usage_error(&[], "error: missing entropy command");
    assert_usage_error(&["measure"], "error: unknown entropy command 'measure'");
    assert_usage_error(
        &["--bytes", "4"],
        "error: unknown entropy command '--bytes'",
    );
    assert_usage_error(&["--help", "x"], "error: unexpected argument 'x'");
    for command in ["sample", "compare"] {
        assert_usage_error(&[command], "error: missing --bytes");
        assert_usage_error(&[command, "--bytes"], "error: missing value for --bytes");
        assert_usage_error(
            &[command, "--bytes", "4", "--bytes", "4"],
            "error: duplicate option '--bytes'",
        );
        assert_usage_error(
            &[command, "--bytes=4"],
            "error: unrecognized option '--bytes=4'",
        );
        assert_usage_error(
            &[command, "--seed", "1"],
            "error: unrecognized option '--seed'",
        );
        assert_usage_error(&[command, "4"], "error: unexpected argument '4'");
        assert_usage_error(
            &[command, "--bytes", "4", "x"],
            "error: unexpected argument 'x'",
        );
    }
    assert_usage_error(&["analyze"], "error: missing FILE");
    assert_usage_error(&["analyze", "a", "b"], "error: unexpected argument 'b'");
    assert_usage_error(&["analyze", "-"], "error: unrecognized option '-'");
    assert_usage_error(
        &["analyze", "--bytes"],
        "error: unrecognized option '--bytes'",
    );
    assert_usage_error(&["analyze", "a", "-x"], "error: unrecognized option '-x'");
}

#[test]
fn invalid_sizes_are_usage_errors() {
    for value in [
        "",
        "0",
        "00",
        "16777217",
        "18446744073709551616",
        "99999999999999999999999999",
        "-1",
        "+1",
        " 1",
        "1 ",
        "1k",
        "0x10",
        "1.5",
        "１",
    ] {
        for command in ["sample", "compare"] {
            let shown: String = value
                .chars()
                .map(|c| match c {
                    ' '..='~' => c.to_string(),
                    _ => format!("\\u{{{:x}}}", u32::from(c)),
                })
                .collect();
            assert_usage_error(
                &[command, "--bytes", value],
                &format!("error: invalid --bytes value '{shown}' (expected 1 to 16777216)"),
            );
        }
    }
}

#[test]
fn echoed_arguments_are_escaped() {
    let bad = OsStr::from_bytes(b"\x1b[31m\n\xff");
    let shown = "\\u{1b}[31m\\u{a}\\xff";
    assert_error(
        &[bad],
        2,
        &format!("error: unknown entropy command '{shown}'\n{USAGE}"),
    );
    let fixture = Fixture::new();
    let path = fixture.0.join(bad);
    assert_file_error(
        &path,
        2,
        &format!(
            "error: cannot access file '{}/{shown}'\n",
            fixture.0.display()
        ),
    );
    fs::write(&path, b"x").expect("fixture");
    let report = analyze_path(&path);
    assert_eq!(
        field(&report, "Source"),
        format!("file '{}/{shown}'", fixture.0.display())
    );
}

// File acceptance.

#[test]
fn unsuitable_files_are_rejected() {
    let fixture = Fixture::new();
    let target = fixture.file("target", b"data");
    let shown = |path: &Path| path.display().to_string();

    let missing = fixture.0.join("missing");
    let message = format!("error: cannot access file '{}'\n", shown(&missing));
    assert_file_error(&missing, 2, &message);
    let below_file = target.join("below");
    let message = format!("error: cannot access file '{}'\n", shown(&below_file));
    assert_file_error(&below_file, 2, &message);
    assert_file_error(Path::new(""), 2, "error: cannot access file ''\n");

    let empty = fixture.file("empty", b"");
    let message = format!("error: file '{}' is empty\n", shown(&empty));
    assert_file_error(&empty, 2, &message);

    let directory = fixture.0.join("directory");
    fs::create_dir(&directory).expect("mkdir");
    let message = format!(
        "error: file '{}' is not a regular file\n",
        shown(&directory)
    );
    assert_file_error(&directory, 2, &message);

    for (name, destination) in [("link", &target), ("dirlink", &directory)] {
        let link = fixture.0.join(name);
        symlink(destination, &link).expect("symlink");
        for spelled in [shown(&link), format!("{}/", shown(&link))] {
            let message = format!("error: file '{spelled}' is a symbolic link\n");
            assert_file_error(Path::new(&spelled), 2, &message);
        }
    }

    let fifo = fixture.0.join("fifo");
    let made = Command::new("mkfifo").arg(&fifo).status().expect("mkfifo");
    assert!(made.success());
    let message = format!("error: file '{}' is not a regular file\n", shown(&fifo));
    assert_file_error(&fifo, 2, &message);

    assert_file_error(
        Path::new("/dev/urandom"),
        2,
        "error: file '/dev/urandom' is not a regular file\n",
    );

    let large = fixture.0.join("large");
    File::create(&large)
        .and_then(|file| file.set_len(MAX + 1))
        .expect("oversized fixture");
    let message = format!("error: file '{}' exceeds 16777216 bytes\n", shown(&large));
    assert_file_error(&large, 2, &message);
}

#[test]
fn unreadable_file_is_an_input_failure() {
    let fixture = Fixture::new();
    let path = fixture.file("locked", b"data");
    fs::set_permissions(&path, fs::Permissions::from_mode(0o000)).expect("chmod");
    if File::open(&path).is_ok() {
        eprintln!("SKIP: a mode-000 file is readable (running as root?)");
        return;
    }
    let message = format!("error: cannot read file '{}'\n", path.display());
    assert_file_error(&path, 1, &message);
}

#[test]
fn stdout_write_failure_exits_1_with_an_error() {
    let fixture = Fixture::new();
    let path = fixture.file("sample.bin", b"data");
    let path = path.as_os_str();
    let cases: [&[&OsStr]; 3] = [
        &[OsStr::new("--help")],
        &[OsStr::new("analyze"), path],
        &["compare", "--bytes", "16"].map(OsStr::new),
    ];
    for args in cases {
        let dev_full = File::options()
            .write(true)
            .open("/dev/full")
            .expect("failed to open /dev/full");
        let output = Command::new(env!("CARGO_BIN_EXE_horizon-pq"))
            .arg("entropy")
            .args(args)
            .stdout(Stdio::from(dev_full))
            .stderr(Stdio::piped())
            .output()
            .expect("failed to execute horizon-pq");
        assert_eq!(output.status.code(), Some(1), "{args:?}");
        assert_eq!(
            String::from_utf8_lossy(&output.stderr),
            "error: cannot write to standard output\n",
            "{args:?}"
        );
    }
}
