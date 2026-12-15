//! Integration tests for `horizon-pq scan`, run against the compiled binary.
//!
//! Every fixture is synthetic, created under `CARGO_TARGET_TMPDIR` with a
//! unique name and removed afterwards (permissions are restored first).

use std::env;
use std::ffi::OsStr;
use std::fs::{self, File};
use std::io::ErrorKind;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{DirBuilderExt, PermissionsExt, symlink};
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};
use std::process::{self, Command, Output, Stdio};

const SCAN_USAGE: &str = "\
Usage: horizon-pq scan <DIRECTORY>
       horizon-pq scan --help
";

const SCAN_HELP: &str = "\
Find textual references to registry algorithms in local source files.
Offline and read-only. A finding is textual evidence only, not proof of use.

Usage: horizon-pq scan <DIRECTORY>
       horizon-pq scan --help

Exit status:
  0  Scan complete (with or without findings)
  1  Scan incomplete, directory unreadable, or output write failure
  2  Usage error, or DIRECTORY missing, not a directory, or a symbolic link
";

const ROOT_USAGE: &str = "\
Usage: horizon-pq [--help | --version]
       horizon-pq registry <COMMAND>
       horizon-pq scan <DIRECTORY>
       horizon-pq risk <COMMAND>
       horizon-pq migrate <COMMAND>
       horizon-pq policy <COMMAND>
       horizon-pq radar <COMMAND>
       horizon-pq lab <COMMAND>
       horizon-pq kem --help
       horizon-pq kem keygen <ALGORITHM> --out-dir <DIRECTORY>
       horizon-pq kem encaps --public-key <FILE> --out-dir <DIRECTORY>
       horizon-pq kem decaps --private-key <FILE> --ciphertext <FILE> --out-dir <DIRECTORY>
       horizon-pq sig --help
       horizon-pq sig keygen <ALGORITHM> --out-dir <DIRECTORY>
       horizon-pq sig sign --private-key <FILE> --input <FILE> --out-dir <DIRECTORY>
       horizon-pq sig verify --public-key <FILE> --input <FILE> --signature <FILE>
       horizon-pq secure --help
       horizon-pq secure encrypt --recipient <CERTIFICATE> --input <FILE> --out-dir <DIRECTORY>
       horizon-pq secure decrypt --recipient <CERTIFICATE> --private-key <FILE> --input <FILE> --out-dir <DIRECTORY>
       horizon-pq proof --help
       horizon-pq proof create <DIRECTORY> --policy <PROFILE> --usage <USAGE> --out-dir <DIRECTORY> [--confidentiality-years <N> --migration-years <N> --horizon-years <N> --exposure <EXPOSURE>]
       horizon-pq proof sign <BUNDLE> --private-key <FILE> --out-dir <DIRECTORY>
       horizon-pq proof verify <BUNDLE> --public-key <FILE>
       horizon-pq ci --help
       horizon-pq ci gate <DIRECTORY> --policy <PROFILE> --usage <USAGE> --mode <MODE> [--fail-on <OUTCOME>]...
       horizon-pq quantum <COMMAND>
       horizon-pq entropy <COMMAND>
       horizon-pq resilience <COMMAND>
";

const LIMITATIONS: &str = "
Limitations:
  Findings are textual matches of registry identifiers in allowlisted
  source files. They do not prove that an algorithm is used, executed,
  correctly configured, exploitable or vulnerable. Quantum classes
  describe the algorithm, not the scanned application. Aliases, library
  APIs, other file types and excluded entries are not inspected.
  Details: docs/DISCOVERY.md
";

const MIB: usize = 1_048_576;

/// A synthetic directory tree, removed (after restoring permissions) on drop.
struct Fixture {
    root: PathBuf,
}

impl Fixture {
    fn new(name: &str) -> Self {
        Self::new_in(Path::new(env!("CARGO_TARGET_TMPDIR")), name)
    }

    fn new_in(base: &Path, name: &str) -> Self {
        let root = base.join(format!("d-{}-{name}", process::id()));
        if fs::symlink_metadata(&root).is_ok() {
            restore_permissions(&root);
            fs::remove_dir_all(&root).expect("remove stale fixture");
        }
        fs::create_dir_all(&root).expect("create fixture root");
        Self { root }
    }

    /// A private fixture directly under the system temporary directory, short
    /// enough for a Unix socket address wherever the checkout is.
    fn short(name: &str) -> Self {
        let root = std::env::temp_dir().join(format!("hpq-{}-{name}", process::id()));
        fs::DirBuilder::new()
            .mode(0o700)
            .create(&root)
            .expect("create private fixture root");
        Self { root }
    }

    fn path<P: AsRef<Path>>(&self, relative: P) -> PathBuf {
        self.root.join(relative)
    }

    fn dir<P: AsRef<Path>>(&self, relative: P) {
        fs::create_dir_all(self.path(relative)).expect("create fixture dir");
    }

    fn file<P: AsRef<Path>>(&self, relative: P, content: &[u8]) {
        let path = self.path(relative);
        fs::create_dir_all(path.parent().expect("parent")).expect("create parent");
        fs::write(path, content).expect("write fixture file");
    }

    fn symlink<P: AsRef<Path>>(&self, target: &str, relative: P) {
        symlink(target, self.path(relative)).expect("create symlink");
    }

    fn socket<P: AsRef<Path>>(&self, relative: P) {
        // The socket file stays on disk after the listener is dropped.
        drop(UnixListener::bind(self.path(relative)).expect("bind unix socket"));
    }

    fn chmod<P: AsRef<Path>>(&self, relative: P, mode: u32) {
        fs::set_permissions(self.path(relative), fs::Permissions::from_mode(mode))
            .expect("set permissions");
    }

    /// Runs `horizon-pq scan <args>` with the fixture root as working directory.
    fn scan<S: AsRef<OsStr>>(&self, args: &[S]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_horizon-pq"))
            .arg("scan")
            .args(args)
            .current_dir(&self.root)
            .output()
            .expect("failed to execute horizon-pq")
    }

    /// True when file permissions are not enforced (e.g. running as root):
    /// detected by being able to read a mode-000 file.
    fn permissions_bypassed(&self) -> bool {
        self.file("probe", b"x");
        self.chmod("probe", 0o000);
        let readable = File::open(self.path("probe")).is_ok();
        self.chmod("probe", 0o644);
        fs::remove_file(self.path("probe")).expect("remove probe");
        if readable {
            eprintln!(
                "SKIP: a mode-000 file is readable (running as root?); permission test skipped"
            );
        }
        readable
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        restore_permissions(&self.root);
        let _ = fs::remove_dir_all(&self.root);
    }
}

fn restore_permissions(path: &Path) {
    let Ok(metadata) = fs::symlink_metadata(path) else {
        return;
    };
    if metadata.is_dir() {
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o755));
        if let Ok(entries) = fs::read_dir(path) {
            for entry in entries.flatten() {
                restore_permissions(&entry.path());
            }
        }
    } else if metadata.is_file() {
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o644));
    }
}

fn run<S: AsRef<OsStr>>(args: &[S]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_horizon-pq"))
        .args(args)
        .output()
        .expect("failed to execute horizon-pq")
}

fn stdout(output: &Output) -> String {
    String::from_utf8(output.stdout.clone()).expect("stdout is UTF-8")
}

fn stderr(output: &Output) -> String {
    String::from_utf8(output.stderr.clone()).expect("stderr is UTF-8")
}

fn assert_complete(output: &Output, expected_stdout: &str) {
    assert_eq!(stdout(output), expected_stdout);
    assert_eq!(stderr(output), "");
    assert_eq!(output.status.code(), Some(0), "exit code");
}

fn assert_incomplete(output: &Output, expected_stdout: &str) {
    assert_eq!(stdout(output), expected_stdout);
    assert_eq!(stderr(output), "error: scan incomplete\n");
    assert_eq!(output.status.code(), Some(1), "exit code");
}

/// Asserts empty stdout, the exact stderr and the exit code.
fn assert_error(output: &Output, expected_stderr: &str, code: i32) {
    assert_eq!(stderr(output), expected_stderr);
    assert!(output.stdout.is_empty(), "stdout must be empty");
    assert_eq!(output.status.code(), Some(code), "exit code");
}

fn assert_scan_usage_error(output: &Output, expected_first_line: &str) {
    assert_error(output, &format!("{expected_first_line}\n{SCAN_USAGE}"), 2);
}

fn finding_line(id: &str, quantum: &str, location: &str) -> String {
    format!("  {id:<13}{quantum:<21}{:<15}{location}\n", "textual-match")
}

#[test]
fn spec_example_report_is_byte_exact() {
    let fixture = Fixture::new("spec");
    fixture.file(".env", b"RSA\n");
    fixture.file("src/a b.rs", b"\n\n\n\n\n\nlet k = ML-KEM-768; // rsa\n");
    fixture.file("src/z.py", b"X25519\n");
    fixture.symlink("src", "link");
    fixture.file("target/x.rs", b"RSA\n");
    fixture.file("README.md", b"RSA\n");
    fixture.file("data.bin", b"RSA\n");
    let mut big = b"RSA\n".to_vec();
    big.resize(MIB + 1, b' ');
    fixture.file("big.rs", &big);

    let expected = "\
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
";
    assert_complete(&fixture.scan(&["."]), expected);
}

/// Nested directories, a path with spaces and every skip category.
fn build_mixed(fixture: &Fixture) {
    // hidden (4): file, directory, and hidden names that are also excluded
    fixture.file(".hidden.rs", b"RSA\n");
    fixture.file(".hiddendir/a.rs", b"RSA\n");
    fixture.file(".git/config.rs", b"RSA\n");
    fixture.file(".venv/lib.py", b"RSA\n");
    // excluded directories (8), including one below the root
    for name in [
        "target",
        "node_modules",
        "vendor",
        "venv",
        "__pycache__",
        "build",
        "dist",
        "src/target",
    ] {
        fixture.file(Path::new(name).join("x.rs"), b"RSA\n");
    }
    // directory names are case-sensitive: `Build` is scanned
    fixture.file("Build/case.rs", b"RSA\n");
    // unsupported extension (4): extensions are case-sensitive
    fixture.file("notes.txt", b"RSA\n");
    fixture.file("Makefile", b"RSA\n");
    fixture.file("upper.RS", b"RSA\n");
    fixture.file("archive.tar.gz", b"RSA\n");
    // oversized (1 MiB + 1) and exactly 1 MiB (scanned)
    let mut big = b"RSA\n".to_vec();
    big.resize(MIB + 1, b' ');
    fixture.file("big.rs", &big);
    let mut exact = b"ECDH\n".to_vec();
    exact.resize(MIB, b' ');
    fixture.file("exact.rs", &exact);
    // eligible files, nested, with a space in a name
    fixture.file(
        "src/a b.rs",
        b"use rsa_key; // RSA\nfn main() {}\nlet kem = \"ml-kem-768\"; let k2 = ML-KEM-7680; // AES-128 aes-128\n",
    );
    fixture.file(
        "src/nested/deep.py",
        b"x25519 = 1\r\nAES-256-GCM PARSER\r\n",
    );
    fixture.file("z.c", b"SHA-512/256 ed25519 Ed25519ph\n");
    // symbolic links (4): file, directory, loop, dangling
    fixture.symlink("exact.rs", "link.rs");
    fixture.symlink("src", "linkdir");
    fixture.symlink("loop", "loop");
    fixture.symlink("missing.rs", "dangling.rs");
    // special file (1)
    fixture.socket("sock");
}

const MIXED_REPORT: &str = "\
HORIZON-PQ discovery report
Mode: offline read-only static text scan
Status: COMPLETE
Files scanned: 5
Entries skipped: 22 (hidden 4, symbolic link 4, excluded directory 8, unsupported extension 4, special file 1, oversized 1)
Errors: 0
Findings: 9

Findings by quantum class:
  quantum-vulnerable   5
  quantum-margin       3
  post-quantum-design  1

Findings:
  ALGORITHM    QUANTUM              EVIDENCE       LOCATION
  RSA          quantum-vulnerable   textual-match  Build/case.rs:1
  ECDH         quantum-vulnerable   textual-match  exact.rs:1
  RSA          quantum-vulnerable   textual-match  src/a b.rs:1
  AES-128      quantum-margin       textual-match  src/a b.rs:3
  ML-KEM-768   post-quantum-design  textual-match  src/a b.rs:3
  X25519       quantum-vulnerable   textual-match  src/nested/deep.py:1
  AES-256      quantum-margin       textual-match  src/nested/deep.py:2
  Ed25519      quantum-vulnerable   textual-match  z.c:1
  SHA-512      quantum-margin       textual-match  z.c:1

Limitations:
  Findings are textual matches of registry identifiers in allowlisted
  source files. They do not prove that an algorithm is used, executed,
  correctly configured, exploitable or vulnerable. Quantum classes
  describe the algorithm, not the scanned application. Aliases, library
  APIs, other file types and excluded entries are not inspected.
  Details: docs/DISCOVERY.md
";

#[test]
fn mixed_fixture_exact_report() {
    let fixture = Fixture::short("mixed");
    build_mixed(&fixture);
    assert_complete(&fixture.scan(&["."]), MIXED_REPORT);
}

#[test]
fn output_is_deterministic_across_runs() {
    let fixture = Fixture::short("determinism");
    build_mixed(&fixture);
    let first = fixture.scan(&["."]);
    let second = fixture.scan(&["."]);
    assert_complete(&first, MIXED_REPORT);
    assert_eq!(first.stdout, second.stdout);
    assert_eq!(first.stderr, second.stderr);
    assert_eq!(first.status.code(), second.status.code());
}

fn report_head(status: &str, files: u64, skipped: &str, errors: u64, findings: u64) -> String {
    format!(
        "HORIZON-PQ discovery report\n\
         Mode: offline read-only static text scan\n\
         {status}\
         Files scanned: {files}\n\
         Entries skipped: {skipped}\n\
         Errors: {errors}\n\
         Findings: {findings}\n\n"
    )
}

const NO_SKIPS: &str = "0 (hidden 0, symbolic link 0, excluded directory 0, unsupported extension 0, special file 0, oversized 0)";

const NO_FINDINGS: &str = "\
Findings by quantum class:
  quantum-vulnerable   0
  quantum-margin       0
  post-quantum-design  0

Findings:
  (none)
";

#[test]
fn empty_directory() {
    let fixture = Fixture::new("empty");
    let expected = report_head("Status: COMPLETE\n", 0, NO_SKIPS, 0, 0) + NO_FINDINGS + LIMITATIONS;
    assert_complete(&fixture.scan(&["."]), &expected);
}

#[test]
fn directory_without_findings() {
    let fixture = Fixture::new("nofindings");
    fixture.file(
        "main.rs",
        b"fn main() { println!(\"PARSER XRSA SHA-1\"); }\n",
    );
    fixture.file("lib/util.go", b"package util\n");
    let expected = report_head("Status: COMPLETE\n", 2, NO_SKIPS, 0, 0) + NO_FINDINGS + LIMITATIONS;
    assert_complete(&fixture.scan(&["."]), &expected);
}

/// Creates the escaping fixture under `CARGO_TARGET_TMPDIR`, or under the
/// system temporary directory when that filesystem rejects non-UTF-8 file
/// names (e.g. ntfs3 returns EINVAL).
fn escape_fixture() -> Fixture {
    let fixture = Fixture::new("escape");
    match fs::write(fixture.path(OsStr::from_bytes(b"\xff.rs")), b"RSA\n") {
        Ok(()) => fixture,
        Err(error) if error.kind() == ErrorKind::InvalidInput => {
            drop(fixture);
            let base = env::temp_dir();
            eprintln!(
                "NOTE: CARGO_TARGET_TMPDIR rejects non-UTF-8 file names; using {}",
                base.display()
            );
            Fixture::new_in(&base, "horizon-pq-escape")
        }
        Err(error) => panic!("write fixture file: {error}"),
    }
}

#[test]
fn control_characters_and_non_utf8_file_names_are_escaped() {
    let fixture = escape_fixture();
    for name in [
        &b"\x1b[31m.rs"[..],
        b"back\\slash.rs",
        b"tab\there.rs",
        "\u{e9}.rs".as_bytes(),
        "\u{202e}x.rs".as_bytes(),
        b"\xff.rs",
    ] {
        fixture.file(OsStr::from_bytes(name), b"RSA\n");
    }
    let mut expected =
        report_head("Status: COMPLETE\n", 6, NO_SKIPS, 0, 6) + "Findings by quantum class:\n";
    expected += "  quantum-vulnerable   6\n  quantum-margin       0\n  post-quantum-design  0\n\n";
    expected += "Findings:\n  ALGORITHM    QUANTUM              EVIDENCE       LOCATION\n";
    for location in [
        "\\u{1b}[31m.rs:1",
        "back\\\\slash.rs:1",
        "tab\\u{9}here.rs:1",
        "\\u{e9}.rs:1",
        "\\u{202e}x.rs:1",
        "\\xff.rs:1",
    ] {
        expected += &finding_line("RSA", "quantum-vulnerable", location);
    }
    expected += LIMITATIONS;
    let output = fixture.scan(&["."]);
    assert_complete(&output, &expected);
    assert!(
        output
            .stdout
            .iter()
            .all(|&b| b == b'\n' || (0x20..=0x7e).contains(&b)),
        "stdout must be printable ASCII"
    );
}

#[test]
fn scanned_files_are_unchanged() {
    let fixture = Fixture::new("readonly");
    let files: [(&str, &[u8]); 3] = [
        ("a.rs", b"RSA\n"),
        ("sub/b.py", b"ECDH\r\nML-DSA-87\n"),
        ("notes.txt", b"X25519\n"),
    ];
    for (name, content) in files {
        fixture.file(name, content);
    }
    let before: Vec<_> = files
        .iter()
        .map(|(name, _)| {
            let metadata = fs::metadata(fixture.path(name)).expect("metadata");
            (metadata.modified().expect("mtime"), metadata.len())
        })
        .collect();
    let output = fixture.scan(&["."]);
    assert_eq!(output.status.code(), Some(0));
    for ((name, content), (mtime, len)) in files.iter().zip(before) {
        let metadata = fs::metadata(fixture.path(name)).expect("metadata");
        assert_eq!(
            fs::read(fixture.path(name)).expect("read"),
            *content,
            "{name}"
        );
        assert_eq!(metadata.modified().expect("mtime"), mtime, "{name}");
        assert_eq!(metadata.len(), len, "{name}");
    }
    let mut names: Vec<_> = fs::read_dir(&fixture.root)
        .expect("read fixture")
        .map(|entry| entry.expect("entry").file_name())
        .collect();
    names.sort();
    assert_eq!(names, ["a.rs", "notes.txt", "sub"]);
}

#[test]
fn output_contains_no_snippets() {
    let fixture = Fixture::new("canary");
    fixture.file("leak.rs", b"RSA secret=HPQ_CANARY_7f3a\n");
    let output = fixture.scan(&["."]);
    assert_eq!(output.status.code(), Some(0));
    let all = format!("{}{}", stdout(&output), stderr(&output));
    assert!(!all.contains("HPQ_CANARY"), "{all}");
    assert!(!all.contains("secret"), "{all}");
    assert!(all.contains(&finding_line("RSA", "quantum-vulnerable", "leak.rs:1")));
}

fn nested(depth: usize) -> PathBuf {
    (0..depth).map(|_| "d").collect()
}

#[test]
fn depth_64_is_complete_and_65_is_incomplete() {
    let fixture = Fixture::new("depth64");
    fixture.file(nested(64).join("f.rs"), b"RSA\n");
    let location = format!("{}f.rs:1", "d/".repeat(64));
    let expected = report_head("Status: COMPLETE\n", 1, NO_SKIPS, 0, 1)
        + "Findings by quantum class:\n  quantum-vulnerable   1\n  quantum-margin       0\n  post-quantum-design  0\n\n"
        + "Findings:\n  ALGORITHM    QUANTUM              EVIDENCE       LOCATION\n"
        + &finding_line("RSA", "quantum-vulnerable", &location)
        + LIMITATIONS;
    assert_complete(&fixture.scan(&["."]), &expected);

    let fixture = Fixture::new("depth65");
    fixture.file(nested(65).join("f.rs"), b"RSA\n");
    let expected = report_head(
        "Status: INCOMPLETE\nLimit reached: maximum directory depth (64)\n",
        0,
        NO_SKIPS,
        0,
        0,
    ) + NO_FINDINGS
        + LIMITATIONS;
    assert_incomplete(&fixture.scan(&["."]), &expected);
}

#[test]
fn unreadable_subdirectory_and_file_make_scan_incomplete() {
    let fixture = Fixture::new("unreadable");
    if fixture.permissions_bypassed() {
        return;
    }
    fixture.file("a.rs", b"RSA\n");
    fixture.file("lock\x1bed/x.rs", b"RSA\n");
    fixture.file("secret.rs", b"ECDH\n");
    fixture.chmod("lock\x1bed", 0o000);
    fixture.chmod("secret.rs", 0o000);
    let expected = report_head("Status: INCOMPLETE\n", 1, NO_SKIPS, 2, 1)
        + "Findings by quantum class:\n  quantum-vulnerable   1\n  quantum-margin       0\n  post-quantum-design  0\n\n"
        + "Findings:\n  ALGORITHM    QUANTUM              EVIDENCE       LOCATION\n"
        + &finding_line("RSA", "quantum-vulnerable", "a.rs:1")
        + "\nErrors:\n  lock\\u{1b}ed: permission denied\n  secret.rs: permission denied\n"
        + LIMITATIONS;
    assert_incomplete(&fixture.scan(&["."]), &expected);
}

#[test]
fn unreadable_root_exit_1() {
    let fixture = Fixture::new("unreadableroot");
    if fixture.permissions_bypassed() {
        return;
    }
    fixture.file("locked/inner/a.rs", b"RSA\n");
    fixture.chmod("locked", 0o000);
    assert_error(
        &fixture.scan(&["locked"]),
        "error: cannot read directory 'locked': permission denied\n",
        1,
    );
    assert_error(
        &fixture.scan(&["locked/inner"]),
        "error: cannot access 'locked/inner': permission denied\n",
        1,
    );
}

#[test]
fn missing_directory_argument() {
    let fixture = Fixture::new("argmissing");
    assert_scan_usage_error(
        &fixture.scan::<&str>(&[]),
        "error: missing directory argument",
    );
}

#[test]
fn scan_help_prints_help_exit_0() {
    let fixture = Fixture::new("arghelp");
    assert_complete(&fixture.scan(&["--help"]), SCAN_HELP);
}

#[test]
fn scan_help_with_extra_argument_rejected() {
    let fixture = Fixture::new("arghelpextra");
    assert_scan_usage_error(
        &fixture.scan(&["--help", "."]),
        "error: unexpected argument '.'",
    );
    assert_scan_usage_error(
        &fixture.scan(&["--help", "--help"]),
        "error: unexpected argument '--help'",
    );
    assert_scan_usage_error(
        &fixture.scan(&[OsStr::new("--help"), OsStr::from_bytes(b"\xff\x1b")]),
        "error: unexpected argument '\\xff\\u{1b}'",
    );
}

#[test]
fn options_rejected() {
    let fixture = Fixture::new("argoptions");
    for option in ["-", "--", "-h", "--version", "--bogus", "-x"] {
        assert_scan_usage_error(
            &fixture.scan(&[option, "."]),
            &format!("error: unrecognized option '{option}'"),
        );
    }
    assert_scan_usage_error(
        &fixture.scan(&[OsStr::from_bytes(b"-\x1b[2J\xfe")]),
        "error: unrecognized option '-\\u{1b}[2J\\xfe'",
    );
}

#[test]
fn extra_directory_argument_rejected() {
    let fixture = Fixture::new("argextra");
    fixture.dir("a");
    fixture.dir("b");
    assert_scan_usage_error(&fixture.scan(&["a", "b"]), "error: unexpected argument 'b'");
    assert_scan_usage_error(
        &fixture.scan(&["a", "--help"]),
        "error: unexpected argument '--help'",
    );
    assert_scan_usage_error(
        &fixture.scan(&[OsStr::new("a"), OsStr::from_bytes(b"tab\there")]),
        "error: unexpected argument 'tab\\u{9}here'",
    );
}

#[test]
fn nonexistent_and_empty_directory_argument() {
    let fixture = Fixture::new("rootmissing");
    fixture.file("file.rs", b"RSA\n");
    assert_error(
        &fixture.scan(&["missing"]),
        "error: directory not found 'missing'\n",
        2,
    );
    assert_error(&fixture.scan(&[""]), "error: directory not found ''\n", 2);
    assert_error(
        &fixture.scan(&["file.rs/x"]),
        "error: directory not found 'file.rs/x'\n",
        2,
    );
    // The missing parent fails the lookup (ENOENT) before the non-UTF-8
    // component reaches the filesystem, whatever the filesystem.
    assert_error(
        &fixture.scan(&[OsStr::from_bytes(b"missing/\xffdir")]),
        "error: directory not found 'missing/\\xffdir'\n",
        2,
    );
    assert_error(
        &fixture.scan(&[OsStr::from_bytes(b"a\x1b]0;x\x07 b\\")]),
        "error: directory not found 'a\\u{1b}]0;x\\u{7} b\\\\'\n",
        2,
    );
}

#[test]
fn regular_file_and_special_file_roots_rejected() {
    let fixture = Fixture::short("rootfile");
    fixture.file("file.rs", b"RSA\n");
    fixture.socket("sock");
    assert_error(
        &fixture.scan(&["file.rs"]),
        "error: not a directory 'file.rs'\n",
        2,
    );
    assert_error(
        &fixture.scan(&["sock"]),
        "error: not a directory 'sock'\n",
        2,
    );
}

#[test]
fn symbolic_link_roots_rejected() {
    let fixture = Fixture::new("rootlink");
    fixture.file("real/a.rs", b"RSA\n");
    fixture.symlink("real", "link");
    fixture.symlink("nowhere", "dangling");
    for arg in ["link", "link/", "link//", "./link/", "dangling"] {
        assert_error(
            &fixture.scan(&[arg]),
            &format!("error: symbolic link not followed '{arg}'\n"),
            2,
        );
    }
}

#[test]
fn stdout_write_failure_exits_1_without_panic() {
    let fixture = Fixture::new("devfull");
    fixture.file("a.rs", b"RSA\n");
    for args in [&["."][..], &["--help"][..]] {
        let dev_full = File::options()
            .write(true)
            .open("/dev/full")
            .expect("failed to open /dev/full");
        let output = Command::new(env!("CARGO_BIN_EXE_horizon-pq"))
            .arg("scan")
            .args(args)
            .current_dir(&fixture.root)
            .stdout(Stdio::from(dev_full))
            .stderr(Stdio::piped())
            .output()
            .expect("failed to execute horizon-pq");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(output.status.code(), Some(1), "args {args:?}");
        assert!(!stderr.contains("panicked"), "args {args:?}: {stderr}");
    }
}

#[test]
fn root_help_lists_scan_command() {
    let output = run(&["--help"]);
    let help = stdout(&output);
    assert!(help.contains(ROOT_USAGE), "{help}");
    assert!(
        help.contains("  scan       Find textual algorithm references in local source files\n"),
        "{help}"
    );
}

#[test]
fn root_usage_error_lists_scan_usage() {
    let output = run(&["--bogus"]);
    assert_error(
        &output,
        &format!("error: unrecognized argument '--bogus'\n{ROOT_USAGE}"),
        2,
    );
}
