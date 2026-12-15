use std::ffi::OsStr;
use std::fs::File;
use std::os::unix::ffi::OsStrExt;
use std::process::{Command, Output, Stdio};

const HELP: &str = "\
horizon-pq 0.3.0
Post-quantum security engineering toolkit (experimental, pre-alpha)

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

Commands:
  registry   Query the built-in cryptographic algorithm registry
  scan       Find textual algorithm references in local source files
  risk       Assess HNDL migration-planning indicators for a scenario
  migrate    Explain post-quantum migration guidance for algorithms
  policy     Evaluate algorithms against HORIZON-PQ experimental internal policies
  radar      Observe the TLS 1.3 key agreement negotiated with one endpoint
  lab        Compare TLS 1.3 key agreement experiments on local loopback
  kem        Run experimental ML-KEM key operations through OpenSSL
  sig        Run experimental ML-DSA signing and verification through OpenSSL
  secure     Encrypt and decrypt files with CMS AuthEnvelopedData and ML-KEM through OpenSSL
  proof      Create, sign and verify offline migration evidence bundles through OpenSSL
  ci         Gate a pipeline on policy outcomes through exit statuses
  quantum    Simulate small quantum circuits classically (experimental)
  entropy    Observe statistics of binary samples (experimental, no certification)
  resilience Check expected rejections of the cryptographic commands (experimental)

Options:
  --help     Print help and exit
  --version  Print version and exit
";

const USAGE: &str = "\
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

fn run<S: AsRef<OsStr>>(args: &[S]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_horizon-pq"))
        .args(args)
        .output()
        .expect("failed to execute horizon-pq")
}

fn assert_success(output: &Output, expected_stdout: &str) {
    assert_eq!(output.status.code(), Some(0), "exit code");
    assert_eq!(String::from_utf8_lossy(&output.stdout), expected_stdout);
    assert!(output.stderr.is_empty(), "stderr must be empty");
}

fn assert_usage_error(output: &Output, expected_first_line: &str) {
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(2), "exit code");
    assert!(output.stdout.is_empty(), "stdout must be empty");
    assert!(stderr.starts_with("error: "), "stderr: {stderr}");
    assert!(stderr.contains(USAGE), "stderr: {stderr}");
    assert!(!stderr.contains("panicked"), "stderr: {stderr}");
    assert_eq!(stderr, format!("{expected_first_line}\n{USAGE}"));
}

#[test]
fn no_args_prints_help_to_stdout_exit_0() {
    assert_success(&run::<&str>(&[]), HELP);
}

#[test]
fn help_flag_prints_help_exit_0() {
    assert_success(&run(&["--help"]), HELP);
}

#[test]
fn version_flag_prints_version_exit_0() {
    let output = run(&["--version"]);
    let expected = format!("{} {}\n", env!("CARGO_PKG_NAME"), env!("CARGO_PKG_VERSION"));
    assert_eq!(expected, "horizon-pq 0.3.0\n");
    assert_success(&output, &expected);
}

#[test]
fn unknown_argument_rejected_exit_2() {
    assert_usage_error(&run(&["--bogus"]), "error: unrecognized argument '--bogus'");
    assert_usage_error(&run(&["help"]), "error: unrecognized argument 'help'");
}

#[test]
fn short_flags_rejected_exit_2() {
    assert_usage_error(&run(&["-h"]), "error: unrecognized argument '-h'");
    assert_usage_error(&run(&["-V"]), "error: unrecognized argument '-V'");
}

#[test]
fn extra_argument_after_valid_flag_rejected_exit_2() {
    assert_usage_error(
        &run(&["--help", "extra"]),
        "error: unexpected argument 'extra'",
    );
    assert_usage_error(
        &run(&["--version", "extra", "more"]),
        "error: unexpected argument 'extra'",
    );
    assert_usage_error(
        &run(&["--bogus", "--help"]),
        "error: unrecognized argument '--bogus'",
    );
}

#[test]
fn repeated_and_combined_flags_rejected_exit_2() {
    assert_usage_error(
        &run(&["--help", "--help"]),
        "error: unexpected argument '--help'",
    );
    assert_usage_error(
        &run(&["--version", "--help"]),
        "error: unexpected argument '--help'",
    );
    assert_usage_error(
        &run(&["--help", "--version"]),
        "error: unexpected argument '--version'",
    );
}

#[test]
fn empty_and_double_dash_rejected_exit_2() {
    assert_usage_error(&run(&[""]), "error: unrecognized argument ''");
    assert_usage_error(&run(&["--"]), "error: unrecognized argument '--'");
}

#[test]
fn non_utf8_argument_rejected_without_panic() {
    let invalid = OsStr::from_bytes(b"\xff");
    assert_usage_error(&run(&[invalid]), "error: unrecognized argument '\\xff'");
    assert_usage_error(
        &run(&[OsStr::new("--help"), invalid]),
        "error: unexpected argument '\\xff'",
    );
}

#[test]
fn stdout_write_failure_exits_1_without_panic() {
    for args in [&[][..], &["--help"][..], &["--version"][..]] {
        let dev_full = File::options()
            .write(true)
            .open("/dev/full")
            .expect("failed to open /dev/full");
        let output = Command::new(env!("CARGO_BIN_EXE_horizon-pq"))
            .args(args)
            .stdout(Stdio::from(dev_full))
            .stderr(Stdio::piped())
            .output()
            .expect("failed to execute horizon-pq");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(output.status.code(), Some(1), "args {args:?}");
        assert!(!stderr.contains("panicked"), "args {args:?}: {stderr}");
    }
}

const REGISTRY_USAGE: &str = "\
Usage: horizon-pq registry list
       horizon-pq registry show <ALGORITHM>
       horizon-pq registry --help
";

const REGISTRY_HELP: &str = "\
Query the built-in cryptographic algorithm registry (informational only).

Usage: horizon-pq registry list
       horizon-pq registry show <ALGORITHM>
       horizon-pq registry --help

Commands:
  list              List all registry entries
  show <ALGORITHM>  Show metadata for one entry (ASCII case-insensitive)
";

const REGISTRY_LIST: &str = "\
IDENTIFIER   PURPOSES                                 QUANTUM
RSA          public-key-encryption, digital-signature quantum-vulnerable
ECDSA        digital-signature                        quantum-vulnerable
ECDH         key-agreement                            quantum-vulnerable
X25519       key-agreement                            quantum-vulnerable
Ed25519      digital-signature                        quantum-vulnerable
AES-128      symmetric-block-encryption               quantum-margin
AES-256      symmetric-block-encryption               quantum-margin
SHA-256      hashing                                  quantum-margin
SHA-512      hashing                                  quantum-margin
ML-KEM-512   key-encapsulation                        post-quantum-design
ML-KEM-768   key-encapsulation                        post-quantum-design
ML-KEM-1024  key-encapsulation                        post-quantum-design
ML-DSA-44    digital-signature                        post-quantum-design
ML-DSA-65    digital-signature                        post-quantum-design
ML-DSA-87    digital-signature                        post-quantum-design
SLH-DSA      digital-signature                        post-quantum-design
";

const SHOW_ML_KEM_768: &str = "\
Identifier:       ML-KEM-768
Name:             Module-Lattice-Based Key-Encapsulation Mechanism, ML-KEM-768 parameter set
Family:           Module lattice (Module Learning With Errors)
Purposes:         key-encapsulation
Standardization:  Published NIST FIPS
Quantum:          post-quantum-design (designed for post-quantum resistance)
PQC category:     3
References:       FIPS 203 <https://csrc.nist.gov/pubs/fips/203/final>
Notes:            Key-encapsulation mechanism, not a general-purpose encryption algorithm. FIPS 203 claims security category 3.

Informational only. Standardization is not implementation validation or certification.
";

const SHOW_RSA: &str = "\
Identifier:       RSA
Name:             RSA
Family:           Integer factorization
Purposes:         public-key-encryption, digital-signature
Standardization:  Published NIST FIPS
Quantum:          quantum-vulnerable (vulnerable to known quantum algorithms on a sufficiently capable fault-tolerant quantum computer)
PQC category:     not-applicable
References:       FIPS 186-5 <https://csrc.nist.gov/pubs/fips/186-5/final>
                  RFC 8017 <https://www.rfc-editor.org/rfc/rfc8017>
Notes:            Family-level entry. Security depends on the modulus size and scheme; no universal security strength or parameter size is assigned. Signatures are specified in FIPS 186-5 and RSAES-OAEP encryption in RFC 8017.

Informational only. Standardization is not implementation validation or certification.
";

const SHOW_ML_DSA_44: &str = "\
Identifier:       ML-DSA-44
Name:             Module-Lattice-Based Digital Signature Algorithm, ML-DSA-44 parameter set
Family:           Module lattice (MLWE and SelfTargetMSIS)
Purposes:         digital-signature
Standardization:  Published NIST FIPS
Quantum:          post-quantum-design (designed for post-quantum resistance)
PQC category:     2
References:       FIPS 204 <https://csrc.nist.gov/pubs/fips/204/final>
Notes:            Digital signature algorithm, not an encryption algorithm. FIPS 204 claims security category 2, reduced to category 1 if key generation uses an approved RBG with at least 128 but less than 192 bits of security strength (FIPS 204, Section 3.6.1).

Informational only. Standardization is not implementation validation or certification.
";

fn assert_error(output: &Output, expected_stderr: &str) {
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(2), "exit code");
    assert!(output.stdout.is_empty(), "stdout must be empty");
    assert!(!stderr.contains("panicked"), "stderr: {stderr}");
    assert_eq!(stderr, expected_stderr);
}

fn assert_registry_usage_error(output: &Output, expected_first_line: &str) {
    assert_error(output, &format!("{expected_first_line}\n{REGISTRY_USAGE}"));
}

fn unknown_algorithm(rendered: &str) -> String {
    format!(
        "error: unknown algorithm '{rendered}'\n\
         Run 'horizon-pq registry list' to see supported identifiers.\n"
    )
}

#[test]
fn registry_help_prints_registry_help_exit_0() {
    assert_success(&run(&["registry", "--help"]), REGISTRY_HELP);
}

#[test]
fn registry_list_prints_exact_table_exit_0() {
    assert_success(&run(&["registry", "list"]), REGISTRY_LIST);
}

#[test]
fn registry_show_ml_kem_768_exact_output() {
    assert_success(&run(&["registry", "show", "ML-KEM-768"]), SHOW_ML_KEM_768);
}

#[test]
fn registry_show_rsa_exact_output() {
    assert_success(&run(&["registry", "show", "RSA"]), SHOW_RSA);
}

#[test]
fn registry_show_ml_dsa_44_exact_output() {
    assert_success(&run(&["registry", "show", "ML-DSA-44"]), SHOW_ML_DSA_44);
}

#[test]
fn registry_show_every_identifier_exit_0() {
    for id in [
        "RSA",
        "ECDSA",
        "ECDH",
        "X25519",
        "Ed25519",
        "AES-128",
        "AES-256",
        "SHA-256",
        "SHA-512",
        "ML-KEM-512",
        "ML-KEM-768",
        "ML-KEM-1024",
        "ML-DSA-44",
        "ML-DSA-65",
        "ML-DSA-87",
        "SLH-DSA",
    ] {
        let output = run(&["registry", "show", id]);
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert_eq!(output.status.code(), Some(0), "{id}");
        assert!(output.stderr.is_empty(), "{id}: stderr must be empty");
        assert_eq!(
            stdout.lines().next(),
            Some(format!("Identifier:       {id}").as_str())
        );
    }
}

#[test]
fn registry_show_is_ascii_case_insensitive() {
    assert_success(&run(&["registry", "show", "ml-kem-768"]), SHOW_ML_KEM_768);
    assert_success(&run(&["registry", "show", "Ml-KeM-768"]), SHOW_ML_KEM_768);
    assert_success(&run(&["registry", "show", "rsa"]), SHOW_RSA);
    assert_success(&run(&["registry", "show", "ml-dsa-44"]), SHOW_ML_DSA_44);
}

#[test]
fn registry_show_unknown_identifier_exit_2() {
    for id in ["ML-KEM", "mlkem768", "ML-KEM-768 ", "SHA-1", ""] {
        assert_error(&run(&["registry", "show", id]), &unknown_algorithm(id));
    }
    // Non-ASCII is escaped since HPQ-S03 (was echoed verbatim).
    assert_error(
        &run(&["registry", "show", "\u{FF2D}L-KEM-768"]),
        &unknown_algorithm("\\u{ff2d}L-KEM-768"),
    );
}

#[test]
fn bare_registry_prints_usage_to_stderr_exit_2() {
    assert_registry_usage_error(&run(&["registry"]), "error: missing registry command");
}

#[test]
fn registry_unrecognized_command_exit_2() {
    for command in ["LIST", "-h", "help", "Show", ""] {
        assert_registry_usage_error(
            &run(&["registry", command]),
            &format!("error: unrecognized registry command '{command}'"),
        );
    }
}

#[test]
fn registry_show_missing_identifier_exit_2() {
    assert_registry_usage_error(
        &run(&["registry", "show"]),
        "error: missing algorithm identifier",
    );
}

#[test]
fn registry_extra_arguments_exit_2() {
    for (args, extra) in [
        (&["registry", "list", "extra"][..], "extra"),
        (&["registry", "list", "RSA", "more"][..], "RSA"),
        (&["registry", "--help", "list"][..], "list"),
        (&["registry", "show", "RSA", "extra"][..], "extra"),
        (&["registry", "show", "NOPE", "extra"][..], "extra"),
    ] {
        assert_registry_usage_error(&run(args), &format!("error: unexpected argument '{extra}'"));
    }
}

#[test]
fn registry_non_utf8_arguments_rejected_without_panic() {
    let invalid = OsStr::from_bytes(b"\xff");
    let registry = OsStr::new("registry");
    assert_registry_usage_error(
        &run(&[registry, invalid]),
        "error: unrecognized registry command '\\xff'",
    );
    assert_error(
        &run(&[registry, OsStr::new("show"), invalid]),
        &unknown_algorithm("\\xff"),
    );
    assert_error(
        &run(&[
            registry,
            OsStr::new("show"),
            OsStr::from_bytes(b"ML-KEM-768\xff"),
        ]),
        &unknown_algorithm("ML-KEM-768\\xff"),
    );
    assert_registry_usage_error(
        &run(&[registry, OsStr::new("list"), invalid]),
        "error: unexpected argument '\\xff'",
    );
}

#[test]
fn registry_stdout_write_failure_exits_1_without_panic() {
    for args in [
        &["registry", "list"][..],
        &["registry", "show", "RSA"][..],
        &["registry", "--help"][..],
    ] {
        let dev_full = File::options()
            .write(true)
            .open("/dev/full")
            .expect("failed to open /dev/full");
        let output = Command::new(env!("CARGO_BIN_EXE_horizon-pq"))
            .args(args)
            .stdout(Stdio::from(dev_full))
            .stderr(Stdio::piped())
            .output()
            .expect("failed to execute horizon-pq");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(output.status.code(), Some(1), "args {args:?}");
        assert!(!stderr.contains("panicked"), "args {args:?}: {stderr}");
    }
}

/// Hostile argument bytes and their escaped rendering (HPQ-S03 §7).
const HOSTILE: [(&[u8], &str); 6] = [
    (b"a\x1b[2Jb", "a\\u{1b}[2Jb"),
    (b"a\rb", "a\\u{d}b"),
    ("a\u{202E}b".as_bytes(), "a\\u{202e}b"),
    (b"a\\b", "a\\\\b"),
    (b"a\xffb", "a\\xffb"),
    (b"\xc3", "\\xc3"),
];

#[test]
fn root_diagnostics_escape_hostile_arguments() {
    for (raw, shown) in HOSTILE {
        let arg = OsStr::from_bytes(raw);
        assert_usage_error(
            &run(&[arg]),
            &format!("error: unrecognized argument '{shown}'"),
        );
        assert_usage_error(
            &run(&[OsStr::new("--version"), arg]),
            &format!("error: unexpected argument '{shown}'"),
        );
    }
}

#[test]
fn registry_diagnostics_escape_hostile_arguments() {
    let registry = OsStr::new("registry");
    for (raw, shown) in HOSTILE {
        let arg = OsStr::from_bytes(raw);
        assert_registry_usage_error(
            &run(&[registry, arg]),
            &format!("error: unrecognized registry command '{shown}'"),
        );
        assert_registry_usage_error(
            &run(&[registry, OsStr::new("list"), arg]),
            &format!("error: unexpected argument '{shown}'"),
        );
        assert_registry_usage_error(
            &run(&[registry, OsStr::new("show"), OsStr::new("RSA"), arg]),
            &format!("error: unexpected argument '{shown}'"),
        );
        assert_error(
            &run(&[registry, OsStr::new("show"), arg]),
            &unknown_algorithm(shown),
        );
    }
}

#[test]
fn printable_ascii_diagnostics_are_unchanged() {
    assert_usage_error(
        &run(&["a b~!'\""]),
        "error: unrecognized argument 'a b~!'\"'",
    );
    assert_error(
        &run(&["registry", "show", "ML KEM"]),
        &unknown_algorithm("ML KEM"),
    );
}
