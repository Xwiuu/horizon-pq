mod ci;
mod discovery;
mod entropy;
mod kem;
mod lab;
mod migration;
mod policy;
mod proof;
mod quantum;
mod radar;
mod registry;
mod resilience;
mod risk;
mod secure;
mod signature;

use std::env;
use std::ffi::{OsStr, OsString};
use std::fmt::Write as _;
use std::fs;
use std::io::{self, ErrorKind, Write};
use std::ops::RangeInclusive;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use discovery::{LimitKind, Limits, Reason, Report};
use registry::{Algorithm, QuantumClass};
use risk::{Exposure, Scenario};

macro_rules! name {
    () => {
        env!("CARGO_PKG_NAME")
    };
}

macro_rules! version {
    () => {
        concat!(name!(), " ", env!("CARGO_PKG_VERSION"), "\n")
    };
}

macro_rules! root_usage {
    () => {
        concat!(
            "Usage: ",
            name!(),
            " [--help | --version]\n",
            "       ",
            name!(),
            " registry <COMMAND>\n",
            "       ",
            name!(),
            " scan <DIRECTORY>\n",
            "       ",
            name!(),
            " risk <COMMAND>\n",
            "       ",
            name!(),
            " migrate <COMMAND>\n",
            "       ",
            name!(),
            " policy <COMMAND>\n",
            "       ",
            name!(),
            " radar <COMMAND>\n",
            "       ",
            name!(),
            " lab <COMMAND>\n",
            "       ",
            name!(),
            " kem --help\n",
            "       ",
            name!(),
            " kem keygen <ALGORITHM> --out-dir <DIRECTORY>\n",
            "       ",
            name!(),
            " kem encaps --public-key <FILE> --out-dir <DIRECTORY>\n",
            "       ",
            name!(),
            " kem decaps --private-key <FILE> --ciphertext <FILE> --out-dir <DIRECTORY>\n",
            "       ",
            name!(),
            " sig --help\n",
            "       ",
            name!(),
            " sig keygen <ALGORITHM> --out-dir <DIRECTORY>\n",
            "       ",
            name!(),
            " sig sign --private-key <FILE> --input <FILE> --out-dir <DIRECTORY>\n",
            "       ",
            name!(),
            " sig verify --public-key <FILE> --input <FILE> --signature <FILE>\n",
            "       ",
            name!(),
            " secure --help\n",
            "       ",
            name!(),
            " secure encrypt --recipient <CERTIFICATE> --input <FILE> --out-dir <DIRECTORY>\n",
            "       ",
            name!(),
            " secure decrypt --recipient <CERTIFICATE> --private-key <FILE> --input <FILE> --out-dir <DIRECTORY>\n",
            "       ",
            name!(),
            " proof --help\n",
            "       ",
            name!(),
            " proof create <DIRECTORY> --policy <PROFILE> --usage <USAGE> --out-dir <DIRECTORY> [--confidentiality-years <N> --migration-years <N> --horizon-years <N> --exposure <EXPOSURE>]\n",
            "       ",
            name!(),
            " proof sign <BUNDLE> --private-key <FILE> --out-dir <DIRECTORY>\n",
            "       ",
            name!(),
            " proof verify <BUNDLE> --public-key <FILE>\n",
            "       ",
            name!(),
            " ci --help\n",
            "       ",
            name!(),
            " ci gate <DIRECTORY> --policy <PROFILE> --usage <USAGE> --mode <MODE> [--fail-on <OUTCOME>]...\n",
            "       ",
            name!(),
            " quantum <COMMAND>\n",
            "       ",
            name!(),
            " entropy <COMMAND>\n",
            "       ",
            name!(),
            " resilience <COMMAND>\n",
        )
    };
}

macro_rules! policy_usage {
    () => {
        concat!(
            "Usage: ",
            name!(),
            " policy list\n",
            "       ",
            name!(),
            " policy show <PROFILE>\n",
            "       ",
            name!(),
            " policy check <PROFILE> <ALGORITHM> --usage <USAGE>\n",
            "       ",
            name!(),
            " policy scan <PROFILE> <DIRECTORY> [--usage <USAGE>]\n",
            "       ",
            name!(),
            " policy --help\n",
        )
    };
}

macro_rules! ci_usage {
    () => {
        concat!(
            "Usage: ",
            name!(),
            " ci --help\n",
            "       ",
            name!(),
            " ci gate <DIRECTORY> --policy <PROFILE> --usage <USAGE> --mode <MODE> [--fail-on <OUTCOME>]...\n",
        )
    };
}

macro_rules! radar_usage {
    () => {
        concat!(
            "Usage: ",
            name!(),
            " radar probe <HOST> --port <PORT> [--ca-file <FILE>]\n",
            "       ",
            name!(),
            " radar --help\n",
        )
    };
}

macro_rules! lab_usage {
    () => {
        concat!(
            "Usage: ",
            name!(),
            " lab compare --scenario <SCENARIO> --runs <COUNT>\n",
            "       ",
            name!(),
            " lab --help\n",
        )
    };
}

macro_rules! quantum_usage {
    () => {
        concat!(
            "Usage: ",
            name!(),
            " quantum --help\n",
            "       ",
            name!(),
            " quantum simulate --qubits N [--gate SPEC]...\n",
            "       ",
            name!(),
            " quantum bell\n",
        )
    };
}

macro_rules! entropy_usage {
    () => {
        concat!(
            "Usage: ",
            name!(),
            " entropy --help\n",
            "       ",
            name!(),
            " entropy sample --bytes N\n",
            "       ",
            name!(),
            " entropy analyze FILE\n",
            "       ",
            name!(),
            " entropy compare --bytes N\n",
        )
    };
}

macro_rules! resilience_usage {
    () => {
        concat!(
            "Usage: ",
            name!(),
            " resilience --help\n",
            "       ",
            name!(),
            " resilience run --suite SUITE\n",
        )
    };
}

macro_rules! scan_usage {
    () => {
        concat!(
            "Usage: ",
            name!(),
            " scan <DIRECTORY>\n",
            "       ",
            name!(),
            " scan --help\n",
        )
    };
}

macro_rules! risk_usage {
    () => {
        concat!(
            "Usage: ",
            name!(),
            " risk assess <ALGORITHM> <SCENARIO>\n",
            "       ",
            name!(),
            " risk scan <DIRECTORY> <SCENARIO>\n",
            "       ",
            name!(),
            " risk --help\n",
        )
    };
}

macro_rules! migrate_usage {
    () => {
        concat!(
            "Usage: ",
            name!(),
            " migrate assess <ALGORITHM> --usage <USAGE> [HNDL]\n",
            "       ",
            name!(),
            " migrate analyze <DIRECTORY> [--usage <USAGE>] [HNDL]\n",
            "       ",
            name!(),
            " migrate --help\n",
        )
    };
}

macro_rules! kem_usage {
    () => {
        concat!(
            "Usage: ",
            name!(),
            " kem --help\n",
            "       ",
            name!(),
            " kem keygen <ALGORITHM> --out-dir <DIRECTORY>\n",
            "       ",
            name!(),
            " kem encaps --public-key <FILE> --out-dir <DIRECTORY>\n",
            "       ",
            name!(),
            " kem decaps --private-key <FILE> --ciphertext <FILE> --out-dir <DIRECTORY>\n",
        )
    };
}

macro_rules! sig_usage {
    () => {
        concat!(
            "Usage: ",
            name!(),
            " sig --help\n",
            "       ",
            name!(),
            " sig keygen <ALGORITHM> --out-dir <DIRECTORY>\n",
            "       ",
            name!(),
            " sig sign --private-key <FILE> --input <FILE> --out-dir <DIRECTORY>\n",
            "       ",
            name!(),
            " sig verify --public-key <FILE> --input <FILE> --signature <FILE>\n",
        )
    };
}

macro_rules! secure_usage {
    () => {
        concat!(
            "Usage: ",
            name!(),
            " secure --help\n",
            "       ",
            name!(),
            " secure encrypt --recipient <CERTIFICATE> --input <FILE> --out-dir <DIRECTORY>\n",
            "       ",
            name!(),
            " secure decrypt --recipient <CERTIFICATE> --private-key <FILE> --input <FILE> --out-dir <DIRECTORY>\n",
        )
    };
}

macro_rules! proof_usage {
    () => {
        concat!(
            "Usage: ",
            name!(),
            " proof --help\n",
            "       ",
            name!(),
            " proof create <DIRECTORY> --policy <PROFILE> --usage <USAGE> --out-dir <DIRECTORY> [--confidentiality-years <N> --migration-years <N> --horizon-years <N> --exposure <EXPOSURE>]\n",
            "       ",
            name!(),
            " proof sign <BUNDLE> --private-key <FILE> --out-dir <DIRECTORY>\n",
            "       ",
            name!(),
            " proof verify <BUNDLE> --public-key <FILE>\n",
        )
    };
}

macro_rules! registry_usage {
    () => {
        concat!(
            "Usage: ",
            name!(),
            " registry list\n",
            "       ",
            name!(),
            " registry show <ALGORITHM>\n",
            "       ",
            name!(),
            " registry --help\n",
        )
    };
}

const VERSION: &str = version!();
const ROOT_USAGE: &str = root_usage!();
const HELP: &str = concat!(
    version!(),
    env!("CARGO_PKG_DESCRIPTION"),
    "\n\n",
    root_usage!(),
    "\n",
    "Commands:\n",
    "  registry   Query the built-in cryptographic algorithm registry\n",
    "  scan       Find textual algorithm references in local source files\n",
    "  risk       Assess HNDL migration-planning indicators for a scenario\n",
    "  migrate    Explain post-quantum migration guidance for algorithms\n",
    "  policy     Evaluate algorithms against HORIZON-PQ experimental internal policies\n",
    "  radar      Observe the TLS 1.3 key agreement negotiated with one endpoint\n",
    "  lab        Compare TLS 1.3 key agreement experiments on local loopback\n",
    "  kem        Run experimental ML-KEM key operations through OpenSSL\n",
    "  sig        Run experimental ML-DSA signing and verification through OpenSSL\n",
    "  secure     Encrypt and decrypt files with CMS AuthEnvelopedData and ML-KEM through OpenSSL\n",
    "  proof      Create, sign and verify offline migration evidence bundles through OpenSSL\n",
    "  ci         Gate a pipeline on policy outcomes through exit statuses\n",
    "  quantum    Simulate small quantum circuits classically (experimental)\n",
    "  entropy    Observe statistics of binary samples (experimental, no certification)\n",
    "  resilience Check expected rejections of the cryptographic commands (experimental)\n",
    "\n",
    "Options:\n",
    "  --help     Print help and exit\n",
    "  --version  Print version and exit\n",
);
const CI_USAGE: &str = ci_usage!();
const CI_HELP: &str = concat!(
    "Gate a pipeline on HORIZON-PQ experimental internal policy outcomes for the\n",
    "textual findings of one directory scan. Offline and read-only. The command\n",
    "only sets an exit status for the invoking pipeline; a blocking result is not\n",
    "a confirmed vulnerability, and a passing one is not a security approval.\n",
    "\n",
    ci_usage!(),
    "\n",
    "PROFILE: compatibility | pq-transition | pq-preferred\n",
    "USAGE: signature | key-establishment | encryption | hashing | unknown\n",
    "MODE: report (never blocks; --fail-on is rejected)\n",
    "      enforce (requires at least one --fail-on)\n",
    "OUTCOME: DENIED | RESTRICTED | CONTEXT_REQUIRED | INCOMPATIBLE_USAGE\n",
    "\n",
    "Exit status:\n",
    "  0  Complete evaluation: nothing blocked, or report mode\n",
    "  1  Directory scan incomplete, directory unreadable, or output write failure\n",
    "  2  Usage error, unknown profile, invalid value, invalid DIRECTORY\n",
    "  3  Enforce mode: at least one finding has a --fail-on outcome\n",
    "Details: docs/DEVSECOPS.md\n",
);
const PROOF_USAGE: &str = proof_usage!();
const PROOF_HELP: &str = concat!(
    "Create, sign and verify offline migration evidence bundles: the discovery,\n",
    "migration and policy reports generated from one scan, a strict manifest that\n",
    "binds them by SHA-256, and an ML-DSA signature over the exact manifest bytes.\n",
    "SHA-256 and ML-DSA are provided by the OpenSSL provider found on PATH\n",
    "(OpenSSL 3.5.0 or later); HORIZON-PQ implements no cryptography. Experimental:\n",
    "not a security certificate, compliance evidence or proof of migration.\n",
    "\n",
    proof_usage!(),
    "\n",
    "Arguments:\n",
    "  DIRECTORY              Source directory scanned once (existing scan limits)\n",
    "  --policy <PROFILE>     compatibility | pq-transition | pq-preferred\n",
    "  --usage <USAGE>        signature | key-establishment | encryption | hashing |\n",
    "                         unknown (one declared usage shared by every finding)\n",
    "  HNDL options           All four or none, as for 'migrate analyze'\n",
    "  --out-dir <DIRECTORY>  New directory to create with mode 0700; it must not\n",
    "                         exist and its parent must exist (for sign, not inside\n",
    "                         BUNDLE)\n",
    "  BUNDLE                 Directory holding exactly the bundle files\n",
    "  --private-key <FILE>   ML-DSA private key, unencrypted PKCS#8 PEM\n",
    "  --public-key <FILE>    ML-DSA public key, PEM SubjectPublicKeyInfo\n",
    "\n",
    "Bundle files, mode 0600: discovery.txt, migration.txt, policy.txt, manifest.txt\n",
    "(create) and manifest.sig (sign). An incomplete scan creates no bundle.\n",
    "\n",
    "A successful verification establishes only that the three reports match the\n",
    "manifest digests and that the exact manifest bytes carry a valid ML-DSA\n",
    "signature for the supplied public key:\n",
    "  Signer identity: NOT ESTABLISHED\n",
    "  Source tree state: NOT REVERIFIED\n",
    "  Migration completeness: NOT PROVEN\n",
    "\n",
    "Exit status:\n",
    "  0  Bundle created or signed, or every verification check succeeded\n",
    "  1  Provider missing or unsupported, provider failure, timeout, output limit,\n",
    "     incomplete scan, filesystem failure, invalid bundle or failed verification\n",
    "  2  Usage error, unknown profile, invalid DIRECTORY\n",
);
const QUANTUM_USAGE: &str = quantum_usage!();
const QUANTUM_HELP: &str = concat!(
    "Simulate a small quantum circuit on a classical computer by updating its state\n",
    "vector. Experimental research tool: not quantum hardware, not a source of\n",
    "randomness and unrelated to the cryptographic commands. Offline; reads and\n",
    "writes no files.\n",
    "\n",
    quantum_usage!(),
    "\n",
    "Arguments:\n",
    "  --qubits N   Number of qubits, 1 to 20 (required, once); all start in |0>\n",
    "  --gate SPEC  One gate, applied in argument order; at most 100\n",
    "\n",
    "SPEC: <name>:<q> with name one of I, X, Y, Z, H, S, T\n",
    "      CNOT:<control>:<target> (control and target differ)\n",
    "Qubit indices start at 0; qubit 0 is the rightmost bit of a basis label.\n",
    "bell is the circuit --qubits 2 --gate H:0 --gate CNOT:0:1.\n",
    "The report lists at most 32 basis states with their complex amplitudes and\n",
    "probabilities, not measurements.\n",
    "\n",
    "Exit status:\n",
    "  0  Simulation completed\n",
    "  1  Allocation, numerical or output write failure\n",
    "  2  Usage error\n",
    "Details: docs/QUANTUM.md\n",
);
const ENTROPY_USAGE: &str = entropy_usage!();
const ENTROPY_HELP: &str = concat!(
    "Describe the byte and bit statistics of a binary sample. Experimental research\n",
    "tool: No randomness certification, no cryptographic entropy-source validation\n",
    "and no security verdict. Unrelated to the cryptographic commands. Offline; raw\n",
    "bytes are never printed and no file is written.\n",
    "\n",
    entropy_usage!(),
    "\n",
    "Commands:\n",
    "  sample    Bytes from /dev/urandom (operating-system CSPRNG output)\n",
    "  analyze   One regular file of 1 to 16777216 bytes, not a symbolic link\n",
    "  compare   Four synthetic patterns and one /dev/urandom sample of N bytes\n",
    "  N         Number of bytes, 1 to 16777216\n",
    "  FILE      An argument starting with '-' is an option; use ./-name\n",
    "\n",
    "Exit status:\n",
    "  0  Analysis completed (not a verdict about the sample)\n",
    "  1  Acquisition, read, numerical or output write failure\n",
    "  2  Usage error or unsuitable file\n",
    "Details: docs/ENTROPY.md\n",
);
const RESILIENCE_USAGE: &str = resilience_usage!();
const RESILIENCE_HELP: &str = concat!(
    "Run bounded local experiments that compare the expected with the observed\n",
    "behaviour of the cryptographic commands under controlled input changes, on\n",
    "throwaway synthetic data through the OpenSSL provider found on PATH (OpenSSL\n",
    "3.6.0 or later for the secure suite). Experimental: not cryptanalysis and not a\n",
    "security certification. Offline; takes no key, ciphertext or file of yours.\n",
    "\n",
    resilience_usage!(),
    "\n",
    "SUITE: kem        ML-KEM-768 decapsulation                  4 scenarios\n",
    "       signature  ML-DSA-65 verification                    5 scenarios\n",
    "       secure     CMS AuthEnvelopedData decryption          4 scenarios\n",
    "       proof      ML-DSA-65 signed evidence bundle          5 scenarios\n",
    "       all        the four suites in this order            18 scenarios\n",
    "\n",
    "Temporary files are created in one private directory under TMPDIR (absolute),\n",
    "which is removed afterwards; they are not securely erased.\n",
    "\n",
    "Exit status:\n",
    "  0  Every scenario completed with the expected observation\n",
    "  1  Provider, timeout, output limit, filesystem, cleanup or output failure,\n",
    "     incomplete experiment or failed control\n",
    "  2  Usage error or unknown suite\n",
    "  3  Completed with at least one unexpected observation\n",
    "Details: docs/RESILIENCE.md\n",
);
const REGISTRY_USAGE: &str = registry_usage!();
const REGISTRY_HELP: &str = concat!(
    "Query the built-in cryptographic algorithm registry (informational only).\n",
    "\n",
    registry_usage!(),
    "\n",
    "Commands:\n",
    "  list              List all registry entries\n",
    "  show <ALGORITHM>  Show metadata for one entry (ASCII case-insensitive)\n",
);
const SCAN_USAGE: &str = scan_usage!();
const SCAN_HELP: &str = concat!(
    "Find textual references to registry algorithms in local source files.\n",
    "Offline and read-only. A finding is textual evidence only, not proof of use.\n",
    "\n",
    scan_usage!(),
    "\n",
    "Exit status:\n",
    "  0  Scan complete (with or without findings)\n",
    "  1  Scan incomplete, directory unreadable, or output write failure\n",
    "  2  Usage error, or DIRECTORY missing, not a directory, or a symbolic link\n",
);
const EVIDENCE: &str = "textual-match";
const LIMITATIONS: &str = "\
Limitations:
  Findings are textual matches of registry identifiers in allowlisted
  source files. They do not prove that an algorithm is used, executed,
  correctly configured, exploitable or vulnerable. Quantum classes
  describe the algorithm, not the scanned application. Aliases, library
  APIs, other file types and excluded entries are not inspected.
  Details: docs/DISCOVERY.md
";
const RISK_USAGE: &str = risk_usage!();
const RISK_HELP: &str = concat!(
    "Assess harvest-now-decrypt-later (HNDL) migration-planning indicators for an\n",
    "operator-declared scenario. Offline and informational: not a prediction,\n",
    "risk score, exploitability finding or compliance judgment.\n",
    "\n",
    risk_usage!(),
    "\n",
    "SCENARIO (all required, each exactly once, whole years):\n",
    "  --confidentiality-years <0-100>  Remaining confidentiality lifetime (X)\n",
    "  --migration-years <0-100>        Estimated migration duration (Y)\n",
    "  --horizon-years <1-100>          Hypothetical quantum-threat horizon (Z)\n",
    "  --exposure <possible|not-identified|unknown>\n",
    "  --usage <confidentiality|signature|unknown>\n",
    "\n",
    "Exit status:\n",
    "  0  Assessment complete, whatever the outcome\n",
    "  1  Directory scan incomplete, directory unreadable, or output write failure\n",
    "  2  Usage error, invalid or missing option, unknown algorithm, invalid DIRECTORY\n",
);
/// Scenario options (X, Y, Z, exposure, usage), in the order missing ones
/// are reported.
const SCENARIO_OPTIONS: [&str; 5] = [
    "--confidentiality-years",
    "--migration-years",
    "--horizon-years",
    "--exposure",
    "--usage",
];
const RISK_WARNINGS: &str = "\
Warnings:
  One shared hypothetical scenario was applied to every finding; it is not
  verified per-file or per-data-flow context. Findings are textual matches
  only, not confirmed cryptographic use: each outcome holds only if the
  match reflects real use under the declared scenario.
";
const RISK_LIMITATIONS: &str = "\
Limitations:
  A planning indicator under the supplied assumptions, not a prediction of
  when a cryptographically relevant quantum computer will exist, a risk
  score, an exploitability finding or a compliance judgment. Algorithm
  properties only: protocols, implementations, key management and data
  flows are not assessed. HORIZON-PQ provides no production-qualified
  cryptographic protection.
  Details: docs/RISK.md
";
const MIGRATE_USAGE: &str = migrate_usage!();
const MIGRATE_HELP: &str = concat!(
    "Explain post-quantum migration guidance for registry algorithms, from an\n",
    "operator-declared usage or a static text scan. Offline and read-only:\n",
    "investigation guidance, not a migration plan, certification or security\n",
    "guarantee.\n",
    "\n",
    migrate_usage!(),
    "\n",
    "USAGE: signature | key-establishment | encryption | hashing | unknown\n",
    "  (required for assess; analyze defaults to unknown for every finding)\n",
    "\n",
    "HNDL (optional; all four or none, each once, whole years, as in `risk`):\n",
    "  --confidentiality-years <0-100>  Remaining confidentiality lifetime (X)\n",
    "  --migration-years <0-100>        Estimated migration duration (Y)\n",
    "  --horizon-years <1-100>          Hypothetical quantum-threat horizon (Z)\n",
    "  --exposure <possible|not-identified|unknown>\n",
    "\n",
    "Exit status:\n",
    "  0  Analysis complete, whatever the outcome\n",
    "  1  Directory scan incomplete, directory unreadable, or output write failure\n",
    "  2  Usage error, invalid, missing or duplicate option, incomplete HNDL\n",
    "     scenario, unknown algorithm, invalid DIRECTORY\n",
);
const MIGRATE_WARNINGS: &str = "\
Warnings:
  Findings are textual matches only, not confirmed cryptographic use. One
  shared usage (and HNDL scenario, if supplied) was applied to every finding;
  each outcome holds only if the match reflects real use in that context.
";
const MIGRATE_LIMITATIONS: &str = "\
Limitations:
  Investigation guidance only: not a migration plan, automated migration,
  certification, compliance judgment or security guarantee. Candidates are
  not drop-in replacements and need engineering review. Standardization of
  an algorithm does not validate any implementation. Declared usages and
  textual findings are not verified system-level evidence. HORIZON-PQ
  provides no production-qualified cryptographic protection.
  Details: docs/MIGRATION.md
";
const MIGRATE_ZERO_FINDINGS: &str = concat!(
    "  No registry identifier was found. This is not evidence that the directory is\n",
    "  migration-complete, quantum-safe or free of quantum-vulnerable cryptography.\n",
);
const RADAR_USAGE: &str = radar_usage!();
const RADAR_HELP: &str = concat!(
    "Observe the TLS 1.3 key agreement group negotiated with one explicit endpoint,\n",
    "using the local OpenSSL executable. Active network probe: one connection, no\n",
    "retries. Informational: not a vulnerability scan or a security verdict.\n",
    "\n",
    radar_usage!(),
    "\n",
    "Arguments:\n",
    "  <HOST>            DNS hostname or IPv4 address (no lists, ranges or wildcards)\n",
    "  --port <PORT>     TCP port from 1 to 65535 (required)\n",
    "  --ca-file <FILE>  Trust only the PEM CA certificates in FILE instead of the\n",
    "                    provider's default trust store\n",
    "\n",
    "Exit status:\n",
    "  0  Verified TLS 1.3 observation completed, whatever the group classification\n",
    "  1  Provider missing or unsupported, connection, handshake or verification\n",
    "     failure, timeout, output limit, incomplete provider evidence, or output\n",
    "     write failure\n",
    "  2  Usage error\n",
);
const LAB_USAGE: &str = lab_usage!();
const LAB_HELP: &str = concat!(
    "Compare TLS 1.3 handshakes using x25519 and X25519MLKEM768 in a local laboratory:\n",
    "an OpenSSL server and client on IPv4 loopback (127.0.0.1) with a relay between\n",
    "them that applies one fixed scenario. Experimental: results describe this host\n",
    "only, not network performance or production compatibility.\n",
    "\n",
    lab_usage!(),
    "\n",
    "Arguments:\n",
    "  --scenario <SCENARIO>  baseline     forward bytes unchanged\n",
    "                         latency      wait 50 ms before forwarding each relay read\n",
    "                         chunking     forward in writes of at most 32 bytes\n",
    "                         byte-budget  stop after 1024 bytes client to server\n",
    "                         disconnect   disconnect at the first server data\n",
    "  --runs <COUNT>         Attempts per group, an integer from 1 to 20\n",
    "\n",
    "Exit status:\n",
    "  0  Experiment completed; every attempt verified or ended by the injected condition\n",
    "  1  Provider missing or unsupported, laboratory failure, deadline exceeded,\n",
    "     unexpected attempt outcome, or output write failure\n",
    "  2  Usage error\n",
);
const KEM_USAGE: &str = kem_usage!();
const KEM_HELP: &str = concat!(
    "Generate ML-KEM keys, encapsulate to a public key and decapsulate a ciphertext\n",
    "through the OpenSSL provider found on PATH (OpenSSL 3.5.0 or later). HORIZON-PQ\n",
    "implements no cryptography. Experimental: not qualified for production\n",
    "cryptographic protection. Offline.\n",
    "\n",
    kem_usage!(),
    "\n",
    "Arguments:\n",
    "  ALGORITHM              ML-KEM-512, ML-KEM-768 or ML-KEM-1024 (case-insensitive)\n",
    "  --out-dir <DIRECTORY>  New directory to create with mode 0700; it must not\n",
    "                         exist and its parent must exist\n",
    "  --public-key <FILE>    ML-KEM public key, PEM SubjectPublicKeyInfo\n",
    "  --private-key <FILE>   ML-KEM private key, unencrypted PKCS#8 PEM\n",
    "  --ciphertext <FILE>    Raw ciphertext produced by encaps\n",
    "\n",
    "Output files, mode 0600:\n",
    "  keygen   private.pem, public.pem\n",
    "  encaps   ciphertext.bin, shared-secret.bin\n",
    "  decaps   shared-secret.bin\n",
    "\n",
    "Exit status:\n",
    "  0  Requested operation completed\n",
    "  1  Provider missing or unsupported, provider failure, timeout, output limit,\n",
    "     filesystem failure or invalid artifact\n",
    "  2  Usage error\n",
);
const SIG_USAGE: &str = sig_usage!();
const SIG_HELP: &str = concat!(
    "Generate ML-DSA keys, sign a file and verify a signature through the OpenSSL\n",
    "provider found on PATH (OpenSSL 3.5.0 or later). HORIZON-PQ implements no\n",
    "cryptography. Experimental: not qualified for production cryptographic\n",
    "protection. Offline.\n",
    "\n",
    sig_usage!(),
    "\n",
    "Arguments:\n",
    "  ALGORITHM              ML-DSA-44, ML-DSA-65 or ML-DSA-87 (case-insensitive)\n",
    "  --out-dir <DIRECTORY>  New directory to create with mode 0700; it must not\n",
    "                         exist and its parent must exist\n",
    "  --public-key <FILE>    ML-DSA public key, PEM SubjectPublicKeyInfo\n",
    "  --private-key <FILE>   ML-DSA private key, unencrypted PKCS#8 PEM\n",
    "  --input <FILE>         File to sign or verify, at most 16777216 bytes\n",
    "  --signature <FILE>     Raw signature produced by sign\n",
    "\n",
    "Signing mode: pure ML-DSA over the exact file bytes, empty context string,\n",
    "hedged (randomized), so repeated signatures of one file differ.\n",
    "\n",
    "Output files, mode 0600:\n",
    "  keygen   private.pem, public.pem\n",
    "  sign     signature.bin\n",
    "  verify   none\n",
    "\n",
    "Exit status:\n",
    "  0  Operation completed, or the signature is VALID\n",
    "  1  Provider missing or unsupported, provider failure, timeout, output limit,\n",
    "     filesystem failure or invalid artifact\n",
    "  2  Usage error\n",
    "  3  Signature INVALID\n",
);
const SECURE_USAGE: &str = secure_usage!();
const SECURE_HELP: &str = concat!(
    "Encrypt a file to one recipient certificate and decrypt it with the private key,\n",
    "as one fixed CMS profile (AuthEnvelopedData, ML-KEM-768 KEMRecipientInfo,\n",
    "HKDF-SHA256, AES-256 key wrap, AES-256-GCM) through the OpenSSL provider found\n",
    "on PATH: OpenSSL 3.6.0 or later (qualified with 4.0.3; behaviour requalified\n",
    "with 4.0.4, the audit was not repeated). HORIZON-PQ implements no cryptography.\n",
    "Experimental: not qualified for production cryptographic protection. Offline.\n",
    "\n",
    secure_usage!(),
    "\n",
    "Arguments:\n",
    "  --recipient <CERTIFICATE>  Recipient X.509 certificate, PEM, holding an\n",
    "                             ML-KEM-768 public key\n",
    "  --private-key <FILE>       Recipient ML-KEM-768 private key, unencrypted\n",
    "                             PKCS#8 PEM\n",
    "  --input <FILE>             encrypt: file to encrypt, at most 16777216 bytes\n",
    "                             decrypt: DER envelope, at most 17825792 bytes\n",
    "  --out-dir <DIRECTORY>      New directory to create with mode 0700; it must not\n",
    "                             exist and its parent must exist\n",
    "\n",
    "Output files, mode 0600:\n",
    "  encrypt  envelope.der\n",
    "  decrypt  plaintext.bin (published only after authentication succeeds)\n",
    "\n",
    "Exit status:\n",
    "  0  Requested operation completed\n",
    "  1  Provider missing or unsupported, provider failure, timeout, output limit,\n",
    "     filesystem, certificate, profile, decryption or publication failure\n",
    "  2  Usage error\n",
);
const POLICY_USAGE: &str = policy_usage!();
const POLICY_HELP: &str = concat!(
    "Evaluate registry algorithms against HORIZON-PQ experimental internal policy\n",
    "profiles, from an operator-declared usage or a static text scan. Advisory,\n",
    "offline and read-only: not enforcement, certification, compliance judgment\n",
    "or security guarantee. The profiles are not NIST, CNSA, government or\n",
    "regulatory profiles.\n",
    "\n",
    policy_usage!(),
    "\n",
    "PROFILE: compatibility | pq-transition | pq-preferred\n",
    "USAGE: signature | key-establishment | encryption | hashing | unknown\n",
    "  (required for check; scan defaults to unknown for every finding)\n",
    "\n",
    "Exit status:\n",
    "  0  Evaluation complete, whatever the outcome\n",
    "  1  Directory scan incomplete, directory unreadable, or output write failure\n",
    "  2  Usage error, unknown profile or algorithm, invalid DIRECTORY\n",
);
const POLICY_DISCLAIMER: &str = "\
These are HORIZON-PQ experimental internal policies: project choices informed
by NIST guidance, not NIST, CNSA, government or regulatory profiles. They
grant no certification, compliance or security approval.
";
const POLICY_REFERENCES: &str = "\
References (official facts; every outcome assignment is a project choice):
  NIST CSWP 39-upd1 (Dec 19, 2025; updated 2026-06-29); CSWP 39 is withdrawn.
  NIST IR 8547 (final, October 2026): Tables 1, 2 and 4; Sec. 4.1.3.
  NIST FIPS 203, FIPS 204, FIPS 205 (Aug 13, 2024).
  NIST SP 800-57 Part 1 Rev. 5.
";
const POLICY_LIMITATIONS: &str = "\
Limitations:
  Advisory only: no enforcement, no compliance claim, no certification or
  security approval. Nothing is evaluated beyond the algorithm identifier and
  the declared usage. Standalone hybrid KEM is not implemented (HPQ-S09
  deferred); TLS hybrid observations (radar) do not imply it. HORIZON-PQ
  provides no production-qualified cryptographic protection.
  Details: docs/POLICY.md
";
const POLICY_NOTES: &str = "\
Notes:
  Findings are textual matches only, not confirmed cryptographic use, and
  provider availability was not checked. One shared usage was applied to every
  finding; each outcome holds only if the match reflects real use in that
  context. Zero findings is not compliance or security, and no system-wide
  claim is made.
";
const POLICY_ZERO_FINDINGS: &str =
    "  No registry identifier was found. This is not evidence of policy compliance or security.\n";
const SHOW_DISCLAIMER: &str =
    "Informational only. Standardization is not implementation validation or certification.\n";

fn main() -> ExitCode {
    let args: Vec<OsString> = env::args_os().skip(1).collect();
    if let Some((first, rest)) = args.split_first() {
        if first == "scan" {
            return finish(scan(rest));
        }
        if first == "risk" {
            return finish(risk(rest));
        }
        if first == "migrate" {
            return finish(migrate(rest));
        }
        if first == "policy" {
            return finish(policy(rest));
        }
        if first == "radar" {
            return finish(radar(rest));
        }
        if first == "lab" {
            return finish(lab(rest));
        }
        if first == "kem" {
            return finish(kem(rest));
        }
        if first == "sig" {
            return finish(sig(rest));
        }
        if first == "secure" {
            return finish(secure(rest));
        }
        if first == "proof" {
            return finish(proof(rest));
        }
        if first == "ci" {
            return finish(ci(rest));
        }
        if first == "quantum" {
            return finish(quantum(rest));
        }
        if first == "entropy" {
            return entropy(rest);
        }
        if first == "resilience" {
            return resilience(rest);
        }
    }
    match run(&args) {
        Ok(text) => match write_stdout(&text) {
            Ok(()) => ExitCode::SUCCESS,
            Err(_) => ExitCode::FAILURE,
        },
        Err(message) => {
            // Exit status 2 already reports the usage error; a failed stderr
            // write has no better channel to be reported on, so it is ignored.
            let _ = io::stderr().lock().write_all(message.as_bytes());
            ExitCode::from(2)
        }
    }
}

/// Returns the stdout text on success, or the complete stderr message.
fn run(args: &[OsString]) -> Result<String, String> {
    let Some((first, rest)) = args.split_first() else {
        return Ok(HELP.to_owned());
    };
    let text = match first.to_str() {
        Some("--help") => HELP,
        Some("--version") => VERSION,
        Some("registry") => return registry_command(rest),
        _ => return Err(usage_error("unrecognized argument", first, ROOT_USAGE)),
    };
    if let Some(extra) = rest.first() {
        return Err(usage_error("unexpected argument", extra, ROOT_USAGE));
    }
    Ok(text.to_owned())
}

fn registry_command(args: &[OsString]) -> Result<String, String> {
    let Some((command, rest)) = args.split_first() else {
        return Err(format!("error: missing registry command\n{REGISTRY_USAGE}"));
    };
    match command.to_str() {
        Some("--help") => {
            reject_extra(rest)?;
            Ok(REGISTRY_HELP.to_owned())
        }
        Some("list") => {
            reject_extra(rest)?;
            Ok(render_list())
        }
        Some("show") => {
            let Some((id, rest)) = rest.split_first() else {
                return Err(format!(
                    "error: missing algorithm identifier\n{REGISTRY_USAGE}"
                ));
            };
            reject_extra(rest)?;
            // A non-UTF-8 identifier never matches.
            match id.to_str().and_then(registry::find) {
                Some(algorithm) => Ok(render_show(algorithm)),
                None => Err(unknown_algorithm(id)),
            }
        }
        _ => Err(usage_error(
            "unrecognized registry command",
            command,
            REGISTRY_USAGE,
        )),
    }
}

fn reject_extra(rest: &[OsString]) -> Result<(), String> {
    match rest.first() {
        Some(extra) => Err(usage_error("unexpected argument", extra, REGISTRY_USAGE)),
        None => Ok(()),
    }
}

fn usage_error(what: &str, arg: &OsString, usage: &str) -> String {
    format!("error: {what} '{}'\n{usage}", escape(arg.as_bytes()))
}

fn unknown_algorithm(id: &OsStr) -> String {
    format!(
        "error: unknown algorithm '{}'\nRun '{} registry list' to see supported identifiers.\n",
        escape(id.as_bytes()),
        name!(),
    )
}

fn purposes(algorithm: &Algorithm) -> String {
    let labels: Vec<&str> = algorithm.purposes.iter().map(|p| p.label()).collect();
    labels.join(", ")
}

fn render_list() -> String {
    let mut out = format!("{:<13}{:<41}{}\n", "IDENTIFIER", "PURPOSES", "QUANTUM");
    for algorithm in registry::all() {
        out.push_str(&format!(
            "{:<13}{:<41}{}\n",
            algorithm.id,
            purposes(algorithm),
            algorithm.quantum.label()
        ));
    }
    out
}

fn render_show(algorithm: &Algorithm) -> String {
    let mut out = String::new();
    let mut field = |label: &str, value: &str| out.push_str(&format!("{label:<18}{value}\n"));
    field("Identifier:", algorithm.id);
    field("Name:", algorithm.name);
    field("Family:", algorithm.family);
    field("Purposes:", &purposes(algorithm));
    field("Standardization:", algorithm.standardization.label());
    field(
        "Quantum:",
        &format!(
            "{} ({})",
            algorithm.quantum.label(),
            algorithm.quantum.description()
        ),
    );
    field("PQC category:", algorithm.pqc_category.label());
    for (index, reference) in algorithm.references.iter().enumerate() {
        let label = if index == 0 { "References:" } else { "" };
        field(label, &format!("{} <{}>", reference.id, reference.url));
    }
    field("Notes:", algorithm.notes);
    out.push('\n');
    out.push_str(SHOW_DISCLAIMER);
    out
}

fn write_stdout(text: &str) -> io::Result<()> {
    let mut stdout = io::stdout().lock();
    stdout.write_all(text.as_bytes())?;
    stdout.flush()
}

/// Result of the `scan` and `risk` commands: stdout text, stderr text and
/// exit status.
struct Outcome {
    stdout: String,
    stderr: String,
    code: u8,
}

impl Outcome {
    fn error(code: u8, stderr: String) -> Self {
        Self {
            stdout: String::new(),
            stderr,
            code,
        }
    }

    fn usage_error(first_line: String) -> Self {
        Self::error(2, format!("{first_line}\n{SCAN_USAGE}"))
    }

    fn risk_usage_error(first_line: String) -> Self {
        Self::error(2, format!("{first_line}\n{RISK_USAGE}"))
    }

    fn migrate_usage_error(first_line: String) -> Self {
        Self::error(2, format!("{first_line}\n{MIGRATE_USAGE}"))
    }

    fn policy_usage_error(first_line: String) -> Self {
        Self::error(2, format!("{first_line}\n{POLICY_USAGE}"))
    }

    fn radar_usage_error(first_line: String) -> Self {
        Self::error(2, format!("{first_line}\n{RADAR_USAGE}"))
    }

    fn success(stdout: String) -> Self {
        Self {
            stdout,
            stderr: String::new(),
            code: 0,
        }
    }

    /// Exit status 0 for a complete directory scan, otherwise 1 with
    /// `error: scan incomplete` on stderr.
    fn scanned(report: &Report, stdout: String) -> Self {
        if report.is_complete() {
            Self::success(stdout)
        } else {
            Self {
                stdout,
                stderr: "error: scan incomplete\n".to_owned(),
                code: 1,
            }
        }
    }
}

fn finish(outcome: Outcome) -> ExitCode {
    let mut code = outcome.code;
    if !outcome.stdout.is_empty() && write_stdout(&outcome.stdout).is_err() {
        code = 1;
    }
    if !outcome.stderr.is_empty() {
        // The exit status already reports the failure; a failed stderr
        // write has no better channel to be reported on.
        let _ = io::stderr().lock().write_all(outcome.stderr.as_bytes());
    }
    ExitCode::from(code)
}

fn scan(args: &[OsString]) -> Outcome {
    let Some((first, rest)) = args.split_first() else {
        return Outcome::usage_error("error: missing directory argument".to_owned());
    };
    let unexpected = |extra: &OsString| {
        Outcome::usage_error(format!(
            "error: unexpected argument '{}'",
            escape(extra.as_bytes())
        ))
    };
    if first.as_bytes() == b"--help" {
        return match rest.first() {
            Some(extra) => unexpected(extra),
            None => Outcome::success(SCAN_HELP.to_owned()),
        };
    }
    if first.as_bytes().starts_with(b"-") {
        return Outcome::usage_error(format!(
            "error: unrecognized option '{}'",
            escape(first.as_bytes())
        ));
    }
    if let Some(extra) = rest.first() {
        return unexpected(extra);
    }
    match scan_root(first) {
        Ok(report) => Outcome::scanned(&report, render_report(&report)),
        Err(outcome) => outcome,
    }
}

/// Validates the DIRECTORY argument (without following a symbolic link)
/// and scans it; `Err` holds the complete error outcome.
fn scan_root(arg: &OsStr) -> Result<Report, Outcome> {
    let shown = escape(arg.as_bytes());
    // Dropping trailing slashes makes `link/` refer to the link itself.
    let root: PathBuf = Path::new(arg).components().collect();
    let fail = |code, message: String| Err(Outcome::error(code, message));
    match fs::symlink_metadata(&root) {
        Err(error) if matches!(error.kind(), ErrorKind::NotFound | ErrorKind::NotADirectory) => {
            fail(2, format!("error: directory not found '{shown}'\n"))
        }
        Err(error) => fail(
            1,
            format!(
                "error: cannot access '{shown}': {}\n",
                reason_label(Reason::of(&error))
            ),
        ),
        Ok(metadata) if metadata.file_type().is_symlink() => {
            fail(2, format!("error: symbolic link not followed '{shown}'\n"))
        }
        Ok(metadata) if !metadata.is_dir() => {
            fail(2, format!("error: not a directory '{shown}'\n"))
        }
        Ok(_) => discovery::scan(&root, &Limits::DEFAULT).or_else(|reason| {
            fail(
                1,
                format!(
                    "error: cannot read directory '{shown}': {}\n",
                    reason_label(reason)
                ),
            )
        }),
    }
}

fn reason_label(reason: Reason) -> &'static str {
    match reason {
        Reason::PermissionDenied => "permission denied",
        Reason::NotFound => "not found",
        Reason::Io => "I/O error",
        Reason::NotRegularFile => "not a regular file",
    }
}

fn limit_label(kind: LimitKind) -> &'static str {
    match kind {
        LimitKind::Depth => "maximum directory depth",
        LimitKind::Entries => "maximum directory entries",
        LimitKind::Files => "maximum eligible files",
        LimitKind::TotalBytes => "maximum bytes read",
        LimitKind::Findings => "maximum findings",
    }
}

/// Escapes raw bytes as printable ASCII: `\\` for a backslash, `\u{X}` for
/// any other character outside 0x20..=0x7E and `\xHH` for invalid UTF-8.
fn escape(bytes: &[u8]) -> String {
    let mut out = String::new();
    for chunk in bytes.utf8_chunks() {
        for c in chunk.valid().chars() {
            match c {
                '\\' => out.push_str("\\\\"),
                ' '..='~' => out.push(c),
                _ => {
                    let _ = write!(out, "\\u{{{:x}}}", u32::from(c));
                }
            }
        }
        for byte in chunk.invalid() {
            let _ = write!(out, "\\x{byte:02x}");
        }
    }
    out
}

/// Escaped relative path components joined by `/`; the root is `.`.
fn display_path(path: &Path) -> String {
    if path.as_os_str().is_empty() {
        return ".".to_owned();
    }
    let components: Vec<String> = path
        .components()
        .map(|component| escape(component.as_os_str().as_bytes()))
        .collect();
    components.join("/")
}

/// The `Limit reached`, count and skip lines shared by both directory reports.
fn write_summary(out: &mut String, report: &Report) {
    if let Some((kind, value)) = report.limit {
        let _ = writeln!(out, "Limit reached: {} ({value})", limit_label(kind));
    }
    let skipped = &report.skipped;
    let total = skipped.hidden
        + skipped.symbolic_link
        + skipped.excluded_directory
        + skipped.unsupported_extension
        + skipped.special_file
        + skipped.oversized;
    let _ = writeln!(out, "Files scanned: {}", report.files_scanned);
    let _ = writeln!(
        out,
        "Entries skipped: {total} (hidden {}, symbolic link {}, excluded directory {}, unsupported extension {}, special file {}, oversized {})",
        skipped.hidden,
        skipped.symbolic_link,
        skipped.excluded_directory,
        skipped.unsupported_extension,
        skipped.special_file,
        skipped.oversized,
    );
    let _ = writeln!(out, "Errors: {}", report.errors.len());
    let _ = writeln!(out, "Findings: {}", report.findings.len());
}

/// The `Errors` section shared by both directory reports, if any errors.
fn write_errors(out: &mut String, report: &Report) {
    if !report.errors.is_empty() {
        out.push_str("\nErrors:\n");
        for error in &report.errors {
            let _ = writeln!(
                out,
                "  {}: {}",
                display_path(&error.path),
                reason_label(error.reason)
            );
        }
    }
}

fn render_report(report: &Report) -> String {
    let mut out =
        String::from("HORIZON-PQ discovery report\nMode: offline read-only static text scan\n");
    let status = if report.is_complete() {
        "COMPLETE"
    } else {
        "INCOMPLETE"
    };
    let _ = writeln!(out, "Status: {status}");
    write_summary(&mut out, report);

    out.push_str("\nFindings by quantum class:\n");
    let mut classes: Vec<QuantumClass> = Vec::new();
    for algorithm in registry::all() {
        if !classes.contains(&algorithm.quantum) {
            classes.push(algorithm.quantum);
        }
    }
    for class in classes {
        let count = report
            .findings
            .iter()
            .filter(|finding| finding.algorithm.quantum == class)
            .count();
        let _ = writeln!(out, "  {:<21}{count}", class.label());
    }

    out.push_str("\nFindings:\n");
    if report.findings.is_empty() {
        out.push_str("  (none)\n");
    } else {
        let [algorithm, quantum, evidence, location] =
            ["ALGORITHM", "QUANTUM", "EVIDENCE", "LOCATION"];
        let _ = writeln!(
            out,
            "  {algorithm:<13}{quantum:<21}{evidence:<15}{location}"
        );
        for finding in &report.findings {
            let _ = writeln!(
                out,
                "  {:<13}{:<21}{:<15}{}:{}",
                finding.algorithm.id,
                finding.algorithm.quantum.label(),
                EVIDENCE,
                display_path(&finding.path),
                finding.line,
            );
        }
    }

    write_errors(&mut out, report);

    out.push('\n');
    out.push_str(LIMITATIONS);
    out
}

fn risk(args: &[OsString]) -> Outcome {
    let Some((command, rest)) = args.split_first() else {
        return Outcome::risk_usage_error("error: missing risk command".to_owned());
    };
    let scan = match command.as_bytes() {
        b"--help" => {
            return match rest.first() {
                Some(extra) => Outcome::risk_usage_error(format!(
                    "error: unexpected argument '{}'",
                    escape(extra.as_bytes())
                )),
                None => Outcome::success(RISK_HELP.to_owned()),
            };
        }
        b"assess" => false,
        b"scan" => true,
        _ => {
            return Outcome::risk_usage_error(format!(
                "error: unrecognized risk command '{}'",
                escape(command.as_bytes())
            ));
        }
    };
    let Some((target, options)) = rest.split_first() else {
        return Outcome::risk_usage_error(
            if scan {
                "error: missing directory argument"
            } else {
                "error: missing algorithm identifier"
            }
            .to_owned(),
        );
    };
    if target.as_bytes().starts_with(b"-") {
        return Outcome::risk_usage_error(format!(
            "error: unrecognized option '{}'",
            escape(target.as_bytes())
        ));
    }
    let scenario = match parse_scenario(options) {
        Ok(scenario) => scenario,
        Err(first_line) => return Outcome::risk_usage_error(first_line),
    };
    if scan {
        match scan_root(target) {
            Ok(report) => Outcome::scanned(&report, render_risk_report(&report, &scenario)),
            Err(outcome) => outcome,
        }
    } else {
        // A non-UTF-8 identifier never matches.
        match target.to_str().and_then(registry::find) {
            Some(algorithm) => Outcome::success(render_assessment(algorithm, &scenario)),
            None => Outcome::error(2, unknown_algorithm(target)),
        }
    }
}

/// The scenario options as given, before any completeness check; shared by
/// `risk` and `migrate`, which differ only in the values of `--usage`.
struct ScenarioOptions<U> {
    years: [Option<u32>; 3],
    exposure: Option<Exposure>,
    usage: Option<U>,
}

/// Parses the scenario options left to right; `Err` holds the first line of
/// the usage error. `parse_usage` and `usage_expected` describe the values
/// accepted by `--usage`.
fn parse_scenario_options<U>(
    options: &[OsString],
    parse_usage: fn(&[u8]) -> Option<U>,
    usage_expected: &str,
) -> Result<ScenarioOptions<U>, String> {
    let mut years: [Option<u32>; 3] = [None; 3];
    let mut exposure: Option<Exposure> = None;
    let mut usage: Option<U> = None;
    let mut tokens = options.iter();
    while let Some(token) = tokens.next() {
        let Some(index) = SCENARIO_OPTIONS
            .iter()
            .position(|name| name.as_bytes() == token.as_bytes())
        else {
            let what = if token.as_bytes().starts_with(b"-") {
                "unrecognized option"
            } else {
                "unexpected argument"
            };
            return Err(format!("error: {what} '{}'", escape(token.as_bytes())));
        };
        let name = SCENARIO_OPTIONS[index];
        let seen = match index {
            0..=2 => years[index].is_some(),
            3 => exposure.is_some(),
            _ => usage.is_some(),
        };
        if seen {
            return Err(format!("error: duplicate option '{name}'"));
        }
        let Some(value) = tokens.next() else {
            return Err(format!("error: missing value for '{name}'"));
        };
        let value = value.as_bytes();
        let invalid = |expected: &str| {
            format!(
                "error: invalid value '{}' for '{name}': expected {expected}",
                escape(value)
            )
        };
        match index {
            0..=2 => {
                let range = [
                    risk::CONFIDENTIALITY_YEARS,
                    risk::MIGRATION_YEARS,
                    risk::HORIZON_YEARS,
                ][index]
                    .clone();
                let parsed = parse_years(value, &range).ok_or_else(|| {
                    invalid(&format!(
                        "an integer from {} to {}",
                        range.start(),
                        range.end()
                    ))
                })?;
                years[index] = Some(parsed);
            }
            3 => {
                let parsed = Exposure::ALL
                    .into_iter()
                    .find(|e| e.label().as_bytes() == value)
                    .ok_or_else(|| invalid("possible, not-identified or unknown"))?;
                exposure = Some(parsed);
            }
            _ => {
                usage = Some(parse_usage(value).ok_or_else(|| invalid(usage_expected))?);
            }
        }
    }
    Ok(ScenarioOptions {
        years,
        exposure,
        usage,
    })
}

fn missing_option(index: usize) -> String {
    format!(
        "error: missing required option '{}'",
        SCENARIO_OPTIONS[index]
    )
}

/// Parses the `risk` SCENARIO options; `Err` holds the first line of the
/// usage error.
fn parse_scenario(options: &[OsString]) -> Result<Scenario, String> {
    let parsed = parse_scenario_options(
        options,
        |value| {
            risk::Usage::ALL
                .into_iter()
                .find(|u| u.label().as_bytes() == value)
        },
        "confidentiality, signature or unknown",
    )?;
    let [x, y, z] = parsed.years;
    let x = x.ok_or_else(|| missing_option(0))?;
    let y = y.ok_or_else(|| missing_option(1))?;
    let z = z.ok_or_else(|| missing_option(2))?;
    let exposure = parsed.exposure.ok_or_else(|| missing_option(3))?;
    let usage = parsed.usage.ok_or_else(|| missing_option(4))?;
    // Every value was range-checked above, so construction cannot fail.
    Scenario::new(x, y, z, exposure, usage).ok_or_else(|| "error: invalid scenario".to_owned())
}

/// 1 to 3 ASCII digits whose value lies in `range`.
fn parse_years(value: &[u8], range: &RangeInclusive<u32>) -> Option<u32> {
    if value.is_empty() || value.len() > 3 || !value.iter().all(u8::is_ascii_digit) {
        return None;
    }
    let years = value
        .iter()
        .fold(0_u32, |acc, digit| acc * 10 + u32::from(digit - b'0'));
    range.contains(&years).then_some(years)
}

/// The five operator-declared lines of a scenario block.
fn write_scenario(out: &mut String, scenario: &Scenario) {
    let _ = writeln!(
        out,
        "  Confidentiality lifetime (X): {}",
        scenario.confidentiality_years()
    );
    let _ = writeln!(
        out,
        "  Migration duration (Y): {}",
        scenario.migration_years()
    );
    let _ = writeln!(
        out,
        "  Quantum-threat horizon (Z): {} (hypothetical, not a prediction)",
        scenario.horizon_years()
    );
    let _ = writeln!(out, "  Exposure: {}", scenario.exposure().label());
    let _ = writeln!(out, "  Usage: {}", scenario.usage().label());
}

/// The planning window and gap lines, each prefixed by `indent`.
fn write_timeline(out: &mut String, indent: &str, scenario: Option<&Scenario>) {
    match scenario {
        Some(scenario) => {
            let _ = writeln!(
                out,
                "{indent}Planning window (X + Y): {}",
                scenario.planning_window()
            );
            let _ = writeln!(
                out,
                "{indent}Planning gap (X + Y - Z): {} ({})",
                scenario.planning_gap(),
                scenario.gap().label()
            );
        }
        None => {
            let _ = writeln!(out, "{indent}Planning window (X + Y): not applicable");
            let _ = writeln!(out, "{indent}Planning gap (X + Y - Z): not applicable");
        }
    }
}

fn render_assessment(algorithm: &Algorithm, scenario: &Scenario) -> String {
    let assessment = risk::assess(algorithm, scenario);
    let relevant: Vec<&str> = risk::relevant_purposes(algorithm)
        .into_iter()
        .map(|purpose| purpose.label())
        .collect();
    let relevant = if relevant.is_empty() {
        "none".to_owned()
    } else {
        relevant.join(", ")
    };
    let mut out = String::from(
        "HORIZON-PQ HNDL risk assessment\n\
         Mode: offline informational assessment of an operator-declared scenario\n\n",
    );
    let _ = writeln!(out, "Algorithm: {}", algorithm.id);
    let _ = writeln!(out, "Quantum class: {}", algorithm.quantum.label());
    let _ = writeln!(out, "Registry purposes: {}", purposes(algorithm));
    let _ = writeln!(out, "Relevant purpose: {relevant}");
    out.push_str("Evidence: operator-declared\n");
    out.push_str("\nScenario (operator-declared assumptions, whole years):\n");
    write_scenario(&mut out, scenario);
    out.push('\n');
    write_timeline(&mut out, "", assessment.timeline.then_some(scenario));
    let _ = writeln!(out, "\nOutcome: {}", assessment.outcome.label());
    let _ = writeln!(out, "Rule: {}", assessment.rule.label());
    out.push_str("Rationale:\n");
    for line in assessment.rationale.lines() {
        let _ = writeln!(out, "  {line}");
    }
    out.push('\n');
    out.push_str(RISK_LIMITATIONS);
    out
}

fn render_risk_report(report: &Report, scenario: &Scenario) -> String {
    let mut out = String::from(
        "HORIZON-PQ HNDL risk assessment (directory)\n\
         Mode: offline read-only static text scan with one operator-declared scenario\n",
    );
    let status = if report.is_complete() {
        "COMPLETE"
    } else {
        "INCOMPLETE"
    };
    let _ = writeln!(out, "Scan status: {status}");
    write_summary(&mut out, report);

    out.push_str(
        "\nScenario (operator-declared assumptions, whole years, shared by all findings):\n",
    );
    write_scenario(&mut out, scenario);
    write_timeline(&mut out, "  ", Some(scenario));

    let assessments: Vec<risk::Assessment> = report
        .findings
        .iter()
        .map(|finding| risk::assess(finding.algorithm, scenario))
        .collect();
    out.push_str("\nFindings by outcome:\n");
    for outcome in risk::Outcome::ALL {
        let count = assessments
            .iter()
            .filter(|assessment| assessment.outcome == outcome)
            .count();
        let _ = writeln!(out, "  {:<43}{count}", outcome.label());
    }

    out.push_str("\nFindings:\n");
    if report.findings.is_empty() {
        out.push_str("  (none)\n");
    } else {
        let [outcome, rule, algorithm, location] = ["OUTCOME", "RULE", "ALGORITHM", "LOCATION"];
        let _ = writeln!(out, "  {outcome:<43}{rule:<6}{algorithm:<13}{location}");
        for (finding, assessment) in report.findings.iter().zip(&assessments) {
            let _ = writeln!(
                out,
                "  {:<43}{:<6}{:<13}{}:{}",
                assessment.outcome.label(),
                assessment.rule.label(),
                finding.algorithm.id,
                display_path(&finding.path),
                finding.line,
            );
        }
    }
    write_errors(&mut out, report);

    out.push('\n');
    out.push_str(RISK_WARNINGS);
    out.push('\n');
    out.push_str(RISK_LIMITATIONS);
    out
}

fn migrate(args: &[OsString]) -> Outcome {
    let Some((command, rest)) = args.split_first() else {
        return Outcome::migrate_usage_error("error: missing migrate command".to_owned());
    };
    let analyze = match command.as_bytes() {
        b"--help" => {
            return match rest.first() {
                Some(extra) => Outcome::migrate_usage_error(format!(
                    "error: unexpected argument '{}'",
                    escape(extra.as_bytes())
                )),
                None => Outcome::success(MIGRATE_HELP.to_owned()),
            };
        }
        b"assess" => false,
        b"analyze" => true,
        _ => {
            return Outcome::migrate_usage_error(format!(
                "error: unrecognized migrate command '{}'",
                escape(command.as_bytes())
            ));
        }
    };
    let Some((target, options)) = rest.split_first() else {
        return Outcome::migrate_usage_error(
            if analyze {
                "error: missing directory argument"
            } else {
                "error: missing algorithm identifier"
            }
            .to_owned(),
        );
    };
    if target.as_bytes().starts_with(b"-") {
        return Outcome::migrate_usage_error(format!(
            "error: unrecognized option '{}'",
            escape(target.as_bytes())
        ));
    }
    let context = match parse_migrate_context(options, analyze) {
        Ok(context) => context,
        Err(first_line) => return Outcome::migrate_usage_error(first_line),
    };
    if analyze {
        match scan_root(target) {
            Ok(report) => Outcome::scanned(&report, render_migrate_report(&report, &context)),
            Err(outcome) => outcome,
        }
    } else {
        // A non-UTF-8 identifier never matches.
        match target.to_str().and_then(registry::find) {
            Some(algorithm) => Outcome::success(render_migrate_assessment(algorithm, &context)),
            None => Outcome::error(2, unknown_algorithm(target)),
        }
    }
}

/// The operator-declared context of a `migrate` command.
struct MigrateContext {
    usage: migration::Usage,
    /// True when `--usage` was given (always true for `assess`).
    declared: bool,
    scenario: Option<Scenario>,
}

/// Parses the options after the target; `Err` holds the first line of the
/// usage error.
fn parse_migrate_context(options: &[OsString], analyze: bool) -> Result<MigrateContext, String> {
    let parsed = parse_scenario_options(
        options,
        |value| {
            migration::Usage::ALL
                .into_iter()
                .find(|u| u.label().as_bytes() == value)
        },
        "signature, key-establishment, encryption, hashing or unknown",
    )?;
    let declared = parsed.usage.is_some();
    let usage = match parsed.usage {
        Some(usage) => usage,
        None if analyze => migration::Usage::Unknown,
        None => return Err("error: missing required option '--usage'".to_owned()),
    };
    // All four HNDL options or none; the HNDL usage is derived, never given.
    let [x, y, z] = parsed.years;
    let hndl = (x, y, z, parsed.exposure);
    let scenario = match hndl {
        (None, None, None, None) => None,
        (Some(x), Some(y), Some(z), Some(exposure)) => Some(
            Scenario::new(x, y, z, exposure, usage.hndl_usage())
                .ok_or_else(|| "error: invalid scenario".to_owned())?,
        ),
        (x, y, z, exposure) => {
            let missing = [x.is_none(), y.is_none(), z.is_none(), exposure.is_none()]
                .iter()
                .position(|&absent| absent)
                .unwrap_or(0);
            return Err(format!(
                "error: incomplete HNDL scenario: missing required option '{}'",
                SCENARIO_OPTIONS[missing]
            ));
        }
    };
    Ok(MigrateContext {
        usage,
        declared,
        scenario,
    })
}

/// Appends `text` with `indent` before every line.
fn write_indented(out: &mut String, indent: &str, text: &str) {
    for line in text.lines() {
        let _ = writeln!(out, "{indent}{line}");
    }
}

/// The rationale, candidate paths and next steps blocks, headings prefixed
/// by `indent` and their text by two more spaces.
fn write_guidance(
    out: &mut String,
    indent: &str,
    algorithm: &Algorithm,
    assessment: &migration::Assessment,
) {
    let body = format!("{indent}  ");
    let _ = writeln!(out, "{indent}Rationale:");
    write_indented(out, &body, migration::rationale(assessment));
    let _ = writeln!(out, "{indent}Candidate paths:");
    write_indented(out, &body, &migration::candidate_paths(assessment));
    let _ = writeln!(out, "{indent}Next steps:");
    write_indented(out, &body, &migration::next_steps(algorithm, assessment));
}

/// The scenario lines shared by both HNDL sections, indented by two spaces.
fn write_hndl_inputs(out: &mut String, scenario: &Scenario, usage: migration::Usage) {
    let _ = writeln!(
        out,
        "  Confidentiality lifetime (X): {}",
        scenario.confidentiality_years()
    );
    let _ = writeln!(
        out,
        "  Migration duration (Y): {}",
        scenario.migration_years()
    );
    let _ = writeln!(
        out,
        "  Quantum-threat horizon (Z): {} (hypothetical, not a prediction)",
        scenario.horizon_years()
    );
    let _ = writeln!(out, "  Exposure: {}", scenario.exposure().label());
    let _ = writeln!(
        out,
        "  HNDL usage: {} (derived from declared usage {})",
        scenario.usage().label(),
        usage.label()
    );
}

const HNDL_NOT_SUPPLIED: &str = "\
HNDL context: not assessed (no scenario supplied; no lifetime,
  migration duration or threat horizon was assumed)
";

fn render_migrate_assessment(algorithm: &Algorithm, context: &MigrateContext) -> String {
    let assessment = migration::assess(algorithm, context.usage);
    let mut out = String::from(
        "HORIZON-PQ migration analysis\n\
         Mode: offline read-only guidance for one operator-declared algorithm and usage\n\n",
    );
    let _ = writeln!(out, "Algorithm: {}", algorithm.id);
    let _ = writeln!(out, "Quantum class: {}", algorithm.quantum.label());
    let _ = writeln!(out, "Registry purposes: {}", purposes(algorithm));
    let _ = writeln!(out, "Declared usage: {}", context.usage.label());
    let _ = writeln!(
        out,
        "Assessed purpose: {}",
        assessment.purpose.map_or("none", |purpose| purpose.label())
    );
    out.push_str("Evidence: operator-declared\n");
    let _ = writeln!(out, "\nOutcome: {}", assessment.outcome.label());
    let _ = writeln!(out, "Rule: {}", assessment.rule.label());
    write_guidance(&mut out, "", algorithm, &assessment);

    out.push('\n');
    match &context.scenario {
        None => out.push_str(HNDL_NOT_SUPPLIED),
        Some(_) if assessment.rule == migration::Rule::M1 => {
            out.push_str("HNDL context: not assessed (declared usage is incompatible)\n");
        }
        Some(scenario) => {
            let hndl = risk::assess(algorithm, scenario);
            out.push_str("HNDL context (operator-declared scenario, existing risk rules):\n");
            write_hndl_inputs(&mut out, scenario, context.usage);
            write_timeline(&mut out, "  ", hndl.timeline.then_some(scenario));
            let _ = writeln!(out, "  HNDL outcome: {}", hndl.outcome.label());
            let _ = writeln!(out, "  HNDL rule: {}", hndl.rule.label());
            out.push_str(
                "  HNDL urgency and migration relevance are assessed separately: the HNDL\n  outcome does not change the migration outcome.\n",
            );
        }
    }
    out.push('\n');
    out.push_str(MIGRATE_LIMITATIONS);
    out
}

const NOT_ASSESSED_LABEL: &str = "NOT_ASSESSED";

fn render_migrate_report(report: &Report, context: &MigrateContext) -> String {
    let mut out = String::from(
        "HORIZON-PQ migration analysis (directory)\n\
         Mode: offline read-only static text scan with operator-declared context\n",
    );
    let status = if report.is_complete() {
        "COMPLETE"
    } else {
        "INCOMPLETE"
    };
    let _ = writeln!(out, "Scan status: {status}");
    write_summary(&mut out, report);
    if context.declared {
        let _ = writeln!(
            out,
            "Usage: {} (operator-declared, shared by all findings)",
            context.usage.label()
        );
    } else {
        out.push_str("Usage: unknown (default; not inferred from files)\n");
    }

    let assessments: Vec<(migration::Assessment, Option<risk::Assessment>)> = report
        .findings
        .iter()
        .map(|finding| {
            let assessment = migration::assess(finding.algorithm, context.usage);
            let hndl = context.scenario.as_ref().and_then(|scenario| {
                (assessment.rule != migration::Rule::M1)
                    .then(|| risk::assess(finding.algorithm, scenario))
            });
            (assessment, hndl)
        })
        .collect();

    out.push('\n');
    match &context.scenario {
        None => out.push_str(HNDL_NOT_SUPPLIED),
        Some(scenario) => {
            out.push_str(
                "HNDL scenario (operator-declared assumptions, whole years, shared by all findings):\n",
            );
            write_hndl_inputs(&mut out, scenario, context.usage);
            write_timeline(&mut out, "  ", Some(scenario));
            out.push_str("\nFindings by HNDL outcome:\n");
            for outcome in risk::Outcome::ALL {
                let count = assessments
                    .iter()
                    .filter(|(_, hndl)| hndl.is_some_and(|h| h.outcome == outcome))
                    .count();
                let _ = writeln!(out, "  {:<43}{count}", outcome.label());
            }
            let skipped = assessments.iter().filter(|(_, h)| h.is_none()).count();
            let _ = writeln!(
                out,
                "  {:<43}{skipped}",
                format!("{NOT_ASSESSED_LABEL} (incompatible usage)")
            );
        }
    }

    out.push_str("\nFindings by outcome:\n");
    for outcome in migration::Outcome::ALL {
        let count = assessments
            .iter()
            .filter(|(assessment, _)| assessment.outcome == outcome)
            .count();
        let _ = writeln!(out, "  {:<27}{count}", outcome.label());
    }

    out.push_str("\nFindings:\n");
    if report.findings.is_empty() {
        out.push_str("  (none)\n");
        out.push_str(MIGRATE_ZERO_FINDINGS);
    } else {
        let hndl_header = if context.scenario.is_some() {
            format!("{:<43}", "HNDL")
        } else {
            String::new()
        };
        let [outcome, rule, algorithm, location] = ["OUTCOME", "RULE", "ALGORITHM", "LOCATION"];
        let _ = writeln!(
            out,
            "  {outcome:<25}{rule:<6}{hndl_header}{algorithm:<13}{location}"
        );
        for (finding, (assessment, hndl)) in report.findings.iter().zip(&assessments) {
            let hndl_cell = if context.scenario.is_some() {
                format!(
                    "{:<43}",
                    hndl.map_or(NOT_ASSESSED_LABEL, |h| h.outcome.label())
                )
            } else {
                String::new()
            };
            let _ = writeln!(
                out,
                "  {:<25}{:<6}{hndl_cell}{:<13}{}:{}",
                assessment.outcome.label(),
                assessment.rule.label(),
                finding.algorithm.id,
                display_path(&finding.path),
                finding.line,
            );
        }
    }
    write_errors(&mut out, report);

    if !report.findings.is_empty() {
        out.push_str("\nGuidance by algorithm:\n");
        let mut first = true;
        for algorithm in registry::all() {
            if !report
                .findings
                .iter()
                .any(|finding| finding.algorithm.id == algorithm.id)
            {
                continue;
            }
            if !first {
                out.push('\n');
            }
            first = false;
            let assessment = migration::assess(algorithm, context.usage);
            let _ = writeln!(
                out,
                "  {}: {} ({})",
                algorithm.id,
                assessment.outcome.label(),
                assessment.rule.label()
            );
            write_guidance(&mut out, "    ", algorithm, &assessment);
        }
    }

    out.push('\n');
    out.push_str(MIGRATE_WARNINGS);
    out.push('\n');
    out.push_str(MIGRATE_LIMITATIONS);
    out
}

/// `policy list|show|check|scan`: advisory evaluation, pure and offline.
fn policy(args: &[OsString]) -> Outcome {
    let Some((command, rest)) = args.split_first() else {
        return Outcome::policy_usage_error("error: missing policy command".to_owned());
    };
    match command.as_bytes() {
        b"--help" | b"list" => return policy_no_target(command, rest),
        b"show" | b"check" | b"scan" => {}
        _ => {
            return Outcome::policy_usage_error(format!(
                "error: unrecognized policy command '{}'",
                escape(command.as_bytes())
            ));
        }
    }
    let is_show = command.as_bytes() == b"show";
    let is_check = command.as_bytes() == b"check";
    // Positionals first: PROFILE, then ALGORITHM or DIRECTORY.
    let wanted = if is_show { 1 } else { 2 };
    let mut positionals: Vec<&OsString> = Vec::new();
    let mut rest = rest;
    while positionals.len() < wanted {
        let Some((token, tail)) = rest.split_first() else {
            let missing = if positionals.is_empty() {
                "profile"
            } else if is_check {
                "algorithm identifier"
            } else {
                "directory argument"
            };
            return Outcome::policy_usage_error(format!("error: missing {missing}"));
        };
        if token.as_bytes().starts_with(b"-") {
            return Outcome::policy_usage_error(format!(
                "error: unrecognized option '{}'",
                escape(token.as_bytes())
            ));
        }
        positionals.push(token);
        rest = tail;
    }
    let usage = match parse_policy_usage(rest, is_show) {
        Ok(usage) => usage,
        Err(first_line) => return Outcome::policy_usage_error(first_line),
    };
    let usage = match (usage, is_check) {
        (Some(usage), _) => Some(usage),
        (None, true) => {
            return Outcome::policy_usage_error(
                "error: missing required option '--usage'".to_owned(),
            );
        }
        (None, false) => None,
    };
    let Some(profile) = policy::Profile::find(positionals[0].as_bytes()) else {
        return Outcome::error(2, unknown_profile(positionals[0]));
    };
    if is_show {
        return Outcome::success(render_policy_show(profile));
    }
    let target = positionals[1];
    if !is_check {
        let declared = usage.is_some();
        let context = PolicyContext {
            profile,
            usage: usage.unwrap_or(migration::Usage::Unknown),
            declared,
        };
        match scan_root(target) {
            Ok(report) => Outcome::scanned(&report, render_policy_report(&report, &context)),
            Err(outcome) => outcome,
        }
    } else {
        // A non-UTF-8 identifier never matches.
        match target.to_str().and_then(registry::find) {
            Some(algorithm) => {
                let usage = usage.unwrap_or(migration::Usage::Unknown);
                Outcome::success(render_policy_check(profile, algorithm, usage))
            }
            None => Outcome::error(2, unknown_algorithm(target)),
        }
    }
}

/// `--help` and `list`, which take no further argument.
fn policy_no_target(command: &OsString, rest: &[OsString]) -> Outcome {
    if let Some(extra) = rest.first() {
        return Outcome::policy_usage_error(format!(
            "error: unexpected argument '{}'",
            escape(extra.as_bytes())
        ));
    }
    if command.as_bytes() == b"list" {
        Outcome::success(render_policy_list())
    } else {
        Outcome::success(POLICY_HELP.to_owned())
    }
}

/// Parses the only policy option, `--usage <USAGE>` (never accepted for
/// `show`); `Err` holds the first line of the usage error.
fn parse_policy_usage(
    options: &[OsString],
    forbidden: bool,
) -> Result<Option<migration::Usage>, String> {
    let mut usage = None;
    let mut tokens = options.iter();
    while let Some(token) = tokens.next() {
        if forbidden || token.as_bytes() != b"--usage" {
            let what = if token.as_bytes().starts_with(b"-") {
                "unrecognized option"
            } else {
                "unexpected argument"
            };
            return Err(format!("error: {what} '{}'", escape(token.as_bytes())));
        }
        if usage.is_some() {
            return Err("error: duplicate option '--usage'".to_owned());
        }
        let Some(value) = tokens.next() else {
            return Err("error: missing value for '--usage'".to_owned());
        };
        usage = Some(
            migration::Usage::ALL
                .into_iter()
                .find(|u| u.label().as_bytes() == value.as_bytes())
                .ok_or_else(|| {
                    format!(
                        "error: invalid value '{}' for '--usage': expected signature, key-establishment, encryption, hashing or unknown",
                        escape(value.as_bytes())
                    )
                })?,
        );
    }
    Ok(usage)
}

fn unknown_profile(id: &OsStr) -> String {
    format!(
        "error: unknown policy profile '{}'\nRun '{} policy list' to see supported profiles.\n",
        escape(id.as_bytes()),
        name!(),
    )
}

fn render_policy_list() -> String {
    let mut out = String::from("HORIZON-PQ policy profiles\n\n");
    for profile in policy::Profile::ALL {
        let _ = writeln!(out, "  {:<15}{}", profile.id(), profile.summary());
    }
    out.push('\n');
    out.push_str(POLICY_DISCLAIMER);
    out
}

fn render_policy_show(profile: policy::Profile) -> String {
    let mut out = String::from("HORIZON-PQ policy profile\n");
    let _ = writeln!(out, "Profile: {}", profile.id());
    let _ = writeln!(out, "Summary: {}", profile.summary());
    out.push('\n');
    out.push_str(POLICY_DISCLAIMER);
    out.push_str("\nOutcomes:\n");
    for outcome in policy::Outcome::ALL {
        let _ = writeln!(out, "  {}", outcome.label());
        write_indented(&mut out, "    ", outcome.definition());
    }
    out.push_str("\nRules (first match wins; global rules precede profile rules):\n");
    for rule in profile.rules() {
        let _ = writeln!(
            out,
            "  {}  {} -> {}",
            rule.label(),
            rule.condition(),
            rule.outcome().label()
        );
    }
    out.push('\n');
    out.push_str(POLICY_REFERENCES);
    out.push('\n');
    out.push_str(POLICY_LIMITATIONS);
    out
}

fn render_policy_check(
    profile: policy::Profile,
    algorithm: &Algorithm,
    usage: migration::Usage,
) -> String {
    let evaluation = policy::evaluate(profile, algorithm, usage);
    let coverage = policy::Coverage::of(algorithm);
    let mut out = String::from(
        "HORIZON-PQ policy check\n\
         Mode: offline advisory evaluation (HORIZON-PQ experimental internal policy)\n\n",
    );
    let _ = writeln!(out, "Policy: {}", profile.id());
    let _ = writeln!(out, "Algorithm: {}", algorithm.id);
    let _ = writeln!(out, "Usage: {} (operator-declared)", usage.label());
    out.push_str("Evidence: operator-declared identifier; no evidence of actual use\n");
    let _ = writeln!(out, "Quantum classification: {}", algorithm.quantum.label());
    let purpose = match (usage, evaluation.purpose) {
        (migration::Usage::Unknown, _) => "unknown",
        (_, Some(purpose)) => purpose.label(),
        (_, None) => "none (incompatible)",
    };
    let _ = writeln!(out, "Purpose: {purpose}");
    let _ = writeln!(out, "Outcome: {}", evaluation.outcome.label());
    let _ = writeln!(out, "Rule: {}", evaluation.rule.label());
    out.push_str("Rationale:\n");
    write_indented(&mut out, "  ", evaluation.rule.rationale());
    let _ = writeln!(out, "Implementation coverage: {}", coverage.description());
    let _ = writeln!(
        out,
        "Provider runtime status: {}",
        coverage.provider_status()
    );
    out.push('\n');
    out.push_str(POLICY_LIMITATIONS);
    out
}

/// The operator-declared context of a `policy scan`.
struct PolicyContext {
    profile: policy::Profile,
    usage: migration::Usage,
    /// True when `--usage` was given.
    declared: bool,
}

fn render_policy_report(report: &Report, context: &PolicyContext) -> String {
    let mut out = String::from(
        "HORIZON-PQ policy analysis (directory)\n\
         Mode: offline read-only static text scan with an advisory internal policy\n",
    );
    let status = if report.is_complete() {
        "COMPLETE"
    } else {
        "INCOMPLETE"
    };
    let _ = writeln!(out, "Scan status: {status}");
    write_summary(&mut out, report);
    let _ = writeln!(out, "Policy: {}", context.profile.id());
    if context.declared {
        let _ = writeln!(
            out,
            "Usage: {} (operator-declared, shared by all findings)",
            context.usage.label()
        );
    } else {
        out.push_str("Usage: unknown (default; not inferred from files)\n");
    }
    out.push_str("Evidence: textual-match (unconfirmed)\n");

    let evaluations: Vec<policy::Evaluation> = report
        .findings
        .iter()
        .map(|finding| policy::evaluate(context.profile, finding.algorithm, context.usage))
        .collect();

    out.push_str("\nFindings by policy outcome:\n");
    for outcome in policy::Outcome::ALL {
        let count = evaluations.iter().filter(|e| e.outcome == outcome).count();
        let _ = writeln!(out, "  {:<20}{count}", outcome.label());
    }

    out.push_str("\nFindings:\n");
    if report.findings.is_empty() {
        out.push_str("  (none)\n");
        out.push_str(POLICY_ZERO_FINDINGS);
    } else {
        let [outcome, rule, algorithm, coverage, location] =
            ["OUTCOME", "RULE", "ALGORITHM", "COVERAGE", "LOCATION"];
        let _ = writeln!(
            out,
            "  {outcome:<20}{rule:<6}{algorithm:<13}{coverage:<12}{location}"
        );
        for (finding, evaluation) in report.findings.iter().zip(&evaluations) {
            let _ = writeln!(
                out,
                "  {:<20}{:<6}{:<13}{:<12}{}:{}",
                evaluation.outcome.label(),
                evaluation.rule.label(),
                finding.algorithm.id,
                policy::Coverage::of(finding.algorithm).short(),
                display_path(&finding.path),
                finding.line,
            );
        }
    }
    write_errors(&mut out, report);

    out.push('\n');
    out.push_str(POLICY_NOTES);
    out.push('\n');
    out.push_str(POLICY_LIMITATIONS);
    out
}

fn radar(args: &[OsString]) -> Outcome {
    let (host, port, ca_file) = match parse_radar(args) {
        Ok(RadarCommand::Help) => return Outcome::success(RADAR_HELP.to_owned()),
        Ok(RadarCommand::Probe(host, port, ca_file)) => (host, port, ca_file),
        Err(first_line) => return Outcome::radar_usage_error(first_line),
    };
    match radar::probe(&host, port, ca_file) {
        Ok(report) => Outcome::success(report),
        Err(message) => Outcome::error(1, format!("error: {message}\n")),
    }
}

fn kem(args: &[OsString]) -> Outcome {
    match kem::parse(args) {
        Ok(kem::Command::Help) => Outcome::success(KEM_HELP.to_owned()),
        Ok(command) => match kem::run(&command) {
            Ok(report) => Outcome::success(report),
            Err(message) => Outcome::error(1, message),
        },
        Err(first_line) => Outcome::error(2, format!("{first_line}\n{KEM_USAGE}")),
    }
}

fn sig(args: &[OsString]) -> Outcome {
    match signature::parse(args) {
        Ok(signature::Command::Help) => Outcome::success(SIG_HELP.to_owned()),
        Ok(command) => match signature::run(&command) {
            Ok(report) => Outcome {
                stdout: report.text,
                stderr: String::new(),
                code: if report.invalid { 3 } else { 0 },
            },
            Err(message) => Outcome::error(1, message),
        },
        Err(first_line) => Outcome::error(2, format!("{first_line}\n{SIG_USAGE}")),
    }
}

fn secure(args: &[OsString]) -> Outcome {
    match secure::parse(args) {
        Ok(secure::Command::Help) => Outcome::success(SECURE_HELP.to_owned()),
        Ok(command) => match secure::run(&command) {
            Ok(report) => Outcome::success(report),
            Err(message) => Outcome::error(1, message),
        },
        Err(first_line) => Outcome::error(2, format!("{first_line}\n{SECURE_USAGE}")),
    }
}

fn proof(args: &[OsString]) -> Outcome {
    match proof::parse(args) {
        Ok(proof::Command::Help) => Outcome::success(PROOF_HELP.to_owned()),
        Ok(command) => proof::run(&command),
        Err(first_line) => Outcome::error(2, format!("{first_line}\n{PROOF_USAGE}")),
    }
}

fn ci(args: &[OsString]) -> Outcome {
    match ci::parse(args) {
        Ok(ci::Command::Help) => Outcome::success(CI_HELP.to_owned()),
        Ok(ci::Command::Gate(gate)) => ci::run(&gate),
        Err(ci::Error::Usage(first_line)) => Outcome::error(2, format!("{first_line}\n{CI_USAGE}")),
        Err(ci::Error::Profile(message)) => Outcome::error(2, message),
    }
}

fn quantum(args: &[OsString]) -> Outcome {
    match quantum::parse(args) {
        Ok(quantum::Command::Help) => Outcome::success(QUANTUM_HELP.to_owned()),
        Ok(quantum::Command::Run(qubits, gates)) => match quantum::simulate(qubits, &gates)
            .and_then(|state| quantum::render(qubits, gates.len(), &state))
        {
            Ok(report) => Outcome::success(report),
            Err(message) => Outcome::error(1, format!("error: {message}\n")),
        },
        Err(first_line) => Outcome::error(2, format!("{first_line}\n{QUANTUM_USAGE}")),
    }
}

/// Unlike `finish`, reports a failed stdout write on stderr.
fn entropy(args: &[OsString]) -> ExitCode {
    let result = match entropy::parse(args) {
        Ok(command) => entropy::run(command, ENTROPY_HELP),
        Err(first_line) => {
            return finish(Outcome::error(2, format!("{first_line}\n{ENTROPY_USAGE}")));
        }
    };
    finish(match result {
        Ok(report) => match write_stdout(&report) {
            Ok(()) => Outcome::success(String::new()),
            Err(_) => Outcome::error(1, "error: cannot write to standard output\n".to_owned()),
        },
        Err(failure) => Outcome::error(failure.code, format!("error: {}\n", failure.message)),
    })
}

/// Like `entropy`, reports a failed stdout write on stderr.
fn resilience(args: &[OsString]) -> ExitCode {
    let mut outcome = match resilience::parse(args) {
        Ok(resilience::Command::Help) => Outcome::success(RESILIENCE_HELP.to_owned()),
        Ok(resilience::Command::Run(suite)) => resilience::run(suite),
        Err(first_line) => Outcome::error(2, format!("{first_line}\n{RESILIENCE_USAGE}")),
    };
    let stdout = std::mem::take(&mut outcome.stdout);
    if write_stdout(&stdout).is_err() {
        return finish(Outcome::error(
            1,
            "error: cannot write to standard output\n".to_owned(),
        ));
    }
    finish(outcome)
}

fn lab(args: &[OsString]) -> Outcome {
    match lab::parse(args) {
        Ok(lab::Command::Help) => Outcome::success(LAB_HELP.to_owned()),
        Ok(lab::Command::Compare(scenario, runs)) => match lab::compare(scenario, runs) {
            Ok(comparison) if comparison.unexpected == 0 => Outcome::success(comparison.report),
            Ok(comparison) => Outcome {
                stdout: comparison.report,
                stderr: format!(
                    "error: {} unexpected attempt outcome(s)\n",
                    comparison.unexpected
                ),
                code: 1,
            },
            Err(message) => Outcome::error(1, format!("error: {message}\n")),
        },
        Err(first_line) => Outcome::error(2, format!("{first_line}\n{LAB_USAGE}")),
    }
}

enum RadarCommand<'a> {
    Help,
    Probe(radar::Host, u16, Option<&'a OsStr>),
}

/// Parses the arguments after `radar`; `Err` holds the first line of the
/// usage error.
fn parse_radar(args: &[OsString]) -> Result<RadarCommand<'_>, String> {
    let rejected = |what: &str, arg: &OsString| format!("{what} '{}'", escape(arg.as_bytes()));
    let Some((command, rest)) = args.split_first() else {
        return Err("error: missing radar command".to_owned());
    };
    match command.as_bytes() {
        b"--help" => {
            return match rest.first() {
                Some(extra) => Err(rejected("error: unexpected argument", extra)),
                None => Ok(RadarCommand::Help),
            };
        }
        b"probe" => {}
        _ => return Err(rejected("error: unrecognized radar command", command)),
    }
    let Some((target, options)) = rest.split_first() else {
        return Err("error: missing host argument".to_owned());
    };
    if target.as_bytes().starts_with(b"-") {
        return Err(rejected("error: unrecognized option", target));
    }
    let host = radar::parse_host(target.as_bytes()).ok_or_else(|| {
        format!(
            "{}: expected a DNS hostname or an IPv4 unicast address",
            rejected("error: invalid host", target)
        )
    })?;

    let mut port: Option<u16> = None;
    let mut ca_file: Option<&OsStr> = None;
    let mut tokens = options.iter();
    while let Some(token) = tokens.next() {
        let (name, seen) = match token.as_bytes() {
            b"--port" => ("--port", port.is_some()),
            b"--ca-file" => ("--ca-file", ca_file.is_some()),
            other if other.starts_with(b"-") => {
                return Err(rejected("error: unrecognized option", token));
            }
            _ => return Err(rejected("error: unexpected argument", token)),
        };
        if seen {
            return Err(format!("error: duplicate option '{name}'"));
        }
        let Some(value) = tokens.next() else {
            return Err(format!("error: missing value for '{name}'"));
        };
        let invalid = |expected: &str| {
            format!(
                "error: invalid value '{}' for '{name}': expected {expected}",
                escape(value.as_bytes())
            )
        };
        if name == "--port" {
            port = Some(
                radar::parse_port(value.as_bytes())
                    .ok_or_else(|| invalid("an integer from 1 to 65535"))?,
            );
        } else if value.is_empty() || value.as_bytes().starts_with(b"-") {
            return Err(invalid("a file path"));
        } else {
            ca_file = Some(value);
        }
    }
    let port = port.ok_or_else(|| "error: missing required option '--port'".to_owned())?;
    Ok(RadarCommand::Probe(host, port, ca_file))
}
