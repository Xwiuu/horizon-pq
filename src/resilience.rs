//! `resilience`: bounded local experiments that compare the expected with the
//! observed behaviour of the `kem`, `sig`, `secure` and `proof` engines under
//! controlled input changes (spec HPQ-S18, see docs/RESILIENCE.md). It performs
//! no cryptography and no provider handling of its own: the engines do the
//! operations on throwaway synthetic data inside one private temporary
//! directory, which is removed afterwards.
//!
//! An observation is taken only from an exact engine result. Anything else is
//! an infrastructure failure and stops the run.

use std::env;
use std::ffi::{OsStr, OsString};
use std::fmt::Write as _;
use std::fs::{self, DirBuilder, File, OpenOptions};
use std::io::{ErrorKind, Read, Write};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use crate::kem::{self, Provider, call, open_provider, p, shown, wrong_ciphertext_size};
use crate::migration::Usage;
use crate::policy::Profile;
use crate::{Outcome, escape, proof, secure, signature};

/// Checked before every engine operation.
const RUN_DEADLINE: Duration = Duration::from_secs(120);
const REPORT_LIMIT: usize = 8192;
/// Largest artifact read back from the workspace.
const ARTIFACT_LIMIT: u64 = 65_536;
/// The synthetic message and plaintext.
const MESSAGE: &[u8; 64] = b"HORIZON-PQ resilience synthetic data, fixed content, not secret\n";
const FIXTURE: &[u8] = b"// Synthetic fixture naming RSA-2048 and ML-KEM-768.\n";
const BUNDLE_FILES: [&str; 5] = [
    "discovery.txt",
    "migration.txt",
    "policy.txt",
    "manifest.txt",
    "manifest.sig",
];

const HEADER: &str = "\
HORIZON-PQ resilience report
Experimental local experiments on throwaway data; not cryptanalysis or a security certification.
";
const LIMITATIONS: &str = "\
Limitations:
  Bounded experiments on throwaway data with this provider only; not proof of
  security or of resistance to attacks, and not a certification.
  IMPLICIT_REJECTION is a different shared secret, not an error.
  REFUSED_BY_PROVIDER means the provider refused; it may include an internal
  provider error and alone does not prove tampering.
  REJECTED_BY_PROFILE_CHECK does not exercise authenticated decryption.
  Results vary with the provider; cryptographic artifacts are random.
  Temporary files are deleted, not securely erased.
";

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Suite {
    Kem,
    Signature,
    Secure,
    Proof,
    All,
}

const SUITES: [(&str, Suite); 5] = [
    ("kem", Suite::Kem),
    ("signature", Suite::Signature),
    ("secure", Suite::Secure),
    ("proof", Suite::Proof),
    ("all", Suite::All),
];

pub enum Command {
    Help,
    Run(Suite),
}

// ---------------------------------------------------------------- parsing

/// Parses the arguments after `resilience`; `Err` is the first line of the
/// usage error. The first problem in argument order is reported.
pub fn parse(args: &[OsString]) -> Result<Command, String> {
    let rejected = |what: &str, arg: &OsStr| format!("{what} '{}'", escape(arg.as_bytes()));
    let Some((command, rest)) = args.split_first() else {
        return Err("error: missing resilience command".to_owned());
    };
    match command.as_bytes() {
        b"--help" => match rest.first() {
            Some(extra) => Err(rejected("error: unexpected argument", extra)),
            None => Ok(Command::Help),
        },
        b"run" => {
            let mut suite = None;
            let mut args = rest.iter();
            while let Some(arg) = args.next() {
                if arg != "--suite" {
                    return Err(rejected("error: unexpected argument", arg));
                }
                if suite.is_some() {
                    return Err("error: duplicate option '--suite'".to_owned());
                }
                let value = args
                    .next()
                    .ok_or("error: missing value for '--suite'".to_owned())?;
                let found = SUITES.iter().find(|(name, _)| value == name);
                suite = Some(
                    found
                        .ok_or_else(|| rejected("error: unknown suite", value))?
                        .1,
                );
            }
            suite
                .map(Command::Run)
                .ok_or_else(|| "error: missing option '--suite'".to_owned())
        }
        _ => Err(rejected("error: unrecognized resilience command", command)),
    }
}

// -------------------------------------------------------------- scenarios

/// What one scenario observed.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Seen {
    Accepted,
    ImplicitRejection,
    RefusedByProvider,
    RejectedByLength,
    RejectedByProfile,
    RejectedByDigest,
    UnexpectedArtifact,
}

impl Seen {
    fn token(self) -> &'static str {
        match self {
            Seen::Accepted => "ACCEPTED",
            Seen::ImplicitRejection => "IMPLICIT_REJECTION",
            Seen::RefusedByProvider => "REFUSED_BY_PROVIDER",
            Seen::RejectedByLength => "REJECTED_BY_LENGTH_CHECK",
            Seen::RejectedByProfile => "REJECTED_BY_PROFILE_CHECK",
            Seen::RejectedByDigest => "REJECTED_BY_DIGEST_CHECK",
            Seen::UnexpectedArtifact => "UNEXPECTED_ARTIFACT",
        }
    }
}

struct Scenario {
    id: &'static str,
    name: &'static str,
    expected: Seen,
}

const fn scenario(id: &'static str, name: &'static str, expected: Seen) -> Scenario {
    Scenario { id, name, expected }
}

/// One suite: its scenarios in order, the first one being the control.
struct Group {
    suite: Suite,
    title: &'static str,
    scenarios: &'static [Scenario],
    run: fn(&mut Lab) -> Result<(), String>,
}

const GROUPS: [Group; 4] = [
    Group {
        suite: Suite::Kem,
        title: "[kem] ML-KEM-768",
        scenarios: &[
            scenario("K1", "valid round trip", Seen::Accepted),
            scenario(
                "K2",
                "ciphertext modified, same length",
                Seen::ImplicitRejection,
            ),
            scenario("K3", "different private key", Seen::ImplicitRejection),
            scenario(
                "K4",
                "ciphertext truncated by one byte",
                Seen::RejectedByLength,
            ),
        ],
        run: kem_suite,
    },
    Group {
        suite: Suite::Signature,
        title: "[signature] ML-DSA-65",
        scenarios: &[
            scenario("S1", "valid signature and message", Seen::Accepted),
            scenario("S2", "message modified", Seen::RefusedByProvider),
            scenario(
                "S3",
                "signature modified, same length",
                Seen::RefusedByProvider,
            ),
            scenario("S4", "different public key", Seen::RefusedByProvider),
            scenario(
                "S5",
                "signature truncated by one byte",
                Seen::RejectedByLength,
            ),
        ],
        run: signature_suite,
    },
    Group {
        suite: Suite::Secure,
        title: "[secure] CMS AuthEnvelopedData, ML-KEM-768, AES-256-GCM",
        scenarios: &[
            scenario("C1", "valid encryption and decryption", Seen::Accepted),
            scenario("C2", "encrypted content modified", Seen::RefusedByProvider),
            scenario(
                "C3",
                "envelope truncated by one byte",
                Seen::RejectedByProfile,
            ),
            scenario("C4", "different recipient", Seen::RefusedByProvider),
        ],
        run: secure_suite,
    },
    Group {
        suite: Suite::Proof,
        title: "[proof] ML-DSA-65 signed evidence bundle",
        scenarios: &[
            scenario("P1", "signed bundle verifies", Seen::Accepted),
            scenario("P2", "report modified, same size", Seen::RejectedByDigest),
            scenario(
                "P3",
                "manifest modified, still well-formed",
                Seen::RefusedByProvider,
            ),
            scenario(
                "P4",
                "signature modified, same length",
                Seen::RefusedByProvider,
            ),
            scenario("P5", "different public key", Seen::RefusedByProvider),
        ],
        run: proof_suite,
    },
];

// ----------------------------------------------------------------- the run

/// The state of one run: the workspace, the deadline and the report lines.
struct Lab {
    root: PathBuf,
    provider: Provider,
    deadline: Instant,
    /// The group in progress and how many of its scenarios completed.
    group: &'static Group,
    done: usize,
    body: String,
    completed: usize,
    unexpected: usize,
}

impl Lab {
    fn new(root: PathBuf, provider: Provider, deadline: Instant) -> Self {
        Self {
            root,
            provider,
            deadline,
            group: &GROUPS[0],
            done: 0,
            body: String::new(),
            completed: 0,
            unexpected: 0,
        }
    }

    /// Refuses to start another engine operation after the run deadline.
    fn guard(&self) -> Result<(), String> {
        if Instant::now() < self.deadline {
            Ok(())
        } else {
            Err(format!(
                "run deadline of {} seconds exceeded",
                RUN_DEADLINE.as_secs()
            ))
        }
    }

    fn path(&self, name: &str) -> PathBuf {
        self.root.join(name)
    }

    fn dir(&self, name: &str) -> Result<PathBuf, String> {
        let path = self.path(name);
        DirBuilder::new()
            .mode(0o700)
            .create(&path)
            .map_err(|_| format!("cannot create directory '{}'", shown(&path)))?;
        Ok(path)
    }

    /// Creates a new file readable only by the owner.
    fn write(&self, name: &str, bytes: &[u8]) -> Result<PathBuf, String> {
        let path = self.path(name);
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&path)
            .and_then(|mut file| file.write_all(bytes))
            .map_err(|_| format!("cannot write '{}'", shown(&path)))?;
        Ok(path)
    }

    /// One fixed provider command through the bounded call.
    fn openssl(&self, args: &[&OsStr], step: &str) -> Result<(), String> {
        self.guard()?;
        call(&self.provider.path, args, step).map(drop)
    }

    fn kem(&self, command: &kem::Command) -> Result<(), String> {
        self.guard()?;
        kem::run(command).map(drop).map_err(reason)
    }

    fn signature(&self, command: &signature::Command) -> Result<signature::Report, String> {
        self.guard()?;
        signature::run(command).map_err(reason)
    }

    fn secure(&self, command: &secure::Command) -> Result<(), String> {
        self.guard()?;
        secure::run(command).map(drop).map_err(reason)
    }

    fn proof(&self, command: &proof::Command) -> Result<(), String> {
        self.guard()?;
        let outcome = proof::run(command);
        if outcome.code == 0 {
            Ok(())
        } else {
            Err(reason(outcome.stderr))
        }
    }

    /// Records the next scenario of the group. A failed operation is
    /// attributed to it; a control that was not accepted ends the run.
    fn record(&mut self, seen: Result<Seen, String>) -> Result<(), String> {
        let scenario = &self.group.scenarios[self.done];
        let seen = seen.map_err(|message| format!("{}: {message}", scenario.id))?;
        if self.done == 0 {
            let _ = write!(self.body, "\n{}\n", self.group.title);
        }
        let result = if seen == scenario.expected {
            "EXPECTED"
        } else {
            self.unexpected += 1;
            "UNEXPECTED"
        };
        let _ = writeln!(
            self.body,
            "  {}  {:<40}  expected {}  observed {}  {result}",
            scenario.id,
            scenario.name,
            scenario.expected.token(),
            seen.token()
        );
        self.completed += 1;
        self.done += 1;
        if self.done == 1 && seen != Seen::Accepted {
            return Err(format!(
                "control {} did not observe ACCEPTED; the suite is invalid",
                scenario.id
            ));
        }
        Ok(())
    }

    /// Runs `groups` in order, stopping at the first infrastructure failure.
    fn experiments(&mut self, groups: &[&'static Group]) -> Result<(), String> {
        for group in groups {
            self.group = group;
            self.done = 0;
            (group.run)(self)?;
        }
        Ok(())
    }
}

/// The first line of an engine's error, without its prefix.
fn reason(message: String) -> String {
    let line = message.lines().next().unwrap_or_default();
    line.strip_prefix("error: ").unwrap_or(line).to_owned()
}

/// A failure of a step that is not itself a scenario.
fn setup<T>(suite: &str, result: Result<T, String>) -> Result<T, String> {
    result.map_err(|message| format!("{suite} setup: {message}"))
}

/// Whether an operation left anything in `directory`. Only a directory that
/// does not exist is known to be empty without reading it.
fn left(directory: &Path) -> Result<bool, String> {
    let failed = |_| format!("cannot read the output directory '{}'", shown(directory));
    match fs::read_dir(directory) {
        Ok(mut entries) => Ok(entries.next().transpose().map_err(failed)?.is_some()),
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(false),
        Err(error) => Err(failed(error)),
    }
}

/// The observation of a recognized rejection, which must leave no file in the
/// output directory.
fn rejected(out: &Path, seen: Seen) -> Result<Seen, String> {
    Ok(if left(out)? {
        Seen::UnexpectedArtifact
    } else {
        seen
    })
}

fn read(path: &Path) -> Result<Vec<u8>, String> {
    let mut bytes = Vec::new();
    File::open(path)
        .and_then(|file| file.take(ARTIFACT_LIMIT + 1).read_to_end(&mut bytes))
        .map_err(|_| format!("cannot read '{}'", shown(path)))?;
    if bytes.len() as u64 > ARTIFACT_LIMIT {
        return Err(format!("'{}' is unexpectedly large", shown(path)));
    }
    Ok(bytes)
}

/// A copy of `bytes` with bit 0 of the byte at `index` flipped.
fn flipped(bytes: &[u8], index: usize) -> Result<Vec<u8>, String> {
    let mut copy = bytes.to_vec();
    *copy
        .get_mut(index)
        .ok_or("artifact is too short to modify")? ^= 1;
    Ok(copy)
}

fn truncated(bytes: &[u8]) -> &[u8] {
    bytes.split_last().map_or(bytes, |(_, rest)| rest)
}

// -------------------------------------------------------------------- kem

fn kem_suite(lab: &mut Lab) -> Result<(), String> {
    let (key, other, sent) = (
        lab.path("kem.key"),
        lab.path("kem.other"),
        lab.path("kem.enc"),
    );
    let made = (|| {
        for directory in [&key, &other] {
            lab.kem(&kem::Command::Keygen(kem::Set::Kem768, directory.into()))?;
        }
        lab.kem(&kem::Command::Encaps {
            public_key: key.join("public.pem").into(),
            out_dir: sent.clone().into(),
        })?;
        let secret = read(&sent.join("shared-secret.bin"))?;
        let original = sent.join("ciphertext.bin");
        let bytes = read(&original)?;
        let modified = lab.write(
            "K2.ciphertext",
            &flipped(&bytes, bytes.len().saturating_sub(1))?,
        )?;
        let short = lab.write("K4.ciphertext", truncated(&bytes))?;
        Ok((secret, original, modified, short))
    })();
    let (secret, original, modified, short) = setup("kem", made)?;
    let private = key.join("private.pem");
    let other = other.join("private.pem");
    for (id, private, ciphertext) in [
        ("K1", &private, &original),
        ("K2", &private, &modified),
        ("K3", &other, &original),
        ("K4", &private, &short),
    ] {
        let seen = decapsulate(lab, id, private, ciphertext, &secret);
        lab.record(seen)?;
    }
    Ok(())
}

/// Decapsulation uses implicit rejection, so a completed operation is judged
/// by comparing its secret with the sender's.
fn decapsulate(
    lab: &Lab,
    id: &str,
    private: &Path,
    ciphertext: &Path,
    sent: &[u8],
) -> Result<Seen, String> {
    let out = lab.path(&format!("{id}.out"));
    let size = read(ciphertext)?.len() as u64;
    lab.guard()?;
    let result = kem::run(&kem::Command::Decaps {
        private_key: private.into(),
        ciphertext: ciphertext.into(),
        out_dir: out.clone().into(),
    });
    match result {
        Ok(_) if read(&out.join("shared-secret.bin"))? == sent => Ok(Seen::Accepted),
        Ok(_) => Ok(Seen::ImplicitRejection),
        Err(message) => {
            let message = reason(message);
            if message == wrong_ciphertext_size(kem::Set::Kem768, size) {
                rejected(&out, Seen::RejectedByLength)
            } else {
                Err(message)
            }
        }
    }
}

// -------------------------------------------------------------- signature

fn signature_keys(lab: &Lab, name: &str) -> Result<PathBuf, String> {
    let directory = lab.path(name);
    lab.signature(&signature::Command::Keygen(
        signature::Set::Dsa65,
        directory.clone().into(),
    ))?;
    Ok(directory)
}

fn signature_suite(lab: &mut Lab) -> Result<(), String> {
    let made = (|| {
        let key = signature_keys(lab, "sig.key")?;
        let other = signature_keys(lab, "sig.other")?;
        let message = lab.write("message", MESSAGE)?;
        let signed = lab.path("sig.signed");
        lab.signature(&signature::Command::Sign {
            private_key: key.join("private.pem").into(),
            input: message.clone().into(),
            out_dir: signed.clone().into(),
        })?;
        let original = signed.join("signature.bin");
        let bytes = read(&original)?;
        let changed = lab.write("S2.message", &flipped(MESSAGE, 0)?)?;
        let modified = lab.write("S3.signature", &flipped(&bytes, 0)?)?;
        let short = lab.write("S5.signature", truncated(&bytes))?;
        let public = key.join("public.pem");
        let other = other.join("public.pem");
        Ok([
            (public.clone(), message.clone(), original.clone()),
            (public.clone(), changed, original.clone()),
            (public.clone(), message.clone(), modified),
            (other, message.clone(), original),
            (public, message, short),
        ])
    })();
    for (public, message, signature) in setup("signature", made)? {
        let seen = verify_signature(lab, &public, &message, &signature);
        lab.record(seen)?;
    }
    Ok(())
}

fn verify_signature(
    lab: &Lab,
    public: &Path,
    message: &Path,
    signature: &Path,
) -> Result<Seen, String> {
    let report = lab.signature(&signature::Command::Verify {
        public_key: public.into(),
        input: message.into(),
        signature: signature.into(),
    })?;
    Ok(match report.rejection {
        None => Seen::Accepted,
        Some(signature::Rejection::Provider) => Seen::RefusedByProvider,
        Some(signature::Rejection::Length) => Seen::RejectedByLength,
    })
}

// ----------------------------------------------------------------- secure

/// A throwaway ML-KEM-768 recipient certificate under `ca`, and its key.
fn recipient(lab: &Lab, ca: (&Path, &Path), name: &str) -> Result<(PathBuf, PathBuf), String> {
    let key = lab.write(&format!("{name}.key"), b"")?;
    let public = lab.write(&format!("{name}.pub"), b"")?;
    let cert = lab.write(&format!("{name}.pem"), b"")?;
    lab.openssl(
        &[
            "genpkey".as_ref(),
            "-algorithm".as_ref(),
            "ML-KEM-768".as_ref(),
            "-out".as_ref(),
            p(&key),
        ],
        "recipient key generation",
    )?;
    lab.openssl(
        &[
            "pkey".as_ref(),
            "-in".as_ref(),
            p(&key),
            "-pubout".as_ref(),
            "-out".as_ref(),
            p(&public),
        ],
        "recipient public key extraction",
    )?;
    lab.openssl(
        &[
            "x509".as_ref(),
            "-new".as_ref(),
            "-force_pubkey".as_ref(),
            p(&public),
            "-CA".as_ref(),
            p(ca.0),
            "-CAkey".as_ref(),
            p(ca.1),
            "-subj".as_ref(),
            "/CN=horizon-pq resilience recipient".as_ref(),
            "-days".as_ref(),
            "1".as_ref(),
            "-out".as_ref(),
            p(&cert),
        ],
        "recipient certificate creation",
    )?;
    Ok((cert, key))
}

fn secure_suite(lab: &mut Lab) -> Result<(), String> {
    let made = (|| {
        let ca_key = lab.write("ca.key", b"")?;
        let ca = lab.write("ca.pem", b"")?;
        lab.openssl(
            &[
                "genpkey".as_ref(),
                "-algorithm".as_ref(),
                "ML-DSA-65".as_ref(),
                "-out".as_ref(),
                p(&ca_key),
            ],
            "authority key generation",
        )?;
        lab.openssl(
            &[
                "req".as_ref(),
                "-new".as_ref(),
                "-x509".as_ref(),
                "-key".as_ref(),
                p(&ca_key),
                "-subj".as_ref(),
                "/CN=horizon-pq resilience authority".as_ref(),
                "-days".as_ref(),
                "1".as_ref(),
                "-out".as_ref(),
                p(&ca),
            ],
            "authority certificate creation",
        )?;
        let first = recipient(lab, (&ca, &ca_key), "a")?;
        let second = recipient(lab, (&ca, &ca_key), "b")?;
        let plaintext = lab.write("plaintext", MESSAGE)?;
        let encrypted = lab.path("secure.enc");
        lab.secure(&secure::Command::Encrypt {
            recipient: first.0.clone().into(),
            input: plaintext.into(),
            out_dir: encrypted.clone().into(),
        })?;
        let original = encrypted.join("envelope.der");
        let bytes = read(&original)?;
        // The profile check fixes a 2-byte header and a 16-byte tag after the
        // encrypted content, so this is its last byte.
        let modified = lab.write(
            "C2.envelope",
            &flipped(&bytes, bytes.len().saturating_sub(19))?,
        )?;
        let short = lab.write("C3.envelope", truncated(&bytes))?;
        Ok((first, second, original, modified, short))
    })();
    let (first, second, original, modified, short) = setup("secure", made)?;
    for (id, (cert, key), envelope) in [
        ("C1", &first, &original),
        ("C2", &first, &modified),
        ("C3", &first, &short),
        ("C4", &second, &original),
    ] {
        let seen = decrypt(lab, id, cert, key, envelope);
        lab.record(seen)?;
    }
    Ok(())
}

fn decrypt(lab: &Lab, id: &str, cert: &Path, key: &Path, envelope: &Path) -> Result<Seen, String> {
    let out = lab.path(&format!("{id}.out"));
    let mut rejection = None;
    lab.guard()?;
    let result = secure::decrypt_observed(
        cert.as_os_str(),
        key.as_os_str(),
        envelope.as_os_str(),
        out.as_os_str(),
        &mut rejection,
    );
    let Err(message) = result else {
        if id == "C1" && read(&out.join("plaintext.bin"))? != MESSAGE {
            return Err("the recovered plaintext differs from the original".to_owned());
        }
        return Ok(Seen::Accepted);
    };
    let seen = match rejection {
        // Exit 0: the structure differs. Exit 1 counts only with a parse error
        // on stderr: it also means an I/O or resource failure of the provider.
        Some(secure::Rejection::Profile {
            status: Some(0), ..
        })
        | Some(secure::Rejection::Profile {
            status: Some(1),
            parse_error: true,
        }) => Seen::RejectedByProfile,
        // openssl-cms(1): 4 is "error decrypting or verifying the message".
        Some(secure::Rejection::Decryption(Some(4))) => Seen::RefusedByProvider,
        _ => return Err(reason(message)),
    };
    rejected(&out, seen)
}

// ------------------------------------------------------------------ proof

/// A private copy of the signed bundle with `change` applied to `file`.
fn altered_bundle(
    lab: &Lab,
    signed: &Path,
    id: &str,
    file: &str,
    change: fn(&[u8]) -> Result<Vec<u8>, String>,
) -> Result<PathBuf, String> {
    let name = format!("{id}.bundle");
    let copy = lab.dir(&name)?;
    for entry in BUNDLE_FILES {
        let mut bytes = read(&signed.join(entry))?;
        if entry == file {
            bytes = change(&bytes)?;
        }
        lab.write(&format!("{name}/{entry}"), &bytes)?;
    }
    Ok(copy)
}

/// The last byte before the final newline of a report.
fn change_report(bytes: &[u8]) -> Result<Vec<u8>, String> {
    flipped(bytes, bytes.len().saturating_sub(2))
}

/// One hex digit of the last artifact digest, which stays a hex digit.
fn change_manifest(bytes: &[u8]) -> Result<Vec<u8>, String> {
    let mut copy = bytes.to_vec();
    let digit = copy
        .len()
        .checked_sub(2)
        .and_then(|index| copy.get_mut(index))
        .ok_or("artifact is too short to modify")?;
    *digit = if *digit == b'0' { b'1' } else { b'0' };
    Ok(copy)
}

fn change_signature(bytes: &[u8]) -> Result<Vec<u8>, String> {
    flipped(bytes, 0)
}

fn proof_suite(lab: &mut Lab) -> Result<(), String> {
    let made = (|| {
        let fixture = lab.dir("fixture")?;
        lab.write("fixture/sample.rs", FIXTURE)?;
        let bundle = lab.path("bundle");
        lab.proof(&proof::Command::Create {
            directory: fixture.into(),
            policy: Profile::PqTransition,
            usage: Usage::Unknown,
            scenario: None,
            out_dir: bundle.clone().into(),
        })?;
        let key = signature_keys(lab, "proof.key")?;
        let other = signature_keys(lab, "proof.other")?;
        let signed = lab.path("proof.signed");
        lab.proof(&proof::Command::Sign {
            bundle: bundle.into(),
            private_key: key.join("private.pem").into(),
            out_dir: signed.clone().into(),
        })?;
        let report = altered_bundle(lab, &signed, "P2", "discovery.txt", change_report)?;
        let manifest = altered_bundle(lab, &signed, "P3", "manifest.txt", change_manifest)?;
        let signature = altered_bundle(lab, &signed, "P4", "manifest.sig", change_signature)?;
        let public = key.join("public.pem");
        Ok([
            ("P1", signed.clone(), public.clone()),
            ("P2", report, public.clone()),
            ("P3", manifest, public.clone()),
            ("P4", signature, public),
            ("P5", signed, other.join("public.pem")),
        ])
    })();
    for (id, bundle, public) in setup("proof", made)? {
        let seen = verify_bundle(lab, id, &bundle, &public);
        lab.record(seen)?;
    }
    Ok(())
}

fn verify_bundle(lab: &Lab, id: &str, bundle: &Path, public: &Path) -> Result<Seen, String> {
    let snapshots = lab.dir(&format!("{id}.snapshot"))?;
    let mut rejection = None;
    lab.guard()?;
    let result = proof::verify_in(
        bundle.as_os_str(),
        public.as_os_str(),
        &snapshots,
        &mut rejection,
    );
    let Err(message) = result else {
        return Ok(Seen::Accepted);
    };
    let seen = match rejection {
        Some(proof::Rejection::Signature) => Seen::RefusedByProvider,
        Some(proof::Rejection::SignatureLength | proof::Rejection::ReportSize) => {
            Seen::RejectedByLength
        }
        Some(proof::Rejection::ReportDigest) => Seen::RejectedByDigest,
        None => return Err(reason(message)),
    };
    rejected(&snapshots, seen)
}

// -------------------------------------------------------------- execution

/// The private directory of one run, created exclusively.
fn workspace() -> Result<PathBuf, String> {
    let base = env::temp_dir();
    if !base.is_absolute() {
        return Err("temporary directory is not an absolute path".to_owned());
    }
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_nanos());
    let path = base.join(format!("horizon-pq-resilience-{}-{nanos}", process::id()));
    let failed = || format!("cannot create the temporary workspace '{}'", shown(&path));
    DirBuilder::new()
        .mode(0o700)
        .create(&path)
        .map_err(|_| failed())?;
    let private =
        fs::metadata(&path).is_ok_and(|metadata| metadata.permissions().mode() & 0o777 == 0o700);
    if private {
        Ok(path)
    } else {
        let _ = fs::remove_dir(&path);
        Err(failed())
    }
}

/// Runs a suite. Only a provider that cannot be opened gives no report.
pub fn run(suite: Suite) -> Outcome {
    let deadline = Instant::now() + RUN_DEADLINE;
    let provider = match open_provider() {
        Ok(provider) => provider,
        Err(message) => return Outcome::error(1, format!("error: {message}\n")),
    };
    let groups: Vec<&'static Group> = GROUPS
        .iter()
        .filter(|group| suite == Suite::All || suite == group.suite)
        .collect();
    let total: usize = groups.iter().map(|group| group.scenarios.len()).sum();
    let name = SUITES
        .iter()
        .find(|(_, known)| *known == suite)
        .map_or("", |(name, _)| name);
    let version = provider.version.clone();

    let mut lab = Lab::new(PathBuf::new(), provider, deadline);
    let mut errors = String::new();
    match workspace() {
        Ok(root) => {
            lab.root = root;
            if let Err(message) = lab.experiments(&groups) {
                let _ = writeln!(errors, "error: {message}");
            }
            if fs::remove_dir_all(&lab.root).is_err() {
                let _ = writeln!(
                    errors,
                    "error: cannot remove the temporary workspace '{}'",
                    shown(&lab.root)
                );
            }
        }
        Err(message) => {
            let _ = writeln!(errors, "error: {message}");
        }
    }

    let status = if errors.is_empty() {
        "COMPLETE"
    } else {
        "INCOMPLETE"
    };
    let report = format!(
        "{HEADER}Suite: {name}\nProvider: {version}\n{}\n\
         Scenarios completed: {} of {total}\nExpected observations: {}\n\
         Unexpected observations: {}\nStatus: {status}\n{LIMITATIONS}",
        lab.body,
        lab.completed,
        lab.completed - lab.unexpected,
        lab.unexpected
    );
    if report.len() > REPORT_LIMIT {
        return Outcome::error(1, format!("error: report exceeds {REPORT_LIMIT} bytes\n"));
    }
    let code = if !errors.is_empty() {
        1
    } else if lab.unexpected > 0 {
        3
    } else {
        0
    };
    Outcome {
        stdout: report,
        stderr: errors,
        code,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn no_engine_operation_starts_after_the_run_deadline() {
        let provider = open_provider().expect("provider");
        let root = env::temp_dir().join(format!("hpq-resilience-unit-{}", process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir(&root).expect("create");
        let mut lab = Lab::new(root.clone(), provider, Instant::now());
        let groups: Vec<&'static Group> = GROUPS.iter().collect();
        let result = lab.experiments(&groups);
        let untouched = left(&root) == Ok(false);
        let _ = fs::remove_dir_all(&root);
        assert_eq!(
            result,
            Err("kem setup: run deadline of 120 seconds exceeded".to_owned())
        );
        assert_eq!(lab.completed, 0);
        assert!(untouched);
    }
}
