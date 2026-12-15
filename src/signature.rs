//! ML-DSA key generation, signing and verification through the OpenSSL
//! provider. HORIZON-PQ performs no cryptography: the provider generates keys,
//! signs and verifies, and writes every key and signature straight into files
//! this module pre-created with private modes. Rust never reads private key
//! bytes, signature bytes or message contents. The artifact safety machinery is
//! shared with the `kem` module. See `docs/SIGNATURE.md`.

use std::ffi::{OsStr, OsString};
use std::io::Read;
use std::os::unix::ffi::OsStrExt;

use crate::kem::{
    HEADER_READ, Provider, check_input, check_out_dir, open_provider, p, scan, shown, take,
    unexpected, within,
};
use crate::{escape, registry};

/// Largest key file or signature file accepted.
pub(crate) const KEY_LIMIT: u64 = 16_384;
/// Largest message accepted (16 MiB).
const MESSAGE_LIMIT: u64 = 16_777_216;
const SUPPORTED: &str = "ML-DSA-44, ML-DSA-65, ML-DSA-87";
pub(crate) const VERIFIED: &[u8] = b"Signature Verified Successfully\n";
pub(crate) const REFUSED: &[u8] = b"Signature Verification Failure\n";

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Set {
    Dsa44,
    Dsa65,
    Dsa87,
}

impl Set {
    const ALL: [Set; 3] = [Set::Dsa44, Set::Dsa65, Set::Dsa87];

    pub(crate) fn name(self) -> &'static str {
        match self {
            Set::Dsa44 => "ML-DSA-44",
            Set::Dsa65 => "ML-DSA-65",
            Set::Dsa87 => "ML-DSA-87",
        }
    }

    pub(crate) fn signature_size(self) -> u64 {
        match self {
            Set::Dsa44 => 2420,
            Set::Dsa65 => 3309,
            Set::Dsa87 => 4627,
        }
    }

    /// The set named by the first line of `pkey -text_pub`.
    fn from_type_line(line: &[u8]) -> Option<Set> {
        Set::ALL
            .into_iter()
            .find(|set| line.strip_suffix(b" Public-Key:") == Some(set.name().as_bytes()))
    }
}

pub enum Command {
    Help,
    Keygen(Set, OsString),
    Sign {
        private_key: OsString,
        input: OsString,
        out_dir: OsString,
    },
    Verify {
        public_key: OsString,
        input: OsString,
        signature: OsString,
    },
}

/// A finished operation: the stdout report and whether the outcome is INVALID
/// (exit status 3).
pub struct Report {
    pub text: String,
    pub invalid: bool,
    /// Which check produced an INVALID outcome.
    pub(crate) rejection: Option<Rejection>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Rejection {
    Length,
    Provider,
}

// ---------------------------------------------------------------- parsing

/// Parses the arguments after `sig`; `Err` is the first line of the usage
/// error.
pub fn parse(args: &[OsString]) -> Result<Command, String> {
    let Some((first, rest)) = args.split_first() else {
        return Err("error: missing sig command".to_owned());
    };
    match first.as_bytes() {
        b"--help" => match rest.first() {
            None => Ok(Command::Help),
            Some(extra) => Err(unexpected(extra)),
        },
        b"keygen" => {
            let (algorithm, mut values) = scan(rest, &["--out-dir"], true)?;
            let algorithm = algorithm.ok_or("error: missing algorithm")?;
            let out_dir = take(&mut values, 0, "--out-dir")?;
            Ok(Command::Keygen(parse_algorithm(&algorithm)?, out_dir))
        }
        b"sign" => {
            let names = ["--private-key", "--input", "--out-dir"];
            let (_, mut values) = scan(rest, &names, false)?;
            Ok(Command::Sign {
                private_key: take(&mut values, 0, names[0])?,
                input: take(&mut values, 1, names[1])?,
                out_dir: take(&mut values, 2, names[2])?,
            })
        }
        b"verify" => {
            let names = ["--public-key", "--input", "--signature"];
            let (_, mut values) = scan(rest, &names, false)?;
            Ok(Command::Verify {
                public_key: take(&mut values, 0, names[0])?,
                input: take(&mut values, 1, names[1])?,
                signature: take(&mut values, 2, names[2])?,
            })
        }
        _ => Err(format!(
            "error: unrecognized sig command '{}'",
            escape(first.as_bytes())
        )),
    }
}

fn parse_algorithm(arg: &OsStr) -> Result<Set, String> {
    let algorithm = arg
        .to_str()
        .and_then(registry::find)
        .ok_or_else(|| format!("error: unknown algorithm '{}'", escape(arg.as_bytes())))?;
    Set::ALL
        .into_iter()
        .find(|set| set.name() == algorithm.id)
        .ok_or_else(|| {
            format!(
                "error: unsupported algorithm for sig: '{}' (supported: {SUPPORTED})",
                algorithm.id
            )
        })
}

// -------------------------------------------------------------- execution

/// Runs a parsed operation. `Ok` is the stdout report, `Err` the complete
/// stderr text.
pub fn run(command: &Command) -> Result<Report, String> {
    let result = match command {
        Command::Help => unreachable!("help is printed by the caller"),
        Command::Keygen(set, out_dir) => keygen(*set, out_dir),
        Command::Sign {
            private_key,
            input,
            out_dir,
        } => sign(private_key, input, out_dir),
        Command::Verify {
            public_key,
            input,
            signature,
        } => verify(public_key, input, signature),
    };
    result.map_err(|message| format!("error: {message}\n"))
}

fn done(text: String) -> Result<Report, String> {
    Ok(Report {
        text,
        invalid: false,
        rejection: None,
    })
}

/// The parameter set named by the first stdout line of a `pkey -text_pub`
/// run, or `None` when the key is not an ML-DSA key. Only that line is used.
pub(crate) fn key_set(provider: &Provider, args: &[&OsStr]) -> Result<Option<Set>, String> {
    let finished = crate::kem::call(&provider.path, args, "key type check")?;
    let line = finished
        .stdout
        .split(|byte| *byte == b'\n')
        .next()
        .unwrap_or_default();
    Ok(Set::from_type_line(line))
}

fn keygen(set: Set, out_dir: &OsStr) -> Result<Report, String> {
    let out = check_out_dir(out_dir)?;
    let provider = open_provider()?;
    within(out, |ws| {
        let private = ws.precreate("private.pem")?;
        let public = ws.precreate("public.pem")?;
        crate::kem::call(
            &provider.path,
            &[
                "genpkey".as_ref(),
                "-algorithm".as_ref(),
                set.name().as_ref(),
                "-outform".as_ref(),
                "PEM".as_ref(),
                "-out".as_ref(),
                p(&private),
            ],
            "key generation",
        )?;
        ws.artifact("private.pem")?;
        crate::kem::call(
            &provider.path,
            &[
                "pkey".as_ref(),
                "-inform".as_ref(),
                "PEM".as_ref(),
                "-passin".as_ref(),
                "pass:".as_ref(),
                "-in".as_ref(),
                p(&private),
                "-pubout".as_ref(),
                "-outform".as_ref(),
                "PEM".as_ref(),
                "-out".as_ref(),
                p(&public),
            ],
            "public key extraction",
        )?;
        ws.artifact("public.pem")?;
        let checked = key_set(
            &provider,
            &[
                "pkey".as_ref(),
                "-pubin".as_ref(),
                "-inform".as_ref(),
                "PEM".as_ref(),
                "-in".as_ref(),
                p(&public),
                "-text_pub".as_ref(),
                "-noout".as_ref(),
            ],
        )?;
        if checked != Some(set) {
            return Err("provider produced an invalid public.pem".to_owned());
        }
        let public_size = ws.artifact("public.pem")?;
        ws.verify_private()?;
        let d = shown(&ws.dir);
        Ok(format!(
            "{}Output directory: {d} (mode 0700)\n\
             Private key file: {d}/private.pem (PKCS#8 PEM, unencrypted, mode 0600)\n\
             Public key file: {d}/public.pem ({public_size} bytes, mode 0600)\n\
             Status: COMPLETE\n{}",
            header("key generation", "keygen", set, &provider),
            limitations(false)
        ))
    })
    .and_then(done)
}

fn sign(private_key: &OsStr, input: &OsStr, out_dir: &OsStr) -> Result<Report, String> {
    // The private key is validated by the provider only; Rust never reads it,
    // and never reads the message either.
    let private = check_input(private_key, "private key", KEY_LIMIT)?;
    let message = check_input(input, "input", MESSAGE_LIMIT)?;
    let out = check_out_dir(out_dir)?;
    let provider = open_provider()?;
    let set = key_set(
        &provider,
        &[
            "pkey".as_ref(),
            "-inform".as_ref(),
            "PEM".as_ref(),
            "-passin".as_ref(),
            "pass:".as_ref(),
            "-in".as_ref(),
            p(&private.path),
            "-text_pub".as_ref(),
            "-noout".as_ref(),
        ],
    )?
    .ok_or("private key is not an ML-DSA key")?;
    within(out, |ws| {
        let signature = ws.precreate("signature.bin")?;
        crate::kem::call(
            &provider.path,
            &[
                "pkeyutl".as_ref(),
                "-sign".as_ref(),
                "-rawin".as_ref(),
                "-keyform".as_ref(),
                "PEM".as_ref(),
                "-passin".as_ref(),
                "pass:".as_ref(),
                "-inkey".as_ref(),
                p(&private.path),
                "-in".as_ref(),
                p(&message.path),
                "-out".as_ref(),
                p(&signature),
            ],
            "signing",
        )?;
        let size = ws.artifact_of_size("signature.bin", set.signature_size())?;
        ws.verify_private()?;
        let d = shown(&ws.dir);
        Ok(format!(
            "{}Private key: {}\nInput: {} ({} bytes)\nOutput directory: {d} (mode 0700)\n\
             Signature file: {d}/signature.bin ({size} bytes, mode 0600)\n\
             Signing mode: pure ML-DSA, empty context, hedged (randomized)\n\
             Status: COMPLETE\n{}",
            header("signing", "sign", set, &provider),
            shown(&private.path),
            shown(&message.path),
            message.size,
            limitations(false)
        ))
    })
    .and_then(done)
}

/// Opens a public key file and checks that it is a PEM public key. The
/// check is needed because the provider accepts a private PEM as a public key.
pub(crate) fn public_pem(arg: &OsStr) -> Result<crate::kem::Input, String> {
    let mut public = check_input(arg, "public key", KEY_LIMIT)?;
    let mut head = Vec::new();
    // A failed read leaves `head` short, which the header check rejects.
    let _ = (&mut public.file).take(HEADER_READ).read_to_end(&mut head);
    let pem = head.starts_with(b"-----BEGIN PUBLIC KEY-----\n")
        || head.starts_with(b"-----BEGIN PUBLIC KEY-----\r\n");
    if !pem {
        return Err(format!(
            "public key '{}' is not a PEM public key",
            shown(&public.path)
        ));
    }
    Ok(public)
}

fn verify(public_key: &OsStr, input: &OsStr, signature: &OsStr) -> Result<Report, String> {
    let public = public_pem(public_key)?;
    let message = check_input(input, "input", MESSAGE_LIMIT)?;
    let sig = check_input(signature, "signature", KEY_LIMIT)?;
    let provider = open_provider()?;
    let set = key_set(
        &provider,
        &[
            "pkey".as_ref(),
            "-pubin".as_ref(),
            "-inform".as_ref(),
            "PEM".as_ref(),
            "-in".as_ref(),
            p(&public.path),
            "-text_pub".as_ref(),
            "-noout".as_ref(),
        ],
    )?
    .ok_or("public key is not an ML-DSA key")?;
    let refusal = if sig.size != set.signature_size() {
        Some((
            Rejection::Length,
            format!(
                "signature is {} bytes; {} signatures are {} bytes",
                sig.size,
                set.name(),
                set.signature_size()
            ),
        ))
    } else {
        let finished = crate::kem::call_any(
            &provider.path,
            &[
                "pkeyutl".as_ref(),
                "-verify".as_ref(),
                "-rawin".as_ref(),
                "-pubin".as_ref(),
                "-keyform".as_ref(),
                "PEM".as_ref(),
                "-inkey".as_ref(),
                p(&public.path),
                "-in".as_ref(),
                p(&message.path),
                "-sigfile".as_ref(),
                p(&sig.path),
            ],
            "verification",
        )?;
        match (finished.status.code(), finished.stdout.as_slice()) {
            (Some(0), VERIFIED) => None,
            (Some(1), REFUSED) => Some((
                Rejection::Provider,
                "the provider reported a verification failure".to_owned(),
            )),
            _ => return Err("provider operation failed: verification".to_owned()),
        }
    };
    let outcome = match &refusal {
        None => "Outcome: VALID\n".to_owned(),
        Some((_, reason)) => format!("Outcome: INVALID\nReason: {reason}\n"),
    };
    Ok(Report {
        text: format!(
            "{}Public key: {}\nInput: {} ({} bytes)\nSignature: {} ({} bytes)\n{outcome}{}",
            header("verification", "verify", set, &provider),
            shown(&public.path),
            shown(&message.path),
            message.size,
            shown(&sig.path),
            sig.size,
            limitations(true)
        ),
        invalid: refusal.is_some(),
        rejection: refusal.map(|(rejection, _)| rejection),
    })
}

fn header(title: &str, operation: &str, set: Set, provider: &Provider) -> String {
    format!(
        "HORIZON-PQ ML-DSA {title}\nOperation: {operation}\nAlgorithm: {}\nProvider: {} ({})\n",
        set.name(),
        provider.version,
        shown(&provider.path)
    )
}

fn limitations(verify: bool) -> String {
    let mut out = String::from("\nLimitations:\n");
    if verify {
        out.push_str(
            "  A VALID outcome means only that the signature verifies for this input under\n\
             \x20 this public key; INVALID also covers a failure inside the provider's\n\
             \x20 verification call.\n",
        );
    }
    out.push_str(
        "  A signature does not establish the signer's real-world identity,\n\
         \x20 certificate trust, authorization or confidentiality.\n\
         \x20 The private key is stored unencrypted; file permissions alone do not\n\
         \x20 provide comprehensive key protection. Files are not securely erased.\n\
         \x20 The ML-DSA primitive is provided by OpenSSL; HORIZON-PQ implements no\n\
         \x20 cryptography and claims no FIPS 140 module validation. Experimental: not\n\
         \x20 qualified for production cryptographic protection.\n",
    );
    out
}
