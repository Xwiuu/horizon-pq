//! Authenticated file encryption and decryption as one fixed CMS profile:
//! AuthEnvelopedData with one ML-KEM-768 KEMRecipientInfo (RFC 9629, RFC 9936),
//! HKDF-SHA-256, AES-256 key wrap and AES-256-GCM, through the OpenSSL
//! provider. HORIZON-PQ performs no cryptography and parses no general ASN.1:
//! it checks the envelope against a fixed template of the provider's own
//! structure dump, stages recovered plaintext privately and publishes it only
//! after authentication succeeded. See `docs/SECURE_DATA.md`.

use std::ffi::{OsStr, OsString};
use std::fs;
use std::io::{self, Read};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;

use crate::escape;
use crate::kem::{
    HEADER_READ, Input, Provider, Workspace, call, call_any, check_input, check_out_dir,
    open_provider, p, scan, shown, take, unexpected, within,
};

/// Largest recipient certificate file accepted.
const CERT_LIMIT: u64 = 65_536;
/// Largest private key file accepted.
const KEY_LIMIT: u64 = 16_384;
/// Largest plaintext accepted (16 MiB).
const PLAINTEXT_LIMIT: u64 = 16_777_216;
/// Largest envelope accepted (17 MiB).
const ENVELOPE_LIMIT: u64 = 17_825_792;

const PROFILE: &str = "CMS AuthEnvelopedData; KEMRecipientInfo ML-KEM-768; HKDF-SHA256; AES-256 key wrap; AES-256-GCM";
const DECRYPT_FAILED: &str =
    "decryption failed: the envelope could not be authenticated or decrypted with this key";
const PROFILE_REJECTED: &str = "envelope does not match the required CMS profile";
const PRODUCED_OFF_PROFILE: &str =
    "provider produced an envelope that does not match the required CMS profile";
const PUBLIC_KEY_HEADER: &[u8] = b"-----BEGIN PUBLIC KEY-----\n";
const KEY_TYPE_LINE: &[u8] = b"ML-KEM-768 Public-Key:";
const USAGE_RESTRICTED: [&[u8]; 2] = [
    b"X509v3 Key Usage: critical\n    Key Encipherment\n",
    b"X509v3 Key Usage: \n    Key Encipherment\n",
];

pub enum Command {
    Help,
    Encrypt {
        recipient: OsString,
        input: OsString,
        out_dir: OsString,
    },
    Decrypt {
        recipient: OsString,
        private_key: OsString,
        input: OsString,
        out_dir: OsString,
    },
}

/// The step that rejected a decryption, with the provider's exit status
/// (`None`: ended by a signal). `parse_error` is true only when the provider's
/// stderr consisted solely of ASN.1 parse errors (see `is_parse_error`).
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Rejection {
    Profile {
        status: Option<i32>,
        parse_error: bool,
    },
    Decryption(Option<i32>),
}

// ---------------------------------------------------------------- parsing

/// Parses the arguments after `secure`; `Err` is the first line of the usage
/// error.
pub fn parse(args: &[OsString]) -> Result<Command, String> {
    let Some((first, rest)) = args.split_first() else {
        return Err("error: missing secure command".to_owned());
    };
    match first.as_bytes() {
        b"--help" => match rest.first() {
            None => Ok(Command::Help),
            Some(extra) => Err(unexpected(extra)),
        },
        b"encrypt" => {
            let names = ["--recipient", "--input", "--out-dir"];
            let (_, mut values) = scan(rest, &names, false)?;
            Ok(Command::Encrypt {
                recipient: take(&mut values, 0, names[0])?,
                input: take(&mut values, 1, names[1])?,
                out_dir: take(&mut values, 2, names[2])?,
            })
        }
        b"decrypt" => {
            let names = ["--recipient", "--private-key", "--input", "--out-dir"];
            let (_, mut values) = scan(rest, &names, false)?;
            Ok(Command::Decrypt {
                recipient: take(&mut values, 0, names[0])?,
                private_key: take(&mut values, 1, names[1])?,
                input: take(&mut values, 2, names[2])?,
                out_dir: take(&mut values, 3, names[3])?,
            })
        }
        _ => Err(format!(
            "error: unrecognized secure command '{}'",
            escape(first.as_bytes())
        )),
    }
}

// -------------------------------------------------------------- execution

/// Runs a parsed operation. `Ok` is the stdout report, `Err` the complete
/// stderr text.
pub fn run(command: &Command) -> Result<String, String> {
    let result = match command {
        Command::Help => unreachable!("help is printed by the caller"),
        Command::Encrypt {
            recipient,
            input,
            out_dir,
        } => encrypt(recipient, input, out_dir),
        Command::Decrypt {
            recipient,
            private_key,
            input,
            out_dir,
        } => decrypt(recipient, private_key, input, out_dir, &mut None),
    };
    result.map_err(|message| format!("error: {message}\n"))
}

/// `secure decrypt` for a caller that must tell a rejection from a failure.
pub(crate) fn decrypt_observed(
    recipient: &OsStr,
    private_key: &OsStr,
    input: &OsStr,
    out_dir: &OsStr,
    rejection: &mut Option<Rejection>,
) -> Result<(), String> {
    decrypt(recipient, private_key, input, out_dir, rejection).map(drop)
}

/// The recipient certificate file: bounded, regular, and starting with the
/// PEM certificate header. Rust reads only that header.
fn check_certificate(arg: &OsStr) -> Result<Input, String> {
    let mut input = check_input(arg, "recipient certificate", CERT_LIMIT)?;
    let mut head = Vec::new();
    // A failed read leaves `head` short, which the header check rejects.
    let _ = (&mut input.file).take(HEADER_READ).read_to_end(&mut head);
    let pem = head.starts_with(b"-----BEGIN CERTIFICATE-----\n")
        || head.starts_with(b"-----BEGIN CERTIFICATE-----\r\n");
    if pem {
        Ok(input)
    } else {
        Err(format!(
            "recipient certificate '{}' is not a PEM certificate",
            shown(&input.path)
        ))
    }
}

/// The recipient public key as the provider extracts it from the certificate
/// (kept for the private key comparison) and the key usage label.
struct Recipient {
    public_key: Vec<u8>,
    usage: &'static str,
}

/// Checks the certificate through the provider: ML-KEM-768 key, and no key
/// usage or keyEncipherment as the only usage (RFC 9935 section 5).
fn inspect_certificate(
    provider: &Provider,
    cert: &Path,
    ws: &mut Workspace,
) -> Result<Recipient, String> {
    let public = ws.precreate(".recipient-public.pem")?;
    let extracted = call(
        &provider.path,
        &[
            "x509".as_ref(),
            "-in".as_ref(),
            p(cert),
            "-noout".as_ref(),
            "-pubkey".as_ref(),
        ],
        "recipient public key extraction",
    )?;
    if !extracted.stdout.starts_with(PUBLIC_KEY_HEADER) {
        return Err("provider produced an invalid recipient public key".to_owned());
    }
    fs::write(&public, &extracted.stdout)
        .map_err(|_| format!("cannot write '{}'", shown(&public)))?;
    let typed = call(
        &provider.path,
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
        "recipient key type check",
    )?;
    if typed.stdout.split(|byte| *byte == b'\n').next() != Some(KEY_TYPE_LINE) {
        return Err("recipient certificate does not hold an ML-KEM-768 key".to_owned());
    }
    let usage = call(
        &provider.path,
        &[
            "x509".as_ref(),
            "-in".as_ref(),
            p(cert),
            "-noout".as_ref(),
            "-ext".as_ref(),
            "keyUsage".as_ref(),
        ],
        "key usage check",
    )?;
    let usage = if usage.stdout.is_empty() {
        "not restricted"
    } else if USAGE_RESTRICTED.contains(&usage.stdout.as_slice()) {
        "keyEncipherment"
    } else {
        return Err(
            "recipient certificate key usage does not permit key encipherment only".to_owned(),
        );
    };
    Ok(Recipient {
        public_key: extracted.stdout,
        usage,
    })
}

fn check_not_expired(provider: &Provider, cert: &Path) -> Result<(), String> {
    let finished = call_any(
        &provider.path,
        &[
            "x509".as_ref(),
            "-in".as_ref(),
            p(cert),
            "-noout".as_ref(),
            "-checkend".as_ref(),
            "0".as_ref(),
        ],
        "certificate expiry check",
    )?;
    match (finished.status.code(), finished.stdout.as_slice()) {
        (Some(0), b"Certificate will not expire\n") => Ok(()),
        (Some(1), b"Certificate will expire\n") => {
            Err("recipient certificate has expired".to_owned())
        }
        _ => Err("provider operation failed: certificate expiry check".to_owned()),
    }
}

/// The shared gate accepts 3.5.x, but the CMS options this command needs
/// (`-recip_kdf`, KEMRecipientInfo) exist only from OpenSSL 3.6.0.
fn open_cms_provider() -> Result<Provider, String> {
    let provider = open_provider()?;
    let mut parts = provider
        .version
        .strip_prefix("OpenSSL ")
        .and_then(|rest| rest.split(' ').next())
        .unwrap_or_default()
        .split('.')
        .map(|part| part.parse::<u64>().unwrap_or(0));
    let major_minor = (parts.next().unwrap_or(0), parts.next().unwrap_or(0));
    if major_minor >= (3, 6) {
        Ok(provider)
    } else {
        Err(
            "unsupported OpenSSL provider: OpenSSL 3.6.0 or later is required for secure"
                .to_owned(),
        )
    }
}

/// Runs `asn1parse` on the envelope file and checks the fixed profile.
/// Returns the length of the encrypted content, or how the provider ended
/// when the envelope does not match.
fn verify_profile(
    provider: &Provider,
    envelope: &Path,
    size: u64,
) -> Result<Result<u64, Rejection>, String> {
    let finished = call_any(
        &provider.path,
        &[
            "asn1parse".as_ref(),
            "-inform".as_ref(),
            "DER".as_ref(),
            "-in".as_ref(),
            p(envelope),
            "-i".as_ref(),
        ],
        "envelope inspection",
    )?;
    let status = finished.status.code();
    let rejected = Rejection::Profile {
        status,
        parse_error: is_parse_error(&finished.stderr),
    };
    if !finished.status.success() {
        return Ok(Err(rejected));
    }
    Ok(inspect(&finished.stdout, size).ok_or(rejected))
}

/// True when `stderr` is non-empty and every non-empty line is an OpenSSL
/// error-queue entry of the "asn1 encoding routines" library, which is what
/// OpenSSL 4.0.4 `asn1parse` prints for malformed or truncated DER. Its I/O
/// and resource errors print "Can't open" or `system library` / `BIO routines`
/// entries, and an empty file prints a bare "Error: ..." line; none of those
/// matches, so exit status 1 alone never demonstrates a parse failure.
fn is_parse_error(stderr: &[u8]) -> bool {
    let mut lines = stderr
        .split(|byte| *byte == b'\n')
        .filter(|line| !line.is_empty())
        .peekable();
    lines.peek().is_some() && lines.all(is_parse_error_line)
}

/// `<hex thread id>:error:<8 hex digits>:asn1 encoding routines:<detail>`.
fn is_parse_error_line(line: &[u8]) -> bool {
    let mut fields = line.splitn(5, |byte| *byte == b':');
    let (Some(id), Some(error), Some(code), Some(library), Some(_)) = (
        fields.next(),
        fields.next(),
        fields.next(),
        fields.next(),
        fields.next(),
    ) else {
        return false;
    };
    let hex = |text: &[u8]| !text.is_empty() && text.iter().all(u8::is_ascii_hexdigit);
    hex(id)
        && error == b"error"
        && code.len() == 8
        && hex(code)
        && library == b"asn1 encoding routines"
}

fn profile_report(note: &str) -> String {
    format!("Profile: {PROFILE} ({note})\n")
}

fn encrypt(recipient: &OsStr, input: &OsStr, out_dir: &OsStr) -> Result<String, String> {
    let cert = check_certificate(recipient)?;
    let plaintext = check_input(input, "input", PLAINTEXT_LIMIT)?;
    let out = check_out_dir(out_dir)?;
    let provider = open_cms_provider()?;
    within(out, |ws| {
        let found = inspect_certificate(&provider, &cert.path, ws)?;
        check_not_expired(&provider, &cert.path)?;
        let envelope = ws.precreate("envelope.der")?;
        call(
            &provider.path,
            &[
                "cms".as_ref(),
                "-encrypt".as_ref(),
                "-binary".as_ref(),
                "-in".as_ref(),
                p(&plaintext.path),
                "-outform".as_ref(),
                "DER".as_ref(),
                "-out".as_ref(),
                p(&envelope),
                "-aes-256-gcm".as_ref(),
                "-recip".as_ref(),
                p(&cert.path),
                "-wrap".as_ref(),
                "aes256-wrap".as_ref(),
                "-recip_kdf".as_ref(),
                "HKDF-SHA256".as_ref(),
            ],
            "encryption",
        )?;
        let envelope_size = ws.artifact("envelope.der")?;
        let content = verify_profile(&provider, &envelope, envelope_size)?
            .map_err(|_| PRODUCED_OFF_PROFILE.to_owned())?;
        if content != plaintext.size {
            return Err(PRODUCED_OFF_PROFILE.to_owned());
        }
        discard(ws, ".recipient-public.pem")?;
        ws.verify_private()?;
        let d = shown(&ws.dir);
        Ok(format!(
            "HORIZON-PQ secure encryption\nOperation: encrypt\n{}Provider: {} ({})\n\
             Recipient certificate: {} (ML-KEM-768, key usage {}, expiry checked; chain, trust and revocation NOT checked)\n\
             Input: {} ({} bytes)\nOutput directory: {d} (mode 0700)\n\
             Envelope file: {d}/envelope.der ({envelope_size} bytes, DER, mode 0600)\n\
             Status: COMPLETE\n{LIMITATIONS}",
            profile_report("verified from the envelope"),
            provider.version,
            shown(&provider.path),
            shown(&cert.path),
            found.usage,
            shown(&plaintext.path),
            plaintext.size,
        ))
    })
}

fn decrypt(
    recipient: &OsStr,
    private_key: &OsStr,
    input: &OsStr,
    out_dir: &OsStr,
    rejection: &mut Option<Rejection>,
) -> Result<String, String> {
    let cert = check_certificate(recipient)?;
    // The private key is handed to the provider only; Rust never reads it.
    let key = check_input(private_key, "private key", KEY_LIMIT)?;
    let mut envelope = check_input(input, "input", ENVELOPE_LIMIT)?;
    let out = check_out_dir(out_dir)?;
    let provider = open_cms_provider()?;
    within(out, |ws| {
        let found = inspect_certificate(&provider, &cert.path, ws)?;
        let derived = call(
            &provider.path,
            &[
                "pkey".as_ref(),
                "-inform".as_ref(),
                "PEM".as_ref(),
                "-passin".as_ref(),
                "pass:".as_ref(),
                "-in".as_ref(),
                p(&key.path),
                "-pubout".as_ref(),
            ],
            "private key check",
        )?;
        if derived.stdout != found.public_key {
            return Err("private key does not match the recipient certificate".to_owned());
        }
        // Every later check and the provider use this copy, never the user file.
        let copy = ws.precreate(".envelope.der")?;
        let copied = copy_bounded(&mut envelope, &copy, ENVELOPE_LIMIT)
            .map_err(|_| format!("cannot read input '{}'", shown(&envelope.path)))?
            .ok_or_else(|| {
                format!(
                    "input '{}' exceeds {ENVELOPE_LIMIT} bytes",
                    shown(&envelope.path)
                )
            })?;
        let content = verify_profile(&provider, &copy, copied)?.map_err(|rejected| {
            *rejection = Some(rejected);
            PROFILE_REJECTED.to_owned()
        })?;
        let staging = ws.precreate(".plaintext.staging")?;
        let finished = call_any(
            &provider.path,
            &[
                "cms".as_ref(),
                "-decrypt".as_ref(),
                "-binary".as_ref(),
                "-inform".as_ref(),
                "DER".as_ref(),
                "-in".as_ref(),
                p(&copy),
                "-recip".as_ref(),
                p(&cert.path),
                "-inkey".as_ref(),
                p(&key.path),
                "-passin".as_ref(),
                "pass:".as_ref(),
                "-out".as_ref(),
                p(&staging),
            ],
            "decryption",
        )?;
        if !finished.status.success() {
            *rejection = Some(Rejection::Decryption(finished.status.code()));
            return Err(DECRYPT_FAILED.to_owned());
        }
        private_file(&staging, content)
            .map_err(|()| "provider produced an invalid plaintext".to_owned())?;
        let published = ws.dir.join("plaintext.bin");
        fs::hard_link(&staging, &published)
            .map_err(|_| format!("cannot publish plaintext file '{}'", shown(&published)))?;
        ws.created.push("plaintext.bin");
        for name in [
            ".plaintext.staging",
            ".envelope.der",
            ".recipient-public.pem",
        ] {
            discard(ws, name)?;
        }
        private_file(&published, content)
            .map_err(|()| "provider produced an invalid plaintext".to_owned())?;
        ws.verify_private()?;
        let d = shown(&ws.dir);
        Ok(format!(
            "HORIZON-PQ secure decryption\nOperation: decrypt\n{}Provider: {} ({})\n\
             Recipient certificate: {} (ML-KEM-768; matches the private key)\n\
             Private key: {}\nInput: {} ({copied} bytes)\nOutput directory: {d} (mode 0700)\n\
             Plaintext file: {d}/plaintext.bin ({content} bytes, mode 0600)\n\
             Content authentication: PASSED (AES-256-GCM tag verified by the provider)\n\
             Status: COMPLETE\n{LIMITATIONS}",
            profile_report("verified before decryption"),
            provider.version,
            shown(&provider.path),
            shown(&cert.path),
            shown(&key.path),
            shown(&envelope.path),
        ))
    })
}

/// Copies at most `limit` bytes of `source` into `destination`. `Ok(None)`
/// means the source is longer than `limit`.
pub(crate) fn copy_bounded(
    source: &mut Input,
    destination: &Path,
    limit: u64,
) -> io::Result<Option<u64>> {
    let mut target = fs::OpenOptions::new().write(true).open(destination)?;
    let copied = io::copy(&mut (&mut source.file).take(limit + 1), &mut target)?;
    Ok((copied <= limit).then_some(copied))
}

/// A regular file with mode 0600 and exactly `size` bytes (it may be empty).
pub(crate) fn private_file(path: &Path, size: u64) -> Result<(), ()> {
    let metadata = fs::symlink_metadata(path).map_err(|_| ())?;
    let private = metadata.permissions().mode() & 0o777 == 0o600;
    if metadata.is_file() && private && metadata.len() == size {
        Ok(())
    } else {
        Err(())
    }
}

/// Removes a file this operation created and forgets it.
fn discard(ws: &mut Workspace, name: &'static str) -> Result<(), String> {
    ws.created.retain(|created| *created != name);
    fs::remove_file(ws.dir.join(name)).map_err(|_| {
        format!(
            "cannot remove temporary file '{}'",
            shown(&ws.dir.join(name))
        )
    })
}

const LIMITATIONS: &str = "\nLimitations:\n\
\x20 Authenticated decryption proves the content was not modified after\n\
\x20 encryption to this recipient; it does not identify the sender: anyone\n\
\x20 holding the recipient certificate can create a valid envelope.\n\
\x20 The recipient certificate is not validated against any trust anchor,\n\
\x20 chain or revocation source; obtain and authenticate it independently.\n\
\x20 No forward secrecy. The private key is stored unencrypted; files are\n\
\x20 not securely erased and an abrupt termination may leave private staging\n\
\x20 files in the new output directory.\n\
\x20 The cryptography is provided by OpenSSL; HORIZON-PQ implements none and\n\
\x20 claims no FIPS 140 module validation. Experimental: not qualified for\n\
\x20 production cryptographic protection.\n";

// ------------------------------------------------------ profile inspection

/// One `asn1parse -i` line.
struct Line<'a> {
    offset: u64,
    depth: u64,
    header: u64,
    length: u64,
    constructed: bool,
    tag: &'a [u8],
    value: &'a [u8],
}

impl Line<'_> {
    fn end(&self) -> Option<u64> {
        self.offset
            .checked_add(self.header)?
            .checked_add(self.length)
    }
}

/// Cursor over one line, matching `^ *(\d+):d=(\d+) +hl=(\d+) l= *(\d+)
/// (prim|cons): *(.*)$`.
struct Cursor<'a>(&'a [u8]);

impl<'a> Cursor<'a> {
    fn spaces(&mut self) -> usize {
        let count = self.0.iter().take_while(|byte| **byte == b' ').count();
        self.0 = &self.0[count..];
        count
    }

    fn literal(&mut self, text: &[u8]) -> Option<()> {
        self.0 = self.0.strip_prefix(text)?;
        Some(())
    }

    fn number(&mut self) -> Option<u64> {
        let digits = self
            .0
            .iter()
            .take_while(|byte| byte.is_ascii_digit())
            .count();
        if digits == 0 {
            return None;
        }
        let (head, rest) = self.0.split_at(digits);
        self.0 = rest;
        head.iter().try_fold(0_u64, |value, digit| {
            value.checked_mul(10)?.checked_add(u64::from(digit - b'0'))
        })
    }
}

fn parse_line(line: &[u8]) -> Option<Line<'_>> {
    let mut cursor = Cursor(line);
    cursor.spaces();
    let offset = cursor.number()?;
    cursor.literal(b":d=")?;
    let depth = cursor.number()?;
    (cursor.spaces() > 0).then_some(())?;
    cursor.literal(b"hl=")?;
    let header = cursor.number()?;
    cursor.literal(b" l=")?;
    cursor.spaces();
    let length = cursor.number()?;
    cursor.literal(b" ")?;
    let constructed = if cursor.literal(b"cons:").is_some() {
        true
    } else {
        cursor.literal(b"prim:")?;
        false
    };
    cursor.spaces();
    // The tag is everything before the first colon; the value follows it.
    let (tag, value) = match cursor.0.iter().position(|byte| *byte == b':') {
        Some(colon) => (&cursor.0[..colon], &cursor.0[colon + 1..]),
        None => (cursor.0, &[][..]),
    };
    // The provider labels binary strings `OCTET STRING [HEX DUMP]`.
    let tag = tag.trim_ascii();
    let tag = match tag.strip_prefix(b"OCTET STRING") {
        Some(rest) if matches!(rest.trim_ascii(), b"" | b"[HEX DUMP]") => b"OCTET STRING",
        _ => tag,
    };
    Some(Line {
        offset,
        depth,
        header,
        length,
        constructed,
        tag,
        value: value.trim_ascii(),
    })
}

/// What one template position requires of a line.
struct Expect {
    depth: u64,
    constructed: bool,
    tag: &'static str,
    /// `None`: the value is not inspected (only OCTET STRING positions).
    value: Option<&'static str>,
    length: Option<u64>,
}

const fn node(depth: u64, tag: &'static str, length: Option<u64>) -> Expect {
    Expect {
        depth,
        constructed: true,
        tag,
        value: Some(""),
        length,
    }
}

const fn leaf(depth: u64, tag: &'static str, value: &'static str, length: Option<u64>) -> Expect {
    Expect {
        depth,
        constructed: false,
        tag,
        value: Some(value),
        length,
    }
}

/// An OCTET STRING position: only its tag and length are inspected.
const fn octets(depth: u64, length: u64) -> Expect {
    Expect {
        depth,
        constructed: false,
        tag: "OCTET STRING",
        value: None,
        length: Some(length),
    }
}

impl Expect {
    fn matches(&self, line: &Line<'_>) -> bool {
        line.depth == self.depth
            && line.constructed == self.constructed
            && line.tag == self.tag.as_bytes()
            && self
                .value
                .is_none_or(|value| line.value == value.as_bytes())
            && self.length.is_none_or(|length| line.length == length)
    }
}

/// Template positions 1 to 10, before the recipient identifier.
const HEAD: [Expect; 10] = [
    node(0, "SEQUENCE", None),
    leaf(1, "OBJECT", "id-smime-ct-authEnvelopedData", None),
    node(1, "cont [ 0 ]", None),
    node(2, "SEQUENCE", None),
    leaf(3, "INTEGER", "00", None),
    node(3, "SET", None),
    node(4, "cont [ 4 ]", None),
    leaf(5, "OBJECT", "id-smime-ori-kem", None),
    node(5, "SEQUENCE", None),
    leaf(6, "INTEGER", "00", None),
];

/// Template positions 12 to 20: KEM, ciphertext, KDF, key length, wrap and
/// wrapped key of the recipient, then the content-encryption algorithm. The
/// recipient identifier (position 11) lies between `HEAD` and `BODY` and is
/// skipped by offset.
const BODY: [Expect; 16] = [
    node(6, "SEQUENCE", Some(11)),
    leaf(7, "OBJECT", "ML-KEM-768", None),
    octets(6, 1088),
    node(6, "SEQUENCE", Some(13)),
    leaf(7, "OBJECT", "HKDF-SHA256", None),
    leaf(6, "INTEGER", "20", None),
    node(6, "SEQUENCE", Some(11)),
    leaf(7, "OBJECT", "id-aes256-wrap", None),
    octets(6, 40),
    node(3, "SEQUENCE", None),
    leaf(4, "OBJECT", "pkcs7-data", None),
    node(4, "SEQUENCE", None),
    leaf(5, "OBJECT", "aes-256-gcm", None),
    node(5, "SEQUENCE", None),
    octets(6, 12),
    leaf(6, "INTEGER", "10", None),
];

/// Position of the content-encryption `SEQUENCE` (position 18) in `BODY`.
const ENCRYPTED_INFO: usize = 9;

/// Template positions 21 and 22: the embedded encrypted content and the MAC.
const CONTENT: Expect = leaf(4, "cont [ 0 ]", "", None);
const MAC: Expect = octets(3, 16);
const IDENTIFIER: Expect = node(6, "SEQUENCE", None);

/// Takes the line at `*next` if it matches `expect`.
fn step<'a, 'b>(lines: &'b [Line<'a>], next: &mut usize, expect: &Expect) -> Option<&'b Line<'a>> {
    let line = lines.get(*next).filter(|line| expect.matches(line))?;
    *next += 1;
    Some(line)
}

/// Checks the provider's structure dump of an envelope file of `size` bytes
/// against the frozen profile. Returns the encrypted content length.
fn inspect(dump: &[u8], size: u64) -> Option<u64> {
    let mut rows: Vec<&[u8]> = dump.split(|byte| *byte == b'\n').collect();
    if rows.pop()? != b"" {
        return None;
    }
    let mut lines = Vec::with_capacity(rows.len());
    let mut expected = 0_u64;
    for row in rows {
        let line = parse_line(row)?;
        // Offset chaining: each line starts where the previous header (or
        // whole primitive) ended, so text injected through a printable string
        // value cannot pose as a structure line.
        if line.offset != expected {
            return None;
        }
        expected = line
            .offset
            .checked_add(line.header)?
            .checked_add(if line.constructed { 0 } else { line.length })?;
        lines.push(line);
    }
    let first = lines.first()?;
    if first.header.checked_add(first.length)? != size || lines.last()?.end()? != size {
        return None;
    }
    let mut next = 0;
    let mut head = Vec::with_capacity(HEAD.len());
    for expect in &HEAD {
        head.push(step(&lines, &mut next, expect)?);
    }
    let identifier_end = step(&lines, &mut next, &IDENTIFIER)?.end()?;
    // Skip everything inside the recipient identifier, whatever it holds.
    while lines
        .get(next)
        .is_some_and(|line| line.offset < identifier_end)
    {
        next += 1;
    }
    if lines.get(next)?.offset != identifier_end {
        return None;
    }
    let mut body = Vec::with_capacity(BODY.len());
    for expect in &BODY {
        body.push(step(&lines, &mut next, expect)?);
    }
    let content = step(&lines, &mut next, &CONTENT)?;
    step(&lines, &mut next, &MAC)?;
    if next != lines.len() {
        return None;
    }
    // Exactly one recipient: the SET ends where the content-encryption
    // SEQUENCE begins. The content wrapper and its SEQUENCE end the file.
    let one_recipient = head[5].end()? == body[ENCRYPTED_INFO].offset;
    let ends_with_file = head[2].end()? == size && head[3].end()? == size;
    (one_recipient && ends_with_file && content.length <= PLAINTEXT_LIMIT).then_some(content.length)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A real dump (`offset, depth, header, length, kind, label`) of a
    /// 100-byte message to one recipient, with the hex dumps shortened.
    const ROWS: [(u64, u64, u64, u64, &str, &str); 35] = [
        (0, 0, 4, 1435, "cons", "SEQUENCE"),
        (4, 1, 2, 11, "prim", "OBJECT :id-smime-ct-authEnvelopedData"),
        (17, 1, 4, 1418, "cons", "cont [ 0 ]"),
        (21, 2, 4, 1414, "cons", "SEQUENCE"),
        (25, 3, 2, 1, "prim", "INTEGER :00"),
        (28, 3, 4, 1241, "cons", "SET"),
        (32, 4, 4, 1237, "cons", "cont [ 4 ]"),
        (36, 5, 2, 11, "prim", "OBJECT :id-smime-ori-kem"),
        (49, 5, 4, 1220, "cons", "SEQUENCE"),
        (53, 6, 2, 1, "prim", "INTEGER :00"),
        (56, 6, 2, 37, "cons", "SEQUENCE"),
        (58, 7, 2, 13, "cons", "SEQUENCE"),
        (60, 8, 2, 11, "cons", "SET"),
        (62, 9, 2, 9, "cons", "SEQUENCE"),
        (64, 10, 2, 3, "prim", "OBJECT :commonName"),
        (69, 10, 2, 2, "prim", "UTF8STRING :ca"),
        (
            73,
            7,
            2,
            20,
            "prim",
            "INTEGER :61864E6A3704DB9CCC20DDA1346A689D21F82BEF",
        ),
        (95, 6, 2, 11, "cons", "SEQUENCE"),
        (97, 7, 2, 9, "prim", "OBJECT :ML-KEM-768"),
        (108, 6, 4, 1088, "prim", "OCTET STRING [HEX DUMP]:E610"),
        (1200, 6, 2, 13, "cons", "SEQUENCE"),
        (1202, 7, 2, 11, "prim", "OBJECT :HKDF-SHA256"),
        (1215, 6, 2, 1, "prim", "INTEGER :20"),
        (1218, 6, 2, 11, "cons", "SEQUENCE"),
        (1220, 7, 2, 9, "prim", "OBJECT :id-aes256-wrap"),
        (1231, 6, 2, 40, "prim", "OCTET STRING [HEX DUMP]:49BB"),
        (1273, 3, 3, 145, "cons", "SEQUENCE"),
        (1276, 4, 2, 9, "prim", "OBJECT :pkcs7-data"),
        (1287, 4, 2, 30, "cons", "SEQUENCE"),
        (1289, 5, 2, 9, "prim", "OBJECT :aes-256-gcm"),
        (1300, 5, 2, 17, "cons", "SEQUENCE"),
        (1302, 6, 2, 12, "prim", "OCTET STRING [HEX DUMP]:5811"),
        (1316, 6, 2, 1, "prim", "INTEGER :10"),
        (1319, 4, 2, 100, "prim", "cont [ 0 ]"),
        (1421, 3, 2, 16, "prim", "OCTET STRING [HEX DUMP]:61B0"),
    ];
    const SIZE: u64 = 1439;

    fn render(rows: &[(u64, u64, u64, u64, &str, &str)]) -> Vec<u8> {
        let mut out = String::new();
        for (offset, depth, header, length, kind, label) in rows {
            out.push_str(&format!(
                "{offset:>5}:d={depth:<2} hl={header} l={length:>5} {kind}: {label}\n"
            ));
        }
        out.into_bytes()
    }

    fn mutated(
        change: impl FnOnce(&mut Vec<(u64, u64, u64, u64, &'static str, &'static str)>),
    ) -> Vec<u8> {
        let mut rows = ROWS.to_vec();
        change(&mut rows);
        render(&rows)
    }

    #[test]
    fn the_real_dump_shape_is_accepted_and_reports_the_content_length() {
        assert_eq!(inspect(&render(&ROWS), SIZE), Some(100));
        // Anything inside the recipient identifier is skipped.
        let other = mutated(|rows| rows[14].5 = "OBJECT :zzz");
        assert_eq!(inspect(&other, SIZE), Some(100));
    }

    #[test]
    fn trailing_data_and_size_mismatches_are_rejected() {
        let dump = render(&ROWS);
        assert_eq!(inspect(&dump, SIZE + 1), None);
        assert_eq!(inspect(&dump, SIZE - 1), None);
        assert_eq!(inspect(b"", 0), None);
        assert_eq!(inspect(&dump[..dump.len() - 1], SIZE), None);
    }

    #[test]
    fn lines_injected_through_string_values_are_rejected() {
        // A printable string value that contains a newline and a line that
        // looks like the next structure element.
        let text = "OCTET STRING :AB\n 1200:d=6  hl=2 l=   13 cons: SEQUENCE";
        let injected = mutated(|rows| rows[19].5 = Box::leak(text.to_owned().into_boxed_str()));
        assert_eq!(inspect(&injected, SIZE), None);
        // An extra, otherwise plausible line with a wrong offset.
        let extra = mutated(|rows| rows.insert(20, (500, 6, 2, 1, "prim", "INTEGER :00")));
        assert_eq!(inspect(&extra, SIZE), None);
        // An extra line at the exact chained offset still shifts every
        // following offset.
        let chained = mutated(|rows| rows.insert(20, (1200, 6, 2, 1, "prim", "INTEGER :00")));
        assert_eq!(inspect(&chained, SIZE), None);
    }

    #[test]
    fn indefinite_lengths_and_unparsable_lines_are_rejected() {
        let mut dump = render(&ROWS);
        dump.extend_from_slice(b"garbage\n");
        assert_eq!(inspect(&dump, SIZE), None);
        let text = String::from_utf8(render(&ROWS)).expect("UTF-8");
        let inf = text.replacen("l= 1435", "l=  inf", 1);
        assert_eq!(inspect(inf.as_bytes(), SIZE), None);
    }

    #[test]
    fn a_second_recipient_or_a_changed_algorithm_is_rejected() {
        // The recipient SET claims one more byte than the first recipient.
        let more = mutated(|rows| rows[5].3 = 1242);
        assert_eq!(inspect(&more, SIZE), None);
        for (index, label) in [
            (18, "OBJECT :ML-KEM-512"),
            (21, "OBJECT :HKDF-SHA256-X"),
            (24, "OBJECT :id-aes128-wrap"),
            (29, "OBJECT :aes-128-gcm"),
            (27, "OBJECT :pkcs7-signed"),
        ] {
            let changed = mutated(|rows| rows[index].5 = label);
            assert_eq!(inspect(&changed, SIZE), None, "{label}");
        }
        let depth = mutated(|rows| rows[9].1 = 5);
        assert_eq!(inspect(&depth, SIZE), None);
    }

    #[test]
    fn only_asn1_error_queue_lines_are_a_parse_error() {
        let asn1 = b"00937239F37F0000:error:0680009B:asn1 encoding routines:ASN1_get_object:too long:crypto/asn1/asn1_lib.c:95:\n";
        assert!(is_parse_error(asn1));
        assert!(is_parse_error(&[asn1.as_slice(), asn1].concat()));
        let system = b"0033:error:8000000D:system library:BIO_new_file:Permission denied:x.c:73:\n";
        for other in [
            b"".as_slice(),
            b"\n",
            b"Error: offset out of range\n",
            b"Can't open \"x\" for reading, No such file or directory\n",
            system,
            b"00:error:1:asn1 encoding routines:x:y\n",
            b"zz:error:0680009B:asn1 encoding routines:x:y\n",
            b"00:warning:0680009B:asn1 encoding routines:x:y\n",
            b"00:error:0680009B:asn1 encoding routines\n",
            &[asn1.as_slice(), system].concat(),
        ] {
            assert!(
                !is_parse_error(other),
                "{:?}",
                String::from_utf8_lossy(other)
            );
        }
    }
}
