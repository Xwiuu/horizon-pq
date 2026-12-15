//! ML-KEM key generation, encapsulation and decapsulation through the OpenSSL
//! provider. HORIZON-PQ performs no cryptography: the provider generates keys,
//! encapsulates and decapsulates, and writes every key, ciphertext and shared
//! secret straight into files this module pre-created with private modes.
//! Rust never reads private key or shared-secret bytes. See `docs/KEM.md`.

use std::env;
use std::ffi::{OsStr, OsString};
use std::fs::{self, DirBuilder, File, OpenOptions};
use std::io::Read;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use crate::radar::{self, Failure, OUTPUT_LIMIT};
use crate::{escape, registry};

/// Largest input key or ciphertext file accepted.
const INPUT_LIMIT: u64 = 16_384;
/// Bytes read from a public key file to check its PEM header.
pub(crate) const HEADER_READ: u64 = 64;
const SECRET_SIZE: u64 = 32;
const SUPPORTED: &str = "ML-KEM-512, ML-KEM-768, ML-KEM-1024";

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Set {
    Kem512,
    Kem768,
    Kem1024,
}

impl Set {
    const ALL: [Set; 3] = [Set::Kem512, Set::Kem768, Set::Kem1024];

    fn name(self) -> &'static str {
        match self {
            Set::Kem512 => "ML-KEM-512",
            Set::Kem768 => "ML-KEM-768",
            Set::Kem1024 => "ML-KEM-1024",
        }
    }

    fn ciphertext_size(self) -> u64 {
        match self {
            Set::Kem512 => 768,
            Set::Kem768 => 1088,
            Set::Kem1024 => 1568,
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
    Encaps {
        public_key: OsString,
        out_dir: OsString,
    },
    Decaps {
        private_key: OsString,
        ciphertext: OsString,
        out_dir: OsString,
    },
}

// ---------------------------------------------------------------- parsing

/// Parses the arguments after `kem`; `Err` is the first line of the usage
/// error.
pub fn parse(args: &[OsString]) -> Result<Command, String> {
    let Some((first, rest)) = args.split_first() else {
        return Err("error: missing kem command".to_owned());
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
        b"encaps" => {
            let (_, mut values) = scan(rest, &["--public-key", "--out-dir"], false)?;
            Ok(Command::Encaps {
                public_key: take(&mut values, 0, "--public-key")?,
                out_dir: take(&mut values, 1, "--out-dir")?,
            })
        }
        b"decaps" => {
            let names = ["--private-key", "--ciphertext", "--out-dir"];
            let (_, mut values) = scan(rest, &names, false)?;
            Ok(Command::Decaps {
                private_key: take(&mut values, 0, names[0])?,
                ciphertext: take(&mut values, 1, names[1])?,
                out_dir: take(&mut values, 2, names[2])?,
            })
        }
        _ => Err(format!(
            "error: unrecognized kem command '{}'",
            escape(first.as_bytes())
        )),
    }
}

pub(crate) fn unexpected(arg: &OsStr) -> String {
    format!("error: unexpected argument '{}'", escape(arg.as_bytes()))
}

pub(crate) fn take(
    values: &mut [Option<OsString>],
    index: usize,
    name: &str,
) -> Result<OsString, String> {
    values[index]
        .take()
        .ok_or_else(|| format!("error: missing option '{name}'"))
}

/// Splits arguments into the optional positional and the value of each named
/// option. Each option takes the next element, whatever it looks like.
pub(crate) fn scan(
    args: &[OsString],
    names: &[&str],
    positional: bool,
) -> Result<(Option<OsString>, Vec<Option<OsString>>), String> {
    let mut values: Vec<Option<OsString>> = vec![None; names.len()];
    let mut found = None;
    let mut index = 0;
    while index < args.len() {
        let arg = &args[index];
        index += 1;
        if let Some(slot) = names
            .iter()
            .position(|name| arg.as_bytes() == name.as_bytes())
        {
            let name = names[slot];
            let value = args
                .get(index)
                .ok_or_else(|| format!("error: missing value for '{name}'"))?;
            index += 1;
            if values[slot].is_some() {
                return Err(format!("error: duplicate option '{name}'"));
            }
            if value.is_empty() {
                return Err(format!("error: empty value for '{name}'"));
            }
            values[slot] = Some(value.clone());
        } else if positional && found.is_none() && !arg.as_bytes().starts_with(b"-") {
            found = Some(arg.clone());
        } else {
            return Err(unexpected(arg));
        }
    }
    Ok((found, values))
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
                "error: unsupported algorithm for kem: '{}' (supported: {SUPPORTED})",
                algorithm.id
            )
        })
}

// -------------------------------------------------------------- execution

/// Runs a parsed operation. `Ok` is the stdout report, `Err` the complete
/// stderr text.
pub fn run(command: &Command) -> Result<String, String> {
    let result = match command {
        Command::Help => unreachable!("help is printed by the caller"),
        Command::Keygen(set, out_dir) => keygen(*set, out_dir),
        Command::Encaps {
            public_key,
            out_dir,
        } => encaps(public_key, out_dir),
        Command::Decaps {
            private_key,
            ciphertext,
            out_dir,
        } => decaps(private_key, ciphertext, out_dir),
    };
    result.map_err(|message| format!("error: {message}\n"))
}

pub(crate) fn shown(path: &Path) -> String {
    escape(path.as_os_str().as_bytes())
}

pub(crate) fn absolute(arg: &OsStr) -> Result<PathBuf, String> {
    let cwd =
        env::current_dir().map_err(|_| "cannot determine the current directory".to_owned())?;
    Ok(cwd.join(arg))
}

/// A validated input file; its contents are not held.
pub(crate) struct Input {
    pub(crate) path: PathBuf,
    pub(crate) size: u64,
    pub(crate) file: File,
}

pub(crate) fn check_input(arg: &OsStr, label: &str, limit: u64) -> Result<Input, String> {
    let path = absolute(arg)?;
    let name = shown(&path);
    let metadata =
        fs::symlink_metadata(&path).map_err(|_| format!("cannot access {label} '{name}'"))?;
    if metadata.file_type().is_symlink() {
        return Err(format!("{label} '{name}' is a symbolic link"));
    }
    if !metadata.is_file() {
        return Err(format!("{label} '{name}' is not a regular file"));
    }
    if metadata.len() > limit {
        return Err(format!("{label} '{name}' exceeds {limit} bytes"));
    }
    let file = File::open(&path).map_err(|_| format!("cannot read {label} '{name}'"))?;
    Ok(Input {
        size: metadata.len(),
        path,
        file,
    })
}

/// The output directory must not exist (even as a dangling symlink) and its
/// parent must be an existing directory.
pub(crate) fn check_out_dir(arg: &OsStr) -> Result<PathBuf, String> {
    let path = absolute(arg)?;
    let name = shown(&path);
    if fs::symlink_metadata(&path).is_ok() {
        return Err(format!("output directory '{name}' already exists"));
    }
    let parent_ok = path
        .parent()
        .is_some_and(|parent| fs::metadata(parent).is_ok_and(|m| m.is_dir()));
    if !parent_ok {
        return Err(format!(
            "parent of output directory '{name}' is not an existing directory"
        ));
    }
    Ok(path)
}

pub(crate) struct Provider {
    pub(crate) path: PathBuf,
    pub(crate) version: String,
}

pub(crate) fn call(path: &Path, args: &[&OsStr], step: &str) -> Result<radar::Finished, String> {
    let finished = call_any(path, args, step)?;
    if finished.status.success() {
        Ok(finished)
    } else {
        Err(format!("provider operation failed: {step}"))
    }
}

/// Runs the provider and returns whatever it finished with, whatever its exit
/// status; only a spawn failure, a timeout or an output overflow is an error.
pub(crate) fn call_any(
    path: &Path,
    args: &[&OsStr],
    step: &str,
) -> Result<radar::Finished, String> {
    let args: Vec<OsString> = args.iter().map(|arg| (*arg).to_owned()).collect();
    radar::run_bounded(path, &args, radar::DEADLINE).map_err(|failure| match failure {
        Failure::Spawn => format!("cannot run OpenSSL provider '{}'", shown(path)),
        Failure::Deadline => format!(
            "provider did not finish within {} seconds and was terminated: {step}",
            radar::DEADLINE.as_secs()
        ),
        Failure::OutputLimit => {
            format!("provider output exceeded {OUTPUT_LIMIT} bytes and was terminated: {step}")
        }
    })
}

pub(crate) fn open_provider() -> Result<Provider, String> {
    let search = env::var_os("PATH").unwrap_or_default();
    let path = radar::resolve_provider(&search)
        .ok_or("OpenSSL provider not found: no 'openssl' executable on PATH")?;
    let finished = call(&path, &[OsStr::new("version")], "version check")?;
    let line = radar::parse_version(&finished.stdout)
        .ok_or("unsupported OpenSSL provider: OpenSSL 3.5.0 or later is required")?;
    Ok(Provider {
        version: escape(line),
        path,
    })
}

/// The parameter set named by the first stdout line of a `pkey -text_pub`
/// run, or `None` when the key is not an ML-KEM key. Only that line is used.
fn key_set(provider: &Provider, args: &[&OsStr]) -> Result<Option<Set>, String> {
    let finished = call(&provider.path, args, "key type check")?;
    let line = finished
        .stdout
        .split(|byte| *byte == b'\n')
        .next()
        .unwrap_or_default();
    Ok(Set::from_type_line(line))
}

/// A newly created output directory and the files created inside it.
pub(crate) struct Workspace {
    pub(crate) dir: PathBuf,
    pub(crate) created: Vec<&'static str>,
}

impl Workspace {
    fn create(dir: PathBuf) -> Result<Self, String> {
        Self::create_with(dir, Self::verify_private)
    }

    /// `create` with the mode verification injected, so a failed cleanup after
    /// a failed verification can be tested.
    fn create_with(
        dir: PathBuf,
        verify: impl FnOnce(&Self) -> Result<(), String>,
    ) -> Result<Self, String> {
        DirBuilder::new()
            .mode(0o700)
            .create(&dir)
            .map_err(|_| format!("cannot create output directory '{}'", shown(&dir)))?;
        let workspace = Self {
            dir,
            created: Vec::new(),
        };
        match verify(&workspace) {
            Ok(()) => Ok(workspace),
            Err(message) => Err(workspace.failed(message)),
        }
    }

    /// Cleans up after a failure; a cleanup that cannot finish is reported.
    pub(crate) fn failed(&self, mut message: String) -> String {
        if !self.cleanup() {
            message.push_str(&format!(
                "\nerror: incomplete output left at '{}'",
                shown(&self.dir)
            ));
        }
        message
    }

    /// The directory mode must be exactly 0700, at creation and again after
    /// the last provider call.
    pub(crate) fn verify_private(&self) -> Result<(), String> {
        let exact = fs::metadata(&self.dir)
            .is_ok_and(|metadata| metadata.permissions().mode() & 0o777 == 0o700);
        if exact {
            Ok(())
        } else {
            Err(format!(
                "output directory '{}' is not private",
                shown(&self.dir)
            ))
        }
    }

    /// Creates an empty file readable only by the owner before the provider
    /// writes any secret into it.
    pub(crate) fn precreate(&mut self, name: &'static str) -> Result<PathBuf, String> {
        let path = self.dir.join(name);
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&path)
            .map_err(|_| format!("cannot create output file '{}'", shown(&path)))?;
        self.created.push(name);
        Ok(path)
    }

    /// Removes only the files this operation created, then the directory.
    pub(crate) fn cleanup(&self) -> bool {
        let mut complete = true;
        for name in &self.created {
            let removed = fs::remove_file(self.dir.join(name));
            complete &= removed.is_ok();
        }
        complete & fs::remove_dir(&self.dir).is_ok()
    }

    /// Size of a produced artifact: a non-empty regular file with mode 0600.
    pub(crate) fn artifact(&self, name: &str) -> Result<u64, String> {
        let invalid = || format!("provider produced an invalid {name}");
        let metadata = fs::symlink_metadata(self.dir.join(name)).map_err(|_| invalid())?;
        let private = metadata.permissions().mode() & 0o777 == 0o600;
        if metadata.is_file() && metadata.len() > 0 && private {
            Ok(metadata.len())
        } else {
            Err(invalid())
        }
    }

    pub(crate) fn artifact_of_size(&self, name: &str, size: u64) -> Result<u64, String> {
        if self.artifact(name)? == size {
            Ok(size)
        } else {
            Err(format!("provider produced an invalid {name}"))
        }
    }
}

/// Creates the workspace and runs `body`; any failure removes what this
/// operation created.
pub(crate) fn within(
    dir: PathBuf,
    body: impl FnOnce(&mut Workspace) -> Result<String, String>,
) -> Result<String, String> {
    let mut workspace = Workspace::create(dir)?;
    body(&mut workspace).map_err(|message| workspace.failed(message))
}

pub(crate) fn p(path: &Path) -> &OsStr {
    path.as_os_str()
}

fn keygen(set: Set, out_dir: &OsStr) -> Result<String, String> {
    let out = check_out_dir(out_dir)?;
    let provider = open_provider()?;
    within(out, |ws| {
        let private = ws.precreate("private.pem")?;
        let public = ws.precreate("public.pem")?;
        call(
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
        call(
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
            "HORIZON-PQ ML-KEM key generation\nOperation: keygen\nAlgorithm: {}\n\
             Provider: {} ({})\nOutput directory: {d} (mode 0700)\n\
             Private key file: {d}/private.pem (PKCS#8 PEM, unencrypted, mode 0600)\n\
             Public key file: {d}/public.pem ({public_size} bytes, mode 0600)\n\
             Status: COMPLETE\n{}",
            set.name(),
            provider.version,
            shown(&provider.path),
            limitations(false)
        ))
    })
}

fn encaps(public_key: &OsStr, out_dir: &OsStr) -> Result<String, String> {
    let mut input = check_input(public_key, "public key", INPUT_LIMIT)?;
    let mut head = Vec::new();
    // A failed read leaves `head` short, which the header check rejects.
    let _ = (&mut input.file).take(HEADER_READ).read_to_end(&mut head);
    let pem = head.starts_with(b"-----BEGIN PUBLIC KEY-----\n")
        || head.starts_with(b"-----BEGIN PUBLIC KEY-----\r\n");
    if !pem {
        return Err(format!(
            "public key '{}' is not a PEM public key",
            shown(&input.path)
        ));
    }
    let out = check_out_dir(out_dir)?;
    let provider = open_provider()?;
    let set = key_set(
        &provider,
        &[
            "pkey".as_ref(),
            "-pubin".as_ref(),
            "-inform".as_ref(),
            "PEM".as_ref(),
            "-in".as_ref(),
            p(&input.path),
            "-text_pub".as_ref(),
            "-noout".as_ref(),
        ],
    )?
    .ok_or("public key is not an ML-KEM key")?;
    within(out, |ws| {
        let ciphertext = ws.precreate("ciphertext.bin")?;
        let secret = ws.precreate("shared-secret.bin")?;
        call(
            &provider.path,
            &[
                "pkeyutl".as_ref(),
                "-encap".as_ref(),
                "-pubin".as_ref(),
                "-keyform".as_ref(),
                "PEM".as_ref(),
                "-inkey".as_ref(),
                p(&input.path),
                "-out".as_ref(),
                p(&ciphertext),
                "-secret".as_ref(),
                p(&secret),
            ],
            "encapsulation",
        )?;
        let ct_size = ws.artifact_of_size("ciphertext.bin", set.ciphertext_size())?;
        ws.artifact_of_size("shared-secret.bin", SECRET_SIZE)?;
        ws.verify_private()?;
        let d = shown(&ws.dir);
        Ok(format!(
            "HORIZON-PQ ML-KEM encapsulation\nOperation: encaps\nAlgorithm: {}\n\
             Provider: {} ({})\nPublic key: {}\nOutput directory: {d} (mode 0700)\n\
             Ciphertext file: {d}/ciphertext.bin ({ct_size} bytes, mode 0600)\n\
             Shared secret file: {d}/shared-secret.bin ({SECRET_SIZE} bytes, mode 0600)\n\
             Status: COMPLETE\n{}",
            set.name(),
            provider.version,
            shown(&provider.path),
            shown(&input.path),
            limitations(false)
        ))
    })
}

fn decaps(private_key: &OsStr, ciphertext: &OsStr, out_dir: &OsStr) -> Result<String, String> {
    // The private key is validated by the provider only; Rust never reads it.
    let private = check_input(private_key, "private key", INPUT_LIMIT)?;
    let ct = check_input(ciphertext, "ciphertext", INPUT_LIMIT)?;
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
    .ok_or("private key is not an ML-KEM key")?;
    if ct.size != set.ciphertext_size() {
        return Err(wrong_ciphertext_size(set, ct.size));
    }
    within(out, |ws| {
        let secret = ws.precreate("shared-secret.bin")?;
        call(
            &provider.path,
            &[
                "pkeyutl".as_ref(),
                "-decap".as_ref(),
                "-keyform".as_ref(),
                "PEM".as_ref(),
                "-passin".as_ref(),
                "pass:".as_ref(),
                "-inkey".as_ref(),
                p(&private.path),
                "-in".as_ref(),
                p(&ct.path),
                "-secret".as_ref(),
                p(&secret),
            ],
            "decapsulation",
        )?;
        ws.artifact_of_size("shared-secret.bin", SECRET_SIZE)?;
        ws.verify_private()?;
        let d = shown(&ws.dir);
        Ok(format!(
            "HORIZON-PQ ML-KEM decapsulation\nOperation: decaps\nAlgorithm: {}\n\
             Provider: {} ({})\nPrivate key: {}\nCiphertext: {} ({} bytes)\n\
             Output directory: {d} (mode 0700)\n\
             Shared secret file: {d}/shared-secret.bin ({SECRET_SIZE} bytes, mode 0600)\n\
             Status: COMPLETE\nAgreement: NOT VERIFIED\n{}",
            set.name(),
            provider.version,
            shown(&provider.path),
            shown(&private.path),
            shown(&ct.path),
            ct.size,
            limitations(true)
        ))
    })
}

/// The refusal of a ciphertext whose length does not fit the key's set.
pub(crate) fn wrong_ciphertext_size(set: Set, size: u64) -> String {
    format!(
        "ciphertext is {size} bytes; {} requires {} bytes",
        set.name(),
        set.ciphertext_size()
    )
}

fn limitations(decaps: bool) -> String {
    let mut out = String::from("\nLimitations:\n");
    if decaps {
        out.push_str(
            "  ML-KEM decapsulation uses implicit rejection: a modified ciphertext or a\n\
             \x20 different private key may yield a different shared secret without an error.\n\
             \x20 Completion does not prove ciphertext authenticity, recipient identity or\n\
             \x20 agreement with the sender.\n",
        );
    }
    out.push_str(
        "  No authentication, key confirmation or authenticated key exchange is\n\
         \x20 performed. The private key is stored unencrypted; file permissions alone do\n\
         \x20 not provide comprehensive key protection. Files are not securely erased.\n\
         \x20 The ML-KEM primitive is provided by OpenSSL; HORIZON-PQ implements no\n\
         \x20 cryptography and claims no FIPS 140 module validation. Experimental: not\n\
         \x20 qualified for production cryptographic protection.\n",
    );
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_incomplete_cleanup_after_a_failed_mode_check_is_reported() {
        let parent = env::temp_dir().join(format!("hpq-kem-unit-c-{}", std::process::id()));
        let _ = fs::remove_dir_all(&parent);
        fs::create_dir(&parent).expect("create");
        let dir = parent.join("out");
        let extra = dir.join("unexpected");
        let result = Workspace::create_with(dir.clone(), |workspace| {
            fs::write(workspace.dir.join("unexpected"), b"x").expect("write");
            Err("output directory 'x' is not private".to_owned())
        });
        let left = (extra.exists(), dir.exists());
        let _ = fs::remove_dir_all(&parent);
        assert_eq!(
            result.err(),
            Some(format!(
                "output directory 'x' is not private\nerror: incomplete output left at '{}'",
                dir.display()
            ))
        );
        assert_eq!(left, (true, true), "nothing else may be removed");
    }

    #[test]
    fn a_failure_to_pre_create_a_file_names_that_file() {
        let dir = env::temp_dir().join(format!("hpq-kem-unit-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir(&dir).expect("create");
        let existing = dir.join("private.pem");
        fs::write(&existing, b"x").expect("write");
        let mut workspace = Workspace {
            dir: dir.clone(),
            created: Vec::new(),
        };
        let result = workspace.precreate("private.pem");
        let _ = fs::remove_dir_all(&dir);
        assert_eq!(
            result,
            Err(format!(
                "cannot create output file '{}'",
                existing.display()
            ))
        );
        assert!(workspace.created.is_empty());
    }
}
