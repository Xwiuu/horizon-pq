//! Offline, read-only textual discovery of registry identifiers in local
//! source files.
//!
//! Traversal and matching only: returns data, performs no printing and no
//! argument parsing. A finding is textual evidence only. See
//! `docs/DISCOVERY.md`.

use std::io;
use std::path::{Path, PathBuf};

use crate::registry::Algorithm;

/// Resource limits of one scan (see `docs/DISCOVERY.md`).
#[derive(Clone, Copy, Debug)]
pub struct Limits {
    pub max_depth: u64,
    pub max_entries: u64,
    pub max_files: u64,
    pub max_file_bytes: u64,
    pub max_total_bytes: u64,
    pub max_findings: u64,
}

impl Limits {
    pub const DEFAULT: Self = Self {
        max_depth: 64,
        max_entries: 100_000,
        max_files: 10_000,
        max_file_bytes: 1_048_576,
        max_total_bytes: 67_108_864,
        max_findings: 10_000,
    };
}

/// The limit that stopped a scan.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LimitKind {
    Depth,
    Entries,
    Files,
    TotalBytes,
    Findings,
}

/// Fixed error reasons; operating-system messages are never reported.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reason {
    PermissionDenied,
    NotFound,
    Io,
    NotRegularFile,
}

impl Reason {
    pub fn of(error: &io::Error) -> Self {
        let _ = error;
        Self::Io
    }
}

/// Entries intentionally not inspected, by category.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Skipped {
    pub hidden: u64,
    pub symbolic_link: u64,
    pub excluded_directory: u64,
    pub unsupported_extension: u64,
    pub special_file: u64,
    pub oversized: u64,
}

/// An entry that could not be inspected. `path` is relative to the root;
/// an empty path is the root itself.
#[derive(Debug, PartialEq, Eq)]
pub struct ScanError {
    pub path: PathBuf,
    pub reason: Reason,
}

/// Textual evidence of a registry identifier at a 1-based line of a file.
pub struct Finding {
    pub path: PathBuf,
    pub line: u64,
    pub algorithm: &'static Algorithm,
}

/// Everything a scan collected, in report order.
pub struct Report {
    pub files_scanned: u64,
    pub skipped: Skipped,
    pub errors: Vec<ScanError>,
    pub findings: Vec<Finding>,
    /// The first limit reached, with its active value.
    pub limit: Option<(LimitKind, u64)>,
}

impl Report {
    pub fn is_complete(&self) -> bool {
        self.limit.is_none() && self.errors.is_empty()
    }
}

/// Scans the directory `root`. `Err` only when `root` itself cannot be read.
pub fn scan(root: &Path, limits: &Limits) -> Result<Report, Reason> {
    let _ = (root, limits);
    Ok(Report {
        files_scanned: 0,
        skipped: Skipped::default(),
        errors: Vec::new(),
        findings: Vec::new(),
        limit: None,
    })
}

/// Returns `(line, algorithm)` for every registry identifier found in
/// `content`, ordered by line and then by identifier bytes.
pub fn find_matches(content: &[u8]) -> Vec<(u64, &'static Algorithm)> {
    let _ = content;
    Vec::new()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{env, fs, process};

    fn ids(content: &[u8]) -> Vec<(u64, &'static str)> {
        find_matches(content)
            .into_iter()
            .map(|(line, algorithm)| (line, algorithm.id))
            .collect()
    }

    #[test]
    fn all_16_ids_found_with_canonical_id_and_registry_class() {
        let expected = [
            ("RSA", "quantum-vulnerable"),
            ("ECDSA", "quantum-vulnerable"),
            ("ECDH", "quantum-vulnerable"),
            ("X25519", "quantum-vulnerable"),
            ("Ed25519", "quantum-vulnerable"),
            ("AES-128", "quantum-margin"),
            ("AES-256", "quantum-margin"),
            ("SHA-256", "quantum-margin"),
            ("SHA-512", "quantum-margin"),
            ("ML-KEM-512", "post-quantum-design"),
            ("ML-KEM-768", "post-quantum-design"),
            ("ML-KEM-1024", "post-quantum-design"),
            ("ML-DSA-44", "post-quantum-design"),
            ("ML-DSA-65", "post-quantum-design"),
            ("ML-DSA-87", "post-quantum-design"),
            ("SLH-DSA", "post-quantum-design"),
        ];
        let content: String = expected.iter().map(|(id, _)| format!("{id}\n")).collect();
        let found: Vec<(u64, &str, &str)> = find_matches(content.as_bytes())
            .into_iter()
            .map(|(line, algorithm)| (line, algorithm.id, algorithm.quantum.label()))
            .collect();
        let wanted: Vec<(u64, &str, &str)> = expected
            .iter()
            .zip(1..)
            .map(|((id, class), line)| (line, *id, *class))
            .collect();
        assert_eq!(found, wanted);
    }

    #[test]
    fn lowercase_and_mixed_case_match_canonical_id() {
        assert_eq!(
            ids(b"rsa\nMl-Kem-768\nsha-512\ned25519\nslh-dsa\n"),
            [
                (1, "RSA"),
                (2, "ML-KEM-768"),
                (3, "SHA-512"),
                (4, "Ed25519"),
                (5, "SLH-DSA")
            ]
        );
    }

    #[test]
    fn boundary_positives() {
        for (content, id) in [
            ("AES-256-GCM", "AES-256"),
            ("HMAC-SHA-256", "SHA-256"),
            ("rsa_key", "RSA"),
            ("(RSA)", "RSA"),
            ("\"ml-kem-768\"", "ML-KEM-768"),
            ("RSA", "RSA"),
            ("RSA at line start", "RSA"),
            ("at line end RSA", "RSA"),
            ("EVP_PKEY_RSA", "RSA"),
            ("path/ECDH.rs", "ECDH"),
        ] {
            assert_eq!(ids(content.as_bytes()), [(1, id)], "{content:?}");
        }
    }

    #[test]
    fn boundary_negatives() {
        for content in [
            "ML-KEM-7680",
            "SHA-2560",
            "PARSER",
            "RSAKey",
            "XRSA",
            "AES-1280",
            "RSA2048",
            "x25519dalek",
            "Ed25519ph",
        ] {
            assert!(ids(content.as_bytes()).is_empty(), "{content:?}");
        }
    }

    #[test]
    fn sha_512_slash_256_reports_sha_512() {
        assert_eq!(ids(b"SHA-512/256"), [(1, "SHA-512")]);
    }

    #[test]
    fn several_ids_on_one_line_sorted_by_id_bytes() {
        assert_eq!(
            ids(b"X25519 then RSA then ECDH then AES-256 then AES-128"),
            [
                (1, "AES-128"),
                (1, "AES-256"),
                (1, "ECDH"),
                (1, "RSA"),
                (1, "X25519")
            ]
        );
    }

    #[test]
    fn duplicates_on_one_line_yield_one_finding() {
        assert_eq!(ids(b"RSA rsa Rsa (RSA)"), [(1, "RSA")]);
    }

    #[test]
    fn line_numbers_are_1_based() {
        assert_eq!(
            ids(b"\n\nRSA\n\nECDH\nRSA"),
            [(3, "RSA"), (5, "ECDH"), (6, "RSA")]
        );
    }

    #[test]
    fn lf_and_crlf_give_identical_results() {
        let lf = ids(b"none\nRSA\nx ML-DSA-65\n");
        let crlf = ids(b"none\r\nRSA\r\nx ML-DSA-65\r\n");
        assert_eq!(lf, [(2, "RSA"), (3, "ML-DSA-65")]);
        assert_eq!(crlf, lf);
    }

    #[test]
    fn lone_carriage_return_is_not_a_line_terminator() {
        assert_eq!(ids(b"RSA\rECDH"), [(1, "ECDH"), (1, "RSA")]);
    }

    #[test]
    fn invalid_utf8_and_nul_bytes_around_matches() {
        assert_eq!(
            ids(b"\xff\x00RSA\x00\xfe\n\x80ML-KEM-512\xc3\n\x00\x00\x00"),
            [(1, "RSA"), (2, "ML-KEM-512")]
        );
    }

    #[test]
    fn unknown_algorithms_are_not_matched() {
        assert!(ids(b"SHA-1 DSA 3DES MD5 SHA3-256\nsha-1 dsa 3des md5 sha3-256").is_empty());
    }

    #[test]
    fn empty_content_has_no_matches() {
        assert!(ids(b"").is_empty());
    }

    /// A temporary directory tree removed on drop.
    struct TempTree {
        root: PathBuf,
    }

    impl TempTree {
        fn new(name: &str) -> Self {
            let root = env::temp_dir().join(format!("horizon-pq-unit-{}-{name}", process::id()));
            if root.exists() {
                fs::remove_dir_all(&root).expect("remove stale fixture");
            }
            fs::create_dir_all(&root).expect("create fixture root");
            Self { root }
        }

        fn file(&self, relative: &str, content: &[u8]) {
            let path = self.root.join(relative);
            fs::create_dir_all(path.parent().expect("parent")).expect("create parent");
            fs::write(path, content).expect("write fixture file");
        }

        fn scan(&self, limits: Limits) -> Report {
            scan(&self.root, &limits).expect("scan root")
        }
    }

    impl Drop for TempTree {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.root);
        }
    }

    fn found(report: &Report) -> Vec<(String, u64, &'static str)> {
        report
            .findings
            .iter()
            .map(|f| (f.path.to_string_lossy().into_owned(), f.line, f.algorithm.id))
            .collect()
    }

    #[test]
    fn scan_reports_relative_paths_in_report_order() {
        let tree = TempTree::new("order");
        tree.file("b.rs", b"RSA\n");
        tree.file("a/z.py", b"x\nECDH RSA\n");
        tree.file("a.rs", b"ML-DSA-44\n");
        let report = tree.scan(Limits::DEFAULT);
        assert!(report.is_complete());
        assert_eq!(report.files_scanned, 3);
        assert_eq!(
            found(&report),
            [
                ("a/z.py".to_owned(), 2, "ECDH"),
                ("a/z.py".to_owned(), 2, "RSA"),
                ("a.rs".to_owned(), 1, "ML-DSA-44"),
                ("b.rs".to_owned(), 1, "RSA"),
            ]
        );
    }

    #[test]
    fn depth_limit() {
        let tree = TempTree::new("depth");
        tree.file("a/b/f.rs", b"RSA\n");
        let at_limit = tree.scan(Limits {
            max_depth: 2,
            ..Limits::DEFAULT
        });
        assert!(at_limit.is_complete());
        assert_eq!(at_limit.files_scanned, 1);
        assert_eq!(found(&at_limit), [("a/b/f.rs".to_owned(), 1, "RSA")]);

        let over = tree.scan(Limits {
            max_depth: 1,
            ..Limits::DEFAULT
        });
        assert!(!over.is_complete());
        assert_eq!(over.limit, Some((LimitKind::Depth, 1)));
        assert_eq!(over.files_scanned, 0);
    }

    #[test]
    fn entries_limit() {
        let tree = TempTree::new("entries");
        tree.file("a.rs", b"RSA\n");
        tree.file("b.rs", b"RSA\n");
        tree.file("c.txt", b"RSA\n");
        let at_limit = tree.scan(Limits {
            max_entries: 3,
            ..Limits::DEFAULT
        });
        assert!(at_limit.is_complete());
        assert_eq!(at_limit.files_scanned, 2);
        assert_eq!(at_limit.skipped.unsupported_extension, 1);

        let over = tree.scan(Limits {
            max_entries: 2,
            ..Limits::DEFAULT
        });
        assert_eq!(over.limit, Some((LimitKind::Entries, 2)));
        assert_eq!(over.files_scanned, 0);
    }

    #[test]
    fn files_limit() {
        let tree = TempTree::new("files");
        tree.file("a.rs", b"RSA\n");
        tree.file("b.rs", b"ECDH\n");
        tree.file("c.rs", b"X25519\n");
        let at_limit = tree.scan(Limits {
            max_files: 3,
            ..Limits::DEFAULT
        });
        assert!(at_limit.is_complete());
        assert_eq!(at_limit.files_scanned, 3);

        let over = tree.scan(Limits {
            max_files: 2,
            ..Limits::DEFAULT
        });
        assert_eq!(over.limit, Some((LimitKind::Files, 2)));
        assert_eq!(over.files_scanned, 2);
        assert_eq!(
            found(&over),
            [("a.rs".to_owned(), 1, "RSA"), ("b.rs".to_owned(), 1, "ECDH")]
        );
    }

    #[test]
    fn total_bytes_limit() {
        let tree = TempTree::new("bytes");
        tree.file("a.rs", b"RSA\n");
        tree.file("b.rs", b"RSA\n");
        let at_limit = tree.scan(Limits {
            max_total_bytes: 8,
            ..Limits::DEFAULT
        });
        assert!(at_limit.is_complete());
        assert_eq!(at_limit.files_scanned, 2);

        let over = tree.scan(Limits {
            max_total_bytes: 4,
            ..Limits::DEFAULT
        });
        assert_eq!(over.limit, Some((LimitKind::TotalBytes, 4)));
        assert_eq!(over.files_scanned, 1);
        assert_eq!(found(&over), [("a.rs".to_owned(), 1, "RSA")]);
    }

    #[test]
    fn findings_limit_keeps_findings_up_to_limit() {
        let tree = TempTree::new("findings");
        tree.file("a.rs", b"RSA\nECDH\nX25519\n");
        let at_limit = tree.scan(Limits {
            max_findings: 3,
            ..Limits::DEFAULT
        });
        assert!(at_limit.is_complete());
        assert_eq!(at_limit.files_scanned, 1);
        assert_eq!(at_limit.findings.len(), 3);

        let over = tree.scan(Limits {
            max_findings: 2,
            ..Limits::DEFAULT
        });
        assert_eq!(over.limit, Some((LimitKind::Findings, 2)));
        assert_eq!(over.files_scanned, 0);
        assert_eq!(
            found(&over),
            [("a.rs".to_owned(), 1, "RSA"), ("a.rs".to_owned(), 2, "ECDH")]
        );
    }

    #[test]
    fn file_bytes_limit_skips_oversized_without_stopping() {
        let tree = TempTree::new("filebytes");
        tree.file("a.rs", b"RSA\n");
        tree.file("b.rs", b"ECDH\n");
        tree.file("c.rs", b"X255\n");
        let report = tree.scan(Limits {
            max_file_bytes: 4,
            ..Limits::DEFAULT
        });
        assert!(report.is_complete());
        assert_eq!(report.files_scanned, 1);
        assert_eq!(report.skipped.oversized, 2);
        assert_eq!(found(&report), [("a.rs".to_owned(), 1, "RSA")]);
    }

    #[test]
    fn reason_maps_error_kinds_to_fixed_reasons() {
        use io::ErrorKind;
        assert_eq!(
            Reason::of(&io::Error::from(ErrorKind::PermissionDenied)),
            Reason::PermissionDenied
        );
        assert_eq!(
            Reason::of(&io::Error::from(ErrorKind::NotFound)),
            Reason::NotFound
        );
        assert_eq!(
            Reason::of(&io::Error::from(ErrorKind::InvalidData)),
            Reason::Io
        );
    }
}
