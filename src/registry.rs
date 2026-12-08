//! Built-in, read-only cryptographic algorithm registry (informational only).

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Purpose {
    KeyEncapsulation,
    KeyAgreement,
    PublicKeyEncryption,
    DigitalSignature,
    SymmetricBlockEncryption,
    Hashing,
}

impl Purpose {
    pub fn label(self) -> &'static str {
        ""
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum QuantumClass {
    Vulnerable,
    SecurityMargin,
    PostQuantumDesign,
    NotAssessed,
}

impl QuantumClass {
    pub fn label(self) -> &'static str {
        ""
    }

    pub fn description(self) -> &'static str {
        ""
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Standardization {
    NistFips,
    NistSp,
    IetfInformationalRfc,
}

impl Standardization {
    pub fn label(self) -> &'static str {
        ""
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PqcCategory {
    Category1,
    Category2,
    Category3,
    Category5,
    ParameterDependent,
    NotApplicable,
}

impl PqcCategory {
    pub fn label(self) -> &'static str {
        ""
    }
}

pub struct Reference {
    pub id: &'static str,
    pub url: &'static str,
}

pub struct Algorithm {
    pub id: &'static str,
    pub name: &'static str,
    pub family: &'static str,
    pub purposes: &'static [Purpose],
    pub standardization: Standardization,
    pub quantum: QuantumClass,
    pub pqc_category: PqcCategory,
    pub references: &'static [Reference],
    pub notes: &'static str,
}

pub fn all() -> &'static [Algorithm] {
    &[]
}

pub fn find(_id: &str) -> Option<&'static Algorithm> {
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    const REQUIRED_IDS: [&str; 16] = [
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
    ];

    fn entry(id: &str) -> &'static Algorithm {
        find(id).unwrap_or_else(|| panic!("missing registry entry {id}"))
    }

    #[test]
    fn has_exactly_16_entries() {
        assert_eq!(all().len(), 16);
    }

    #[test]
    fn identifiers_are_unique_case_insensitively() {
        let entries = all();
        assert_eq!(entries.len(), REQUIRED_IDS.len());
        for (i, a) in entries.iter().enumerate() {
            for b in &entries[i + 1..] {
                assert!(
                    !a.id.eq_ignore_ascii_case(b.id),
                    "duplicate identifier {} / {}",
                    a.id,
                    b.id
                );
            }
        }
    }

    #[test]
    fn identifiers_match_required_set_in_order() {
        let ids: Vec<&str> = all().iter().map(|a| a.id).collect();
        assert_eq!(ids, REQUIRED_IDS);
    }

    #[test]
    fn every_entry_has_reference_with_https_url() {
        for id in REQUIRED_IDS {
            let references = entry(id).references;
            assert!(!references.is_empty(), "{id} has no reference");
            for reference in references {
                assert!(!reference.id.is_empty(), "{id} has an empty reference id");
                assert!(
                    reference.url.starts_with("https://"),
                    "{id}: {}",
                    reference.url
                );
            }
        }
    }

    #[test]
    fn every_entry_is_retrievable_by_exact_id() {
        for id in REQUIRED_IDS {
            assert_eq!(entry(id).id, id);
        }
    }

    #[test]
    fn lookup_is_ascii_case_insensitive() {
        for (input, canonical) in [
            ("ml-kem-768", "ML-KEM-768"),
            ("Ml-KeM-768", "ML-KEM-768"),
            ("rsa", "RSA"),
            ("ED25519", "Ed25519"),
            ("slh-dsa", "SLH-DSA"),
            ("x25519", "X25519"),
        ] {
            assert_eq!(find(input).map(|a| a.id), Some(canonical), "{input}");
        }
    }

    #[test]
    fn unknown_and_non_ascii_variants_are_rejected() {
        assert!(find("ML-KEM-768").is_some(), "control lookup must succeed");
        for input in [
            "ML-KEM",
            "mlkem768",
            "ML-KEM-768 ",
            " ML-KEM-768",
            "",
            "\u{FF2D}L-KEM-768",
            "ML_KEM_768",
            "SHA-1",
            "DSA",
        ] {
            assert!(find(input).is_none(), "{input:?} must not match");
        }
    }

    #[test]
    fn rsa_has_encryption_and_signature_purposes() {
        assert_eq!(
            entry("RSA").purposes,
            [Purpose::PublicKeyEncryption, Purpose::DigitalSignature]
        );
    }

    #[test]
    fn ml_kem_categories_are_1_3_5() {
        assert_eq!(entry("ML-KEM-512").pqc_category, PqcCategory::Category1);
        assert_eq!(entry("ML-KEM-768").pqc_category, PqcCategory::Category3);
        assert_eq!(entry("ML-KEM-1024").pqc_category, PqcCategory::Category5);
    }

    #[test]
    fn ml_dsa_categories_are_2_3_5() {
        assert_eq!(entry("ML-DSA-44").pqc_category, PqcCategory::Category2);
        assert_eq!(entry("ML-DSA-65").pqc_category, PqcCategory::Category3);
        assert_eq!(entry("ML-DSA-87").pqc_category, PqcCategory::Category5);
    }

    #[test]
    fn slh_dsa_category_is_parameter_dependent() {
        assert_eq!(
            entry("SLH-DSA").pqc_category,
            PqcCategory::ParameterDependent
        );
    }

    #[test]
    fn kems_are_not_encryption_or_signature() {
        for id in ["ML-KEM-512", "ML-KEM-768", "ML-KEM-1024"] {
            assert_eq!(entry(id).purposes, [Purpose::KeyEncapsulation], "{id}");
        }
    }

    #[test]
    fn signature_algorithms_are_not_encryption() {
        for id in [
            "ECDSA",
            "Ed25519",
            "ML-DSA-44",
            "ML-DSA-65",
            "ML-DSA-87",
            "SLH-DSA",
        ] {
            assert_eq!(entry(id).purposes, [Purpose::DigitalSignature], "{id}");
        }
    }

    #[test]
    fn quantum_classes_match_spec() {
        use QuantumClass::{PostQuantumDesign, SecurityMargin, Vulnerable};
        for (id, expected) in [
            ("RSA", Vulnerable),
            ("ECDSA", Vulnerable),
            ("ECDH", Vulnerable),
            ("X25519", Vulnerable),
            ("Ed25519", Vulnerable),
            ("AES-128", SecurityMargin),
            ("AES-256", SecurityMargin),
            ("SHA-256", SecurityMargin),
            ("SHA-512", SecurityMargin),
            ("ML-KEM-512", PostQuantumDesign),
            ("ML-KEM-768", PostQuantumDesign),
            ("ML-KEM-1024", PostQuantumDesign),
            ("ML-DSA-44", PostQuantumDesign),
            ("ML-DSA-65", PostQuantumDesign),
            ("ML-DSA-87", PostQuantumDesign),
            ("SLH-DSA", PostQuantumDesign),
        ] {
            assert_eq!(entry(id).quantum, expected, "{id}");
        }
    }

    #[test]
    fn no_forbidden_claims_in_text() {
        assert_eq!(all().len(), REQUIRED_IDS.len());
        for a in all() {
            let mut fields = vec![
                a.id,
                a.name,
                a.family,
                a.notes,
                a.standardization.label(),
                a.quantum.label(),
                a.quantum.description(),
                a.pqc_category.label(),
            ];
            fields.extend(a.purposes.iter().map(|p| p.label()));
            fields.extend(a.references.iter().flat_map(|r| [r.id, r.url]));
            for field in fields {
                let lower = field.to_ascii_lowercase();
                for forbidden in ["unbreakable", "quantum-proof", "quantum-safe"] {
                    assert!(!lower.contains(forbidden), "{}: {field}", a.id);
                }
            }
        }
    }
}
