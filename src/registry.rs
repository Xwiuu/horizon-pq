//! Built-in, read-only cryptographic algorithm registry (informational only).
//!
//! Data and lookup only: no I/O, no argument parsing. Every entry is
//! compiled in; the registry is a snapshot of the sources documented in
//! `docs/REGISTRY.md`.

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
        match self {
            Self::KeyEncapsulation => "key-encapsulation",
            Self::KeyAgreement => "key-agreement",
            Self::PublicKeyEncryption => "public-key-encryption",
            Self::DigitalSignature => "digital-signature",
            Self::SymmetricBlockEncryption => "symmetric-block-encryption",
            Self::Hashing => "hashing",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum QuantumClass {
    Vulnerable,
    SecurityMargin,
    PostQuantumDesign,
    #[allow(
        dead_code,
        reason = "part of the classification model; no current entry is unassessed"
    )]
    NotAssessed,
}

impl QuantumClass {
    pub fn label(self) -> &'static str {
        match self {
            Self::Vulnerable => "quantum-vulnerable",
            Self::SecurityMargin => "quantum-margin",
            Self::PostQuantumDesign => "post-quantum-design",
            Self::NotAssessed => "not-assessed",
        }
    }

    pub fn description(self) -> &'static str {
        match self {
            Self::Vulnerable => {
                "vulnerable to known quantum algorithms on a sufficiently capable fault-tolerant quantum computer"
            }
            Self::SecurityMargin => {
                "not based on factoring or discrete logarithms; subject to quantum security-margin considerations"
            }
            Self::PostQuantumDesign => "designed for post-quantum resistance",
            Self::NotAssessed => "unknown or not assessed",
        }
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
        match self {
            Self::NistFips => "Published NIST FIPS",
            Self::NistSp => "Published NIST Special Publication",
            Self::IetfInformationalRfc => "IETF RFC (Informational)",
        }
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
        match self {
            Self::Category1 => "1",
            Self::Category2 => "2",
            Self::Category3 => "3",
            Self::Category5 => "5",
            Self::ParameterDependent => "parameter-dependent",
            Self::NotApplicable => "not-applicable",
        }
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

const FIPS_203: Reference = Reference {
    id: "FIPS 203",
    url: "https://csrc.nist.gov/pubs/fips/203/final",
};
const FIPS_204: Reference = Reference {
    id: "FIPS 204",
    url: "https://csrc.nist.gov/pubs/fips/204/final",
};
const FIPS_205: Reference = Reference {
    id: "FIPS 205",
    url: "https://csrc.nist.gov/pubs/fips/205/final",
};
const FIPS_197: Reference = Reference {
    id: "FIPS 197",
    url: "https://csrc.nist.gov/pubs/fips/197/final",
};
const FIPS_180_4: Reference = Reference {
    id: "FIPS 180-4",
    url: "https://csrc.nist.gov/pubs/fips/180-4/upd1/final",
};
const FIPS_186_5: Reference = Reference {
    id: "FIPS 186-5",
    url: "https://csrc.nist.gov/pubs/fips/186-5/final",
};
const SP_800_56A_R3: Reference = Reference {
    id: "SP 800-56A Rev. 3",
    url: "https://csrc.nist.gov/pubs/sp/800/56/a/r3/final",
};
const RFC_7748: Reference = Reference {
    id: "RFC 7748",
    url: "https://www.rfc-editor.org/rfc/rfc7748",
};
const RFC_8032: Reference = Reference {
    id: "RFC 8032",
    url: "https://www.rfc-editor.org/rfc/rfc8032",
};
const RFC_8017: Reference = Reference {
    id: "RFC 8017",
    url: "https://www.rfc-editor.org/rfc/rfc8017",
};
const PQC_CFP_2016: Reference = Reference {
    id: "NIST PQC Call for Proposals (2016)",
    url: "https://csrc.nist.gov/CSRC/media/Projects/Post-Quantum-Cryptography/documents/call-for-proposals-final-dec-2016.pdf",
};

const ML_KEM_FAMILY: &str = "Module lattice (Module Learning With Errors)";
const ML_DSA_FAMILY: &str = "Module lattice (MLWE and SelfTargetMSIS)";

static REGISTRY: [Algorithm; 16] = [
    Algorithm {
        id: "RSA",
        name: "RSA",
        family: "Integer factorization",
        purposes: &[Purpose::PublicKeyEncryption, Purpose::DigitalSignature],
        standardization: Standardization::NistFips,
        quantum: QuantumClass::Vulnerable,
        pqc_category: PqcCategory::NotApplicable,
        references: &[FIPS_186_5, RFC_8017],
        notes: "Family-level entry. Security depends on the modulus size and scheme; no universal security strength or parameter size is assigned. Signatures are specified in FIPS 186-5 and RSAES-OAEP encryption in RFC 8017.",
    },
    Algorithm {
        id: "ECDSA",
        name: "Elliptic Curve Digital Signature Algorithm",
        family: "Elliptic-curve discrete logarithm",
        purposes: &[Purpose::DigitalSignature],
        standardization: Standardization::NistFips,
        quantum: QuantumClass::Vulnerable,
        pqc_category: PqcCategory::NotApplicable,
        references: &[FIPS_186_5],
        notes: "Family-level entry. Security depends on the elliptic curve; no universal security strength is assigned.",
    },
    Algorithm {
        id: "ECDH",
        name: "Elliptic Curve Diffie-Hellman",
        family: "Elliptic-curve discrete logarithm",
        purposes: &[Purpose::KeyAgreement],
        standardization: Standardization::NistSp,
        quantum: QuantumClass::Vulnerable,
        pqc_category: PqcCategory::NotApplicable,
        references: &[SP_800_56A_R3],
        notes: "Family-level entry. Corresponds to the ECC CDH primitive of SP 800-56A Rev. 3. Security depends on the elliptic curve; no universal security strength is assigned.",
    },
    Algorithm {
        id: "X25519",
        name: "X25519",
        family: "Elliptic-curve Diffie-Hellman on Curve25519",
        purposes: &[Purpose::KeyAgreement],
        standardization: Standardization::IetfInformationalRfc,
        quantum: QuantumClass::Vulnerable,
        pqc_category: PqcCategory::NotApplicable,
        references: &[RFC_7748],
        notes: "Diffie-Hellman function on Curve25519, which RFC 7748 targets at the ~128-bit classical security level. Not included in SP 800-56A Rev. 3.",
    },
    Algorithm {
        id: "Ed25519",
        name: "Ed25519",
        family: "Edwards-curve Digital Signature Algorithm (EdDSA) on edwards25519",
        purposes: &[Purpose::DigitalSignature],
        standardization: Standardization::NistFips,
        quantum: QuantumClass::Vulnerable,
        pqc_category: PqcCategory::NotApplicable,
        references: &[FIPS_186_5, RFC_8032],
        notes: "EdDSA instance specified in RFC 8032 and approved in FIPS 186-5, which states it is intended to provide approximately 128 bits of classical security.",
    },
    Algorithm {
        id: "AES-128",
        name: "AES-128",
        family: "Block cipher (Rijndael)",
        purposes: &[Purpose::SymmetricBlockEncryption],
        standardization: Standardization::NistFips,
        quantum: QuantumClass::SecurityMargin,
        pqc_category: PqcCategory::NotApplicable,
        references: &[FIPS_197, PQC_CFP_2016],
        notes: "128-bit key, 128-bit block. NIST PQC security category 1 is defined relative to key search on a block cipher with a 128-bit key, such as AES-128.",
    },
    Algorithm {
        id: "AES-256",
        name: "AES-256",
        family: "Block cipher (Rijndael)",
        purposes: &[Purpose::SymmetricBlockEncryption],
        standardization: Standardization::NistFips,
        quantum: QuantumClass::SecurityMargin,
        pqc_category: PqcCategory::NotApplicable,
        references: &[FIPS_197, PQC_CFP_2016],
        notes: "256-bit key, 128-bit block. NIST PQC security category 5 is defined relative to key search on a block cipher with a 256-bit key, such as AES-256.",
    },
    Algorithm {
        id: "SHA-256",
        name: "SHA-256",
        family: "SHA-2 hash function",
        purposes: &[Purpose::Hashing],
        standardization: Standardization::NistFips,
        quantum: QuantumClass::SecurityMargin,
        pqc_category: PqcCategory::NotApplicable,
        references: &[FIPS_180_4, PQC_CFP_2016],
        notes: "256-bit message digest. NIST PQC security category 2 is defined relative to collision search on a 256-bit hash function, such as SHA-256.",
    },
    Algorithm {
        id: "SHA-512",
        name: "SHA-512",
        family: "SHA-2 hash function",
        purposes: &[Purpose::Hashing],
        standardization: Standardization::NistFips,
        quantum: QuantumClass::SecurityMargin,
        pqc_category: PqcCategory::NotApplicable,
        references: &[FIPS_180_4],
        notes: "512-bit message digest.",
    },
    Algorithm {
        id: "ML-KEM-512",
        name: "Module-Lattice-Based Key-Encapsulation Mechanism, ML-KEM-512 parameter set",
        family: ML_KEM_FAMILY,
        purposes: &[Purpose::KeyEncapsulation],
        standardization: Standardization::NistFips,
        quantum: QuantumClass::PostQuantumDesign,
        pqc_category: PqcCategory::Category1,
        references: &[FIPS_203],
        notes: "Key-encapsulation mechanism, not a general-purpose encryption algorithm. FIPS 203 claims security category 1.",
    },
    Algorithm {
        id: "ML-KEM-768",
        name: "Module-Lattice-Based Key-Encapsulation Mechanism, ML-KEM-768 parameter set",
        family: ML_KEM_FAMILY,
        purposes: &[Purpose::KeyEncapsulation],
        standardization: Standardization::NistFips,
        quantum: QuantumClass::PostQuantumDesign,
        pqc_category: PqcCategory::Category3,
        references: &[FIPS_203],
        notes: "Key-encapsulation mechanism, not a general-purpose encryption algorithm. FIPS 203 claims security category 3.",
    },
    Algorithm {
        id: "ML-KEM-1024",
        name: "Module-Lattice-Based Key-Encapsulation Mechanism, ML-KEM-1024 parameter set",
        family: ML_KEM_FAMILY,
        purposes: &[Purpose::KeyEncapsulation],
        standardization: Standardization::NistFips,
        quantum: QuantumClass::PostQuantumDesign,
        pqc_category: PqcCategory::Category5,
        references: &[FIPS_203],
        notes: "Key-encapsulation mechanism, not a general-purpose encryption algorithm. FIPS 203 claims security category 5.",
    },
    Algorithm {
        id: "ML-DSA-44",
        name: "Module-Lattice-Based Digital Signature Algorithm, ML-DSA-44 parameter set",
        family: ML_DSA_FAMILY,
        purposes: &[Purpose::DigitalSignature],
        standardization: Standardization::NistFips,
        quantum: QuantumClass::PostQuantumDesign,
        pqc_category: PqcCategory::Category2,
        references: &[FIPS_204],
        notes: "Digital signature algorithm, not an encryption algorithm. FIPS 204 claims security category 2, reduced to category 1 if key generation uses an approved RBG with at least 128 but less than 192 bits of security strength (FIPS 204, Section 3.6.1).",
    },
    Algorithm {
        id: "ML-DSA-65",
        name: "Module-Lattice-Based Digital Signature Algorithm, ML-DSA-65 parameter set",
        family: ML_DSA_FAMILY,
        purposes: &[Purpose::DigitalSignature],
        standardization: Standardization::NistFips,
        quantum: QuantumClass::PostQuantumDesign,
        pqc_category: PqcCategory::Category3,
        references: &[FIPS_204],
        notes: "Digital signature algorithm, not an encryption algorithm. FIPS 204 claims security category 3.",
    },
    Algorithm {
        id: "ML-DSA-87",
        name: "Module-Lattice-Based Digital Signature Algorithm, ML-DSA-87 parameter set",
        family: ML_DSA_FAMILY,
        purposes: &[Purpose::DigitalSignature],
        standardization: Standardization::NistFips,
        quantum: QuantumClass::PostQuantumDesign,
        pqc_category: PqcCategory::Category5,
        references: &[FIPS_204],
        notes: "Digital signature algorithm, not an encryption algorithm. FIPS 204 claims security category 5.",
    },
    Algorithm {
        id: "SLH-DSA",
        name: "Stateless Hash-Based Digital Signature Algorithm",
        family: "Stateless hash-based signature (derived from SPHINCS+)",
        purposes: &[Purpose::DigitalSignature],
        standardization: Standardization::NistFips,
        quantum: QuantumClass::PostQuantumDesign,
        pqc_category: PqcCategory::ParameterDependent,
        references: &[FIPS_205],
        notes: "Family-level entry. FIPS 205 specifies 12 parameter sets whose claimed security categories are 1, 3 or 5 depending on the parameter set; no single category applies to the family.",
    },
];

/// All registry entries, in registry order.
pub fn all() -> &'static [Algorithm] {
    &REGISTRY
}

/// Looks up an entry by identifier, ignoring ASCII case only.
pub fn find(id: &str) -> Option<&'static Algorithm> {
    REGISTRY.iter().find(|a| a.id.eq_ignore_ascii_case(id))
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
