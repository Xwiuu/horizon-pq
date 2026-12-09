//! Post-quantum migration guidance: pure rule evaluation and fixed texts.
//!
//! No I/O, no argument parsing, no rendering. The outcome is derived only
//! from registry metadata and an operator-declared usage; it never confirms
//! cryptographic use. The rules are documented in `docs/MIGRATION.md`.

use crate::registry::{Algorithm, Purpose, QuantumClass};
use crate::risk;

/// Operator-declared usage of an algorithm.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Usage {
    Signature,
    KeyEstablishment,
    Encryption,
    Hashing,
    Unknown,
}

impl Usage {
    pub const ALL: [Self; 5] = [
        Self::Signature,
        Self::KeyEstablishment,
        Self::Encryption,
        Self::Hashing,
        Self::Unknown,
    ];

    pub fn label(self) -> &'static str {
        match self {
            Self::Signature => "signature",
            Self::KeyEstablishment => "key-establishment",
            Self::Encryption => "encryption",
            Self::Hashing => "hashing",
            Self::Unknown => "unknown",
        }
    }

    /// Whether a registry purpose is compatible with this declared usage.
    pub(crate) fn is_compatible(self, purpose: Purpose) -> bool {
        match self {
            Self::Signature => purpose == Purpose::DigitalSignature,
            Self::KeyEstablishment => matches!(
                purpose,
                Purpose::KeyAgreement | Purpose::KeyEncapsulation | Purpose::PublicKeyEncryption
            ),
            Self::Encryption => matches!(
                purpose,
                Purpose::SymmetricBlockEncryption | Purpose::PublicKeyEncryption
            ),
            Self::Hashing => purpose == Purpose::Hashing,
            Self::Unknown => true,
        }
    }

    /// The usage of the HNDL model derived from this declared usage.
    pub fn hndl_usage(self) -> risk::Usage {
        match self {
            Self::Signature => risk::Usage::Signature,
            Self::KeyEstablishment | Self::Encryption => risk::Usage::Confidentiality,
            Self::Hashing | Self::Unknown => risk::Usage::Unknown,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Rule {
    M1,
    M2,
    M3,
    M4,
    M5,
    M6,
}

impl Rule {
    pub fn label(self) -> &'static str {
        match self {
            Self::M1 => "M1",
            Self::M2 => "M2",
            Self::M3 => "M3",
            Self::M4 => "M4",
            Self::M5 => "M5",
            Self::M6 => "M6",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    ReviewMigration,
    ConfirmUsage,
    ReviewSecurityMargin,
    ValidatePqIntegration,
    IncompatibleUsage,
    InsufficientContext,
}

impl Outcome {
    /// Every outcome, in report order.
    pub const ALL: [Self; 6] = [
        Self::ReviewMigration,
        Self::ConfirmUsage,
        Self::ReviewSecurityMargin,
        Self::ValidatePqIntegration,
        Self::IncompatibleUsage,
        Self::InsufficientContext,
    ];

    pub fn label(self) -> &'static str {
        match self {
            Self::ReviewMigration => "REVIEW_MIGRATION",
            Self::ConfirmUsage => "CONFIRM_USAGE",
            Self::ReviewSecurityMargin => "REVIEW_SECURITY_MARGIN",
            Self::ValidatePqIntegration => "VALIDATE_PQ_INTEGRATION",
            Self::IncompatibleUsage => "INCOMPATIBLE_USAGE",
            Self::InsufficientContext => "INSUFFICIENT_CONTEXT",
        }
    }
}

/// The migration path of a quantum-vulnerable assessment (rule M4).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Path {
    Signature,
    KeyAgreement,
    KeyTransport,
    PublicKeyEncryption,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Assessment {
    pub rule: Rule,
    pub outcome: Outcome,
    /// Only for rule M4.
    pub path: Option<Path>,
    /// The single compatible registry purpose, when there is exactly one
    /// and the rule is not M1 or M3.
    pub purpose: Option<Purpose>,
}

/// The M4 path for the single compatible purpose, if the spec defines one.
fn path_for(purpose: Purpose, usage: Usage) -> Option<Path> {
    match (purpose, usage) {
        (Purpose::DigitalSignature, _) => Some(Path::Signature),
        (Purpose::KeyAgreement | Purpose::KeyEncapsulation, _) => Some(Path::KeyAgreement),
        (Purpose::PublicKeyEncryption, Usage::KeyEstablishment) => Some(Path::KeyTransport),
        (Purpose::PublicKeyEncryption, Usage::Encryption) => Some(Path::PublicKeyEncryption),
        _ => None,
    }
}

/// Applies rules M1 to M6 in order; the first match wins.
pub fn assess(algorithm: &Algorithm, usage: Usage) -> Assessment {
    let compatible: Vec<Purpose> = algorithm
        .purposes
        .iter()
        .copied()
        .filter(|&purpose| usage.is_compatible(purpose))
        .collect();
    let single = match compatible.as_slice() {
        [purpose] => Some(*purpose),
        _ => None,
    };
    let result = |rule, outcome, path, purpose| Assessment {
        rule,
        outcome,
        path,
        purpose,
    };
    if compatible.is_empty() {
        return result(Rule::M1, Outcome::IncompatibleUsage, None, None);
    }
    if algorithm.quantum == QuantumClass::NotAssessed {
        return result(Rule::M2, Outcome::InsufficientContext, None, single);
    }
    let confirm = || result(Rule::M3, Outcome::ConfirmUsage, None, None);
    let Some(purpose) = single else {
        return confirm();
    };
    match algorithm.quantum {
        QuantumClass::Vulnerable => match path_for(purpose, usage) {
            Some(path) => result(
                Rule::M4,
                Outcome::ReviewMigration,
                Some(path),
                Some(purpose),
            ),
            // No path is defined (and none is invented): ask for the usage.
            None => confirm(),
        },
        QuantumClass::SecurityMargin => {
            result(Rule::M5, Outcome::ReviewSecurityMargin, None, Some(purpose))
        }
        QuantumClass::PostQuantumDesign => result(
            Rule::M6,
            Outcome::ValidatePqIntegration,
            None,
            Some(purpose),
        ),
        QuantumClass::NotAssessed => unreachable!("handled by rule M2"),
    }
}

const M1_RATIONALE: &str = "\
The declared usage is not one of this algorithm's registry purposes, so
no migration path is derived from a contradictory context. Confirm how the
algorithm is actually used, or whether the match refers to something else.
";
const M2_RATIONALE: &str = "\
The registry has not assessed this algorithm's quantum classification, so
no migration guidance can be derived. Unknown is not treated as low risk.
";
const M3_RATIONALE: &str = "\
The algorithm has several registry purposes and the usage is unknown, or
its assessed purpose has no migration path. No single purpose is assumed,
and the migration path differs per purpose. Declare the actual usage.
";
const M4_SIGNATURE_RATIONALE: &str = "\
The registry classifies this algorithm as quantum-vulnerable and the
assessed purpose is digital signature. Signatures are not vulnerable to
harvest-now-decrypt-later attacks, but the transition to post-quantum
signatures is also urgent: it is longer, more complex and needs more parties
to coordinate (NIST IR 8547, Sec. 3).
";
const M4_KEY_AGREEMENT_RATIONALE: &str = "\
The registry classifies this algorithm as quantum-vulnerable and the
assessed purpose is key establishment. Keys established today may protect
data that is captured now and decrypted later (NIST IR 8547). A KEM does
not have a Diffie-Hellman interface: one party encapsulates to the other
party's encapsulation key (NIST SP 800-227), so protocol changes are needed.
";
const M4_KEY_TRANSPORT_RATIONALE: &str = "\
The registry classifies this algorithm as quantum-vulnerable and the
declared usage is key establishment (key transport). Keys established today
may protect data that is captured now and decrypted later (NIST IR 8547).
Key transport encrypts a chosen key to the recipient's public key; with a
KEM, encapsulation produces the shared secret key (NIST SP 800-227 notes
that a KEM may be viewed as key agreement or key transport): an
architectural change, not a substitution.
";
const M4_PUBLIC_KEY_ENCRYPTION_RATIONALE: &str = "\
The registry classifies this algorithm as quantum-vulnerable and the
declared usage is encryption (direct public-key encryption of data). Data
encrypted today may be captured now and decrypted later (NIST IR 8547). A
KEM is not a public-key encryption scheme: public-key encryption can be
built from a KEM and symmetric encryption (KEM-DEM, NIST SP 800-227,
Sec. 5.2.1), which needs an architectural redesign.
";
const M5_RATIONALE: &str = "\
The registry classifies this algorithm as subject to quantum
security-margin considerations, not as quantum-vulnerable. NIST does not
expect to transition away from approved symmetric primitives of at least
128-bit classical security (NIST IR 8547, Sec. 2.1.3 and 4.1.3). Whether the
margin fits depends on the required security level. Keys or signatures
protecting this use are assessed separately and may be quantum-vulnerable.
";
const M6_RATIONALE: &str = "\
The registry classifies this algorithm as designed for post-quantum
resistance (published NIST FIPS). Standardization does not validate any
implementation, parameter choice or system using it: validate the
integration.
";

const NO_CANDIDATES: &str = "none\n";
const M6_CANDIDATES: &str = "none (already a post-quantum design; validate it instead)\n";
const SIGNATURE_CANDIDATES: &str = "\
- ML-DSA (ML-DSA-44, ML-DSA-65, ML-DSA-87; FIPS 204): post-quantum
  digital signatures.
- SLH-DSA (FIPS 205): stateless hash-based digital signatures.
";
const KEY_AGREEMENT_CANDIDATES: &str = "\
- ML-KEM (ML-KEM-512, ML-KEM-768, ML-KEM-1024; FIPS 203): key encapsulation
  for a KEM-based key-establishment design.
- Only if TLS 1.3 key exchange is confirmed: the hybrid groups of RFC 10024
  (X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024) are a
  protocol-specific investigation path.
";
const KEY_TRANSPORT_CANDIDATES: &str = "\
- ML-KEM (ML-KEM-512, ML-KEM-768, ML-KEM-1024; FIPS 203): key encapsulation
  in a redesigned key-establishment step.
";
const PUBLIC_KEY_ENCRYPTION_CANDIDATES: &str = "\
- ML-KEM (ML-KEM-512, ML-KEM-768, ML-KEM-1024; FIPS 203) combined with
  symmetric authenticated encryption (KEM-DEM); not a direct replacement.
";
const CANDIDATE_CAVEAT: &str = "\
Candidates are not drop-in replacements: parameter set, security category,
sizes, performance and interoperability must be chosen and tested. No
parameter set is preferred because of its numeric suffix.
";

const M1_NEXT_STEPS: &str = "\
- Confirm the actual usage at each location.
- Re-run with a usage that matches a registry purpose, or treat the match
  as unrelated.
";
const M2_NEXT_STEPS: &str =
    "- Determine the algorithm's quantum classification from authoritative sources.\n";
const M3_NEXT_STEPS: &str = "\
- Determine the actual usage at each location.
- Re-run with an explicit --usage.
";
const M4_NEXT_STEPS: &str = "\
- Confirm that each match is real use and record where and how it is used.
- Determine the required security category and how long the protected data
  or signatures must remain trustworthy.
- Check candidate support in libraries, protocols and peers; plan, test and
  stage the transition.
";
const M4_KEY_AGREEMENT_NEXT_STEPS: &str = "\
- If TLS 1.3 is confirmed, observe endpoints manually with 'horizon-pq radar'
  and compare groups locally with 'horizon-pq lab' (not run by this command).
";
const M5_REVIEW_SEPARATELY: &str = "\
- Review the key establishment and signatures protecting this use
  separately.
";
const M6_NEXT_STEPS: &str = "\
- Confirm the parameter set meets the required security category.
- Confirm the implementation is validated and correctly integrated.
";
const M6_KEM_NEXT_STEPS: &str = "\
- Follow NIST SP 800-227 for KEM use; if TLS 1.3 is confirmed, check
  negotiation manually with 'horizon-pq radar' or 'horizon-pq lab'.
";

/// Fixed rationale text; every line ends with `\n`.
pub fn rationale(assessment: &Assessment) -> &'static str {
    match (assessment.rule, assessment.path) {
        (Rule::M1, _) => M1_RATIONALE,
        (Rule::M2, _) => M2_RATIONALE,
        (Rule::M3, _) => M3_RATIONALE,
        (Rule::M4, Some(Path::Signature)) => M4_SIGNATURE_RATIONALE,
        (Rule::M4, Some(Path::KeyAgreement)) => M4_KEY_AGREEMENT_RATIONALE,
        (Rule::M4, Some(Path::KeyTransport)) => M4_KEY_TRANSPORT_RATIONALE,
        (Rule::M4, Some(Path::PublicKeyEncryption)) => M4_PUBLIC_KEY_ENCRYPTION_RATIONALE,
        (Rule::M4, None) => unreachable!("rule M4 always has a path"),
        (Rule::M5, _) => M5_RATIONALE,
        (Rule::M6, _) => M6_RATIONALE,
    }
}

/// Fixed candidate-path text; every line ends with `\n`.
pub fn candidate_paths(assessment: &Assessment) -> String {
    let paths = match (assessment.rule, assessment.path) {
        (Rule::M6, _) => return M6_CANDIDATES.to_owned(),
        (Rule::M4, Some(Path::Signature)) => SIGNATURE_CANDIDATES,
        (Rule::M4, Some(Path::KeyAgreement)) => KEY_AGREEMENT_CANDIDATES,
        (Rule::M4, Some(Path::KeyTransport)) => KEY_TRANSPORT_CANDIDATES,
        (Rule::M4, Some(Path::PublicKeyEncryption)) => PUBLIC_KEY_ENCRYPTION_CANDIDATES,
        _ => return NO_CANDIDATES.to_owned(),
    };
    format!("{paths}{CANDIDATE_CAVEAT}")
}

/// Fixed next-step text for the algorithm; every line ends with `\n`.
pub fn next_steps(algorithm: &Algorithm, assessment: &Assessment) -> String {
    match assessment.rule {
        Rule::M1 => M1_NEXT_STEPS.to_owned(),
        Rule::M2 => M2_NEXT_STEPS.to_owned(),
        Rule::M3 => M3_NEXT_STEPS.to_owned(),
        Rule::M4 if assessment.path == Some(Path::KeyAgreement) => {
            format!("{M4_NEXT_STEPS}{M4_KEY_AGREEMENT_NEXT_STEPS}")
        }
        Rule::M4 => M4_NEXT_STEPS.to_owned(),
        Rule::M5 => format!(
            "- Confirm the required security level against the registry notes\n  ('horizon-pq registry show {}').\n{M5_REVIEW_SEPARATELY}",
            algorithm.id
        ),
        Rule::M6 if algorithm.id.starts_with("ML-KEM-") => {
            format!("{M6_NEXT_STEPS}{M6_KEM_NEXT_STEPS}")
        }
        Rule::M6 => M6_NEXT_STEPS.to_owned(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::registry::{self, PqcCategory, Standardization};

    // Expected matrix of docs/MIGRATION.md and spec section 4:
    // [signature, key-establishment, encryption, hashing, unknown].
    const M1: (Rule, Option<Path>) = (Rule::M1, None);
    const M3: (Rule, Option<Path>) = (Rule::M3, None);
    const M5: (Rule, Option<Path>) = (Rule::M5, None);
    const M6: (Rule, Option<Path>) = (Rule::M6, None);
    const SIG: (Rule, Option<Path>) = (Rule::M4, Some(Path::Signature));
    const KA: (Rule, Option<Path>) = (Rule::M4, Some(Path::KeyAgreement));
    const KT: (Rule, Option<Path>) = (Rule::M4, Some(Path::KeyTransport));
    const PKE: (Rule, Option<Path>) = (Rule::M4, Some(Path::PublicKeyEncryption));

    type Cell = (Rule, Option<Path>);

    const MATRIX: [(&str, [Cell; 5]); 16] = [
        ("RSA", [SIG, KT, PKE, M1, M3]),
        ("ECDSA", [SIG, M1, M1, M1, SIG]),
        ("Ed25519", [SIG, M1, M1, M1, SIG]),
        ("ECDH", [M1, KA, M1, M1, KA]),
        ("X25519", [M1, KA, M1, M1, KA]),
        ("AES-128", [M1, M1, M5, M1, M5]),
        ("AES-256", [M1, M1, M5, M1, M5]),
        ("SHA-256", [M1, M1, M1, M5, M5]),
        ("SHA-512", [M1, M1, M1, M5, M5]),
        ("ML-KEM-512", [M1, M6, M1, M1, M6]),
        ("ML-KEM-768", [M1, M6, M1, M1, M6]),
        ("ML-KEM-1024", [M1, M6, M1, M1, M6]),
        ("ML-DSA-44", [M6, M1, M1, M1, M6]),
        ("ML-DSA-65", [M6, M1, M1, M1, M6]),
        ("ML-DSA-87", [M6, M1, M1, M1, M6]),
        ("SLH-DSA", [M6, M1, M1, M1, M6]),
    ];

    fn outcome_of(rule: Rule) -> Outcome {
        match rule {
            Rule::M1 => Outcome::IncompatibleUsage,
            Rule::M2 => Outcome::InsufficientContext,
            Rule::M3 => Outcome::ConfirmUsage,
            Rule::M4 => Outcome::ReviewMigration,
            Rule::M5 => Outcome::ReviewSecurityMargin,
            Rule::M6 => Outcome::ValidatePqIntegration,
        }
    }

    #[test]
    fn matrix_covers_every_registry_algorithm_once() {
        let ids: Vec<&str> = MATRIX.iter().map(|(id, _)| *id).collect();
        let registry_ids: Vec<&str> = registry::all().iter().map(|a| a.id).collect();
        for id in &registry_ids {
            assert_eq!(ids.iter().filter(|m| *m == id).count(), 1, "{id}");
        }
        assert_eq!(ids.len(), registry_ids.len());
    }

    #[test]
    fn all_eighty_matrix_cells_match_the_frozen_spec() {
        for (id, row) in MATRIX {
            let algorithm = registry::find(id).expect("registry entry");
            for (usage, (rule, path)) in Usage::ALL.into_iter().zip(row) {
                let got = assess(algorithm, usage);
                let cell = format!("{id} x {}", usage.label());
                assert_eq!(got.rule, rule, "{cell}");
                assert_eq!(got.outcome, outcome_of(rule), "{cell}");
                assert_eq!(got.path, path, "{cell}");
            }
        }
    }

    #[test]
    fn assessed_purpose_is_the_single_compatible_purpose_or_none() {
        for (id, row) in MATRIX {
            let algorithm = registry::find(id).expect("registry entry");
            for (usage, (rule, _)) in Usage::ALL.into_iter().zip(row) {
                let purpose = assess(algorithm, usage).purpose;
                match rule {
                    Rule::M1 | Rule::M3 => assert_eq!(purpose, None, "{id} {usage:?}"),
                    _ => assert!(purpose.is_some(), "{id} {usage:?}"),
                }
            }
        }
        let rsa = registry::find("RSA").unwrap();
        assert_eq!(
            assess(rsa, Usage::Signature).purpose,
            Some(Purpose::DigitalSignature)
        );
        assert_eq!(
            assess(rsa, Usage::KeyEstablishment).purpose,
            Some(Purpose::PublicKeyEncryption)
        );
    }

    const NOT_ASSESSED: Algorithm = Algorithm {
        id: "SYNTHETIC",
        name: "Synthetic",
        family: "Synthetic",
        purposes: &[Purpose::DigitalSignature],
        standardization: Standardization::NistFips,
        quantum: QuantumClass::NotAssessed,
        pqc_category: PqcCategory::NotApplicable,
        references: &[],
        notes: "",
    };

    #[test]
    fn not_assessed_class_is_insufficient_context_after_the_usage_check() {
        let got = assess(&NOT_ASSESSED, Usage::Signature);
        assert_eq!(got.rule, Rule::M2);
        assert_eq!(got.outcome, Outcome::InsufficientContext);
        assert_eq!(got.path, None);
        assert_eq!(got.purpose, Some(Purpose::DigitalSignature));
        // M1 precedes M2.
        assert_eq!(assess(&NOT_ASSESSED, Usage::Hashing).rule, Rule::M1);
        assert_eq!(assess(&NOT_ASSESSED, Usage::Unknown).rule, Rule::M2);
    }

    #[test]
    fn m2_precedes_m3_for_a_multipurpose_not_assessed_algorithm() {
        let multi = Algorithm {
            purposes: &[Purpose::PublicKeyEncryption, Purpose::DigitalSignature],
            ..NOT_ASSESSED
        };
        let got = assess(&multi, Usage::Unknown);
        assert_eq!(got.rule, Rule::M2);
        assert_eq!(got.purpose, None);
    }

    #[test]
    fn public_key_encryption_alone_with_unknown_usage_asks_for_confirmation() {
        // Unreachable for the registry (RSA also signs); never invent a path.
        let pke = Algorithm {
            purposes: &[Purpose::PublicKeyEncryption],
            quantum: QuantumClass::Vulnerable,
            ..NOT_ASSESSED
        };
        let got = assess(&pke, Usage::Unknown);
        assert_eq!(got.rule, Rule::M3);
        assert_eq!(got.outcome, Outcome::ConfirmUsage);
        assert_eq!(got.path, None);
    }

    #[test]
    fn key_encapsulation_vulnerable_synthetic_uses_the_key_agreement_path() {
        let kem = Algorithm {
            purposes: &[Purpose::KeyEncapsulation],
            quantum: QuantumClass::Vulnerable,
            ..NOT_ASSESSED
        };
        let got = assess(&kem, Usage::KeyEstablishment);
        assert_eq!((got.rule, got.path), (Rule::M4, Some(Path::KeyAgreement)));
    }

    #[test]
    fn hndl_usage_is_derived_from_the_declared_usage() {
        assert_eq!(Usage::Signature.hndl_usage(), risk::Usage::Signature);
        assert_eq!(
            Usage::KeyEstablishment.hndl_usage(),
            risk::Usage::Confidentiality
        );
        assert_eq!(Usage::Encryption.hndl_usage(), risk::Usage::Confidentiality);
        assert_eq!(Usage::Hashing.hndl_usage(), risk::Usage::Unknown);
        assert_eq!(Usage::Unknown.hndl_usage(), risk::Usage::Unknown);
    }

    #[test]
    fn labels_are_the_frozen_names() {
        let outcomes: Vec<&str> = Outcome::ALL.iter().map(|o| o.label()).collect();
        assert_eq!(
            outcomes,
            [
                "REVIEW_MIGRATION",
                "CONFIRM_USAGE",
                "REVIEW_SECURITY_MARGIN",
                "VALIDATE_PQ_INTEGRATION",
                "INCOMPATIBLE_USAGE",
                "INSUFFICIENT_CONTEXT"
            ]
        );
        let usages: Vec<&str> = Usage::ALL.iter().map(|u| u.label()).collect();
        assert_eq!(
            usages,
            [
                "signature",
                "key-establishment",
                "encryption",
                "hashing",
                "unknown"
            ]
        );
    }
}
