//! Advisory cryptographic policy evaluation: pure rules and fixed texts.
//!
//! No I/O, no argument parsing, no rendering. The outcome is derived only
//! from registry metadata and an operator-declared usage; it never confirms
//! cryptographic use, security, availability or compliance. The profiles are
//! HORIZON-PQ experimental internal policies, documented in `docs/POLICY.md`.

use crate::migration::Usage;
use crate::registry::{Algorithm, PqcCategory, Purpose, QuantumClass};

/// A built-in HORIZON-PQ experimental internal policy profile.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Profile {
    Compatibility,
    PqTransition,
    PqPreferred,
}

impl Profile {
    /// Every profile, in report order.
    pub const ALL: [Self; 3] = [Self::Compatibility, Self::PqTransition, Self::PqPreferred];

    pub fn id(self) -> &'static str {
        match self {
            Self::Compatibility => "compatibility",
            Self::PqTransition => "pq-transition",
            Self::PqPreferred => "pq-preferred",
        }
    }

    /// Exact (case-sensitive) lookup by identifier.
    pub fn find(id: &[u8]) -> Option<Self> {
        Self::ALL.into_iter().find(|p| p.id().as_bytes() == id)
    }

    pub fn summary(self) -> &'static str {
        match self {
            Self::Compatibility => {
                "Interoperability baseline: quantum-vulnerable algorithms are restricted, not denied."
            }
            Self::PqTransition => {
                "Migration in progress: standalone quantum-vulnerable key establishment is denied."
            }
            Self::PqPreferred => {
                "Post-quantum only: quantum-vulnerable algorithms are denied; category 3 or higher preferred."
            }
        }
    }

    /// The global rules, then this profile's rules, in precedence order.
    pub fn rules(self) -> &'static [Rule] {
        match self {
            Self::Compatibility => &[Rule::G1, Rule::G2, Rule::G3, Rule::C1, Rule::C2, Rule::C3],
            Self::PqTransition => &[
                Rule::G1,
                Rule::G2,
                Rule::G3,
                Rule::T1,
                Rule::T2,
                Rule::T3,
                Rule::T4,
            ],
            Self::PqPreferred => &[
                Rule::G1,
                Rule::G2,
                Rule::G3,
                Rule::Q1,
                Rule::Q2,
                Rule::Q3,
                Rule::Q4,
                Rule::Q5,
            ],
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    Permitted,
    Restricted,
    Denied,
    ContextRequired,
    IncompatibleUsage,
}

impl Outcome {
    /// Every outcome, in report order.
    pub const ALL: [Self; 5] = [
        Self::Permitted,
        Self::Restricted,
        Self::Denied,
        Self::ContextRequired,
        Self::IncompatibleUsage,
    ];

    pub fn label(self) -> &'static str {
        match self {
            Self::Permitted => "PERMITTED",
            Self::Restricted => "RESTRICTED",
            Self::Denied => "DENIED",
            Self::ContextRequired => "CONTEXT_REQUIRED",
            Self::IncompatibleUsage => "INCOMPATIBLE_USAGE",
        }
    }

    /// Fixed definition; every line ends with `\n`.
    pub fn definition(self) -> &'static str {
        match self {
            Self::Permitted => {
                "\
The profile accepts this algorithm for the compatible purpose. Not a
security guarantee; key size, mode, parameters, implementation and use are
not evaluated.
"
            }
            Self::Restricted => {
                "\
Acceptable only under the rule's stated conditions, which HORIZON-PQ does
not verify. Not permission.
"
            }
            Self::Denied => {
                "\
The profile does not accept this algorithm for this purpose.
"
            }
            Self::ContextRequired => {
                "\
Required context is missing (usage, assessment or parameter set). Never a
positive verdict.
"
            }
            Self::IncompatibleUsage => {
                "\
The declared usage contradicts the algorithm's registry purposes. This is
not a policy rejection.
"
            }
        }
    }
}

/// A policy rule; the first matching rule of a profile wins.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Rule {
    G1,
    G2,
    G3,
    C1,
    C2,
    C3,
    T1,
    T2,
    T3,
    T4,
    Q1,
    Q2,
    Q3,
    Q4,
    Q5,
}

impl Rule {
    pub fn label(self) -> &'static str {
        match self {
            Self::G1 => "G1",
            Self::G2 => "G2",
            Self::G3 => "G3",
            Self::C1 => "C1",
            Self::C2 => "C2",
            Self::C3 => "C3",
            Self::T1 => "T1",
            Self::T2 => "T2",
            Self::T3 => "T3",
            Self::T4 => "T4",
            Self::Q1 => "Q1",
            Self::Q2 => "Q2",
            Self::Q3 => "Q3",
            Self::Q4 => "Q4",
            Self::Q5 => "Q5",
        }
    }

    pub fn condition(self) -> &'static str {
        match self {
            Self::G1 => "declared usage matches no registry purpose of the algorithm",
            Self::G2 => "usage is unknown",
            Self::G3 => "registry quantum classification is not-assessed",
            Self::C1 | Self::Q1 => "quantum-vulnerable",
            Self::C2 | Self::T3 | Self::Q2 => "quantum-margin (symmetric, hash)",
            Self::C3 | Self::T4 => "post-quantum-design (any category)",
            Self::T1 => {
                "quantum-vulnerable and purpose is key-agreement, key-encapsulation or public-key-encryption"
            }
            Self::T2 => "quantum-vulnerable and purpose is digital-signature",
            Self::Q3 => "post-quantum-design, category 3 or 5",
            Self::Q4 => "post-quantum-design, category 1 or 2",
            Self::Q5 => "post-quantum-design, category parameter-dependent",
        }
    }

    pub fn outcome(self) -> Outcome {
        match self {
            Self::G1 => Outcome::IncompatibleUsage,
            Self::G2 | Self::G3 | Self::Q5 => Outcome::ContextRequired,
            Self::C1 | Self::T2 | Self::Q4 => Outcome::Restricted,
            Self::T1 | Self::Q1 => Outcome::Denied,
            Self::C2 | Self::C3 | Self::T3 | Self::T4 | Self::Q2 | Self::Q3 => Outcome::Permitted,
        }
    }

    /// Fixed rationale; every line ends with `\n`.
    pub fn rationale(self) -> &'static str {
        match self {
            Self::G1 => G1_RATIONALE,
            Self::G2 => G2_RATIONALE,
            Self::G3 => G3_RATIONALE,
            Self::C1 => C1_RATIONALE,
            Self::C2 | Self::T3 | Self::Q2 => MARGIN_RATIONALE,
            Self::C3 | Self::T4 => PQ_RATIONALE,
            Self::T1 => T1_RATIONALE,
            Self::T2 => T2_RATIONALE,
            Self::Q1 => Q1_RATIONALE,
            Self::Q3 => Q3_RATIONALE,
            Self::Q4 => Q4_RATIONALE,
            Self::Q5 => Q5_RATIONALE,
        }
    }
}

const G1_RATIONALE: &str = "\
The declared usage is not one of this algorithm's registry purposes. This
is an algorithm-purpose mismatch, not a policy rejection: no profile rule
was applied. Confirm how the algorithm is actually used, or whether the
match refers to something else.
";
const G2_RATIONALE: &str = "\
The usage is unknown, so no permission can be derived from the identifier
alone. Unknown is not treated as acceptable. Declare the actual usage.
";
const G3_RATIONALE: &str = "\
The registry has not assessed this algorithm's quantum classification, so
the profile rules cannot be applied. Not-assessed is not treated as
acceptable.
";
const C1_RATIONALE: &str = "\
The registry classifies this algorithm as quantum-vulnerable. The
compatibility profile accepts it only if the operator confirms that the
parameters give at least the strength the deployment requires (not
evaluated: the registry has no key sizes) and that a migration plan exists.
NIST IR 8547 (Tables 2 and 4) states that quantum-vulnerable signature and
key-establishment algorithms are deprecated after 2030 and disallowed after
2035 under NIST standards; this is a NIST statement, not a date set by
HORIZON-PQ. RESTRICTED is not permission.
";
const T2_RATIONALE: &str = "\
The registry classifies this algorithm as quantum-vulnerable and the
compatible purpose is digital signature. The pq-transition profile accepts
it only if the operator confirms that the parameters give at least the
strength the deployment requires (not evaluated: the registry has no key
sizes) and that a migration plan exists. NIST IR 8547 (Tables 2 and 4)
states that quantum-vulnerable signature and key-establishment algorithms
are deprecated after 2030 and disallowed after 2035 under NIST standards;
this is a NIST statement, not a date set by HORIZON-PQ. RESTRICTED is not
permission.
";
const T1_RATIONALE: &str = "\
The registry classifies this algorithm as quantum-vulnerable and the
compatible purpose is key establishment. Keys established today may protect
data that is captured now and decrypted later (harvest-now-decrypt-later).
The pq-transition profile does not accept standalone quantum-vulnerable key
establishment. Hybrid constructions are not modeled (standalone hybrid KEM
is deferred, HPQ-S09) and must be assessed separately.
";
const Q1_RATIONALE: &str = "\
The registry classifies this algorithm as quantum-vulnerable. The
pq-preferred profile accepts only post-quantum designs and primitives with
a quantum security margin, so it does not accept this algorithm for this
purpose.
";
const MARGIN_RATIONALE: &str = "\
The registry classifies this algorithm as subject to quantum
security-margin considerations. NIST IR 8547 (Sec. 4.1.3) states that
approved symmetric primitives with at least 128-bit classical security are
believed to meet at least security category 1. The profile accepts the
identifier; mode, key management and key or output length suitability are
not evaluated.
";
const PQ_RATIONALE: &str = "\
The registry classifies this algorithm as designed for post-quantum
resistance (published NIST FIPS). The profile accepts the identifier;
standardization does not validate any implementation, parameter choice or
system using it, and none of those are evaluated.
";
const Q3_RATIONALE: &str = "\
The registry classifies this algorithm as designed for post-quantum
resistance with security category 3 or 5, which the pq-preferred profile
prefers (a project choice). Categories are defined by NIST reference
attacks, not bit counts (NIST IR 8547, Table 1). Implementation and
parameter use are not evaluated.
";
const Q4_RATIONALE: &str = "\
The registry classifies this algorithm as designed for post-quantum
resistance with security category 1 or 2. Category 1 and 2 parameter sets
are NIST-approved; preferring category 3 or higher is a HORIZON-PQ project
choice. Acceptable only if the operator confirms that the deployment's
required security category is met (not evaluated). RESTRICTED is not
permission.
";
const Q5_RATIONALE: &str = "\
The registry entry is a family whose parameter sets span several security
categories (FIPS 205 specifies parameter sets claimed at categories 1, 3
and 5), so no single category applies. Name the parameter set to evaluate
it. CONTEXT_REQUIRED is not a positive verdict.
";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Evaluation {
    pub rule: Rule,
    pub outcome: Outcome,
    /// The compatible registry purpose; `None` when the usage is
    /// incompatible, or when it is unknown (no purpose is assumed).
    pub purpose: Option<Purpose>,
}

/// Applies the global rules, then the profile's rules; the first match wins.
pub fn evaluate(profile: Profile, algorithm: &Algorithm, usage: Usage) -> Evaluation {
    // The registry has exactly one purpose compatible with a declared usage
    // for every entry; with several, the first is taken (never invented).
    let purpose = if usage == Usage::Unknown {
        None
    } else {
        algorithm
            .purposes
            .iter()
            .copied()
            .find(|&purpose| usage.is_compatible(purpose))
    };
    let result = |rule: Rule| Evaluation {
        rule,
        outcome: rule.outcome(),
        purpose,
    };
    if usage != Usage::Unknown && purpose.is_none() {
        return result(Rule::G1);
    }
    if usage == Usage::Unknown {
        return result(Rule::G2);
    }
    if algorithm.quantum == QuantumClass::NotAssessed {
        return result(Rule::G3);
    }
    let key_establishment = matches!(
        purpose,
        Some(Purpose::KeyAgreement | Purpose::KeyEncapsulation | Purpose::PublicKeyEncryption)
    );
    result(match (profile, algorithm.quantum) {
        (Profile::Compatibility, QuantumClass::Vulnerable) => Rule::C1,
        (Profile::Compatibility, QuantumClass::SecurityMargin) => Rule::C2,
        (Profile::Compatibility, _) => Rule::C3,
        (Profile::PqTransition, QuantumClass::Vulnerable) if key_establishment => Rule::T1,
        (Profile::PqTransition, QuantumClass::Vulnerable) => Rule::T2,
        (Profile::PqTransition, QuantumClass::SecurityMargin) => Rule::T3,
        (Profile::PqTransition, _) => Rule::T4,
        (Profile::PqPreferred, QuantumClass::Vulnerable) => Rule::Q1,
        (Profile::PqPreferred, QuantumClass::SecurityMargin) => Rule::Q2,
        // Anything but categories 1, 2, 3 or 5 is never a positive verdict.
        (Profile::PqPreferred, _) => match algorithm.pqc_category {
            PqcCategory::Category3 | PqcCategory::Category5 => Rule::Q3,
            PqcCategory::Category1 | PqcCategory::Category2 => Rule::Q4,
            PqcCategory::ParameterDependent | PqcCategory::NotApplicable => Rule::Q5,
        },
    })
}

/// What HORIZON-PQ actually implements for an algorithm (static).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Coverage {
    Kem,
    KemAndSecure,
    Signature,
    None,
}

impl Coverage {
    pub fn of(algorithm: &Algorithm) -> Self {
        match algorithm.id {
            "ML-KEM-512" | "ML-KEM-1024" => Self::Kem,
            "ML-KEM-768" => Self::KemAndSecure,
            "ML-DSA-44" | "ML-DSA-65" | "ML-DSA-87" => Self::Signature,
            _ => Self::None,
        }
    }

    /// The compact label of the directory report.
    pub fn short(self) -> &'static str {
        match self {
            Self::Kem => "kem",
            Self::KemAndSecure => "kem,secure",
            Self::Signature => "sig",
            Self::None => "none",
        }
    }

    pub fn description(self) -> &'static str {
        match self {
            Self::Kem => "standalone KEM operations (kem)",
            Self::KemAndSecure => {
                "standalone KEM operations (kem); fixed CMS profile (secure encrypt/decrypt)"
            }
            Self::Signature => "standalone signature operations (sig)",
            Self::None => "none (recognized by the registry; no HORIZON-PQ operation)",
        }
    }

    pub fn provider_status(self) -> &'static str {
        match self {
            Self::None => "NOT_APPLICABLE",
            _ => "NOT_CHECKED",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::registry::{self, Standardization};

    /// Usage columns of `MATRIX`, in `Usage::ALL` order.
    const USAGES: [&str; 5] = [
        "signature",
        "key-establishment",
        "encryption",
        "hashing",
        "unknown",
    ];

    /// Expected rule per algorithm, usage and profile
    /// (compatibility, pq-transition, pq-preferred), typed from the frozen
    /// HPQ-S11 spec Sec. 4 and the registry purposes, not from `evaluate`.
    type Cell = [&'static str; 3];
    const G1: Cell = ["G1", "G1", "G1"];
    const G2: Cell = ["G2", "G2", "G2"];
    const SIG_VULN: Cell = ["C1", "T2", "Q1"];
    const KEX_VULN: Cell = ["C1", "T1", "Q1"];
    const MARGIN: Cell = ["C2", "T3", "Q2"];
    const PQ_LOW: Cell = ["C3", "T4", "Q4"];
    const PQ_HIGH: Cell = ["C3", "T4", "Q3"];
    const PQ_PARAM: Cell = ["C3", "T4", "Q5"];

    const MATRIX: [(&str, [Cell; 5]); 16] = [
        ("RSA", [SIG_VULN, KEX_VULN, KEX_VULN, G1, G2]),
        ("ECDSA", [SIG_VULN, G1, G1, G1, G2]),
        ("ECDH", [G1, KEX_VULN, G1, G1, G2]),
        ("X25519", [G1, KEX_VULN, G1, G1, G2]),
        ("Ed25519", [SIG_VULN, G1, G1, G1, G2]),
        ("AES-128", [G1, G1, MARGIN, G1, G2]),
        ("AES-256", [G1, G1, MARGIN, G1, G2]),
        ("SHA-256", [G1, G1, G1, MARGIN, G2]),
        ("SHA-512", [G1, G1, G1, MARGIN, G2]),
        ("ML-KEM-512", [G1, PQ_LOW, G1, G1, G2]),
        ("ML-KEM-768", [G1, PQ_HIGH, G1, G1, G2]),
        ("ML-KEM-1024", [G1, PQ_HIGH, G1, G1, G2]),
        ("ML-DSA-44", [PQ_LOW, G1, G1, G1, G2]),
        ("ML-DSA-65", [PQ_HIGH, G1, G1, G1, G2]),
        ("ML-DSA-87", [PQ_HIGH, G1, G1, G1, G2]),
        ("SLH-DSA", [PQ_PARAM, G1, G1, G1, G2]),
    ];

    fn outcome_of(rule: &str) -> &'static str {
        match rule {
            "G1" => "INCOMPATIBLE_USAGE",
            "G2" | "G3" | "Q5" => "CONTEXT_REQUIRED",
            "C1" | "T2" | "Q4" => "RESTRICTED",
            "T1" | "Q1" => "DENIED",
            _ => "PERMITTED",
        }
    }

    #[test]
    fn all_240_cells_match_the_frozen_matrix() {
        assert_eq!(registry::all().len(), MATRIX.len());
        let mut cells = 0;
        for (id, row) in MATRIX {
            let algorithm = registry::find(id).expect("registry entry");
            for (usage_label, expected) in USAGES.into_iter().zip(row) {
                let usage = Usage::ALL
                    .into_iter()
                    .find(|u| u.label() == usage_label)
                    .expect("usage");
                for (profile, rule) in Profile::ALL.into_iter().zip(expected) {
                    let got = evaluate(profile, algorithm, usage);
                    let cell = format!("{id} {usage_label} {}", profile.id());
                    assert_eq!(got.rule.label(), rule, "{cell}");
                    assert_eq!(got.outcome.label(), outcome_of(rule), "{cell}");
                    assert_eq!(got.rule.outcome(), got.outcome, "{cell}");
                    cells += 1;
                }
            }
        }
        assert_eq!(cells, 240);
    }

    #[test]
    fn matrix_usage_columns_follow_usage_all() {
        let labels: Vec<&str> = Usage::ALL.iter().map(|u| u.label()).collect();
        assert_eq!(labels, USAGES);
    }

    #[test]
    fn purpose_is_the_single_compatible_one_only_for_declared_usage() {
        let rsa = registry::find("RSA").unwrap();
        let purpose = |usage| evaluate(Profile::Compatibility, rsa, usage).purpose;
        assert_eq!(purpose(Usage::Signature), Some(Purpose::DigitalSignature));
        assert_eq!(
            purpose(Usage::KeyEstablishment),
            Some(Purpose::PublicKeyEncryption)
        );
        assert_eq!(
            purpose(Usage::Encryption),
            Some(Purpose::PublicKeyEncryption)
        );
        assert_eq!(purpose(Usage::Hashing), None);
        assert_eq!(purpose(Usage::Unknown), None);
    }

    fn synthetic(quantum: QuantumClass, category: PqcCategory) -> Algorithm {
        Algorithm {
            id: "SYNTHETIC",
            name: "Synthetic",
            family: "Synthetic",
            purposes: &[Purpose::DigitalSignature],
            standardization: Standardization::NistFips,
            quantum,
            pqc_category: category,
            references: &[],
            notes: "",
        }
    }

    #[test]
    fn g3_not_assessed_requires_context_in_every_profile() {
        let algorithm = synthetic(QuantumClass::NotAssessed, PqcCategory::NotApplicable);
        for profile in Profile::ALL {
            let got = evaluate(profile, &algorithm, Usage::Signature);
            assert_eq!(got.rule, Rule::G3, "{}", profile.id());
            assert_eq!(got.outcome, Outcome::ContextRequired);
            assert_eq!(got.purpose, Some(Purpose::DigitalSignature));
        }
    }

    #[test]
    fn g1_and_g2_precede_g3() {
        let algorithm = synthetic(QuantumClass::NotAssessed, PqcCategory::NotApplicable);
        for profile in Profile::ALL {
            assert_eq!(evaluate(profile, &algorithm, Usage::Hashing).rule, Rule::G1);
            assert_eq!(evaluate(profile, &algorithm, Usage::Unknown).rule, Rule::G2);
        }
    }

    #[test]
    fn unlisted_post_quantum_category_is_never_a_positive_verdict() {
        let algorithm = synthetic(QuantumClass::PostQuantumDesign, PqcCategory::NotApplicable);
        let got = evaluate(Profile::PqPreferred, &algorithm, Usage::Signature);
        assert_eq!(got.rule, Rule::Q5);
        assert_eq!(got.outcome, Outcome::ContextRequired);
    }

    #[test]
    fn profile_ids_and_order() {
        let ids: Vec<&str> = Profile::ALL.iter().map(|p| p.id()).collect();
        assert_eq!(ids, ["compatibility", "pq-transition", "pq-preferred"]);
        assert_eq!(Profile::find(b"pq-preferred"), Some(Profile::PqPreferred));
        assert_eq!(Profile::find(b"PQ-PREFERRED"), None);
        assert_eq!(Profile::find(b""), None);
    }

    #[test]
    fn rule_lists_are_global_rules_then_profile_rules() {
        let labels = |profile: Profile| -> Vec<&'static str> {
            profile.rules().iter().map(|r| r.label()).collect()
        };
        assert_eq!(
            labels(Profile::Compatibility),
            ["G1", "G2", "G3", "C1", "C2", "C3"]
        );
        assert_eq!(
            labels(Profile::PqTransition),
            ["G1", "G2", "G3", "T1", "T2", "T3", "T4"]
        );
        assert_eq!(
            labels(Profile::PqPreferred),
            ["G1", "G2", "G3", "Q1", "Q2", "Q3", "Q4", "Q5"]
        );
    }

    #[test]
    fn outcome_labels_and_order() {
        let labels: Vec<&str> = Outcome::ALL.iter().map(|o| o.label()).collect();
        assert_eq!(
            labels,
            [
                "PERMITTED",
                "RESTRICTED",
                "DENIED",
                "CONTEXT_REQUIRED",
                "INCOMPATIBLE_USAGE"
            ]
        );
    }

    #[test]
    fn coverage_is_static_per_algorithm() {
        let expected = [
            (
                "ML-KEM-512",
                "standalone KEM operations (kem)",
                "kem",
                "NOT_CHECKED",
            ),
            (
                "ML-KEM-768",
                "standalone KEM operations (kem); fixed CMS profile (secure encrypt/decrypt)",
                "kem,secure",
                "NOT_CHECKED",
            ),
            (
                "ML-KEM-1024",
                "standalone KEM operations (kem)",
                "kem",
                "NOT_CHECKED",
            ),
            (
                "ML-DSA-44",
                "standalone signature operations (sig)",
                "sig",
                "NOT_CHECKED",
            ),
            (
                "ML-DSA-65",
                "standalone signature operations (sig)",
                "sig",
                "NOT_CHECKED",
            ),
            (
                "ML-DSA-87",
                "standalone signature operations (sig)",
                "sig",
                "NOT_CHECKED",
            ),
        ];
        let none = "none (recognized by the registry; no HORIZON-PQ operation)";
        for algorithm in registry::all() {
            let coverage = Coverage::of(algorithm);
            match expected.iter().find(|e| e.0 == algorithm.id) {
                Some((_, description, short, status)) => {
                    assert_eq!(coverage.description(), *description, "{}", algorithm.id);
                    assert_eq!(coverage.short(), *short, "{}", algorithm.id);
                    assert_eq!(coverage.provider_status(), *status, "{}", algorithm.id);
                }
                None => {
                    assert_eq!(coverage.description(), none, "{}", algorithm.id);
                    assert_eq!(coverage.short(), "none", "{}", algorithm.id);
                    assert_eq!(
                        coverage.provider_status(),
                        "NOT_APPLICABLE",
                        "{}",
                        algorithm.id
                    );
                }
            }
        }
    }

    #[test]
    fn every_rule_has_a_rationale_and_condition() {
        for profile in Profile::ALL {
            for rule in profile.rules() {
                assert!(rule.rationale().ends_with('\n'), "{}", rule.label());
                assert!(!rule.condition().is_empty(), "{}", rule.label());
            }
        }
    }
}
