//! Explainable harvest-now-decrypt-later (HNDL) migration-planning
//! indicators (informational only).
//!
//! Pure logic: scenario bounds, planning arithmetic, ordered rules and
//! fixed rationale texts. No I/O, no printing, no argument parsing. The
//! model is documented in `docs/RISK.md`.

use std::cmp::Ordering;
use std::ops::RangeInclusive;

use crate::registry::{Algorithm, Purpose, QuantumClass};

/// Bounds of X, the required remaining confidentiality lifetime in years.
pub const CONFIDENTIALITY_YEARS: RangeInclusive<u32> = 0..=100;
/// Bounds of Y, the estimated migration duration in years.
pub const MIGRATION_YEARS: RangeInclusive<u32> = 0..=100;
/// Bounds of Z, the hypothetical quantum-threat horizon in years.
pub const HORIZON_YEARS: RangeInclusive<u32> = 1..=100;

/// Whether captured ciphertext or traffic exposure is possible.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Exposure {
    Possible,
    NotIdentified,
    Unknown,
}

impl Exposure {
    pub const ALL: [Self; 3] = [Self::Possible, Self::NotIdentified, Self::Unknown];

    pub fn label(self) -> &'static str {
        match self {
            Self::Possible => "possible",
            Self::NotIdentified => "not-identified",
            Self::Unknown => "unknown",
        }
    }
}

/// Declared usage of the algorithm.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Usage {
    Confidentiality,
    Signature,
    Unknown,
}

impl Usage {
    pub const ALL: [Self; 3] = [Self::Confidentiality, Self::Signature, Self::Unknown];

    pub fn label(self) -> &'static str {
        match self {
            Self::Confidentiality => "confidentiality",
            Self::Signature => "signature",
            Self::Unknown => "unknown",
        }
    }
}

/// Classification of the planning gap `X + Y - Z`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Gap {
    Positive,
    Zero,
    Negative,
}

impl Gap {
    pub fn label(self) -> &'static str {
        match self {
            Self::Positive => "positive planning gap",
            Self::Zero => "zero planning margin",
            Self::Negative => "positive remaining margin",
        }
    }
}

/// An operator-declared scenario. Out-of-range values cannot be held.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Scenario {
    confidentiality_years: u32,
    migration_years: u32,
    horizon_years: u32,
    exposure: Exposure,
    usage: Usage,
    window: u32,
    gap: i32,
}

impl Scenario {
    /// `None` when any number of years is out of bounds.
    pub fn new(
        confidentiality_years: u32,
        migration_years: u32,
        horizon_years: u32,
        exposure: Exposure,
        usage: Usage,
    ) -> Option<Self> {
        if !CONFIDENTIALITY_YEARS.contains(&confidentiality_years)
            || !MIGRATION_YEARS.contains(&migration_years)
            || !HORIZON_YEARS.contains(&horizon_years)
        {
            return None;
        }
        // Within the bounds none of these operations can fail; checked
        // operations keep that guarantee explicit.
        let window = confidentiality_years.checked_add(migration_years)?;
        let gap = i32::try_from(window)
            .ok()?
            .checked_sub(i32::try_from(horizon_years).ok()?)?;
        Some(Self {
            confidentiality_years,
            migration_years,
            horizon_years,
            exposure,
            usage,
            window,
            gap,
        })
    }

    pub fn confidentiality_years(&self) -> u32 {
        self.confidentiality_years
    }

    pub fn migration_years(&self) -> u32 {
        self.migration_years
    }

    pub fn horizon_years(&self) -> u32 {
        self.horizon_years
    }

    pub fn exposure(&self) -> Exposure {
        self.exposure
    }

    pub fn usage(&self) -> Usage {
        self.usage
    }

    /// `X + Y`, from 0 to 200.
    pub fn planning_window(&self) -> u32 {
        self.window
    }

    /// `X + Y - Z`, from -100 to 199.
    pub fn planning_gap(&self) -> i32 {
        self.gap
    }

    pub fn gap(&self) -> Gap {
        match self.gap.cmp(&0) {
            Ordering::Greater => Gap::Positive,
            Ordering::Equal => Gap::Zero,
            Ordering::Less => Gap::Negative,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Rule {
    R1,
    R2,
    R3,
    R4,
    R5,
    R6,
    R7,
}

impl Rule {
    pub fn label(self) -> &'static str {
        match self {
            Self::R1 => "R1",
            Self::R2 => "R2",
            Self::R3 => "R3",
            Self::R4 => "R4",
            Self::R5 => "R5",
            Self::R6 => "R6",
            Self::R7 => "R7",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    PriorityReview,
    NoMargin,
    ScenarioMargin,
    ExposureNotIdentified,
    InsufficientContext,
    OutsideHndlScope,
    AlgorithmNotDirectlyQuantumVulnerable,
}

impl Outcome {
    /// Every outcome, in report order.
    pub const ALL: [Self; 7] = [
        Self::PriorityReview,
        Self::NoMargin,
        Self::ScenarioMargin,
        Self::ExposureNotIdentified,
        Self::InsufficientContext,
        Self::OutsideHndlScope,
        Self::AlgorithmNotDirectlyQuantumVulnerable,
    ];

    pub fn label(self) -> &'static str {
        match self {
            Self::PriorityReview => "PRIORITY_REVIEW",
            Self::NoMargin => "NO_MARGIN",
            Self::ScenarioMargin => "SCENARIO_MARGIN",
            Self::ExposureNotIdentified => "EXPOSURE_NOT_IDENTIFIED",
            Self::InsufficientContext => "INSUFFICIENT_CONTEXT",
            Self::OutsideHndlScope => "OUTSIDE_HNDL_SCOPE",
            Self::AlgorithmNotDirectlyQuantumVulnerable => {
                "ALGORITHM_NOT_DIRECTLY_QUANTUM_VULNERABLE"
            }
        }
    }
}

/// The result of applying the rules to one algorithm and scenario.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Assessment {
    pub rule: Rule,
    pub outcome: Outcome,
    /// Fixed explanation, one line per `\n`-terminated line.
    pub rationale: &'static str,
    /// Whether the planning window and gap apply to this outcome.
    pub timeline: bool,
}

const R1_SIGNATURE_USAGE: &str = "\
The declared usage is digital signature. HNDL concerns data captured today
and decrypted later; signatures are not vulnerable to HNDL attacks (NIST IR
8547, Sec. 3). Signature migration may still be needed and is not assessed.
";
const R2_NO_RELEVANT_PURPOSE: &str = "\
The registry lists no confidentiality-related purpose for this algorithm,
so the HNDL confidentiality model does not apply to it. This is not a
statement that the algorithm or any system using it is secure.
";
const R3_NOT_QUANTUM_VULNERABLE: &str = "\
The registry does not classify this algorithm as quantum-vulnerable. This
describes the algorithm only, not the protocol, key establishment,
implementation or system using it: data encrypted under a key established
with a quantum-vulnerable scheme remains exposed to HNDL.
";
const R3_NOT_ASSESSED: &str = "\
The registry has not assessed this algorithm's quantum classification, so
no HNDL indicator can be derived. Unknown is not treated as low risk.
";
const R4_UNKNOWN_USAGE: &str = "\
The algorithm is quantum-vulnerable and has a confidentiality-related
purpose, but the declared usage is unknown. A multi-purpose or family
algorithm is not assumed to protect confidentiality. Declare the usage.
";
const R5_UNKNOWN_EXPOSURE: &str = "\
Capture exposure is unknown. Unknown exposure is not treated as low risk.
The planning figures apply if capture of protected data is possible.
";
const R6_EXPOSURE_NOT_IDENTIFIED: &str = "\
The operator has not identified a capture exposure. This is not proof that
capture is impossible. The planning figures apply if capture is possible.
";
const R7_PRIORITY_REVIEW: &str = "\
Under the supplied scenario X + Y exceeds Z: data protected today could
still need confidentiality after the assumed threat horizon, before
migration completes. Migration planning deserves attention.
";
const R7_NO_MARGIN: &str = "\
Under the supplied scenario X + Y equals Z: no planning margin remains.
Any longer lifetime or migration, or shorter horizon, creates a gap.
";
const R7_SCENARIO_MARGIN: &str = "\
Under the supplied scenario X + Y is below Z. The margin holds only for
the supplied hypothetical horizon; it does not prove security.
";

/// True for the registry purposes covered by the HNDL confidentiality model.
pub fn is_confidentiality_related(purpose: Purpose) -> bool {
    match purpose {
        Purpose::KeyEncapsulation
        | Purpose::KeyAgreement
        | Purpose::PublicKeyEncryption
        | Purpose::SymmetricBlockEncryption => true,
        Purpose::DigitalSignature | Purpose::Hashing => false,
    }
}

/// The algorithm's confidentiality-related purposes, in registry order.
pub fn relevant_purposes(algorithm: &Algorithm) -> Vec<Purpose> {
    algorithm
        .purposes
        .iter()
        .copied()
        .filter(|&purpose| is_confidentiality_related(purpose))
        .collect()
}

/// Applies rules R1 to R7 in order; the first match wins.
pub fn assess(algorithm: &Algorithm, scenario: &Scenario) -> Assessment {
    let result = |rule, outcome, rationale, timeline| Assessment {
        rule,
        outcome,
        rationale,
        timeline,
    };
    if scenario.usage == Usage::Signature {
        return result(
            Rule::R1,
            Outcome::OutsideHndlScope,
            R1_SIGNATURE_USAGE,
            false,
        );
    }
    if relevant_purposes(algorithm).is_empty() {
        return result(
            Rule::R2,
            Outcome::OutsideHndlScope,
            R2_NO_RELEVANT_PURPOSE,
            false,
        );
    }
    match algorithm.quantum {
        QuantumClass::SecurityMargin | QuantumClass::PostQuantumDesign => {
            return result(
                Rule::R3,
                Outcome::AlgorithmNotDirectlyQuantumVulnerable,
                R3_NOT_QUANTUM_VULNERABLE,
                false,
            );
        }
        QuantumClass::NotAssessed => {
            return result(
                Rule::R3,
                Outcome::InsufficientContext,
                R3_NOT_ASSESSED,
                false,
            );
        }
        QuantumClass::Vulnerable => {}
    }
    if scenario.usage == Usage::Unknown {
        return result(
            Rule::R4,
            Outcome::InsufficientContext,
            R4_UNKNOWN_USAGE,
            false,
        );
    }
    match scenario.exposure {
        Exposure::Unknown => result(
            Rule::R5,
            Outcome::InsufficientContext,
            R5_UNKNOWN_EXPOSURE,
            true,
        ),
        Exposure::NotIdentified => result(
            Rule::R6,
            Outcome::ExposureNotIdentified,
            R6_EXPOSURE_NOT_IDENTIFIED,
            true,
        ),
        Exposure::Possible => match scenario.gap() {
            Gap::Positive => result(Rule::R7, Outcome::PriorityReview, R7_PRIORITY_REVIEW, true),
            Gap::Zero => result(Rule::R7, Outcome::NoMargin, R7_NO_MARGIN, true),
            Gap::Negative => result(Rule::R7, Outcome::ScenarioMargin, R7_SCENARIO_MARGIN, true),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::registry::{self, PqcCategory, QuantumClass, Standardization};

    const R1_TEXT: &str = "\
The declared usage is digital signature. HNDL concerns data captured today
and decrypted later; signatures are not vulnerable to HNDL attacks (NIST IR
8547, Sec. 3). Signature migration may still be needed and is not assessed.
";
    const R2_TEXT: &str = "\
The registry lists no confidentiality-related purpose for this algorithm,
so the HNDL confidentiality model does not apply to it. This is not a
statement that the algorithm or any system using it is secure.
";
    const R3_MARGIN_TEXT: &str = "\
The registry does not classify this algorithm as quantum-vulnerable. This
describes the algorithm only, not the protocol, key establishment,
implementation or system using it: data encrypted under a key established
with a quantum-vulnerable scheme remains exposed to HNDL.
";
    const R3_NOT_ASSESSED_TEXT: &str = "\
The registry has not assessed this algorithm's quantum classification, so
no HNDL indicator can be derived. Unknown is not treated as low risk.
";
    const R4_TEXT: &str = "\
The algorithm is quantum-vulnerable and has a confidentiality-related
purpose, but the declared usage is unknown. A multi-purpose or family
algorithm is not assumed to protect confidentiality. Declare the usage.
";
    const R5_TEXT: &str = "\
Capture exposure is unknown. Unknown exposure is not treated as low risk.
The planning figures apply if capture of protected data is possible.
";
    const R6_TEXT: &str = "\
The operator has not identified a capture exposure. This is not proof that
capture is impossible. The planning figures apply if capture is possible.
";
    const R7_PRIORITY_TEXT: &str = "\
Under the supplied scenario X + Y exceeds Z: data protected today could
still need confidentiality after the assumed threat horizon, before
migration completes. Migration planning deserves attention.
";
    const R7_NO_MARGIN_TEXT: &str = "\
Under the supplied scenario X + Y equals Z: no planning margin remains.
Any longer lifetime or migration, or shorter horizon, creates a gap.
";
    const R7_MARGIN_TEXT: &str = "\
Under the supplied scenario X + Y is below Z. The margin holds only for
the supplied hypothetical horizon; it does not prove security.
";

    fn scenario(x: u32, y: u32, z: u32, exposure: Exposure, usage: Usage) -> Scenario {
        Scenario::new(x, y, z, exposure, usage).expect("in-bounds scenario")
    }

    /// The normative scenario of the spec: X15 Y3 Z12, exposure possible,
    /// usage confidentiality.
    fn normative() -> Scenario {
        scenario(15, 3, 12, Exposure::Possible, Usage::Confidentiality)
    }

    fn entry(id: &str) -> &'static Algorithm {
        registry::find(id).expect("registry entry")
    }

    fn check(
        id: &str,
        scenario: &Scenario,
        rule: Rule,
        outcome: Outcome,
        rationale: &'static str,
        timeline: bool,
    ) {
        assert_eq!(
            assess(entry(id), scenario),
            Assessment {
                rule,
                outcome,
                rationale,
                timeline,
            },
            "{id}"
        );
    }

    static NOT_ASSESSED_KEM: Algorithm = Algorithm {
        id: "TEST-KEM",
        name: "Synthetic unassessed key-encapsulation entry",
        family: "Synthetic",
        purposes: &[Purpose::KeyEncapsulation],
        standardization: Standardization::NistFips,
        quantum: QuantumClass::NotAssessed,
        pqc_category: PqcCategory::NotApplicable,
        references: &[],
        notes: "Test only.",
    };

    #[test]
    fn labels_are_exact() {
        let exposures: Vec<&str> = Exposure::ALL.iter().map(|e| e.label()).collect();
        assert_eq!(exposures, ["possible", "not-identified", "unknown"]);
        let usages: Vec<&str> = Usage::ALL.iter().map(|u| u.label()).collect();
        assert_eq!(usages, ["confidentiality", "signature", "unknown"]);
        let outcomes: Vec<&str> = Outcome::ALL.iter().map(|o| o.label()).collect();
        assert_eq!(
            outcomes,
            [
                "PRIORITY_REVIEW",
                "NO_MARGIN",
                "SCENARIO_MARGIN",
                "EXPOSURE_NOT_IDENTIFIED",
                "INSUFFICIENT_CONTEXT",
                "OUTSIDE_HNDL_SCOPE",
                "ALGORITHM_NOT_DIRECTLY_QUANTUM_VULNERABLE",
            ]
        );
        let rules: Vec<&str> = [
            Rule::R1,
            Rule::R2,
            Rule::R3,
            Rule::R4,
            Rule::R5,
            Rule::R6,
            Rule::R7,
        ]
        .iter()
        .map(|r| r.label())
        .collect();
        assert_eq!(rules, ["R1", "R2", "R3", "R4", "R5", "R6", "R7"]);
        assert_eq!(Gap::Positive.label(), "positive planning gap");
        assert_eq!(Gap::Zero.label(), "zero planning margin");
        assert_eq!(Gap::Negative.label(), "positive remaining margin");
    }

    #[test]
    fn window_and_gap_greater_than() {
        let s = normative();
        assert_eq!(s.planning_window(), 18);
        assert_eq!(s.planning_gap(), 6);
        assert_eq!(s.gap(), Gap::Positive);
    }

    #[test]
    fn window_and_gap_equal() {
        let s = scenario(15, 0, 15, Exposure::Possible, Usage::Confidentiality);
        assert_eq!(s.planning_window(), 15);
        assert_eq!(s.planning_gap(), 0);
        assert_eq!(s.gap(), Gap::Zero);
    }

    #[test]
    fn window_and_gap_less_than() {
        let s = scenario(0, 0, 1, Exposure::Possible, Usage::Confidentiality);
        assert_eq!(s.planning_window(), 0);
        assert_eq!(s.planning_gap(), -1);
        assert_eq!(s.gap(), Gap::Negative);
    }

    #[test]
    fn extreme_bounds() {
        let max = scenario(100, 100, 1, Exposure::Possible, Usage::Confidentiality);
        assert_eq!(max.planning_window(), 200);
        assert_eq!(max.planning_gap(), 199);
        assert_eq!(max.gap(), Gap::Positive);
        let min = scenario(0, 0, 100, Exposure::Possible, Usage::Confidentiality);
        assert_eq!(min.planning_window(), 0);
        assert_eq!(min.planning_gap(), -100);
        assert_eq!(min.gap(), Gap::Negative);
    }

    #[test]
    fn inclusive_bounds_are_accepted_and_kept() {
        for (x, y, z) in [
            (0, 0, 1),
            (100, 0, 1),
            (0, 100, 1),
            (0, 0, 100),
            (100, 100, 100),
        ] {
            let s = scenario(x, y, z, Exposure::Unknown, Usage::Unknown);
            assert_eq!(
                (
                    s.confidentiality_years(),
                    s.migration_years(),
                    s.horizon_years()
                ),
                (x, y, z)
            );
            assert_eq!(s.exposure(), Exposure::Unknown);
            assert_eq!(s.usage(), Usage::Unknown);
        }
        assert_eq!(CONFIDENTIALITY_YEARS, 0..=100);
        assert_eq!(MIGRATION_YEARS, 0..=100);
        assert_eq!(HORIZON_YEARS, 1..=100);
    }

    #[test]
    fn out_of_range_rejected_at_construction() {
        let (e, u) = (Exposure::Possible, Usage::Confidentiality);
        assert_eq!(Scenario::new(101, 0, 1, e, u), None);
        assert_eq!(Scenario::new(0, 101, 1, e, u), None);
        assert_eq!(Scenario::new(0, 0, 0, e, u), None);
        assert_eq!(Scenario::new(0, 0, 101, e, u), None);
        assert_eq!(Scenario::new(u32::MAX, u32::MAX, u32::MAX, e, u), None);
        assert_eq!(Scenario::new(u32::MAX, 1, 1, e, u), None);
    }

    #[test]
    fn confidentiality_related_purposes() {
        for purpose in [
            Purpose::KeyEncapsulation,
            Purpose::KeyAgreement,
            Purpose::PublicKeyEncryption,
            Purpose::SymmetricBlockEncryption,
        ] {
            assert!(is_confidentiality_related(purpose), "{purpose:?}");
        }
        for purpose in [Purpose::DigitalSignature, Purpose::Hashing] {
            assert!(!is_confidentiality_related(purpose), "{purpose:?}");
        }
    }

    #[test]
    fn multi_purpose_rsa_relevant_purpose_is_encryption_only() {
        let rsa = entry("RSA");
        assert_eq!(
            rsa.purposes,
            [Purpose::PublicKeyEncryption, Purpose::DigitalSignature]
        );
        assert_eq!(relevant_purposes(rsa), [Purpose::PublicKeyEncryption]);
        assert_eq!(relevant_purposes(entry("ECDSA")), []);
        assert_eq!(relevant_purposes(entry("X25519")), [Purpose::KeyAgreement]);
    }

    #[test]
    fn all_16_registry_entries_under_normative_scenario() {
        let s = normative();
        for id in ["RSA", "ECDH", "X25519"] {
            check(
                id,
                &s,
                Rule::R7,
                Outcome::PriorityReview,
                R7_PRIORITY_TEXT,
                true,
            );
        }
        for id in [
            "AES-128",
            "AES-256",
            "ML-KEM-512",
            "ML-KEM-768",
            "ML-KEM-1024",
        ] {
            check(
                id,
                &s,
                Rule::R3,
                Outcome::AlgorithmNotDirectlyQuantumVulnerable,
                R3_MARGIN_TEXT,
                false,
            );
        }
        for id in [
            "SHA-256",
            "SHA-512",
            "ECDSA",
            "Ed25519",
            "ML-DSA-44",
            "ML-DSA-65",
            "ML-DSA-87",
            "SLH-DSA",
        ] {
            check(id, &s, Rule::R2, Outcome::OutsideHndlScope, R2_TEXT, false);
        }
        assert_eq!(registry::all().len(), 3 + 5 + 8);
    }

    #[test]
    fn r1_signature_usage_beats_everything() {
        for exposure in Exposure::ALL {
            let s = scenario(15, 3, 12, exposure, Usage::Signature);
            for algorithm in registry::all() {
                check(
                    algorithm.id,
                    &s,
                    Rule::R1,
                    Outcome::OutsideHndlScope,
                    R1_TEXT,
                    false,
                );
            }
            let assessment = assess(&NOT_ASSESSED_KEM, &s);
            assert_eq!(
                (assessment.rule, assessment.outcome),
                (Rule::R1, Outcome::OutsideHndlScope)
            );
        }
    }

    #[test]
    fn r2_beats_r3_and_later_rules() {
        // ML-DSA-65 is post-quantum-design (R3) but has no relevant purpose.
        let s = scenario(15, 3, 12, Exposure::Unknown, Usage::Unknown);
        check(
            "ML-DSA-65",
            &s,
            Rule::R2,
            Outcome::OutsideHndlScope,
            R2_TEXT,
            false,
        );
        // ECDSA is quantum-vulnerable but signature-only.
        check(
            "ECDSA",
            &s,
            Rule::R2,
            Outcome::OutsideHndlScope,
            R2_TEXT,
            false,
        );
    }

    #[test]
    fn r3_beats_r4_and_r5() {
        let s = scenario(15, 3, 12, Exposure::Unknown, Usage::Unknown);
        check(
            "ML-KEM-768",
            &s,
            Rule::R3,
            Outcome::AlgorithmNotDirectlyQuantumVulnerable,
            R3_MARGIN_TEXT,
            false,
        );
        check(
            "AES-256",
            &s,
            Rule::R3,
            Outcome::AlgorithmNotDirectlyQuantumVulnerable,
            R3_MARGIN_TEXT,
            false,
        );
    }

    #[test]
    fn r3_not_assessed_is_insufficient_context() {
        let s = scenario(15, 3, 12, Exposure::Unknown, Usage::Unknown);
        assert_eq!(
            assess(&NOT_ASSESSED_KEM, &s),
            Assessment {
                rule: Rule::R3,
                outcome: Outcome::InsufficientContext,
                rationale: R3_NOT_ASSESSED_TEXT,
                timeline: false,
            }
        );
        assert_eq!(assess(&NOT_ASSESSED_KEM, &normative()).rule, Rule::R3);
    }

    #[test]
    fn r4_unknown_usage_beats_r5() {
        let s = scenario(15, 3, 12, Exposure::Possible, Usage::Unknown);
        check(
            "RSA",
            &s,
            Rule::R4,
            Outcome::InsufficientContext,
            R4_TEXT,
            false,
        );
        let s = scenario(15, 3, 12, Exposure::Unknown, Usage::Unknown);
        check(
            "RSA",
            &s,
            Rule::R4,
            Outcome::InsufficientContext,
            R4_TEXT,
            false,
        );
    }

    #[test]
    fn r5_unknown_exposure() {
        let s = scenario(15, 3, 12, Exposure::Unknown, Usage::Confidentiality);
        check(
            "X25519",
            &s,
            Rule::R5,
            Outcome::InsufficientContext,
            R5_TEXT,
            true,
        );
        // R5 does not depend on the gap.
        let s = scenario(0, 0, 100, Exposure::Unknown, Usage::Confidentiality);
        check(
            "RSA",
            &s,
            Rule::R5,
            Outcome::InsufficientContext,
            R5_TEXT,
            true,
        );
    }

    #[test]
    fn r5_beats_r6_and_r6_not_identified() {
        let s = scenario(15, 3, 12, Exposure::NotIdentified, Usage::Confidentiality);
        check(
            "RSA",
            &s,
            Rule::R6,
            Outcome::ExposureNotIdentified,
            R6_TEXT,
            true,
        );
        let s = scenario(15, 3, 12, Exposure::Unknown, Usage::Confidentiality);
        assert_eq!(assess(entry("RSA"), &s).rule, Rule::R5);
    }

    #[test]
    fn r7_no_margin_and_scenario_margin() {
        let s = scenario(15, 0, 15, Exposure::Possible, Usage::Confidentiality);
        check(
            "RSA",
            &s,
            Rule::R7,
            Outcome::NoMargin,
            R7_NO_MARGIN_TEXT,
            true,
        );
        let s = scenario(0, 0, 1, Exposure::Possible, Usage::Confidentiality);
        check(
            "ECDH",
            &s,
            Rule::R7,
            Outcome::ScenarioMargin,
            R7_MARGIN_TEXT,
            true,
        );
        let s = scenario(100, 100, 1, Exposure::Possible, Usage::Confidentiality);
        check(
            "X25519",
            &s,
            Rule::R7,
            Outcome::PriorityReview,
            R7_PRIORITY_TEXT,
            true,
        );
    }

    #[test]
    fn outcome_inputs_come_from_registry_lookup() {
        // Case-insensitive registry lookup yields the same entry and outcome.
        let s = normative();
        let upper = assess(entry("RSA"), &s);
        let lower = assess(registry::find("rsa").expect("rsa"), &s);
        assert_eq!(upper, lower);
        assert_eq!(upper.outcome, Outcome::PriorityReview);
    }
}
