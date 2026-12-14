#[cfg(test)]
mod tests {
    use super::*;
    use std::f64::consts::FRAC_1_SQRT_2 as R;

    /// Engine against analytic amplitudes.
    const TOLERANCE: f64 = 1e-12;

    fn assert_amplitudes(qubits: u32, gates: &[Gate], expected: &[(f64, f64)]) {
        let state = simulate(qubits, gates).expect("simulation");
        assert_eq!(state.len(), expected.len());
        for (x, (a, &(re, im))) in state.iter().zip(expected).enumerate() {
            assert!(
                (a.re - re).abs() <= TOLERANCE && (a.im - im).abs() <= TOLERANCE,
                "state {x}: ({}, {}) != ({re}, {im})",
                a.re,
                a.im
            );
        }
    }

    #[test]
    fn single_qubit_gates_produce_analytic_amplitudes() {
        use Gate::Single;
        use Op::{H, S, T, X, Y, Z};
        assert_amplitudes(1, &[], &[(1.0, 0.0), (0.0, 0.0)]);
        assert_amplitudes(1, &[Single(H, 0), Single(T, 0)], &[(R, 0.0), (0.5, 0.5)]);
        assert_amplitudes(1, &[Single(H, 0), Single(S, 0)], &[(R, 0.0), (0.0, R)]);
        assert_amplitudes(1, &[Single(H, 0), Single(Z, 0)], &[(R, 0.0), (-R, 0.0)]);
        assert_amplitudes(1, &[Single(Y, 0)], &[(0.0, 0.0), (0.0, 1.0)]);
        assert_amplitudes(1, &[Single(X, 0), Single(Y, 0)], &[(0.0, -1.0), (0.0, 0.0)]);
    }

    #[test]
    fn cnot_and_qubit_indexing_follow_the_little_endian_convention() {
        let zero = (0.0, 0.0);
        let mut expected = [zero; 8];
        expected[0b101] = (1.0, 0.0);
        assert_amplitudes(3, &[Gate::Single(Op::X, 0), Gate::Cnot(0, 2)], &expected);
        assert_amplitudes(3, &[Gate::Single(Op::X, 2), Gate::Cnot(2, 0)], &expected);
    }

    #[test]
    fn norm_stays_within_tolerance_after_one_hundred_gates() {
        let gates: Vec<Gate> = (0..100)
            .map(|i| match i % 4 {
                0 => Gate::Single(Op::H, i % 7),
                1 => Gate::Single(Op::T, i % 5),
                2 => Gate::Cnot(i % 7, (i + 1) % 7),
                _ => Gate::Single(Op::Y, i % 3),
            })
            .collect();
        let state = simulate(8, &gates).expect("simulation");
        let norm: f64 = state.iter().map(|a| a.re * a.re + a.im * a.im).sum();
        assert!((norm - 1.0).abs() <= 1e-9, "norm {norm}");
    }

    #[test]
    fn a_state_that_is_not_normalized_is_reported_as_a_failure() {
        let state = [Complex::new(0.5, 0.0), Complex::new(0.0, 0.0)];
        assert!(render(1, 0, &state).is_err());
        let state = [Complex::new(f64::NAN, 0.0), Complex::new(0.0, 0.0)];
        assert!(render(1, 0, &state).is_err());
    }
}
