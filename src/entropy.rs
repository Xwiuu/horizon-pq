//! `entropy`: descriptive statistics of binary samples.

use std::fs::{File, Metadata};
use std::io::{self, Read};
use std::path::Path;

const MAX_BYTES: u64 = 16 * 1024 * 1024;

#[derive(Debug, Default, PartialEq)]
struct Stats {
    bytes: u64,
    runs: u64,
}

struct Measures {
    shannon: f64,
    min_entropy: f64,
    chi_square: f64,
}

#[derive(Debug)]
struct Failure {
    code: u8,
    message: String,
}

impl Stats {
    fn measures(&self) -> Result<Measures, String> {
        Ok(Measures {
            shannon: f64::NAN,
            min_entropy: f64::NAN,
            chi_square: f64::NAN,
        })
    }
}

fn consume(_: &mut dyn Read, _: u64) -> io::Result<Stats> {
    Ok(Stats::default())
}

fn file_stats(_: &mut dyn Read, _: u64, _: &str) -> Result<Stats, Failure> {
    Ok(Stats::default())
}

fn system_stats(_: &Path, _: u64) -> Result<Stats, Failure> {
    Ok(Stats::default())
}

fn open_checked(path: &Path, _: &Metadata, _: &str) -> Result<File, Failure> {
    File::open(path).map_err(|_| Failure {
        code: 0,
        message: String::new(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Returns at most `step` bytes per call, injecting one interruption
    /// first and, optionally, a failure once the data is exhausted.
    struct Chunked<'a> {
        data: &'a [u8],
        step: usize,
        interrupted: bool,
        fail_at_end: bool,
    }

    impl<'a> Chunked<'a> {
        fn new(data: &'a [u8], step: usize) -> Self {
            Self {
                data,
                step,
                interrupted: false,
                fail_at_end: false,
            }
        }
    }

    impl Read for Chunked<'_> {
        fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
            if !self.interrupted {
                self.interrupted = true;
                return Err(io::ErrorKind::Interrupted.into());
            }
            if self.data.is_empty() && self.fail_at_end {
                return Err(io::ErrorKind::Other.into());
            }
            let count = self.step.min(buffer.len()).min(self.data.len());
            buffer[..count].copy_from_slice(&self.data[..count]);
            self.data = &self.data[count..];
            Ok(count)
        }
    }

    fn stats_of(data: &[u8]) -> Stats {
        consume(&mut Chunked::new(data, usize::MAX), MAX_BYTES).expect("read")
    }

    fn assert_measures(data: &[u8], shannon: f64, min_entropy: f64, chi_square: f64) {
        let measures = stats_of(data).measures().expect("measures");
        for (got, want) in [
            (measures.shannon, shannon),
            (measures.min_entropy, min_entropy),
            (measures.chi_square, chi_square),
        ] {
            assert!((got - want).abs() <= 1e-12, "{got} != {want}");
            assert!(got.is_sign_positive(), "{got}");
        }
    }

    #[test]
    fn measures_match_analytical_values() {
        assert_measures(&[9; 100], 0.0, 0.0, 25_500.0);
        assert_measures(&[1, 2], 1.0, 1.0, 254.0);
        assert_measures(
            &[0, 0, 0, 255],
            0.75 * (4.0f64 / 3.0).log2() + 0.5,
            (4.0f64 / 3.0).log2(),
            636.0,
        );
        let cycle: Vec<u8> = (0..=255).collect();
        assert_measures(&cycle, 8.0, 8.0, 0.0);
    }

    #[test]
    fn statistics_do_not_depend_on_how_reads_are_split() {
        let data: Vec<u8> = (0..1000u32).map(|i| (i * i / 7 + i / 300) as u8).collect();
        let whole = stats_of(&data);
        let bits: String = data.iter().map(|byte| format!("{byte:08b}")).collect();
        let characters: Vec<char> = bits.chars().collect();
        let runs = 1 + characters.windows(2).filter(|w| w[0] != w[1]).count() as u64;
        assert_eq!(whole.runs, runs);
        for step in [1, 2, 3, 7, 64, 999, 1000] {
            let split = consume(&mut Chunked::new(&data, step), MAX_BYTES).expect("read");
            assert_eq!(split, whole, "step {step}");
        }
    }

    #[test]
    fn reading_stops_at_the_limit() {
        let data = [1u8; 100];
        let stats = consume(&mut Chunked::new(&data, 9), 40).expect("read");
        assert_eq!(stats.bytes, 40);
    }

    #[test]
    fn a_read_failure_is_reported() {
        let mut source = Chunked::new(b"abc", 2);
        source.fail_at_end = true;
        assert!(consume(&mut source, MAX_BYTES).is_err());

        let mut source = Chunked::new(b"abc", 2);
        source.fail_at_end = true;
        assert_eq!(
            file_stats(&mut source, 3, "x").expect_err("failure").code,
            1
        );
    }

    #[test]
    fn a_size_change_while_reading_is_reported() {
        for (content, size) in [(&b"abc"[..], 4), (b"abcde", 4)] {
            let failure =
                file_stats(&mut Chunked::new(content, 2), size, "x").expect_err("changed");
            assert_eq!(failure.code, 1);
            assert_eq!(failure.message, "input file changed size while being read");
        }
        assert_eq!(
            file_stats(&mut Chunked::new(b"abcd", 2), 4, "x")
                .expect("unchanged")
                .bytes,
            4
        );
    }

    #[test]
    fn the_system_source_must_be_a_readable_character_device() {
        let regular = Path::new(env!("CARGO_MANIFEST_DIR")).join("Cargo.toml");
        for path in [
            Path::new("/nonexistent/hpq-random"),
            &regular,
            // A character device that is at end of file at once: short read.
            Path::new("/dev/null"),
        ] {
            let failure = system_stats(path, 4).expect_err("failure");
            assert_eq!(failure.code, 1, "{}", path.display());
        }
        // /dev/zero stands in for a working device.
        assert_eq!(
            system_stats(Path::new("/dev/zero"), 70_000)
                .expect("read")
                .bytes,
            70_000
        );
    }

    #[test]
    fn a_file_replaced_between_check_and_open_is_rejected() {
        let manifest = Path::new(env!("CARGO_MANIFEST_DIR"));
        let checked = std::fs::symlink_metadata(manifest.join("Cargo.toml")).expect("stat");
        assert!(open_checked(&manifest.join("Cargo.toml"), &checked, "x").is_ok());
        let failure = open_checked(&manifest.join("LICENSE"), &checked, "x").expect_err("replaced");
        assert_eq!(failure.code, 1);
    }

    #[test]
    fn a_broken_numerical_invariant_is_a_failure() {
        assert!(Stats::default().measures().is_err());
        let mut inconsistent = stats_of(&[1, 2, 3]);
        inconsistent.bytes = 1;
        assert!(inconsistent.measures().is_err());
    }
}
