//! Migration evidence bundles: deterministic reports, a strict versioned
//! manifest binding them by SHA-256, and an ML-DSA signature over the exact
//! manifest bytes. See `docs/PROOF.md`.

use crate::migration::Usage;
use crate::policy::Profile;
use crate::risk::Exposure;

/// One report bound by the manifest.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Artifact {
    pub(crate) size: u64,
    pub(crate) sha256: String,
}

/// The declared HNDL scenario.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Hndl {
    pub(crate) confidentiality: u32,
    pub(crate) migration: u32,
    pub(crate) horizon: u32,
    pub(crate) exposure: Exposure,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Manifest {
    pub(crate) producer: String,
    pub(crate) policy: Profile,
    pub(crate) usage: Usage,
    pub(crate) hndl: Option<Hndl>,
    pub(crate) artifacts: [Artifact; 3],
}

pub(crate) fn render_manifest(_manifest: &Manifest) -> String {
    unimplemented!()
}

pub(crate) fn parse_manifest(_bytes: &[u8]) -> Result<Manifest, String> {
    unimplemented!()
}

#[cfg(test)]
mod tests {
    use super::*;

    const D1: &str = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
    const D2: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

    fn sample(hndl: Option<Hndl>) -> Manifest {
        let artifact = |size, sha: &str| Artifact {
            size,
            sha256: sha.to_owned(),
        };
        Manifest {
            producer: "0.1.0".to_owned(),
            policy: Profile::PqTransition,
            usage: Usage::Signature,
            hndl,
            artifacts: [artifact(10, D1), artifact(16_777_216, D2), artifact(1, D1)],
        }
    }

    fn scenario() -> Hndl {
        Hndl {
            confidentiality: 10,
            migration: 0,
            horizon: 100,
            exposure: Exposure::NotIdentified,
        }
    }

    const PLAIN: &str = "HORIZON-PQ proof manifest\nformat-version: 1\n\
        producer-version: 0.1.0\npolicy: pq-transition\nusage: signature\nhndl: none\n\
        scan-status: COMPLETE\n\
        artifact: discovery.txt 10 ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad\n\
        artifact: migration.txt 16777216 e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855\n\
        artifact: policy.txt 1 ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad\n";

    #[test]
    fn rendering_is_the_frozen_template() {
        assert_eq!(render_manifest(&sample(None)), PLAIN);
        assert!(render_manifest(&sample(Some(scenario()))).contains(
            "\nhndl: confidentiality-years=10 migration-years=0 horizon-years=100 exposure=not-identified\n"
        ));
    }

    #[test]
    fn render_and_parse_round_trip() {
        for manifest in [sample(None), sample(Some(scenario()))] {
            let text = render_manifest(&manifest);
            assert!(text.len() <= 4096 && text.ends_with('\n'));
            assert_eq!(parse_manifest(text.as_bytes()), Ok(manifest));
        }
    }

    fn rejects(text: &str, message: &str) {
        assert_eq!(parse_manifest(text.as_bytes()), Err(message.to_owned()));
    }

    #[test]
    fn parsing_rejects_every_deviation_with_its_line() {
        rejects("", "malformed manifest (line 1)");
        rejects(
            &PLAIN.replace("manifest\n", "manifest \n"),
            "malformed manifest (line 1)",
        );
        rejects(&PLAIN.replace('\n', "\r\n"), "malformed manifest (line 1)");
        rejects(
            &PLAIN.replace("format-version: 1", "format-version: 2"),
            "unsupported manifest format version",
        );
        rejects(
            &PLAIN.replace("format-version: 1", "format-version: 01"),
            "malformed manifest (line 2)",
        );
        rejects(
            &PLAIN.replace("0.1.0", "0.1"),
            "malformed manifest (line 3)",
        );
        rejects(
            &PLAIN.replace("pq-transition", "x"),
            "malformed manifest (line 4)",
        );
        rejects(
            &PLAIN.replace("signature", "Signature"),
            "malformed manifest (line 5)",
        );
        rejects(
            &PLAIN.replace("hndl: none", "hndl:  none"),
            "malformed manifest (line 6)",
        );
        rejects(
            &PLAIN.replace("COMPLETE", "INCOMPLETE"),
            "malformed manifest (line 7)",
        );
        rejects(
            &PLAIN.replace("migration.txt", "../migration.txt"),
            "malformed manifest (line 9)",
        );
        rejects(
            &PLAIN.replace(" 1 ba78", " 0 ba78"),
            "malformed manifest (line 10)",
        );
        rejects(
            &PLAIN.replace(" 10 ba", " 010 ba"),
            "malformed manifest (line 8)",
        );
        rejects(
            &PLAIN.replace(" 10 ba", " 16777217 ba"),
            "malformed manifest (line 8)",
        );
        rejects(
            &PLAIN.replace("ba7816bf8f", "BA7816BF8F"),
            "malformed manifest (line 8)",
        );
        rejects(
            &PLAIN.replacen("ba7816bf8f", "ba7816bf8", 1),
            "malformed manifest (line 8)",
        );
        rejects(
            &PLAIN.replace("policy: pq-transition\n", ""),
            "malformed manifest (line 4)",
        );
        rejects(&(PLAIN.to_owned() + "x\n"), "malformed manifest (line 11)");
        rejects(PLAIN.trim_end_matches('\n'), "malformed manifest (line 10)");
        rejects(
            &PLAIN.replace("0.1.0", "0.1.0\0"),
            "malformed manifest (line 3)",
        );
        for bad in [
            "confidentiality-years=101 migration-years=0 horizon-years=100 exposure=unknown",
            "confidentiality-years=10 migration-years=0 horizon-years=0 exposure=unknown",
            "confidentiality-years=010 migration-years=0 horizon-years=100 exposure=unknown",
            "confidentiality-years=10 migration-years=0 horizon-years=100 exposure=maybe",
            "migration-years=0 confidentiality-years=10 horizon-years=100 exposure=unknown",
        ] {
            rejects(
                &PLAIN.replace("hndl: none", &format!("hndl: {bad}")),
                "malformed manifest (line 6)",
            );
        }
    }
}
