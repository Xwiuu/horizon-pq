//! `radar`: one TLS 1.3 handshake observation through the local OpenSSL
//! executable (spec HPQ-S04). Input validation, evidence parsing,
//! classification and rendering are pure; provider resolution and the
//! bounded subprocess runner are the only parts that touch the system.

use std::ffi::OsStr;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Dns,
    Ipv4,
}

/// A validated probe target, displayed and passed on as given.
#[derive(Debug, PartialEq, Eq)]
pub struct Host {
    name: String,
    kind: Kind,
}

pub fn parse_host(_value: &[u8]) -> Option<Host> {
    None
}

pub fn parse_port(_value: &[u8]) -> Option<u16> {
    None
}

/// The accepted `openssl version` line, without its newline.
fn parse_version(_stdout: &[u8]) -> Option<&[u8]> {
    None
}

/// The two provider forms that report the negotiated group.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Source {
    NegotiatedGroup,
    PeerTempKey,
}

/// Complete, verified handshake evidence.
#[derive(Debug, PartialEq, Eq)]
struct Evidence<'a> {
    cipher: &'a [u8],
    peer_name: Option<&'a [u8]>,
    source: Source,
    group: &'a [u8],
}

/// `Err` holds the reason the evidence is incomplete.
fn parse_evidence(_kind: Kind, _stderr: &[u8]) -> Result<Evidence<'_>, String> {
    Err(String::new())
}

/// A recognized group: its name, IANA codepoint, classification label and
/// components, each a description and a registry identifier.
#[derive(Debug)]
struct Group {
    source: Source,
    evidence: &'static str,
    name: &'static str,
    iana: &'static str,
    classification: &'static str,
    classical: (&'static str, &'static str),
    post_quantum: Option<(&'static str, &'static str)>,
}

const GROUPS: [Group; 0] = [];

fn classify(_source: Source, _value: &[u8]) -> Option<&'static Group> {
    None
}

/// Runs one probe; `Ok` is the report, `Err` the diagnostic without the
/// `error: ` prefix.
pub fn probe(_host: &Host, _port: u16, _ca_file: Option<&OsStr>) -> Result<String, String> {
    Err(String::new())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::registry;

    fn kind(value: &str) -> Option<Kind> {
        parse_host(value.as_bytes()).map(|host| {
            assert_eq!(host.name, value, "host is kept as given");
            host.kind
        })
    }

    /// A name of exactly `length` characters made of labels of at most 63.
    fn long_name(length: usize) -> String {
        let mut name = format!("{}.{}.{}.", "a".repeat(63), "b".repeat(63), "c".repeat(63));
        name.push_str(&"d".repeat(length - name.len()));
        name
    }

    #[test]
    fn valid_dns_names_are_accepted() {
        let label = "a".repeat(63);
        let name = long_name(253);
        assert_eq!(name.len(), 253);
        for value in [
            "localhost",
            "LOCALHOST",
            "a-b.example",
            "xn--bcher-kva.example",
            "123.example",
            "a",
            &label,
            &name,
        ] {
            assert_eq!(kind(value), Some(Kind::Dns), "{value}");
        }
    }

    #[test]
    fn ipv4_unicast_addresses_are_accepted() {
        for value in ["127.0.0.1", "10.0.0.1", "192.0.2.1", "223.255.255.255"] {
            assert_eq!(kind(value), Some(Kind::Ipv4), "{value}");
        }
    }

    #[test]
    fn invalid_hosts_are_rejected() {
        let label = "a".repeat(64);
        let name = long_name(254);
        assert_eq!(name.len(), 254);
        for value in [
            "",
            "-x",
            "x-",
            "a..b",
            "a.",
            ".a",
            "*.example.com",
            "a_b.example",
            "10.0.0.0/8",
            "a,b",
            "a b",
            "host:443",
            "::1",
            "[::1]",
            "1.2.3",
            "999.1.1.1",
            "01.2.3.4",
            "example.123",
            "123",
            "b\u{fc}cher.example",
            "0.0.0.0",
            "255.255.255.255",
            "224.0.0.1",
            "239.255.255.255",
            "a;b",
            "$(id)",
            &label,
            &name,
        ] {
            assert_eq!(kind(value), None, "{value}");
        }
        assert_eq!(parse_host(b"a\xff"), None);
        assert_eq!(parse_host(b"a\0"), None);
    }

    #[test]
    fn port_table() {
        for (value, port) in [("1", 1), ("443", 443), ("65535", 65535)] {
            assert_eq!(parse_port(value.as_bytes()), Some(port), "{value}");
        }
        for value in [
            "", "0", "01", "0443", "65536", "99999", "100000", "+1", "-1", " 1", "1 ", "0x1",
            "4a3", "\u{661}",
        ] {
            assert_eq!(parse_port(value.as_bytes()), None, "{value:?}");
        }
    }

    #[test]
    fn supported_version_lines_are_accepted() {
        for line in [
            "OpenSSL 3.5.0",
            "OpenSSL 3.5.0 8 Apr 2025",
            "OpenSSL 3.10.0",
            "OpenSSL 4.0.3 29 Sep 2026 (Library: OpenSSL 4.0.3 29 Sep 2026)",
            "OpenSSL 10.0.0",
        ] {
            assert_eq!(parse_version(line.as_bytes()), Some(line.as_bytes()));
            let terminated = format!("{line}\n");
            assert_eq!(parse_version(terminated.as_bytes()), Some(line.as_bytes()));
        }
    }

    #[test]
    fn unsupported_version_output_is_rejected() {
        for output in [
            "",
            "\n",
            "OpenSSL 3.4.9\n",
            "OpenSSL 3.0.13 30 Jan 2024\n",
            "OpenSSL 1.1.1w\n",
            "LibreSSL 3.9.2\n",
            "OpenSSL 3.5\n",
            "OpenSSL 3.5.\n",
            "OpenSSL 3.5.x\n",
            "OpenSSL 3.5.0-dev\n",
            "OpenSSL 3.5.0.1\n",
            "OpenSSL 3.5.0\nOpenSSL 3.5.0\n",
            "OpenSSL 3.5.0\n\n",
            "openssl 3.5.0\n",
            " OpenSSL 3.5.0\n",
            "OpenSSL  3.5.0\n",
        ] {
            assert_eq!(parse_version(output.as_bytes()), None, "{output:?}");
        }
    }

    const DNS: [&str; 6] = [
        "CONNECTION ESTABLISHED",
        "Protocol version: TLSv1.3",
        "Ciphersuite: TLS_AES_256_GCM_SHA384",
        "Verification: OK",
        "Verified peername: localhost",
        "Negotiated TLS1.3 group: X25519MLKEM768",
    ];

    fn lines(lines: &[&str]) -> Vec<u8> {
        let mut out = String::new();
        for line in lines {
            out.push_str(line);
            out.push('\n');
        }
        out.into_bytes()
    }

    /// `DNS` with the line starting with `prefix` replaced (or removed).
    fn with(prefix: &str, replacement: Option<&str>) -> Vec<u8> {
        let kept: Vec<&str> = DNS
            .iter()
            .filter_map(|line| {
                if line.starts_with(prefix) {
                    replacement
                } else {
                    Some(*line)
                }
            })
            .collect();
        lines(&kept)
    }

    fn reason(kind: Kind, stderr: &[u8]) -> String {
        parse_evidence(kind, stderr).expect_err("evidence must be rejected")
    }

    fn complete() -> Evidence<'static> {
        Evidence {
            cipher: b"TLS_AES_256_GCM_SHA384",
            peer_name: Some(b"localhost"),
            source: Source::NegotiatedGroup,
            group: b"X25519MLKEM768",
        }
    }

    #[test]
    fn complete_dns_evidence_is_parsed_and_other_lines_ignored() {
        let mut all = vec!["Connecting to 127.0.0.1", "Peer certificate: CN=localhost"];
        all.extend(DNS);
        all.extend(["Hash used: SHA256", "  Verification: failed", "DONE"]);
        assert_eq!(parse_evidence(Kind::Dns, &lines(&all)), Ok(complete()));
    }

    #[test]
    fn one_trailing_carriage_return_per_line_is_stripped() {
        let crlf = DNS.join("\r\n") + "\r\n";
        assert_eq!(parse_evidence(Kind::Dns, crlf.as_bytes()), Ok(complete()));
        let double = DNS.join("\r\r\n");
        assert_eq!(
            reason(Kind::Dns, double.as_bytes()),
            "missing connection confirmation"
        );
    }

    #[test]
    fn ipv4_temp_key_evidence_is_parsed() {
        let stderr = lines(&[
            "CONNECTION ESTABLISHED",
            "Protocol version: TLSv1.3",
            "Ciphersuite: TLS_CHACHA20_POLY1305_SHA256",
            "Verification: OK",
            "Peer Temp Key: X25519, 253 bits",
        ]);
        assert_eq!(
            parse_evidence(Kind::Ipv4, &stderr),
            Ok(Evidence {
                cipher: b"TLS_CHACHA20_POLY1305_SHA256",
                peer_name: None,
                source: Source::PeerTempKey,
                group: b"X25519, 253 bits",
            })
        );
    }

    #[test]
    fn duplicate_fields_are_rejected_in_table_order() {
        for (line, field) in [
            ("CONNECTION ESTABLISHED", "CONNECTION ESTABLISHED"),
            ("Protocol version: TLSv1.3", "Protocol version"),
            ("Ciphersuite: TLS_AES_128_GCM_SHA256", "Ciphersuite"),
            ("Verification: OK", "Verification"),
            ("Verified peername: localhost", "Verified peername"),
            (
                "Negotiated TLS1.3 group: X25519MLKEM768",
                "Negotiated TLS1.3 group",
            ),
        ] {
            let mut all = DNS.to_vec();
            all.push(line);
            assert_eq!(
                reason(Kind::Dns, &lines(&all)),
                format!("duplicate field '{field}'")
            );
        }
        let temp = "Peer Temp Key: X25519, 253 bits";
        let mut all = DNS.to_vec();
        all.extend([temp, temp]);
        assert_eq!(
            reason(Kind::Dns, &lines(&all)),
            "duplicate field 'Peer Temp Key'"
        );
        // Duplicates come first, and the earliest table entry wins.
        let stderr = lines(&["Verification: OK", "Verification: OK", temp, temp]);
        assert_eq!(reason(Kind::Dns, &stderr), "duplicate field 'Verification'");
    }

    #[test]
    fn missing_or_wrong_fields_give_their_reason() {
        for (prefix, replacement, expected) in [
            ("CONNECTION", None, "missing connection confirmation"),
            (
                "CONNECTION",
                Some("CONNECTION ESTABLISHED "),
                "missing connection confirmation",
            ),
            ("Protocol", None, "protocol is not TLS 1.3"),
            (
                "Protocol",
                Some("Protocol version: TLSv1.2"),
                "protocol is not TLS 1.3",
            ),
            (
                "Protocol",
                Some("Protocol version: TLSv1.3 "),
                "protocol is not TLS 1.3",
            ),
            ("Ciphersuite", None, "missing or malformed cipher suite"),
            (
                "Ciphersuite",
                Some("Ciphersuite: "),
                "missing or malformed cipher suite",
            ),
            (
                "Ciphersuite",
                Some("Ciphersuite: tls_aes"),
                "missing or malformed cipher suite",
            ),
            (
                "Ciphersuite",
                Some("Ciphersuite: TLS AES"),
                "missing or malformed cipher suite",
            ),
            ("Verification:", None, "peer verification not confirmed"),
            (
                "Verification:",
                Some("Verification: ok"),
                "peer verification not confirmed",
            ),
            (
                "Verification:",
                Some("Verification error: self-signed certificate"),
                "peer verification not confirmed",
            ),
            ("Verified", None, "verified peer name not reported"),
            (
                "Verified",
                Some("Verified peername: "),
                "verified peer name not reported",
            ),
            ("Negotiated", None, "missing negotiated group"),
            (
                "Negotiated",
                Some("Negotiated TLS1.3 group: "),
                "missing negotiated group",
            ),
            (
                "Negotiated",
                Some("Peer Temp Key: "),
                "missing negotiated group",
            ),
        ] {
            assert_eq!(
                reason(Kind::Dns, &with(prefix, replacement)),
                expected,
                "{prefix} -> {replacement:?}"
            );
        }
        assert_eq!(reason(Kind::Dns, b""), "missing connection confirmation");
    }

    #[test]
    fn cipher_suite_length_is_bounded_to_64() {
        let longest = format!("Ciphersuite: {}", "A".repeat(64));
        assert!(parse_evidence(Kind::Dns, &with("Ciphersuite", Some(&longest))).is_ok());
        let longer = format!("Ciphersuite: {}", "A".repeat(65));
        assert_eq!(
            reason(Kind::Dns, &with("Ciphersuite", Some(&longer))),
            "missing or malformed cipher suite"
        );
    }

    #[test]
    fn peer_name_is_unexpected_for_ipv4() {
        let expected = "unexpected verified peer name for an IPv4 target";
        assert_eq!(reason(Kind::Ipv4, &lines(&DNS)), expected);
        let empty = with("Verified", Some("Verified peername: "));
        assert_eq!(reason(Kind::Ipv4, &empty), expected);
    }

    #[test]
    fn both_group_fields_conflict() {
        for temp in ["Peer Temp Key: X25519, 253 bits", "Peer Temp Key: "] {
            let mut all = DNS.to_vec();
            all.push(temp);
            assert_eq!(reason(Kind::Dns, &lines(&all)), "conflicting group fields");
        }
    }

    use Source::{NegotiatedGroup, PeerTempKey};

    #[test]
    fn recognized_groups_match_the_specification_table() {
        let hybrid = "HYBRID_PQ_KEY_AGREEMENT";
        let classical = "CLASSICAL_KEY_AGREEMENT";
        let x25519 = ("X25519", "X25519");
        let p256 = ("ECDH over secp256r1", "ECDH");
        let p384 = ("ECDH over secp384r1", "ECDH");
        let kem768 = Some(("ML-KEM-768", "ML-KEM-768"));
        let kem1024 = Some(("ML-KEM-1024", "ML-KEM-1024"));
        #[rustfmt::skip]
        let table = [
            (NegotiatedGroup, "X25519MLKEM768", "X25519MLKEM768", "0x11EC", hybrid, x25519, kem768),
            (NegotiatedGroup, "SecP256r1MLKEM768", "SecP256r1MLKEM768", "0x11EB", hybrid, p256, kem768),
            (NegotiatedGroup, "SecP384r1MLKEM1024", "SecP384r1MLKEM1024", "0x11ED", hybrid, p384, kem1024),
            (PeerTempKey, "X25519, 253 bits", "x25519", "0x001D", classical, x25519, None),
            (PeerTempKey, "ECDH, prime256v1, 256 bits", "secp256r1", "0x0017", classical, p256, None),
            (PeerTempKey, "ECDH, secp384r1, 384 bits", "secp384r1", "0x0018", classical, p384, None),
        ];
        assert_eq!(GROUPS.len(), table.len());
        for (source, value, name, iana, classification, first, second) in table {
            let group = classify(source, value.as_bytes()).expect(value);
            assert_eq!(group.name, name);
            assert_eq!(group.iana, iana);
            assert_eq!(group.classification, classification);
            assert_eq!(group.classical, first);
            assert_eq!(group.post_quantum, second);
        }
    }

    #[test]
    fn anything_else_is_unknown() {
        for value in [
            "MLKEM768",
            "MLKEM512",
            "MLKEM1024",
            "X25519Kyber768Draft00",
            "SecP256r1Kyber768Draft00",
            "x25519mlkem768",
            "X25519MLKEM768x",
            "xX25519MLKEM768",
            "X25519MLKEM768 ",
            "X25519MLKEM76",
            "X448MLKEM1024",
            "X448, 448 bits",
            "DH, 2048 bits",
            "ECDH, secp521r1, 521 bits",
            "x25519",
            "secp256r1",
            "X25519",
            "X25519, 253 bits ",
            "x25519, 253 bits",
            "FutureGroup",
            "",
        ] {
            for source in [NegotiatedGroup, PeerTempKey] {
                assert!(classify(source, value.as_bytes()).is_none(), "{value:?}");
            }
        }
    }

    #[test]
    fn a_value_only_matches_in_its_own_provider_field() {
        assert!(classify(PeerTempKey, b"X25519MLKEM768").is_none());
        assert!(classify(NegotiatedGroup, b"X25519, 253 bits").is_none());
    }

    #[test]
    fn component_registry_ids_resolve() {
        let mut ids = Vec::new();
        for group in &GROUPS {
            ids.push(group.classical.1);
            ids.extend(group.post_quantum.map(|component| component.1));
        }
        assert_eq!(ids.len(), 9);
        for id in ids {
            assert_eq!(registry::find(id).map(|entry| entry.id), Some(id), "{id}");
        }
    }
}
