# Quantum Radar: TLS 1.3 Negotiation Inspector

`horizon-pq radar` (introduced in HPQ-S04) performs one TLS 1.3 handshake
with one endpoint that the operator names, through the local OpenSSL
executable, and reports the key agreement group that was actually
negotiated.

> **`radar probe` is an active network operation.** It is the only
> HORIZON-PQ command that uses the network; `registry`, `scan` and `risk`
> stay offline. Probe only endpoints you are authorized to connect to.
> HORIZON-PQ is experimental, pre-alpha software and provides no
> production-qualified cryptographic protection.

## Purpose and non-goals

The report answers one question: for this client offer, at this moment,
which TLS 1.3 key agreement group did this endpoint negotiate, and is it a
recognized classical or hybrid post-quantum group?

It is not a vulnerability scan, a security verdict, a port scanner, a
monitoring tool or a traffic interceptor. It does not assess certificates,
signature algorithms, record protection or the application behind the
endpoint, and a hybrid result does **not** mean that the connection has
post-quantum authentication. It does not probe lists, ranges or wildcards.

## Runtime provider requirement

- An `openssl` executable, **OpenSSL 3.5.0 or later**, on `PATH`. It is
  needed only by `radar probe`; every other command works without it.
- Verified only with OpenSSL 4.0.3 (29 Sep 2026), package
  `openssl-4.0.3-1.fc45.x86_64`, on Fedora 45 x86_64. The `x25519` and
  `X25519MLKEM768` classifications were re-observed on loopback with OpenSSL
  4.0.4 (`openssl-4.0.4-1.fc45`). Other accepted versions are untested.
- Before probing, `openssl version` must exit 0 and print exactly one line
  starting with `OpenSSL MAJOR.MINOR.PATCH`, followed by nothing or a
  space. LibreSSL and other implementations are rejected.

The version check does not prove that every offered group is available in a
particular build or system configuration. A provider that cannot offer them
makes the probe fail.

### Executable trust assumption

HORIZON-PQ runs the first regular file named `openssl` with an execute
permission found in the **absolute** directories of the invoking user's
`PATH` (empty and relative entries are skipped). This is the same trust as
typing `openssl` yourself: whoever controls that file controls the report.

The executable is run directly, by absolute path, without a shell, with an
**empty environment** and standard input closed (`/dev/null`). Variables
such as `OPENSSL_CONF`, `OPENSSL_MODULES` or `SSLKEYLOGFILE` are therefore
not passed to it. The system OpenSSL configuration in the provider's
`OPENSSLDIR` (`/etc/pki/tls` on the verified host) remains in effect and is
part of the trusted provider installation.

## Usage

```text
horizon-pq radar probe <HOST> --port <PORT> [--ca-file <FILE>]
horizon-pq radar --help
```

`--port` is required: 1 to 5 ASCII digits without a leading zero, from 1 to
65535. Options follow the host, in any order, each at most once, as
separate arguments (`--port=443` is rejected). Arguments are validated
completely before any file, process or network activity.

### Host syntax

- An IPv4 unicast address in dotted-decimal form. `0.0.0.0`,
  `255.255.255.255` and multicast addresses are rejected.
- Or a DNS name: ASCII, 1 to 253 characters, no trailing dot, labels of 1
  to 63 letters, digits or `-`, not starting or ending with `-`, and a last
  label that is not all digits. Internationalized names must be given as
  A-labels (`xn--...`).

Wildcards, lists, CIDR ranges, `host:port`, underscores and IPv6 literals
are rejected.

## Provider invocation

The probe runs exactly these arguments, each a separate argument:

```text
DNS name H:
  s_client -connect H:PORT -4 -servername H -verify_hostname H
           -verify_return_error -tls1_3 -groups GROUPS -brief [TRUST]
IPv4 address I:
  s_client -connect I:PORT -4 -noservername -verify_ip I
           -verify_return_error -tls1_3 -groups GROUPS -brief [TRUST]

GROUPS = X25519MLKEM768:SecP256r1MLKEM768:SecP384r1MLKEM1024:x25519:secp256r1:secp384r1
TRUST  = -CAfile FILE -no-CApath -no-CAstore      (only with --ca-file FILE)
```

Nothing else can be passed to the provider. No client certificate is
offered, no key log or session file is used, no session is resumed and no
application data is sent.

## Trust and verification

- Without `--ca-file`, the provider's default trust store is used.
- With `--ca-file FILE`, **only** the PEM CA certificates in `FILE` are
  trusted. `FILE` must be a readable regular file. No trust store is
  modified.
- The chain and the peer identity (DNS name or IPv4 address) must verify.
  There is no option to disable or relax verification.
- A report is printed only when the provider exits 0 and reports
  `Verification: OK`; for a DNS target it must also report the matched peer
  name. `Matched certificate name` is the name **from the certificate** that
  matched, which may differ in form from the requested name.

## Network scope

- One host and one port per invocation, no retries, **at most one TLS
  handshake**.
- The provider resolves DNS names to **IPv4 addresses only** (`-4`). If a
  name has several IPv4 addresses, the provider may try them one after
  another until one accepts the TCP connection. This is address fallback,
  never a repeated handshake. The report does not show which address was
  used. A name without an IPv4 address cannot be probed.
- Name resolution itself is network traffic to the system's resolvers.

## Resource limits

Each of the two provider runs (version check and probe) is limited to:

- **10 seconds** from start;
- **262144 bytes** (256 KiB) of standard output and standard error
  together.

On either limit the provider process is killed and reaped and the command
fails; partial output is never interpreted. A server that accepts the TCP
connection and then stays silent ends at the deadline. Only the provider
process itself is killed, not processes that a replaced `openssl` might
start.

## Provider output contract

Only the probe's standard error is read, as lines (one trailing carriage
return removed). These fields are recognized, by exact, case-sensitive
prefix; all other lines are ignored:

```text
CONNECTION ESTABLISHED
Protocol version: <v>
Ciphersuite: <v>
Verification: <v>
Verified peername: <v>
Negotiated TLS1.3 group: <v>
Peer Temp Key: <v>
```

The evidence is complete only if no field repeats, the connection line is
present, the protocol is `TLSv1.3`, the cipher suite is 1 to 64 characters
of `A-Z`, `0-9` and `_`, verification is `OK`, the peer name is present and
non-empty for a DNS target (and absent for an IPv4 target), and **exactly
one** of the two group lines is present with a non-empty value.

One more line is checked first: any line starting with
`Requested Signature Algorithms:` means that the server asked for a client
certificate. The probe then fails, whatever the exit status and the other
lines (a certificate verification error is still reported as such).

`-brief` reports the group in two forms: classical (EC)DHE groups as
`Peer Temp Key`, KEM-based groups as `Negotiated TLS1.3 group`. This output
format is not a stable interface of OpenSSL; a provider that words it
differently makes the probe fail or report `UNKNOWN_GROUP`.

## TLS group mapping

A group is classified only by an exact match of the provider field and its
whole value, never by substring, prefix or case folding.

| Provider evidence | Group | IANA | Classification | Classical component | Post-quantum component |
|---|---|---|---|---|---|
| `Negotiated TLS1.3 group: X25519MLKEM768` | X25519MLKEM768 | 0x11EC | `HYBRID_PQ_KEY_AGREEMENT` | X25519 | ML-KEM-768 |
| `Negotiated TLS1.3 group: SecP256r1MLKEM768` | SecP256r1MLKEM768 | 0x11EB | `HYBRID_PQ_KEY_AGREEMENT` | ECDH over secp256r1 | ML-KEM-768 |
| `Negotiated TLS1.3 group: SecP384r1MLKEM1024` | SecP384r1MLKEM1024 | 0x11ED | `HYBRID_PQ_KEY_AGREEMENT` | ECDH over secp384r1 | ML-KEM-1024 |
| `Peer Temp Key: X25519, 253 bits` | x25519 | 0x001D | `CLASSICAL_KEY_AGREEMENT` | X25519 | none |
| `Peer Temp Key: ECDH, prime256v1, 256 bits` | secp256r1 | 0x0017 | `CLASSICAL_KEY_AGREEMENT` | ECDH over secp256r1 | none |
| `Peer Temp Key: ECDH, secp384r1, 384 bits` | secp384r1 | 0x0018 | `CLASSICAL_KEY_AGREEMENT` | ECDH over secp384r1 | none |
| anything else | not identified | | `UNKNOWN_GROUP` | not identified | not identified |

- **Standalone ML-KEM** groups (`MLKEM512`, `MLKEM768`, `MLKEM1024`) are
  neither offered nor recognized: draft-ietf-tls-mlkem was not a published
  RFC when verified.
- **Draft Kyber** groups (`X25519Kyber768Draft00`,
  `SecP256r1Kyber768Draft00`) are marked obsolete in the IANA registry and
  by RFC 10024. They are never treated as the standardized hybrids.
- The client offers only the six recognized groups, so `UNKNOWN_GROUP`
  indicates unexpected provider behaviour or wording. It is still a
  completed, verified observation and exits 0.

### References (verified 2026-12-08)

- RFC 9846, *The Transport Layer Security (TLS) Protocol Version 1.3*, July
  2026 (obsoletes RFC 8446): <https://www.rfc-editor.org/rfc/rfc9846>
- RFC 10024, *Post-Quantum Traditional (PQ/T) Hybrid Key Agreement
  Mechanisms for TLS 1.3*, August 2026; no errata found:
  <https://www.rfc-editor.org/rfc/rfc10024>
- IANA TLS Supported Groups registry (last updated 2026-11-05):
  <https://www.iana.org/assignments/tls-parameters/>
- NIST FIPS 203, *Module-Lattice-Based Key-Encapsulation Mechanism
  Standard*, August 13, 2024 (its page carries a planning note of
  2025-11-17 about a correction in a future revision):
  <https://csrc.nist.gov/pubs/fips/203/final>
- `openssl-s_client(1)` manual of the installed OpenSSL 4.0.3.

## Report

```text
HORIZON-PQ radar probe
Mode: active single-endpoint TLS 1.3 observation (one connection, no retries)

Target: localhost
Port: 48443
Target type: DNS name
Trust anchors: CA file '/tmp/lab/ca.pem' only
Provider: OpenSSL 4.0.3 29 Sep 2026 (Library: OpenSSL 4.0.3 29 Sep 2026)
Groups offered (client preference order): X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024, x25519, secp256r1, secp384r1

Probe status: COMPLETED
Peer verification: VERIFIED (certificate chain and DNS name)
Matched certificate name: localhost
Protocol: TLSv1.3
Cipher suite (record protection): TLS_AES_256_GCM_SHA384

Key agreement:
  Negotiated group: X25519MLKEM768 (IANA 0x11EC)
  Provider evidence: Negotiated TLS1.3 group: X25519MLKEM768
  Classification: HYBRID_PQ_KEY_AGREEMENT
  Classical component: X25519 (registry: X25519)
  Post-quantum component: ML-KEM-768 (registry: ML-KEM-768)

Peer authentication:
  Certificate chain and peer identity were verified by the provider.
  Authentication algorithms are not assessed; no post-quantum authentication is claimed.

Limitations:
  - One handshake with one client offer; other clients, offers or server instances may negotiate differently.
  - Does not show that the server rejects classical-only clients or resists every downgrade.
  - Classifies key agreement only; certificates, record protection and application security are not assessed.
  - Relies on the local OpenSSL executable and its output format (see docs/RADAR.md).
```

For an IPv4 target the type is `IPv4 address`, verification is of the
`IPv4 address`, and there is no `Matched certificate name` line. Values
from the provider, the host and the CA path are escaped to printable ASCII
(`\\`, `\u{X}`, `\xHH`). Raw provider output is never printed beyond the
version line, the group evidence line and a verification error text, all
escaped.

## Exit codes and errors

| Exit | Meaning |
|---|---|
| 0 | Verified TLS 1.3 observation completed, whatever the classification; or help printed |
| 1 | Runtime, provider, connection, verification, limit, evidence or output write failure |
| 2 | Usage error |

On a failure nothing is written to standard output and no group is
reported. Runtime errors are checked in this order:

| Standard error | Cause |
|---|---|
| `error: cannot use CA file '<FILE>'` | `--ca-file` missing, not a regular file or unreadable |
| `error: TLS provider not found: no 'openssl' executable on PATH` | no provider |
| `error: cannot run TLS provider '<PATH>'` | the executable cannot be started |
| `error: TLS provider did not finish within 10 seconds and was terminated` | deadline |
| `error: TLS provider output exceeded 262144 bytes and was terminated` | output limit |
| `error: unsupported TLS provider: OpenSSL 3.5.0 or later is required` | version check |
| `error: peer verification failed: <TEXT> (provider verify code <N>)` | chain, name or address did not verify |
| `error: TLS 1.3 handshake not completed: the server requested a client certificate, which radar does not provide` | the server sent a certificate request, whether the certificate is required or optional |
| `error: TLS 1.3 handshake not completed (provider exit status <N>)` | any other provider failure: unreachable or closed port, name resolution, no TLS 1.3, no common group, or a `--ca-file` without usable PEM certificates |
| `error: TLS 1.3 handshake not completed (provider terminated by signal)` | provider killed by a signal |
| `error: incomplete provider evidence: <reason>` | exit status 0 without complete evidence |

## Laboratory verification

`cargo test --locked` runs `tests/radar.rs`, which requires OpenSSL 3.5.0
or later with the six groups on `PATH` and working loopback networking. It
generates a throwaway CA and leaf certificate in a temporary directory,
starts `openssl s_server` on `127.0.0.1`, and stops it afterwards. Timeout
cases take about 10 seconds. No external host is contacted and no trust
store is changed.

To observe a hybrid handshake by hand, from a new temporary directory:

```bash
openssl req -x509 -nodes -days 1 -newkey ec -pkeyopt ec_paramgen_curve:P-256 \
    -subj /CN=lab-ca -keyout ca.key -out ca.pem
openssl req -x509 -nodes -days 1 -newkey ec -pkeyopt ec_paramgen_curve:P-256 \
    -subj /CN=localhost -CA ca.pem -CAkey ca.key \
    -addext subjectAltName=DNS:localhost,IP:127.0.0.1 \
    -addext basicConstraints=critical,CA:FALSE -keyout leaf.key -out leaf.pem
openssl s_server -accept 127.0.0.1:48443 -tls1_3 -groups X25519MLKEM768 \
    -cert leaf.pem -key leaf.key
```

Leave the server running, and in a second terminal, in the same directory:

```bash
horizon-pq radar probe localhost --port 48443 --ca-file ca.pem
```

Use `-groups x25519` for a classical observation. Stop the server with
Ctrl-C and delete the directory, which holds the throwaway private keys.

## Known limitations

- One handshake with one fixed client offer. Other clients, offers,
  addresses or server instances may negotiate differently.
- Does not show that the server rejects classical-only clients or resists
  every downgrade.
- Peer authentication algorithms are not assessed; no post-quantum
  authentication is claimed.
- **Servers that request a client certificate (mutual TLS) are not
  supported**, including servers for which the certificate is optional and
  that would have accepted the connection. No client certificate is ever
  offered. In TLS 1.3 the client completes its side of the handshake before
  the server can reject a missing certificate, and the provider may then
  exit successfully; reporting every such request as not completed avoids a
  false completed result.
- A completed report describes the handshake. It does not show that the
  server would go on to accept the connection or any request.
- STARTTLS-style protocols, QUIC and anything other than TLS 1.3 over TCP
  are not supported.
- IPv6 is not supported: literals are rejected and names are resolved to
  IPv4 only.
- Standalone ML-KEM is not recognized.
- Depends on the local OpenSSL executable, its configuration and its output
  wording.
- Verified only on Linux x86-64 (Fedora 45) with OpenSSL 4.0.3, and partly
  re-observed with 4.0.4 (see the runtime provider requirement). Other Unix
  systems may work but are untested.
