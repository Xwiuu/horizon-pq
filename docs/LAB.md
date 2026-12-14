# TLS Chaos Lab (`lab`)

`horizon-pq lab compare` runs real TLS 1.3 handshakes between a local OpenSSL
server and client, once with the classical group `x25519` and once with the
hybrid group `X25519MLKEM768`, through a relay that applies one fixed stream
condition. It is **experimental** (HORIZON-PQ is pre-alpha), runs entirely on
IPv4 loopback and provides no cryptographic protection.

Its results are observations of one provider version on one host. They are
not network measurements, compatibility certifications or security verdicts.

## Commands

```bash
horizon-pq lab compare --scenario baseline --runs 3
horizon-pq lab compare --scenario latency --runs 5
horizon-pq lab compare --scenario chunking --runs 3
horizon-pq lab compare --scenario byte-budget --runs 3
horizon-pq lab compare --scenario disconnect --runs 3
horizon-pq lab --help
```

Both options are required, each exactly once. `--runs` is the number of
attempts per group, 1 to 20. There are no options for hosts, ports, groups,
files, provider arguments or scenario parameters.

## Architecture

```text
s_client  --TCP-->  relay (horizon-pq)  --TCP-->  s_server
          127.0.0.1                     127.0.0.1
```

- One invocation creates a laboratory CA and server certificate, then runs
  the attempts strictly one after another: for each run, `x25519` and then
  `X25519MLKEM768`.
- Every attempt uses a new `s_server` process, a new relay listener and a new
  `s_client` process. The listener accepts one connection and is closed once
  the client process has finished.
- The relay copies opaque TCP bytes. It does not parse, decrypt, alter or
  terminate TLS and has no key material; it only delays, splits or stops
  forwarding, as the scenario says.
- No TLS code and no cryptography is implemented in HORIZON-PQ; OpenSSL does
  the handshakes and the verification.

## Local-only network model

The server listens with `-accept 127.0.0.1:0` and the relay on
`127.0.0.1:0`, so the kernel chooses unused ports and nothing listens on
other addresses. The client connects only to `127.0.0.1`. No name is resolved
and no network, firewall or interface setting is read or changed. No
privileges are needed.

## TLS provider requirements

OpenSSL **3.5.0 or later**: the first executable named `openssl` in the
absolute directories of `PATH`. It is trusted completely. Every invocation
runs without a shell and with an empty environment (so no `SSLKEYLOGFILE`,
`OPENSSL_CONF` or `OPENSSL_MODULES`). The provider's system-wide
configuration still applies. The server is given an open, unused input pipe;
all other invocations have no input.

```text
s_server -accept 127.0.0.1:0 -naccept 1 -cert D/server.pem -key D/server.key
         -tls1_3 -groups <G> -num_tickets 0 -no_cache
s_client -connect 127.0.0.1:<relay port> -4 -noservername -verify_ip 127.0.0.1
         -verify_return_error -tls1_3 -groups <G> -brief -CAfile D/ca.pem
         -no-CApath -no-CAstore
```

`D` is the laboratory directory and `<G>` the group of the attempt. No key
log, session file or message dump is requested, no client certificate is
requested or offered, and no application data is sent.

## Scenarios

| Scenario | Rule applied by the relay | Injected termination |
|---|---|---|
| `baseline` | forward each relay read unchanged in one write | never |
| `latency` | wait 50 ms after each read and before writing it, in each direction independently | never |
| `chunking` | write each read in consecutive pieces of at most 32 bytes, without pauses | never |
| `byte-budget` | client to server only: if a read would take the forwarded total beyond 1024 bytes, forward none of it and close the connection | when that happens |
| `disconnect` | server to client only: at the first server data, forward none of it and close the connection | whenever the server sends |

What these conditions are **not**:

- **Chunking is TCP stream chunking, not IP fragmentation** and not an MTU
  limit. TCP gives no relation between write calls and segments
  ([RFC 9293](https://www.rfc-editor.org/rfc/rfc9293), section 3.8): the
  kernel may merge or split the writes.
- **The delay is artificial, not network latency.** It is added per relay
  read, not per packet or round trip, so the total added time depends on how
  the bytes happen to arrive.
- **The byte budget is a controlled stream limit, not a middlebox.** It does
  not reproduce what any firewall, proxy or load balancer does.
- No packet loss, reordering, congestion or path MTU is simulated.

## Attempt outcomes

Each attempt has exactly one outcome, decided in this order:

| Outcome | Meaning |
|---|---|
| `INJECTED_TERMINATION` | the scenario ended the connection; whatever the client printed is ignored |
| `VERIFICATION_FAILED` | the client failed and reported a certificate verification error |
| `CLIENT_CERTIFICATE_REQUESTED` | the server asked for a client certificate (never expected here) |
| `HANDSHAKE_FAILED` | the client exited unsuccessfully for another reason |
| `INCOMPLETE_EVIDENCE` | the client exited successfully without complete TLS 1.3 evidence |
| `GROUP_MISMATCH` | another group than the requested one was reported |
| `VERIFIED` | TLS 1.3, certificate chain and address 127.0.0.1 verified, requested group negotiated |

`VERIFIED` and `INJECTED_TERMINATION` are expected. Any other outcome is
unexpected: the full report is printed and the command exits 1. Both sides
are configured with the single requested group, so no fallback is possible.

`VERIFIED` is the **client's** view. In TLS 1.3 the client completes the
handshake before the server has processed the client's last message.

A **laboratory failure** is not an outcome: if a process cannot be started or
does not finish, the client cannot connect to the relay or the relay to the
server, a limit is exceeded or the certificates cannot be made, the command stops at once, prints no report and
exits 1.

## Comparability

Both groups use the same provider, certificates, TLS version, verification,
scenario, run count and measurement. They are alternated run by run.
Unavoidable differences: the handshake messages have different sizes (so a
byte-triggered scenario can affect one group and not the other), and each
attempt is a separate pair of processes on a host with other activity.

## Measurement boundaries

- **Duration** (microseconds, truncated, monotonic clock): from the moment
  the relay accepts the client connection until both forwarding directions
  have ended. It includes the relay's TCP connection to the server, the TLS
  handshake, certificate verification, injected delays and connection close.
  It excludes process start-up and certificate generation. It is **not**
  handshake latency.
- **Experiment duration** (milliseconds, truncated): the whole command after
  argument parsing until the last attempt's processes were reaped, including
  certificate generation and process start-up.
- **Aggregates**: minimum, median and maximum over `VERIFIED` attempts of one
  group only. With an even count the median is
  `lower + (upper - lower) / 2` of the two middle values, rounded down.
  No percentiles or significance are computed.

## Byte accounting

*Forwarded bytes* are TCP payload bytes the relay successfully wrote towards
a destination, counted per direction; bytes withheld by an injected condition
are not counted. They are not key sizes, TLS record sizes or IP packet sizes,
and include certificates and other handshake messages. *Relay writes* are
successful write calls, not packets.

Small variations are normal; for example, the size of an ECDSA signature
changes the server-to-client count by a byte or two.

## Resource limits

| Item | Limit |
|---|---|
| runs | 1 to 20 per group (at most 40 attempts) |
| whole command | 120 s |
| one attempt | 15 s (server ready within 5 s, relay connect 2 s, client 10 s) |
| certificate command | 10 s |
| relay socket write | 1 s |
| captured output per invocation | 256 KiB (server output beyond it is discarded) |
| relay buffer | 16 KiB per direction |
| forwarded bytes | 65,536 per direction per attempt |
| provider processes at once | 2 (server and client) |
| connections at once | one client and one server connection |

## Temporary files and cleanup

The command creates one directory
`<TMPDIR or /tmp>/horizon-pq-lab-<pid>-<k>` with mode `0700`, never reusing or
following an existing path. A relative `TMPDIR` (or an empty one) is refused
with `cannot create laboratory directory`. It holds the laboratory CA certificate, the
server certificate and the server's private key (all valid one day, for this
command only). The CA private key and the certificate request are deleted as
soon as the server certificate is signed. No trust store is read or changed:
the client trusts only the laboratory CA.

The directory is removed on every normal and handled failure path, and each
attempt's server is killed and reaped and its relay threads joined before the
next one starts. Processes that the provider itself starts are not killed; a
thread reading output that such a process holds open is not waited for and is
left behind until the command exits. If the program is terminated abruptly (a signal such as `Ctrl-C`
or `SIGKILL`, a power loss), **the directory and its throwaway key can remain**
and may be deleted by hand. The server exits when its input pipe closes.

## Exit status

| Status | Meaning |
|---|---|
| 0 | experiment completed; every attempt verified or ended by the injected condition |
| 1 | provider missing or unsupported, laboratory failure, deadline exceeded, unexpected attempt outcome, or output write failure |
| 2 | usage error |

## Verified environment and observation

Verified on 2026-12-08 with OpenSSL 4.0.3 (`openssl-4.0.3-1.fc45`) on
Fedora 45, x86_64, and re-observed on 2026-12-14 with OpenSSL 4.0.4
(`openssl-4.0.4-1.fc45`) on the same platform. Other versions and platforms are
not tested; the evidence the client prints is not a stable OpenSSL interface.

Observed **with those two provider versions only**: under `byte-budget`, `x25519`
attempts verified (316 bytes client to server), while `X25519MLKEM768`
attempts were terminated by the injected limit before any byte was forwarded,
because the first client data alone (1396 bytes) exceeded 1024. This shows
that this client's hybrid ClientHello is larger than this artificial limit.
It is a laboratory finding, not a conclusion about production compatibility
or security.

## Known limitations

- Loopback on one host, small samples: no network behavior, statistical
  significance or production compatibility is implied.
- One client and server implementation (OpenSSL), one cipher suite
  negotiation and one certificate type (ECDSA P-256).
- Authentication is classical; no post-quantum authentication is tested.
- Other local processes, including other users', can connect to the loopback
  ports while an attempt waits. They cannot produce a `VERIFIED` result,
  because the client still verifies the laboratory certificate and group. The
  relay accepts exactly one connection and keeps its listener open, without
  accepting again, until the client process has finished:
  - If another process wins that accept, it sees only an opaque relay to the
    laboratory server. The real client's connection stays queued: it receives
    no data and is not reset while the client runs, so the client ends at its
    deadline (up to 10 s) and the command stops with the laboratory failure
    `TLS client did not finish within its deadline and was terminated`
    (exit 1).
  - A process that connects after the real client stays queued and has no
    effect on the attempt.
  - A client that reports that its TCP connection could not be established
    (`connect:errno=`) is the laboratory failure
    `TLS client could not connect to the relay` (exit 1).

  Through the relay port such a process can therefore make the command fail,
  but not report an outcome for a connection the client had no part in. The
  server also accepts only one connection; in the cases tried (first attempt,
  `x25519`), a process that took it likewise ended the command with a
  laboratory failure. Run the laboratory on a host you do not share with
  untrusted users.
- Sources: [RFC 9846](https://www.rfc-editor.org/rfc/rfc9846) (TLS 1.3),
  [RFC 10024](https://www.rfc-editor.org/rfc/rfc10024) (`X25519MLKEM768`,
  0x11EC), the IANA TLS Supported Groups registry (`x25519`, 0x001D), RFC 9293
  and the `openssl-s_server` and `openssl-s_client` manuals of OpenSSL 4.0.3.
