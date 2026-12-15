# Roadmap

This file records the missions for HORIZON-PQ and their status. "Implemented"
means merged in a limited, experimental form; it is not a production or
completeness claim.

**Future missions are not implementation authorizations.** Each mission must
be separately specified and approved before any work on it begins. Inclusion
in this list is not a commitment to deliver a feature, a schedule or a
security property.

| Mission | Name | Status |
|---|---|---|
| S00 | Engineering Foundation | Implemented |
| S01 | Cryptographic Registry | Implemented |
| S02 | Cryptographic Discovery | Implemented |
| S03 | HNDL Risk Engine | Implemented |
| S04 | Quantum Radar | Implemented |
| S05 | Chaos Lab | Implemented |
| S06 | Migration Analyzer | Implemented |
| S07 | PQC Key Engine | Implemented |
| S08 | Digital Signature Engine | Implemented |
| S09 | Hybrid Crypto Engine | Deferred, not implemented |
| S10 | Secure Data Engine | Implemented |
| S11 | Crypto-Agility Engine | Implemented |
| S12 | Migration Proof Engine | Implemented |
| S13 | DevSecOps Integration | Implemented |
| S14 | Security Qualification | Implemented |
| S15 | Public Release | v0.1.0 experimental preview published as a GitHub pre-release |
| S16 | Quantum Simulation Lab | Implemented (experimental), new in v0.2.0 |
| S17 | Entropy Research | Implemented (experimental), new in v0.2.0 |
| S18 | Cryptographic Resilience | Implemented (experimental), new in v0.2.0 |

## Summary

Of the 19 missions (S00 to S18), **18 are completed** in a limited,
experimental form (S00 to S08 and S10 to S18) and **1 is deferred and not
implemented**: S09, the standalone hybrid KEM. It is not claimed as present in
any release: the hybrid TLS group `X25519MLKEM768` appears only in `radar`
observations and `lab` experiments, where OpenSSL performs it. Version 0.2.0
(the research edition) adds S16, S17 and S18 to what v0.1.0 contained; see
[releases/v0.2.0.md](releases/v0.2.0.md).
